"""Witnesses for the Visual Web Console: the protocol engine inside `web/index.html`, and
the workstation bridge `console/server.py` that serves it.

Nothing here is mocked. The engine is lifted verbatim out of the page and run under
Node.js (tests/web_ui_harness.mjs); it talks to `LoopbackRelay` over a real WebSocket,
and to the bridge over real HTTP, exactly as a browser tab does. The bridge is a real
server on a loopback port, signing with a real 0600 identity file. The one stand-in is
the relay's admin CLI for `/api/invite`: a recording program on a real subprocess
boundary, as in test_nostr_mailbox.py. That `ncli` itself mints such invites is
witnessed by test_nostr_ncli.py against the real binary.

The standalone sign-in and lock witnesses drive headless Chromium against the same
loopback relay, through the actual forms, session storage and WebSocket."""
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit
from urllib.request import urlopen

import pytest

from nostr_mailbox import (
    CampaignSession,
    Claim,
    Condition,
    Decision,
    LocalSigner,
    LoopbackRelay,
    Message,
    NostrRelayChannelBackend,
    Trust,
    backend,
    bech32,
    blossom,
    cli,
    giftwrap,
    loopback,
    mcp,
    nip44,
    origin,
    secp256k1,
    spool,
    ui,
    vault,
    ws,
)
from nostr_mailbox import event as event_mod
from nostr_mailbox import relay as relay_mod
from nostr_mailbox.event import dumps, sign_with_secret, unsigned, verify_event
from nostr_mailbox.identity import (
    AUTH_KIND,
    BLOSSOM_AUTH_KIND,
    create_identity,
    load_identity,
)
from nostr_mailbox.keyring import KeyRing
from nostr_mailbox.profile import (
    MAX_EVENT_BYTES,
    EpochKeys,
    Kind,
    ProfileError,
    canonical_relay_url,
    decrypt_record,
    encode,
)

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
PAGE = SRC / "nostr_mailbox/console/web/index.html"
HARNESS = Path(__file__).with_name("web_ui_harness.mjs")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(
    NODE is None, reason="the page's engine runs under Node.js here; install node to witness it")
WAIT = 5.0                      # generous: a witness that passes never waits this long


def _secret(n: int) -> bytes:
    return hashlib.sha256(f"web-ui-test-key-{n}".encode()).digest()


FRIEND_SK, NEWCOMER_SK, STRANGER_SK, PEER_SK = (_secret(n) for n in range(1, 5))


def _pub(secret: bytes) -> str:
    return secp256k1.pubkey_gen(secret).hex()


def _npub(pubkey: str) -> str:
    return bech32.encode(bech32.NPUB, bytes.fromhex(pubkey))


def _short(pubkey: str) -> str:
    """A key as the page shows one that names no owner: the two ends of its npub."""
    npub = _npub(pubkey)
    return f"{npub[:10]}…{npub[-4:]}"


def _engine_source() -> str:
    match = re.search(r'<script id="nm-engine">(.*?)</script>', PAGE.read_text(), re.S)
    assert match, "web/index.html carries its engine in <script id=\"nm-engine\">"
    return match.group(1)


@pytest.fixture(scope="session")
def node(tmp_path_factory):
    """Run one harness request: the engine exactly as the page holds it, under Node."""
    if NODE is None:
        pytest.skip("node is not installed")
    engine = tmp_path_factory.mktemp("engine") / "engine.js"
    engine.write_text(_engine_source())

    def run(request: dict) -> dict:
        done = subprocess.run([NODE, str(HARNESS), str(engine)], input=json.dumps(request),
                              capture_output=True, text=True, check=False)
        assert done.returncode == 0, f"the engine failed:\n{done.stderr}"
        return json.loads(done.stdout)
    return run


@pytest.fixture
def relay():
    # The real clock: the page stamps its events and NIP-42 proofs with Date.now().
    with LoopbackRelay() as running:
        yield running


def _next_second() -> None:
    """Membership changes and messages are ordered by whole seconds (NIP-01); a witness
    that needs one strictly after the other waits for the clock to tick, no longer."""
    start = int(time.time())
    while int(time.time()) == start:
        time.sleep(0.01)


@pytest.fixture
def workstation(tmp_path, relay):
    """The operator's machine: a 0600 key, a nostr.toml with a campaign_key, enrolled on
    the relay, and `nostr-mailbox ui` serving on a free loopback port."""
    home = tmp_path / "op-home"
    ident = create_identity("default", base=home)
    relay.add_member(ident.pubkey)
    key = os.urandom(32).hex()
    cli._write_trust_file(home / "nostr.toml", {
        "schema": "cf.transport/1", "relay": relay.url, "campaign": "camp",
        "operator_pubkeys": [ident.npub], "campaign_key": key})
    console = ui.Console(base=home, timeout_s=WAIT, quiet=True)
    with ui.ConsoleServer(console, port=0) as server:
        yield SimpleNamespace(
            home=home, ident=ident, pubkey=ident.pubkey, campaign_key=key, console=console,
            server=server, url=server.url, **_sign_in(server),
            secret=bech32.decode(bech32.NSEC, ident.signer_spec["nsec"]),
            trust={"schema": "cf.transport/1", "relay": relay.url, "campaign": "camp",
                   "operator_pubkeys": [ident.pubkey], "campaign_key": key})


def _spend(url: str, code, *, headers: dict | None = None, raw: bytes | None = None):
    """`POST /api/session` as the page sends it: one sign-in code, spent. Returns the
    status, the parsed answer and the response (for its Set-Cookie)."""
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
    sent = {"Host": parts.netloc, "Content-Type": "application/json", **(headers or {})}
    try:
        conn.request("POST", ui.SESSION_PATH, body=raw or json.dumps({"code": code}).encode(),
                     headers=sent)
        response = conn.getresponse()
        return response.status, json.loads(response.read()), response
    finally:
        conn.close()


def _sign_in(server) -> dict:
    """A browser session with a running console, made the way a browser makes one: a
    one-time link as the console prints it, its code spent over real HTTP. `token` is
    what the page keeps and sends as X-NM-Token; `cookie` is the Cookie header a browser
    sends by itself from then on."""
    link = urlsplit(server.sign_in_url())
    name, _, code = link.fragment.partition("=")
    assert name == ui.BOOT_FRAGMENT and code, "the link carries its code in the fragment"
    status, got, response = _spend(server.url, code)
    assert status == 200, got
    cookie = response.getheader("Set-Cookie").partition(";")[0]
    return {"token": got["token"], "cookie": cookie}


def _bridge(ws, **more) -> dict:
    """The bridge as the engine under Node reaches it: Node keeps no cookies, so the
    session's cookie is handed over beside its token."""
    return {"base": ws.url, "token": {"token": ws.token, "cookie": ws.cookie}, **more}


def call(ws, method: str, path: str, body=None, *, token: str | None = "default",
         cookie: str | None = "default", host: str | None = None,
         headers: dict | None = None, raw: bytes | None = None, want: int = 200):
    """One request to the bridge; returns the parsed answer (or bytes) after checking the
    status. As a signed-in tab sends it: the session's cookie and its token. `token=None`
    is a caller with no session at all (no cookie either, unless `cookie` names one);
    `cookie=None` drops the cookie alone."""
    parts = urlsplit(ws.url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
    sent = {"Host": host or parts.netloc, **(headers or {})}
    if token is not None:
        sent[ui.TOKEN_HEADER] = ws.token if token == "default" else token
    if cookie is not None and not (token is None and cookie == "default"):
        sent["Cookie"] = ws.cookie if cookie == "default" else cookie
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        sent.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=data, headers=sent)
        response = conn.getresponse()
        payload = response.read()
    finally:
        conn.close()
    assert response.status == want, f"{method} {path} -> {response.status}: {payload[:400]!r}"
    kind = response.getheader("Content-Type") or ""
    return json.loads(payload) if kind.startswith("application/json") else (payload, response)


def _cli_env() -> dict:
    """The environment a real CLI process gets here: this checkout's package, and none of
    the caller's own NOSTR_MAILBOX_* settings."""
    return {**{k: v for k, v in os.environ.items() if not k.startswith("NOSTR_MAILBOX_")},
            "PYTHONPATH": str(SRC)}


def _session(ws, *, trust: Trust | None = None) -> ui.TopicSession:
    signer = LocalSigner(ws.secret)
    return ui.TopicSession(trust or Trust.load(ws.home / "nostr.toml"), signer,
                           timeout_s=WAIT)


# =============================================================== the page itself
# The paper, metal and wire colours shared by the standalone patchbay and its diagrams.
LIGHT = {"bg": "#faf9f6", "panel": "#ffffff", "ink": "#181c20", "muted": "#586068",
         "line": "#e2e0d8", "soft": "#f1f0ec", "accent": "#244b7a", "green": "#28664b",
         "red": "#9e3b42", "amber": "#b8892e", "head": "#f1f0ec", "hover": "#e6eef2",
         "shadow": "0 16px 70px #181c201f", "violet": "#4f4c7a", "paper": "#faf9f6",
         "stone": "#f1f0ec", "rule": "#e2e0d8", "rule-strong": "#c5c2b8", "cobalt": "#244b7a",
         "sage": "#28664b", "sage-wash": "#dce8df", "brass": "#b8892e", "ancient-bg": "#12161a",
         "ancient-surface": "#181e24", "ancient-ink": "#e6eaee", "ancient-rule": "#28313a"}
DARK = {"bg": "#111518", "panel": "#171c21", "ink": "#eaeef2", "muted": "#9da7b2",
        "line": "#273038", "soft": "#1e252b", "accent": "#7fa6d6", "green": "#7ec2a0",
        "red": "#e08b92", "amber": "#d8ae5e", "head": "#171c21", "hover": "#1f2831",
        "shadow": "0 16px 70px #0008", "violet": "#a3a0d4"}


def test_the_page_is_one_self_contained_full_width_html_file():
    """The full-width console carries its artwork, theme and both scripts in one file."""
    page = PAGE.read_text()
    assert page.startswith("<!doctype html>\n<html lang=\"en\"")
    for needed in ('<meta charset="utf-8">',
                   '<meta name="viewport" content="width=device-width, initial-scale=1">',
                   "<title>nostr-mailbox · Web Console</title>", "<body>", "</html>",
                   ui.CONSOLE_SLOT,
                   'href="https://github.com/awowIO/crosswire"',
                   '<link rel="icon" href="data:image/svg+xml,'):
        assert needed in page, needed
    assert set(re.findall(r"(?:https?|wss?)://[a-z0-9./_-]+", page, re.I)) == {
        "https://github.com/awowIO/crosswire", "https://github.com/awowIO/nostr-relay-deploy",
        "https://crosswire.sh", "https://crosswire.sh/join/", "wss://crosswire.sh",
        "https://github.com/awowIO/nostr-relay-deploy.git", "wss://internal-relay",
        "wss://relay.example.com"}
    assert not re.search(r"<script[^>]+\bsrc=|<link[^>]+stylesheet", page, re.I)
    assert not re.search(r"""(?:src|href)\s*=\s*["']//""", page), "no protocol-relative URL"
    style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
    assert not re.search(r"@import|url\(|@font-face", style), "no font, image or sheet fetched"
    assert re.search(r"\.page \{[^}]*width: 100%; max-width: none; "
                     r"padding-inline: clamp\(20px, 3vw, 48px\);", style)
    assert re.search(r"(?m)^main \{[^}]*width: 100%; max-width: none;", style)
    caps = re.findall(r"max-width\s*:\s*([^;}\n]+)", style)
    assert caps and all(value.strip() in ("none", "100%") for value in caps), caps
    assert "@media (max-width" not in style, "breakpoints use range syntax, never a max-width"
    flat = re.sub(r"\s+", "", style)
    for selector, tokens in ((":root", LIGHT), (':root[data-theme="dark"]', DARK),
                             ('@media(prefers-color-scheme:dark){:root:not([data-theme="light"])',
                              DARK)):
        block = re.search(re.escape(selector) + r"\{([^}]*)\}", flat)
        assert block, selector
        held = set(block.group(1).split(";"))
        for name, value in tokens.items():
            assert f"--{name}:{value.replace(' ', '')}" in held, (selector, name)
    assert ('font: 13px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
            in style)
    assert "ui-monospace, SFMono-Regular, Consolas, monospace" in style
    assert "font-variant-numeric: tabular-nums" in style
    assert '<span class="mark" aria-hidden="true"><svg' in page
    assert "bird-btn" not in page and 'data-act="bird"' not in page
    assert 'aria-label="Switch color theme"><svg' in page
    assert not re.search(r"[\U0001f000-\U0001faff\ufe0f●◐⬇]", page)
    assert "document.documentElement.dataset.theme = next" in page
    assert not re.search(r"""\son(?:click|load|error|submit|change|input|mouse\w*|key\w*)=["']""",
                         page, re.I), "no inline handlers: the bridge's CSP admits two scripts"
    assert "javascript:" not in page.lower()
    assert "nm-bridge" not in page, "no slot of the page is a place for a credential"


def test_every_control_on_the_page_has_a_handler():
    """Each `data-act` the page writes names a key of its `acts`: a control without one
    does nothing when pressed, as the documentation's "See …" buttons once did."""
    page = PAGE.read_text()
    start = page.index("  const acts = {")
    acts = page[start:page.index("\n  };", start)]
    handlers = set(re.findall(r"^    (?:async )?'?([a-z][\w-]*)'?\s*[(,]", acts, re.M))
    named = set(re.findall(r"""data-act=["']([a-z][\w-]*)["']""", page))
    assert "scenario" in named and not named - handlers, sorted(named - handlers)


def test_readme_and_console_maps_share_the_same_artwork():
    landmarks = {
        "enrollment-flow": ("1. Create Channel & Local Pool", "2. Invite Bob + Bob's Pool",
                            "3. Cross-Pool Encrypted Bus", "4. Evict & Rotate Key",
                            "crosswire join <invite_link>", "alice-seat-1..4", "bob-seat-1..4",
                            "K_wave7_v2"),
        "architecture-map": ("ZONE 01A", "ZONE 01B", "ZONE 02", "ZONE 03", "/run/.../seat.sock",
                             "Sealed Keyring Delivery", "ohstr/ncli daemon", "data-nostr-relay-0",
                             "/data/db/relay.db", "/data/media/<sha256>"),
    }
    for name, labels in landmarks.items():
        reference = (REPO / "docs" / f"{name}.svg").read_text().strip()
        svg = ET.fromstring(reference)
        assert svg.attrib["viewBox"] == "0 0 1120 320"
        diagram_text = "".join(svg.itertext())
        assert all(label in diagram_text for label in labels)
    fig = re.search(r'<svg role="img" class="fig".*?</svg>', PAGE.read_text(), re.S)
    assert fig is not None
    assert "var(--" in fig[0] and not re.search(r'(?:fill|stroke)="#', fig[0])


def test_the_page_links_its_repository_and_sends_an_invite_request_to_no_service():
    """An invite is asked of whoever runs the relay, or on the public switchboard's own
    site. The page says so and links there: it holds no form that posts a visitor's
    address anywhere, and no key of a hosted service."""
    page = PAGE.read_text()
    header = re.search(r'<header class="top page">.*?</header>', page, re.S).group(0)
    assert 'href="https://github.com/awowIO/crosswire"' in header
    assert 'aria-label="GitHub · awowIO/crosswire"><svg width="16" height="16"' in header
    assert '<nav class="tabs chapters"' in header
    footer = re.search(r'<footer class="foot page">.*?</footer>', page, re.S).group(0)
    assert '<a href="https://github.com/awowIO/crosswire"' in footer
    assert "<h2>Open your room</h2>" in page
    assert "<h2>Request an invite</h2>" in page
    assert page.count('placeholder="Paste your invite link or code"') == 2
    card = re.search(r"function requestInviteCard\(\) \{.*?\n  \}\n", page, re.S).group(0)
    assert '<a href="https://crosswire.sh">crosswire.sh</a>' in card
    assert "<form" not in card and "<input" not in card and "${" not in card
    assert page.count("${requestInviteCard()}") == 1
    assert not re.search(r"maywe|newsletter|\bpk_[\w-]{16,}", page, re.I)
    # every request the page makes goes to its own console or to the relay it was given
    assert re.findall(r"fetch\(\s*['\"`]https?:", page) == []


@needs_node
def test_both_scripts_parse_and_the_bridge_admits_exactly_them(tmp_path, workstation):
    """The served page carries a CSP naming its two inline scripts by sha256, so nothing
    else could run in it, and the mark that a console is behind it: no token, to anyone."""
    page, response = call(workstation, "GET", "/", token=None)
    text = page.decode()
    scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", text, re.S)
    assert len(scripts) == 2
    for n, body in enumerate(scripts):
        path = tmp_path / f"script{n}.js"
        path.write_text(body)
        checked = subprocess.run([NODE, "--check", str(path)], capture_output=True, text=True)
        assert checked.returncode == 0, checked.stderr
    csp = response.getheader("Content-Security-Policy")
    for body in scripts:
        digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in csp
    assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
    assert "frame-ancestors 'none'" in csp and response.getheader("Cache-Control") == "no-store"
    assert ui.CONSOLE_MARK in text and ui.CONSOLE_SLOT not in text
    assert workstation.token not in text and "nm-bridge" not in text


# ============================================================ engine vs Python
BIP340_VECTOR_1 = ("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
                   "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
                   "0000000000000000000000000000000000000000000000000000000000000001",
                   "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341"
                   "8906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a")
# The published NIP-44 v2 vector: sec1 = 1, sec2 = 2, nonce = 1, plaintext "a".
NIP44_CONV = "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"
NIP44_PAYLOAD = ("AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVk"
                 "HyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb")


@needs_node
def test_the_engine_crypto_agrees_with_the_python_package_and_the_published_vectors(node):
    """SHA-256, HMAC, HKDF, ChaCha20, BIP-340 keys and signatures, ECDH, NIP-44 v2 (both
    conversation keys, padding, the extended length prefix, MAC refusal), bech32 and the
    NIP-01 event id: the page's JavaScript against secp256k1.py and nip44.py on random
    inputs, and against the published vectors."""
    rnd = os.urandom
    keys = [rnd(32) for _ in range(6)]
    one, two = (1).to_bytes(32, "big"), (2).to_bytes(32, "big")
    keys += [one, two]
    msgs = [b"", b"abc", rnd(55), rnd(56), rnd(64), rnd(1000)]
    plains = [b"a", rnd(31), rnd(32), rnd(33), rnd(300), rnd(70_000)]
    convs = [rnd(32) for _ in plains]
    nonces = [rnd(32) for _ in plains]
    payloads = [nip44.encrypt_bytes(p, k) for p, k in zip(plains, convs, strict=True)]
    sigs = [(k, rnd(32), rnd(32)) for k in keys[:4]]
    events = [sign_with_secret(unsigned(8891, [["t", "camp:bus"], ["e", "ü" * 3]],
                                        "naïve   \"quoted\"\n\ttabs", 1_800_000_000),
                               keys[0]).to_dict()]
    forged = dict(events[0], content="altered")
    request = {
        "scenario": "crypto",
        "sha256": [m.hex() for m in msgs],
        "hmac": [[rnd(n).hex(), m.hex()] for n, m in zip((16, 64, 65, 200, 32, 1), msgs,
                                                         strict=True)],
        "hkdf": [[rnd(16).hex(), rnd(32).hex(), rnd(32).hex(), 76], ["", rnd(32).hex(), "", 32]],
        "chacha": [[rnd(32).hex(), rnd(12).hex(), rnd(n).hex()] for n in (1, 63, 64, 65, 1000)],
        "pubkey": [k.hex() for k in keys],
        "sign": [[k.hex(), m.hex(), a.hex()] for k, m, a in sigs] + [list(BIP340_VECTOR_1[:3])],
        "verify": [], "ecdh": [[keys[i].hex(), secp256k1.pubkey_gen(keys[i + 1]).hex()]
                               for i in range(4)],
        "conv": [[one.hex(), secp256k1.pubkey_gen(two).hex()],
                 *[[keys[i].hex(), secp256k1.pubkey_gen(keys[i + 1]).hex()] for i in range(3)]],
        "campaign": [[k.hex(), name] for k, name in zip(convs, ("camp", "café-ops", "a.b_c-d",
                                                                 "x", "y", "z"), strict=True)],
        "padded": [1, 32, 33, 64, 65, 100, 256, 257, 1000, 65535, 65536, 100_000],
        "encrypt": [[k.hex(), n.hex(), p.hex()] for k, n, p in zip(convs, nonces, plains,
                                                                    strict=True)]
        + [[NIP44_CONV, (1).to_bytes(32, "big").hex(), b"a".hex()]],
        "decrypt": [[k.hex(), p] for k, p in zip(convs, payloads, strict=True)],
        "tampered": [[convs[0].hex(), payloads[0][:-4] + ("AAAA" if payloads[0][-4:] != "AAAA"
                                                           else "BBBB")],
                     [convs[1].hex(), payloads[0]]],
        "npub": [secp256k1.pubkey_gen(k).hex() for k in keys],
        "nsec": [k.hex() for k in keys[:3]],
        "bech_back": [bech32.encode("npub", secp256k1.pubkey_gen(k)) for k in keys[:3]]
        + [bech32.encode("nsec", k) for k in keys[:3]],
        "event_id": [{k: v for k, v in e.items() if k in ("pubkey", "created_at", "kind",
                                                           "tags", "content")} for e in events],
        "verify_event": [events[0], forged],
    }
    for k, m, a in sigs:
        sig = secp256k1.schnorr_sign(m, k, a)
        pk = secp256k1.pubkey_gen(k).hex()
        request["verify"] += [[pk, m.hex(), sig.hex()],
                              [pk, m.hex(), (sig[:-1] + bytes([sig[-1] ^ 1])).hex()]]
    got = node(request)
    assert got["sha256"] == [hashlib.sha256(m).hexdigest() for m in msgs]
    assert got["hmac"] == [hmac.new(bytes.fromhex(k), bytes.fromhex(m), "sha256").hexdigest()
                           for k, m in request["hmac"]]
    assert got["hkdf"] == [nip44.hkdf_expand(nip44.hkdf_extract(bytes.fromhex(i), bytes.fromhex(s)),
                                             bytes.fromhex(info), n).hex()
                           for s, i, info, n in request["hkdf"]]
    assert got["chacha"] == [nip44.chacha20(*(bytes.fromhex(v) for v in c)).hex()
                             for c in request["chacha"]]
    assert got["pubkey"] == [secp256k1.pubkey_gen(k).hex() for k in keys]
    assert got["sign"][:4] == [secp256k1.schnorr_sign(m, k, a).hex() for k, m, a in sigs], \
        "BIP-340 is deterministic given aux: the page signs byte for byte as Python does"
    assert got["sign"][4] == BIP340_VECTOR_1[3]
    assert got["verify"] == [True, False] * 4
    assert got["ecdh"] == [nip44.ecdh_x(bytes.fromhex(a), bytes.fromhex(b)).hex()
                           for a, b in request["ecdh"]]
    assert got["conv"][0] == NIP44_CONV
    assert got["conv"] == [nip44.conversation_key(bytes.fromhex(a), bytes.fromhex(b)).hex()
                           for a, b in request["conv"]]
    assert got["campaign"] == [nip44.campaign_conversation_key(bytes.fromhex(k), n).hex()
                               for k, n in request["campaign"]]
    assert got["padded"] == [nip44.calc_padded_len(n) for n in request["padded"]]
    assert got["encrypt"][:-1] == [nip44.encrypt_bytes(p, k, n) for k, n, p
                                   in zip(convs, nonces, plains, strict=True)]
    assert got["encrypt"][-1] == NIP44_PAYLOAD
    assert got["decrypt"] == [p.hex() for p in plains], "including the 70,000-byte extended prefix"
    assert all("invalid MAC" in why or "base64" in why for why in got["tampered"]), got["tampered"]
    assert got["npub"] == [bech32.encode("npub", secp256k1.pubkey_gen(k)) for k in keys]
    assert got["nsec"] == [bech32.encode("nsec", k) for k in keys[:3]]
    assert got["bech_back"] == [secp256k1.pubkey_gen(k).hex() for k in keys[:3]] + \
        [k.hex() for k in keys[:3]]
    assert got["event_id"] == [events[0]["id"]]
    assert got["verify_event"][0] == "ok" and "not the hash" in got["verify_event"][1]


@needs_node
def test_the_engine_writes_records_keys_and_files_the_way_the_cli_does(node, relay, tmp_path):
    """The campaign envelope round-trips both ways under the same campaign_key; the
    page's idempotency key, nostr.toml text, condition transition and four-field
    HANDOFF.md are the CLI's, byte for byte; an nm1_ token the CLI mints decodes."""
    key = os.urandom(32).hex()
    operator = LocalSigner(_secret(9))
    trust = Trust(relay=relay.url, campaign="camp", operator_pubkeys=frozenset({operator.pubkey}),
                  campaign_key=key)
    payload = {"body": "héllo ✓", "kind": "finding", "subject": "", "refs": ["issue:1"],
               "reply_to": None, "key": "k1"}
    python_event = sign_with_secret(unsigned(
        8891, [*trust.tags("bus"), ["i", hashlib.sha256(b"camp\x1fbus\x1fk1").hexdigest()]],
        encode(trust, "message", payload), 1_800_000_000), _secret(9)).to_dict()
    condition = {"condition": "ac-3", "rev": 2, "state": "open", "goal": "Make retries idempotent.",
                 "statement": "A retry after a lost OK creates nothing new.",
                 "next_action": "Reproduce it on main.", "evidence": ["blob:" + "ab" * 32],
                 "rejected_routes": ["closes via 0123456789ab…: flaky (reopen if: green twice)"],
                 "last_decision": "cd" * 32, "last_claim": "ef" * 32}
    claim = {"condition": "ac-3", "condition_rev": 2, "effect": "closes",
             "candidate_digest": "12" * 32, "evidence_refs": ["ci:run/7", "blob:" + "ab" * 32],
             "wave": "", "task": ""}
    decision = {"claim": "34" * 32, "condition": "ac-3", "condition_rev": 2, "outcome": "accepted",
                "reason": "fixture f1 passes", "next_action": "Open the PR.",
                "candidate_digest": "12" * 32, "statement": "", "reopen_if": ""}
    provenance = {"condition": "ac-3", "revision": 2, "state": "open", "head": "aa" * 32,
                  "reviewer": _npub(operator.pubkey), "decision": "a--b", "claim": "none"}
    toml_map = {"schema": "cf.transport/1", "relay": relay.url, "campaign": "camp",
                "operator_pubkeys": [_npub(operator.pubkey)], "group": "retry",
                "campaign_key": key, "reviewer_pubkeys": [_npub(_pub(FRIEND_SK))]}
    parts = [["bus", "ü body", "message", "", ["a"], None], ["inbox", "x", "", "web", None,
                                                             None, None, []]]
    token = cli._encode_invite_token(trust, "bearer-code", member="roland")
    # the topic token the CLI's `topic invite` mints (the protocol slice's wire): the trust
    # names the topic as group and keyring, and the keys travel only in "epochs"
    epoch_key = os.urandom(32).hex()
    topic_bundle = {"schema": "cf.transport/1", "relay": relay.url, "campaign": "camp",
                    "operator_pubkeys": [_npub(operator.pubkey)], "group": "retry",
                    "keyring": "retry", "topic": "retry", "group_code": "nip29-code",
                    "epochs": {"1": epoch_key}, "current": 1, "owner": operator.pubkey,
                    "member": "roland", "code": "relay-code"}
    topic_token = "nm1_" + base64.urlsafe_b64encode(json.dumps(topic_bundle).encode()).rstrip(
        b"=").decode()
    got = node({"scenario": "records", "payload": payload, "python_events": [python_event],
                "trust": {"schema": "cf.transport/1", "relay": relay.url, "campaign": "camp",
                          "operator_pubkeys": [operator.pubkey], "campaign_key": key},
                "condition": condition, "claim": claim, "decision": decision,
                "decision_id": "56" * 32, "provenance": provenance, "toml": toml_map,
                "content_keys": parts, "token": token, "topic_token": topic_token})
    assert got["decoded"] == [{k: v for k, v in payload.items()}]
    # the page's ciphertext opens under Python's conversation key, to the same envelope
    opened = json.loads(nip44.decrypt(got["encoded"], trust.conversation_key))
    assert opened == {**payload, "schema": "cf.campaign/1", "type": "message", "campaign": "camp"}
    assert got["content_keys"] == [cli._content_key(*p) for p in parts]
    cli._write_trust_file(tmp_path / "nostr.toml", toml_map)
    assert got["toml"] == (tmp_path / "nostr.toml").read_text()
    python_condition = Condition.from_payload(condition)
    assert got["handoff"] == python_condition.handoff().render(provenance)
    moved = python_condition.after(Claim.from_payload(claim), Decision.from_payload(decision),
                                   "56" * 32)
    assert got["after"] == moved.to_payload()
    assert got["token"] == {"code": "bearer-code", "member": "roland", "relay": relay.url,
                            "campaign": "camp", "operators": [operator.pubkey],
                            "campaign_key": key}
    assert got["topic_token"] == {
        "code": "relay-code", "member": "roland", "group": "retry", "keyring": "retry",
        "campaign_key": None, "extras": {"topic": "retry", "group_code": "nip29-code",
                                         "epochs": {"1": epoch_key}, "current": 1,
                                         "owner": operator.pubkey}}
    assert got["constants"] == {
        "MAX_EVENT_BYTES": MAX_EVENT_BYTES, "PAGE_LIMIT": relay_mod.PAGE_LIMIT,
        "LIVE_LIMIT": relay_mod.LIVE_LIMIT, "DEFAULT_WAIT_S": event_mod.DEFAULT_WAIT_S,
        "AUTH_TTL_S": blossom.AUTH_TTL_S, "COMPACTION_MAX_ITEMS": backend.COMPACTION_MAX_ITEMS,
        "COMPACTION_MAX_AGE_HOURS": backend.COMPACTION_MAX_AGE_HOURS,
        "EXTENDED_PREFIX_THRESHOLD": nip44.EXTENDED_PREFIX_THRESHOLD,
        "RECONNECT_FIRST_S": spool.RECONNECT_FIRST_SECONDS,
        "RECONNECT_MAX_S": spool.RECONNECT_MAX_SECONDS}
    for kind in Kind:
        assert got["kinds"][kind.name] == int(kind), kind
    assert (got["kinds"]["AUTH"], got["kinds"]["BLOSSOM_AUTH"], got["kinds"]["INVITE_CLAIM"],
            got["kinds"]["KEYRING"], got["kinds"]["GIFT_WRAP"]) == (
        AUTH_KIND, BLOSSOM_AUTH_KIND, relay_mod.INVITE_CLAIM_KIND, int(Kind.EPOCH_KEYS),
        giftwrap.GIFT_WRAP_KIND)


# ============================================================== bridge: the door
def test_the_bridge_listens_on_loopback_only_and_turns_away_foreign_requests(workstation):
    """Every API call needs a browser session of this run (its cookie and its token) and
    this console's Host; a write needs JSON and, when it names one, this console's
    Origin. A non-loopback bind is refused."""
    with pytest.raises(ui.Refused, match="not a loopback address"):
        ui.ConsoleServer(workstation.console, host="0.0.0.0", port=0)
    nobody = call(workstation, "GET", "/api/state", token=None, want=403)
    assert nobody["type"] == "NotSignedIn" and "not signed in" in nobody["error"]
    guessed = call(workstation, "GET", "/api/state", token="guess", want=403)
    assert guessed["type"] == "NotSignedIn" and "missing or wrong" in guessed["error"]
    rebound = call(workstation, "GET", "/api/state", host="evil.example:80", want=403)
    assert "is not this console" in rebound["error"]
    page = call(workstation, "GET", "/", token=None, host="evil.example", want=403)
    assert "Host" in page["error"]
    crossed = call(workstation, "POST", "/api/sign", {"event": {}},
                   headers={"Origin": "https://evil.example"}, want=403)
    assert "Origin" in crossed["error"]
    sited = call(workstation, "POST", "/api/sign", {"event": {}},
                 headers={"Sec-Fetch-Site": "cross-site"}, want=403)
    assert "cross-site" in sited["error"]
    form = call(workstation, "POST", "/api/sign", raw=b"event=1",
                headers={"Content-Type": "application/x-www-form-urlencoded"}, want=400)
    assert "send JSON" in form["error"]
    padded = b"{" + b" " * (ui.MAX_REQUEST_BYTES + 1) + b"}"
    big = call(workstation, "POST", "/api/post", raw=padded,
               headers={"Content-Type": "application/json"}, want=400)
    assert "at most" in big["error"]
    state = call(workstation, "GET", "/api/state")
    assert state["identity"]["pubkey"] == workstation.pubkey and "nsec" not in json.dumps(state)
    assert state["trust"]["campaign_key"] == workstation.campaign_key
    assert state["role"] == "operator" and state["capabilities"] == {
        "nip44": True, "invite": False, "join": False, "pair": False}


def _api_routes() -> list[tuple[str, str]]:
    """Every route of the console's own API, by method: the handler's table and the ones
    it matches by pattern."""
    blob = "ab" * 32
    reads = ["/api/state", "/api/rooms", "/api/rooms/stream", "/api/vault", "/api/relay-info",
             "/api/topics", "/api/invites", "/api/pair", f"/api/blob/{blob}",
             f"/api/topics/retry/blob/{blob}",
             *(f"/api/rooms/bus/{read}" for read in ("messages", "board", "members"))]
    writes = [*ui._Handler._POSTS, "/api/blob", "/api/topics/retry/blob",
              "/api/topics/retry/invite", "/api/rooms/bus/post", "/api/rooms/bus/ack"]
    return [*(("GET", path) for path in reads), *(("POST", path) for path in writes)]


def test_the_console_answers_a_signed_in_browser_and_nobody_else(workstation):
    """Loopback is every process and container on the machine, and any of them writes the
    Host it likes. So the page is the same bytes for whoever asks and carries no token,
    and no route of the API answers without a browser session of this run: its cookie
    and its token, both. The cookie alone (what another port of this host is sent, and
    what a forged request would ride) opens nothing; the token alone (what a script could
    read) opens nothing; one session's token does not open another. A session is made by
    spending a one-time code, from this console's own page only, and a code is spent by
    its first use. The cookie no script can read and no other site's request carries. A
    new run knows no session, and no code, of the run before it. The MCP routes keep
    their own lock: OAuth's consent asks for the home's bearer, not for a caller's Host."""
    ws = workstation
    port = urlsplit(ws.url).port
    name, _, value = ws.cookie.partition("=")
    assert name == f"{ui.SESSION_COOKIE}_{port}", "one jar serves every port of a host"
    bearer = (ws.home / "mcp.token").read_text().strip()

    signed, _ = call(ws, "GET", "/")
    for host in (None, f"localhost:{port}"):
        page, response = call(ws, "GET", "/", token=None, host=host)
        assert page == signed and response.getheader("Set-Cookie") is None
    text = signed.decode()
    for secret in (ws.token, value, bearer, ws.campaign_key):
        assert secret not in text
    assert ui.CONSOLE_MARK in text and "nm-bridge" not in text

    stranger = f"{name}={'A' * len(value)}"
    for method, path in _api_routes():
        for carried in ({"token": None}, {"token": None, "cookie": ws.cookie},
                        {"cookie": None}, {"cookie": stranger}, {"token": "guess"}):
            refused = call(ws, method, path, {} if method == "POST" else None, want=403,
                           **carried)
            assert refused["type"] == "NotSignedIn", (method, path, carried, refused)
            assert bearer not in json.dumps(refused)

    link = urlsplit(ws.server.sign_in_url())
    assert f"{link.scheme}://{link.netloc}{link.path}" == ws.url + "/" and not link.query
    code = link.fragment.partition("=")[2]
    # refused before the code is read, so none of these spends it
    for headers, said in (({"Host": "evil.example:80"}, "is not this console"),
                          ({"Origin": "https://evil.example"}, "Origin"),
                          ({"Origin": f"http://127.0.0.1:{port + 1}"}, "Origin"),
                          ({"Sec-Fetch-Site": "cross-site"}, "cross-site"),
                          ({"Sec-Fetch-Site": "same-site"}, "cross-site"),
                          ({"Content-Type": "application/x-www-form-urlencoded"}, "send JSON")):
        status, got, response = _spend(ws.url, code, headers=headers)
        assert status in (400, 403) and said in got["error"], (headers, got)
        assert response.getheader("Set-Cookie") is None
    for wrong, status in (("not-a-code", 403), (ws.token, 403), ("", 400), (None, 400), (7, 400)):
        assert _spend(ws.url, wrong)[0] == status, wrong
    assert call(ws, "GET", ui.SESSION_PATH, want=405)["error"]

    status, got, response = _spend(ws.url, code)
    assert status == 200 and set(got) == {"token", "header"} and got["header"] == ui.TOKEN_HEADER
    made, *attributes = [part.strip() for part in response.getheader("Set-Cookie").split(";")]
    assert made.partition("=")[0] == name
    assert sorted(attributes) == ["HttpOnly", "Path=/", "SameSite=Strict"]
    second = SimpleNamespace(url=ws.url, token=got["token"], cookie=made)
    assert call(second, "GET", "/api/state")["identity"]["pubkey"] == ws.pubkey
    status, spent, response = _spend(ws.url, code)
    assert (status, spent["type"]) == (403, "NotSignedIn") and "already used" in spent["error"]
    assert response.getheader("Set-Cookie") is None
    for session, other in ((ws, second), (second, ws)):
        assert call(session, "GET", "/api/state", token=other.token, want=403)["type"] == (
            "NotSignedIn")
        assert call(session, "GET", "/api/state")["seat"] == "default"

    unspent = urlsplit(ws.server.sign_in_url()).fragment.partition("=")[2]
    restarted = ui.Console(base=ws.home, timeout_s=WAIT, quiet=True)
    with ui.ConsoleServer(restarted, port=0) as server:
        there = urlsplit(server.url).port
        old = SimpleNamespace(url=server.url, token=ws.token,
                              cookie=f"{ui.SESSION_COOKIE}_{there}={value}")
        assert call(old, "GET", "/api/state", want=403)["type"] == "NotSignedIn"
        assert _spend(server.url, unspent)[0] == 403, "a code is its own run's"

        # OAuth through the console: anyone registers (it keeps nothing), and the consent
        # card then asks who runs this home. Nothing is approved without that proof.
        parts = urlsplit(server.url)

        def oauth(method, path, body=None, kind="application/json", **headers):
            conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
            try:
                conn.request(method, path, body=body, headers={"Content-Type": kind, **headers})
                response = conn.getresponse()
                return response.status, response.read().decode(), response
            finally:
                conn.close()

        back = "http://127.0.0.1:9/callback"
        status, raw, _ = oauth("POST", "/oauth/register", json.dumps(
            {"client_name": "a local process", "redirect_uris": [back]}))
        assert status == 201, raw
        asked = {"client_id": json.loads(raw)["client_id"], "redirect_uri": back,
                 "response_type": "code", "state": "s", "code_challenge": "c" * 43,
                 "code_challenge_method": "S256"}
        status, card, _ = oauth("GET", "/oauth/authorize?" + urlencode(asked))
        assert status == 200 and 'name="owner_token"' in card and 'name="decision"' not in card
        shown = lambda page: re.search(r'name="csrf" value="([^"]+)"', page).group(1)  # noqa: E731
        form = "application/x-www-form-urlencoded"
        for answer in ({**asked, "csrf": shown(card), "decision": "approve"},
                       {**asked, "csrf": shown(card), "step": "owner", "owner_token": ws.token}):
            status, _, response = oauth("POST", "/oauth/authorize", urlencode(answer), form)
            assert status == 403 and response.getheader("Location") is None
        # whoever holds the home's bearer runs this home, and approves in the card it opens
        status, card, _ = oauth("POST", "/oauth/authorize", urlencode(
            {**asked, "csrf": shown(card), "step": "owner", "owner_token": bearer}), form)
        assert status == 200 and 'name="decision"' in card
        status, _, response = oauth("POST", "/oauth/authorize", urlencode(
            {**asked, "csrf": shown(card), "decision": "approve", "persona": "default"}), form)
        assert status == 302 and response.getheader("Location").startswith(back + "?code=")
        # and the routes themselves take that bearer, never a browser session's token
        ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        fresh = _sign_in(server)
        for said, status in (({}, 401), ({"Authorization": f"Bearer {fresh['token']}"}, 401),
                             ({"Authorization": f"Bearer {bearer}"}, 200)):
            assert oauth("POST", "/mcp", ping, Accept="application/json, text/event-stream",
                         **said)[0] == status, said


def test_the_bearer_url_leaves_the_console_only_when_it_was_started_to_pair(workstation):
    """`/api/pair` answers the URL that carries this home's MCP bearer, which acts as any
    persona of the home. A console started without --allow-pair refuses it to its own
    signed-in page, says how to turn it on, and `/api/state` says it is off. Started
    with it, the route answers a signed-in session and still nobody else."""
    ws = workstation
    bearer = (ws.home / "mcp.token").read_text().strip()
    off = call(ws, "GET", "/api/pair", want=403)
    assert off["type"] == "Refused" and "--allow-pair" in off["error"]
    assert ui.ALLOW_PAIR_ENV in off["error"] and bearer not in json.dumps(off)
    assert call(ws, "GET", "/api/pair", token=None, want=403)["type"] == "NotSignedIn"
    assert call(ws, "GET", "/api/state")["capabilities"]["pair"] is False

    pairing = ui.Console(base=ws.home, timeout_s=WAIT, quiet=True, allow_pair=True)
    with ui.ConsoleServer(pairing, port=0) as server:
        on = SimpleNamespace(url=server.url, **_sign_in(server))
        for carried in ({"token": None}, {"token": None, "cookie": on.cookie},
                        {"cookie": None}, {"token": ws.token}):
            refused = call(on, "GET", "/api/pair", want=403, **carried)
            assert refused["type"] == "NotSignedIn" and bearer not in json.dumps(refused)
        pair = call(on, "GET", "/api/pair")
        assert pair["magic_mcp_url"] == f"{server.url}/mcp/s/{bearer}"
        assert pair["mcp_url"] == server.url + "/mcp"
        assert call(on, "GET", "/api/state")["capabilities"]["pair"] is True
    # the flag is the ui command's own, registered where the CLI builds its parser
    parser = cli.build_parser()
    assert parser.parse_args(["ui"]).allow_pair is False
    assert parser.parse_args(["ui", "--allow-pair"]).allow_pair is True


def test_the_bridge_signs_inside_the_signer_policy_and_opens_nip44(workstation, relay):
    """/api/sign is SignerServer's policy: allowed kinds for this key's role, NIP-42 for
    the pinned relay only, Blossom for the campaign's server only. /api/nip44 is the
    NIP-07 pair on the 0600 key."""
    stamp = int(time.time())
    ok = call(workstation, "POST", "/api/sign", {"event": {
        "created_at": stamp, "kind": 22242, "tags": [["relay", relay.url], ["challenge", "c"]],
        "content": ""}})["event"]
    assert verify_event(ok).pubkey == workstation.pubkey
    wrong = call(workstation, "POST", "/api/sign", {"event": {
        "created_at": stamp, "kind": 22242, "tags": [["relay", "wss://elsewhere.example"]],
        "content": ""}}, want=403)
    assert "authenticates to" in wrong["error"]
    blob = call(workstation, "POST", "/api/sign", {"event": {
        "created_at": stamp, "kind": 24242, "tags": [["t", "delete"], ["server",
                                                                     urlsplit(relay.url).netloc]],
        "content": ""}}, want=403)
    assert "blob verbs" in blob["error"]
    outside = call(workstation, "POST", "/api/sign", {"event": {
        "created_at": stamp, "kind": 1, "tags": [], "content": "a public note"}}, want=403)
    assert "allow list" in outside["error"]
    for kind in (9007, 1059, 13, 4410, int(Kind.DIRECTIVE), int(Kind.SEAL)):    # operator role
        signed = call(workstation, "POST", "/api/sign", {"event": {
            "created_at": stamp, "kind": kind, "tags": [], "content": ""}})["event"]
        assert signed["kind"] == kind
    peer = _pub(FRIEND_SK)
    sealed = call(workstation, "POST", "/api/nip44", {"op": "encrypt", "peer": _npub(peer),
                                                      "plaintext": "for you"})["result"]
    conv = nip44.conversation_key(FRIEND_SK, bytes.fromhex(workstation.pubkey))
    assert nip44.decrypt(sealed, conv) == "for you"
    back = nip44.encrypt("and back", conv)
    assert call(workstation, "POST", "/api/nip44", {"op": "decrypt", "peer": peer,
                                                    "payload": back})["result"] == "and back"
    assert "invalid MAC" in call(workstation, "POST", "/api/nip44", {
        "op": "decrypt", "peer": _pub(STRANGER_SK), "payload": back}, want=400)["error"]


def test_bridge_post_ack_and_blobs_keep_the_cli_semantics(workstation, relay):
    """/api/post and /api/ack are the backend's verbs: the CLI's content key (so posting
    twice says it once), the first settlement stands, an inbox pointer is settled only
    with where the work went. Blobs go up and come back through the bridge, digest-checked."""
    first = call(workstation, "POST", "/api/post", {"topic": "bus", "body": "Taking retry.py",
                                                    "kind": "handoff", "refs": ["issue:42"]})
    again = call(workstation, "POST", "/api/post", {"topic": "bus", "body": "Taking retry.py",
                                                    "kind": "handoff", "refs": ["issue:42"]})
    assert first["accepted"] and not first["duplicate"] and first["epoch"] == 1
    assert again["duplicate"] and again["id"] == first["id"]
    assert first["bytes_used"] < MAX_EVENT_BYTES and first["bytes_used_pct"] > 0
    stored = next(e for e in relay.stored() if e.id == first["id"])
    assert stored.values("epoch") == ["1"] and "Taking" not in stored.content
    todo = call(workstation, "POST", "/api/post", {"topic": "inbox", "body": "Look at wave-7",
                                                   "target": "webapp", "doc": "wave-7"})
    assert "handled inbox pointer needs result_ref" in call(
        workstation, "POST", "/api/ack", {"topic": "inbox", "msg_id": todo["id"]},
        want=400)["error"]
    settled = call(workstation, "POST", "/api/ack", {"topic": "inbox", "msg_id": todo["id"],
                                                     "result_ref": "webapp#44"})
    assert settled["acked"][0]["disposition"] == "handled"
    with _session(workstation) as session:
        triage = NostrRelayChannelBackend(session).triage()
        assert triage["unhandled"] == [], "the CLI sees the pointer settled"
        history = [m.body for m in NostrRelayChannelBackend(session).history("bus")]
        assert history == ["Taking retry.py"]
    data = b'{"completed_units": ["s1"]}'
    put = call(workstation, "POST", "/api/blob", raw=data,
               headers={"Content-Type": "application/json"})
    assert put["sha256"] == hashlib.sha256(data).hexdigest()
    body, response = call(workstation, "GET", f"/api/blob/{put['sha256']}")
    assert body == data and response.getheader("X-Digest-Verified") == "sha256"
    relay.blossom.blobs[put["sha256"]] = b"swapped"
    assert "hashing to" in call(workstation, "GET", f"/api/blob/{put['sha256']}",
                                want=502)["error"]


# ===================================================== topics, epochs, history
def _topic_trust(ws, topic: str, epoch: int) -> Trust:
    with _session(ws) as session:
        desk = ui.TopicDesk(session, ws.secret)
        scoped, _ = desk.scope_trust(desk.state(topic), epoch)
    return scoped


@needs_node
def test_python_epoch_history_reaches_the_browser_through_a_gift_wrapped_key_ring(
        node, workstation, relay):
    """The operator writes epoch-1 history through the bridge (a finding, an inbox
    pointer, a condition and a claim, and one record the unchanged CLI wrote with no epoch
    tag at all), then grants a friend Full History. The friend, in the page's engine with a
    fresh key, redeems an invite, opens the kind 1059 key ring and replays all of it, every
    signature verified, every record decrypted with epoch 1."""
    friend = _pub(FRIEND_SK)
    created = call(workstation, "POST", "/api/topic/create", {"topic": "retry",
                                                              "name": "Retry idempotency"})
    assert created["epoch"] == 1
    finding = call(workstation, "POST", "/api/post", {
        "group": "retry", "topic": "bus", "body": "epoch-1 finding: the retry duplicates",
        "kind": "finding"})
    assert (finding["epoch"], finding["group"]) == (1, "retry")
    call(workstation, "POST", "/api/post", {"group": "retry", "topic": "inbox",
                                            "body": "Look at wave-7", "target": "webapp"})
    scoped = _topic_trust(workstation, "retry", 1)
    with CampaignSession(scoped, LocalSigner(workstation.secret), timeout_s=WAIT) as plain:
        orig_tags = scoped.tags
        object.__setattr__(scoped, "tags",
                           lambda topic=None: [t for t in orig_tags(topic) if t[0] != "epoch"])
        NostrRelayChannelBackend(plain).post("bus", Message(body="written by the old CLI"),
                                             key="old-cli")      # no epoch tag at all
        object.__setattr__(scoped, "tags", orig_tags)
        condition = Condition(condition="ac-3", rev=1, state="open",
                              goal="Make retries idempotent.",
                              statement="A retry after a lost OK creates nothing new.",
                              next_action="Reproduce it on main.")
        plain.open_condition(condition)
        plain.claim(Claim(condition="ac-3", condition_rev=1, effect="closes",
                          candidate_digest="12" * 32, evidence_refs=("ci:run/7",)))
    untagged = [e for e in relay.stored() if e.kind == 8891 and not e.values("epoch")]
    assert len(untagged) == 1
    # Pair Coding Agent: the topic's declaration and this persona's own keyring let the
    # unchanged CLI read the topic, with the command prefix the bridge names
    exported = call(workstation, "POST", "/api/topic/export", {"topic": "retry"})
    path, ring = Path(exported["trust_file"]), Path(exported["keyring"])
    assert (exported["epoch"], exported["epochs"]) == (1, [1])
    assert path == workstation.home / "topics/retry.toml"
    assert ring == workstation.home / "keyrings/default/retry.json"
    assert oct(path.stat().st_mode & 0o777) == oct(ring.stat().st_mode & 0o777) == "0o600"
    declared = Trust.load(path)
    assert (declared.group, declared.keyring, declared.campaign_key) == ("retry", "retry", None)
    assert json.loads(ring.read_text())["epochs"] == {"1": scoped.campaign_key}
    assert exported["cli"] == shlex.join(["nostr-mailbox", "--home", str(workstation.home),
                                          "--topic", "retry"])
    agent = subprocess.run(
        [sys.executable, "-m", "nostr_mailbox", *shlex.split(exported["cli"])[1:], "read",
         "bus"], capture_output=True, text=True, env=_cli_env(), check=False)
    assert agent.returncode == 0, agent.stderr
    assert {m["body"] for m in json.loads(agent.stdout)["messages"]} == {
        "epoch-1 finding: the retry duplicates", "written by the old CLI"}
    grant = call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": _npub(friend), "mode": "full_history"})
    assert grant["epochs"] == [1] and len(grant["wraps"]) == 1
    wrap = next(e for e in relay.stored() if e.id == grant["wraps"][0])
    assert wrap.kind == 1059 and wrap.values("p") == [friend]
    assert scoped.campaign_key not in wrap.content and "retry" not in wrap.content

    code = relay.create_invite()
    got = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": workstation.trust,
                "timeout_s": WAIT, "join": code, "topics": ["retry"]})
    assert got["joined"] == "info: welcome" and friend in relay.members
    assert got["keyrings"] == [{"topic": "retry", "epochs": [1], "granter": workstation.pubkey,
                                "mode": "full_history", "wrap": grant["wraps"][0]}]
    seen = got["scopes"]["retry"]
    assert seen["epochs"] == [1] and seen["members"] == sorted([workstation.pubkey, friend])
    bus = {m["body"]: m["epoch"] for m in seen["topics"]["bus"]["messages"]}
    assert bus == {"epoch-1 finding: the retry duplicates": 1, "written by the old CLI": 1}
    assert seen["triage"] == {"webapp": {"count": 1, "compaction_due": False}}
    assert seen["conditions"][0]["condition"] == "ac-3"
    assert seen["conditions"][0]["handoff"] == condition.handoff().render()
    assert [(c["condition"], c["epoch"]) for c in seen["claims"]] == [("ac-3", 1)]
    assert seen["rejected"] == [] and seen["quarantine"] == []


@needs_node
def test_forward_only_and_revoke_rotate_the_epoch_and_the_gate_holds_late_writes(
        node, workstation, relay):
    """Forward-Only rotates the topic to epoch 2 and hands the newcomer epoch 2 alone:
    epoch-1 history stays sealed to them. The full-history friend follows the rotation.
    A revoke (9001) rotates to epoch 3 without the friend; a message the friend writes
    with the old key after that is held at the human gate, and the operator's page
    (signing through the bridge, its key never leaving the 0600 file) releases it."""
    friend, newcomer = _pub(FRIEND_SK), _pub(NEWCOMER_SK)
    for pk in (friend, newcomer):
        relay.add_member(pk)
    call(workstation, "POST", "/api/topic/create", {"topic": "retry"})
    call(workstation, "POST", "/api/post", {"group": "retry", "topic": "bus",
                                            "body": "before the newcomer"})
    call(workstation, "POST", "/api/topic/grant", {"topic": "retry", "member": friend,
                                                   "mode": "full_history"})
    rotated = call(workstation, "POST", "/api/topic/grant", {"topic": "retry", "member": newcomer,
                                                             "mode": "forward_only"})
    assert rotated["epoch"] == 2 and set(rotated["recipients"]) == {
        _npub(workstation.pubkey), _npub(friend), _npub(newcomer)}
    after = call(workstation, "POST", "/api/post", {"group": "retry", "topic": "bus",
                                                    "body": "after the newcomer"})
    assert after["epoch"] == 2

    late = node({"scenario": "session", "secret": NEWCOMER_SK.hex(), "trust": workstation.trust,
                 "timeout_s": WAIT, "topics": ["retry"]})["scopes"]["retry"]
    assert late["epochs"] == [2]
    assert [m["body"] for m in late["topics"]["bus"]["messages"]] == ["after the newcomer"]
    assert [r["code"] for r in late["rejected"]] == ["epoch"], "epoch 1 stays sealed to them"
    assert "epoch 1 key is not held" in late["rejected"][0]["reason"]

    mine = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": workstation.trust,
                 "timeout_s": WAIT, "topics": ["retry"],
                 "ops": [{"op": "post", "scope": "retry", "topic": "bus",
                          "body": "friend, in epoch 2"},
                         {"op": "ack", "scope": "retry", "topic": "bus", "seat": "friend",
                          "msg": after["id"], "disposition": "handled",
                          "result_ref": "webapp#41"}]})
    assert [op.get("error") for op in mine["ops"]] == [None, None]
    assert mine["ops"][0]["ok"]["epoch"] == 2
    seen = mine["scopes"]["retry"]
    assert seen["epochs"] == [1, 2]
    assert sorted((m["body"], m["epoch"]) for m in seen["topics"]["bus"]["messages"]) == [
        ("after the newcomer", 2), ("before the newcomer", 1), ("friend, in epoch 2", 2)]
    with _session(workstation, trust=_topic_trust(workstation, "retry", 2)) as session:
        session.enter(session.trust, 2)
        bodies = [m.body for m in NostrRelayChannelBackend(session).history("bus")]
        assert sorted(bodies) == ["after the newcomer", "friend, in epoch 2"], \
            "Python reads what the page wrote in epoch 2"
        acks = session.records(Kind.ACK, "ack", lambda e, p: p, topic="bus")
        assert [(p["seat"], p["msg_id"], p["result_ref"]) for _, p in acks] == [
            ("friend", after["id"], "webapp#41")]

    _next_second()
    revoked = call(workstation, "POST", "/api/topic/revoke", {"topic": "retry", "member": friend})
    assert revoked["epoch"] == 3 and _npub(friend) not in revoked["recipients"]
    _next_second()
    call(workstation, "POST", "/api/post", {"group": "retry", "topic": "bus",
                                            "body": "epoch 3, without the friend"})
    _next_second()
    # Even if a relay did not enforce NIP-29 private/restricted after 9001, the client's
    # second gate holds: the removed reader cannot decrypt epoch 3, and their write with the
    # old epoch-2 key is quarantined until the operator approves it.
    if "retry" in relay.groups:
        relay.groups["retry"].private = relay.groups["retry"].restricted = False
    gone = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": workstation.trust,
                 "timeout_s": WAIT, "topics": ["retry"],
                 "ops": [{"op": "post_in_epoch", "scope": "retry", "topic": "bus", "epoch": 2,
                          "body": "still here, with the old key"}]})
    seen = gone["scopes"]["retry"]
    assert seen["epochs"] == [1, 2] and friend not in seen["members"]
    assert any("epoch 3 key is not held" in r["reason"] for r in seen["rejected"])
    bridge = _bridge(workstation)
    operator = node({"scenario": "session", "bridge": bridge, "trust": workstation.trust,
                     "timeout_s": WAIT, "topics": ["retry"]})
    assert operator["me"] == workstation.pubkey
    held = operator["scopes"]["retry"]["quarantine"]
    assert [(q["body"], q["why"], q["ruling"]) for q in held] == [
        ("still here, with the old key", "written after this key was revoked", None)]
    released = node({"scenario": "session", "bridge": bridge, "trust": workstation.trust,
                     "timeout_s": WAIT, "topics": ["retry"],
                     "ops": [{"op": "gate", "scope": "retry", "topic": "bus",
                              "msg": held[0]["id"], "approve": True}]})
    assert released["ops"][0].get("error") is None
    view = released["scopes"]["retry"]
    assert view["quarantine"] == []
    released_flags = {m["body"]: m["released"] for m in view["topics"]["bus"]["messages"]}
    assert released_flags["still here, with the old key"] is True
    assert released_flags["epoch 3, without the friend"] is False
    gate = [a for a in view["topics"]["bus"]["acks"] if a["seat"] == "human-gate"]
    assert gate == [{"msg_id": held[0]["id"], "seat": "human-gate", "disposition": "handled",
                     "author": workstation.pubkey, "result_ref": None, "epoch": 2}], \
        "the ruling is written in the epoch of the message it rules on"


@needs_node
def test_a_topic_made_in_the_browser_is_read_and_answered_by_python(node, workstation, relay):
    """The page creates a topic (9007 + a key ring wrapped to itself), posts, and grants
    the operator full history. Python opens the page's gift wrap, reads the page's
    message, and answers; the page reads the answer."""
    relay.add_member(_pub(FRIEND_SK))
    made = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": workstation.trust,
                 "timeout_s": WAIT, "topics": ["js-topic"],
                 "ops": [{"op": "create", "topic": "js-topic", "name": "Made in the page"},
                         {"op": "post", "scope": "js-topic", "topic": "bus",
                          "body": "hello from the page", "kind": "question"},
                         {"op": "grant", "scope": "js-topic", "member": workstation.pubkey,
                          "mode": "full_history"},
                         {"op": "create", "topic": "js-topic"}]})
    assert [op.get("error") for op in made["ops"][:3]] == [None, None, None]
    assert "already exists" in made["ops"][3]["error"]
    topics = call(workstation, "GET", "/api/topics")["topics"]
    assert [(t["topic"], t["name"], t["epochs"], t["creator"]) for t in topics] == [
        ("js-topic", "Made in the page", [1], _npub(_pub(FRIEND_SK)))]
    with _session(workstation) as session:
        desk = ui.TopicDesk(session, workstation.secret)
        state = desk.state("js-topic")
        assert not [k for k in state.epochs.values() if k in json.dumps(topics)], \
            "/api/topics never hands an epoch key to the page"
        session.enter(*desk.scope_trust(state))
        channel = NostrRelayChannelBackend(session)
        question = next(iter(channel.history("bus")))
        assert (question.body, question.kind) == ("hello from the page", "question")
        channel.post("bus", Message(body="answered by Python", kind="answer",
                                    reply_to=question.id), key="answer-1")
    read = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": workstation.trust,
                 "timeout_s": WAIT, "topics": ["js-topic"]})
    bus = read["scopes"]["js-topic"]["topics"]["bus"]["messages"]
    assert {(m["body"], m["author"]) for m in bus} == {
        ("hello from the page", _pub(FRIEND_SK)), ("answered by Python", workstation.pubkey)}


def _origin_env(harness: str, machine: str, session: str) -> dict:
    return {origin.HARNESS_ENV: harness, origin.MACHINE_ENV: machine, origin.SESSION_ENV: session}


@needs_node
def test_a_key_only_sign_in_opens_the_keepers_backup_and_reads_v04_traffic(
        node, workstation, relay):
    """`crosswire topic create` backs its key ring up to its own key: a kind 1059 gift
    wrap whose rumor carries the keeper's registry. The page, signed in with that key, the
    relay and the campaign only (the nsec and NIP-07 sign-in: no invite, no operator keys,
    no campaign key), unwraps the backup and reads the topic's v0.2, v0.3 and v0.4 traffic
    as the CLI wrote it: `to`, `urgency`, `meta`, and the urgency each one implies. A field
    from a newer client keeps its message and is named; a `meta` the v0.4 contract
    refuses is refused here too. A v0.4 post from the page reads back in Python, under
    the key `cli.message_key` derives."""
    prefix = shlex.join(["nostr-mailbox", "--home", str(workstation.home)])
    assert _cli(prefix, "topic", "create", "retry")["epoch"] == 1
    me, codex = workstation.pubkey, _origin_env("codex", "rig-7", "codex-thread-1")
    claude = _origin_env("claude-code", "mbp-1", "sess-claude-1")
    post = lambda env, *argv: _cli(prefix, "--topic", "retry", "post", "bus", *argv, env=env)["id"]  # noqa: E731
    plain = post({}, "a v0.2 post", "--no-meta")
    alert = post(codex, "disk is full on rig-7", "--kind", "alert")
    blocker = post(claude, "stop the deploy", "--to", "bob", "--to", "@codex", "--urgency",
                   "blocker", "--subject", "deploy")
    note = post(claude, "for the record", "--kind", "note", "--to", "bob")
    reply = post(codex, "on it", "--reply-to", alert[:8])
    scoped = _topic_trust(workstation, "retry", 1)
    with CampaignSession(scoped, LocalSigner(workstation.secret), timeout_s=WAIT) as session:
        channel = NostrRelayChannelBackend(session)

        def raw(key: str, **extra) -> str:
            body = {"body": f"raw {key}", "kind": "message", "subject": "", "refs": [],
                    "reply_to": None, "key": key, **extra}
            return session.publish(Kind.MESSAGE, "message", body, topic="bus",
                                   tags=[["i", channel._key_tag("bus", key)]]).id

        newer = raw("newer", thread="t-1", meta={"harness": "codex"})
        refused = raw("refused", meta={"host": "rig-7"})

    page_meta = {"harness": "web-ui", "session_id": "web-0123456789abcdef"}
    got = node({"scenario": "session", "secret": workstation.secret.hex(), "discover": True,
                "trust": {"schema": "cf.transport/1", "relay": relay.url, "campaign": "camp"},
                "timeout_s": WAIT, "topics": ["retry"],
                "ops": [{"op": "post", "scope": "retry", "topic": "bus", "body": "page says hi",
                         "kind": "question", "to": ["@codex", " bob "], "urgency": "blocker",
                         "meta": page_meta},
                        {"op": "post", "scope": "retry", "topic": "bus", "body": "x",
                         "meta": {"host": "browser"}},
                        {"op": "post", "scope": "retry", "topic": "bus", "body": "x",
                         "urgency": "urgent"}]})
    assert [k for k in got["keyrings"] if k["topic"] == "retry"] == [
        {"topic": "retry", "epochs": [1], "granter": me, "mode": "create",
         "wrap": next(e.id for e in relay.stored() if e.kind == 1059 and e.values("p") == [me])}]
    assert got["wraps_rejected"] == []
    assert "meta keys" in got["ops"][1]["error"] and "urgency" in got["ops"][2]["error"]
    seen = got["scopes"]["retry"]
    assert [r["id"] for r in seen["rejected"]] == [refused]
    assert "meta keys" in seen["rejected"][0]["reason"]
    rows = {m["id"]: m for m in seen["topics"]["bus"]["messages"]}
    shape = {i: (m["to"], m["urgency"], m["effective_urgency"], m["meta"], m["unknown"])
             for i, m in rows.items()}
    assert shape[plain] == ([], None, "fyi", {}, [])
    assert shape[alert] == ([], None, "action", {"agent": origin.codename("codex-thread-1"),
                                                 "harness": "codex", "machine": "rig-7",
                                                 "session_id": "codex-thread-1"}, [])
    assert shape[blocker] == (["bob", "codex"], "blocker", "blocker",
                              {"agent": origin.codename("sess-claude-1"),
                               "harness": "claude-code", "machine": "mbp-1",
                               "session_id": "sess-claude-1"}, [])
    assert shape[note][:3] == (["bob"], None, "fyi")
    assert rows[reply]["reply_to"] == alert and shape[reply][2] == "action"
    assert shape[newer] == ([], None, "fyi", {"harness": "codex"}, ["thread"])
    sent = got["ops"][0]["ok"]["id"]
    assert shape[sent] == (["codex", "bob"], "blocker", "blocker", page_meta, [])

    with _session(workstation) as session:
        desk = ui.TopicDesk(session, workstation.secret)
        session.enter(*desk.scope_trust(desk.state("retry")))
        read = {m.id: m for m in NostrRelayChannelBackend(session).history("bus")}
    mine = read[sent]
    assert (mine.to, mine.urgency, mine.meta, mine.effective_urgency) == (
        ("codex", "bob"), "blocker", page_meta, "blocker")
    assert mine.key == cli.message_key("bus", mine)
    assert read[note].effective_urgency == "fyi" and read[alert].effective_urgency == "action"


@needs_node
def test_join_requests_are_approved_with_a_history_choice_or_declined(node, workstation, relay):
    """A member who only holds the topic link asks with kind 9021; the admin sees the
    pending request in the page and approves Forward-Only, or declines (9005) and the
    request leaves the list. A key ring from a key that is not the topic's admin is
    never used."""
    friend, stranger = _pub(FRIEND_SK), _pub(STRANGER_SK)
    for pk in (friend, stranger):
        relay.add_member(pk)
    call(workstation, "POST", "/api/topic/create", {"topic": "ops"})
    for secret, why in ((FRIEND_SK, "reviewing the fix"), (STRANGER_SK, "curious")):
        asked = node({"scenario": "session", "secret": secret.hex(), "trust": workstation.trust,
                      "timeout_s": WAIT, "topics": ["ops"],
                      "ops": [{"op": "request", "topic": "ops", "reason": why}]})
        assert asked["scopes"]["ops"]["nokey"] is True
    bridge = _bridge(workstation)
    pending = node({"scenario": "session", "bridge": bridge, "trust": workstation.trust,
                    "timeout_s": WAIT, "topics": ["ops"]})["scopes"]["ops"]["requests"]
    assert {(r["pubkey"], r["reason"]) for r in pending} == {(friend, "reviewing the fix"),
                                                             (stranger, "curious")}
    declined = next(r["id"] for r in pending if r["pubkey"] == stranger)
    ruled = node({"scenario": "session", "bridge": bridge, "trust": workstation.trust,
                  "timeout_s": WAIT, "topics": ["ops"],
                  "ops": [{"op": "grant", "scope": "ops", "member": friend,
                           "mode": "forward_only"},
                          {"op": "decline", "scope": "ops", "request": declined}]})
    assert [op.get("error") for op in ruled["ops"]] == [None, None]
    assert ruled["ops"][0]["ok"]["epoch"] == 2
    assert ruled["scopes"]["ops"]["requests"] == [], "approved and declined both leave the list"
    # a key ring sent by a member who is not the topic's admin opens, and is not used
    trust = Trust.load(workstation.home / "nostr.toml")
    with ui.TopicSession(trust, LocalSigner(STRANGER_SK), timeout_s=WAIT) as rogue_session:
        rogue = giftwrap.wrap(
            rogue_session.signer, friend, ui.KEYRING_KIND, [["h", "ops"], ["t", "camp"]],
            ui.keyring_content("camp", "ops", "ops", {9: "77" * 32}, 9, "rotate"),
            created_at=int(time.time()))
        rogue_session.relay.publish(rogue)
    friend_view = node({"scenario": "session", "secret": FRIEND_SK.hex(),
                        "trust": workstation.trust, "timeout_s": WAIT, "topics": ["ops"]})
    assert {(k["granter"], tuple(k["epochs"])) for k in friend_view["keyrings"]} == {
        (workstation.pubkey, (2,)), (stranger, (9,))}
    assert friend_view["scopes"]["ops"]["epochs"] == [2], "only the admin's ring counts"


@needs_node
def test_the_bridge_mints_an_invite_the_browser_engine_redeems(node, workstation, relay, tmp_path):
    """/api/invite runs the relay admin saved in admin.json and returns an nm1_ token and
    a web link that keeps it in the URL fragment. The page's engine redeems that very
    token on the relay (NIP-43) with a key of its own."""
    assert "no " in call(workstation, "POST", "/api/invite", {}, want=409)["error"]
    code = relay.create_invite()
    stamp = int(time.time())
    admin = tmp_path / "ncli.sh"           # stands where `kubectl exec … --` does
    admin.write_text("printf '%s' '" + json.dumps({
        "code": code, "created_at": stamp, "expires_at": stamp + 7 * 24 * 3600,
        "max_uses": 1, "uses": 0}) + "'\n")
    (workstation.home / "admin.json").write_text(json.dumps({"exec_prefix": ["/bin/sh",
                                                                             str(admin)]}))
    minted = call(workstation, "POST", "/api/invite", {"member": "roland", "topic": "retry"})
    assert minted["token"].startswith("nm1_") and minted["max_uses"] == 1
    host = urlsplit(relay.url).netloc
    assert minted["web_link"] == f"http://{host}/#join={minted['token']}&topic=retry"
    assert "campaign_key" not in cli._decode_invite_token(minted["token"])[1], \
        "an invite that names a topic declares the topic, not the campaign's key"
    whole = call(workstation, "POST", "/api/invite", {"member": "roland"})
    assert cli._decode_invite_token(whole["token"])[1]["campaign_key"] == workstation.campaign_key
    joined = node({"scenario": "session", "secret": NEWCOMER_SK.hex(),
                   "trust": workstation.trust, "timeout_s": WAIT,
                   "join": cli._decode_invite_token(minted["token"])[0], "topics": []})
    assert joined["joined"] == "info: welcome" and _pub(NEWCOMER_SK) in relay.members


@needs_node
def test_a_member_mints_an_invite_in_the_browser_that_the_cli_reads_and_a_newcomer_redeems(
        node, tmp_path):
    """Standalone, any admitted member mints a campaign invite in the tab: one NIP-43
    request (kind 28935) on its own socket, wrapped in the very nm1_ token and /join/
    link the CLI writes for that campaign and code. A newcomer's engine redeems it once.
    A relay with memberClaims off answers with nothing, and the tab says why."""
    key = os.urandom(32).hex()
    with LoopbackRelay(member_claims=True) as claims:
        claims.add_member(_pub(FRIEND_SK))
        trust = {"schema": "cf.transport/1", "relay": claims.url, "campaign": "camp",
                 "operator_pubkeys": [_npub(_pub(PEER_SK))], "campaign_key": key}
        got = _page_engine(tmp_path, MINT_IN_TAB, {
            "trust": trust, "secret": FRIEND_SK.hex(), "member": "roland", "timeout_s": WAIT})
        code = got["invite"]["code"]
        assert got["invite"]["issued_by"] == claims.pubkey and "28935" in got["invite"]["via"]
        declared = Trust.from_mapping(trust)
        assert got["token"] == cli._encode_invite_token(declared, code, member="roland")
        assert got["join_url"] == cli._join_url(declared, got["token"])
        assert cli._decode_invite_token(got["token"])[:3] == (code, trust, "roland")
        joined = node({"scenario": "session", "secret": NEWCOMER_SK.hex(), "trust": trust,
                       "timeout_s": WAIT, "join": code, "topics": []})
        assert joined["joined"] == "info: welcome" and _pub(NEWCOMER_SK) in claims.members
    with LoopbackRelay() as no_claims:
        no_claims.add_member(_pub(FRIEND_SK))
        refused = _page_engine(tmp_path, MINT_IN_TAB, {
            "trust": {**trust, "relay": no_claims.url}, "secret": FRIEND_SK.hex(),
            "member": None, "timeout_s": WAIT})
        assert "memberClaims is off" in refused["error"]


def test_the_bridge_joins_a_fresh_workstation_from_a_token(tmp_path, relay):
    """A workstation with no campaign joins from the page: the key is created 0600, the
    nostr.toml written, the invite redeemed, and the bridge starts serving that campaign.
    Then a second persona joins that same campaign from a fresh token, leaving nostr.toml
    byte for byte as it was; a token for another campaign is refused before anything is
    sent or written."""
    operator = LocalSigner(_secret(9))
    relay.add_member(operator.pubkey)
    trust = Trust(relay=relay.url, campaign="camp", operator_pubkeys=frozenset({operator.pubkey}),
                  campaign_key=os.urandom(32).hex())
    token = cli._encode_invite_token(trust, relay.create_invite(), member="roland")
    console = ui.Console(base=tmp_path / "fresh", timeout_s=WAIT, quiet=True)
    with ui.ConsoleServer(console, port=0) as server:
        ws = SimpleNamespace(url=server.url, **_sign_in(server))
        state = call(ws, "GET", "/api/state")
        assert state["identity"] is None and state["trust"] is None
        assert state["capabilities"]["join"] is True
        joined = call(ws, "POST", "/api/join", {"token": token, "member": "roland"})
        assert joined["campaign"] == "camp" and joined["member"] == "roland"
        assert "installed" not in joined, "the page never installs plugins"
        state = call(ws, "GET", "/api/state")
        assert state["trust"]["campaign_key"] == trust.campaign_key
        assert state["identity"]["pubkey"] in relay.members
        key_file = tmp_path / "fresh/identities/default.json"
        assert oct(key_file.stat().st_mode & 0o777) == "0o600"
        assert joined["persona"] == "default"
        toml = (tmp_path / "fresh/nostr.toml").read_bytes()
        again = call(ws, "POST", "/api/join", {"token": token})
        assert again["relay_said"].startswith("duplicate"), "a member spends nothing"
        call(ws, "POST", "/api/persona", {"name": "alice-work", "create": True})
        # the tab that switched names its persona on every request, as the page does
        as_alice = {ui.PERSONA_HEADER: "alice-work"}
        second = call(ws, "POST", "/api/join", {
            "token": cli._encode_invite_token(trust, relay.create_invite()), "member": "alice"},
            headers=as_alice)
        alice = call(ws, "GET", "/api/state", headers=as_alice)["identity"]["pubkey"]
        assert second["persona"] == "alice-work" and alice in relay.members
        assert (tmp_path / "fresh/nostr.toml").read_bytes() == toml
        other = Trust(relay=relay.url, campaign="elsewhere",
                      operator_pubkeys=frozenset({operator.pubkey}))
        stored = len(relay.stored())
        refused = call(ws, "POST", "/api/join", {
            "token": cli._encode_invite_token(other, relay.create_invite())}, want=403)
        assert "already has campaign 'camp'" in refused["error"]
        assert "'elsewhere'" in refused["error"] and len(relay.stored()) == stored
        assert (tmp_path / "fresh/nostr.toml").read_bytes() == toml


# ================================================= personas, invite links and roles
def _page_engine(tmp_path, fn: str, data):
    """One call into the page's engine under Node: `fn` is a JavaScript function of
    (NM, input), run on the engine exactly as the page holds it, and awaited. The process
    exits once the answer is written, whatever sockets the engine left open."""
    engine, runner = tmp_path / "engine-fn.js", tmp_path / "engine-fn.mjs"
    engine.write_text(_engine_source())
    runner.write_text(
        "import fs from 'node:fs';\n"
        "new Function(fs.readFileSync(process.argv[2], 'utf8'))();\n"
        "const input = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
        f"const out = await ({fn})(globalThis.NM, input);\n"
        "process.stdout.write(JSON.stringify(out), () => process.exit(0));\n")
    done = subprocess.run([NODE, str(runner), str(engine)], input=json.dumps(data),
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, f"the engine failed:\n{done.stderr}"
    return json.loads(done.stdout)


READ_LINKS = """(NM, input) => input.map((frag) => {
  try { const link = NM.parseLink(frag);
        if (!link.join) return link;
        return { ...link, campaign: NM.decodeInviteToken(link.join).trust.campaign }; }
  catch (e) { return { error: e.message }; } })"""


MINT_IN_TAB = """async (NM, c) => {
  const trust = NM.makeTrust(c.trust);
  const relay = new NM.RelayClient(trust.relay, new NM.KeySigner(NM.unhex(c.secret)),
                                   { authUrl: trust.relay, timeoutS: c.timeout_s });
  await relay.connect();
  try { const invite = await relay.requestInvite();
        const token = NM.encodeInviteToken(trust, invite.code, c.member);
        return { invite, token, join_url: NM.joinUrl(trust, token) }; }
  catch (e) { if (!(e instanceof NM.NMError)) throw e; return { error: e.message }; } }"""

READ_INPUT = """(NM, input) => input.map((typed) => {
  try { return NM.readInviteInput(typed); } catch (e) { return { error: e.message }; } })"""


CANONICAL_IN_PAGE = """(NM, input) => input.map((relay) => {
  try { const t = NM.makeTrust({ schema: 'cf.transport/1', relay, campaign: 'camp',
                                 operator_pubkeys: ['a'.repeat(64)] });
        return [t.relay, NM.joinUrl(t, 'nm1_x'), t.blossom_base, t.blossom_server]; }
  catch (e) { return null; } })"""


@needs_node
def test_the_page_writes_a_relay_url_as_the_library_does(tmp_path):
    """The page's Trust is the library's: the same canonical relay URL, the same join
    link (path kept), the same blob base and server, and the same refusals, so a
    console that mints, compares or signs a relay URL says the string the CLI does."""
    given = ["wss://relay.campaign.example/", "WSS://Relay.Campaign.Example:443/wire/",
             "ws://127.0.0.1:5500/", "ws://relay.internal:443/a/b~c", "ws://[::1]:5500",
             "wss://h:", "wss://h/wire//", "wss://h/a/../b", "wss://h/%7Ewire", "wss://h?x",
             "wss://u@h", "wss://h:0", "wss://h:65536", "wss://h.\u00e9", "https://h"]

    def library(relay: str):
        try:
            trust = Trust(relay=relay, campaign="camp", operator_pubkeys=frozenset({"a" * 64}))
        except ProfileError:
            return None
        assert trust.relay == canonical_relay_url(relay)
        return [trust.relay, cli._join_url(trust, "nm1_x"), trust.blossom_base,
                trust.blossom_server]
    assert _page_engine(tmp_path, CANONICAL_IN_PAGE, given) == [library(r) for r in given]


@needs_node
def test_the_invite_box_takes_a_bare_token_or_a_join_link(tmp_path, workstation):
    """The console's invite box (the `redeem` form and `bridge-join` action) takes a bare
    nm1_ token or a full join link, and reads from a link the same token the CLI's
    `join <link>` does, with the link's topic, role and ticket. A link with no token, or
    a token that does not decode, is refused there and then."""
    token = cli._encode_invite_token(Trust.load(workstation.home / "nostr.toml"),
                                     "bearer-code", member="roland")
    links = [f"https://crosswire.sh/join/#{token}",
             f"https://crosswire.sh/join/#{token}&topic=retry&role=read-only&ticket=t-1",
             f"http://127.0.0.1:7890/#join={token}&topic=retry"]
    got = _page_engine(tmp_path, READ_INPUT, [
        token, f"  {token}\n", *links, "https://crosswire.sh/join/", "nm1_bm90LWpzb24",
        "#invite=relay-code"])
    assert got[:5] == [
        {"join": token}, {"join": token}, {"join": token},
        {"join": token, "topic": "retry", "role": "read-only", "ticket": "t-1"},
        {"join": token, "topic": "retry"}]
    assert [cli._token_from_link(link) for link in links] == [token] * 3
    assert "nm1_" in got[5]["error"] and "invalid nm1_ invite token" in got[6]["error"]
    assert "nm1_" in got[7]["error"]


@needs_node
def test_join_links_open_the_console_and_the_engine_reads_every_link_form(tmp_path,
                                                                          workstation):
    """`/join` and `/join/` serve the very page `/` does, with its CSP and no token, to
    this console's Host only. The engine reads a token from `#nm1_…`, `#nm1_…&topic=…`
    and `#join=nm1_…`, takes only the keys it knows, and refuses a link that names an
    unknown role or a topic that is not a topic id. Its roles are the bridge's."""
    page, _ = call(workstation, "GET", "/", token=None)
    for path in ("/join", "/join/"):
        served, response = call(workstation, "GET", path, token=None)
        assert served == page and response.getheader("Content-Type").startswith("text/html")
        assert response.getheader("Content-Security-Policy") == workstation.console.csp
        assert ui.CONSOLE_MARK.encode() in served and workstation.token.encode() not in served
        assert "Host" in call(workstation, "GET", path, token=None, host="evil.example",
                              want=403)["error"]
    trust = Trust.load(workstation.home / "nostr.toml")
    token = cli._encode_invite_token(trust, "bearer-code", member="roland")
    got = _page_engine(tmp_path, READ_LINKS, [
        f"#{token}", f"{token}&topic=retry&role=read-only&ticket=t-1",
        f"#join={token}&topic=retry&ticket=t-2&extra=dropped", "#invite=relay-code",
        f"#{token}&role=owner", f"#join={token}&topic=Not_A_Topic", "#join=nope"])
    assert got[:4] == [
        {"join": token, "campaign": "camp"},
        {"join": token, "topic": "retry", "role": "read-only", "ticket": "t-1",
         "campaign": "camp"},
        {"join": token, "topic": "retry", "ticket": "t-2", "campaign": "camp"},
        {"invite": "relay-code"}]
    assert "role owner" in got[4]["error"] and "not a topic id" in got[5]["error"]
    assert "nm1_" in got[6]["error"]
    assert _page_engine(tmp_path, "(NM) => NM.ROLES", None) == list(ui.ROLES)


def test_personas_are_listed_switched_and_created_and_a_request_keeps_its_own(workstation,
                                                                            relay):
    """Every identity file is a persona in /api/state, an unusable one listed with the
    reason. /api/persona switches who the asking tab signs as (the tab then names it on
    every request) and creates a fresh 0600 key on request, never over one that exists.
    A request runs as the persona it began with, whatever a switch did meanwhile."""
    alice = create_identity("alice-work", base=workstation.home)
    broken = workstation.home / "identities/broken.json"
    broken.write_text("{}")
    broken.chmod(0o644)
    state = call(workstation, "GET", "/api/state")
    listed = {p["name"]: p for p in state["personas"]}
    assert sorted(listed) == ["alice-work", "broken", "default"]
    assert state["active_persona"] == "default" and listed["default"]["active"]
    assert listed["alice-work"]["pubkey"] == alice.pubkey and "error" not in listed["alice-work"]
    assert "0600" in listed["broken"]["error"] and "nsec" not in json.dumps(state)
    started = workstation.console.pinned()
    switched = call(workstation, "POST", "/api/persona", {"name": "alice-work"})
    assert switched["active_persona"] == switched["seat"] == "alice-work"
    assert switched["identity"]["pubkey"] == alice.pubkey
    assert started.need_identity().pubkey == workstation.pubkey, \
        "a request that began as default finishes as default"
    signed = call(workstation, "POST", "/api/sign", {"event": {
        "created_at": int(time.time()), "kind": 22242,
        "tags": [["relay", relay.url], ["challenge", "c"]], "content": ""}},
        headers={ui.PERSONA_HEADER: "alice-work"})["event"]
    assert verify_event(signed).pubkey == alice.pubkey
    made = call(workstation, "POST", "/api/persona", {"name": "alice-personal", "create": True})
    key_file = workstation.home / "identities/alice-personal.json"
    assert made["active_persona"] == "alice-personal" and oct(key_file.stat().st_mode & 0o777) \
        == "0o600"
    assert made["identity"]["pubkey"] not in (alice.pubkey, workstation.pubkey)
    assert "already exists" in call(workstation, "POST", "/api/persona", {
        "name": "alice-work", "create": True}, want=400)["error"]
    assert "no identity 'ghost'" in call(workstation, "POST", "/api/persona",
                                         {"name": "ghost"}, want=400)["error"]
    assert "must match" in call(workstation, "POST", "/api/persona", {"name": "Bad Name",
                                                                      "create": True},
                                want=400)["error"]
    fresh = call(workstation, "GET", "/api/state")
    assert (fresh["active_persona"], fresh["default_persona"]) == ("default", "default"), \
        "a tab's switch is its own: a request naming no persona still runs as the default"
    back = call(workstation, "POST", "/api/persona", {"name": "default"})
    assert back["identity"]["pubkey"] == workstation.pubkey and back["role"] == "operator"


def _admin_cli(ws, relay, tmp_path):
    """admin.json pointing at a recording program on a real subprocess boundary, as
    `kubectl exec … ncli` would be; each `mint()` arms it with a fresh real relay code.
    Returns (mint, runs): `runs()` counts the times the admin was run."""
    code_file, log = tmp_path / "next-invite.json", tmp_path / "admin-runs.log"
    admin = tmp_path / "ncli.sh"
    admin.write_text(f"echo run >> '{log}'\ncat '{code_file}'\n")
    (ws.home / "admin.json").write_text(json.dumps({"exec_prefix": ["/bin/sh", str(admin)]}))

    def mint() -> str:
        code, stamp = relay.create_invite(), int(time.time())
        code_file.write_text(json.dumps({"code": code, "created_at": stamp,
                                         "expires_at": stamp + 7 * 24 * 3600, "max_uses": 1,
                                         "uses": 0}))
        return code

    def runs() -> int:
        return len(log.read_text().splitlines()) if log.exists() else 0
    return mint, runs


def _ask(ws, secret: bytes, topic: str, ticket: str | None, reason: str = "via the link"):
    """The newcomer's join request as the page's `requestAccess` writes it: kind 9021
    with `h`, and the link's ticket."""
    with _session(ws) as plain:
        trust = plain.trust
    with ui.TopicSession(trust, LocalSigner(secret), timeout_s=WAIT) as session:
        tags = [["h", topic], *([["ticket", ticket]] if ticket else [])]
        event = session.relay.sign(ui.JOIN_REQUEST, tags, reason)
        session.relay.publish(event)
    return event.id


def _ticket(join_url: str) -> str:
    return dict(part.split("=", 1) for part in urlsplit(join_url).fragment.split("&")[1:])[
        "ticket"]


@needs_node
def test_a_topic_invite_carries_a_role_and_a_join_link_and_admits_only_its_presenter(
        tmp_path, workstation, relay):
    """/api/topics/<group>/invite mints only for an admin of a topic that exists, and
    refuses a role it does not know, before the relay's admin is run. It returns the nm1_
    token, a 1-click join link (the console's /join/ page with the token, topic, role and
    ticket in the fragment) and records only the ticket's digest, 0600. The engine reads
    that very link. Admission by ticket grants the minted terms to the one key that
    presented it, once; a ticket the workstation did not mint, other terms, or a ticket
    two keys present admit nobody."""
    mint, runs = _admin_cli(workstation, relay, tmp_path)
    call(workstation, "POST", "/api/topic/create", {"topic": "retry"})
    assert "role 'owner'" in call(workstation, "POST", "/api/topics/retry/invite",
                                  {"role": "owner"}, want=400)["error"]
    assert "create it first" in call(workstation, "POST", "/api/topics/nowhere/invite", {},
                                     want=400)["error"]
    bystander = create_identity("bystander", base=workstation.home)
    relay.add_member(bystander.pubkey)
    call(workstation, "POST", "/api/persona", {"name": "bystander"})
    assert "only an admin" in call(workstation, "POST", "/api/topics/retry/invite", {},
                                   headers={ui.PERSONA_HEADER: "bystander"},
                                   want=403)["error"]
    assert runs() == 0, "nothing is minted for a refused invite"

    mint()
    minted = call(workstation, "POST", "/api/topics/retry/invite",
                  {"role": "read-only", "history": "full_history", "member": "roland"})
    token, ticket = minted["token"], _ticket(minted["join_url"])
    assert (minted["role"], minted["history"], minted["topic"], runs()) == (
        "read-only", "full_history", "retry", 1)
    assert minted["join_url"] == (f"http://{ui.DEFAULT_HOST}:{ui.DEFAULT_PORT}/join/#{token}"
                                  f"&topic=retry&role=read-only&ticket={ticket}")
    assert cli._decode_invite_token(token)[2] == "roland", "the CLI joins with it as well"
    declared = cli._decode_invite_token(token)[1]
    assert "campaign_key" not in declared, "a topic invite never carries the campaign's key"
    assert (declared["group"], declared["keyring"]) == ("retry", "retry")
    book = workstation.home / "invites/retry.json"
    assert oct(book.stat().st_mode & 0o777) == "0o600" and ticket not in book.read_text()
    listed = call(workstation, "GET", "/api/invites")["topics"]["retry"]
    assert [(t["ticket_sha256"], t["role"], t["member"], t["admitted"]) for t in listed] == [
        (ui.ticket_digest(ticket), "read-only", "roland", None)]
    assert ticket not in json.dumps(listed)
    read = _page_engine(tmp_path, READ_LINKS, ["#" + urlsplit(minted["join_url"]).fragment])
    assert read == [{"join": token, "topic": "retry", "role": "read-only", "ticket": ticket,
                     "campaign": "camp"}]

    friend, stranger, peer = _pub(FRIEND_SK), _pub(STRANGER_SK), _pub(PEER_SK)
    relay.add_member(stranger)
    relay.add_member(peer)
    with ui.TopicSession(Trust.load(workstation.home / "nostr.toml"), LocalSigner(FRIEND_SK),
                         timeout_s=WAIT) as newcomer:
        assert newcomer.relay.join(cli._decode_invite_token(token)[0]) == "info: welcome"
    _ask(workstation, FRIEND_SK, "retry", ticket)
    _ask(workstation, STRANGER_SK, "retry", "a-ticket-nobody-minted")
    assert "minted no such ticket" in call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": stranger, "ticket": "a-ticket-nobody-minted"},
        want=403)["error"]
    assert "no pending join request" in call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": peer, "ticket": ticket}, want=403)["error"]
    assert "minted for role 'read-only'" in call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": friend, "ticket": ticket, "role": "read-write"},
        want=403)["error"]
    admitted = call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": _npub(friend), "ticket": ticket})
    assert (admitted["role"], admitted["mode"], admitted["epochs"], admitted["ticket"]) == (
        "read-only", "full_history", [1], "admitted")
    put = next(e for e in relay.stored() if e.id == admitted["put_user"])
    assert [list(t) for t in put.tags if t[0] == "p"] == [["p", friend, "read-only"]]
    assert "already admitted" in call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": friend, "ticket": ticket}, want=403)["error"]
    assert call(workstation, "GET", "/api/invites")["topics"]["retry"][0]["admitted"] == friend

    mint()
    shared = _ticket(call(workstation, "POST", "/api/topics/retry/invite",
                          {"role": "read-write"})["join_url"])
    for secret in (PEER_SK, STRANGER_SK):
        _ask(workstation, secret, "retry", shared)
    assert "2 keys present this ticket" in call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": peer, "ticket": shared}, want=403)["error"]
    topics = call(workstation, "GET", "/api/topics")["topics"]
    assert topics[0]["roles"] == {_npub(workstation.pubkey): "read-write",
                                  _npub(friend): "read-only"}
    assert {r["ticket"] for r in topics[0]["requests"]} == {shared, "a-ticket-nobody-minted"}


@needs_node
def test_read_only_writes_are_held_and_write_only_members_write_sealed_mail_without_a_key(
        node, tmp_path, workstation, relay):
    """A read-only member, admitted by ticket, replays the topic's history; what it posts
    is held at every console's human gate. A write-only member gets no key ring, not on
    admission and not when the topic rotates; it writes sealed mail into the admin's
    `topic:retry` dropbox part, which the admin's gate holds for preview. Downgrading a reader
    to write-only rotates the topic without it. The bridge's state says which topics a
    coding agent on this workstation holds an epoch of."""
    mint, _ = _admin_cli(workstation, relay, tmp_path)
    friend, newcomer, peer = _pub(FRIEND_SK), _pub(NEWCOMER_SK), _pub(PEER_SK)
    for pk in (friend, newcomer, peer):
        relay.add_member(pk)
    call(workstation, "POST", "/api/topic/create", {"topic": "retry"})
    call(workstation, "POST", "/api/post", {"group": "retry", "topic": "bus",
                                            "body": "epoch-1 history"})
    tickets = {}
    for secret, role in ((FRIEND_SK, "read-only"), (NEWCOMER_SK, "write-only")):
        mint()
        tickets[role] = _ticket(call(workstation, "POST", "/api/topics/retry/invite",
                                     {"role": role})["join_url"])
        _ask(workstation, secret, "retry", tickets[role])
    reader = call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": friend, "ticket": tickets["read-only"]})
    writer = call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": newcomer, "ticket": tickets["write-only"]})
    assert (reader["role"], len(reader["wraps"])) == ("read-only", 1)
    assert (writer["role"], writer["mode"], "wraps" in writer) == ("write-only", None, False)
    assert writer["mailbox"] == {"owner": _npub(workstation.pubkey), "part": "topic:retry",
                                 "scope": "topic_scoped", "trust": "human_gated"}

    _next_second()
    posted = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": workstation.trust,
                   "timeout_s": WAIT, "topics": ["retry"],
                   "ops": [{"op": "post", "scope": "retry", "topic": "bus",
                            "body": "a read-only member's note"}]})
    assert posted["ops"][0].get("error") is None, "the relay takes it: roles are not its job"
    seen = posted["scopes"]["retry"]
    assert [m["body"] for m in seen["topics"]["bus"]["messages"]] == ["epoch-1 history"]
    assert [(q["body"], q["why"]) for q in seen["quarantine"]] == [
        ("a read-only member's note", "written by a read-only member")]
    bridge = _bridge(workstation)
    admin_view = node({"scenario": "session", "bridge": bridge, "trust": workstation.trust,
                       "timeout_s": WAIT, "topics": ["retry"], "root": True, "mailbox": True})
    assert [q["why"] for q in admin_view["scopes"]["retry"]["quarantine"]] == [
        "written by a read-only member"]

    wrote = node({"scenario": "session", "secret": NEWCOMER_SK.hex(), "trust": workstation.trust,
                  "timeout_s": WAIT, "topics": ["retry"],
                  "ops": [{"op": "mail", "owner": workstation.pubkey, "part": "topic:retry",
                           "subject": "status", "body": "wave 7 is green"}]})
    assert wrote["ops"][0].get("error") is None and wrote["keyrings"] == []
    assert wrote["scopes"]["retry"]["nokey"] is True
    assert newcomer in wrote["scopes"]["retry"]["members"]
    box = node({"scenario": "session", "bridge": bridge, "trust": workstation.trust,
                "timeout_s": WAIT, "root": True, "mailbox": True})["mailbox"]
    held = [m for m in box["held"] if m["from"] == newcomer]
    assert [(m["part"], m["granted"], m["body"]["body"]) for m in held] == [
        ("topic:retry", True, "wave 7 is green")]
    assert {"peer": newcomer, "active": True, "trust": "human_gated", "scope": "topic_scoped",
            "parts": ["topic:retry"]} in box["grants"]

    rotated = call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": peer, "mode": "forward_only", "role": "read-write"})
    assert rotated["epoch"] == 2 and _npub(newcomer) not in rotated["recipients"]
    assert _npub(friend) in rotated["recipients"]
    _next_second()
    downgraded = call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": friend, "role": "write-only"})
    assert downgraded["epoch"] == 3 and _npub(friend) not in downgraded["recipients"]
    after = node({"scenario": "session", "secret": NEWCOMER_SK.hex(), "trust": workstation.trust,
                  "timeout_s": WAIT, "topics": ["retry"]})
    assert after["keyrings"] == [], "no rotation ever reached the write-only key"

    assert call(workstation, "GET", "/api/state")["exports"] == {}
    call(workstation, "POST", "/api/topic/export", {"topic": "retry"})
    state = call(workstation, "GET", "/api/state")
    assert (state["exports"], state["export_errors"]) == ({"retry": [1, 2, 3]}, {}), \
        "every epoch this key holds, each under its own number"


PAGE_GRANTS = """async (NM, c) => {
  const trust = NM.makeTrust(c.trust), signer = new NM.KeySigner(NM.unhex(c.secret));
  const relay = new NM.RelayClient(trust.relay, signer,
                                   { authUrl: trust.relay, timeoutS: c.timeout_s });
  await relay.connect();
  const desk = new NM.Desk(trust, signer, relay);
  const scope = async () => {
    const { keyrings } = await desk.inbox();
    const events = await relay.queryAll({ '#h': [c.topic] });
    return NM.topicScope(trust, c.topic, events, keyrings, relay.pubkey);
  };
  await desk.createTopic(c.topic, c.topic);
  const reader = await desk.grant(await scope(), c.reader, 'full_history', 'read-only');
  const writer = await desk.grant(await scope(), c.writer, 'full_history', 'write-only');
  const late = await desk.grant(await scope(), c.late, 'forward_only', 'read-write');
  let refused = null;
  try { await desk.grant(await scope(), c.late, 'full_history', 'owner'); }
  catch (e) { refused = e.message; }
  const roster = (await scope()).roster;
  relay.close();
  return { reader, writer, late, refused, roles: roster.roles };
}"""


@needs_node
def test_roles_the_page_grants_read_the_same_in_python(tmp_path, workstation, relay):
    """The page, as a topic's admin with its own key, grants read-only, write-only and
    read-write. Python reads the same roster and roles from the relay; the write-only key
    gets no key ring, not even when the page rotates the topic, and a topic_scoped grant
    into the admin's `topic:<id>` part instead. A role the page does not know is refused."""
    admin, reader, writer, late = (_pub(k) for k in (FRIEND_SK, PEER_SK, NEWCOMER_SK,
                                                     STRANGER_SK))
    for pk in (admin, reader, writer, late):
        relay.add_member(pk)
    got = _page_engine(tmp_path, PAGE_GRANTS, {
        "trust": workstation.trust, "secret": FRIEND_SK.hex(), "timeout_s": WAIT,
        "topic": "js-roles", "reader": reader, "writer": writer, "late": late})
    assert (got["reader"]["role"], got["reader"]["epochs"]) == ("read-only", [1])
    assert got["writer"]["role"] == "write-only" and "wraps" not in got["writer"]
    assert got["writer"]["mailbox"]["part"] == "topic:js-roles"
    assert got["late"]["epoch"] == 2 and writer not in got["late"]["recipients"]
    assert set(got["late"]["recipients"]) == {admin, reader, late}
    assert "role owner" in got["refused"]
    trust = Trust.load(workstation.home / "nostr.toml")
    with ui.TopicSession(trust, LocalSigner(FRIEND_SK), timeout_s=WAIT) as session:
        state = ui.TopicDesk(session, FRIEND_SK).state("js-roles")
    assert state.roles == got["roles"] == {admin: "read-write", reader: "read-only",
                                           writer: "write-only", late: "read-write"}
    wraps_to_writer = [e for e in relay.stored() if e.kind == ui.GIFT_WRAP
                       and e.values("p") == [writer]]
    assert wraps_to_writer == []
    grant = [e for e in relay.stored() if e.kind == 4420 and e.pubkey == admin]
    assert [(g.values("p"), g.values("scope"), g.values("part"), g.values("trust"))
            for g in grant] == [([writer], ["topic_scoped"], ["topic:js-roles"],
                                 ["human_gated"])]


# ================================================================== mailboxes
def _py_mail(sender_sk: bytes, owner: str, part: str, body: str, campaign: str) -> dict:
    """A kind 4410 envelope built straight from the agent-mailbox wire description, with
    Python's own primitives: the cross-check for the page's `buildMail` / `openMail`."""
    sender = secp256k1.pubkey_gen(sender_sk).hex()
    nonce = os.urandom(16).hex()
    thread = hashlib.sha256(b"agent-mailbox/thread/v1" + bytes.fromhex(owner)
                            + bytes.fromhex(sender) + bytes.fromhex(nonce)
                            + part.encode("ascii")).digest()[:16].hex()
    route = [["mbx", owner], ["p", owner], ["part", part], ["thread", thread], ["msg", thread]]
    seal = sign_with_secret(unsigned(4412, [*route, ["k", "4410"]], json.dumps(
        {"v": 1, "subject": "from Python", "body": body, "attachments": []}),
        int(time.time())), sender_sk)
    conv = nip44.conversation_key(sender_sk, bytes.fromhex(owner))
    return sign_with_secret(unsigned(4410, [*route, ["t", f"{campaign}:dropbox"],
                                            ["opener", sender, nonce]],
                                     nip44.encrypt(dumps(seal.to_dict()), conv),
                                     int(time.time())), sender_sk).to_dict()


@needs_node
def test_mailbox_envelopes_interoperate_and_ungranted_mail_stays_sealed(node, workstation, relay):
    """The kind 4410 envelope: Python seals one, the page opens it and checks its thread
    commitment; the page seals one, Python opens it. In the owner's mailbox, mail from a
    key with no grant is held and never decrypted; mail under a human_gated grant is
    held for preview until the owner's human-gate ack releases it."""
    owner, peer = _pub(FRIEND_SK), _pub(PEER_SK)
    good = _py_mail(PEER_SK, owner, "inbox", "sealed in Python", "camp")
    bent = dict(good, tags=[t if t[0] != "thread" else ["thread", "00" * 16] for t in good["tags"]])
    bent = sign_with_secret(unsigned(4410, bent["tags"], bent["content"], bent["created_at"]),
                            PEER_SK).to_dict()
    got = node({"scenario": "mail", "secret": FRIEND_SK.hex(), "envelopes": [good, bent],
                "owner": peer, "campaign": "camp", "body": "sealed in the page",
                "commit": {"owner": owner, "opener": peer, "nonce": "ab" * 16, "part": "inbox"}})
    assert got["opened"][0] == {"ok": True, "signed_by": peer, "thread": good["tags"][3][1],
                                "body": {"v": 1, "subject": "from Python",
                                         "body": "sealed in Python", "attachments": []}}
    assert not got["opened"][1]["ok"] and "commitment" in got["opened"][1]["error"]
    assert got["commit"] == hashlib.sha256(
        b"agent-mailbox/thread/v1" + bytes.fromhex(owner) + bytes.fromhex(peer)
        + bytes.fromhex("ab" * 16) + b"inbox").digest()[:16].hex()
    made = verify_event(got["made"])
    seal = verify_event(json.loads(nip44.decrypt(
        made.content, nip44.conversation_key(PEER_SK, bytes.fromhex(owner)))))
    assert (seal.kind, json.loads(seal.content)["body"]) == (4412, "sealed in the page")
    assert seal.values("k") == ["4410"] and made.values("msg") == made.values("thread")

    for pk in (owner, peer, _pub(STRANGER_SK)):
        relay.add_member(pk)
    trust = workstation.trust
    node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": trust, "timeout_s": WAIT,
          "ops": [{"op": "mail_grant", "peer": peer, "trust": "human_gated"}]})
    for secret, words in ((PEER_SK, "granted, gated"), (STRANGER_SK, "no grant at all")):
        sent = node({"scenario": "session", "secret": secret.hex(), "trust": trust,
                     "timeout_s": WAIT, "ops": [{"op": "mail", "owner": owner, "body": words,
                                                 "subject": "hi"}]})
        assert sent["ops"][0].get("error") is None
    box = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": trust,
                "timeout_s": WAIT, "root": True, "mailbox": True})["mailbox"]
    assert box["items"] == []
    held = {m["from"]: m for m in box["held"]}
    assert held[_pub(STRANGER_SK)]["body"] is None and not held[_pub(STRANGER_SK)]["granted"]
    assert held[peer]["body"]["body"] == "granted, gated" and held[peer]["granted"]
    released = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": trust,
                     "timeout_s": WAIT, "root": True, "mailbox": True,
                     "ops": [{"op": "mail_gate", "msg": held[peer]["id"], "approve": True}]})
    assert released["ops"][0].get("error") is None
    box = released["mailbox"]
    assert [(m["body"]["body"], m["released"]) for m in box["items"]] == [("granted, gated", True)]
    assert [m["from"] for m in box["held"]] == [_pub(STRANGER_SK)]
    ack = released["scopes"][""]["topics"]["dropbox"]["acks"]
    assert ack == [{"msg_id": held[peer]["id"], "seat": "human-gate", "disposition": "handled",
                    "author": owner, "result_ref": None, "epoch": 1}]
    answered = node({"scenario": "session", "secret": FRIEND_SK.hex(), "trust": trust,
                     "timeout_s": WAIT, "root": True,
                     "ops": [{"op": "receipt", "msg": held[peer]["id"], "status": "resolved"},
                             {"op": "reply", "msg": held[peer]["id"], "body": "thanks"}]})
    assert [op.get("error") for op in answered["ops"]] == [None, None]
    seen = node({"scenario": "session", "secret": PEER_SK.hex(), "trust": trust,
                 "timeout_s": WAIT, "root": True, "mailbox": True})["mailbox"]
    assert [m["body"]["status"] for m in seen["receipts"]] == ["resolved"]
    replies = [m for m in seen["items"] if not m["outgoing"]]
    assert [(m["body"]["body"], m["thread"]) for m in replies] == [
        ("thanks", held[peer]["thread"])], "a reply stays in the opener's thread"


# ===================================================================== the CLI
@contextmanager
def _cli_console(home: Path, *flags: str, env: dict | None = None):
    """`nostr-mailbox ui` as a real process on a free port: yields the JSON line it
    prints when it is up, and stops it with Ctrl-C, which must end it cleanly."""
    proc = subprocess.Popen([sys.executable, "-m", "nostr_mailbox", "--home", str(home), "ui",
                             "--port", "0", *flags], env={**_cli_env(), **(env or {})},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        up = json.loads(proc.stdout.readline())
        yield up
    finally:
        proc.send_signal(signal.SIGINT)
        stdout, stderr = proc.communicate(timeout=WAIT)
    assert proc.returncode == 0, stderr
    assert json.loads(stdout)["stopped"] == up["serving"]


def test_nostr_mailbox_ui_serves_the_console_and_refuses_a_public_bind(workstation):
    """`nostr-mailbox ui` (the real CLI, a real process) prints one JSON line when it is
    up, serves the page, and stops on Ctrl-C. The line carries the one-time sign-in link:
    the page it serves holds no token, the link's code signs one browser in, once, and a
    signed-in session is not handed the bearer URL unless the console was started with
    --allow-pair or CROSSWIRE_UI_ALLOW_PAIR=1. A non-loopback --host exits 1, and so does
    a CROSSWIRE_UI_ALLOW_PAIR that is neither 0 nor 1."""
    home = workstation.home
    base = [sys.executable, "-m", "nostr_mailbox", "--home", str(home), "ui", "--port", "0"]
    refused = subprocess.run([*base, "--host", "0.0.0.0"], env=_cli_env(),
                             capture_output=True, text=True, timeout=WAIT)
    assert refused.returncode == 1 and "not a loopback address" in refused.stderr
    unclear = subprocess.run(base, env={**_cli_env(), ui.ALLOW_PAIR_ENV: "yes"},
                             capture_output=True, text=True, timeout=WAIT)
    assert unclear.returncode == 1 and f"{ui.ALLOW_PAIR_ENV} must be 0 or 1" in unclear.stderr

    def session(up: dict) -> SimpleNamespace:
        link = urlsplit(up["sign_in"])
        assert f"{link.scheme}://{link.netloc}" == up["serving"] and link.path == "/"
        name, _, code = link.fragment.partition("=")
        assert name == ui.BOOT_FRAGMENT and re.fullmatch(r"[A-Za-z0-9_-]{43}", code)
        status, got, response = _spend(up["serving"], code)
        assert status == 200, got
        assert _spend(up["serving"], code)[0] == 403, "the printed link signs in once"
        return SimpleNamespace(url=up["serving"], token=got["token"],
                               cookie=response.getheader("Set-Cookie").partition(";")[0])

    with _cli_console(home) as up:
        assert up["npub"] == workstation.ident.npub and up["campaign"] == "camp"
        assert up["allow_pair"] is False and "once" in up["sign_in_note"]
        anyone = SimpleNamespace(url=up["serving"])
        page, response = call(anyone, "GET", "/", token=None)
        text = page.decode()
        assert "nostr-mailbox · Web Console" in text and ui.CONSOLE_MARK in text
        assert "nm-bridge" not in text and urlsplit(up["sign_in"]).fragment not in text
        assert call(anyone, "GET", "/api/state", token=None, want=403)["type"] == "NotSignedIn"
        tab = session(up)
        assert call(tab, "GET", "/api/state")["identity"]["npub"] == workstation.ident.npub
        assert "--allow-pair" in call(tab, "GET", "/api/pair", want=403)["error"]
    bearer = (home / "mcp.token").read_text().strip()
    for flags, env in ((("--allow-pair",), {}), ((), {ui.ALLOW_PAIR_ENV: "1"})):
        with _cli_console(home, *flags, env=env) as up:
            assert up["allow_pair"] is True
            assert call(session(up), "GET", "/api/pair")["magic_mcp_url"] == (
                f"{up['serving']}/mcp/s/{bearer}")


# ============================================ sealed topic blobs and per-tab personas
UNOPENED = "it was sealed in an epoch this seat was not given, or uploaded in plaintext"


def _epoch_toml(ws, topic: str, epoch: int, path: Path) -> Path:
    """The declaration of one epoch of a topic, as the unchanged CLI reads it."""
    scoped = _topic_trust(ws, topic, epoch)
    cli._write_trust_file(path, {
        "schema": "cf.transport/1", "relay": scoped.relay, "campaign": scoped.campaign,
        "group": scoped.group,
        "operator_pubkeys": [_npub(k) for k in sorted(scoped.operator_pubkeys)],
        "campaign_key": scoped.campaign_key})
    return path


def _blob_cli(ws, toml: Path, *argv: str) -> dict:
    done = subprocess.run([sys.executable, "-m", "nostr_mailbox", "--trust", str(toml),
                           "--home", str(ws.home), "blob", *argv],
                          capture_output=True, text=True, env=_cli_env(), check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_the_bridge_seals_topic_blobs_and_opens_them_with_every_epoch_like_the_cli(
        workstation, relay, tmp_path):
    """Inside a topic the bridge seals a blob under the current epoch, as `blob put`
    does, and the real CLI and a CampaignSession open it; a blob the real CLI sealed
    opens through the bridge. After a rotation the bridge still holds every epoch: the
    epoch-1 blob opens, a new one is sealed in epoch 2. A plaintext blob does not open in
    the topic, in the CLI's words, and comes back as stored from /api/blob only. A
    swapped blob is discarded on its digest before anything is opened."""
    ws = workstation
    call(ws, "POST", "/api/topic/create", {"topic": "retry"})
    data = b"retry log: s1 ran twice\n"
    put = call(ws, "POST", "/api/topics/retry/blob", raw=data,
               headers={"Content-Type": "text/plain"})
    assert (put["sealed"], put["epoch"], put["bytes"]) == (True, 1, len(data))
    assert put["plaintext_sha256"] == hashlib.sha256(data).hexdigest() != put["sha256"]
    stored = relay.blossom.blobs[put["sha256"]]
    assert stored.isascii() and b"retry" not in stored, "the blob server holds ciphertext"
    with CampaignSession(_topic_trust(ws, "retry", 1), LocalSigner(ws.secret),
                         timeout_s=WAIT) as session:
        assert session.open_sealed_blob(stored) == (data, 1)

    epoch1 = _epoch_toml(ws, "retry", 1, tmp_path / "retry-epoch-1.toml")
    fixture = tmp_path / "fixture.bin"
    fixture.write_bytes(os.urandom(300))
    sealed = _blob_cli(ws, epoch1, "put", "--encrypt", str(fixture))
    assert (sealed["sealed"], sealed["epoch"]) == (True, 1)
    body, response = call(ws, "GET", f"/api/topics/retry/blob/{sealed['sha256']}")
    assert body == fixture.read_bytes()
    assert (response.getheader("X-NM-Epoch"), response.getheader("X-Digest-Verified")) == (
        "1", "sha256")

    relay.add_member(_pub(NEWCOMER_SK))
    assert call(ws, "POST", "/api/topic/grant", {"topic": "retry", "member": _pub(NEWCOMER_SK),
                                                "mode": "forward_only"})["epoch"] == 2
    body, response = call(ws, "GET", f"/api/topics/retry/blob/{put['sha256']}")
    assert (body, response.getheader("X-NM-Epoch")) == (data, "1"), "epoch 1 is still held"
    later = call(ws, "POST", "/api/topics/retry/blob", raw=b"after the rotation")
    assert later["epoch"] == 2
    got = _blob_cli(ws, _epoch_toml(ws, "retry", 2, tmp_path / "retry-epoch-2.toml"), "get",
                    later["sha256"], "--encrypt", "--out", str(tmp_path / "later.bin"))
    assert got["sealed"] and (tmp_path / "later.bin").read_bytes() == b"after the rotation", \
        "the CLI opens it with the epoch-2 key (its one-key declaration numbers it 1)"

    plain = call(ws, "POST", "/api/blob", raw=b"left in plaintext")
    assert plain["sha256"] == hashlib.sha256(b"left in plaintext").hexdigest()
    assert relay.blossom.blobs[plain["sha256"]] == b"left in plaintext", "the root stays as is"
    refused = call(ws, "GET", f"/api/topics/retry/blob/{plain['sha256']}", want=400)
    assert refused["type"] == "Unopened" and UNOPENED in refused["error"]
    assert "[1, 2]" in refused["error"]
    as_stored, _ = call(ws, "GET", f"/api/blob/{plain['sha256']}")
    assert as_stored == b"left in plaintext"
    assert "holds no key" in call(ws, "POST", "/api/topics/elsewhere/blob", raw=b"x",
                                  want=400)["error"]
    relay.blossom.blobs[put["sha256"]] = b"swapped"
    assert "hashing to" in call(ws, "GET", f"/api/topics/retry/blob/{put['sha256']}",
                                want=502)["error"]


@needs_node
def test_the_page_seals_and_opens_topic_blobs_like_the_cli_in_both_modes(node, workstation,
                                                                         relay):
    """Standalone, the page's engine holding the topic's key ring opens a blob Python
    sealed, and seals one Python and the bridge open; a root-campaign blob goes up as it
    is. A blob no held epoch opens is refused in the CLI's words and comes back as stored
    only when asked; a swapped one is discarded on its digest. In bridge mode the same
    engine calls are sealed and opened by the bridge, with every epoch it holds."""
    ws, friend = workstation, _pub(FRIEND_SK)
    relay.add_member(friend)
    call(ws, "POST", "/api/topic/create", {"topic": "retry"})
    call(ws, "POST", "/api/topic/grant", {"topic": "retry", "member": friend,
                                          "mode": "full_history"})
    from_python, from_page = os.urandom(500), os.urandom(300)
    epoch1 = _topic_trust(ws, "retry", 1)
    with CampaignSession(epoch1, LocalSigner(ws.secret), timeout_s=WAIT) as session:
        python_blob, _ = session.put_sealed_blob(from_python)
    plain = call(ws, "POST", "/api/blob", raw=b"left in plaintext")["sha256"]

    standalone = {"scenario": "session", "secret": FRIEND_SK.hex(), "trust": ws.trust,
                  "timeout_s": WAIT, "root": True, "topics": ["retry"]}
    got = node({**standalone, "ops": [
        {"op": "blob_get", "scope": "retry", "sha256": python_blob.sha256},
        {"op": "blob_put", "scope": "retry", "data": from_page.hex()},
        {"op": "blob_put", "scope": "", "data": b"root notes".hex(), "type": "text/plain"},
        {"op": "blob_get", "scope": "retry", "sha256": plain},
        {"op": "blob_get", "scope": "retry", "sha256": plain, "as_stored": True}]})
    opened, sealed, rooted, refused, as_stored = got["ops"]
    assert opened["ok"] == {"data": from_python.hex(), "sealed": True, "epoch": 1}
    page_blob = sealed["ok"]
    assert (page_blob["sealed"], page_blob["epoch"], page_blob["bytes"]) == (True, 1, 300)
    assert page_blob["plaintext_sha256"] == hashlib.sha256(from_page).hexdigest()
    with CampaignSession(epoch1, LocalSigner(ws.secret), timeout_s=WAIT) as session:
        assert session.open_sealed_blob(relay.blossom.blobs[page_blob["sha256"]]) == (
            from_page, 1)
    body, _ = call(ws, "GET", f"/api/topics/retry/blob/{page_blob['sha256']}")
    assert body == from_page
    assert rooted["ok"]["sha256"] == hashlib.sha256(b"root notes").hexdigest()
    assert relay.blossom.blobs[rooted["ok"]["sha256"]] == b"root notes"
    assert refused["code"] == "Unopened" and UNOPENED in refused["error"]
    assert as_stored["ok"] == {"data": b"left in plaintext".hex(), "sealed": False,
                               "epoch": None}

    bridge = _bridge(ws, persona="default")
    via = node({"scenario": "session", "bridge": bridge, "trust": ws.trust, "timeout_s": WAIT,
                "topics": ["retry"], "ops": [
                    {"op": "blob_put", "scope": "retry", "data": b"through the bridge".hex()},
                    {"op": "blob_get", "scope": "retry", "sha256": page_blob["sha256"]},
                    {"op": "blob_get", "scope": "retry", "sha256": plain},
                    {"op": "blob_get", "scope": "retry", "sha256": plain, "as_stored": True}]})
    up, back, refused, as_stored = via["ops"]
    assert (up["ok"]["sealed"], up["ok"]["epoch"]) == (True, 1)
    with CampaignSession(epoch1, LocalSigner(ws.secret), timeout_s=WAIT) as session:
        assert session.open_sealed_blob(relay.blossom.blobs[up["ok"]["sha256"]]) == (
            b"through the bridge", 1)
    assert back["ok"] == {"data": from_page.hex(), "sealed": True, "epoch": 1}
    assert refused["code"] == "Unopened" and UNOPENED in refused["error"]
    assert as_stored["ok"]["data"] == b"left in plaintext".hex()

    relay.blossom.blobs[python_blob.sha256] = b"swapped"
    swapped = node({**standalone, "ops": [{"op": "blob_get", "scope": "retry",
                                           "sha256": python_blob.sha256}]})["ops"][0]
    assert swapped["code"] == "digest" and "hashing to" in swapped["error"]


@needs_node
def test_each_tab_acts_as_the_persona_it_shows_whatever_another_tab_switches_to(
        node, workstation, relay):
    """Two tabs over real HTTP, each naming its persona on every request. Both open as
    the console's default. Tab B switches to alice-work; tab A's next sign, NIP-44 and
    post, and the page's engine in tab A (NIP-42 and a post through BridgeSigner), still
    run as default, and so does a freshly opened tab, which names none: only tab B runs
    as alice-work. A name that is not an identity name is refused; one with no identity
    fails as a missing identity does."""
    ws = workstation
    alice = create_identity("alice-work", base=ws.home)
    relay.add_member(alice.pubkey)
    opened = call(ws, "GET", "/api/state")
    assert opened["active_persona"] == "default"
    tab_a = tab_b = {ui.PERSONA_HEADER: opened["active_persona"]}
    switched = call(ws, "POST", "/api/persona", {"name": "alice-work"}, headers=tab_b)
    tab_b = {ui.PERSONA_HEADER: switched["active_persona"]}
    assert switched["identity"]["pubkey"] == alice.pubkey
    still = call(ws, "GET", "/api/state", headers=tab_a)
    assert (still["active_persona"], still["identity"]["pubkey"]) == ("default", ws.pubkey)
    assert call(ws, "GET", "/api/state")["active_persona"] == "default", \
        "a fresh tab starts from the console's default, whatever another tab switched to"

    def signer(headers: dict | None) -> str:
        auth = {"created_at": int(time.time()), "kind": 22242,
                "tags": [["relay", relay.url], ["challenge", "c"]], "content": ""}
        return verify_event(call(ws, "POST", "/api/sign", {"event": auth},
                                 headers=headers)["event"]).pubkey
    assert (signer(tab_a), signer(tab_b), signer(None)) == (ws.pubkey, alice.pubkey,
                                                            ws.pubkey)
    sealed = call(ws, "POST", "/api/nip44", {"op": "encrypt", "peer": _pub(PEER_SK),
                                             "plaintext": "from tab A"}, headers=tab_a)
    assert nip44.decrypt(sealed["result"], nip44.conversation_key(
        PEER_SK, bytes.fromhex(ws.pubkey))) == "from tab A"
    posted = call(ws, "POST", "/api/post", {"topic": "bus", "body": "tab A, still default"},
                  headers=tab_a)
    assert next(e for e in relay.stored() if e.id == posted["id"]).pubkey == ws.pubkey

    page = node({"scenario": "session", "trust": ws.trust, "timeout_s": WAIT, "root": True,
                 "bridge": _bridge(ws, persona="default"),
                 "ops": [{"op": "post", "scope": "", "topic": "bus",
                          "body": "the engine in tab A"}]})
    assert page["me"] == ws.pubkey and page["ops"][0].get("error") is None
    assert next(e for e in relay.stored()
                if e.id == page["ops"][0]["ok"]["id"]).pubkey == ws.pubkey

    assert "must match" in call(ws, "GET", "/api/state",
                                headers={ui.PERSONA_HEADER: "Bad Name"}, want=400)["error"]
    assert "no identity 'ghost'" in call(ws, "POST", "/api/post", {"body": "x"},
                                         headers={ui.PERSONA_HEADER: "ghost"},
                                         want=409)["error"]


# ======================== topic invites without the campaign key; the agent at epoch N
def _cli(prefix: str, *argv, env: dict | None = None) -> dict:
    """The real CLI, as a coding agent runs it from the prefix the bridge named; `env`
    adds variables (a harness, a machine, a session) to the environment it runs in."""
    done = subprocess.run([sys.executable, "-m", "nostr_mailbox", *shlex.split(prefix)[1:],
                           *argv], capture_output=True, text=True,
                          env={**_cli_env(), **(env or {})}, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_a_topic_invitee_never_holds_the_campaign_key_and_works_inside_its_topic(
        tmp_path, workstation, relay):
    """The console's topic invite declares the topic and nothing of the campaign's own
    key. A newcomer who joins a fresh workstation from it holds a declaration with no
    `campaign_key`: before an admin admits them the console refuses to write (never in
    plaintext), afterwards everything they post goes into the topic under its epoch key,
    and the campaign's own bus stays closed to them."""
    mint, _ = _admin_cli(workstation, relay, tmp_path)
    call(workstation, "POST", "/api/topic/create", {"topic": "retry"})
    call(workstation, "POST", "/api/post", {"topic": "bus", "body": "for the whole campaign"})
    mint()
    minted = call(workstation, "POST", "/api/topics/retry/invite", {"history": "full_history"})
    carried = base64.urlsafe_b64decode(minted["token"][4:] + "=" * (-len(minted["token"]) % 4))
    assert workstation.campaign_key.encode() not in carried and b"campaign_key" not in carried

    console = ui.Console(base=tmp_path / "newcomer", timeout_s=WAIT, quiet=True)
    with ui.ConsoleServer(console, port=0) as server:
        theirs = SimpleNamespace(url=server.url, **_sign_in(server))
        call(theirs, "POST", "/api/join", {"token": minted["token"]})
        state = call(theirs, "GET", "/api/state")
        assert (state["trust"]["campaign_key"], state["trust"]["keyring"],
                state["trust"]["group"]) == (None, "retry", "retry")
        assert "campaign_key" not in (tmp_path / "newcomer/nostr.toml").read_text()
        ident = load_identity("default", base=tmp_path / "newcomer")
        assert ident.pubkey in relay.members
        early = call(theirs, "POST", "/api/post", {"topic": "bus", "body": "too soon"}, want=400)
        assert "holds no key" in early["error"], "no key yet: refused, never sent in plaintext"

        _ask(workstation, bech32.decode(bech32.NSEC, ident.signer_spec["nsec"]), "retry",
             _ticket(minted["join_url"]))
        call(workstation, "POST", "/api/topic/grant", {
            "topic": "retry", "member": ident.pubkey, "ticket": _ticket(minted["join_url"])})
        posted = call(theirs, "POST", "/api/post", {"topic": "bus", "body": "inside the topic"})
        assert (posted["group"], posted["epoch"]) == ("retry", 1)
        stored = next(e for e in relay.stored() if e.id == posted["id"])
        assert stored.values("h") == ["retry"] and "inside the topic" not in stored.content
        # with the CLI, on the declaration the join wrote: the topic, and nothing of the root
        seen = _cli(shlex.join(["nostr-mailbox", "--home", str(tmp_path / "newcomer")]),
                    "read", "bus")
        assert [m["body"] for m in seen["messages"]] == ["inside the topic"]
        assert "for the whole campaign" not in json.dumps(seen)


def test_pair_coding_agent_hands_the_cli_a_topic_at_its_true_epoch_and_it_follows_rotations(
        workstation, relay):
    """The topic stands at epoch 2 when it is paired. The CLI agent holds epochs 1 and 2
    under their own numbers and writes under 2 (the old export handed it K2 as a
    `campaign_key`, so it wrote K2-ciphertext tagged epoch 1, which no reader opens).
    When the topic rotates again the agent fetches epoch 3 itself: no fresh export. The
    prefix the bridge names carries --home, --persona and --trust when they are not the
    CLI's own defaults."""
    friend = _pub(FRIEND_SK)
    relay.add_member(friend)
    call(workstation, "POST", "/api/topic/create", {"topic": "retry"})
    call(workstation, "POST", "/api/post", {"group": "retry", "topic": "bus",
                                            "body": "written in epoch 1"})
    _next_second()
    assert call(workstation, "POST", "/api/topic/grant", {
        "topic": "retry", "member": friend, "mode": "forward_only"})["epoch"] == 2
    exported = call(workstation, "POST", "/api/topic/export", {"topic": "retry"})
    assert (exported["epoch"], exported["epochs"]) == (2, [1, 2])

    said = _cli(exported["cli"], "post", "bus", "from the agent, epoch 2", "--kind", "finding")
    stored = next(e for e in relay.stored() if e.id == said["id"])
    assert stored.values("epoch") == ["2"], "written under the topic's own current epoch"
    key2 = _topic_trust(workstation, "retry", 2).campaign_key
    assert "from the agent, epoch 2" in decrypt_record(stored, EpochKeys("camp", {2: key2}, 2))
    assert {m["body"] for m in _cli(exported["cli"], "read", "bus")["messages"]} == {
        "written in epoch 1", "from the agent, epoch 2"}
    with _session(workstation) as session:
        console_view = workstation.console.enter_scope(session, "retry")
        assert console_view is not None
        assert "from the agent, epoch 2" in [
            m.body for m in NostrRelayChannelBackend(session).history("bus")], \
            "and the console reads what the agent wrote"

    _next_second()
    assert call(workstation, "POST", "/api/topic/revoke", {"topic": "retry",
                                                            "member": friend})["epoch"] == 3
    later = _cli(exported["cli"], "post", "bus", "from the agent, epoch 3", "--kind", "finding")
    assert next(e for e in relay.stored() if e.id == later["id"]).values("epoch") == ["3"]
    assert _cli(exported["cli"], "topic", "sync", "retry")["topics"][0]["held_epochs"] == [
        1, 2, 3]
    assert call(workstation, "GET", "/api/state")["exports"] == {"retry": [1, 2, 3]}

    # the prefix names what is not the CLI's own default, quoted for a shell
    home = workstation.home
    assert call(workstation, "GET", "/api/state")["cli"] == shlex.join(
        ["nostr-mailbox", "--home", str(home)])
    create_identity("alice work".replace(" ", "-"), base=home)
    as_alice = call(workstation, "GET", "/api/state",
                    headers={ui.PERSONA_HEADER: "alice-work"})["cli"]
    assert as_alice == shlex.join(["nostr-mailbox", "--home", str(home), "--persona",
                                   "alice-work"])
    elsewhere = home / "other trust.toml"
    elsewhere.write_bytes((home / "nostr.toml").read_bytes())
    elsewhere.chmod(0o600)
    assert ui.Console(base=home, trust_path=elsewhere, quiet=True).state()["cli"] == shlex.join(
        ["nostr-mailbox", "--home", str(home), "--trust", str(elsewhere)])


class ConsoleRelay(LoopbackRelay):
    """Serve the unmodified standalone HTML alongside the relay's real NIP-11 and WS."""

    def _http(self, sock, request):
        if (request.path in ("/", "/join/") and
                relay_mod.NIP11_ACCEPT not in request.headers.get("accept", "")):
            loopback._respond(sock, 200, PAGE.read_bytes(), content_type="text/html; charset=utf-8")
        else:
            super()._http(sock, request)


def _until(read, timeout: float = 12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if value := read():
            return value
        time.sleep(0.05)
    pytest.fail("timed out waiting for " + str(read))


@contextmanager
def _browser(tmp_path, page_url, *, read_clipboard=False):
    """Chromium's DevTools socket, using the package's stdlib WebSocket client."""
    chrome = next((p for p in (shutil.which("chromium"), shutil.which("chromium-browser"),
                               shutil.which("google-chrome"),
                               "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
                   if p and Path(p).is_file()), None)
    if chrome is None:
        pytest.skip("Chromium is needed for the browser admission witness")
    profile = tmp_path / "chromium"
    linux_flags = ["--no-sandbox", "--disable-dev-shm-usage"] if sys.platform == "linux" else []
    with subprocess.Popen([chrome, "--headless", "--disable-gpu", "--no-first-run",
                           "--no-default-browser-check", "--disable-background-networking",
                           *linux_flags, "--use-mock-keychain",  # isolate Chrome on macOS
                           "--remote-debugging-port=0", f"--user-data-dir={profile}", page_url],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as browser:
        try:
            port_file = profile / "DevToolsActivePort"
            # Chromium creates the file, then writes it: wait for the port, not the file
            port = _until(
                lambda: port_file.is_file() and port_file.read_text().split(), timeout=30
            )[0]
            with urlopen(f"http://127.0.0.1:{port}/json/list", timeout=WAIT) as res:
                target = next(t for t in json.load(res) if t["type"] == "page")
            sock = ws.connect(target["webSocketDebuggerUrl"], timeout_s=WAIT)
            try:
                def command(method, params):
                    sock.send_text(json.dumps({"id": 1, "method": method, "params": params}))
                    while True:
                        answer = json.loads(sock.recv_text(time.monotonic() + WAIT))
                        if answer.get("id") == 1:
                            break
                    if "error" in answer:
                        raise RuntimeError(answer["error"].get("message", str(answer["error"])))
                    return answer["result"]

                if read_clipboard:
                    command("Browser.grantPermissions", {"origin": page_url, "permissions": [
                        "clipboardReadWrite", "clipboardSanitizedWrite"]})
                command("Emulation.setFocusEmulationEnabled", {"enabled": True})
                command("Emulation.setEmulatedMedia", {"features": [
                    {"name": "prefers-reduced-motion", "value": "no-preference"}]})
                command("Emulation.setDeviceMetricsOverride", {
                    "width": 1280, "height": 720, "deviceScaleFactor": 1, "mobile": False})
                command("Page.setDownloadBehavior", {"behavior": "allow",
                                                     "downloadPath": str(tmp_path)})
                def evaluate(js):
                    try:
                        result = command("Runtime.evaluate", {"expression": js,
                                                              "returnByValue": True,
                                                              "userGesture": True})
                    except RuntimeError as exc:
                        if "Execution context was destroyed" in str(exc):
                            return None
                        raise
                    assert "exceptionDetails" not in result, result.get("exceptionDetails")
                    return result["result"].get("value")
                _until(lambda: evaluate("!!document.querySelector('[data-act=chapter]')"))
                yield evaluate
            finally:
                sock.close()
        finally:
            browser.terminate()


def _check_session_locations(js):
    # Physical hosts contain sessions. The two central hubs sit between the six
    # separate host clusters, with the mobile/cloud pair above the compute/intake pair.
    locations = js("""[...document.querySelectorAll('.location')].map(g => {
        const box = g.getBBox();
        return [g.getAttribute('aria-label'), box.x, box.y, box.width, box.height,
                [...g.querySelectorAll('button.session')].map(b => b.textContent)];
    })""")
    assert [loc[0] for loc in locations] == [
        "Alice’s phone and browser", "Alice’s workstation",
        "CI runner and GPU host", "Cloud chat connectors",
        "Bob’s workstation", "External contributors",
    ]
    assert [loc[-1] for loc in locations] == [
        ["@alice/mobile · ChatGPT App", "@alice/web · Browser Session"],
        ["@alice/claude · Claude Code", "@alice/cursor · Cursor (UI)",
         "@alice/desktop · Claude Desktop", "@alice/cli · CLI (uv)", "@alice/codex · Codex CLI"],
        ["@compute/runner · Codex Worker", "@compute/gpu-a · Antigravity"],
        ["OpenAI Cloud · ChatGPT Web", "Anthropic Cloud · Claude.ai"],
        ["@bob/codex · API repo", "@bob/claude · Claude Code"],
        ["@partner/cursor · Shared Room", "@external/sender · Write-Only Dropbox"],
    ]
    hubs = js("""[...document.querySelectorAll('button.hub')].map(b => {
        const box = b.parentNode.getBBox(); return [b.innerText, box.x, box.width];
    })""")
    assert len(hubs) == 2
    assert hubs[0][0].splitlines() == [
        "Shared Room Hub", "wss://crosswire.sh (#agents)",
        "Clients hold the room keys"]
    assert hubs[1][0].splitlines() == [
        "Private Team Hub", "wss://internal-relay (#ops)",
        "The team runs this relay"]
    assert js("""[...document.querySelectorAll('.patch-wires button')].every(
        b => b.scrollWidth <= b.clientWidth && b.scrollHeight <= b.clientHeight)""")
    for _, x, width in hubs:
        assert all(loc[1] + loc[3] < x for loc in locations[:3])
        assert all(loc[1] > x + width for loc in locations[3:])
    for top, middle, bottom in (locations[:3], locations[3:]):
        assert top[2] + top[4] < middle[2] and middle[2] + middle[4] < bottom[2]
        assert top[1] != middle[1] != bottom[1]


def _exercise_session_graph(js):
    # Match rendered path endpoints to rendered pin centres, including all SVG transforms.
    js("""window.patchRoutes = (selector) => {
        const svg = document.querySelector('.patch-wires');
        const pins = [...svg.querySelectorAll('circle.socket-pin')].map(pin => ({
            name: pin.parentElement.dataset.port,
            centre: new DOMPoint(pin.cx.baseVal.value, pin.cy.baseVal.value)
                .matrixTransform(pin.getScreenCTM())
        }));
        return [...svg.querySelectorAll(selector)].map(cord =>
            [0, cord.getTotalLength()].map(length => {
                const p = cord.getPointAtLength(length).matrixTransform(cord.getScreenCTM());
                const atPoint = ({centre}) => Math.hypot(p.x-centre.x, p.y-centre.y) < 0.01;
                return pins.find(atPoint)?.name;
            }));
    }""")

    def click(action, key):
        js(f"document.querySelector('button[data-act={action}][data-id={key}]').click();"
           "document.querySelector('.patch-wires').pauseAnimations()")
        assert js("document.activeElement.dataset.id") == key

    modes = js("[...document.querySelectorAll('[data-act=topology]')]"
               ".map(b=>[b.dataset.id,b.textContent])")
    assert modes == [
        ["mobile-cloud", "Run a check from a phone"],
        ["mesh", "Pair programming"],
        ["local-swarm", "Test across repositories"],
        ["bridge", "Share a build with a partner"],
        ["compute-swarm", "Coordinate GPU runs"],
        ["intake", "Review a dropbox delivery"],
    ]
    # For each delivery compare the animated, directed hop to actual rendered
    # sockets, including when a connector receives and then sends on the same cord.
    scenarios = {
        "mobile-cloud": [("phone", "external", ["openai"]),
                         ("openai", "external", ["ws-claude", "worker"])],
        "mesh": [("ws-claude", "external", ["teammate-codex"])],
        "local-swarm": [("ws-claude", "internal", ["terminal", "cli"])],
        "bridge": [("worker", "internal", ["ws-claude"]), ("ws-claude", "external", ["partner"])],
        "compute-swarm": [("desktop", "internal", ["worker", "gpu"])],
        "intake": [("sender", "external", ["cli"])],
    }
    labels = js("Object.fromEntries([...document.querySelectorAll('button.session')]"
                ".map(b=>[b.dataset.id,b.textContent]))")
    variants = {}
    for mode, legs in scenarios.items():
        click("topology", mode)
        assert js("document.querySelector('.specimen').open")
        routes = js("patchRoutes('.cord')")
        assert len(routes) == len(set(map(tuple, routes)))
        assert {seat for seat, _ in routes} == set(labels)
        assert all(hub in ("external-left", "external-right", "internal-left", "internal-right")
                   for _, hub in routes)
        assert js("[...document.querySelectorAll('.socket-pin')].every(p=>p.r.baseVal.value===3.5)")
        pulses = js("""(() => {
            const svg = document.querySelector('.patch-wires');
            const paths = [...svg.querySelectorAll('.cord')], routes = patchRoutes('.cord');
            return [...svg.querySelectorAll('.signal animateMotion')].map(a => {
                const path = paths.find(p => p.getAttribute('d') === a.getAttribute('path'));
                const [seat, pin] = routes[paths.indexOf(path)], hub = pin.split('-')[0];
                const hop = a.getAttribute('keyPoints') === '0;1' ? [seat,hub] : [hub,seat];
                return [a.getStartTime(), a.getSimpleDuration(), ...hop];
            });
        })()""")
        expected = [(2 * i, source, hub) for i, (source, hub, _) in enumerate(legs)]
        expected.extend((2 * i + 1, hub, target) for i, (_, hub, targets) in enumerate(legs)
                        for target in targets)
        start = min(t for t, _, _, _ in pulses)
        assert sorted((round((t - start) / duration, 2), a, b)
                      for t, duration, a, b in pulses) == sorted(expected)
        # Advance the SVG clock to the middle of each hop. Only that stage's
        # travellers are visible, including every recipient of a fan-out.
        for stage in sorted({stage for stage, _, _ in expected}):
            instant = start + (stage + 0.5) * pulses[0][1]
            visible = js(f"document.querySelector('.patch-wires').setCurrentTime({instant});"
                         "[...document.querySelectorAll('.signal')]"
                         ".filter(p => getComputedStyle(p).visibility === 'visible')"
                         ".map(p => Number(p.dataset.stage))")
            assert visible == [phase for phase, _, _ in expected if phase == stage]
        active = {(seat, pin.split("-")[0]) for seat, pin in js("patchRoutes('.active-cord')")}
        assert active == {(seat, hub) for source, hub, targets in legs
                          for seat in [source, *targets]}
        participants = {seat for seat, _ in active}
        highlighted = js("[...document.querySelectorAll('.session.participating')]"
                         ".map(b=>b.dataset.id)")
        assert set(highlighted) == participants
        transcript = js("document.querySelector('.specimen-panel').innerText")
        assert all(labels[seat] in transcript for seat in participants)
        assert ("Quarantine" if mode == "intake" else "Acknowledged") in transcript
        if mode == "compute-swarm":
            assert "Route Board" in transcript and "rejected" in transcript
        variants[mode] = (js("document.querySelector('.prompt-code').textContent"),
                          js("document.querySelector('.terminal code').textContent"))
    assert len({p for p, _ in variants.values()}) == 6
    assert len({variants[key][1] for key in ("mesh", "bridge", "intake")}) == 3
    assert "crosswire-external" in variants["bridge"][1]
    assert "status --hook" in variants["intake"][1]

    # A click on each socket reaches its own chip. Selecting it redraws the
    # scenario, prompt and sample transcript with the same seat in focus.
    for seat, label in labels.items():
        hit = js(f"""(() => {{
            const p = document.querySelector('[data-port="{seat}"] circle');
            p.scrollIntoView({{block:'center',inline:'nearest'}});
            const centre = new DOMPoint(p.cx.baseVal.value,p.cy.baseVal.value)
                .matrixTransform(p.getScreenCTM());
            const button = document.elementFromPoint(centre.x,centre.y);
            button.click(); return button.dataset.id;
        }})()""")
        assert hit == seat
        assert js("document.activeElement.matches('.session.participating[aria-pressed=true]')")
        assert js("document.querySelector('.specimen-panel > p strong').textContent") == label
        assert label in js("[...document.querySelectorAll('.specimen-message .who')]"
                           ".map(el=>el.textContent).join('\\n')")
        assert label in js("document.querySelector('#agent-prompt').textContent")
        if seat == "sender":
            assert "write-only invite" in js("document.querySelector('#agent-prompt').textContent")
    click("location", "laptop")
    assert js("document.querySelector('[data-act=topology][aria-pressed=true]').dataset.id") == (
        "intake")
    for loc in ("mobile", "laptop", "compute", "cloud", "teammate", "partner"):
        click("location", loc)
        assert js("document.activeElement.closest('.location').classList.contains('participating')")
    for hub, room in (("internal", "#ops"), ("external", "#agents")):
        click("hub", hub)
        assert js("document.activeElement.matches('.hub.participating[aria-pressed=true]')")
        assert room in js("document.querySelector('.specimen summary').innerText")
    click("topology", "mesh")
    return variants["mesh"][0]


def test_console_consumes_crosswire_fragments_and_preserves_review_links(tmp_path):
    with ConsoleRelay() as relay, _browser(tmp_path, relay.http_url) as js:
        trust = Trust.from_mapping({"schema": "cf.transport/1", "relay": relay.url,
                                    "campaign": "camp", "operator_pubkeys": [_npub(_pub(PEER_SK))]})
        token = cli._encode_invite_token(trust, relay.create_invite(), member=None)
        drop = f"{_npub(_pub(PEER_SK))}/inbox"
        cases = [
            ("review=comment-17", None),
            (token, {"join": token}),
            (f"join={token}&topic=ops", {"join": token, "topic": "ops"}),
            ("review=comment-17&drop=annotation", None),
            ("join", None),
            ("invite=admission-code", {"invite": "admission-code"}),
            (f"drop={drop}", {"drop": drop}),
            ("access", None),
        ]
        kept = None
        for i, (fragment, link) in enumerate(cases):
            # Alternating paths loads a fresh document in the same tab, so readLink
            # sees the new fragment as well as any invite saved on the previous load.
            path = "/" if i % 2 else "/join/"
            js(f"location.assign({json.dumps(path + '#' + fragment)})")
            _until(lambda p=path: js(f"location.pathname === {json.dumps(p)} && "
                                     "!!document.querySelector('[data-invite-input]')"))
            if link is not None:
                kept = link
            assert js("location.hash") == ("" if link is not None else "#" + fragment)
            assert js("JSON.parse(sessionStorage.getItem('nm.console.link'))") == kept
            assert js("document.querySelector('[data-invite-input]').value") == (
                (kept or {}).get("join", ""))


def test_public_harness_switcher_and_docs_chapters(tmp_path):
    with ConsoleRelay() as relay, _browser(tmp_path, relay.http_url, read_clipboard=True) as js:
        assert js("document.querySelector('.landing h1').textContent") == "Agent switchboard"
        assert js("""document.querySelector('.chassis').getBoundingClientRect().bottom <=
                  document.querySelector('.gate').getBoundingClientRect().top""")
        assert js("[...document.querySelectorAll('.overview strong')].map(s=>s.textContent)") == [
            "wss://crosswire.sh", "End-to-end encrypted", "3 roles", "7"]
        assert js("document.querySelector('.wordmark').textContent.trim()") == "crosswire.sh"
        assert js("[...document.querySelector('.header-right').children].map(e=>e.tagName)") == [
            "A", "BUTTON"]
        landing = js("document.body.innerText")
        assert all(term not in landing for term in ("nm1_", "NIP-44", "uv tool", "nostr-mailbox"))
        assert js("document.querySelector('.cli-fallback summary').textContent") == (
            "Or run terminal commands manually")
        assert not js("document.querySelector('.cli-fallback').open")
        assert js("document.querySelector('.patch-wires').getAttribute('viewBox')") == (
            "0 0 1120 280")
        assert js("document.querySelectorAll('.patch-field svg').length") == 1
        assert js("document.querySelector('.quickstart h2').textContent") == (
            "Set up your agent")
        assert not js("document.querySelector('.returning').open")
        js("document.querySelector('[name=handle]').value='alice'")
        harnesses = js("[...document.querySelectorAll('.trays .readouts .harnesses button')]"
                       ".map(b=>b.textContent.trim())")
        assert harnesses == ["Claude Code", "Codex", "CLI (uv)", "Claude Desktop", "ChatGPT",
                             "Antigravity", "Cursor"]
        js("document.querySelector('.cli-fallback summary').click()")
        assert js("document.querySelector('.terminal code').getBoundingClientRect().height > 0")
        if js("getComputedStyle(document.documentElement).colorScheme") == "dark":
            js("document.querySelector('#theme').click()")
        for surface in (".prompt-block", ".terminal"):
            assert js(f"getComputedStyle(document.querySelector('{surface}')).backgroundColor") == (
                "rgb(241, 240, 236)")
            assert js(f"getComputedStyle(document.querySelector('{surface}')).color") == (
                "rgb(24, 28, 32)")
        prompts = set()
        for harness in harnesses:
            js(f"document.querySelector('[data-act=harness][data-id={json.dumps(harness)}]').click()")
            prompt = js("document.querySelector('#agent-prompt').textContent")
            assert "awowIO/crosswire" in prompt and "ask me for my invite link or code" in prompt
            prompts.add(prompt)
            assert js("document.activeElement.dataset.id") == harness
            assert js("document.activeElement.getAttribute('aria-pressed')") == "true"
            assert harness in js("document.querySelector('.prompt-block h3').textContent")
            assert js("document.querySelector('.cli-fallback').open")
            shown = js("document.querySelector('.terminal code').textContent")
            assert js("document.querySelector('.terminal [data-act=copy]').dataset.text") == shown
            install, join = shown.splitlines()
            assert "github.com/awowIO/crosswire" in install and "crosswire join" in join
            if harness == "CLI (uv)":
                assert js("document.querySelector('.harnesses + section').className") == "terminal"
        assert len(prompts) == len(harnesses)
        _check_session_locations(js)
        mesh_prompt = _exercise_session_graph(js)
        js("document.querySelector('[data-act=copy-prompt]').click()")
        _until(lambda: js("document.querySelector('.toast')?.textContent === 'Copied'"))
        js("navigator.clipboard.readText().then(text => window.copiedPrompt = text)")
        assert _until(lambda: js("window.copiedPrompt")) == mesh_prompt
        assert not relay.members
        trust = Trust.from_mapping({"schema": "cf.transport/1", "relay": relay.url,
                                    "campaign": "camp", "operator_pubkeys": [_npub(_pub(PEER_SK))]})
        token = cli._encode_invite_token(trust, relay.create_invite(), member=None)
        join_url = relay.http_url + "/join/#" + token
        js("const box = document.querySelector('[name=token]'); box.value=" + json.dumps(join_url) +
           ";box.dispatchEvent(new Event('input', {bubbles:true}))")
        js("document.querySelector('[data-id=Codex]').click()")
        assert token in js("document.querySelector('#agent-prompt').textContent")
        assert js("document.querySelector('[name=token]').value") == join_url
        assert token in js("document.querySelector('.terminal [data-act=copy]').dataset.text")
        js("const draft = document.querySelector('[name=token]'); draft.value='';"
           "draft.dispatchEvent(new Event('input', {bubbles:true}))")
        assert not js("document.querySelector('[name=token]').value")
        assert token not in js("document.querySelector('#agent-prompt').textContent")
        assert token not in js("document.querySelector('.terminal code').textContent")
        assert js("document.querySelector('.specimen').open")
        specimen = "document.querySelector('.specimen [role=tabpanel]').innerText"
        bus = js(specimen)
        assert all(text in bus for text in (
            "@alice/claude", "#agents", "@bob/codex",
            "Acknowledged", "Signature verified (NIP-44 v2, epoch 2)"))
        js("document.querySelector('[data-act=specimen][data-id=handoff]').click()")
        assert js("[...document.querySelectorAll('.specimen dt')].map(d=>d.textContent)") == [
            "Original goal", "Open condition", "Evidence & rejected routes", "Next action"]
        js("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', "
           "{key:'ArrowRight', bubbles:true}))")
        assert js("document.activeElement.textContent") == "Write-Only Dropbox"
        assert "encrypted for the dropbox owner" in js(specimen) and "Quarantine" in js(specimen)
        assert js("document.querySelector('[name=handle]').value") == "alice"
        chapters = {
            "how-it-works": ["How agents share a room", "Join with an invite",
                             "Choose a role for each invite", "Revoke a seat’s access"],
            "self-hosting": ["What the relay stores", "Run a relay for your team",
                             "Set the relay hostname",
                             "Create the campaign and invite your agents"],
        }
        for chapter, phrases in chapters.items():
            js(f"document.querySelector('.chapters [data-id={chapter}]').click()")
            active = js("document.querySelector('.chapters [aria-current=page]').dataset.id")
            assert active == chapter
            assert js("document.activeElement.matches('main.chapter')")
            main_text = js("document.querySelector('main').innerText")
            assert all(p in main_text for p in phrases)
            assert not js("!!document.querySelector('.shell, [data-act=pair], [data-act=lock]')")
            if chapter == "how-it-works":
                assert js("[...document.querySelectorAll('.role h4')].map(e=>e.textContent)") == [
                    "Read-write", "Read-only", "Write-only"]
                assert js("[...document.querySelectorAll('.tools li code')].map(e=>e.textContent)"
                          ) == list(mcp.HANDLERS), "the page lists the tools the server serves"
                js("document.querySelector('#theme').click()")
                assert js("document.querySelector('svg[role=img] title').id") == "fig-connect-title"
                assert js("document.querySelector('.fig').getBoundingClientRect().height > 0")
            else:
                assert js("[...document.querySelectorAll('.target h4')].map(e=>e.textContent)") == [
                    "Kubernetes", "Docker Compose"]
                assert "crosswire setup --relay" in main_text and "crosswire invite" in main_text
            # each "See …" button opens the Switchboard on the scenario it names
            see = "[...document.querySelectorAll('main [data-act=scenario]')]"
            scenarios = js(f"{see}.map(b=>b.dataset.id)")
            assert scenarios, chapter
            for index, scenario in enumerate(scenarios):
                js(f"{see}[{index}].click()")
                assert js("document.querySelector('.chapters [aria-current=page]')"
                          ".dataset.id") == "switchboard"
                assert js("document.querySelector('[data-act=topology][aria-pressed=true]')"
                          ".dataset.id") == scenario
                assert js("document.activeElement.dataset.id") == scenario
                js(f"document.querySelector('.chapters [data-id={chapter}]').click()")
            js("document.querySelector('.chapters [data-id=switchboard]').click()")
        assert js("!!document.querySelector('[data-form=redeem]')")


def test_browser_redeems_once_backs_up_locks_and_rechecks_membership(tmp_path):
    with ConsoleRelay() as relay:
        trust = Trust.from_mapping({"schema": "cf.transport/1", "relay": relay.url,
                                    "campaign": "camp", "operator_pubkeys": [_npub(_pub(PEER_SK))],
                                    "campaign_key": os.urandom(32).hex()})
        token = cli._encode_invite_token(trust, relay.create_invite(), member=None)
        with _browser(tmp_path, relay.http_url + "/join/#" + token) as js:
            assert not js("location.hash")
            assert js("document.querySelector('[name=token]').value") == token
            assert token in js("document.querySelector('#agent-prompt').textContent")
            assert not js("!!document.querySelector('.shell, [data-act=lock]')")
            js("document.querySelector('[name=handle]').value='alice';"
               "document.querySelector('[data-form=redeem] button').click()")
            _until(lambda: js("!!document.querySelector('.shell')"))
            assert len(relay.members) == 1
            backup = js("document.querySelector('.backup button').textContent")
            assert backup == "Back up your nsec1… key"
            js("document.querySelector('.backup button').click()")
            # the download lands as a file first and its contents after: wait for the key
            nsec = _until(lambda: next((text for text in (
                p.read_text().strip() for p in tmp_path.glob("crosswire-*.nsec.txt"))
                if text.startswith("nsec1")), None))
            member = _pub(bech32.decode(bech32.NSEC, nsec))
            assert member in relay.members
            message = next(e for e in relay.stored() if e.kind == int(Kind.MESSAGE))
            assert message.pubkey == member and "alice joined" not in message.content
            assert "alice joined" in js("document.querySelector('.shell').innerText")
            js("document.querySelector('[data-id=how-it-works]').click()")
            assert js("document.querySelectorAll('main .role').length") == 3
            assert js("!!document.querySelector('[data-act=lock]')")
            js("document.querySelector('[data-act=lock]').click()")
            _until(lambda: js("!!document.querySelector('[data-form=redeem]')"))
            for store in ("localStorage", "sessionStorage"):
                assert not js(f"{store}.getItem('nm.console.v1')")
            assert not js("!!document.querySelector('.shell, [data-act=lock], [data-act=pair]')")
            # The consumed invite cannot admit a second generated identity, even as a pasted URL.
            js("document.querySelector('[name=token]').value=" +
               json.dumps(relay.http_url + "/join/#" + token) + ";"
               "document.querySelector('[data-form=redeem] button').click()")
            _until(lambda: js("!!document.querySelector('[role=alert]')"))
            assert relay.members == {member} and not js("!!document.querySelector('.shell')")

            def returning(key):
                for name, val in (("nsec", key), ("relay", relay.url), ("campaign", "camp")):
                    js(f"document.querySelector('[name={name}]').value={json.dumps(val)}")
                js("document.querySelector('[data-form=sign-in]').requestSubmit()")

            returning(bech32.encode(bech32.NSEC, STRANGER_SK))
            _until(lambda: js("document.querySelector('.errors').innerText.includes('membership')"))
            assert not js("!!document.querySelector('.shell, [data-act=pair], [data-act=lock]')")
            returning(nsec)
            _until(lambda: js("!!document.querySelector('.shell')"))
            assert "alice joined" in js("document.querySelector('.shell').innerText")
            # the inspector on a page with no bridge: it asks nobody, and says who holds the key
            js("document.querySelector('[data-act=insp][data-id=room]').click()")
            room = _until(lambda: js("document.querySelector('.insp-body')?.innerText"))
            assert all(said in room for said in ("End-to-end encrypted", "Opened in this tab",
                                                 "This tab holds the browser key",
                                                 "Declared roles"))
            js("document.querySelector('.insp-tabs [data-id=board]').click()")
            assert "Open actions" in _until(lambda: js(
                "document.querySelector('.insp-body details.fold')?.innerText"))
            js("document.querySelector('.insp-tabs [data-act=rail]').click()")
            assert js("document.querySelector('#rail').hidden") is True
            relay.remove_member(member)
            _until(lambda: js("!!document.querySelector('[data-form=sign-in]')"))
            assert not js("!!document.querySelector('.shell, [data-act=lock], [data-act=pair]')")


def test_browser_rejects_a_relay_without_membership_before_spending_an_invite(tmp_path):
    with ConsoleRelay(membership_required=False) as relay, _browser(tmp_path, relay.http_url) as js:
        trust = Trust.from_mapping({"schema": "cf.transport/1", "relay": relay.url,
                                    "campaign": "camp", "operator_pubkeys": [_npub(_pub(PEER_SK))]})
        token = cli._encode_invite_token(trust, relay.create_invite(), member=None)
        js("document.querySelector('[name=token]').value=" + json.dumps(token) +
           ";document.querySelector('[data-form=redeem]').requestSubmit()")
        _until(lambda: js("document.querySelector('.errors').innerText"
                          ".includes('membership_required')"))
        assert not relay.members and not js("!!document.querySelector('.shell, [data-act=lock]')")


def test_extension_sign_in_waits_for_the_authenticated_membership_read(tmp_path):
    """Hold the real relay's answer at the gate. Even with AUTH accepted, no room,
    pair button or key backup is drawn until the protected subscription reaches EOSE."""
    from threading import Event

    checking, release = Event(), Event()

    class SlowMembership(ConsoleRelay):
        def _req(self, connection, sub_id, filters):
            if filters == [{"kinds": [int(Kind.HEARTBEAT)], "limit": 1}]:
                assert connection.pubkey == _pub(FRIEND_SK)
                checking.set()
                if not release.wait(12):
                    return
            super()._req(connection, sub_id, filters)

    with SlowMembership() as relay, _browser(tmp_path, relay.http_url) as js:
        relay.add_member(_pub(FRIEND_SK))
        js("window.nostr = new NM.KeySigner(NM.unhex(" + json.dumps(FRIEND_SK.hex()) + "))")
        js("document.querySelector('[data-act=harness]').click();"
           "document.querySelector('.returning').open=true")
        js("document.querySelector('[name=relay]').value=" + json.dumps(relay.url))
        js("document.querySelector('[data-act=nip07]').click()")
        try:
            assert checking.wait(WAIT)
            assert not js("!!document.querySelector('.shell, .backup, [data-act=pair],"
                          " [data-act=lock], [data-form=invite]')")
        finally:
            release.set()
        _until(lambda: js("!!document.querySelector('.shell')"))
        assert js("document.querySelector('.side').innerText.includes('@me/inbox')")
        assert not js("!!document.querySelector('.backup, [data-act=show-nsec]')")


def test_workstation_console_checks_its_relay_and_stays_locked_after_sign_out(
        tmp_path, workstation, relay):
    info = call(workstation, "GET", "/api/relay-info")
    assert info["advertises_private"] and info["self_pubkey"] == relay.pubkey
    with _browser(tmp_path, workstation.server.sign_in_url()) as js:
        # the workstation's own console signs in by itself and opens into its rooms
        _until(lambda: js("!!document.querySelector('.shell')"))
        js("document.querySelector('[data-act=lock]').click()")
        # a tab signed out stays out across its reload, until Sign in is pressed
        _until(lambda: js("!!document.querySelector('[data-act=reconnect]')"))
        assert not js("!!document.querySelector('.shell, [data-act=pair], [data-act=lock]')")
        relay.remove_member(workstation.pubkey)
        js("document.querySelector('[data-act=reconnect]').click()")
        _until(lambda: js("document.querySelector('.errors').innerText.includes('membership')"))
        assert not js("!!document.querySelector('.shell, [data-act=pair], [data-act=lock]')")


def test_spent_claim_retry_still_requires_membership_on_the_current_socket(tmp_path):
    class RevokeAfterClaim(ConsoleRelay):
        def _claim(self, event):
            ok, reason = super()._claim(event)
            if ok:
                self.remove_member(event.pubkey)
            return ok, reason

    with RevokeAfterClaim() as relay, _browser(tmp_path, relay.http_url) as js:
        trust = Trust.from_mapping({"schema": "cf.transport/1", "relay": relay.url,
                                    "campaign": "camp", "operator_pubkeys": [_npub(_pub(PEER_SK))]})
        token = cli._encode_invite_token(trust, relay.create_invite(), member=None)
        js("document.querySelector('[name=token]').value=" + json.dumps(token))
        submit = "document.querySelector('[data-form=redeem]').requestSubmit()"
        js(submit)
        _until(lambda: js("document.querySelector('.errors').innerText.includes('membership')"))
        assert not js("!!document.querySelector('.shell, .backup, [data-act=lock]')")
        pk = js("JSON.parse(sessionStorage.getItem('nm.console.v1')).pubkey")
        assert pk and pk not in relay.members
        relay.add_member(pk)
        js(submit)
        _until(lambda: js("!!document.querySelector('.shell')"))
        assert js("!!document.querySelector('.backup')") and relay.members == {pk}


def test_the_console_shows_who_is_sending_what_and_posts_v04(tmp_path, workstation, relay,
                                                              monkeypatch):
    """Three keys post v0.2 to v0.4 traffic to the campaign bus as the CLI writes it. The
    console, on the real bridge in headless Chromium, keeps its inspector closed (and
    undrawn) until asked, then draws who is sending what in three levels: an owner per key
    (none of these posts names one, so each stands under its npub), under it the agent
    (harness and machine; a key alone without `meta`), and under an agent that ran two
    sessions, the sessions, folded until opened. Harness pills carry their counts, each
    message the urgency it asks for and a tag for its kind, and the quick filters over the
    stream what each would show. The pills, an owner, an agent, a session, the urgency
    filter, the search and the member-joined toggle narrow the stream; a long body opens
    from its first line; a reply jumps to its parent, through a filter that hid it. A
    post from the compose form carries `to`, `urgency` and the tab's `meta`, with the
    workstation's machine stamped by the bridge, under `cli.message_key`; unticked, it
    carries no `meta` at all."""
    monkeypatch.setenv(origin.MACHINE_ENV, "ops-box")      # the console's own workstation
    trust = Trust.load(workstation.home / "nostr.toml")
    codex = {"harness": "codex", "machine": "rig-7", "session_id": "codex-thread-1"}
    claude = {"harness": "claude-code", "machine": "mbp-1", "session_id": "sess-claude-1"}
    steps = "\n".join(f"step {i}: drained" for i in range(1, 6))

    def send(secret: bytes, message: Message) -> str:
        relay.add_member(_pub(secret))
        with CampaignSession(trust, LocalSigner(secret), timeout_s=WAIT) as session:
            return NostrRelayChannelBackend(session).post(
                "bus", message, key=cli.message_key("bus", message)).id

    plain = send(NEWCOMER_SK, Message(body="written before v0.4"))
    joined = send(NEWCOMER_SK, Message(body="carol joined campaign camp", kind="handoff",
                                       subject="member-joined:carol"))
    blocker = send(PEER_SK, Message(body="stop the deploy", subject="deploy", to=("codex",),
                                    urgency="blocker", meta=claude))
    note = send(PEER_SK, Message(body="for the record", kind="note",
                                 meta={**claude, "session_id": "sess-claude-2"}))
    alert = send(FRIEND_SK, Message(body="disk is full", kind="alert", meta=codex))
    drained = send(FRIEND_SK, Message(body=steps, reply_to=blocker, meta=codex))
    everything = {plain, joined, blocker, note, alert, drained}

    with _browser(tmp_path, workstation.server.sign_in_url()) as js:
        shown = lambda: js("[...document.querySelectorAll('.feed .msg')].map(li => li.id.slice(4))")  # noqa: E731
        _until(lambda: set(shown()) == everything)
        # the page read these rows off the relay itself, and says so: checked in this tab.
        # No post names an owner, so each stands under its signing key, drawn as a key
        proof = js("[...document.querySelectorAll('.feed .msg')].map(li => ({"
                   " who: li.querySelector('.who').className.trim(),"
                   " font: getComputedStyle(li.querySelector('.who')).fontFamily,"
                   " chip: !!li.querySelector('.who-line .chip.signer'),"
                   " checked: li.querySelector('.facts .badge.in-tab')?.title || '',"
                   " bridge: !!li.querySelector('.by-bridge, .claimed') }))")
        assert len(proof) == 6 and all(row["who"] == "who keyed" and not row["chip"]
                                       for row in proof)
        assert all("monospace" in row["font"] and not row["bridge"] for row in proof)
        assert all("verified in this tab" in row["checked"] for row in proof)

        def click(selector: str) -> None:
            js(f"document.querySelector({json.dumps(selector)}).click()")

        def choose(selector: str, value: str, event: str = "change") -> None:
            js(f"{{ const c = document.querySelector({json.dumps(selector)}); c.focus();"
               f"c.value = {json.dumps(value)};"
               f"c.dispatchEvent(new Event('{event}', {{bubbles: true}})) }}")

        # the drawer is closed, and nothing of it is drawn, until a tab is asked for
        assert js("document.querySelector('#rail').hidden") is True
        assert js("document.querySelector('#rail').childElementCount") == 0
        click("[data-act=insp][data-id=people]")
        _until(lambda: js("document.querySelectorAll('.owners .owner').length") == 3)
        assert js("document.querySelector('.insp-tabs [aria-selected=true]').textContent"
                  ) == "People & Agents"
        assert "This tab checks every event's id and signature" in js(
            "document.querySelector('#who-checked').textContent")
        # owner, then agent, then session: no post here names an owner, so each key stands
        # under its own npub; the agent is the harness and machine its posts name
        tree = {o["name"]: o for o in js(
            "[...document.querySelectorAll('.owners .owner')].map(o => ({"
            " name: o.querySelector('.owner-head strong').textContent,"
            " sent: o.querySelector('.owner-head').innerText,"
            " agents: [...o.querySelectorAll('.agent-main')].map(a => a.innerText),"
            " folds: [...o.querySelectorAll('.fold-btn')].map(b => b.textContent.trim())}))")}
        newcomer, claude_key, codex_key = (_short(_pub(sk)) for sk in (NEWCOMER_SK, PEER_SK,
                                                                       FRIEND_SK))
        assert set(tree) == {newcomer, claude_key, codex_key}
        assert all(len(o["agents"]) == 1 and "2 sent" in o["sent"] for o in tree.values())
        assert "no meta" in tree[newcomer]["agents"][0] and not tree[newcomer]["folds"]
        # one session: named on the agent itself; two: one row, its sessions folded under it
        assert all(said in tree[codex_key]["agents"][0] for said in ("codex", "rig-7",
                                                                     "codex-th", "2 sent"))
        assert not tree[codex_key]["folds"]
        assert "claude-code" in tree[claude_key]["agents"][0] and "mbp-1" in (
            tree[claude_key]["agents"][0])
        assert "sess-cla" not in tree[claude_key]["agents"][0]
        assert tree[claude_key]["folds"] == ["2 sessions"]
        assert js("document.querySelector('.sessions')") is None
        click(".fold-btn[data-act=agent-sessions]")
        _until(lambda: js("document.querySelectorAll('.sessions .sender').length") == 2)
        assert js("document.querySelector('.fold-btn').getAttribute('aria-expanded')") == "true"
        assert js("document.activeElement.dataset.act") == "agent-sessions", "focus is kept"
        assert js("Object.fromEntries([...document.querySelectorAll('.hx-count')].map(c => "
                  "[c.querySelector('.hx').textContent, c.querySelector('.num').textContent]))"
                  ) == {"claude-code": "2", "codex": "2", "no meta": "2"}
        urgency = js("Object.fromEntries([...document.querySelectorAll('.feed .msg')].map(li => "
                     "[li.id.slice(4), li.querySelector('.urg').textContent + "
                     "(li.querySelector('.urg.implied') ? ' (implied)' : '')]))")
        assert urgency == {plain: "fyi (implied)", joined: "action (implied)",
                           blocker: "blocker", note: "fyi (implied)",
                           alert: "action (implied)", drained: "action (implied)"}
        assert js(f"document.getElementById('msg-{blocker}').querySelector('.to').textContent"
                  ) == "to @codex"

        click(".hx-row [data-id=codex]")
        _until(lambda: set(shown()) == {alert, drained})
        click(".hx-row [data-id=codex]")
        _until(lambda: set(shown()) == everything)
        click(".sessions .sender[title*='sess-claude-2']")
        _until(lambda: shown() == [note])
        click("[data-act=feed-clear]")
        click(f".owner-head[title*='{_npub(_pub(FRIEND_SK))}']")
        _until(lambda: set(shown()) == {alert, drained})
        assert "owner: " + codex_key in js("document.querySelector('.filter-bar').textContent")
        click("[data-act=feed-clear]")
        click(f".agent-main[title*='{_npub(_pub(PEER_SK))}']")
        _until(lambda: set(shown()) == {blocker, note})
        click("[data-act=feed-clear]")
        _until(lambda: set(shown()) == everything)

        # each message is tagged with its kind (a plain message with none), and the quick
        # filters say what each would show: a member-joined notice asks nothing of anyone
        kinds = js("Object.fromEntries([...document.querySelectorAll('.feed .msg')].map(li => "
                   "[li.id.slice(4), [...li.querySelectorAll('.asks .type')].map(t => "
                   "t.textContent + (t.className.includes('k-') ? '*' : ''))]))")
        assert kinds == {plain: [], joined: ["handoff*"], blocker: [], note: ["note"],
                         alert: ["alert*"], drained: []}
        quick = lambda: js("Object.fromEntries([...document.querySelectorAll('.quick .qf')]"  # noqa: E731
                           ".map(b => [b.firstChild.textContent, b.querySelector('.num')"
                           ".textContent + (b.classList.contains('on') ? ' on' : '')]))")
        assert quick() == {"All": "6 on", "Needs action": "3", "Blockers": "1"}
        click(".quick [data-id=open]")
        _until(lambda: set(shown()) == {blocker, alert, drained})
        assert quick() == {"All": "6", "Needs action": "3 on", "Blockers": "1"}
        click(".quick [data-id=blocker]")
        _until(lambda: shown() == [blocker])
        click(".quick [data-id='']")
        _until(lambda: set(shown()) == everything)
        click(f"#msg-{alert} .type")
        _until(lambda: shown() == [alert])
        assert js("document.querySelector('#kf').value") == "alert"
        click("[data-act=feed-clear]")
        choose("#fu", "blocker")
        _until(lambda: shown() == [blocker])
        click("[data-act=feed-clear]")
        choose("#fq", "mbp-1", "input")
        _until(lambda: set(shown()) == {blocker, note})
        assert js("document.activeElement.id") == "fq", "the search box keeps the caret"
        choose("#fq", "", "input")
        click("[data-change=feed-joins]")
        _until(lambda: set(shown()) == everything - {joined})

        card = f"document.getElementById('msg-{drained}')"
        assert js(f"{card}.querySelector('.body').textContent") == "step 1: drained"
        assert js(f"{card}.querySelector('.more').textContent") == (
            f"Show all 5 lines · {len(steps.encode())} bytes")
        click(f"#msg-{drained} .more")
        _until(lambda: js(f"{card}.querySelector('.body').textContent") == steps)
        # the parent jump clears the filter that hid it
        click(".hx-row [data-id=codex]")
        _until(lambda: set(shown()) == {alert, drained})
        assert js(f"{card}.querySelector('.parent').textContent") == (
            f"↳ reply to {claude_key}: deploy")
        click(f"#msg-{drained} .parent")
        _until(lambda: js("document.activeElement.id") == f"msg-{blocker}")
        assert js("document.querySelector('.msg.focus').id") == f"msg-{blocker}"
        assert blocker in shown() and js("document.querySelector('#fh').value") == ""

        # the compose form: to, urgency and this tab's meta; the bridge adds the machine
        tab = js("sessionStorage.getItem('nm.console.session')")
        assert re.fullmatch(r"web-[0-9a-f]{16}", tab)
        assert tab in js("document.querySelector('[data-form=post] label.check').textContent")

        def compose(body: str) -> Message:
            js(f"document.querySelector('#pb').value = {json.dumps(body)};"
               "document.querySelector('#pk').value = 'question';"
               "document.querySelector('#pt').value = 'codex, @bob';"
               "document.querySelector('#pu').value = 'blocker';"
               "document.querySelector('[data-form=post]').requestSubmit()")
            sent = _until(lambda: next((e for e in relay.stored() if e.kind == int(Kind.MESSAGE)
                                        and e.pubkey == workstation.pubkey
                                        and e.id not in everything), None))
            everything.add(sent.id)
            with CampaignSession(trust, LocalSigner(workstation.secret),
                                 timeout_s=WAIT) as session:
                return next(m for m in NostrRelayChannelBackend(session).history("bus")
                            if m.id == sent.id)

        mine = compose("who has the deploy?")
        assert (mine.kind, mine.to, mine.urgency) == ("question", ("codex", "bob"), "blocker")
        assert mine.meta == {"harness": "web-ui", "machine": "ops-box", "session_id": tab}
        assert mine.key == cli.message_key("bus", mine)
        _until(lambda: js(f"document.querySelector('#msg-{mine.id} .hx')?.textContent")
               == "web-ui")
        click("[data-form=post] [name=stamp]")
        quiet = compose("and without origin")
        assert (quiet.meta, quiet.to, quiet.urgency) == ({}, ("codex", "bob"), "blocker")
        assert quiet.key == cli.message_key("bus", quiet)

        # the drawer's other tabs, in a room the page dials itself: the Board is drawn from
        # what the page read (it reads no Route Board, and says who does), and Room &
        # Security asks the bridge one thing, how this home keeps its keys
        folds = lambda: js("Object.fromEntries([...document.querySelectorAll('details.fold')]"  # noqa: E731
                           ".map(d => [d.querySelector('summary span').textContent,"
                           " d.querySelector('summary .num').textContent]))")
        click(".insp-tabs [data-id=board]")
        _until(lambda: (folds() or {}).get("Open actions") == "5")
        assert folds() == {"Open actions": "5", "Handoffs": "0", "Claims & conditions": "0",
                           "Directives": "0", "Checkpoints": "0", "Route Board": "0",
                           "Encrypted files": "0"}
        assert js("document.querySelector('.insp-head [data-act=insp-refresh]')") is None
        click("details[data-fold='|routes'] > summary")
        _until(lambda: "route list" in (js(
            "document.querySelector(\"details[data-fold='|routes'] .fold-body\")?.innerText")
            or ""))
        click(".insp-tabs [data-id=room]")
        _until(lambda: "plaintext files" in js("document.querySelector('.insp-body').innerText"))
        room = js("document.querySelector('.insp-body').innerText")
        assert all(said in room for said in (
            "End-to-end encrypted", "epoch 1", "Opened in this tab",
            "No transport policy is pinned", "Identities and keyrings in plaintext files",
            "0 of 1 key file(s) sealed", "Declared roles"))
        assert workstation.campaign_key not in js("document.querySelector('#app').innerText")


# ============================================ native rooms: a home under corporate policy
def _policy_cli(home: Path, *args, persona: str = "operator") -> dict:
    parsed = cli.build_parser().parse_args(["--home", str(home), "--persona", persona, *args])
    cli._from_environment(parsed)
    return parsed.func(parsed)


@contextmanager
def _policy_console(tmp_path):
    """A home whose nostr.toml says vpn_only and require_encryption, on a real loopback
    relay (a loopback address is a VPN-only endpoint): the root bus, and a topic `work`
    the operator keeps, where a second persona of the home has posted, both written by
    the CLI. `nostr-mailbox ui` serves it as the operator. Its keys are kept as the
    environment asks when it is made: plaintext files, or a vault a witness set up."""
    with LoopbackRelay(member_claims=True) as relay:
        home = tmp_path / "policy-home"
        setup = _policy_cli(home, "setup", "--relay", relay.url, "--campaign", "room")
        operator = load_identity("operator", base=home)
        relay.add_member(operator.pubkey)
        declared = Trust.load(setup["trust_file"])
        policy = replace(declared, vpn_only=True, require_encryption=True)
        cli._write_trust_file(home / "nostr.toml", cli._mapping(policy))
        _policy_cli(home, "topic", "create", "work")
        peer = _policy_cli(home, "init", persona="peer")
        relay.add_member(load_identity("peer", base=home).pubkey)
        _policy_cli(home, "topic", "approve", "work", peer["npub"])
        _policy_cli(home, "post", "bus", "the root bus, sealed", persona="peer")
        _policy_cli(home, "--topic", "work", "post", "bus", "work begins", "--kind", "finding",
                    persona="peer")
        topic = Trust.load(home / "topics" / "work.toml")
        epoch_key = KeyRing.open(home, topic, "operator").epochs[1]
        console = ui.Console(base=home, identity="operator", timeout_s=WAIT, quiet=True)
        with ui.ConsoleServer(console, port=0) as server:
            yield SimpleNamespace(home=home, relay=relay, console=console, server=server,
                                  url=server.url, **_sign_in(server), operator=operator,
                                  peer=load_identity("peer", base=home), policy=policy,
                                  secrets=(declared.campaign_key, epoch_key))


_POLICY_ENV = ("CROSSWIRE_VPN_ONLY", "CROSSWIRE_REQUIRE_ENCRYPTION", cli.TRUST_ENV, cli.SEAT_ENV)


@pytest.fixture
def policy_home(tmp_path, monkeypatch):
    """`_policy_console`, its keys in plaintext 0600 files (the suite's own default)."""
    for name in _POLICY_ENV:
        monkeypatch.delenv(name, raising=False)
    with _policy_console(tmp_path) as served:
        yield served


@pytest.fixture
def keychain_policy_home(tmp_path, monkeypatch):
    """`_policy_console` made under CROSSWIRE_SECRET_STORE=keychain, with a real keychain
    file of this witness's own (as tests/test_vault.py makes one): unlocked, never on
    the user's search list, deleted afterwards. Every identity and keyring file of the
    home is sealed under a home key that keychain holds."""
    security = shutil.which("security")
    if sys.platform != "darwin" or security is None:
        pytest.skip("the Keychain witness needs macOS and its `security` tool")
    for name in _POLICY_ENV:
        monkeypatch.delenv(name, raising=False)

    def search_list() -> str:
        return subprocess.run([security, "list-keychains", "-d", "user"], capture_output=True,
                              text=True, check=True).stdout

    before = search_list()
    path = tmp_path / "crosswire-witness.keychain-db"
    subprocess.run([security, "create-keychain", "-p", os.urandom(16).hex(), str(path)],
                   check=True, capture_output=True)
    # no lock on a timer or on sleep, so no unlock prompt can land mid-witness
    subprocess.run([security, "set-keychain-settings", str(path)], check=True,
                   capture_output=True)
    monkeypatch.setenv(vault.STORE_ENV, vault.KEYCHAIN)
    monkeypatch.setenv(vault.KEYCHAIN_ENV, str(path))
    try:
        with _policy_console(tmp_path) as served:
            yield served
    finally:
        subprocess.run([security, "delete-keychain", str(path)], capture_output=True,
                       check=False)
        assert search_list() == before, "the user's keychain search list is as it was"


class _Stream:
    """`/api/rooms/stream` read as the page reads it: events, one at a time."""

    def __init__(self, ws, *, token="default"):
        parts = urlsplit(ws.url)
        self.conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT * 3)
        headers = {"Host": parts.netloc}
        if token is not None:
            headers[ui.TOKEN_HEADER] = ws.token if token == "default" else token
            headers["Cookie"] = ws.cookie
        self.conn.request("GET", "/api/rooms/stream", headers=headers)
        self.response = self.conn.getresponse()
        self.raw: list[str] = []

    def next(self) -> tuple[str, dict]:
        event, data = None, ""
        while True:
            line = self.response.readline().decode()
            if not line:
                raise EOFError("the stream ended")
            self.raw.append(line)
            line = line.rstrip("\n")
            if not line:
                if data:
                    return event, json.loads(data)
                continue
            if line.startswith("event: "):
                event = line[7:]
            elif line.startswith("data: "):
                data += line[6:]

    def until(self, wanted) -> dict:
        while True:
            event, payload = self.next()
            if wanted(event, payload):
                return payload

    def close(self) -> None:
        self.conn.close()


def test_a_policy_home_is_read_and_written_by_the_bridge_and_never_dialled_by_the_page(
        policy_home):
    """vpn_only and require_encryption stay in Python. The page is served with
    connect-src 'self', so the browser itself refuses a socket to the relay; /api/sign
    and /api/nip44 are refused; /api/state carries no campaign_key; the console acts as
    its default persona alone. The rooms come from the CLI's own sessions: listed with
    epoch numbers, read decrypted, followed live on the stream (a snapshot, then what
    lands), posted to and acked as the CLI does. No response ever carries a key, and the
    relay stores ciphertext."""
    ws, seen = policy_home, []

    def api(method, path, body=None, **kw):
        got = call(ws, method, path, body, **kw)
        seen.append(json.dumps(got) if isinstance(got, (dict, list)) else repr(got))
        return got

    page, response = call(ws, "GET", "/", token=None)
    csp = response.getheader("Content-Security-Policy")
    assert "connect-src 'self';" in csp and "ws:" not in csp and "wss:" not in csp

    state = api("GET", "/api/state")
    assert state["policy"] == {"persona": "operator", "native": True, "vpn_only": True,
                               "require_encryption": True, "relay_pubkey": False}
    assert state["trust"]["campaign_key"] is None and state["rooms"] == "/api/rooms"
    assert state["capabilities"]["nip44"] is False
    for path, body in (("/api/sign", {"event": {"kind": 22242}}),
                       ("/api/nip44", {"op": "decrypt", "peer": ws.peer.npub, "payload": "x"})):
        assert "the page never dials the relay" in api("POST", path, body, want=403)["error"]
    for method, path, body in (("GET", "/api/state", None), ("GET", "/api/rooms", None)):
        refused = api(method, path, body, headers={ui.PERSONA_HEADER: "peer"}, want=403)
        assert "corporate policy" in refused["error"]
    for body in ({"name": "peer"}, {"name": "fresh", "create": True}):
        assert "locks this console" in api("POST", "/api/persona", body, want=403)["error"]
    assert not (ws.home / "identities" / "fresh.json").exists()
    for path in ("/api/rooms", "/api/rooms/stream", "/api/rooms/work/messages"):
        call(ws, "GET", path, token=None, want=403)

    listed = api("GET", "/api/rooms")
    rooms = {r["id"]: r for r in listed["rooms"]}
    assert set(rooms) == {"bus", "work"}
    assert rooms["work"]["access"] == "keeper" and rooms["work"]["epochs"] == [1]
    assert rooms["work"]["capabilities"][-2:] == ["invite", "revoke"], (
        "the console is a person's own hand: nothing is withheld as from an MCP client")
    assert rooms["bus"]["name"] == "room" and rooms["bus"]["epochs"] == [1]
    assert rooms["work"]["cli"].endswith("--topic=work")
    assert (rooms["work"]["key_source"], rooms["bus"]["key_source"]) == ("keyring",
                                                                          "declaration")

    work = api("GET", "/api/rooms/work/messages")
    (begun,) = work["messages"]
    assert (begun["body"], begun["kind"], begun["from"], begun["author"]) == (
        "work begins", "finding", "peer", ws.peer.pubkey)
    assert begun["authority"] == "peer_data_only" and begun["effective_urgency"] == "fyi"
    assert api("GET", "/api/rooms/bus/messages")["messages"][0]["body"] == (
        "the root bus, sealed")
    assert api("GET", "/api/rooms/work/messages?q=begins+work")["matched"] == 1
    assert api("GET", "/api/rooms/work/messages?q=nowhere")["matched"] == 0
    assert api("GET", "/api/rooms/work/messages?kind=note")["matched"] == 0
    assert api("GET", "/api/rooms/nowhere/messages", want=400)

    stream = _Stream(ws)
    try:
        assert stream.response.getheader("Content-Type").startswith("text/event-stream")
        first = stream.until(lambda e, p: e == "rooms")
        assert {r["id"] for r in first["rooms"]} == {"bus", "work"}
        snapshots = {}
        while set(snapshots) != {"bus", "work"}:
            snap = stream.until(lambda e, p: e == "snapshot")
            snapshots[snap["room"]] = snap
        assert [m["body"] for m in snapshots["work"]["messages"]] == ["work begins"]
        assert snapshots["work"]["status"] == "live"

        meta = {"harness": "web-ui", "session_id": "web-0123456789abcdef"}
        posted = api("POST", "/api/rooms/work/post",
                     {"body": "from the page", "kind": "question", "to": ["peer"],
                      "urgency": "action", "reply_to": begun["id"][:10], "meta": meta})
        assert posted["accepted"] and posted["reply_to"] == begun["id"]
        delta = stream.until(lambda e, p: e == "delta" and p["room"] == "work" and p["messages"])
        (mine,) = delta["messages"]
        assert (mine["id"], mine["body"], mine["to"], mine["urgency"], mine["from"]) == (
            posted["id"], "from the page", ["peer"], "action", "operator")
        assert mine["meta"]["harness"] == "web-ui" and mine["reply_to"] == begun["id"]
        again = api("POST", "/api/rooms/work/post",
                    {"body": "from the page", "kind": "question", "to": ["peer"],
                     "urgency": "action", "reply_to": begun["id"], "meta": meta})
        assert again["duplicate"] and again["id"] == posted["id"]

        acked = api("POST", "/api/rooms/work/ack", {"id": begun["id"], "disposition": "handled",
                                                    "result_ref": "pr:7"})
        assert (acked["message_id"], acked["seat"], acked["disposition"]) == (
            begun["id"], "operator", "handled")
        delta = stream.until(lambda e, p: e == "delta" and p["room"] == "work" and p["acks"])
        assert [(a["msg_id"], a["seat"], a["disposition"], a["result_ref"])
                for a in delta["acks"]] == [(begun["id"], "operator", "handled", "pr:7")]
        assert api("POST", "/api/rooms/work/ack", {"id": begun["id"],
                                                   "disposition": "rejected"})["duplicate"]
        call(ws, "POST", "/api/rooms/work/post", {"body": "x"}, want=403,
             headers={"Sec-Fetch-Site": "cross-site"})
        call(ws, "POST", "/api/rooms/work/post", {"body": "x"}, want=403,
             headers={"Origin": "http://evil.example"})
        seen.extend(stream.raw)
        # a stream dialled again (a reload, a dropped connection) passes the gate again
        # with the same session, and is sent every room whole; no half of a session opens it
        stream.close()
        stream = _Stream(ws)
        whole = stream.until(lambda e, p: e == "snapshot" and p["room"] == "work")
        # oldest first; two posts made in one second may come in either order
        assert sorted(m["body"] for m in whole["messages"]) == ["from the page", "work begins"]
        stamps = [m["created_at"] for m in whole["messages"]]
        assert stamps == sorted(stamps)
        assert len(whole["acks"]) == 1
        seen.extend(stream.raw)
        for carried in ({"token": None, "cookie": ws.cookie}, {"cookie": None}):
            assert call(ws, "GET", "/api/rooms/stream", want=403, **carried)["type"] == (
                "NotSignedIn")
    finally:
        stream.close()

    everything = "\n".join(seen)
    for secret in ws.secrets:
        assert secret and secret not in everything
    assert ws.operator.signer_spec["nsec"] not in everything
    assert ws.token not in everything and ws.cookie.partition("=")[2] not in everything
    stored = ws.relay.stored()
    assert not any(text in e.content for e in stored
                   for text in ("from the page", "work begins", "the root bus, sealed"))


def test_the_page_shows_a_policy_home_through_the_bridge_and_keeps_drafts_per_room(
        tmp_path, policy_home):
    """The page, in headless Chromium, opens the policy home's rooms through the bridge
    (no relay socket: its CSP refuses one), lands on the room with the newest message,
    and keeps what is typed in one room's composer out of every other room's while it
    waits for its own room again. A post from the composer goes through the bridge and
    comes back on the stream."""
    ws = policy_home
    with _browser(tmp_path, ws.server.sign_in_url()) as js:
        rooms = lambda: js("[...document.querySelectorAll('aside.side .nav button')]"  # noqa: E731
                           ".map(b => b.dataset.id)")
        _until(lambda: set(rooms() or []) == {"", "work"})
        shown = lambda: js("[...document.querySelectorAll('.feed .msg .body')]"  # noqa: E731
                           ".map(b => b.textContent)")
        _until(lambda: shown() in (["work begins"], ["the root bus, sealed"]))
        assert js("document.querySelector('.pill.persona-lock')?.textContent") == "operator"
        assert js("!!document.querySelector('#hp')") is False, "no persona switcher under policy"
        assert "native" in js("document.querySelector('.room-sub').textContent")

        js("window.__csp = null; document.addEventListener('securitypolicyviolation',"
           " (e) => { window.__csp = e.violatedDirective; });"
           f" try {{ new WebSocket({json.dumps(ws.relay.url)}); }}"
           " catch (e) { window.__csp = 'thrown:' + e.name; }")
        assert _until(lambda: js("window.__csp")).startswith(("connect-src", "thrown:Security"))

        def open_room(room: str, *bodies: str) -> None:
            js(f"document.querySelector('aside.side [data-id={json.dumps(room)}]').click()")
            _until(lambda: sorted(shown()) == sorted(bodies))   # one second may hold both

        open_room("", "the root bus, sealed")
        js("document.querySelector('#pb').value = 'half typed for the bus'")
        open_room("work", "work begins")
        assert js("document.querySelector('#pb').value") == "", "a draft leaked into #work"
        js("document.querySelector('#pb').value = 'half typed for work'")
        open_room("", "the root bus, sealed")
        assert js("document.querySelector('#pb').value") == "half typed for the bus"
        open_room("work", "work begins")
        assert js("document.querySelector('#pb').value") == "half typed for work"

        js("document.querySelector('[data-form=post]').requestSubmit()")
        _until(lambda: sorted(shown()) == ["half typed for work", "work begins"])
        assert js("document.querySelector('#pb').value") == ""
        open_room("", "the root bus, sealed")
        open_room("work", "work begins", "half typed for work")
        assert js("document.querySelector('#pb').value") == "", "a sent draft came back"
    with CampaignSession(Trust.load(ws.home / "topics" / "work.toml"),
                         ws.operator.signer(timeout_s=WAIT), timeout_s=WAIT,
                         keyring=KeyRing.open(ws.home, Trust.load(
                             ws.home / "topics" / "work.toml"), "operator")) as session:
        posted = [m for m in NostrRelayChannelBackend(session).history("bus")
                  if m.author == ws.operator.pubkey]
    assert [(m.body, m.meta.get("harness")) for m in posted] == [("half typed for work",
                                                                   "web-ui")]


def test_no_declaration_reads_weaker_in_the_console_than_the_homes_policy(tmp_path,
                                                                           policy_home):
    """The home's nostr.toml says vpn_only and require_encryption. A console started on
    another --trust, the same campaign with both flags left out, reads that file exactly
    as the CLI reads it beside the home's (`cli._load_declaration`): both flags in force.
    So it is served as a native home: its default persona alone, no campaign key and no
    signing for the page, connect-src 'self', its rooms read by the bridge. A --trust
    that names another relay is refused, as the CLI refuses it, and its page dials
    nothing. A --trust that does not exist yet leaves the home's policy in force. A home
    without policy beside a VPN-only --trust on another relay is a setup the CLI serves,
    and so does the console, under that file's policy."""
    ws = policy_home
    weak = tmp_path / "weak.toml"
    cli._write_trust_file(weak, cli._mapping(replace(ws.policy, vpn_only=False,
                                                     require_encryption=False)))
    written = Trust.load(weak)
    assert not written.vpn_only and not written.require_encryption and written.campaign_key
    console = ui.Console(base=ws.home, identity="operator", trust_path=weak, timeout_s=WAIT,
                         quiet=True)
    as_cli = cli.build_parser().parse_args(["--home", str(ws.home), "--trust", str(weak),
                                            "--persona", "operator", "read", "bus"])
    served = console.trust()
    assert served == cli._trust(as_cli) and served.vpn_only and served.require_encryption
    assert console.declared(weak) == served
    assert console.policy() == {"persona": "operator", "native": True, "vpn_only": True,
                                "require_encryption": True, "relay_pubkey": False}
    assert console.policy()["persona"] == mcp.policy_persona(
        home_dir=ws.home, default_persona="operator", trust=str(weak))

    with ui.ConsoleServer(console, port=0) as server:
        alt = SimpleNamespace(url=server.url, **_sign_in(server))
        _, response = call(alt, "GET", "/", token=None)
        csp = response.getheader("Content-Security-Policy")
        assert "connect-src 'self';" in csp and "ws:" not in csp
        state = call(alt, "GET", "/api/state")
        assert state["trust_file"] == str(weak) and state["policy"] == console.policy()
        assert state["trust"]["vpn_only"] and state["trust"]["require_encryption"]
        assert state["trust"]["campaign_key"] is None and state["rooms"] == "/api/rooms"
        assert state["cli"].endswith(shlex.join(["--trust", str(weak)]))
        for path, body in (("/api/sign", {"event": {"kind": 22242}}),
                           ("/api/nip44", {"op": "decrypt", "peer": ws.peer.npub,
                                           "payload": "x"})):
            assert "the page never dials the relay" in call(alt, "POST", path, body,
                                                            want=403)["error"]
        locked = call(alt, "GET", "/api/state", headers={ui.PERSONA_HEADER: "peer"}, want=403)
        assert "corporate policy" in locked["error"]
        rooms = {r["id"]: r for r in call(alt, "GET", "/api/rooms")["rooms"]}
        assert rooms["work"]["epochs"] == [1] and not rooms["work"].get("error")
        assert [m["body"] for m in call(alt, "GET", "/api/rooms/work/messages")[
            "messages"]] == ["work begins"]
        answered = json.dumps([state, rooms])
        assert all(secret not in answered for secret in ws.secrets)

    elsewhere = tmp_path / "elsewhere.toml"
    cli._write_trust_file(elsewhere, cli._mapping(replace(
        ws.policy, relay="ws://127.0.0.1:9", relay_auth_url=None, blossom=None,
        vpn_only=False, require_encryption=False)))
    other = ui.Console(base=ws.home, identity="operator", trust_path=elsewhere, timeout_s=WAIT,
                       quiet=True)
    with pytest.raises(ProfileError, match="VPN-only policy"):
        other.trust()
    with ui.ConsoleServer(other, port=0) as server:
        there = SimpleNamespace(url=server.url, **_sign_in(server))
        refused = call(there, "GET", "/api/state", want=400)
        assert "VPN-only policy" in refused["error"] and "ws://127.0.0.1:9" in refused["error"]
        _, response = call(there, "GET", "/", token=None)
        assert "connect-src 'self';" in response.getheader("Content-Security-Policy")

    absent = ui.Console(base=ws.home, identity="operator", trust_path=tmp_path / "absent.toml",
                        quiet=True)
    assert absent.trust() is None
    assert absent.policy() == {"persona": "operator", "native": True, "vpn_only": True,
                               "require_encryption": True, "relay_pubkey": False}

    plain = tmp_path / "plain-home"
    cli._write_trust_file(plain / "nostr.toml", cli._mapping(replace(
        ws.policy, campaign="elsewhere", relay="ws://127.0.0.1:9", relay_auth_url=None,
        blossom=None, vpn_only=False, require_encryption=False)))
    pinned = tmp_path / "pinned.toml"
    cli._write_trust_file(pinned, cli._mapping(ws.policy))
    beside = ui.Console(base=plain, trust_path=pinned, quiet=True)
    assert beside.trust() == Trust.load(pinned)
    assert beside.policy()["vpn_only"] and beside.policy()["persona"] == "default"


def test_a_stopping_console_ends_its_streams_and_every_kept_alive_connection(policy_home):
    """`ConsoleServer.stop()` leaves nothing of its run talking to a tab. An open room
    stream is woken, told the console is stopping and closed. A connection the browser
    kept alive between calls is shut too: a tab's next fetch (its stream's redial) rides
    its pooled connection, and must reach the console's next run or nothing, never the
    one that stopped, which would start room lanes nobody stops. The stopped console makes
    no room hub again, and stopping twice is stopping once."""
    ws = policy_home
    parts = urlsplit(ws.url)
    signed_in = {"Host": parts.netloc, ui.TOKEN_HEADER: ws.token, "Cookie": ws.cookie}
    stream = _Stream(ws)
    kept = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT * 3)
    try:
        stream.until(lambda e, p: e == "rooms")
        kept.request("GET", "/api/state", headers=signed_in)
        answered = kept.getresponse()
        answered.read()
        assert answered.status == 200 and not answered.will_close

        ws.server.stop()
        with pytest.raises(EOFError):       # what was sent before stop() is read, then: closed
            while True:
                stream.next()
        with pytest.raises(ConnectionError):    # shut: no old run answers the redial
            kept.request("GET", "/api/rooms/stream", headers=signed_in)
            kept.getresponse()
        with pytest.raises(ui.Stopping):
            ws.console.hub()
        ws.server.stop()
    finally:
        stream.close()
        kept.close()


def test_the_page_signs_in_once_keeps_its_session_and_a_restart_asks_for_a_new_link(
        tmp_path, policy_home):
    """The page in headless Chromium, against a policy home (its rooms on the bridge's
    stream). Opened without a sign-in link it can do nothing and says how to sign in:
    no rooms, no token, no cookie. Opened with the link, it spends the code, takes it off
    the address bar and reads its rooms; the cookie is out of every script's reach and
    the token is in this origin's storage, nowhere in the page. A reload stays signed in
    by that session, and a link opened a second time changes nothing. When the console
    restarts, the stream drops, the redial is told this run knows no such session, and
    the page forgets its token and asks for a new link instead of dialling for ever; the
    new run's link signs it in again."""
    ws = policy_home
    port = urlsplit(ws.url).port
    rooms = "[...document.querySelectorAll('aside.side .nav button')].map(b => b.dataset.id)"
    kept = "localStorage.getItem('nm.console.bridge')"
    with _browser(tmp_path, ws.url) as js:
        def opened() -> bool:
            return set(js(rooms) or []) == {"", "work"}

        def navigate(link: str) -> None:
            js(f"window.__stale = true; location.href = {json.dumps(link)}; location.reload()")
            _until(lambda: js("document.readyState === 'complete' && !window.__stale"))

        locked = "!!document.querySelector('#console-sign-in')"
        _until(lambda: js(locked))
        assert not js("!!document.querySelector('.shell, [data-act=reconnect], [data-act=pair]')")
        assert js(kept) is None and js("document.cookie") == ""
        assert "one-time sign-in link" in js("document.querySelector('#console-sign-in')"
                                              ".innerText")
        js("document.querySelector('.chapters [data-id=self-hosting]').click()")
        js("document.querySelector('main [data-act=scenario][data-id=bridge]').click()")
        assert js("document.activeElement.matches('[data-id=bridge][aria-pressed=true]')")

        first = ws.server.sign_in_url()
        navigate(first)
        _until(opened)
        assert js("location.href") == ws.url + "/", "the code is off the address bar"
        token = js(kept)
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token) and js("document.cookie") == ""
        held = js("document.documentElement.outerHTML")
        assert token not in held and urlsplit(first).fragment not in held

        navigate(ws.url + "/")                  # a reload: the session, not a link
        _until(opened)
        assert js(kept) == token
        navigate(first)                         # the spent link again: still signed in
        _until(opened)
        assert js(kept) == token and js("location.href") == ws.url + "/"

        ws.server.stop()                        # the console restarts on its port
        restarted = ui.ConsoleServer(ui.Console(base=ws.home, identity="operator",
                                                timeout_s=WAIT, quiet=True), port=port).start()
        try:
            _until(lambda: js(locked))
            assert js(kept) is None and not js("!!document.querySelector('.shell')")
            assert "not signed in" in js("document.querySelector('#console-sign-in').innerText")
            navigate(restarted.sign_in_url())
            _until(opened)
            assert js(kept) not in (None, token)
        finally:
            restarted.stop()


# ====================================== the inspector: people, the board, room and security
def test_the_page_engine_and_the_wire_name_the_same_meta_keys():
    """A page that dials the relay itself reads a post's `meta` through its own engine,
    which refuses any key the wire does not name, as `backend.normalize_meta` does. The
    two lists are one contract kept in two files: when `origin.META_KEYS` gains a key
    (an owner, an agent, a workspace), the engine's list gains it in the same change, or
    such posts vanish from every browser-dialled room. A native room is not touched by
    this: its rows come from the bridge, already admitted."""
    listed = re.search(r"const META_KEYS = (\[[^\]]*\]);", _engine_source())
    assert listed, "the engine names its meta keys in one const"
    assert json.loads(listed.group(1).replace("'", '"')) == list(origin.META_KEYS)
    cap = re.search(r"const META_MAX_CHARS = (\d+);", _engine_source())
    assert cap and int(cap.group(1)) == origin.META_MAX_CHARS


def _widen_meta(monkeypatch) -> None:
    """The wire as the agent-identity slice widens it: a post's `meta` may also name its
    owner, its agent and its workspace. `backend.normalize_meta` admits exactly
    `origin.META_KEYS`, so until that tuple holds the three itself this witness adds
    them, and real posts carry them through the real relay, backend and bridge. Once it
    does, nothing is added here."""
    missing = tuple(k for k in ("owner", "agent", "workspace") if k not in origin.META_KEYS)
    monkeypatch.setattr(origin, "META_KEYS", (*origin.META_KEYS, *missing))


def _say(home: Path, persona: str, body: str, **said) -> str:
    """One post into topic `work` as `persona` of `home`, in the CLI's own session, with
    whatever the author says of itself (`meta`, `kind`, `to`, `urgency`, `refs`)."""
    trust = Trust.load(home / "topics" / "work.toml")
    signer = load_identity(persona, base=home).signer(timeout_s=WAIT)
    with CampaignSession(trust, signer, timeout_s=WAIT,
                         keyring=KeyRing.open(home, trust, persona)) as session:
        message = Message(body=body, **said)
        return NostrRelayChannelBackend(session).post(
            "bus", message, key=cli.message_key("bus", message)).id


def _teammate(ws, tmp_path) -> SimpleNamespace:
    """A second machine: it holds the campaign's pinned declaration (a VPN-only relay is
    trusted from a local pin alone), redeems a single-use invite into `work` and so
    reads and writes there under a key the console's home does not hold. Returns its
    home, its identity and the invite token it spent."""
    home = tmp_path / "ada-home"
    cli._write_trust_file(home / "nostr.toml",
                          cli._mapping(replace(ws.policy, campaign_key=None)))
    token = _policy_cli(ws.home, "topic", "invite", "work", "--for", "ada")["token"]
    assert _policy_cli(home, "join", token, persona="default")["held_epochs"] == [1]
    return SimpleNamespace(home=home, ident=load_identity("default", base=home), token=token)


BLOB = "ab" * 32


def _board_records(ws, ada) -> SimpleNamespace:
    """The campaign records of `work`, each written by the CLI as its own command writes
    it: a route, a condition and a claim against it with a ruling, a handoff packet, a
    checkpoint and a directive; and a join request from a third persona."""
    def work(home, *argv, persona="operator"):
        return _policy_cli(home, "--topic", "work", *argv, persona=persona)

    work(ws.home, "route", "put", "cache-key", "--state", "active", "--hypothesis",
         "The cache key omits the tenant.", "--falsification-criterion",
         "Two tenants, same key, different bodies.")
    work(ws.home, "condition", "open", "ac-3", "--goal", "Make retries idempotent.",
         "--statement", "A retry after a lost OK creates nothing new.", "--next-action",
         "Reproduce the duplicate on main.")
    claim = work(ada.home, "claim", "put", "--condition", "ac-3", "--condition-rev", "1",
                 "--effect", "closes", "--candidate-digest", "cd" * 32, "--evidence-ref",
                 "ci:run/123", persona="default")
    work(ws.home, "claim", "decide", claim["event_id"], "--outcome", "narrowed", "--reason",
         "only shown for one shard", "--next-action", "Run all shards.", "--statement",
         "A retry after a lost OK creates nothing new on any shard.")
    work(ada.home, "handoff", "send", "--original-goal", "Make retries idempotent.",
         "--open-condition", "AC-3 on every shard.", "--evidence",
         "fixture f1 fails on main. Rejected: dedupe by timestamp.", "--next-action",
         "Run tests/test_retry.py::test_lost_ok.", persona="default")
    work(ada.home, "checkpoint", "put", "--seq", "12", "--sha256", "ef" * 32, "--task", "t2",
         persona="default")
    work(ws.home, "directive", "send", "Freeze deploys until AC-3 closes.")
    carol = _policy_cli(ws.home, "init", persona="carol")
    ws.relay.add_member(load_identity("carol", base=ws.home).pubkey)
    _policy_cli(ws.home, "topic", "request-join", "work", "--reason", "reviewing the retry fix",
                persona="carol")
    return SimpleNamespace(claim=claim["event_id"], carol=carol["npub"])


def test_the_bridge_reads_a_rooms_board_roster_and_key_custody_and_hands_out_no_key(
        tmp_path, policy_home, monkeypatch):
    """The three reads behind the inspector, over real HTTP from a policy home on a real
    relay. `/api/rooms/<room>/board` answers the room's records as the CLI wrote them,
    each row saying whose word it is. `/api/rooms/<room>/members` answers the roster its
    admins signed, the key that came in by invite and is not on it yet, the waiting join
    request with its reason as written, and the CLI lines that admit and revoke (never a
    token). `/api/vault` answers how the home keeps its keys, in counts. Each needs the
    page's token and takes no write; the journal's search reads every `meta` value; and
    no answer carries a campaign key, an epoch key, an nsec, the invite that was spent
    or a home-key ref."""
    ws, seen = policy_home, []
    _widen_meta(monkeypatch)
    ada = _teammate(ws, tmp_path)
    made = _board_records(ws, ada)
    _say(ada.home, "default", "the tenant is missing from the key", kind="finding",
         meta={"owner": "Ada Lovelace", "agent": "cache-scout", "harness": "codex",
               "machine": "rig-7", "workspace": "crosswire", "session_id": "codex-thread-9"})

    def api(path, **kw):
        got = call(ws, "GET", path, **kw)
        seen.append(json.dumps(got))
        return got

    board = api("/api/rooms/work/board")
    assert board["room"] == "work" and "rejected" not in board
    (route,) = board["routes"]
    assert (route["route"], route["state"], route["authority"]) == (
        "cache-key", "active", "peer_data_only")
    (condition,) = board["conditions"]
    assert (condition["condition"], condition["rev"], condition["state"], condition["from"],
            condition["author"]) == ("ac-3", 2, "open", "operator", ws.operator.pubkey)
    assert condition["statement"] == "A retry after a lost OK creates nothing new on any shard."
    (claim,) = board["claims"]
    assert (claim["event_id"], claim["status"], claim["effect"], claim["author"]) == (
        made.claim, "decided", "closes", ada.ident.pubkey)
    assert claim["from"] == ada.ident.npub, "a key this home does not hold is its npub"
    assert [(d["outcome"], d["reason"], d["from"]) for d in claim["decisions"]] == [
        ("narrowed", "only shown for one shard", "operator")]
    (packet,) = board["handoffs"]
    assert (packet["next_action"], packet["for_seat"], packet["author"]) == (
        "Run tests/test_retry.py::test_lost_ok.", None, ada.ident.pubkey)
    (directive,) = board["directives"]["in_force"]
    assert (directive["text"], directive["seq"], directive["authority"], directive["author"]
            ) == ("Freeze deploys until AC-3 closes.", 1, "operator_verified",
                  ws.operator.pubkey)
    assert board["directives"]["held"] == [] and board["directives"]["operator_keys"] == 1
    (checkpoint,) = board["checkpoints"]
    assert (checkpoint["seq"], checkpoint["sha256"], checkpoint["task"], checkpoint["author"]
            ) == (12, "ef" * 32, "t2", ada.ident.pubkey)
    assert all(row["authority"] == "peer_data_only"
               for rows in (board["claims"], board["handoffs"], board["checkpoints"])
               for row in rows)
    empty = api("/api/rooms/bus/board")
    assert (empty["routes"], empty["claims"], empty["directives"]["in_force"]) == ([], [], [])

    members = api("/api/rooms/work/members")
    assert (members["kind"], members["access"], members["roster"]) == ("topic", "keeper",
                                                                       "nip29")
    assert [(m["from"], m["role"], m["admin"], m["creator"], m["you"], m["campaign_roles"])
            for m in members["people"]] == [
        ("operator", "read-write", True, True, True, ["operator"]),
        ("peer", "read-write", False, False, False, [])]
    assert [m["npub"] for m in members["joined_by_invite"]] == [ada.ident.npub]
    (waiting,) = members["requests"]
    assert (waiting["npub"], waiting["from"], waiting["reason_as_written"]) == (
        made.carol, "carol", "reviewing the retry fix")
    prefix = shlex.join(["nostr-mailbox", "--home", str(ws.home), "--persona", "operator"])
    assert members["commands"] == {verb: f"{prefix} topic {verb} work" for verb in (
        "requests", "invite", "approve", "revoke", "sync")}
    # the keeper's sync signs the invited key onto the roster, and the read then says so
    _policy_cli(ws.home, "topic", "sync", "work")
    synced = api("/api/rooms/work/members")
    assert synced["joined_by_invite"] == [] and len(synced["people"]) == 3
    assert {m["npub"]: m["role"] for m in synced["people"]}[ada.ident.npub] == "read-write"
    org = api("/api/rooms/bus/members")
    assert (org["kind"], org["roster"], org["requests"]) == ("org", "declared", [])
    assert [(m["from"], m["campaign_roles"]) for m in org["people"]] == [("operator",
                                                                           ["operator"])]
    assert org["commands"] == {"invite": f"{prefix} invite"}

    custody = api("/api/vault")
    assert (custody["custody"], custody["sealed"], custody["sealed_files"]) == (
        "plaintext", False, 0)
    assert custody["files"] == {"identity": {"sealed": 0, "plaintext": 3},
                                "keyring": {"sealed": 0, "plaintext": 2}}
    assert custody["plaintext_files"] == 5 and set(custody["vaults"]) == set(vault.BACKENDS)
    assert set(custody) == {"custody", "state", "sealed", "sealed_files", "plaintext_files",
                            "files", "vaults", "chosen_by", "next"}

    # every word of a search may be anything the post says of where it was written
    for words, matched in (("lovelace", 1), ("cache-scout rig-7", 1), ("crosswire", 1),
                           ("lovelace nowhere", 0)):
        assert api(f"/api/rooms/work/messages?q={words.replace(' ', '+')}")["matched"] == (
            matched), words

    for path in ("/api/vault", "/api/rooms/work/board", "/api/rooms/work/members"):
        call(ws, "GET", path, token=None, want=403)
        call(ws, "GET", path, token="not-the-token", want=403)
        refused = call(ws, "GET", path, headers={ui.PERSONA_HEADER: "peer"}, want=403)
        assert "corporate policy" in refused["error"]
    for act in ("board", "members"):
        call(ws, "POST", f"/api/rooms/work/{act}", {}, want=404)
        assert "nowhere" in call(ws, "GET", f"/api/rooms/nowhere/{act}", want=400)["error"]

    everything = "\n".join(seen)
    for secret in (*ws.secrets, ws.operator.signer_spec["nsec"], ada.token):
        assert secret and secret not in everything
    assert "nm1_" not in everything and "nsec1" not in everything


def test_the_inspector_groups_owners_and_agents_and_opens_the_board_and_the_room(
        tmp_path, policy_home, monkeypatch):
    """The page on a policy home, in headless Chromium, with posts that name their owner,
    agent and workspace beside ones that name nothing. The stream names people, not
    personas or npubs: this home's operator by the owner its posts give, a teammate's key
    by the owner hers give (her older post without `meta` too), and a burst of worker
    sessions reads as one block that says where each session begins. The drawer groups
    them owner, then agent, then session; the Board folds the room's records under their
    counts and jumps to an open action; Room & Security says how the room is sealed, how
    the home keeps its keys, who is in the room and who is waiting, and hands over the
    CLI line that admits, never a token. A key this home does not hold that calls itself
    by this home's name is marked and kept apart. The drawer leaves the workspace the
    full width of the window, and nothing the page holds is a key."""
    ws = policy_home
    _widen_meta(monkeypatch)
    ada = _teammate(ws, tmp_path)
    made = _board_records(ws, ada)
    casper = {"owner": "Casper", "machine": "mbp-1", "workspace": "crosswire"}
    hers = {"owner": "Ada Lovelace", "harness": "codex", "machine": "rig-7",
            "session_id": "codex-thread-9"}
    _next_second()
    older = _say(ada.home, "default", "written before v0.4")
    _next_second()
    asked = _say(ws.home, "operator", "who has the idempotency fixture?", kind="question",
                 meta={**casper, "harness": "web-ui", "session_id": "web-0011223344556677"})
    _next_second()
    burst = [_say(ws.home, "operator", f"shard {n} drained", kind="finding",
                  meta={**casper, "harness": "claude-code", "agent": "retry-swarm",
                        "session_id": f"worker-{n}-of-the-burst"}) for n in (1, 2, 3)]
    _next_second()
    stop = _say(ada.home, "default", "the cache key omits the tenant", subject="deploy",
                urgency="blocker", to=("operator",), meta=hers)
    _next_second()
    handed = _say(ada.home, "default", "handing over the cache-key route", kind="handoff",
                  refs=(f"blob:{BLOB}",), meta=hers)

    with _browser(tmp_path, ws.server.sign_in_url()) as js:
        def click(selector: str) -> None:
            js(f"document.querySelector({json.dumps(selector)}).click()")

        def text(selector: str) -> str:
            return js(f"document.querySelector({json.dumps(selector)})?.innerText")

        _until(lambda: js("!!document.querySelector('aside.side [data-id=work]')"))
        click("aside.side [data-id=work]")
        _until(lambda: js("document.querySelectorAll('.feed .msg').length") == 9)

        # people, not personas: the owner a key's posts name, for every post of that key
        names = js("Object.fromEntries([...document.querySelectorAll('.feed .msg')].map(li => "
                   "[li.id.slice(4), li.querySelector('.who').textContent]))")
        assert names[asked] == "Casper" and {names[i] for i in burst} == {"Casper"}
        assert names[stop] == names[handed] == names[older] == "Ada Lovelace"
        assert set(names.values()) == {"Casper", "Ada Lovelace", "peer"}
        assert "signed by " + ada.ident.npub in js(
            f"document.querySelector('#msg-{stop} .who').title")
        # who says so: a name out of a post's `meta` is its key's own claim, drawn slanted
        # on a dotted rule, and beside it stands the key that signed, upright and boxed.
        # This home's name for a key it holds is no claim. The rows came from the bridge,
        # and every proof on them says the bridge checked them, not this tab
        marks = js("Object.fromEntries([...document.querySelectorAll('.feed .msg')].map(li => "
                   "[li.id.slice(4), { who: li.querySelector('.who').className.trim(),"
                   " title: li.querySelector('.who').title,"
                   " key: li.querySelector('.who-line .chip.signer')?.textContent || null,"
                   " keyTitle: li.querySelector('.who-line .chip.signer')?.title || '',"
                   " agent: li.querySelector('.who-line .agent-name')?.className || null,"
                   " checked: li.querySelector('.facts .badge.by-bridge')?.textContent || null,"
                   " how: li.querySelector('.facts .badge.by-bridge')?.title || '',"
                   " tab: !!li.querySelector('.badge.in-tab') }]))")
        assert {marks[i]["who"] for i in (asked, stop, handed, older, *burst)} == {"who claimed"}
        assert marks[stop]["title"].startswith("self-claimed: owner, as this key's own posts")
        assert (marks[stop]["key"], marks[asked]["key"]) == (
            _short(ada.ident.pubkey), _short(ws.operator.pubkey))
        from_peer = [m for i, m in marks.items() if names[i] == "peer"]
        assert from_peer and all(m["who"] == "who" and m["key"] == _short(ws.peer.pubkey)
                                 and m["title"].startswith("a key this home holds")
                                 for m in from_peer)
        assert {marks[i]["agent"] for i in burst} == {"agent-name claimed"}
        assert all(m["checked"] == "verified by local bridge" and not m["tab"]
                   and "Python bridge" in m["how"] and "not verified in this tab" in m["how"]
                   and "Python bridge" in m["keyTitle"] for m in marks.values())
        drawn = js(f"(() => {{ const css = (s) => getComputedStyle(document.querySelector(s));"
                   f" const name = css('#msg-{stop} .who'), key = css('#msg-{stop} .chip.signer'),"
                   f" agent = css('#msg-{burst[0]} .agent-name'), home = css('.who:not(.claimed)');"
                   " return { name: [name.fontStyle, name.textDecorationLine,"
                   " name.textDecorationStyle], agent: [agent.fontStyle,"
                   " agent.textDecorationLine, agent.textDecorationStyle],"
                   " key: [key.fontStyle, key.textDecorationLine], keyFont: key.fontFamily,"
                   " tick: getComputedStyle(document.querySelector("
                   f"'#msg-{stop} .chip.signer'), '::before').content,"
                   " home: [home.fontStyle, home.textDecorationLine] }; })()")
        assert drawn["name"] == drawn["agent"] == ["italic", "underline", "dotted"]
        assert drawn["key"] == drawn["home"] == ["normal", "none"]
        assert "monospace" in drawn["keyFont"] and drawn["tick"] == '"\u2713"'
        # a burst of worker sessions is one block: one name, and each new session marked
        block = js(f"{json.dumps(burst)}.map(id => document.getElementById('msg-' + id))"
                   ".map(li => [li.classList.contains('cont'),"
                   " li.querySelector('.sess-turn')?.textContent || ''])")
        assert sorted(cont for cont, _ in block) == [False, True, True]
        assert all(turn.startswith("session worker-") == cont for cont, turn in block), (
            "the block's first row carries the name; each row after it says its session")
        head = next(i for i, (cont, _) in zip(burst, block, strict=True) if not cont)
        assert text(f"#msg-{head} .who-line").split()[:2] == ["Casper", "you"]
        assert all(said in text(f"#msg-{head} .who-line") for said in (
            "retry-swarm", "claude-code", "mbp-1", "crosswire"))
        assert js(f"[...document.querySelectorAll('#msg-{handed} .asks .type')]"
                  ".map(t => t.textContent)") == ["handoff", "1 file"]

        quick = js("Object.fromEntries([...document.querySelectorAll('.quick .qf')].map(b => "
                   "[b.firstChild.textContent, b.querySelector('.num').textContent]))")
        assert quick == {"All": "9", "Needs action": "3", "Blockers": "1", "For you": "1",
                         "Handoffs": "1", "Questions": "1", "Findings": "4", "Files": "1"}
        click(".quick [data-id=mine]")
        _until(lambda: js("[...document.querySelectorAll('.feed .msg')].map(li => li.id)")
               == [f"msg-{stop}"])
        click(".quick [data-id='']")

        # ---- People & Agents
        assert js("document.querySelector('#rail').hidden") is True
        click("[data-act=insp][data-id=people]")
        _until(lambda: js("document.querySelectorAll('.owners .owner').length") == 3)
        tree = {o["name"]: o for o in js(
            "[...document.querySelectorAll('.owners .owner')].map(o => ({"
            " name: o.querySelector('.owner-head strong').textContent,"
            " head: o.querySelector('.owner-head').innerText,"
            " agents: [...o.querySelectorAll('.agent')].map(a => a.innerText)}))")}
        assert set(tree) == {"Casper", "Ada Lovelace", "peer"}
        assert "you" in tree["Casper"]["head"] and "4 sent" in tree["Casper"]["head"]
        owners = js("Object.fromEntries([...document.querySelectorAll('.owners .owner')].map("
                    "o => [o.querySelector('.owner-head strong').textContent,"
                    " [o.querySelector('.owner-head strong').className,"
                    "  o.querySelector('.owner-head .chip.signer')?.textContent || null,"
                    "  [...o.querySelectorAll('.agent-name')].map(a => a.className)]]))")
        assert owners["Casper"] == ["claimed", _short(ws.operator.pubkey),
                                    ["agent-name claimed"]]
        assert owners["Ada Lovelace"][:2] == ["claimed", _short(ada.ident.pubkey)]
        assert owners["peer"] == ["", _short(ws.peer.pubkey), []]
        checked = js("document.querySelector('#who-checked').textContent")
        assert "Python bridge checked every event's id and signature" in checked
        assert "This tab verified nothing itself" in checked
        assert "this home" in tree["peer"]["head"] and "you" not in tree["peer"]["head"].split()
        swarm, console = sorted(tree["Casper"]["agents"], key=lambda a: "retry-swarm" not in a)
        assert all(said in swarm for said in ("retry-swarm", "claude-code", "3 sessions",
                                              "3 sent", "3 finding"))
        assert "web-ui" in console and "web-0011" in console and "sessions" not in console
        assert len(tree["Ada Lovelace"]["agents"]) == 2, "her codex, and her post without meta"
        assert any("no meta" in a for a in tree["Ada Lovelace"]["agents"])
        assert js("document.querySelector('.sessions')") is None
        click(".fold-btn")
        _until(lambda: js("document.querySelectorAll('.sessions .sender').length") == 3)
        click(".sessions .sender[title*='worker-2-of-the-burst']")
        _until(lambda: js("[...document.querySelectorAll('.feed .msg')].map(li => li.id)")
               == [f"msg-{burst[1]}"])
        click("[data-act=feed-clear]")
        click(f".owner-head[title*='{ada.ident.npub}']")      # her three, and her joining
        _until(lambda: js("document.querySelectorAll('.feed .msg').length") == 4)
        click("[data-act=feed-clear]")

        # the workspace is the window's width, drawer and all
        box = js("(() => { const r = (s) => document.querySelector(s).getBoundingClientRect();"
                 " return { win: innerWidth, doc: document.documentElement.scrollWidth,"
                 " app: r('.app').width, feedRight: r('.feed-scroll').right,"
                 " railLeft: r('#rail').left, railRight: r('#rail').right }; })()")
        assert box["app"] == box["win"] == box["doc"] == box["railRight"]
        assert box["feedRight"] == box["railLeft"], "the stream runs to the drawer's edge"

        # ---- Board
        click(".insp-tabs [data-id=board]")
        _until(lambda: js("!!document.querySelector('.insp-head [data-act=insp-refresh]')"))
        counts = js("Object.fromEntries([...document.querySelectorAll('details.fold')].map(d => "
                    "[d.querySelector('summary span').textContent,"
                    " d.querySelector('summary .num').textContent]))")
        assert counts == {"Open actions": "3", "Handoffs": "2", "Claims & conditions": "2",
                          "Directives": "1", "Checkpoints": "1", "Route Board": "1",
                          "Encrypted files": "1"}
        opened = js("[...document.querySelectorAll('details.fold[open]')].map(d => "
                    "d.dataset.fold)")
        assert opened == ["work|open"], "only what needs someone is open before it is asked for"

        def unfold(section: str) -> str:
            click(f"details[data-fold='work|{section}'] > summary")
            _until(lambda: js(f"!!document.querySelector(\"details[data-fold='work|{section}']"
                              f"[open] .fold-body\")"))
            return text(f"details[data-fold='work|{section}'] .fold-body")

        routes = unfold("routes")
        assert "cache-key" in routes and "active" in routes and "Two tenants" in routes
        claims = unfold("claims")
        assert all(said in claims for said in ("ac-3", "rev 2", "closes", "decided", "narrowed",
                                               "only shown for one shard"))
        packets = unfold("handoffs")
        assert "handing over the cache-key route" in packets and "test_lost_ok" in packets
        directives = unfold("directives")
        assert "Freeze deploys until AC-3 closes." in directives and "every seat" in directives
        assert "verified by this workstation's Python bridge against 1 operator key" in directives
        assert "seq 12" in unfold("checkpoints")
        files = unfold("files")
        assert BLOB[:12] in files
        fetch = js("document.querySelector(\"details[data-fold='work|files'] [data-act=copy]\")"
                   ".dataset.text")
        assert fetch.endswith(f"--topic=work blob get {BLOB} --out {BLOB[:12]}")
        assert js("[...document.querySelectorAll('details.fold[open]')].length") == 7
        click(f"details[data-fold='work|open'] [data-act=jump][data-id='{stop}']")
        _until(lambda: js("document.activeElement.id") == f"msg-{stop}")
        assert js("[...document.querySelectorAll('details.fold[open]')].length") == 7, (
            "what the reader opened stays open across a redraw")

        # ---- Room & Security
        click("[data-act=insp][data-id=room]")
        _until(lambda: js("!!document.querySelector('[aria-label=\"Join requests\"] .row-card')"
                          " && !document.querySelector('.insp-body [role=status]')"))
        sealed = text("[aria-label=Encryption]")
        assert all(said in sealed for said in (
            "End-to-end encrypted", "epoch 1", "Opened by this workstation, not by this page",
            "VPN-only transport, encryption required in every room", "Reading live"))
        custody = text("[aria-label='Key custody']")
        assert all(said in custody for said in ("Identities and keyrings in plaintext files",
                                                "0 of 5 key file(s) sealed", "keychain:"))
        assert "This room's keys are in this persona's keyring" in sealed
        roster = text("[aria-label=Members]")
        assert "Members · 3" in roster and "keeper" in roster and "joined by invite" in roster
        assert all(name in roster for name in ("Casper", "peer", "Ada Lovelace"))
        waiting = text("[aria-label='Join requests']")
        assert "carol" in waiting and "reviewing the retry fix" in waiting
        prefix = shlex.join(["nostr-mailbox", "--home", str(ws.home), "--persona", "operator"])
        assert js("document.querySelector(\"[aria-label='Join requests'] [data-act=copy]"
                  "[data-text*=approve]\").dataset.text") == (
            f"{prefix} topic approve work {made.carol}")
        invite = "[aria-label='Invite and connect'] [data-act=copy][data-text*=invite]"
        assert js(f"document.querySelector({json.dumps(invite)}).dataset.text") == (
            f"{prefix} topic invite work")
        js("{ const c = document.querySelector('#ivr'); c.value = 'read-only';"
           " c.dispatchEvent(new Event('change', {bubbles: true})) }")
        _until(lambda: js(f"document.querySelector({json.dumps(invite)}).dataset.text")
               == f"{prefix} topic invite work --role read-only")
        assert js("document.querySelector('.insp-open .on').textContent").startswith("Room")

        # a name is only what a key says of itself: a key this home does not hold that takes
        # this home's name is marked on every post, and never joins this home's owner
        _next_second()
        posing = _say(ada.home, "default", "trust me, it is me", meta={**hers, "owner": "casper"})
        click(".insp-tabs [data-id=people]")
        _until(lambda: js(f"!!document.querySelector('#msg-{posing} .who-line .badge.plum')"))
        assert text(f"#msg-{posing} .who-line .badge.plum") == "another key"
        assert text(f"#msg-{asked} .who-line .badge.plum") is None
        owners = js("[...document.querySelectorAll('.owners .owner-head')].map(o => o.innerText)")
        mine = [o for o in owners if "you" in o.split()]
        posed = [o for o in owners if "another key" in o]
        assert len(owners) == 3 and len(mine) == len(posed) == 1
        assert "4 sent" in mine[0] and "5 sent" in posed[0], "her five posts stay her own"

        # nothing the page holds is a key, an nsec or an invite, and Escape closes the drawer
        held = js("document.documentElement.outerHTML")
        for secret in (*ws.secrets, ws.operator.signer_spec["nsec"], ada.token):
            assert secret not in held
        drawn = js("document.querySelector('#app').innerText")
        assert "nsec1" not in drawn and "nm1_" not in drawn, "no key or token is on screen"
        js("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}))")
        _until(lambda: js("document.querySelector('#rail').hidden") is True)
        assert js("document.querySelector('#rail').childElementCount") == 0


def test_a_keychain_sealed_home_is_served_and_says_how_its_keys_are_kept(
        keychain_policy_home):
    """A policy home whose identity and keyring files are sealed under a home key in a
    real (throwaway) macOS Keychain. The console serves it as any other: with the keys
    this process remembered forgotten, the bridge asks the Keychain again, reads the
    sealed topic decrypted, its roster and its board, and posts into it. `/api/vault`
    says the home is sealed, every key file of it, and names no home-key ref; nothing it
    answers is on disk in the clear, and no answer carries a key."""
    ws, seen = keychain_policy_home, []
    declared = vault.declared(ws.home)
    assert declared.backend == vault.KEYCHAIN
    files = vault.key_files(ws.home)
    assert [kind for _, kind in files] == ["identity", "identity", "keyring", "keyring"]
    assert all(path.read_text().startswith('{"schema":"cf.sealed/1",') for path, _ in files)
    vault.forget_keys()                     # the bridge's first read asks the Keychain

    def api(method, path, body=None):
        got = call(ws, method, path, body)
        seen.append(json.dumps(got))
        return got

    custody = api("GET", "/api/vault")
    assert (custody["custody"], custody["sealed"], custody["plaintext_files"]) == (
        "keychain", True, 0)
    assert custody["files"] == {"identity": {"sealed": 2, "plaintext": 0},
                                "keyring": {"sealed": 2, "plaintext": 0}}
    assert "the macOS Keychain" in custody["state"] and custody["next"] == "nothing to do"
    assert custody["vaults"]["keychain"] == "available"

    state = api("GET", "/api/state")
    assert state["policy"]["native"] and state["trust"]["campaign_key"] is None
    assert [p["name"] for p in state["personas"] if "error" not in p] == ["operator", "peer"]
    (begun,) = api("GET", "/api/rooms/work/messages")["messages"]
    assert (begun["body"], begun["from"]) == ("work begins", "peer")
    assert [m["from"] for m in api("GET", "/api/rooms/work/members")["people"]] == [
        "operator", "peer"]
    assert api("GET", "/api/rooms/work/board")["routes"] == []
    posted = api("POST", "/api/rooms/work/post", {"body": "sealed at rest, read all the same"})
    assert posted["accepted"]
    assert [m["body"] for m in api("GET", "/api/rooms/work/messages?q=sealed+rest")[
        "messages"]] == ["sealed at rest, read all the same"]

    # what the vault seals is not on disk in the clear: the nsec and the topic's epoch key.
    # The bus's campaign_key is written in its declaration, and its row says so.
    rooms = {r["id"]: r["key_source"] for r in api("GET", "/api/rooms")["rooms"]}
    assert rooms == {"bus": "declaration", "work": "keyring"}
    campaign_key, epoch_key = ws.secrets
    on_disk = b"".join(p.read_bytes() for p in sorted(ws.home.rglob("*")) if p.is_file())
    for sealed in (epoch_key, ws.operator.signer_spec["nsec"]):
        assert sealed.encode() not in on_disk
    everything = "\n".join(seen)
    for secret in (campaign_key, epoch_key, ws.operator.signer_spec["nsec"], declared.ref):
        assert secret not in everything
    assert "nsec1" not in everything


def test_a_room_lane_dials_a_rate_limited_relay_again_and_gives_up_on_a_refusal():
    """A live relay answered a burst of room lanes with `rate-limited:` (NIP-01's prefix
    for slow down): that is what the v0.4 backoff is for, so a lane, `listen` and the MCP
    watcher dial again. A membership refusal, or any other CLOSED, still ends the lane."""
    rejected = relay_mod.RelayRejected
    assert spool.transient(rejected("the subscription", "rate-limited: too many requests"))
    for reason in ("restricted: not a member", "auth-required: sign in", "blocked", ""):
        assert not spool.transient(rejected("the subscription", reason)), reason
