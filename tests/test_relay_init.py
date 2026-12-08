"""Witnesses for `relay init`: the Docker Compose relay in one step, and the relay.yaml it
writes held to the one awowIO/nostr-relay-deploy renders.

Nothing is mocked. Files are written into real temporary directories and read back. The
`docker` that `--up` runs is a real program on PATH, on a real subprocess boundary: it
records its argv and answers `ncli` the way the pinned relay does (the shape
test_nostr_mailbox.py's recorder checks). The relay behind it is a LoopbackRelay, and in
front of that stands a real TLS edge on a loopback port, with a certificate from a
throwaway CA that `openssl` mints for the test, so `--up` waits on HTTPS, enrolls through
`docker compose exec`, and the join link it prints is redeemed over wss:// end to end.

Not exercised here: a real Docker daemon, Caddy, or the ncli image. The wire between
them is what `deploy/nostr-relay` describes and test_nostr_ncli.py checks against the
real relay binary."""
import asyncio
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path

import pytest

from nostr_mailbox import LoopbackRelay, RelayTimeout, cli, selfhost

REPO = Path(__file__).resolve().parents[1]
DEPLOY = REPO / "deploy/nostr-relay"
# The companion deployment repository, checked out beside this one (or named here).
SIBLING = Path(os.environ.get("NOSTR_RELAY_DEPLOY_DIR", REPO.parent / "nostr-relay-deploy"))
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME")
HOST = "relay.example.com"
WAIT = 5.0


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def run(capsys):
    """The CLI in this process. Returns (what it printed, parsed when JSON; stderr)."""
    def invoke(*argv, code: int = 0):
        status = cli.main([str(arg) for arg in argv])
        out, err = capsys.readouterr()
        assert status == code, err or out
        return (json.loads(out) if out.startswith("{") else out), err
    return invoke


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _env(path: Path) -> dict[str, str]:
    return selfhost.read_env(path.read_text())


# ================================================================ the files, kept
def test_init_writes_the_stack_and_a_private_env_and_keeps_both_on_a_rerun(run, tmp_path):
    """The shipped stack, byte for byte, and a 0600 .env with the host and a fresh key
    that is never printed. A second run changes nothing; an edited stack file is kept
    unless --force, a loosened .env is tightened back to 0600, and --force replaces the
    stack files and never the key."""
    home, stack = tmp_path / "home", tmp_path / "stack"
    made, err = run("--home", home, "relay", "init", "--host", HOST, "--dir", stack)
    assert made["dir"] == str(stack) and made["relay"] == f"wss://{HOST}"
    assert set(made["files"]) == {"compose.yaml", "Caddyfile", "relay.yaml", ".env"}
    assert all(outcome.startswith("written") for outcome in made["files"].values())
    for name in selfhost.STACK_FILES:
        assert (stack / name).read_bytes() == (DEPLOY / name).read_bytes(), name
        assert _mode(stack / name) == 0o644, "the relay container reads them as UID 65532"
    assert _mode(stack / ".env") == 0o600
    env = _env(stack / ".env")
    key = env["RELAY_SIGNING_KEY"]
    assert env["RELAY_HOST"] == HOST and re.fullmatch(r"[0-9a-f]{64}", key)
    assert key not in json.dumps(made) + err, "the signing key is never printed"
    assert any("--up" in step for step in made["next"]) and not (stack / "data").exists()
    assert not home.exists(), "without --up nothing but the stack is written"

    again, _ = run("relay", "init", "--host", HOST, "--dir", stack)
    assert set(again["files"].values()) == {
        "unchanged", "unchanged: its RELAY_HOST matches and its signing key is kept"}
    assert _env(stack / ".env")["RELAY_SIGNING_KEY"] == key

    edited = (DEPLOY / "compose.yaml").read_text() + "# a local tweak\n"
    (stack / "compose.yaml").write_text(edited)
    os.chmod(stack / ".env", 0o644)
    kept, _ = run("relay", "init", "--host", HOST, "--dir", stack)
    assert kept["files"]["compose.yaml"].startswith("kept: it differs")
    assert (stack / "compose.yaml").read_text() == edited
    assert kept["files"][".env"].endswith("its mode tightened to 0600")
    assert _mode(stack / ".env") == 0o600

    forced, _ = run("relay", "init", "--host", HOST, "--dir", stack, "--force")
    assert forced["files"]["compose.yaml"] == "replaced with the shipped template (--force)"
    assert (stack / "compose.yaml").read_bytes() == (DEPLOY / "compose.yaml").read_bytes()
    assert _env(stack / ".env")["RELAY_SIGNING_KEY"] == key, "--force keeps the key"


def test_init_refuses_before_it_writes_anything_and_force_never_takes_a_key(run, tmp_path):
    """A refused run writes nothing at all: not the stack file it would have written,
    not the .env. Another host, or a .env without a key, takes --force; a malformed key
    is not replaced even then. A URL is not a host."""
    stack = tmp_path / "stack"
    run("relay", "init", "--host", HOST, "--dir", stack)
    key = _env(stack / ".env")["RELAY_SIGNING_KEY"]
    (stack / "Caddyfile").unlink()
    before = (stack / ".env").read_text()

    said, err = run("relay", "init", "--host", "other.example.com", "--dir", stack, code=1)
    assert f"names RELAY_HOST={HOST}, not other.example.com" in err
    assert "Nothing was written" in err
    assert not (stack / "Caddyfile").exists() and (stack / ".env").read_text() == before

    moved, _ = run("relay", "init", "--host", "other.example.com", "--dir", stack, "--force")
    assert moved["files"][".env"] == ("RELAY_HOST set to other.example.com (--force); the "
                                      "signing key kept")
    assert moved["files"]["Caddyfile"].startswith("written")
    assert _env(stack / ".env") == {"RELAY_HOST": "other.example.com",
                                    "RELAY_SIGNING_KEY": key}
    assert (stack / ".env").read_text().startswith("# The relay's settings"), "comments kept"

    (stack / ".env").write_text(f"RELAY_HOST={HOST}\n")
    _, err = run("relay", "init", "--host", HOST, "--dir", stack, code=1)
    assert "has no RELAY_SIGNING_KEY. Pass --force to add a fresh one" in err
    added, _ = run("relay", "init", "--host", HOST, "--dir", stack, "--force")
    assert added["files"][".env"] == "a fresh signing key added (--force)"
    fresh = _env(stack / ".env")["RELAY_SIGNING_KEY"]
    assert re.fullmatch(r"[0-9a-f]{64}", fresh) and fresh != key

    (stack / ".env").write_text(f"RELAY_HOST={HOST}\nRELAY_SIGNING_KEY=not-a-key\n")
    _, err = run("relay", "init", "--host", HOST, "--dir", stack, "--force", code=1)
    assert "never replaces a signing key, even with --force" in err
    assert _env(stack / ".env")["RELAY_SIGNING_KEY"] == "not-a-key"

    for host in ("wss://relay.example.com", "relay example.com", "relay.example.com/x"):
        nowhere = tmp_path / "nowhere"
        _, err = run("relay", "init", "--host", host, "--dir", nowhere, code=1)
        assert "Nothing was written" in err and not nowhere.exists(), host


# ======================================================== --up: what stops it early
def _recording_docker(bin_dir: Path, log: Path) -> None:
    """A `docker` that records each argv as a JSON line and answers like the stack:
    `compose up -d` touches $EDGE_UP (the edge starts routing), and `compose exec … ncli`
    answers as the pinned ncli does, keeping what it was told in $NCLI_MEMBERS and
    $NCLI_INVITES (ncli's own store, read back by the witness)."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "docker"
    script.write_text(f"""#!{sys.executable}
import json, os, secrets, sys, time
argv = sys.argv[1:]
with open({str(log)!r}, "a") as fh:
    fh.write(json.dumps(argv) + "\\n")
if argv[:1] == ["compose"] and argv[3:] == ["up", "-d"]:
    open(os.environ["EDGE_UP"], "w").close()
    print(" Container crosswire-relay-relay-1  Started")
elif argv[:1] == ["compose"] and "ncli" in argv:
    ncli = argv[argv.index("ncli") + 1:]
    if ncli[:3] == ["relay", "members", "add"]:
        with open(os.environ["NCLI_MEMBERS"], "a") as fh:
            fh.write(ncli[3] + "\\n")
        print("member added")
    elif ncli[:3] == ["relay", "invites", "create"]:
        code, now = secrets.token_urlsafe(24), int(time.time())
        with open(os.environ["NCLI_INVITES"], "a") as fh:
            fh.write(code + "\\n")
        print(json.dumps({{"code": code, "created_at": now, "expires_at": now + 604800,
                          "max_uses": 1, "uses": 0}}))
    else:
        sys.exit("unexpected ncli call: " + " ".join(ncli))
else:
    sys.exit("unexpected docker call: " + " ".join(argv))
""")
    script.chmod(0o755)


def _calls(log: Path) -> list[list[str]]:
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def test_up_refuses_before_it_starts_or_writes_anything(run, tmp_path, monkeypatch):
    """No docker on PATH; a campaign name this machine holds on another relay; on Linux,
    a data directory the relay could not write. Each is caught before the stack is
    written or docker runs. Docker Desktop maps a bind mount's ownership, so elsewhere
    the data directory is simply made, 0700."""
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    stack = tmp_path / "stack"
    _, err = run("relay", "init", "--host", HOST, "--dir", stack, "--up", code=1)
    assert "no `docker` on PATH" in err and not stack.exists()

    log, bin_dir = tmp_path / "docker.log", tmp_path / "bin"
    _recording_docker(bin_dir, log)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    home = tmp_path / "home"
    run("--home", home, "setup")                    # campaign `crosswire` on crosswire.sh
    _, err = run("--home", home, "relay", "init", "--host", HOST, "--dir", stack, "--up",
                 code=1)
    assert "already holds campaign 'crosswire' on wss://crosswire.sh" in err
    assert "--campaign" in err and not stack.exists() and _calls(log) == []

    linux = tmp_path / "linux"
    with pytest.raises(selfhost.SelfHostError,
                       match=r"sudo install -d -o 65532 -g 65532 .*linux/data"):
        selfhost.data_dir(linux, platform="linux", euid=1000)
    assert not linux.exists()
    desktop = tmp_path / "desktop"                  # a first run: --dir is not there yet
    assert selfhost.data_dir(desktop, platform="darwin").startswith("created")
    assert _mode(desktop / "data") == 0o700
    assert "already there" in selfhost.data_dir(desktop, platform="linux", euid=1000)
    compose = (DEPLOY / "compose.yaml").read_text()
    uid = selfhost.RELAY_UID
    assert f'user: "{uid}:{uid}"' in compose and "- ./data:/app/ncli/data" in compose


def test_waiting_for_the_gates_is_bounded_and_says_what_it_last_saw():
    """A relay that answers but is open never satisfies the wait; it ends at the bound
    with the relay's last answer. A private one does at the first read."""
    with LoopbackRelay(membership_required=False) as open_relay:
        started = time.monotonic()
        with pytest.raises(RelayTimeout, match="within 0.5s .* membership_required False"):
            selfhost.wait_for_gates(open_relay.url, timeout_s=0.5)
        assert 0.5 <= time.monotonic() - started < WAIT
    with LoopbackRelay() as gated:
        waited = selfhost.wait_for_gates(gated.url, timeout_s=WAIT)
        assert waited["nip11_reads"] == 1 and waited["advertised"]["advertises_private"]


# ============================================================ --up, end to end
class Edge:
    """Stands where Caddy does: TLS for 127.0.0.1 on a loopback port, passing bytes to
    the relay behind it. Until `up` exists (docker's `compose up -d` writes it), every
    connection is closed once its TLS handshake is done, as a stack that is not up yet."""

    def __init__(self, cert: Path, key: Path, up: Path):
        self.up, self.upstream = up, 0
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.server = asyncio.run_coroutine_threadsafe(
            asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=self.context),
            self.loop).result(WAIT)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _serve(self, reader, writer) -> None:
        if not self.up.exists():
            writer.close()
            return
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.upstream)

        async def pump(source, sink) -> None:
            try:
                while data := await source.read(65536):
                    sink.write(data)
                    await sink.drain()
            except (ConnectionError, ssl.SSLError):
                pass                        # either side hung up: the other goes too
            finally:
                sink.close()

        await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.server.close)
        self.loop.call_soon_threadsafe(self.loop.stop)


def _throwaway_ca(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A CA and a leaf for IP 127.0.0.1 it signed, by the `openssl` on PATH:
    (CA certificate, leaf certificate, leaf key)."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("needs openssl on PATH to mint a throwaway CA for the TLS edge")
    tls = tmp_path / "tls"
    tls.mkdir()
    config = tls / "openssl.cnf"
    config.write_text(
        "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = crosswire test CA\n"
        "[ca]\nbasicConstraints = critical, CA:TRUE\n"
        "keyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\n"
        "[leaf]\nbasicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\n"
        "subjectAltName = IP:127.0.0.1\nsubjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid\n")
    curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]

    def openssl_run(*argv: str) -> None:
        done = subprocess.run([openssl, *argv], capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stderr

    ca, ca_key = tls / "ca.pem", tls / "ca.key"
    leaf, leaf_key, csr = tls / "leaf.pem", tls / "leaf.key", tls / "leaf.csr"
    openssl_run("req", "-x509", "-config", str(config), "-extensions", "ca", *curve,
                "-keyout", str(ca_key), "-out", str(ca), "-days", "1")
    openssl_run("req", "-new", "-config", str(config), *curve, "-keyout", str(leaf_key),
                "-out", str(csr), "-subj", "/CN=127.0.0.1")
    openssl_run("x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(leaf), "-days", "1",
                "-extfile", str(config), "-extensions", "leaf")
    return ca, leaf, leaf_key


@pytest.fixture
def stack_host(tmp_path, monkeypatch):
    """A recording docker on PATH, a TLS edge trusted through SSL_CERT_FILE, and the
    LoopbackRelay behind it that knows itself as wss://127.0.0.1:<edge port>."""
    ca, leaf, leaf_key = _throwaway_ca(tmp_path)
    log, bin_dir = tmp_path / "docker.log", tmp_path / "bin"
    _recording_docker(bin_dir, log)
    files = {name: tmp_path / name for name in ("EDGE_UP", "NCLI_MEMBERS", "NCLI_INVITES")}
    for name, path in files.items():
        monkeypatch.setenv(name, str(path))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("SSL_CERT_FILE", str(ca))
    edge = Edge(leaf, leaf_key, files["EDGE_UP"])
    host = f"127.0.0.1:{edge.port}"
    relay = LoopbackRelay(public_url=f"wss://{host}").start()
    edge.upstream = int(relay.url.rsplit(":", 1)[1])
    try:
        yield {"host": host, "relay": relay, "log": log, **files}
    finally:
        edge.stop()
        relay.stop()


def test_up_starts_the_stack_waits_for_its_gates_enrolls_and_prints_a_working_link(
        run, tmp_path, stack_host):
    """`relay init --up`: the stack written, `docker compose up -d` on the absolute
    compose file, NIP-11 read over HTTPS until both gates answer, `setup --compose`
    enrolling this machine's key through `docker compose exec … ncli`, and one
    single-use invite minted the same way. The link it prints is redeemed by a friend
    on another machine over wss://, and the friend's hello reaches the operator."""
    host, relay, log = stack_host["host"], stack_host["relay"], stack_host["log"]
    home, friend, stack = tmp_path / "operator", tmp_path / "friend", tmp_path / "stack"
    (stack / "data").mkdir(parents=True)           # on Linux, `sudo install -d` made it
    made, err = run("--home", home, "relay", "init", "--host", host, "--dir", stack,
                    "--up", "--campaign", "team", "--timeout-seconds", WAIT)
    compose = str(stack / "compose.yaml")
    exec_ncli = ["compose", "-f", compose, "exec", "-T", "relay", "ncli", "relay"]
    operator = made["setup"]["npub"]
    pubkey = Path(stack_host["NCLI_MEMBERS"]).read_text().split()
    assert _calls(log) == [
        ["compose", "-f", compose, "up", "-d"],
        [*exec_ncli, "members", "add", *pubkey, "--config", "/app/ncli/relay.yaml"],
        [*exec_ncli, "invites", "create", "--ttl", "168h", "--max-uses", "1", "--json",
         "--config", "/app/ncli/relay.yaml"]]
    assert cli.bech32.pubkey_hex(operator) == pubkey[0], "the operator's own key enrolled"
    assert made["data_dir"].endswith("was already there; the relay (UID 65532) writes "
                                     "its store in it")
    assert made["compose_up"] == f"docker compose -f {compose} up -d"
    assert "crosswire-relay-relay-1  Started" in err, "docker's own output, on stderr"
    assert made["gates"]["advertised"]["advertises_private"] is True
    assert made["setup"]["relay"] == f"wss://{host}" and made["setup"]["campaign"] == "team"
    admin = json.loads(Path(made["setup"]["admin_file"]).read_text())
    assert compose in json.dumps(admin), "invite --admin reaches the same stack later"
    invite = made["invite"]
    assert invite["join_url"].startswith(f"https://{host}/join/#nm1_")
    assert invite["max_uses"] == 1 and "bearer secret" in err
    assert _env(stack / ".env")["RELAY_SIGNING_KEY"] not in json.dumps(made) + err

    # ncli's store, as the relay behind the edge holds it
    for member in pubkey:
        relay.add_member(member)
    for code in Path(stack_host["NCLI_INVITES"]).read_text().split():
        relay.create_invite(code=code)
    joined, _ = run("--home", friend, "join", invite["join_url"], "--as", "roland")
    assert joined["joined"] == f"wss://{host}" and joined["campaign"] == "team"
    assert joined["introduced_on_bus"]
    bus, _ = run("--home", home, "read", "bus")
    assert [m["body"] for m in bus["messages"]] == [
        f"roland joined campaign team ({joined['npub']})"]

    again, _ = run("--home", home, "relay", "init", "--host", host, "--dir", stack, "--up",
                   "--campaign", "team", "--timeout-seconds", WAIT)
    assert {outcome.split(":")[0] for outcome in again["files"].values()} == {"unchanged"}
    assert again["setup"]["npub"] == operator and again["invite"]["token"] != invite["token"]
    org = tomllib.loads(Path(again["setup"]["org_file"]).read_text())
    assert org["relay"] == f"wss://{host}" and org["campaign"] == "team"


def test_up_stops_at_its_bound_when_the_gates_never_answer(run, tmp_path, stack_host,
                                                         monkeypatch):
    """The edge never comes up: the wait ends at --timeout-seconds with what it last saw,
    and nothing after it runs. No key is enrolled, no invite minted, no campaign set up;
    running the same command again is how to resume."""
    monkeypatch.setenv("EDGE_UP", str(tmp_path / "elsewhere"))  # docker's up: not the edge
    home, stack = tmp_path / "operator", tmp_path / "stack"
    (stack / "data").mkdir(parents=True)
    _, err = run("--home", home, "relay", "init", "--host", stack_host["host"], "--dir",
                 stack, "--up", "--timeout-seconds", "1", code=1)
    assert f"wss://{stack_host['host']} did not advertise both gates within 1s" in err
    assert "the last: cannot read the NIP-11 document" in err
    assert [call[3:] for call in _calls(stack_host["log"])] == [["up", "-d"]]
    assert not (home / "nostr.toml").exists() and (stack / ".env").is_file()


# ================================================ one relay.yaml, two repositories
def _settings(text: str) -> dict[str, str]:
    """relay.yaml by dotted path ("membership.memberClaims") to its value as written:
    enough YAML for this file's block mappings and flow values, comments dropped."""
    settings: dict[str, str] = {}
    parents: list[tuple[int, str]] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = re.sub(r"\s+#.*$", "", raw)
        indent = len(line) - len(line.lstrip())
        key, _, value = line.strip().partition(":")
        while parents and parents[-1][0] >= indent:
            parents.pop()
        path = ".".join([*(name for _, name in parents), key])
        if value.strip():
            settings[path] = value.strip()
        else:
            parents.append((indent, key))
    return settings


# Settings only one side has, and why that is a deployment's choice and not drift.
ONE_SIDED = {
    "homepage": "the sibling chooses per deployment whether a browser's GET / reaches the "
                "relay's own page (not where the origin's root is another application's); "
                "this repository's Caddyfile and IngressRoute answer it 404",
}


def test_the_relay_init_writes_is_the_one_in_deploy_and_the_one_the_sibling_renders():
    """The package ships deploy/nostr-relay's stack byte for byte, so `relay init` and a
    hand-run compose deploy are one configuration. Its relay.yaml carries the gates the
    client relies on, member claims on. Against nostr-relay-deploy's
    templates/shared/relay.yaml (when it is checked out beside this repository) every
    setting must agree, a `{{ placeholder }}` there standing for whatever this file
    fixes; the settings in ONE_SIDED are the only ones either may have alone."""
    for name in selfhost.STACK_FILES:
        assert (selfhost.STACK / name).read_bytes() == (DEPLOY / name).read_bytes(), name
    ours = _settings((DEPLOY / "relay.yaml").read_text())
    for path, value in {"nip11.limitation.auth_required": "true",
                        "nip11.limitation.membership_required": "true",
                        "membership.inviteMaxUses": "1", "membership.inviteTTL": "168h",
                        "membership.memberClaims": "true",
                        "membership.publishAddRemoveEvents": "false",
                        "groups.create": "[members]", "groups.pendingJoins": "true",
                        "recipientOnlyKinds": "[1059, 4410, 4411]",
                        "blossom.membersOnly": "{upload: true, download: true}"}.items():
        assert ours.get(path) == value, path
    assert ours["limits.reads.perPubkey"] == ours["limits.events.perPubkey"], \
        "with member claims on, a member's minting is capped by its read budget"

    sibling = SIBLING / "templates/shared/relay.yaml"
    if not sibling.is_file():
        pytest.skip(f"no nostr-relay-deploy checkout at {SIBLING} (set NOSTR_RELAY_DEPLOY_DIR)")
    theirs = _settings(sibling.read_text())
    assert sorted(ours.keys() - theirs.keys() - ONE_SIDED.keys()) == [], "only here"
    assert sorted(theirs.keys() - ours.keys() - ONE_SIDED.keys()) == [], "only there"
    for path in sorted(ours.keys() & theirs.keys()):
        parts = re.split(r"\{\{[^}]*\}\}", theirs[path])
        pattern = "[^,{}]+?".join(map(re.escape, parts))
        assert re.fullmatch(pattern, ours[path]), (path, ours[path], theirs[path])
