"""Witnesses for the one canonical relay URL, a relay published under a path, and
`relay move`, which takes a home from a relay's old public URL to its new one.

A relay compares the URL in a NIP-42 proof with its own NCLI_NIP11_URL literally, so one
relay must be one string. `canonical_relay_url` gives that string; `Trust` declares,
signs and writes only it; every comparison of relay URLs (grants, invites, keyrings,
the org registry, a signer's pin) is made between canonical forms on both sides, so a
record written `wss://h/` or `wss://h:443` still names `wss://h`. Moving a relay from
`wss://h` to `wss://h/wire` changes that string, and `relay move` rewrites a home's
files and publishes its grants again on the new one.

Nothing is mocked. Relays are LoopbackRelays on loopback sockets (the real `ncli` is in
test_nostr_ncli.py), and the CLI runs in this process as `crosswire` would."""
import hashlib
import http.client
import json
import tomllib
from argparse import Namespace
from pathlib import Path

import pytest

import nostr_mailbox
from nostr_mailbox import (
    CampaignSession,
    LoopbackRelay,
    ProfileError,
    RelayClient,
    RelayRejected,
    SignerServer,
    Trust,
    acl,
    bech32,
    cli,
    create_identity,
)
from nostr_mailbox._files import write_private
from nostr_mailbox.event import sign_with_secret, unsigned
from nostr_mailbox.identity import AUTH_KIND, LocalSigner
from nostr_mailbox.keyring import KeyRing
from nostr_mailbox.profile import canonical_relay_url

ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME")
OLD = "wss://relay.campaign.example"
NEW = "wss://relay.campaign.example/wire"
WAIT = 5.0
OPERATOR_SECRET = hashlib.sha256(b"relay-url-operator").digest()
OPERATOR = LocalSigner(OPERATOR_SECRET)


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch, tmp_path):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NOSTR_MAILBOX_HOME", str(tmp_path / "no-ambient-home"))


@pytest.fixture
def run(capsys):
    """The CLI in this process, as persona `who` on the machine at `home`. Returns what
    it printed, parsed; with `code=1`, what it said on stderr."""
    def invoke(home: Path, who: str, *argv, code: int = 0):
        status = cli.main(["--home", str(home), "--identity", who, *map(str, argv)])
        out, err = capsys.readouterr()
        assert status == code, err or out
        return json.loads(out) if status == 0 else err
    return invoke


def _files(home: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in sorted(home.rglob("*")) if p.is_file()}


# ======================================================== the one canonical form
CANONICAL = {
    "wss://relay.campaign.example": "wss://relay.campaign.example",
    "wss://relay.campaign.example/": "wss://relay.campaign.example",
    "wss://relay.campaign.example:443": "wss://relay.campaign.example",
    "WSS://Relay.Campaign.Example:443/wire/": "wss://relay.campaign.example/wire",
    "wss://relay.campaign.example/wire": "wss://relay.campaign.example/wire",
    "wss://relay.campaign.example:8443/a/b~c.d_e-f": "wss://relay.campaign.example:8443/a/b~c.d_e-f",
    "wss://h/Wire": "wss://h/Wire",                     # a path keeps its case
    "ws://127.0.0.1:5500/": "ws://127.0.0.1:5500",
    "ws://relay.internal:80": "ws://relay.internal",
    "ws://relay.internal:443": "ws://relay.internal:443",
    "wss://h:": "wss://h",                              # an empty port is the default
    "ws://[::1]:5500": "ws://[::1]:5500",
}
REFUSED = {
    "wss://h/wire//": "segment", "wss://h//": "segment", "wss://h/./wire": "segment",
    "wss://h/a/../b": "segment", "wss://h/%7Ewire": "segment", "wss://h/a b": "visible ASCII",
    "wss://h?tenant=1": "query", "wss://h/#x": "fragment", "wss://u@h": "credentials",
    "wss://u:p@h": "credentials", "https://h": "ws/wss URL", "wss://h:0": "port 0",
    "wss://h:port": "usable URL", "wss://h:65536": "usable URL", "wss://h.é": "ASCII",
    "wss://h%41": "host", "wss://": "ws/wss URL", " wss://h": "visible ASCII",
}


def test_a_relay_url_has_exactly_one_canonical_form():
    """The form the gateway, the Console and the deploy templates produce and compare,
    and the one NCLI_NIP11_URL must say: scheme and host lowercase, no default port, no
    trailing slash, a path of unreserved segments. What is not plainly one relay URL
    is refused, never guessed at, with the name of what was given."""
    assert nostr_mailbox.canonical_relay_url is canonical_relay_url
    for given, wanted in CANONICAL.items():
        assert canonical_relay_url(given) == wanted, given
        assert canonical_relay_url(wanted) == wanted, "canonical is a fixed point"
    for given, why in REFUSED.items():
        with pytest.raises(ProfileError, match=why):
            canonical_relay_url(given, "RELAY_PUBLIC_URL")
    with pytest.raises(ProfileError, match="^RELAY_PUBLIC_URL must be a string"):
        canonical_relay_url(None, "RELAY_PUBLIC_URL")


def test_a_trust_declares_signs_and_writes_only_the_canonical_form(tmp_path):
    """Whatever spelling a declaration or a token carries, the Trust built from it holds
    the canonical one: that is what its seat signs in NIP-42, binds its grants to, and
    writes back. Its blobs live under the relay's URL with the path kept, and the
    server it names in a blob authorization is the public host alone."""
    trust = Trust.from_mapping({"schema": "cf.transport/1", "campaign": "camp",
                                "operator_pubkeys": [OPERATOR.pubkey],
                                "relay": "WSS://Relay.Campaign.Example:443/wire/",
                                "blossom": "HTTPS://Blobs.Campaign.Example/files/"})
    assert (trust.relay, trust.blossom) == (NEW, "https://blobs.campaign.example/files")
    assert cli._mapping(trust)["relay"] == NEW
    assert Trust(**{**trust.__dict__, "relay": OLD + "/"}) == Trust(**{**trust.__dict__,
                                                                       "relay": OLD})
    published = Trust(relay=NEW + "/", campaign="camp", operator_pubkeys=frozenset({"a" * 64}))
    assert (published.blossom_base, published.blossom_origin, published.blossom_server) == (
        "https://relay.campaign.example/wire", "https://relay.campaign.example",
        "relay.campaign.example")
    dialled = Trust(relay="ws://127.0.0.1:15500/", relay_auth_url=NEW + "/", campaign="camp",
                    operator_pubkeys=frozenset({"a" * 64}))
    assert (dialled.relay, dialled.relay_auth_url) == ("ws://127.0.0.1:15500", NEW)
    assert (dialled.blossom_base, dialled.blossom_server) == (
        "http://127.0.0.1:15500", "relay.campaign.example"), "the relay's own root paths"

    path = tmp_path / "nostr.toml"
    cli._write_trust_file(path, cli._mapping(dialled))
    assert tomllib.loads(path.read_text())["relay_auth_url"] == NEW


def test_join_links_keep_the_relays_path_and_every_reader_takes_them(tmp_path):
    """A join link is the relay's public URL, path and all, with /join/ and the token in
    the fragment; `join` and the gateway read the token out of such a link."""
    trust = Trust(relay="ws://127.0.0.1:15500", relay_auth_url=NEW, campaign="camp",
                  operator_pubkeys=frozenset({OPERATOR.pubkey}))
    token = cli._encode_invite_token(trust, "bearer-code", member="roland")
    link = cli._join_url(trust, token)
    assert link == f"https://relay.campaign.example/wire/join/#{token}"
    assert cli._join_url(Trust(relay=OLD + "/", campaign="camp",
                               operator_pubkeys=frozenset({OPERATOR.pubkey})), token) == \
        f"https://relay.campaign.example/join/#{token}"
    for carried in (link, f"{link}&topic=room&role=read-only",
                    f"https://relay.campaign.example/wire/#join={token}&topic=room"):
        assert cli._token_from_link(carried) == token
    code_file = tmp_path / "link.txt"
    code_file.write_text(link)
    args = Namespace(token=None, code_file=str(code_file))
    code, bundle, member, _ = cli._invite_input(args)
    assert (code, member, bundle["relay_auth_url"]) == ("bearer-code", "roland", NEW)


# ================================================= comparisons, canonical on both sides
def _grant(relay_tag: str, peer: str, *, stamp: int) -> object:
    return sign_with_secret(unsigned(acl.GRANT, [
        ["mbx", OPERATOR.pubkey], ["p", peer], *acl.terms_tags("send_only", (), "trusted_auto",
                                                                True),
        ["relay", relay_tag]], "", stamp), OPERATOR_SECRET)


def test_a_grant_keyring_org_entry_or_signer_pin_written_in_another_spelling_still_matches(
        tmp_path):
    """Records written before relay URLs were canonical, or by another program, name the
    relay as they please: `wss://h/`, `wss://H:443`. Each is compared canonically, so
    it still names `wss://h`; one that names another relay, or no relay URL at all,
    still does not."""
    peer, other = "b" * 64, "c" * 64
    events = [_grant(OLD + ":443/", peer, stamp=10), _grant("wss://elsewhere.example", other,
                                                             stamp=11),
              _grant("not a url", "d" * 64, stamp=12)]
    state = acl.derive(OPERATOR.pubkey, events, relay=OLD + "/", at=20)
    assert sorted(state.grants) == [peer]
    assert [ident for ident, _ in state.rejected] == [events[1].id, events[2].id]

    # a keyring written `wss://Relay.Campaign.Example/` is the ring of `wss://…example`
    home = tmp_path / "home"
    owner = create_identity("alice", base=home)
    topic = Trust(relay=OLD, campaign="camp", group="room", keyring="room",
                  operator_pubkeys=frozenset({owner.pubkey}))
    ring = KeyRing.open(home, topic, "alice")
    ring.relay, ring.epochs = "WSS://Relay.Campaign.Example/", {1: "e" * 64}
    ring.save()
    assert KeyRing.open(home, topic, "alice").epochs == {1: "e" * 64}
    with pytest.raises(ProfileError, match=f"relay move --from {OLD} --to {NEW}"):
        KeyRing.open(home, Trust(**{**topic.__dict__, "relay": NEW}), "alice")

    # an org registry entry written `wss://…:443` is the entry of the same relay
    args = Namespace(home=str(home))
    cli._write_org(cli._org_path(args, "camp"), {
        "schema": cli.ORG_SCHEMA, "campaign": "camp", "relay": OLD + ":443",
        "operator_pubkeys": [], "personas": ["alice"], "updated_at": 1})
    assert cli._org_entry_for(args, "camp", OLD)[1]["personas"] == ["alice"]
    with pytest.raises(ProfileError, match="relay move --from"):
        cli._org_entry_for(args, "camp", NEW)

    # a signer pinned to `…/wire/` signs a proof for `…/wire`, and for nothing else
    server = SignerServer(tmp_path / "s.sock", OPERATOR, allow_kinds=frozenset({AUTH_KIND}),
                          relay=NEW + "/")
    assert server.relay == NEW

    def proof(relay_url: str) -> dict:
        return server._answer(json.dumps({"method": "sign_event", "event": {
            "created_at": 1, "kind": AUTH_KIND, "content": "",
            "tags": [["relay", relay_url], ["challenge", "x"]]}}))
    assert "event" in proof(NEW) and "event" in proof("WSS://relay.campaign.example/wire/")
    assert proof(OLD) == {"error": f"this signer authenticates to {NEW} only"}
    assert "error" in proof("not a url")


# ================================================== a relay published under a path
def test_the_loopback_relay_compares_the_nip42_url_literally_whatever_its_path(tmp_path):
    """As ncli does (nmilat nip42/auth.go), the relay takes only its own name, byte for
    byte: `…/wire/` and the bare host are refused by a relay named `…/wire`. A Trust
    given `…/wire/` makes it `…/wire` and gets in, and its blobs go to the relay's root
    paths at the address it dials, under the server name of the public host; the
    descriptor is under the relay's publicURL."""
    seat = create_identity("seat", base=tmp_path).signer(timeout_s=WAIT)
    with LoopbackRelay(public_url=NEW, blossom_public_url=f"https://{NEW[6:]}") as relay:
        relay.add_member(seat.pubkey)
        for named in (NEW + "/", OLD, NEW.upper()):
            with pytest.raises(RelayRejected, match="different relay"):
                RelayClient(relay.url, seat, timeout_s=WAIT, auth_url=named).connect()
        trust = Trust(relay=relay.url + "/", relay_auth_url=NEW + "/", campaign="camp",
                      operator_pubkeys=frozenset({OPERATOR.pubkey}))
        with CampaignSession(trust, seat, timeout_s=WAIT) as session:
            assert session.relay.auth_url == NEW
            assert session.relay.query({"kinds": [8891], "limit": 1}) == []
            blobs = session.blobs()
            assert (blobs.base, blobs.server) == (relay.http_url, "relay.campaign.example")
            blob = blobs.upload(b"under /wire", content_type="text/plain")
            assert blob.url == f"https://relay.campaign.example/wire/media/{blob.sha256}.txt"
            assert blobs.download(blob.sha256) == b"under /wire"
            conn = http.client.HTTPConnection("127.0.0.1", int(relay.url.rsplit(":", 1)[1]),
                                              timeout=WAIT)
            conn.request("GET", f"/{blob.sha256}")
            assert conn.getresponse().status == 401, "an anonymous read is refused"
            conn.close()


# ========================================================================= relay move
def _legacy_home(home: Path) -> None:
    """A home written before relay URLs were canonical: its campaign's relay is the old
    public URL spelled `…/`, a topic dials a port-forward and names the old URL as
    its NIP-42 name, a second campaign lives on another relay, and its rings and org
    entries name the old relay in two more spellings. It holds no identity: nothing is
    re-granted, so nothing dials out."""
    operators = [bech32.npub(OPERATOR.pubkey)]
    cli._write_trust_file(home / "nostr.toml", {
        "schema": "cf.transport/1", "relay": OLD + "/", "campaign": "camp",
        "operator_pubkeys": operators, "campaign_key": "1" * 64})
    cli._write_trust_file(home / "topics/room.toml", {
        "schema": "cf.transport/1", "relay": "ws://127.0.0.1:15500", "relay_auth_url": OLD,
        "campaign": "camp", "group": "room", "keyring": "room", "operator_pubkeys": operators})
    cli._write_trust_file(home / "orgs/other/nostr.toml", {
        "schema": "cf.transport/1", "relay": "wss://elsewhere.example", "campaign": "other",
        "operator_pubkeys": operators})
    for campaign, relay in (("camp", OLD + ":443"), ("other", "wss://elsewhere.example")):
        cli._write_org(home / "orgs" / f"{campaign}.toml", {
            "schema": cli.ORG_SCHEMA, "campaign": campaign, "relay": relay,
            "operator_pubkeys": operators, "personas": ["alice"], "updated_at": 1})
    for persona, name, relay in (("alice", "room", "WSS://relay.campaign.example/"),
                                 ("bob", "side", "wss://elsewhere.example")):
        write_private(home / "keyrings" / persona / f"{name}.json", json.dumps({
            "schema": "cf.keyring-file/1", "name": name, "campaign": "camp", "owner": "a" * 64,
            "relay": relay, "current": 1, "epochs": {"1": "e" * 64}, "authorities": [],
            "seen": [], "registry": {"members": {}, "invites": {"d" * 64: {"for": "later",
                                                                          "role": "read-only",
                                                                          "created_at": 5}},
                                     "delivered": {}, "revoked": {}, "refused": {},
                                     "rev": 1}}, indent=2) + "\n")


def test_relay_move_rewrites_only_what_names_the_old_url_and_refuses_before_writing(run,
                                                                                   tmp_path):
    """`--dry-run` prints the whole plan and writes nothing. A real run rewrites the
    relay URL, and only it, wherever it named the old one: the campaign's `relay`, the
    topic's `relay_auth_url` (its port-forward stays), the org entry and the ring; the
    other campaign and the other relay's ring are left alone. A target that is not
    canonical, a target the home already names, and a file it cannot read are each
    refused with nothing written; with --from, a second run finds nothing to do."""
    home = tmp_path / "home"
    _legacy_home(home)
    before = _files(home)

    refused = run(home, "alice", "relay", "move", "--to", NEW + "/", code=1)
    assert f"canonical form {NEW!r}" in refused and _files(home) == before

    plan = run(home, "alice", "relay", "move", "--to", NEW, "--dry-run")
    assert _files(home) == before, "a dry run writes nothing"
    assert (plan["from"], plan["to"], plan["dry_run"], plan["regrant"]) == (OLD, NEW, True, [])
    assert {(Path(d["path"]).name, json.dumps(d["set"], sort_keys=True))
            for d in plan["declarations"]} == {
        ("nostr.toml", json.dumps({"relay": [OLD + "/", NEW]})),
        ("room.toml", json.dumps({"relay_auth_url": [OLD, NEW]}))}
    assert [(u["campaign"], u["relay"]) for u in plan["untouched"]] == [
        ("other", "wss://elsewhere.example")]
    assert [(o["campaign"], o["set"]) for o in plan["org_entries"]] == [
        ("camp", {"relay": [OLD + ":443", NEW]})]
    assert [(k["persona"], k["topic"], k["set"], k["unredeemed_topic_invites"])
            for k in plan["keyrings"]] == [
        ("alice", "room", {"relay": ["WSS://relay.campaign.example/", NEW]},
         [{"for": "later", "role": "read-only", "created_at": 5}])]

    broken = home / "keyrings/carol/broken.json"
    write_private(broken, "{not json")
    assert "cannot read the keyring" in run(home, "alice", "relay", "move", "--to", NEW, code=1)
    assert _files(home) == {**before, broken: b"{not json"}, "nothing was written"
    broken.unlink()

    moved = run(home, "alice", "relay", "move", "--to", NEW)
    assert sorted(Path(p).name for p in moved["written"]) == [
        "camp.toml", "nostr.toml", "room.json", "room.toml"]
    root, topic = Trust.load(home / "nostr.toml"), Trust.load(home / "topics/room.toml")
    assert (root.relay, root.relay_auth_url, root.campaign_key) == (NEW, None, "1" * 64)
    assert (topic.relay, topic.relay_auth_url) == ("ws://127.0.0.1:15500", NEW)
    old_lines = before[home / "nostr.toml"].decode().splitlines()
    assert [line for line in (home / "nostr.toml").read_text().splitlines()
            if line not in old_lines] == [f'relay = "{NEW}"'], "one line changed"
    assert Trust.load(home / "orgs/other/nostr.toml").relay == "wss://elsewhere.example"
    assert cli.read_org(home / "orgs/camp.toml")["relay"] == NEW
    assert cli.read_org(home / "orgs/other.toml")["relay"] == "wss://elsewhere.example"
    assert json.loads((home / "keyrings/alice/room.json").read_text())["relay"] == NEW
    assert json.loads((home / "keyrings/bob/side.json").read_text())["relay"] == \
        "wss://elsewhere.example"

    after = _files(home)
    assert "already names" in run(home, "alice", "relay", "move", "--to", NEW, code=1)
    again = run(home, "alice", "relay", "move", "--from", OLD + "/", "--to", NEW)
    assert (again["declarations"], again["org_entries"], again["keyrings"]) == ([], [], [])
    assert _files(home) == after, "run again, it changes nothing"


def test_a_relay_renamed_under_a_path_keeps_its_owner_and_member_after_relay_move(run,
                                                                                   tmp_path):
    """An owner and a member, each on a machine of their own, dial the relay itself
    and sign its public name A: a room with a key ring, a post in it, and a grant on
    the owner's mailbox, all bound to A. The relay is renamed B (`/wire` on the same
    host). Until a home moves, the relay turns it away. The owner moves (a dry run
    first, which writes nothing), then the member: the member reads the owner's post
    again, the grant bound to A is ignored on B, and the one `relay move` published on
    B is what lets the member's mail into the owner's mailbox. The mailbox invite and
    the room invite nobody redeemed on A are listed to be minted again."""
    owner_home, member_home = tmp_path / "owner", tmp_path / "member"
    with LoopbackRelay(public_url=OLD, member_claims=True) as relay:
        made = run(owner_home, "owner", "setup", "--relay", relay.url, "--campaign", "camp")
        root = Path(made["trust_file"])
        root.write_text(root.read_text() + f'relay_auth_url = "{OLD}/"\n')
        relay.add_member(bech32.pubkey_hex(made["npub"]))
        run(owner_home, "owner", "topic", "create", "room")
        token = run(owner_home, "owner", "topic", "invite", "room", "--for", "member")["token"]
        member = run(member_home, "member", "join", token)["npub"]
        run(owner_home, "owner", "topic", "invite", "room", "--for", "later")
        spare = run(owner_home, "owner", "acl", "invite", "--label", "spare")["invite_id"]
        run(owner_home, "owner", "acl", "grant", member, "--trust", "trusted_auto")
        on_old = run(owner_home, "owner", "acl", "list")["grants"]
        assert [g["npub"] for g in on_old] == [member]
        room = ("--topic", "room")
        run(owner_home, "owner", *room, "post", "bus", "before the move", "--kind", "finding")
        read = run(member_home, "member", *room, "read", "bus", "--kind", "finding")["messages"]
        assert [m["body"] for m in read] == ["before the move"]

        relay.public_url = NEW                  # NCLI_NIP11_URL is now …/wire
        assert "different relay" in run(member_home, "member", *room, "read", "bus", code=1)

        before = _files(owner_home)
        plan = run(owner_home, "owner", "relay", "move", "--to", NEW, "--dry-run")
        assert _files(owner_home) == before, "a dry run writes and publishes nothing"
        (owner,) = plan["regrant"]
        assert [g["npub"] for g in owner["grants"]] == [member] and owner["regranted"] == []
        assert owner["grants"][0]["replaces"] == on_old[0]["proof"]
        assert [i["invite_id"] for i in owner["invites_to_remint"]] == [spare]
        assert [i["for"] for k in plan["keyrings"]
                for i in k.get("unredeemed_topic_invites", [])] == ["later"]

        moved = run(owner_home, "owner", "relay", "move", "--to", NEW)
        (regranted,) = moved["regrant"][0]["regranted"]
        assert {Path(d["path"]).name: d["set"] for d in moved["declarations"]} == {
            "nostr.toml": {"relay_auth_url": [OLD + "/", NEW]},
            "room.toml": {"relay_auth_url": [OLD, NEW]}}
        assert "invites_to_remint" in moved["next"]
        joined = run(member_home, "member", *room, "relay", "move", "--to", NEW)
        assert [r["grants"] for r in joined["regrant"]] == [[]], "a member re-grants nothing"
        assert {Path(k["path"]).name for k in joined["keyrings"]} == {"room.json"}

        read = run(member_home, "member", *room, "read", "bus", "--kind", "finding")["messages"]
        assert [m["body"] for m in read] == ["before the move"]
        listed = run(owner_home, "owner", "acl", "list")
        assert [(g["npub"], g["proof"]) for g in listed["grants"]] == [(member, [regranted])]
        assert any(ident == on_old[0]["proof"][-1] and "bound to relay" in why
                   for ident, why in ((r["id"], r["why"]) for r in listed["rejected"]))
        sent = run(member_home, "member", *room, "mail", "send", "--to", made["npub"],
                   "after the move")
        mail = run(owner_home, "owner", "mail", "read")["messages"]
        assert [(m["id"], m["state"]) for m in mail] == [(sent["id"], "unread")]
        run(owner_home, "owner", "relay", "move", "--from", OLD, "--to", NEW)
        assert run(owner_home, "owner", "acl", "list")["grants"][0]["proof"] == [regranted], \
            "run again, nothing is published twice"
