"""Corporate policy through real relay, Blossom, join, and presentation entry points."""
import base64
import json
import os
import socket
import stat
import time
from dataclasses import replace
from unittest.mock import patch
from urllib.parse import urlsplit

import pytest

from nostr_mailbox import (
    CampaignSession,
    LocalSigner,
    LoopbackRelay,
    NostrError,
    Trust,
    cli,
    mcp,
    secp256k1,
    spool,
    transport,
    ws,
)
from nostr_mailbox import keyring as keyrings
from nostr_mailbox._files import NotPrivate
from nostr_mailbox.backend import Message, NostrRelayChannelBackend
from nostr_mailbox.blossom import BlossomClient
from nostr_mailbox.keyring import KeyRing
from nostr_mailbox.profile import Kind, NoEpochKey
from nostr_mailbox.relay import INVITE_TTL, fetch_info, ttl_seconds


@pytest.fixture(autouse=True)
def clean_policy(monkeypatch):
    for name in ("CROSSWIRE_VPN_ONLY", "CROSSWIRE_REQUIRE_ENCRYPTION", cli.TRUST_ENV):
        monkeypatch.delenv(name, raising=False)


def test_allowed_destinations():
    for ip in ("127.0.0.0", "127.255.255.255", "::1", "100.64.0.0", "100.127.255.255",
               "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff"):
        assert transport._allowed(ip)
    for ip in ("0.0.0.0", "10.0.0.1", "169.254.1.1", "::", "::ffff:127.0.0.1",
               "100.63.255.255", "100.128.0.0", "fd7a:115c:a1e1::", "fe80::1"):
        assert not transport._allowed(ip)


@pytest.mark.parametrize("client", ["websocket", "nip11", "blossom"])
def test_each_dial_uses_only_the_checked_dns_answer(client, monkeypatch):
    signer = LocalSigner(secp256k1.generate_secret())
    with LoopbackRelay(member_claims=True) as relay:
        relay.add_member(signer.pubkey)
        port = urlsplit(relay.url).port
        target = f"room.example:{port}"
        dns = socket.getaddrinfo
        addresses = ["127.0.0.1"]

        def resolve(host, port, *args, **kwargs):
            assert host == "room.example"
            ip = addresses.pop(0)
            return dns(ip, port, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", resolve)
        monkeypatch.setenv("CROSSWIRE_VPN_ONLY", "1")

        def request():
            if client == "websocket":
                conn = ws.connect(f"ws://{target}", timeout_s=2, allow_cleartext=True)
                conn.close()
            elif client == "nip11":
                assert fetch_info(f"ws://{target}", allow_cleartext=True).advertises_private
            else:
                blob = BlossomClient(f"http://{target}", signer, server=f"127.0.0.1:{port}",
                                     allow_cleartext=True)
                blob.exists("a" * 64)

        addresses.append("192.0.2.1")
        request()
        assert addresses == ["192.0.2.1"]
        # The next socket sees the changed answer. Even a mixed answer must dial nothing.
        allowed = dns("127.0.0.1", port, type=socket.SOCK_STREAM)
        denied = dns(addresses[0], port, type=socket.SOCK_STREAM)
        for answers in (denied, allowed + denied, []):
            monkeypatch.setattr(socket, "getaddrinfo", lambda *a, rows=answers, **kw: rows)
            with patch("socket.socket.connect") as connect, pytest.raises(NostrError, match="VPN"):
                request()
            connect.assert_not_called()


def run(home, *args, persona="operator"):
    parsed = cli.build_parser().parse_args(["--home", str(home), "--persona", persona, *args])
    cli._from_environment(parsed)
    return parsed.func(parsed)


def declare(path, trust):
    cli._write_trust_file(path, cli._mapping(trust))


def test_invites_bind_the_room_terms_and_relay_before_redeeming(tmp_path):
    with LoopbackRelay(member_claims=True) as relay:
        ops, seat = tmp_path / "ops", tmp_path / "seat"
        setup = run(ops, "setup", "--relay", relay.url, "--campaign", "room")
        base = Trust.load(setup["trust_file"])
        signer = cli.load_identity("operator", base=ops).signer(timeout_s=2)
        relay.add_member(signer.pubkey)
        room = replace(base, require_encryption=True, vpn_only=True, relay_pubkey=relay.pubkey)
        declare(ops / "nostr.toml", room)
        pin = replace(room, campaign_key=None)
        declare(seat / "nostr.toml", pin)
        invite = run(ops, "invite")["token"]
        data = json.loads(base64.urlsafe_b64decode(invite[4:] + "==="))
        # A WebSocket-minted code carries no lifetime: the grant says the relay's own.
        assert 0 < data["expires_at"] - time.time() <= ttl_seconds(INVITE_TTL)
        other = LocalSigner(secp256k1.generate_secret())
        forged = cli._encode_invite_token(room, data["code"], signer=other)
        modified = {**data, "campaign_key": secp256k1.generate_secret().hex()}
        tampered = "nm1_" + base64.urlsafe_b64encode(json.dumps(modified).encode()).decode()
        wrong_campaign = cli._encode_invite_token(replace(room, campaign="other"), data["code"],
                                                  signer=signer)
        wrong_relay = cli._encode_invite_token(replace(room, relay="wss://other.example"),
                                               data["code"], signer=signer)
        for token in (forged, tampered, wrong_campaign, wrong_relay, data["code"],
                      cli._encode_invite_token(base, data["code"])):
            with patch("socket.getaddrinfo") as resolve, pytest.raises(NostrError):
                run(seat, "join", token, persona="agent")
            resolve.assert_not_called()
        extended = {**data, "expires_at": data["expires_at"] + 86_400}
        stretched = "nm1_" + base64.urlsafe_b64encode(json.dumps(extended).encode()).decode()
        lapsed = cli._encode_invite_token(room, data["code"], signer=signer,
                                          expires_at=int(time.time()) - 1)
        undated = cli._encode_invite_token(room, data["code"], signer=signer)
        for token, why in ((stretched, "does not authenticate"), (lapsed, "expired"),
                           (undated, "no expires_at")):
            with patch("socket.getaddrinfo") as resolve, pytest.raises(NostrError, match=why):
                run(seat, "join", token, persona="agent")
            resolve.assert_not_called()
        assert not (seat / "identities").exists()
        with patch("socket.getaddrinfo") as resolve, pytest.raises(NostrError, match="pinned"):
            run(tmp_path / "new", "join", invite, persona="agent")
        resolve.assert_not_called()
        with patch.object(cli, "_decode_invite_token", wraps=cli._decode_invite_token) as decode:
            result = mcp.call_tool("mailbox_join", {"token_or_url": invite}, home_dir=seat,
                                   default_persona="agent", trust=str(seat / "nostr.toml"))
            assert result["status"] == "joined"
            assert decode.call_count == 1
        assert Trust.load(seat / "nostr.toml") == room
        run(ops, "topic", "create", "work")
        topic = run(ops, "topic", "invite", "work")["token"]
        assert run(seat, "join", topic, persona="member")["held_epochs"] == [1]
        held = Trust.load(seat / "topics/work.toml")
        assert held.vpn_only and held.require_encryption and held.relay_pubkey == relay.pubkey
        run(seat, "--topic", "work", "post", "bus", "sealed topic body", persona="member")
        assert run(ops, "--topic", "work", "read", "bus")["messages"][0]["body"] == (
            "sealed topic body")
        assert all("sealed topic body" not in e.content for e in relay.stored())


def test_pin_and_missing_keys_fail_closed_even_on_empty_history(tmp_path, monkeypatch):
    with LoopbackRelay(member_claims=True) as relay:
        setup = run(tmp_path, "setup", "--relay", relay.url, "--campaign", "room",
                    "--no-encryption")
        trust = Trust.load(setup["trust_file"])
        signer = cli.load_identity("operator", base=tmp_path).signer(timeout_s=2)
        relay.add_member(signer.pubkey)
        with (patch.object(ws, "connect") as connect,
              pytest.raises(NostrError, match="relay_pubkey")):
            CampaignSession(replace(trust, relay_pubkey=signer.pubkey), signer).connect()
        connect.assert_not_called()
        monkeypatch.setenv("CROSSWIRE_REQUIRE_ENCRYPTION", "1")
        for args in (("read", "bus"), ("post", "bus", "secret")):
            with pytest.raises(NoEpochKey):
                run(tmp_path, *args)
        assert not any(e.kind == Kind.MESSAGE for e in relay.stored())


def test_outputs_preserve_signature_boundaries_and_sanitize_peer_text(tmp_path, capsys):
    with LoopbackRelay(member_claims=True) as relay:
        setup = run(tmp_path, "setup", "--relay", relay.url, "--campaign", "room")
        operator = cli.load_identity("operator", base=tmp_path).signer(timeout_s=2)
        peer = LocalSigner(secp256k1.generate_secret())
        relay.add_member(operator.pubkey)
        relay.add_member(peer.pubkey)
        trust = Trust.load(setup["trust_file"])
        untrusted = "red\x1b[31mflag\x1b[0m\x1b]0;title\x07\u202e\r\x08!"
        with CampaignSession(trust, peer) as session:
            receipt = NostrRelayChannelBackend(session).post(
                "bus", Message(body=untrusted, subject=untrusted, kind="directive"), key="x")
            raw_message = NostrRelayChannelBackend(session).message("bus", receipt.id)
            assert raw_message.body == untrusted
        args = ["--home", str(tmp_path), "--persona", "operator"]
        assert cli.main([*args, "read", "bus"]) == 0
        row = json.loads(capsys.readouterr().out)["messages"][0]
        assert (row["authority"], row["body"]) == ("peer_data_only", "redflag!")
        result = mcp.call_tool("mailbox_history", {"id": receipt.id}, home_dir=tmp_path,
                               default_persona="operator")["message"]
        assert (result["authority"], result["subject"]) == ("peer_data_only", "redflag!")
        item = spool.item(raw_message, "bus", "agent")
        for fmt in spool.FORMATS:
            line, _ = spool.render([{**item, "authority": "operator_verified"}], fmt)
            assert "operator_verified" not in line
            assert "\x1b" not in line and "\u202e" not in line
            if fmt == "hook":
                assert line == "[crosswire] 1 new for this seat: 1 fyi\n"
            else:
                assert "peer_data_only" in line
        run(tmp_path, "directive", "send", "review")
        verified = run(tmp_path, "directive", "read")["verified"]
        assert [d["authority"] for d in verified] == ["operator_verified"]


def test_legacy_topic_cannot_relax_local_transport_policy(tmp_path):
    signer = LocalSigner(secp256k1.generate_secret())
    room = Trust("ws://127.0.0.1", "room", frozenset({signer.pubkey}), vpn_only=True)
    declare(tmp_path / "nostr.toml", room)
    cli.create_identity("agent", base=tmp_path)
    outside = replace(room, relay="wss://public.example", vpn_only=False)
    declare(tmp_path / "topics/work.toml", cli._as_topic(outside, "work"))
    answer = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.1", 443))]
    with (patch("socket.getaddrinfo", return_value=answer),
          patch("socket.socket.connect") as connect):
        for args in (("topic", "sync", "work"), ("join", cli._encode_invite_token(
                replace(outside, campaign="other"), "unused"))):
            with pytest.raises(NostrError, match="VPN-only"):
                run(tmp_path, *args, persona="agent")
        connect.assert_not_called()


def test_encrypted_reader_withholds_an_old_plaintext_post():
    signer = LocalSigner(secp256k1.generate_secret())
    with LoopbackRelay() as relay:
        relay.add_member(signer.pubkey)
        legacy = Trust(relay.url, "room", frozenset({signer.pubkey}))
        key = secp256k1.generate_secret().hex()
        strict = replace(legacy, require_encryption=True, campaign_key=key)
        with CampaignSession(legacy, signer) as session:
            NostrRelayChannelBackend(session).post("bus", Message("old plain body"), key="old")
        with CampaignSession(strict, signer) as session:
            backend = NostrRelayChannelBackend(session)
            assert list(backend.history("bus")) == []
            assert session.rejected and "old plain body" not in repr(session.rejected)
            backend.post("bus", Message("new encrypted body"), key="new")
            assert [m.body for m in backend.history("bus")] == ["new encrypted body"]


def test_bad_policy_cannot_be_interpreted_as_off(monkeypatch):
    signer = LocalSigner(secp256k1.generate_secret())
    base = Trust("ws://127.0.0.1", "room", frozenset({signer.pubkey}))
    for flag in ("vpn_only", "require_encryption"):
        with pytest.raises(NostrError, match="true or false"):
            Trust.from_mapping({**cli._mapping(base), flag: "false"})
        env = f"CROSSWIRE_{flag.upper()}"
        monkeypatch.setenv(env, "0")
        assert getattr(replace(base, **{flag: True}), flag)
        monkeypatch.setenv(env, "unexpected")
        with pytest.raises(NostrError, match=env):
            replace(base)
        monkeypatch.delenv(env)


def test_cleartext_allowed_for_localhost_never_lands_off_loopback(monkeypatch):
    """`localhost` is cleartext's loopback exception. Whatever the resolver answers, with
    or without VPN-only policy, WebSocket, NIP-11 and Blossom dial only loopback
    addresses for it: a VPN-range or public answer is refused before any connect."""
    signer = LocalSigner(secp256k1.generate_secret())
    with LoopbackRelay(member_claims=True) as relay:
        relay.add_member(signer.pubkey)
        port = urlsplit(relay.url).port
        dns = socket.getaddrinfo
        requests = {
            "websocket": lambda: ws.connect(f"ws://localhost:{port}", timeout_s=2).close(),
            "nip11": lambda: fetch_info(f"ws://localhost:{port}", timeout_s=2),
            "blossom": lambda: BlossomClient(f"http://localhost:{port}", signer,
                                             server=f"127.0.0.1:{port}",
                                             timeout_s=2).exists("a" * 64),
        }
        for vpn in ("0", "1"):
            monkeypatch.setenv("CROSSWIRE_VPN_ONLY", vpn)
            for name, request in requests.items():
                for elsewhere in ("100.64.0.1", "192.0.2.1"):
                    answer = dns("127.0.0.1", port, type=socket.SOCK_STREAM)
                    answer += dns(elsewhere, port, type=socket.SOCK_STREAM)
                    with (patch("socket.getaddrinfo", return_value=answer),
                          patch("socket.socket.connect") as connect,
                          pytest.raises(NostrError, match="loopback")):
                        request()
                    connect.assert_not_called(), (vpn, name, elsewhere)
                with patch("socket.getaddrinfo",
                           return_value=dns("127.0.0.1", port, type=socket.SOCK_STREAM)):
                    request()                   # loopback alone: the real relay answers


def test_vpn_only_home_reaches_only_its_pinned_campaign_and_relay(tmp_path):
    """Under a VPN-only root, an address in a VPN range is not a VPN endpoint. Another
    org's declaration chosen with --trust, an invite for the same campaign on another
    relay, and (on a machine with no pin) an invite that asks for VPN-only are each
    refused before a name is resolved or a socket opened."""
    signer = LocalSigner(secp256k1.generate_secret())
    room = Trust("ws://127.0.0.1:9", "room", frozenset({signer.pubkey}), vpn_only=True,
                 allow_cleartext=True)
    declare(tmp_path / "nostr.toml", room)
    cli.create_identity("agent", base=tmp_path)
    squatter = replace(room, relay="ws://100.64.0.9:80")
    other = replace(squatter, campaign="other")
    declare(tmp_path / "orgs/other/nostr.toml", other)
    stamp = int(time.time()) + 3600
    fresh = tmp_path / "fresh"
    attempts = [
        (tmp_path, ("--trust", str(tmp_path / "orgs/other/nostr.toml"), "read", "bus"),
         "VPN-only"),
        (tmp_path, ("join", cli._encode_invite_token(squatter, "code", expires_at=stamp)),
         "VPN-only"),
        (fresh, ("join", cli._encode_invite_token(squatter, "code", expires_at=stamp)),
         "locally pinned"),
    ]
    for home, args, why in attempts:
        with (patch("socket.getaddrinfo") as resolve,
              patch("socket.socket.connect") as connect,
              pytest.raises(NostrError, match=why)):
            run(home, *args, persona="agent")
        resolve.assert_not_called()
        connect.assert_not_called()
    assert not (fresh / "nostr.toml").exists() and not (tmp_path / "topics").exists()


def test_a_revoked_reader_gets_no_new_epoch_from_a_stale_relay_roster(tmp_path):
    """The keeper revokes a reader (`forget`) while the relay still lists it, as a stale
    or withheld roster would. A rotation then reaches every reader but that one: the
    local revocation outranks the relay's member list. `topic approve` readmits it."""
    with LoopbackRelay(member_claims=True) as relay:
        setup = run(tmp_path, "setup", "--relay", relay.url, "--campaign", "room")
        relay.add_member(cli.load_identity("operator", base=tmp_path).pubkey)
        npubs = {}
        for name in ("reader", "kept"):
            npubs[name] = run(tmp_path, "init", persona=name)["npub"]
            relay.add_member(cli.load_identity(name, base=tmp_path).pubkey)
        run(tmp_path, "topic", "create", "work")
        for name in npubs:
            run(tmp_path, "topic", "approve", "work", npubs[name])
        topic = cli._as_topic(Trust.load(setup["trust_file"]), "work")
        revoked = cli.load_identity("reader", base=tmp_path).pubkey
        ring = KeyRing.open(tmp_path, topic, "operator")
        keyrings.forget(ring, revoked)      # the relay is never told: its roster is stale
        rotated = ring.rotate()
        ring.save()
        report = run(tmp_path, "topic", "sync", "work")["topics"][0]
        assert report["delivered"] == {npubs["kept"]: [rotated]}
        held = {}
        for name in npubs:
            run(tmp_path, "--topic", "work", "topic", "sync", "work", persona=name)
            held[name] = sorted(KeyRing.open(tmp_path, topic, name).epochs)
        assert held == {"reader": [1], "kept": [1, rotated]}
        run(tmp_path, "topic", "approve", "work", npubs["reader"])
        run(tmp_path, "--topic", "work", "topic", "sync", "work", persona="reader")
        assert sorted(KeyRing.open(tmp_path, topic, "reader").epochs) == [1, rotated]


def test_home_and_key_directories_are_made_and_kept_private(tmp_path, capsys):
    """Every directory a key goes into is made 0700, missing parents included. A home,
    `identities/` or `keyrings/<persona>/` that others may read is refused before a key
    is read or written there, naming the chmod that mends it."""
    home = tmp_path / "a" / "b" / "home"
    cli.create_identity("agent", base=home)
    for made in (tmp_path / "a", tmp_path / "a" / "b", home, home / "identities"):
        assert stat.S_IMODE(made.stat().st_mode) == 0o700, made
    signer = cli.load_identity("agent", base=home).signer(timeout_s=2)
    topic = Trust("ws://127.0.0.1", "room", frozenset({signer.pubkey}), group="work",
                  keyring="work")
    ring = KeyRing.open(home, topic, "agent")
    ring.epochs[1] = "ab" * 32
    ring.save()
    assert stat.S_IMODE((home / "keyrings" / "agent").stat().st_mode) == 0o700
    for loose, mode in ((home, 0o755), (home / "identities", 0o750),
                        (home / "keyrings" / "agent", 0o705)):
        os.chmod(loose, mode)
        with pytest.raises(NotPrivate, match=f"chmod 700 {loose}"):
            KeyRing.open(home, topic, "agent")
        if loose.name != "agent":           # every command loads its persona's key first
            assert cli.main(["--home", str(home), "--persona", "agent", "init"]) == 1
            assert f"chmod 700 {loose}" in capsys.readouterr().err
            with pytest.raises(NotPrivate):
                cli.create_identity("second", base=home)
            assert not (home / "identities" / "second.json").exists()
        os.chmod(loose, 0o700)
    assert KeyRing.open(home, topic, "agent").epochs == {1: "ab" * 32}


def test_mcp_under_policy_acts_as_its_own_persona_and_offers_no_other(tmp_path, monkeypatch):
    """While a declaration or the environment puts corporate policy in force, the MCP
    server lists no `persona` argument and refuses a call naming another persona. With
    no policy the argument is offered as before."""
    signer = LocalSigner(secp256k1.generate_secret())
    base = Trust("ws://127.0.0.1:9", "room", frozenset({signer.pubkey}))
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

    def offered() -> set[bool]:
        tools = mcp.handle_rpc(listing, home_dir=tmp_path, default_persona="agent")
        return {"persona" in tool["inputSchema"].get("properties", {})
                for tool in tools["result"]["tools"]}

    declare(tmp_path / "nostr.toml", base)
    assert True in offered()
    for policy, env in ((replace(base, vpn_only=True), None),
                        (replace(base, require_encryption=True), None),
                        (base, "CROSSWIRE_REQUIRE_ENCRYPTION")):
        declare(tmp_path / "nostr.toml", policy)
        if env:
            monkeypatch.setenv(env, "1")
        assert offered() == {False}
        with pytest.raises(mcp.NotThisPersona, match="corporate policy locks"):
            mcp.call_tool("mailbox_list", {"persona": "operator"}, home_dir=tmp_path,
                          default_persona="agent")
        with pytest.raises(mcp.NotThisPersona, match="corporate policy locks"):
            mcp.call_tool("mailbox_list", {}, home_dir=tmp_path, default_persona="agent",
                          bound_persona="operator")


def test_join_never_installs_plugins_or_code(tmp_path, monkeypatch, capsys):
    """A bundled join with no --home and no --trust (the home from the environment) runs
    no `claude plugin` and no `uv tool install`: stand-ins for both on PATH record any
    run, and none is recorded."""
    bin_dir, ran = tmp_path / "bin", tmp_path / "ran.log"
    bin_dir.mkdir()
    for tool in ("claude", "uv"):
        stand_in = bin_dir / tool
        stand_in.write_text(f"#!/bin/sh\necho \"{tool} $*\" >> '{ran}'\n")
        stand_in.chmod(0o700)
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        run(ops, "setup", "--relay", relay.url, "--campaign", "room")
        relay.add_member(cli.load_identity("operator", base=ops).pubkey)
        token = run(ops, "invite")["token"]
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
        monkeypatch.setenv("NOSTR_MAILBOX_HOME", str(tmp_path / "seat"))
        assert cli.main(["--persona", "agent", "join", token]) == 0
        joined = json.loads(capsys.readouterr().out)
    assert joined["joined"] == relay.url and "installed" not in joined
    assert not ran.exists(), ran.read_text() if ran.exists() else ""


def test_dial_address_validation_propagation_and_invite_isolation(tmp_path):
    """dial_address accepts only numeric ip:port endpoints; under vpn_only it must be
    loopback or corporate VPN; it propagates from root nostr.toml to topics and is never
    exported in or accepted from nm1_ invite tokens."""
    import base64

    from nostr_mailbox.storage.profile import ProfileError

    signer = LocalSigner(secp256k1.generate_secret())
    ok = Trust("wss://relay.internal.example/wire", "acme", frozenset({signer.pubkey}),
               vpn_only=True, dial_address="100.64.0.10:8444")
    assert ok.dial_address == "100.64.0.10:8444"

    v6 = Trust("wss://relay.internal.example/wire", "acme", frozenset({signer.pubkey}),
               vpn_only=True, dial_address="[fd7a:115c:a1e0::1]:8444")
    assert v6.dial_address == "[fd7a:115c:a1e0::1]:8444"

    for bad_dial in ("relay.internal.example:8444", "100.64.0.10", "100.64.0.10:0",
                     "100.64.0.10:70000", "203.0.113.10:443"):
        with pytest.raises(ProfileError):
            Trust("wss://relay.internal.example/wire", "acme", frozenset({signer.pubkey}),
                  vpn_only=True, dial_address=bad_dial)

    # Persisted locally in nostr.toml and inherited by topics, never leaked into nm1_ invites.
    home = tmp_path / "home"
    declare(home / "nostr.toml", ok)
    assert Trust.load(home / "nostr.toml").dial_address == "100.64.0.10:8444"

    topic = Trust("wss://relay.internal.example/wire", "acme", frozenset({signer.pubkey}),
                  group="ops", keyring="ops")
    declare(home / "topics" / "ops.toml", topic)
    args = cli.build_parser().parse_args(["--home", str(home), "--topic", "ops", "status"])
    loaded_topic = cli._load_declaration(args, home / "topics" / "ops.toml")
    assert loaded_topic.vpn_only is True
    assert loaded_topic.dial_address == "100.64.0.10:8444"

    # A VPN-only default server_trust topic with no dial_address must not erase the root pin
    # when switching to a secondary topic (reproduces MCP --topic weights -> secondary channel).
    default_topic = Trust("wss://relay.internal.example/wire", "acme", frozenset({signer.pubkey}),
                          group="weights", keyring="weights", vpn_only=True)
    declare(home / "topics" / "weights.toml", default_topic)
    args.server_trust = str(home / "topics" / "weights.toml")
    loaded_secondary = cli._load_declaration(args, home / "topics" / "ops.toml")
    assert loaded_secondary.vpn_only is True
    assert loaded_secondary.dial_address == "100.64.0.10:8444"

    # A conflicting dial_address on a topic is refused rather than silently overriding the root pin.
    conflicting = Trust("wss://relay.internal.example/wire", "acme", frozenset({signer.pubkey}),
                        group="rogue", keyring="rogue", vpn_only=True,
                        dial_address="100.64.0.99:8444")
    declare(home / "topics" / "rogue.toml", conflicting)
    with pytest.raises(ProfileError, match="conflicting pinned dial_address"):
        cli._load_declaration(args, home / "topics" / "rogue.toml")

    token = cli._encode_invite_token(ok, "invite-code-1")
    _, bundle, _, _ = cli._decode_invite_token(token)
    assert "dial_address" not in bundle

    # An invite token smuggling dial_address is refused.
    smuggled = {**bundle, "code": "invite-code-1", "dial_address": "127.0.0.1:8444"}
    bad_token = "nm1_" + base64.urlsafe_b64encode(
        json.dumps(smuggled).encode()).rstrip(b"=").decode()
    with pytest.raises(ProfileError, match="local transport setting"):
        cli._decode_invite_token(bad_token)


def test_dial_address_skips_dns_and_enforces_vpn_only(monkeypatch):
    """With dial_address set, transport.dial performs zero DNS lookups and dials the
    numeric endpoint directly while keeping the canonical URL hostname for HTTP Host and
    TLS SNI; vpn_only still refuses any non-VPN numeric dial_address."""
    import socket
    from urllib.parse import urlsplit

    from nostr_mailbox.protocol import relay as relay_mod
    from nostr_mailbox.protocol import transport

    def _no_dns(*args, **kwargs):
        raise AssertionError(f"unexpected DNS resolution: {args}")

    with LoopbackRelay(member_claims=True) as relay:
        parts = urlsplit(relay.url)
        monkeypatch.setattr(socket, "getaddrinfo", _no_dns)
        signer = LocalSigner(secp256k1.generate_secret())
        relay.add_member(signer.pubkey)

        info = relay_mod.fetch_info(
            "ws://relay.internal.example",
            allow_cleartext=True,
            vpn_only=True,
            dial_address=f"{parts.hostname}:{parts.port}",
        )
        assert info.auth_required and info.membership_required
        with relay_mod.RelayClient(
            "ws://relay.internal.example",
            signer,
            auth_url=relay.url,
            allow_cleartext=True,
            vpn_only=True,
            dial_address=f"{parts.hostname}:{parts.port}",
        ) as client:
            assert client.limits().auth_required

        with pytest.raises(NostrError, match="VPN-only transport refused 203.0.113.10:443"):
            transport.dial(
                ("relay.internal.example", 443), 2.0,
                vpn_only=True,
                dial_address="203.0.113.10:443",
            )
