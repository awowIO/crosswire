"""Witnesses for `nostr-mailbox mcp`: the nine v0.2 tools over JSON-RPC 2.0, against a
relay that really runs.

Nothing is mocked. `LoopbackRelay` is a server on a loopback TCP socket speaking the
same NIP-01/29/42/43 and Blossom a deployed relay does. Every tool call below travels
the wire: a JSON-RPC request through `serve_stdio`, the real `nostr-mailbox mcp` process
on real pipes, or real HTTP to a server on a loopback port (`mcp_http`, the console),
its reply parsed back. Each machine is its own home directory, and every file a tool
writes is a real file. The Claude Desktop entry is written by the real installer and
launched the way an MCP stdio client launches it. The one pure-function witness is the
page rule's single-oversized-row case: no event the campaign sends can be that large.

What these witnesses cannot show: ChatGPT, Claude.ai and Claude Desktop themselves. The
OpenAPI document is held to what a GPT Action imports (OpenAPI 3.1, an operationId and a
short description per operation, a bearer scheme or, under a magic URL, none); the OAuth
sign-in is driven here as the MCP authorization spec has a client drive it (a 401, RFC
9728 and 8414 discovery, RFC 7591 registration, a consent form posted as a browser posts
it, PKCE S256); the import and the click in a real client need that client. The
`tools/list` budget is held in characters: the suite has no tokenizer (standard library
only), and ~4.3 characters per token puts 4,500 characters near 1,000 tokens."""
import base64
import hashlib
import html
import http.client
import io
import json
import math
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest

from nostr_mailbox import LoopbackRelay, Trust, bech32, cli, mcp, mcp_http, origin, telemetry, ui
from nostr_mailbox.backend import iso
from nostr_mailbox.errors import NostrError
from nostr_mailbox.keyring import KeyRing
from nostr_mailbox.relay import MAX_MESSAGE_BYTES

SKILL = Path(__file__).resolve().parents[1] / "skills/nostr-mailbox"
WAIT = 5.0              # the suite's convention: a witness that passes never waits this long
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME")
# The v0.4 contract's discovery budget for the fullest catalog (stdio): ~1,200 tokens.
CATALOG_BUDGET_CHARS = 5_100


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch):
    """Each witness names its home and persona; nothing comes from the caller's shell."""
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


def _framed(message: dict) -> bytes:
    data = json.dumps(message).encode()
    return b"Content-Length: %d\r\n\r\n" % len(data) + data


def _replies(data: bytes) -> list:
    """Every message a server wrote, newline-delimited or Content-Length framed."""
    stream, out = io.BytesIO(data), []
    while line := stream.readline():
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1])
            assert stream.readline() == b"\r\n"
            out.append(json.loads(stream.read(length)))
        else:
            out.append(json.loads(line))
    return out


def _compact_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _said(result: dict) -> dict:
    """What a tool result says, as a server in the default results mode (`text`) sends
    it: one text, the whole JSON object minified, and no structuredContent copy."""
    assert "structuredContent" not in result, "the object is sent once, as text"
    [part] = result["content"]
    said = json.loads(part["text"])
    assert part["type"] == "text" and part["text"] == _compact_json(said), \
        "the text is the object, minified"
    return said


def _wire(home: Path, server_persona: str, name: str, arguments: dict, **server) -> dict:
    """One tools/call, sent as a JSON line through serve_stdio (a server started as
    `server_persona`; a `persona` argument overrides it; `server` its other keywords):
    the reply as it came."""
    request = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
               "params": {"name": name, "arguments": arguments}}
    written = io.BytesIO()
    mcp.serve_stdio(io.BytesIO(json.dumps(request).encode() + b"\n"), written,
                    home_dir=home, default_persona=server_persona, **server)
    [reply] = _replies(written.getvalue())
    assert reply["id"] == 7
    return reply


def _tool(home: Path, server_persona: str, name: str, **arguments) -> dict:
    reply = _wire(home, server_persona, name, arguments)
    assert "error" not in reply, reply
    result = reply["result"]
    assert result["isError"] is False, result["content"][0]["text"]
    return _said(result)


def _refused(home: Path, server_persona: str, name: str, **arguments) -> dict:
    """A tool's refusal, {code, field?, hint, next?}, as its one JSON text."""
    reply = _wire(home, server_persona, name, arguments)
    assert "error" not in reply, reply
    result = reply["result"]
    assert result["isError"] is True, result
    said = _said(result)
    assert said["code"] and said["hint"]
    return said


def _meta(**changes) -> dict:
    """The `meta` a post through `_tool` carries: this machine, the harness of a client
    that sent no clientInfo (the environment's, here none: `cli`), this process's MCP
    session, and that session's codename as its agent (nobody named it)."""
    return {"machine": origin.machine(), "harness": "cli",
            "session_id": mcp.process_session_id(),
            "agent": origin.codename(mcp.process_session_id()), **changes}


def _follow(home: Path, server_persona: str, said: dict) -> dict:
    """Make the call a refusal names as `next`, exactly as it names it."""
    return _tool(home, server_persona, said["next"]["tool"], **said["next"]["arguments"])


@pytest.fixture
def cli_run(capsys):
    """The CLI in this process, as `persona` on the machine at `home`."""
    def run(home: Path, persona: str, *argv) -> dict:
        status = cli.main(["--home", str(home), "--persona", persona, *map(str, argv)])
        out, err = capsys.readouterr()
        assert status == 0, err or out
        return json.loads(out)
    return run


@pytest.fixture
def as_operator(monkeypatch):
    """The server's operator said its MCP clients may act as an operator
    (CROSSWIRE_MCP_ALLOW_OPERATOR=1): the witnesses of what an operator's invite, revoke
    and ruling do once they are let through. The default refusal has a witness of its own."""
    monkeypatch.setenv(mcp.ALLOW_OPERATOR_ENV, "1")


@pytest.fixture
def attach_from_tmp(monkeypatch, tmp_path):
    """Files are attached from the witness's own tmp_path (CROSSWIRE_ATTACH_ROOT): the
    suite runs each witness in a working directory that holds nothing."""
    monkeypatch.setenv(mcp.ATTACH_ROOT_ENV, str(tmp_path))


def _setup(cli_run, relay, home: Path, persona: str, campaign: str) -> dict:
    made = cli_run(home, persona, "setup", "--relay", relay.url, "--campaign", campaign)
    relay.add_member(bech32.pubkey_hex(made["npub"]))
    return made


def _member(cli_run, relay, home: Path, persona: str) -> str:
    """A second persona of `home`, admitted to the relay: its npub."""
    npub = cli_run(home, persona, "init")["npub"]
    relay.add_member(bech32.pubkey_hex(npub))
    return npub


def test_nine_tools_carry_a_topic_from_invite_to_revocation(cli_run, tmp_path, as_operator,
                                                            attach_from_tmp):
    """The operator's machine keeps topic `wave`. Roland, a second persona on a laptop
    that already has one, joins from the one link a read-only invite returns, posts a
    finding with an encrypted attachment, and files a claim; the operator watches,
    acks, replays, runs the board, and revokes him. A third persona of that laptop,
    invited write-only, is given no key and can neither read nor post. Every call is a
    JSON-RPC message, and every refusal names its code, field and repair."""
    with LoopbackRelay(member_claims=True) as relay:
        ops, laptop = tmp_path / "operator-machine", tmp_path / "laptop"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")

        listed = _tool(ops, "operator", "mailbox_list")
        assert listed == {"persona": "operator", "default_channel": "bus", "channels": [
            {"id": "bus", "name": "bus", "org": "camp", "access": "member",
             "capabilities": ["read", "post", "board", "invite"], "roles": ["operator"]},
            {"id": "wave", "name": "wave", "org": "camp", "access": "keeper",
             "capabilities": ["read", "post", "board", "invite", "revoke"]}]}
        assert str(ops) not in _compact_json(listed), "no local path unless asked for"
        inventory = _tool(ops, "operator", "mailbox_list", detail="diagnostics")
        assert inventory["default_org"] == "camp" and inventory["active_persona"] == "operator"
        [org] = inventory["orgs"]
        assert org["registry_file"] == str(ops / "orgs/camp.toml")
        assert stat.S_IMODE((ops / "orgs/camp.toml").stat().st_mode) == 0o600
        assert (org["declaration"], org["default"], org["channels"]) == (
            str(ops / "nostr.toml"), True, ["wave"])
        assert org["personas"] == [{"name": "operator", "roles": ["operator"]}]
        assert inventory["channels"] == [{"name": "wave", "campaign": "camp",
                                          "relay": relay.url, "keyring": "wave",
                                          "held_epochs": [1], "current_epoch": 1,
                                          "keeper": True}]

        # an invite with a role: one link, its bearer once; recorded beside the invite
        invited = _tool(ops, "operator", "mailbox_invite", target="wave", role="read-only",
                        recipient="roland")
        assert set(invited) == {"scope", "channel", "join_url", "recipient", "role", "history",
                                "role_note"}
        assert (invited["scope"], invited["channel"], invited["role"], invited["history"]) == (
            "topic", "wave", "read-only", "all")
        assert "does not stop it writing" in invited["role_note"]
        token = invited["join_url"].split("#", 1)[1]
        assert invited["join_url"] == "http" + relay.url[2:] + "/join/#" + token
        assert token.startswith("nm1_") and _compact_json(invited).count(token) == 1
        [recorded] = KeyRing.open(ops, Trust.load(ops / "topics/wave.toml"),
                                  "operator").registry["invites"].values()
        assert (recorded["role"], recorded["for"]) == ("read-only", "roland")

        # roland: a second persona on a machine that already has one, joining by the link
        cli_run(laptop, "laptop", "init")
        joined = _tool(laptop, "laptop", "mailbox_join", persona="roland",
                       token_or_url=invited["join_url"], as_member="roland")
        assert re.fullmatch(r"[0-9a-f]{64}", joined["introduced_on_bus"])
        assert joined == {"status": "joined", "channel": "wave", "persona": "roland",
                          "org": "camp", "role": "read-only", "held_epochs": [1],
                          "member": "roland", "introduced_on_bus": joined["introduced_on_bus"]}
        seen = _tool(laptop, "roland", "mailbox_list")
        assert seen == {"persona": "roland", "default_channel": None, "channels": [
            {"id": "wave", "name": "wave", "org": "camp", "access": "member",
             "capabilities": ["read", "post", "board"]}]}, \
            "a topic token carries no campaign_key, so it never becomes the org's bus"
        aside = _tool(laptop, "roland", "mailbox_list", detail="diagnostics")
        assert [p["name"] for p in aside["personas"]] == ["laptop", "roland"]
        roland_npub = aside["personas"][1]["npub"]
        assert aside["orgs"][0]["personas"] == [{"name": "roland", "roles": ["member"]}]

        # a write-only invite carries no key. On the same laptop its holder's ring is its
        # own and empty beside roland's, so it reads nothing and cannot post here
        drop = _tool(ops, "operator", "mailbox_invite", target="wave", role="write-only",
                     recipient="vendor")
        assert drop["role"] == "write-only" and "given none" in drop["role_note"]
        assert "history" not in drop, "a write-only member is given no epoch"
        said = _refused(ops, "operator", "mailbox_invite", target="wave", role="write-only",
                        history="from-now")
        assert said["code"] == "refused" and "write-only member is given none" in said["hint"]
        vendor = _tool(laptop, "laptop", "mailbox_join", persona="vendor",
                       token_or_url=drop["join_url"])
        assert (vendor["role"], vendor["held_epochs"]) == ("write-only", [])
        assert "mail send" in vendor["next"], "the one way a write-only member writes"
        mine = _tool(laptop, "vendor", "mailbox_list")
        assert [(c["id"], c["access"], c["capabilities"]) for c in mine["channels"]] == [
            ("wave", "no_read_key", [])]
        assert [k["name"] for k in _tool(laptop, "vendor", "mailbox_list",
                                         detail="diagnostics")["keyrings"]] == ["wave"]
        said = _refused(laptop, "vendor", "mailbox_post", channel="wave", body="cannot")
        assert said["code"] == "no_read_key" and "write-only member is given none" in said["hint"]

        # a finding with an attachment; a body that looks like a flag stays a body
        fixture = tmp_path / "trace.json"
        fixture.write_bytes(b'{"lost_ok": "replayed twice"}')
        posted = _tool(laptop, "roland", "mailbox_post", channel="wave",
                       body="--reply-to=forged", kind="finding", files=[str(fixture)])
        assert (posted["status"], posted["channel"]) == ("posted", "wave")
        assert 0 < posted["bytes_used_pct"] < 100
        [attached] = posted["attachments"]
        assert attached["plaintext_sha256"] == hashlib.sha256(fixture.read_bytes()).hexdigest()
        ciphertext = attached["ref"].removeprefix("blob:")
        assert ciphertext != attached["plaintext_sha256"]
        assert b"replayed twice" not in relay.blossom.blobs[ciphertext]

        pending = _tool(ops, "operator", "mailbox_watch", channel="wave", headers_only=False)
        assert set(pending) == {"channel", "messages"}, "all of it fits: no cursor"
        [finding] = [m for m in pending["messages"] if m.get("kind") == "finding"]
        assert finding == {"authority": "peer_data_only", "id": posted["id"],
                           "from": roland_npub, "at": finding["at"],
                           "at_iso": iso(finding["at"]), "body": "--reply-to=forged",
                           "kind": "finding", "refs": [attached["ref"]],
                           "meta": _meta(owner="roland")}, (
                               "compact: no empty subject or reply_to; the name roland joined "
                               "as is the owner his posts carry")
        [hello] = [m for m in pending["messages"] if m.get("subject") == "member-joined:roland"]
        assert hello["id"] == joined["introduced_on_bus"]
        settled = _tool(ops, "operator", "mailbox_ack", channel="wave", id=finding["id"],
                        result_ref="PR#7")
        assert settled == {"message_id": finding["id"], "disposition": "handled",
                           "pending": False, "already_recorded": False, "result_ref": "PR#7",
                           "ack_event_id": settled["ack_event_id"]}
        assert finding["id"] not in {m["id"] for m in _tool(
            ops, "operator", "mailbox_watch", channel="wave")["messages"]}, "settled: not again"
        replay = _tool(ops, "operator", "mailbox_history", channel="wave", kind="finding")
        assert [m["id"] for m in replay["messages"]] == [finding["id"]], "history keeps it"
        got = cli_run(ops, "operator", "--topic", "wave", "blob", "get", ciphertext,
                      "--out", tmp_path / "got.json")
        assert got["sealed"] and (tmp_path / "got.json").read_bytes() == fixture.read_bytes()

        # the board: a route, a condition, roland's claim on it, the operator's ruling
        def board(home, persona, action, **params):
            return _tool(home, persona, "mailbox_board", channel="wave", action=action,
                         params=params)

        board(ops, "operator", "route_put", route="retry-dedupe", state="active",
              hypothesis="-k: a dash-led hypothesis", evidence=["fixture f1"],
              falsification_criterion="a retry creates a second record")
        assert [(r["route"], r["hypothesis"], r["evidence"]) for r in board(
            ops, "operator", "route_list")["routes"]] == [
            ("retry-dedupe", "-k: a dash-led hypothesis", ["fixture f1"])]
        opened = board(ops, "operator", "condition_open", condition="ac-1",
                       goal="Make retries idempotent.", next_action="Reproduce it.",
                       statement="A retry after a lost OK creates nothing new.")
        assert opened["written"] and opened["rev"] == 1
        claim = board(laptop, "roland", "claim_put", condition="ac-1", condition_rev=1,
                      effect="closes", candidate_digest=attached["plaintext_sha256"],
                      evidence_ref=[attached["ref"]])
        ruled = board(ops, "operator", "claim_decide", claim_id=claim["event_id"],
                      outcome="accepted", reason="the fixture replays once",
                      next_action="Merge it.")
        assert ruled["decision"]["outcome"] == "accepted"
        assert ruled["condition"]["state"] == "closed"

        # what the server refuses, why, and the call that repairs it
        said = _refused(ops, "operator", "mailbox_post", channel="wavee", body="typo")
        assert (said["code"], said["field"]) == ("unknown_channel", "channel")
        assert "holds no channel 'wavee'" in said["hint"]
        assert said["next"] == {"tool": "mailbox_list", "arguments": {}}
        blobs = len(relay.blossom.blobs)
        said = _refused(ops, "operator", "mailbox_post", channel="wave", body="x",
                        kind="Not A Kind", files=[str(fixture)])
        assert (said["code"], said["field"]) == ("invalid_argument", "kind")
        assert len(relay.blossom.blobs) == blobs, "refused before any file was uploaded"
        said = _refused(ops, "operator", "mailbox_board", channel="wave", action="route_put",
                        params={"route": "r", "state": "active", "hypothesis": "h",
                                "falsification": "f"})
        assert (said["code"], said["field"]) == ("unknown_argument", "params.falsification")
        assert said["next"] == {"tool": "mailbox_list",
                                "arguments": {"board_action": "route_put"}}
        said = _refused(ops, "operator", "mailbox_board", channel="wave",
                        action="condition_open",
                        params={"condition": "ac-2", "goal": "g", "statement": "s"})
        assert (said["code"], said["field"]) == ("missing_field", "params.next_action")

        # revoke: the keeper's alone; the topic rotates past him, and the relay stops
        # serving it to him
        said = _refused(laptop, "roland", "mailbox_revoke", channel="wave", member=roland_npub)
        assert said["code"] == "keeper_required"
        revoked = _tool(ops, "operator", "mailbox_revoke", channel="wave", member=roland_npub)
        assert (revoked["channel"], revoked["revoked"], revoked["rotated_to"]) == (
            "wave", roland_npub, 2)
        assert _tool(laptop, "roland", "mailbox_history", channel="wave")["messages"] == []


def test_a_second_org_joins_beside_the_first_and_each_bus_has_its_own_channel_id(
        cli_run, tmp_path, as_operator):
    """Sam joins org alpha, then org beta. Beta's declaration goes beside alpha's, never
    over it (alpha's campaign_key would be lost), and each bus has a channel id of its
    own: alpha's, the default, is `bus`, and beta's is `org/beta/bus`. v0.1's `org`
    argument is refused with where the bus now lives."""
    with LoopbackRelay(member_claims=True) as relay:
        alpha, beta, laptop = (tmp_path / name for name in ("alpha", "beta", "laptop"))
        _setup(cli_run, relay, alpha, "alice", "alpha")
        _setup(cli_run, relay, beta, "bob", "beta")

        first = _tool(alpha, "alice", "mailbox_invite", target="alpha", scope="org",
                      recipient="sam")
        assert (first["scope"], first["channel"], first["recipient"]) == ("org", "bus", "sam")
        token = first["join_url"].split("#", 1)[1]
        assert token.startswith("nm1_") and "token" not in first
        console_link = f"http{relay.url[2:]}/#join={token}&topic=alpha"
        joined = _tool(laptop, "sam", "mailbox_join", token_or_url=console_link)
        assert (joined["status"], joined["channel"], joined["org"], joined["member"]) == (
            "joined", "bus", "alpha", "sam"), "the web console's link form joins too"
        alpha_declared = (laptop / "nostr.toml").read_text()

        second = _tool(beta, "bob", "mailbox_invite", target="bus")
        assert (second["scope"], second["channel"]) == ("org", "bus"), "bob's bus is beta's"
        joined = _tool(laptop, "sam", "mailbox_join", token_or_url=second["join_url"])
        assert (joined["channel"], joined["org"]) == ("org/beta/bus", "beta")
        assert "next" not in joined, "the channel id says where; no CLI flag to learn"
        assert (laptop / "nostr.toml").read_text() == alpha_declared, "alpha is kept whole"
        listed = _tool(laptop, "sam", "mailbox_list")
        assert [(c["id"], c["org"]) for c in listed["channels"]] == [
            ("bus", "alpha"), ("org/beta/bus", "beta")]
        inventory = _tool(laptop, "sam", "mailbox_list", detail="diagnostics")
        assert {o["campaign"]: (o["default"], o["declaration"], o["personas"])
                for o in inventory["orgs"]} == {
            "alpha": (True, str(laptop / "nostr.toml"), [{"name": "sam", "roles": ["member"]}]),
            "beta": (False, str(laptop / "orgs/beta/nostr.toml"),
                     [{"name": "sam", "roles": ["member"]}])}

        _tool(laptop, "sam", "mailbox_post", channel="org/beta/bus", body="hello beta")
        _tool(laptop, "sam", "mailbox_post", channel="bus", body="hello alpha")
        assert [m["body"] for m in _tool(beta, "bob", "mailbox_watch",
                                         headers_only=False)["messages"]] == ["hello beta"]
        heard = _tool(alpha, "alice", "mailbox_watch", channel="bus",
                      headers_only=False)["messages"]
        assert sorted((m.get("subject", ""), m["body"]) for m in heard) == [
            ("", "hello alpha"),
            ("member-joined:sam", f"sam joined campaign alpha ({inventory['personas'][0]['npub']})")
        ], "alpha hears sam's introduction (its invite named him) and nothing of beta"

        said = _refused(laptop, "sam", "mailbox_post", channel="org/gamma/bus", body="nobody")
        assert said["code"] == "unknown_channel" and "no declaration of org 'gamma'" in said["hint"]
        said = _refused(laptop, "sam", "mailbox_post", channel="bus", org="beta", body="x")
        assert (said["code"], said["field"]) == ("unknown_argument", "org")
        assert "org/<campaign>/bus" in said["hint"]
        said = _refused(alpha, "alice", "mailbox_invite", target="alpha", scope="org",
                        role="read-only")
        assert (said["code"], said["field"]) == ("conflicting_arguments", "role")
        said = _refused(alpha, "alice", "mailbox_invite", target="org/alpha/bus", scope="topic")
        assert (said["code"], said["field"]) == ("conflicting_arguments", "scope")


def test_serve_stdio_answers_line_and_content_length_json_rpc_and_guards_its_streams(
        tmp_path, capsys):
    """Requests in both framings, a notification, a batch, garbage, an unknown method and
    tool, arguments the schema refuses, and a tool call that would have read stdin: each
    gets the reply it is owed, in its own framing, and nothing but protocol reaches
    stdout. Tool calls run on threads of their own, so replies are matched by id."""
    def line(message) -> bytes:
        return json.dumps(message).encode() + b"\n"

    def call(req_id, name, arguments):
        return {"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}

    stream = b"".join([
        line({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                         "clientInfo": {"name": "witness", "version": "0"}}}),
        line({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        _framed({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        b"{this is not json\n",
        _framed(call(3, "mailbox_join", {"token_or_url": "-"})),
        line(call(4, "mailbox_list", {"persona": "scout"})),
        line([{"jsonrpc": "2.0", "id": 5, "method": "ping"},
              {"jsonrpc": "2.0", "method": "notifications/cancelled"}]),
        line({"jsonrpc": "2.0", "id": 6, "method": "resources/list"}),
        line(call(8, "mailbox_teleport", {})),
        line(call(9, "mailbox_watch", {"channel": "bus", "wait_seconds": -1})),
        line(call(10, "mailbox_post", {"channel": "", "body": "x"})),
    ])
    written = io.BytesIO()
    assert mcp.serve_stdio(io.BytesIO(stream), written, home_dir=tmp_path) == 0
    replies = _replies(written.getvalue())
    [batch] = [r for r in replies if isinstance(r, list)]
    by_id = {r["id"]: r for r in replies if isinstance(r, dict)}
    assert sorted(by_id, key=str) == sorted([None, 1, 2, 3, 4, 6, 8, 9, 10], key=str)
    assert written.getvalue().count(b"Content-Length:") == 2, "framed in, framed out"

    assert by_id[1]["result"]["protocolVersion"] == "2024-11-05"
    assert by_id[1]["result"]["serverInfo"]["name"] == "nostr-mailbox"
    assert "mailbox_watch, act, then mailbox_ack" in by_id[1]["result"]["instructions"]
    assert [t["name"] for t in by_id[2]["result"]["tools"]] == list(mcp.HANDLERS)
    assert by_id[None]["error"]["code"] == -32700
    stdin_read = by_id[3]["result"]
    assert stdin_read["isError"] is True
    assert "stdin carries the MCP protocol" in _said(stdin_read)["hint"]
    assert _said(by_id[4]["result"])["persona"] == "scout", \
        "the stream after the refused stdin read was not consumed"
    assert batch == [{"jsonrpc": "2.0", "id": 5, "result": {}}], "a notification owes nothing"
    assert by_id[6]["error"]["code"] == -32601
    assert by_id[8]["error"]["code"] == -32602 and "mailbox_teleport" in by_id[8]["error"][
        "message"], "an unknown tool stays a JSON-RPC error"
    negative = by_id[9]["result"]
    assert negative["isError"] is True and _said(negative)["code"] == \
        "invalid_argument" and _said(negative)["field"] == "wait_seconds", \
        "a schema refusal is a tool result the model reads, not a protocol error"
    blank = _said(by_id[10]["result"])
    assert (blank["code"], blank["field"]) == ("unknown_channel", "channel")
    assert capsys.readouterr().out == ""


def test_the_mcp_subcommand_serves_over_real_pipes(tmp_path):
    """`python -m nostr_mailbox --persona scout mcp`: the real command on real pipes. Its
    stdout holds the protocol and nothing else, and it exits 0 when stdin closes."""
    cli.main(["--home", str(tmp_path), "--persona", "scout", "init"])
    requests = (_framed({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {"protocolVersion": "2025-06-18"}})
                + _framed({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                           "params": {"name": "mailbox_list", "arguments": {}}}))
    env = {k: v for k, v in os.environ.items() if k not in ENV}
    done = subprocess.run(
        [sys.executable, "-m", "nostr_mailbox", "--home", str(tmp_path), "--persona", "scout",
         "mcp"], input=requests, capture_output=True, timeout=WAIT,
        env={**env, "PYTHONPATH": str(SKILL)})
    assert done.returncode == 0, done.stderr.decode()
    init, listed = _replies(done.stdout)
    assert init["result"]["protocolVersion"] == "2025-06-18"
    seen = _said(listed["result"])
    assert (seen["persona"], seen["default_channel"], seen["channels"]) == ("scout", None, [])
    assert "mailbox_join" in seen["next"], "nothing joined: it says what to do first"


def test_tools_list_stays_within_its_budget_and_offers_each_client_what_it_can_use(
        tmp_path):
    """The v0.2 catalog: nine tools, the stdio one within CATALOG_BUDGET_CHARS. A client
    that may be on another machine (HTTP) is offered no argument naming a file here; a
    connection granted one persona (OAuth) no `persona` at all, so it pays for no choice
    it cannot make. Every tool's schema is closed, and board actions stay out of it
    (`mailbox_list(board_action)` hands them out)."""
    def listed(**server) -> tuple[list, int]:
        written = io.BytesIO()
        request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
        mcp.serve_stdio(io.BytesIO(request + b"\n"), written, home_dir=tmp_path, **server)
        [reply] = _replies(written.getvalue())
        return reply["result"]["tools"], len(_compact_json(reply["result"]))

    stdio, stdio_chars = listed()
    remote, remote_chars = listed(local_files=False)
    granted, granted_chars = listed(local_files=False, bound_persona="scout")
    assert [t["name"] for t in stdio] == [
        "mailbox_list", "mailbox_watch", "mailbox_history", "mailbox_ack", "mailbox_post",
        "mailbox_invite", "mailbox_join", "mailbox_board", "mailbox_revoke"]
    assert stdio_chars <= CATALOG_BUDGET_CHARS, (
        f"stdio tools/list is {stdio_chars:,} chars, "
        f"{100 * stdio_chars / CATALOG_BUDGET_CHARS:.0f}% of {CATALOG_BUDGET_CHARS:,}")
    assert granted_chars < remote_chars < stdio_chars

    def props(tools) -> dict:
        return {t["name"]: set(t["inputSchema"]["properties"]) for t in tools}

    assert {"files", "request_id"} <= props(stdio)["mailbox_post"]
    assert "code_file" in props(stdio)["mailbox_invite"]
    assert "files" not in props(remote)["mailbox_post"]
    assert "code_file" not in props(remote)["mailbox_invite"]
    assert all("persona" in p for p in props(remote).values())
    assert not any("persona" in p for p in props(granted).values())
    assert all(t["inputSchema"]["additionalProperties"] is False for t in stdio)
    watch = {t["name"]: t for t in stdio}["mailbox_watch"]["inputSchema"]["properties"]
    assert watch["wait_seconds"] == {"type": "integer", "minimum": 0, "maximum": 30,
                                     "default": 0}
    assert watch["limit"] == {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}
    assert watch["for_me"] == {"type": "boolean", "default": False}
    assert watch["headers_only"] == {"type": "boolean", "default": True}, "headers first"
    history = {t["name"]: t for t in stdio}["mailbox_history"]["inputSchema"]["properties"]
    assert history["headers_only"] == watch["headers_only"]
    assert watch["kinds"] == {"type": "array", "items": {"type": "string",
                                                         "pattern": "^[a-z][a-z0-9_-]{0,31}$"}}
    post = {t["name"]: t for t in stdio}["mailbox_post"]["inputSchema"]["properties"]
    assert post["to"] == {"type": "array", "items": {"type": "string"}}
    assert post["reply_to"] == {"type": "string", "pattern": "^[0-9a-f]{8,64}$"}
    assert post["urgency"] == {"type": "string", "enum": ["fyi", "action", "blocker"]}
    board = {t["name"]: t for t in stdio}["mailbox_board"]
    assert len(board["description"]) < 120 and "claim_put(" not in board["description"]


def test_watch_history_and_ack_page_by_rows_and_bytes_with_exact_cursors(cli_run, tmp_path):
    """Thirteen messages posted within a second or two: a watch delivers ten and a
    cursor the other three, each once, same-second ties included; reading settles
    nothing. History pages from the newest back. Large bodies end a page by the
    24 KiB byte cap before `limit` does, and say so; no body is ever cut. A cursor is
    refused by another tool or filter, and one this server never issued is named so.
    `mailbox_ack` settles alone: a deferral keeps the message pending, the first
    settlement stands, and an unknown id is not_found."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        _member(cli_run, relay, ops, "worker")
        ids = [_tool(ops, "worker", "mailbox_post", channel="bus", body=f"note {i}")["id"]
               for i in range(13)]

        first = _tool(ops, "operator", "mailbox_watch")     # no channel: the default
        assert first["channel"] == "bus" and len(first["messages"]) == mcp.PAGE_ROWS
        assert "held_back" not in first, "limit ended this page, not bytes"
        second = _tool(ops, "operator", "mailbox_watch", cursor=first["next_cursor"])
        assert len(second["messages"]) == 3 and "next_cursor" not in second
        delivered = [m["id"] for m in first["messages"] + second["messages"]]
        assert sorted(delivered) == sorted(ids) and len(set(delivered)) == 13, \
            "every pending message once, across the page boundary"
        assert all(m == {"authority": "peer_data_only",
                         "id": m["id"], "from": "worker", "at": m["at"], "at_iso": iso(m["at"]),
                         "meta": _meta()} for m in first["messages"]), \
            "headers only by default; a local persona's posts carry its name"
        assert [m["id"] for m in _tool(ops, "operator", "mailbox_watch")["messages"]] == \
            delivered[:10], "reading settles nothing: a fresh pass starts again"

        newest = _tool(ops, "operator", "mailbox_history", limit=5)
        assert [m["id"] for m in newest["messages"]] == delivered[-5:]
        older = _tool(ops, "operator", "mailbox_history", limit=5, cursor=newest["next_cursor"])
        assert [m["id"] for m in older["messages"]] == delivered[-10:-5]
        oldest = _tool(ops, "operator", "mailbox_history", limit=5, cursor=older["next_cursor"])
        assert [m["id"] for m in oldest["messages"]] == delivered[:3]
        assert "next_cursor" not in oldest

        said = _refused(ops, "operator", "mailbox_history", limit=5, kind="message",
                        cursor=newest["next_cursor"])
        assert (said["code"], said["field"]) == ("cursor_scope_mismatch", "cursor")
        assert said["next"] == {"tool": "mailbox_history",
                                "arguments": {"limit": 5, "kind": "message"}}
        assert _refused(ops, "operator", "mailbox_watch", cursor=newest["next_cursor"])[
            "code"] == "cursor_scope_mismatch", "a history cursor is no watch's"
        assert _refused(ops, "operator", "mailbox_history", cursor="not-a-cursor")[
            "code"] == "invalid_cursor"

        worker = _tool(ops, "worker", "mailbox_list", detail="diagnostics")["personas"]
        whole = _tool(ops, "operator", "mailbox_history", id=ids[0])
        assert whole["message"] == {
            "authority": "peer_data_only",
            "id": ids[0], "author": {p["name"]: p["pubkey"] for p in worker}["worker"],
            "from": "worker", "at": whole["message"]["at"],
            "at_iso": iso(whole["message"]["at"]), "kind": "message", "subject": "",
            "body": "note 0", "refs": [], "reply_to": None, "meta": _meta(),
            "key": whole["message"]["key"]}, "one message by id is always whole"
        assert _refused(ops, "operator", "mailbox_history", id=ids[0], limit=3)[
            "code"] == "conflicting_arguments"
        said = _refused(ops, "operator", "mailbox_history", id=ids[0], headers_only=True)
        assert (said["code"], said["next"]["arguments"]) == (
            "conflicting_arguments", {"channel": "bus", "id": ids[0]})
        assert _refused(ops, "operator", "mailbox_history", id="0" * 64)["code"] == "not_found"

        # bytes end the page: four 7,000-byte bodies do not fit 24 KiB together. Within
        # one second the journal orders by event id, so where they fall is the relay's
        big = [_tool(ops, "worker", "mailbox_post", channel="bus",
                     body=f"{i}" + "x" * 7_000)["id"] for i in range(4)]
        headers = _tool(ops, "operator", "mailbox_history", limit=mcp.PAGE_ROWS_MAX)
        assert len(headers["messages"]) == 17 and "next_cursor" not in headers, \
            "headers only: the whole journal fits one page"
        assert not any("body" in m for m in headers["messages"])
        capped = _tool(ops, "operator", "mailbox_history", limit=mcp.PAGE_ROWS_MAX,
                       headers_only=False)
        rest = _tool(ops, "operator", "mailbox_history", limit=mcp.PAGE_ROWS_MAX,
                     headers_only=False, cursor=capped["next_cursor"])
        assert "next_cursor" not in rest
        journal = rest["messages"] + capped["messages"]
        assert sorted(m["id"] for m in journal) == sorted(delivered + big), \
            "the two pages tile the journal: every message once"
        rows = len(capped["messages"])
        assert re.fullmatch(rf"{rows} rows, [\d,]+ of 24,576 bytes \(\d+%\); next_cursor "
                            "continues", capped["held_back"])
        used = len(_compact_json(capped["messages"]).encode())
        assert used <= mcp.PAGE_BYTES < used + 1 + len(_compact_json(
            rest["messages"][-1]).encode()), "the byte cap, not limit, ended the page"
        assert all(len(m["body"]) == 7_001 for m in journal if m["id"] in big), "never cut"

        # settlement: a deferral leaves it pending, the first terminal ack stands
        target = delivered[0]
        deferred = _tool(ops, "operator", "mailbox_ack", channel="bus", id=target,
                         disposition="deferred", note="after the release")
        assert (deferred["disposition"], deferred["pending"]) == ("deferred", True)
        assert target in [m["id"] for m in _tool(ops, "operator", "mailbox_watch")["messages"]]
        done = _tool(ops, "operator", "mailbox_ack", channel="bus", id=target)
        assert (done["disposition"], done["pending"], done["already_recorded"]) == (
            "handled", False, False) and "result_ref" not in done
        again = _tool(ops, "operator", "mailbox_ack", channel="bus", id=target,
                      disposition="ignored")
        assert (again["disposition"], again["already_recorded"], again["requested"]) == (
            "handled", True, "ignored"), "the first settlement stands, and says it differs"
        assert again["ack_event_id"] == done["ack_event_id"]
        assert target not in [m["id"] for m in _tool(ops, "operator", "mailbox_watch",
                                                     limit=50)["messages"]]
        said = _refused(ops, "operator", "mailbox_ack", channel="bus", id="0" * 64)
        assert (said["code"], said["field"]) == ("not_found", "id")


def test_watch_keeps_what_is_for_this_seat_and_shows_headers_before_bodies(cli_run,
                                                                           tmp_path):
    """`for_me` keeps a message addressed to this seat (any case, a leading `@`) or to
    its npub, a reply to its own message, and a blocker; it leaves out chatter and what
    is addressed to another seat. `kinds` narrows it further, `headers_only` drops the
    bodies, which `mailbox_history(id)` returns whole. `to` and `urgency` show only as
    their author set them. The filters hold inside a long-poll: chatter neither ends the
    wait nor comes back with it. A filtered cursor is no plain watch's; an empty `kinds`
    or `to` entry is refused with the repair."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        made = _setup(cli_run, relay, ops, "operator", "camp")
        _member(cli_run, relay, ops, "worker")
        mine = _tool(ops, "operator", "mailbox_post", channel="bus", body="who takes it?")["id"]

        def post(body: str, **said) -> str:
            return _tool(ops, "worker", "mailbox_post", channel="bus", body=body, **said)["id"]

        chatter, elsewhere = post("lunch at noon"), post("carol only", to=["carol"])
        direct = post("operator, review this", to=["@Operator"], kind="handoff")
        by_key = post("by npub", to=[made["npub"].upper()])
        reply, red = post("I take it", reply_to=mine), post("main is red", urgency="blocker")
        note = post("docs moved", to=["operator"], kind="note", urgency="fyi")
        relevant = {direct, by_key, reply, red, note}

        everything = _tool(ops, "operator", "mailbox_watch", limit=50)["messages"]
        assert {m["id"] for m in everything} == relevant | {chatter, elsewhere}
        heads = _tool(ops, "operator", "mailbox_watch", for_me=True, headers_only=True,
                      limit=50)["messages"]
        assert {m["id"] for m in heads} == relevant and not any("body" in m for m in heads)
        assert [m["at"] for m in heads] == sorted(m["at"] for m in heads), "oldest first"
        rows = {m["id"]: m for m in heads}
        assert rows[direct] == {"authority": "peer_data_only",
                                "id": direct, "from": "worker", "at": rows[direct]["at"],
                                "at_iso": iso(rows[direct]["at"]), "kind": "handoff",
                                "to": ["Operator"], "meta": _meta()}
        assert rows[red]["urgency"] == "blocker" and "to" not in rows[red]
        assert rows[reply]["reply_to"] == mine and "urgency" not in rows[reply]
        assert (rows[note]["to"], rows[note]["urgency"]) == (["operator"], "fyi")
        assert [m["id"] for m in _tool(ops, "operator", "mailbox_watch", for_me=True,
                                       kinds=["note", "note"])["messages"]] == [note]
        whole = _tool(ops, "operator", "mailbox_history", id=direct)["message"]
        assert (whole["body"], whole["to"]) == ("operator, review this", ["Operator"])
        assert "urgency" not in whole

        page = _tool(ops, "operator", "mailbox_watch", for_me=True, limit=2)
        rest = _tool(ops, "operator", "mailbox_watch", for_me=True, limit=50,
                     cursor=page["next_cursor"])
        assert {m["id"] for m in page["messages"] + rest["messages"]} == relevant
        said = _refused(ops, "operator", "mailbox_watch", cursor=page["next_cursor"])
        assert said["code"] == "cursor_scope_mismatch"
        said = _refused(ops, "operator", "mailbox_watch", for_me=True, kinds=[])
        assert (said["code"], said["field"]) == ("invalid_argument", "kinds")
        assert said["next"] == {"tool": "mailbox_watch", "arguments": {"for_me": True}}
        assert _follow(ops, "operator", said)["messages"]
        said = _refused(ops, "operator", "mailbox_post", channel="bus", body="x", to=[" @ "])
        assert (said["code"], said["field"]) == ("invalid_argument", "to")

        for ident in relevant:
            _tool(ops, "operator", "mailbox_ack", channel="bus", id=ident)
        heard: queue.Queue = queue.Queue()
        listening = relay.subscriptions()
        waiter = threading.Thread(target=lambda: heard.put(_tool(
            ops, "operator", "mailbox_watch", for_me=True, wait_seconds=20)), daemon=True)
        waiter.start()
        deadline = time.monotonic() + WAIT
        while relay.subscriptions() == listening:
            assert time.monotonic() < deadline, "the watch never subscribed"
            time.sleep(0)
        post("more chatter")
        wanted = post("operator: one more", to=["operator"])
        got = heard.get(timeout=WAIT)
        assert [m["id"] for m in got["messages"]] == [wanted] and "timed_out" not in got


def test_a_page_carries_a_row_bigger_than_itself_whole():
    """No event the campaign sends exceeds a page, so the rule's last case is shown on
    the function that pages: a row over PAGE_BYTES is the page, alone, never cut."""
    huge = {"id": "f" * 64, "body": "y" * (mcp.PAGE_BYTES + 1)}
    page, held = mcp._page([huge, {"id": "e" * 64, "body": "z"}], mcp.PAGE_ROWS)
    assert page == [huge] and held.startswith("1 row, ")
    assert mcp._page([huge], mcp.PAGE_ROWS) == ([huge], None), "nothing held back"


def test_v01_watch_and_board_shapes_are_redirected_to_the_call_that_works(cli_run, tmp_path):
    """The two v0.1 habits that failed most: a watch carrying history or an ack, and a
    board called with no action, `action: "read"` or a bare `limit` to read messages.
    Each is refused as `wrong_tool` before anything settles, and its `next` is the v0.2
    call that does what was meant, made here exactly as named."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        _member(cli_run, relay, ops, "worker")
        work = _tool(ops, "worker", "mailbox_post", channel="bus", body="work")["id"]

        def pending() -> list[str]:
            return [m["id"] for m in _tool(ops, "operator", "mailbox_watch",
                                           channel="bus")["messages"]]

        for v01, field, tool in [({"history": True}, "history", "mailbox_history"),
                                 ({"kind": "message"}, "kind", "mailbox_history"),
                                 ({"after": work}, "after", "mailbox_history"),
                                 ({"ack_id": work, "result_ref": "PR#1"}, "ack_id",
                                  "mailbox_ack")]:
            said = _refused(ops, "operator", "mailbox_watch", channel="bus", **v01)
            assert (said["code"], said["field"], said["next"]["tool"]) == (
                "wrong_tool", field, tool), v01
            assert pending() == [work], f"{v01} settled nothing"
        assert said["next"]["arguments"] == {"channel": "bus", "id": work, "result_ref": "PR#1"}
        assert _follow(ops, "operator", said)["pending"] is False and pending() == []

        for v01, channel in [({"limit": 5}, {}),
                             ({"action": "read", "limit": 5, "channel": "bus"},
                              {"channel": "bus"}),
                             ({"action": "messages"}, {})]:
            said = _refused(ops, "operator", "mailbox_board", **v01)
            assert (said["code"], said["field"]) == ("wrong_tool", "action"), v01
            assert said["next"] == {"tool": "mailbox_history",
                                    "arguments": {**channel, "limit": 10}}
            assert "mailbox_list({board_action" in said["hint"]
            assert [m["id"] for m in _follow(ops, "operator", said)["messages"]] == [work]
        said = _refused(ops, "operator", "mailbox_board", channel="bus", action="revoke",
                        params={"member": "npub1someone"})
        assert said["next"] == {"tool": "mailbox_revoke",
                                "arguments": {"channel": "bus", "member": "npub1someone"}}
        assert _refused(ops, "operator", "mailbox_watch", channel="bus", wait_seconds=31)[
            "field"] == "wait_seconds"
        said = _refused(ops, "operator", "mailbox_list", nonsense=1, detail="diagnostics")
        assert (said["code"], said["next"]) == ("unknown_argument", {
            "tool": "mailbox_list", "arguments": {"detail": "diagnostics"}}), \
            "the repair is the same call without what it does not take"


def test_board_actions_hand_out_their_schema_check_against_it_and_page(cli_run, tmp_path):
    """`mailbox_list(board_action)` returns the closed params schema the server checks
    an action against, and an example that runs as it is. The checks name the param at
    fault (`params.<name>`) and a value-dependent requirement; list actions page."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        leaf = _tool(ops, "operator", "mailbox_list", board_action="claim_put")
        schema = leaf["params_schema"]
        assert schema["additionalProperties"] is False
        assert schema["required"] == ["condition", "condition_rev", "effect",
                                      "candidate_digest", "evidence_ref"]
        assert schema["properties"]["condition_rev"] == {"type": "integer", "minimum": 1}
        assert schema["properties"]["evidence_ref"]["minItems"] == 1
        assert "example digests show the format only" in leaf["rules"]
        decide = _tool(ops, "operator", "mailbox_list", board_action="claim_decide")
        assert "outcome=rejected needs reopen_if: what evidence would reopen the route" in \
            decide["rules"]

        for name in ("condition_open", "claim_put"):        # the examples run as they are
            example = _tool(ops, "operator", "mailbox_list", board_action=name)["example"]
            assert "event_id" in _tool(ops, "operator", "mailbox_board", **example)
        claims = _tool(ops, "operator", "mailbox_board", action="claim_list")["claims"]
        [claim] = claims
        assert "wave" not in claim and "goal_event" not in claim, "empty fields are absent"

        said = _refused(ops, "operator", "mailbox_board", action="claim_decide", params={
            "claim_id": claim["event_id"], "outcome": "rejected", "reason": "r",
            "next_action": "n"})
        assert (said["code"], said["field"], said["when"]) == (
            "missing_field", "params.reopen_if", "outcome=rejected")
        said = _refused(ops, "operator", "mailbox_board", action="claim_put", params={
            **leaf["example"]["params"], "condition_rev": "1"})
        assert (said["code"], said["field"]) == ("invalid_argument", "params.condition_rev")

        for route in ("r1", "r2", "r3"):
            _tool(ops, "operator", "mailbox_board", action="route_put", params={
                "route": route, "state": "active", "hypothesis": "h",
                "falsification_criterion": "f"})
        page = _tool(ops, "operator", "mailbox_board", action="route_list", limit=2)
        rest = _tool(ops, "operator", "mailbox_board", action="route_list", limit=2,
                     cursor=page["next_cursor"])
        assert [r["route"] for r in page["routes"] + rest["routes"]] == ["r1", "r2", "r3"]
        assert "next_cursor" not in rest
        assert _refused(ops, "operator", "mailbox_board", action="route_put", limit=2,
                        params={"route": "r4", "state": "active", "hypothesis": "h",
                                "falsification_criterion": "f"})["code"] == \
            "conflicting_arguments"
        assert _refused(ops, "operator", "mailbox_list", board_action="route_put",
                        detail="diagnostics")["code"] == "conflicting_arguments"


def test_post_sends_its_body_as_written_and_request_id_makes_a_retry_safe(cli_run, tmp_path,
                                                                          attach_from_tmp):
    """A body `-` is the text `-`, never stdin. A blank, whitespace or `inbox` channel is
    refused before anything is sent. `request_id` is the idempotency key: retrying a
    text post returns the first, and retrying a post with files finds it before
    uploading anything again. The same key for a different message is refused."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        dash = _tool(ops, "operator", "mailbox_post", channel="wave", body="-")
        assert _tool(ops, "operator", "mailbox_history", channel="wave", id=dash["id"])[
            "message"]["body"] == "-"
        stored = len(relay.stored())
        for blank in ("", "   "):
            said = _refused(ops, "operator", "mailbox_post", channel=blank, body="x")
            assert (said["code"], said["field"]) == ("unknown_channel", "channel")
        said = _refused(ops, "operator", "mailbox_post", channel="inbox", body="x")
        assert "pointer door" in said["hint"]
        assert len(relay.stored()) == stored, "nothing was sent"

        again = _tool(ops, "operator", "mailbox_post", channel="wave", body="-")
        assert (again["status"], again["id"]) == ("duplicate", dash["id"]), \
            "the same text post twice says it once"
        first = _tool(ops, "operator", "mailbox_post", channel="wave", body="ping",
                      request_id="r-1")
        assert _tool(ops, "operator", "mailbox_post", channel="wave", body="ping",
                     request_id="r-1") == {**first, "status": "duplicate"}

        fixture = tmp_path / "trace.json"
        fixture.write_bytes(b'{"run": 7}')
        attached = _tool(ops, "operator", "mailbox_post", channel="wave", body="trace",
                         files=[str(fixture)], request_id="run-7/attach")
        blobs = len(relay.blossom.blobs)
        retried = _tool(ops, "operator", "mailbox_post", channel="wave", body="trace",
                        files=[str(fixture)], request_id="run-7/attach")
        assert (retried["status"], retried["id"]) == ("duplicate", attached["id"])
        assert retried["attachments"] == [{"ref": attached["attachments"][0]["ref"]}]
        assert len(relay.blossom.blobs) == blobs, "the retry uploaded nothing"
        said = _refused(ops, "operator", "mailbox_post", channel="wave", body="other",
                        files=[str(fixture)], request_id="run-7/attach")
        assert (said["code"], said["field"]) == ("conflicting_arguments", "request_id")
        said = _refused(ops, "operator", "mailbox_post", channel="wave", body="x",
                        files=[str(fixture), str(tmp_path / "absent")])
        assert (said["code"], said["field"]) == ("invalid_argument", "files")
        assert len(relay.blossom.blobs) == blobs, "no file read: none uploaded"


def test_an_invite_writes_its_link_to_a_file_on_stdio(cli_run, tmp_path, as_operator):
    """`code_file` (stdio only) puts the link in a new 0600 file and returns none."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        dest = tmp_path / "bob.token"
        written = _tool(ops, "operator", "mailbox_invite", target="wave",
                        code_file=str(dest), recipient="bob")
        assert set(written) == {"scope", "channel", "invite_written", "mode", "recipient",
                                "role", "history"}
        assert (written["invite_written"], written["mode"]) == (str(dest), "0600")
        assert stat.S_IMODE(dest.stat().st_mode) == 0o600
        assert json.loads(dest.read_text())["join_url"].startswith("http")


def test_stdio_files_come_only_from_an_attach_root_by_their_real_path(cli_run, tmp_path,
                                                                      monkeypatch):
    """A model that was talked into it must not post a key. On stdio a post's `files` are
    read only from under the server's working directory, by their real path: a path
    outside it, `..`, and a symbolic link that leads outside are refused, and so are a
    dotfile or dot-directory under the root, this Crosswire home, `~/.ssh` and
    `~/Library`, even when a root names them, and however the path to them is spelled. A
    refusal says the same of a file that is there and one that is not, and nothing is
    uploaded or sent. CROSSWIRE_ATTACH_ROOT and
    --attach-root name other roots, which stand in for the working directory; a root that
    is no directory stops the server before it serves. The CLI, a person's own hand,
    still reads any path.

    Every file, link and FIFO below is real, the server's working directory is a real
    directory, and each call is a JSON-RPC message; the last ones go to the real
    `nostr-mailbox mcp --attach-root` on real pipes."""
    with LoopbackRelay(member_claims=True) as relay:
        ops, user, work = tmp_path / "ops", tmp_path / "user", tmp_path / "user/work"
        outside, shared = tmp_path / "outside", tmp_path / "shared"
        for folder in (work / "build", work / ".git", outside / "dir", shared,
                       user / ".ssh", user / "Library/Keychains"):
            folder.mkdir(parents=True)
        monkeypatch.setenv("HOME", str(user))
        monkeypatch.chdir(work)
        _setup(cli_run, relay, ops, "operator", "camp")
        for path, text in ((work / "trace.json", "in the root"),
                           (work / "build/out.log", "below the root"),
                           (work / ".env", "TOKEN=in-a-dotfile"),
                           (work / ".git/config", "in a dot-directory"),
                           (outside / "secret.txt", "outside the root"),
                           (outside / "dir/deep.txt", "outside, through a directory"),
                           (shared / "artifact.bin", "in a named root"),
                           (user / "notes.txt", "in the user's home"),
                           (user / ".ssh/id_ed25519", "an SSH key"),
                           (user / "Library/Keychains/login.keychain-db", "a keychain")):
            path.write_text(text)
        (work / "inner-link").symlink_to(work / "build/out.log")
        (work / "leak").symlink_to(outside / "secret.txt")
        (work / "leak-dir").symlink_to(outside / "dir")
        (work / "notes").symlink_to(work / ".env")
        os.mkfifo(work / "pipe")

        def post(*files: str, **server) -> dict:
            return _wire(ops, "operator", "mailbox_post",
                         {"channel": "bus", "body": "a trace", "files": list(files)}, **server)

        def attached(*files: str, **server) -> list[dict]:
            said = _said(post(*files, **server)["result"])
            assert said["status"] == "posted", said
            return said["attachments"]

        def refused(*files: str, code: str = "file_not_allowed", **server) -> str:
            held = (len(relay.blossom.blobs), len(relay.stored()))
            result = post(*files, **server)["result"]
            assert result["isError"] is True, result
            said = _said(result)
            assert (said["code"], said["field"]) == (code, "files"), said
            assert "othing was uploaded or sent" in said["hint"]
            assert (len(relay.blossom.blobs), len(relay.stored())) == held, "nothing left"
            return said["hint"]

        # under the working directory: by a relative name, a full one, or a link inside it
        got = attached("trace.json", str(work / "build/out.log"), "inner-link")
        assert [one["file"] for one in got] == ["trace.json", str(work / "build/out.log"),
                                                "inner-link"]
        assert got[1]["plaintext_sha256"] == got[2]["plaintext_sha256"] == hashlib.sha256(
            b"below the root").hexdigest()

        # outside it, however it is named: and the same is said whether the file is there
        there = refused(str(outside / "secret.txt"))
        assert "is outside the attach roots" in there and str(work) in there
        assert "--attach-root" in there and mcp.ATTACH_ROOT_ENV in there and "blob put" in there
        absent = refused(str(outside / "no-such-file"))
        assert absent == there.replace("secret.txt", "no-such-file"), "no word on what exists"
        assert "is outside the attach roots" in refused("../../outside/secret.txt")
        assert "is outside the attach roots" in refused("~/notes.txt")
        assert "through a symbolic link" in refused("leak")
        assert "through a symbolic link" in refused("leak-dir/deep.txt")
        assert "is outside the attach roots" in refused("trace.json", "/etc/hosts"), \
            "one refused file refuses the post: the first is not uploaded alone"

        # under it, where configuration and credentials are kept
        assert "'.env' on its path is a dotfile" in refused(".env")
        assert "'.git' on its path is a dotfile" in refused(".git/config")
        assert "'.env' on its path is a dotfile" in refused("notes"), "a link launders nothing"

        # what is no file to read: said plainly, and a FIFO is never waited on
        assert "not a regular file" in refused("build", code="invalid_argument")
        assert "not a regular file" in refused("pipe", code="invalid_argument")
        assert "No such file" in refused("absent.json", code="invalid_argument")
        assert "attach root itself" in refused(".")
        with pytest.raises(OSError):        # a link put there after the path was checked
            mcp._read_beneath(work, ("leak-dir", "deep.txt"))
        assert mcp._read_beneath(work, ("build", "out.log")) == b"below the root"

        # named roots stand in for the working directory; several are PATH-separated
        monkeypatch.setenv(mcp.ATTACH_ROOT_ENV, os.pathsep.join(map(str, (shared, outside))))
        assert [one["bytes"] for one in attached(
            str(shared / "artifact.bin"), str(outside / "secret.txt"))] == [15, 16]
        assert "is outside the attach roots" in refused("trace.json")
        assert [one["file"] for one in attached("trace.json", attach_root=[work])] == [
            "trace.json"], "the server's own --attach-root wins over the variable"

        # no root opens this Crosswire home, ~/.ssh or ~/Library, the user's home as a
        # root included; what else lies under that root is attached
        monkeypatch.setenv(mcp.ATTACH_ROOT_ENV, os.pathsep.join(map(str, (tmp_path, user))))
        assert "this server's Crosswire home" in refused(str(ops / "nostr.toml"))
        assert "this server's Crosswire home" in refused(str(ops / "identities/operator.json"))
        assert "'.ssh' on its path is a dotfile" in refused("~/.ssh/id_ed25519")
        assert "it is in ~/Library" in refused("~/Library/Keychains/login.keychain-db")
        assert [one["file"] for one in attached("~/notes.txt")] == ["~/notes.txt"]
        # ... nor by another spelling of the same directory, where the filesystem has one
        # (macOS ignores case, and realpath leaves the spelling as it was given)
        if (user / "LIBRARY").exists():
            assert "it is in ~/Library" in refused(
                str(user / "LIBRARY/Keychains/login.keychain-db"))
            assert "this server's Crosswire home" in refused(str(tmp_path / "OPS/nostr.toml"))
            assert "'.SSH' on its path is a dotfile" in refused(str(user / ".SSH/id_ed25519"))
            assert [one["bytes"] for one in attached(str(tmp_path / "USER/notes.txt"))] == [
                len("in the user's home")], "and a root is its directory, however spelled"
        monkeypatch.setenv(mcp.ATTACH_ROOT_ENV, os.pathsep.join(
            map(str, (user / ".ssh", user / "Library/Keychains"))))
        assert "it is in ~/.ssh" in refused("~/.ssh/id_ed25519")
        assert "it is in ~/Library" in refused(str(user / "Library/Keychains/login.keychain-db"))

        # a root that is no directory stops the server; HTTP clients have no files at all
        monkeypatch.setenv(mcp.ATTACH_ROOT_ENV, str(tmp_path / "no-such-root"))
        with pytest.raises(NostrError, match=f"{mcp.ATTACH_ROOT_ENV} .* is no directory"):
            post("trace.json")
        monkeypatch.delenv(mcp.ATTACH_ROOT_ENV)
        with pytest.raises(NostrError, match="--attach-root .* is no directory"):
            post("trace.json", attach_root=[work / "trace.json"])
        http_too = ["--home", str(ops), "--persona", "operator", "mcp", "--http", "0",
                    "--attach-root", str(work)]
        assert cli.main(http_too) == 1

        # the person at the CLI attaches what they choose to
        put = cli_run(ops, "operator", "blob", "put", outside / "secret.txt")
        assert put["sha256"] in relay.blossom.blobs

        # the real command on real pipes, started somewhere else: --attach-root alone opens
        def served(*flags: str) -> dict:
            request = _framed({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "mailbox_post", "arguments": {
                    "channel": "bus", "body": "from the real server",
                    "files": [str(shared / "artifact.bin")]}}})
            env = {**{k: v for k, v in os.environ.items() if k not in ENV},
                   "PYTHONPATH": str(SKILL)}
            done = subprocess.run(
                [sys.executable, "-m", "nostr_mailbox", "--home", str(ops), "--persona",
                 "operator", "mcp", "--no-watcher", *flags], input=request, cwd=work,
                capture_output=True, timeout=WAIT, env=env)
            assert done.returncode == 0, done.stderr.decode()
            [reply] = _replies(done.stdout)
            return reply["result"]

        assert _said(served())["code"] == "file_not_allowed"
        opened = _said(served("--attach-root", str(shared)))
        assert opened["status"] == "posted" and opened["attachments"][0]["bytes"] == 15


def test_an_operators_authority_is_not_an_mcp_clients_unless_the_server_says_so(
        cli_run, tmp_path, monkeypatch, capsys):
    """Admitting a member, removing one and ruling on a claim are an operator's own acts.
    While the server's persona holds an operator key of the campaign, mailbox_invite,
    mailbox_revoke and the board's claim_decide are refused over MCP, nothing is done, and
    the refusal hands over the CLI command that does it, which runs. A persona that is no
    operator keeps all three: a topic's keeper invites and revokes, a declared reviewer
    rules. mailbox_list offers each persona only what it would not be refused: the
    operator's bus lists no invite and the topic it keeps no invite or revoke, while the
    keeper's topic lists both. CROSSWIRE_MCP_ALLOW_OPERATOR=1 hands an operator's acts
    (and their capabilities) to the server's clients, and any other value is refused, not
    guessed at, by mailbox_list as by the acts. A client reached as crosswire-gateway
    reaches one (`call_tool`, a bound persona) is held to the same, unless that program
    hands over an act call by call (`operator_acts`): then that act alone, and no
    environment is read or changed for it.

    Three personas of one home, on a real relay: every call is a JSON-RPC message through
    `serve_stdio`, and the command a refusal names is run by the real CLI."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        keeper_npub = _member(cli_run, relay, ops, "keeper")
        reviewer_npub = _member(cli_run, relay, ops, "reviewer")
        declared = cli._mapping(Trust.load(ops / "nostr.toml"))
        cli._write_trust_file(ops / "nostr.toml", {**declared,
                                                   "reviewer_pubkeys": [reviewer_npub]})
        cli_run(ops, "operator", "topic", "create", "wave")       # the operator keeps wave
        cli_run(ops, "keeper", "topic", "create", "side")         # a member keeps side
        cli_run(ops, "operator", "topic", "approve", "wave", keeper_npub)

        def board(persona: str, action: str, **params) -> dict:
            return _tool(ops, persona, "mailbox_board", action=action, params=params)

        def ring(topic: str, persona: str) -> KeyRing:
            return KeyRing.open(ops, Trust.load(ops / f"topics/{topic}.toml"), persona)

        def withheld(tool: str, **arguments) -> str:
            held = len(relay.stored())
            said = _refused(ops, "operator", tool, **arguments)
            assert said["code"] == "operator_refused" and "next" not in said, said
            assert all(word in said["hint"] for word in (
                "an operator's own act", "persona 'operator'", "campaign 'camp'",
                "a persona that is no operator", f"{mcp.ALLOW_OPERATOR_ENV}=1",
                "Nothing was done")), said["hint"]
            assert len(relay.stored()) == held, "nothing was signed or sent"
            return re.search(r"`(nostr-mailbox [^`]+)`", said["hint"]).group(1)

        def offered(persona: str) -> dict:
            return {row["id"]: row.get("capabilities")
                    for row in _tool(ops, persona, "mailbox_list")["channels"]}

        # what mailbox_list offers is what would not be refused
        mine = offered("operator")
        assert (mine["bus"], mine["wave"]) == (["read", "post", "board"],) * 2
        assert offered("keeper")["side"] == ["read", "post", "board", "invite", "revoke"]

        # two claims to rule on: opened and filed over MCP, which holds nobody back there
        digest = hashlib.sha256(b"candidate").hexdigest()
        for condition in ("ac-1", "ac-2"):
            board("operator", "condition_open", condition=condition, goal="g",
                  statement="s", next_action="n")
        claims = [board("keeper", "claim_put", condition=condition, condition_rev=1,
                        effect="closes", candidate_digest=digest,
                        evidence_ref=[f"blob:{digest}"])["event_id"]
                  for condition in ("ac-1", "ac-2")]
        ruling = {"outcome": "accepted", "reason": "it replays once", "next_action": "merge"}

        # the operator's persona: each of the three refused, and nothing done
        invite = withheld("mailbox_invite", target="wave", recipient="mallory")
        assert ring("wave", "operator").registry["invites"] == {}
        org = withheld("mailbox_invite", target="bus")
        revoke = withheld("mailbox_revoke", channel="wave", member=keeper_npub)
        assert ring("wave", "operator").current == 1, "no rotation"
        decide = withheld("mailbox_board", action="claim_decide",
                          params={"claim_id": claims[0], **ruling})
        assert all("decisions" not in claim for claim in board(
            "operator", "claim_list")["claims"]), "no ruling was made"
        home_flags = f"nostr-mailbox --home {ops} --persona operator"
        assert invite == f"{home_flags} topic invite wave"
        assert org == f"{home_flags} --trust={ops / 'nostr.toml'} invite"
        assert revoke == f"{home_flags} topic revoke wave {keeper_npub}"
        assert decide.startswith(f"{home_flags} claim decide {claims[0]} --outcome=accepted")
        said = _refused(ops, "operator", "mailbox_board", action="claim_decide",
                        params={"claim_id": claims[0], "outcome": "accepted"})
        assert said["code"] == "missing_field", "a malformed ruling is still told its shape"
        with pytest.raises(mcp.ToolError, match="an operator's own act") as gateway:
            mcp.call_tool("mailbox_invite", {"target": "wave"}, home_dir=ops,
                          default_persona="operator", local_files=False,
                          bound_persona="operator")
        assert gateway.value.code == "operator_refused"

        # the command each refusal hands over is the operator's own to run, and runs
        for command in (invite, org, revoke):
            assert cli.main(command.split()[1:]) == 0, capsys.readouterr().err
            capsys.readouterr()
        assert list(ring("wave", "operator").registry["invites"]) and ring(
            "wave", "operator").current == 2

        # a persona that is no operator keeps its own: a keeper invites and revokes
        invited = _tool(ops, "keeper", "mailbox_invite", target="side", recipient="reviewer")
        assert invited["scope"] == "topic" and "#nm1_" in invited["join_url"]
        assert _tool(ops, "reviewer", "mailbox_join",
                     token_or_url=invited["join_url"])["channel"] == "side"
        gone = _tool(ops, "keeper", "mailbox_revoke", channel="side", member=reviewer_npub)
        assert (gone["revoked"], gone["rotated_to"]) == (reviewer_npub, 2)
        # ... and a declared reviewer rules
        ruled = board("reviewer", "claim_decide", claim_id=claims[0], **ruling)
        assert ruled["decision"]["outcome"] == "accepted"

        # a program serving each account its own rooms in process hands over what it
        # names, call by call: invites, and still not a revoke or a ruling
        hosted = {"home_dir": ops, "default_persona": "operator", "local_files": False,
                  "bound_persona": "operator", "operator_acts": {"mailbox_invite"}}
        assert "#nm1_" in mcp.call_tool("mailbox_invite", {"target": "wave"},
                                        **hosted)["join_url"]
        assert {row["id"]: row["capabilities"] for row in mcp.call_tool(
            "mailbox_list", {}, **hosted)["channels"]}["wave"] == [
            "read", "post", "board", "invite"]
        with pytest.raises(mcp.ToolError, match="mailbox_revoke is an operator's own act"):
            mcp.call_tool("mailbox_revoke", {"channel": "wave", "member": keeper_npub}, **hosted)
        with pytest.raises(mcp.ToolError, match="mailbox_board claim_decide is an operator's"):
            mcp.call_tool("mailbox_board", {"action": "claim_decide", "params": {
                "claim_id": claims[1], **ruling}}, **hosted)
        with pytest.raises(ValueError, match="no operator's acts"):
            mcp.call_tool("mailbox_list", {}, **{**hosted, "operator_acts": {"mailbox_post"}})
        assert os.environ.get(mcp.ALLOW_OPERATOR_ENV, "0") == "0", "none was set for it"
        assert offered("operator")["wave"] == ["read", "post", "board"], "stdio unchanged"

        # the server's operator says so: its clients then act as the operator
        monkeypatch.setenv(mcp.ALLOW_OPERATOR_ENV, "1")
        mine = offered("operator")
        assert mine["bus"] == ["read", "post", "board", "invite"]
        assert mine["wave"] == ["read", "post", "board", "invite", "revoke"]
        assert board("operator", "claim_decide", claim_id=claims[1],
                     **ruling)["condition"]["state"] == "closed"
        assert "#nm1_" in _tool(ops, "operator", "mailbox_invite", target="wave")["join_url"]
        monkeypatch.setenv(mcp.ALLOW_OPERATOR_ENV, "yes")
        for tool, arguments in (("mailbox_invite", {"target": "wave"}), ("mailbox_list", {})):
            said = _refused(ops, "operator", tool, **arguments)
            assert f"{mcp.ALLOW_OPERATOR_ENV} must be 0 or 1" in said["hint"], tool


def test_stdio_answers_while_a_watch_waits_and_a_cancel_ends_it(cli_run, tmp_path):
    """The real `nostr-mailbox mcp` on real pipes. A watch waits up to 20 s; while it
    waits, a ping and a post on the same pipe are answered, and the post wakes the
    watch. A second watch is cancelled (`notifications/cancelled`) while it waits: it
    is never answered, the next request is, and the server exits as soon as stdin
    closes, long before that watch's 20 s."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        _member(cli_run, relay, ops, "worker")
        env = {**{k: v for k, v in os.environ.items() if k not in ENV},
               "PYTHONPATH": str(SKILL), "PYTHONFAULTHANDLER": "1"}
        proc = subprocess.Popen(
            [sys.executable, "-m", "nostr_mailbox", "--home", str(ops), "--persona",
             "operator", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env)
        replies: queue.Queue = queue.Queue()
        reader = threading.Thread(target=lambda: [replies.put(json.loads(line))
                                                  for line in proc.stdout], daemon=True)
        reader.start()

        def send(message) -> None:
            proc.stdin.write(json.dumps(message).encode() + b"\n")
            proc.stdin.flush()

        def subscribed(before: int) -> None:
            deadline = time.monotonic() + WAIT
            while relay.subscriptions() == before:
                assert time.monotonic() < deadline, "the watch never subscribed"
                time.sleep(0)
            time.sleep(0.2)                     # inside its wait, not its pending read

        try:
            listening = relay.subscriptions()
            began = time.monotonic()
            send(_call("mailbox_watch", {"channel": "bus", "wait_seconds": 20,
                                         "headers_only": False}, 1))
            subscribed(listening)
            send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            assert replies.get(timeout=WAIT) == {"jsonrpc": "2.0", "id": 2, "result": {}}, \
                "answered while the watch waits"
            send(_call("mailbox_post", {"channel": "bus", "body": "hello",
                                        "persona": "worker"}, 3))
            got = {reply["id"]: reply for reply in (replies.get(timeout=WAIT),
                                                     replies.get(timeout=WAIT))}
            posted = _said(got[3]["result"])
            heard = _said(got[1]["result"])["messages"]
            assert [(m["id"], m["body"], m["from"]) for m in heard] == [
                (posted["id"], "hello", "worker")], "the post woke the watch"
            assert time.monotonic() - began < WAIT, "it woke on the post, not the timeout"
            send(_call("mailbox_ack", {"channel": "bus", "id": posted["id"]}, 6))
            assert _said(replies.get(timeout=WAIT)["result"])["pending"] is False

            listening = relay.subscriptions()
            began = time.monotonic()
            send(_call("mailbox_watch", {"channel": "bus", "wait_seconds": 20}, 4))
            subscribed(listening)
            send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                  "params": {"requestId": 4, "reason": "the user moved on"}})
            send({"jsonrpc": "2.0", "id": 5, "method": "ping"})
            assert replies.get(timeout=WAIT)["id"] == 5
            proc.stdin.close()
            try:
                proc.wait(timeout=WAIT)
            except subprocess.TimeoutExpired:
                proc.send_signal(signal.SIGABRT)
                proc.wait()
                print(proc.stderr.read().decode(), file=sys.stderr)
                raise
            assert proc.returncode == 0
            assert time.monotonic() - began < WAIT, "the cancel ended the 20-second wait"
            reader.join(WAIT)
            assert replies.empty(), "a cancelled request is not answered"
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()
            proc.stderr.close()


def test_serve_stdio_tells_a_frame_cut_short_from_a_clean_end_of_input(tmp_path):
    """A clean end of input between messages returns 0. Input that ends inside a
    frame's headers or before its Content-Length bytes arrived, and a frame whose length
    cannot be read, are answered -32700 in Content-Length framing and return 1; nothing
    after such a frame is read."""
    def served(data: bytes) -> tuple[int, bytes]:
        written = io.BytesIO()
        return mcp.serve_stdio(io.BytesIO(data), written, home_dir=tmp_path), written.getvalue()

    ping = _framed({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    body = len(ping) - ping.index(b"\r\n\r\n") - 4
    status, written = served(ping + b"\r\n\n")
    assert (status, _replies(written)) == (0, [{"jsonrpc": "2.0", "id": 1, "result": {}}])
    later = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode() + b"\n"
    for data, said in [
            (ping + ping[:-5], f"the input ended {body - 5:,} bytes into a {body:,}-byte message"),
            (ping + b"Content-Length: 40\r\n", "the input ended inside a frame's headers"),
            (ping + b"Content-Length: many\r\n\r\n" + later,
             "a framed message without a readable Content-Length")]:
        status, written = served(data)
        assert status == 1, said
        answered, refused = _replies(written)
        assert answered["id"] == 1 and refused["error"] == {"code": -32700, "message": said}
        assert written.count(b"Content-Length:") == 2, "framed as the frame was"


def test_a_frame_over_the_cap_is_refused_unread_and_ends_the_session(tmp_path):
    """`nostr-mailbox mcp` on real pipes, its stdin left open: a Content-Length over the
    frame cap, a line that does not end within it, and a header block that does not end
    within it are each answered -32700 at once, with the size, the cap and the share of
    it used. The server reads nothing it refused and exits 1 without waiting for more."""
    cap = mcp.MAX_FRAME_BYTES
    assert cap == MAX_MESSAGE_BYTES
    header = b"Content-Length: 2\r\nX-Pad: "
    cases = [(b"Content-Length: %d\r\n\r\n" % (4 * cap), True,
              f"a {4 * cap:,}-byte message, 400% of the {cap:,}-byte frame cap"),
             (b"x" * (cap + 1), False,
              f"a line of more than {cap:,} bytes, over 100% of the {cap:,}-byte frame cap"),
             (header + b"a" * (cap + 1 - len(header)), True,
              f"a header block of more than {cap:,} bytes, over 100% of the {cap:,}-byte")]
    env = {**{k: v for k, v in os.environ.items() if k not in ENV}, "PYTHONPATH": str(SKILL)}
    for sent, framed, said in cases:
        with subprocess.Popen([sys.executable, "-m", "nostr_mailbox", "--home", str(tmp_path),
                               "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env) as server:
            server.stdin.write(sent)
            server.stdin.flush()
            try:
                status = server.wait(timeout=WAIT)          # stdin is still open
            except subprocess.TimeoutExpired:
                server.kill()
                raise
            written, err = server.stdout.read(), server.stderr.read().decode()
        assert status == 1 and "the MCP session ended on a frame it could not read" in err
        [reply] = _replies(written)
        assert reply["error"]["code"] == -32700 and said in reply["error"]["message"]
        assert "refused unread, and the session ends" in reply["error"]["message"]
        assert written.startswith(b"Content-Length:") is framed



def test_the_mcp_subcommand_forwards_trust_topic_and_timeout_seconds(cli_run, tmp_path):
    """`nostr-mailbox --trust T --timeout-seconds N mcp` and `--topic wave mcp`, on real
    pipes. With --trust, `bus` is the bus T declares (here another machine's org, beta),
    not nostr.toml's alpha; with --topic it is topic wave, where the board acts too. A
    call naming `org/<campaign>/bus` acts on that org's own bus and inherits neither.
    --timeout-seconds bounds every command: one against a relay that never answers
    fails inside it. mailbox_list names each bus by the id that reaches it."""
    with LoopbackRelay(member_claims=True) as relay, \
            socket.create_server(("127.0.0.1", 0)) as silent:
        machine, elsewhere = tmp_path / "machine", tmp_path / "elsewhere"
        _setup(cli_run, relay, machine, "operator", "alpha")
        cli_run(machine, "operator", "topic", "create", "wave")
        _setup(cli_run, relay, elsewhere, "bob", "beta")
        beta = elsewhere / "nostr.toml"
        cli_run(machine, "operator", "--trust", machine / "quiet.toml", "setup", "--relay",
                f"ws://127.0.0.1:{silent.getsockname()[1]}", "--campaign", "quiet")
        patience = WAIT / 10            # the 25-second default would overrun WAIT
        env = {**{k: v for k, v in os.environ.items() if k not in ENV},
               "PYTHONPATH": str(SKILL)}

        def serve(*flags, calls) -> list[dict]:
            requests = b"".join(_framed({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                         "params": {"name": name, "arguments": arguments}})
                                for i, (name, arguments) in enumerate(calls, 1))
            done = subprocess.run(
                [sys.executable, "-m", "nostr_mailbox", "--home", str(machine), "--persona",
                 "operator", *map(str, flags), "mcp"], input=requests, capture_output=True,
                timeout=WAIT, env=env)
            assert done.returncode == 0, done.stderr.decode()
            replies = sorted(_replies(done.stdout), key=lambda reply: reply["id"])
            assert [reply["id"] for reply in replies] == list(range(1, len(calls) + 1))
            return [reply["result"] for reply in replies]

        def bodies(home: Path, persona: str, *scope) -> list[str]:
            return [m["body"] for m in cli_run(home, persona, *scope, "read")["messages"]]

        listed, inventory, posted, aside, stalled = serve(
            "--trust", beta, "--timeout-seconds", patience, calls=[
                ("mailbox_list", {}),
                ("mailbox_list", {"detail": "diagnostics"}),
                ("mailbox_post", {"channel": "bus", "body": "to beta"}),
                ("mailbox_post", {"channel": "org/alpha/bus", "body": "to alpha"}),
                ("mailbox_watch", {"channel": "org/quiet/bus"})])
        assert _said(listed)["default_channel"] == "bus"
        assert [(c["id"], c["org"]) for c in _said(listed)["channels"]] == [
            ("org/alpha/bus", "alpha"), ("bus", "beta"), ("org/quiet/bus", "quiet"),
            ("wave", "alpha")]
        seen = _said(inventory)
        assert seen["bus"] == {"topic": None, "campaign": "beta", "declaration": str(beta)}
        assert (seen["default_org"], seen["timeout_seconds"]) == ("beta", patience)
        assert {o["campaign"]: (o["default"], o["declaration"]) for o in seen["orgs"]} == {
            "alpha": (False, str(machine / "nostr.toml")), "beta": (True, str(beta)),
            "quiet": (False, str(machine / "quiet.toml"))}
        assert posted["isError"] is False and aside["isError"] is False
        assert stalled["isError"] is True and "deadline" in stalled["content"][0]["text"]
        assert _said(stalled)["code"] == "relay_unreachable"
        assert bodies(elsewhere, "bob") == ["to beta"]
        assert bodies(machine, "operator") == ["to alpha"]

        listed, inventory, posted, routed, aside = serve("--topic", "wave", calls=[
            ("mailbox_list", {}),
            ("mailbox_list", {"detail": "diagnostics"}),
            ("mailbox_post", {"channel": "bus", "body": "in wave"}),
            ("mailbox_board", {"action": "route_put", "params": {
                "route": "r1", "state": "active", "hypothesis": "h",
                "falsification_criterion": "f"}}),
            ("mailbox_post", {"channel": "org/alpha/bus", "body": "alpha's own"})])
        assert _said(listed)["default_channel"] == "wave", \
            "a read with no channel acts in the server's topic, named by its own id"
        assert _said(inventory)["bus"] == {
            "topic": "wave", "campaign": "alpha",
            "declaration": str(machine / "topics/wave.toml")}
        assert not any(r["isError"] for r in (posted, routed, aside))
        assert bodies(machine, "operator", "--topic", "wave") == ["in wave"]
        assert sorted(bodies(machine, "operator")) == ["alpha's own", "to alpha"], \
            "one second orders nothing in the journal"
        assert [r["route"] for r in cli_run(machine, "operator", "--topic", "wave", "route",
                                            "list")["routes"]] == ["r1"]
        assert cli_run(machine, "operator", "route", "list")["routes"] == []


def _served(home: Path, lines: list[str], **server) -> dict:
    """`lines` through serve_stdio as `operator` with no watcher: each reply by its id,
    with the bytes of the JSON line it came as (`(reply, size)`)."""
    written = io.BytesIO()
    mcp.serve_stdio(io.BytesIO("".join(f"{line}\n" for line in lines).encode()), written,
                    home_dir=home, default_persona="operator", watch=False, **server)
    return {json.loads(line)["id"]: (json.loads(line), len(line))
            for line in written.getvalue().splitlines()}


def _usage_log(count: int) -> list[dict]:
    """The usage log's records once it holds `count`: an HTTP server writes each record
    just after its answer, so the witness may read before the last one lands."""
    log, deadline = telemetry.path(), time.monotonic() + WAIT
    while (len(lines := log.read_text().splitlines() if log.exists() else []) < count
           and time.monotonic() < deadline):
        time.sleep(0.01)
    return [json.loads(line) for line in lines]


def test_a_tool_result_says_its_json_once_and_a_structured_client_gets_a_summary(tmp_path,
                                                                               monkeypatch):
    """By default (`text`) a tool result's JSON goes once, as minified text with no
    structuredContent copy: every client reads content, and structuredContent is
    optional without an outputSchema. `structured` sends structuredContent with a
    one-line summary as its text, while a refusal's text stays its whole JSON; `both` is
    the old reply. CROSSWIRE_MCP_RESULTS picks the mode when --results does not, a mode
    nobody knows is refused before anything is served, and the real `mcp --results`
    process serves the mode it names."""
    home = tmp_path / "home"
    calls = [json.dumps(_call("mailbox_list", {}, 1)),
             json.dumps(_call("mailbox_watch", {"channel": " "}, 2))]
    text = _served(home, calls)
    listed, refused = _said(text[1][0]["result"]), _said(text[2][0]["result"])
    assert (listed["persona"], listed["channels"]) == ("operator", [])
    assert text[2][0]["result"]["isError"] is True and refused["code"] == "unknown_channel"

    structured = _served(home, calls, results="structured")
    for req_id, said in ((1, listed), (2, refused)):
        assert structured[req_id][0]["result"]["structuredContent"] == said
    [summary] = structured[1][0]["result"]["content"]
    assert summary["text"] == ("persona=operator; default_channel=null; 0 channels; next "
                               "(the whole result is structuredContent)")
    [whole] = structured[2][0]["result"]["content"]
    assert whole["text"] == _compact_json(refused), "a refusal's repair stays in its text"
    assert structured[1][1] < text[1][1] + len(_compact_json(listed)), "no second copy"

    both = _served(home, calls, results="both")
    for req_id in (1, 2):
        result = both[req_id][0]["result"]
        assert result["content"][0]["text"] == _compact_json(result["structuredContent"])

    monkeypatch.setenv(mcp.RESULTS_ENV, "structured")
    assert "structuredContent" in _served(home, calls[:1])[1][0]["result"]
    assert "structuredContent" not in _served(home, calls[:1], results="text")[1][0]["result"]
    monkeypatch.setenv(mcp.RESULTS_ENV, "yaml")
    with pytest.raises(NostrError, match="CROSSWIRE_MCP_RESULTS 'yaml' is not one of"):
        _served(home, calls)
    monkeypatch.delenv(mcp.RESULTS_ENV)

    env = {**{k: v for k, v in os.environ.items() if k not in ENV}, "PYTHONPATH": str(SKILL)}
    done = subprocess.run([sys.executable, "-m", "nostr_mailbox", "--home", str(home),
                           "--persona", "operator", "mcp", "--results", "structured",
                           "--no-watcher"], input=calls[0] + "\n", env=env,
                          capture_output=True, text=True, timeout=WAIT)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["result"]["structuredContent"] == listed


def test_each_stdio_message_leaves_one_private_usage_record_that_carries_no_secret(
        cli_run, tmp_path):
    """Every message a stdio server reads leaves one record in the usage log, 0600 in a
    0700 directory: its method and tool, the channel it acted on, outcome and error
    code, time, the JSON bytes read and written, text and structured bytes, rows and
    estimated tokens, and who called (the client's clientInfo name as a slug, the
    harness, the session). A post's body, the message ids, a secret-shaped string pasted
    as a channel and the persona's key are written nowhere in it. `crosswire telemetry`
    sums it by tool, channel and harness."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        body = f"body-marker-{secrets.token_hex(8)}"
        pasted = "nsec1" + secrets.token_hex(29)            # secret-shaped, 63 characters
        first = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                     "protocolVersion": "2025-06-18",
                     "clientInfo": {"name": "Witness Client", "version": "1"}}}),
                 json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                 json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                 json.dumps(_call("mailbox_post", {"channel": "bus", "body": body}, 3))]
        then = [json.dumps(_call("mailbox_history", {"channel": "bus", "headers_only": False},
                                 4)),
                json.dumps(_call("mailbox_history", {"channel": pasted}, 5)),
                json.dumps(_call("mailbox_nope", {}, 6)),
                json.dumps({"jsonrpc": "2.0", "id": 7, "method": "sampling/whatever"}),
                "{not json"]
        replies = {**_served(ops, first), **_served(ops, then)}
    posted = _said(replies[3][0]["result"])
    assert _said(replies[4][0]["result"])["messages"][0]["body"] == body

    log = telemetry.path()
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    raw = log.read_text()
    assert body not in raw and pasted not in raw and posted["id"] not in raw
    assert "nsec" not in raw, "no key, and nothing pasted as one"
    records = [json.loads(line) for line in raw.splitlines()]
    assert len(records) == len(first) + len(then), "one record per message read"
    assert all(list(r) == list(telemetry.FIELDS) for r in records)
    assert all(r["transport"] == "stdio" and r["results"] == "text"
               and r["session"] == mcp.process_session_id()
               and r["estimated_tokens"] == math.ceil(r["total_response_bytes"] / 4)
               and r["duration_ms"] >= 0 for r in records)

    def one(**match) -> dict:
        [found] = [r for r in records if all(r[k] == v for k, v in match.items())]
        return found

    sizes = dict(zip([1, None, 2, 3], map(len, first), strict=True))
    sizes.update(zip([4, 5, 6, 7, None], map(len, then), strict=True))
    begun = one(method="initialize")
    assert (begun["client"], begun["harness"], begun["outcome"]) == (
        "witness-client", "witness-client", "ok")
    assert (begun["request_bytes"], begun["total_response_bytes"]) == (sizes[1], replies[1][1])
    notified = one(method="notifications/initialized")
    assert (notified["outcome"], notified["total_response_bytes"]) == ("no_reply", 0)
    catalog = one(method="tools/list")
    assert catalog["row_count"] == len(mcp.tools()) and catalog["client"] == "witness-client"
    post = one(tool="mailbox_post")
    assert (post["channel"], post["outcome"], post["error_code"], post["request_bytes"],
            post["text_bytes"], post["structured_bytes"], post["total_response_bytes"]) == (
        "bus", "ok", None, sizes[3], len(_compact_json(posted).encode()), 0, replies[3][1])
    read = one(tool="mailbox_history", outcome="ok")
    assert (read["channel"], read["row_count"], read["client"], read["harness"]) == (
        "bus", 1, None, "cli"), "a session that sent no initialize: the shell's harness"
    assert read["total_response_bytes"] == replies[4][1] > read["text_bytes"] > len(body)
    refusal = one(tool="mailbox_history", outcome="tool_error")
    assert (refusal["error_code"], refusal["channel"]) == ("unknown_channel", "other")
    assert one(tool="other")["error_code"] == "-32602"
    assert one(method="other")["error_code"] == "-32601"
    garbled = one(method="invalid")
    assert (garbled["error_code"], garbled["request_bytes"]) == ("-32700", len("{not json"))

    summary = cli_run(ops, "operator", "telemetry")
    assert (summary["path"], summary["records"], summary["unreadable_lines"]) == (
        str(log), len(records), 0)
    history = summary["by_tool"]["mailbox_history"]
    assert (history["calls"], history["errors"], history["error_codes"]) == (
        2, 1, {"unknown_channel": 1})
    assert history["latency_ms"]["max"] >= history["latency_ms"]["p50"] > 0
    assert {name: s["calls"] for name, s in summary["by_channel"].items()} == {
        "bus": 2, "other": 1}
    assert {name: s["calls"] for name, s in summary["by_harness"].items()} == {
        "witness-client": 4, "cli": 5}
    assert summary["totals"]["estimated_tokens"] == sum(r["estimated_tokens"] for r in records)
    assert summary["totals"]["errors"] == 4, "a refusal, an unknown tool and method, bad JSON"
    assert cli_run(ops, "operator", "telemetry", "--since", "2999-01-01")["records"] == 0


def test_a_usage_log_that_is_not_private_is_refused_and_the_call_answered_anyway(tmp_path,
                                                                               monkeypatch,
                                                                               capsys):
    """The usage log is made 0600 in a 0700 directory. A file others may read, a symlink
    and a directory others may enter are each refused, nothing written there: the call
    is answered as usual, the first failure of a kind is said on stderr, and the next
    record that lands says how many were dropped."""
    log = tmp_path / "state" / "crosswire" / "mcp-usage.jsonl"
    monkeypatch.setenv(telemetry.PATH_ENV, str(log))
    ping = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})]

    def answered() -> bool:
        return _served(tmp_path / "home", ping)[1][0]["result"] == {}

    assert answered()
    assert stat.S_IMODE(log.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    os.chmod(log, 0o644)
    assert answered() and answered()
    said = capsys.readouterr().err
    assert said.count("a usage record was not written") == 1 and "chmod 600" in said
    os.chmod(log, 0o600)
    assert answered()
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(records) == 2 and records[1]["dropped"] == 2 and "dropped" not in records[0]

    target = tmp_path / "elsewhere.jsonl"
    target.write_text("")
    os.chmod(target, 0o600)
    (log.parent / "link.jsonl").symlink_to(target)
    loose = tmp_path / "loose"
    loose.mkdir()
    os.chmod(loose, 0o755)
    for refused in (log.parent / "link.jsonl", loose / "mcp-usage.jsonl"):
        monkeypatch.setenv(telemetry.PATH_ENV, str(refused))
        assert answered()
    assert target.read_text() == "" and not (loose / "mcp-usage.jsonl").exists()
    assert capsys.readouterr().err.count("a usage record was not written") == 2
    monkeypatch.setenv(telemetry.PATH_ENV, str(log))
    assert answered()
    assert json.loads(log.read_text().splitlines()[-1])["dropped"] == 2


# ================================================================== MCP over HTTP
BEARER = "witness-bearer-0123456789abcdefghijklmnopqrstuvwxyzABCDEF"
STREAMABLE = {"Accept": "application/json, text/event-stream"}


def _http(url: str, method: str, path: str, body=None, *, token: str | None = BEARER,
          headers: dict | None = None) -> tuple[int, http.client.HTTPResponse, bytes]:
    """One request to a server on loopback, on its own connection: status, response, body."""
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
    sent = {**({"Authorization": f"Bearer {token}"} if token else {}), **(headers or {})}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        sent.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=data, headers=sent)
        response = conn.getresponse()
        payload = response.read()
    finally:
        conn.close()
    return response.status, response, payload


def _rpc(url: str, message, *, session: str | None = None, token: str | None = BEARER,
         headers: dict | None = None) -> tuple[int, http.client.HTTPResponse, object]:
    sent = {**STREAMABLE, **({mcp_http.SESSION_HEADER: session} if session else {}),
            **(headers or {})}
    status, response, payload = _http(url, "POST", "/mcp", message, token=token, headers=sent)
    return status, response, json.loads(payload) if payload else None


def _call(name: str, arguments: dict, req_id: int = 7) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


def _event(stream) -> dict:
    """The next server-sent event on `stream` (a comment-only one as `comment`)."""
    fields: dict = {}
    while (line := stream.readline()) not in (b"\n", b""):
        text = line.decode().rstrip("\n")
        if text.startswith(":"):
            fields["comment"] = text[1:].strip()
            continue
        name, _, value = text.partition(": ")
        fields[name] = f"{fields[name]}\n{value}" if name in fields else value
    return fields


def _open_stream(url: str, path: str, headers: dict):
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
    conn.request("GET", path, headers={"Authorization": f"Bearer {BEARER}",
                                       "Accept": "text/event-stream", **headers})
    return conn, conn.getresponse()


def _bodies(cli_run, home: Path, persona: str, topic: str) -> list[str]:
    return [m["body"] for m in cli_run(home, persona, "--topic", topic, "read")["messages"]]


def test_streamable_http_carries_the_tools_with_sessions_a_bearer_and_cors(cli_run, tmp_path):
    """`POST /mcp` with a real relay behind it: initialize opens a session, a notification
    is answered 202, tools/list offers no file argument, a post lands in the topic, a batch
    and an SSE-only client are each answered. Without the bearer, with a foreign Origin,
    an unknown version or session, or an oversized body, nothing runs. `GET /mcp` holds a
    stream open until `DELETE /mcp` closes its session."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        with mcp_http.McpServer(token=BEARER, port=0, home_dir=ops, default_persona="operator",
                                timeout_seconds=WAIT, quiet=True) as server:
            url = server.url
            init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "witness", "version": "0"}}}
            for token, said in [(None, "missing"), ("guess", "wrong")]:
                status, response, body = _rpc(url, init, token=token)
                assert status == 401 and "missing or wrong bearer token" in body["error"], said
                assert response.getheader("WWW-Authenticate") == (
                    f'Bearer resource_metadata="{url}/.well-known/oauth-protected-resource"'), \
                    "a 401 names where an MCP client learns to sign in"
                assert "sign in by OAuth" in body["error"]
            assert server.routes.sessions() == 0, "a refused initialize opens nothing"

            status, response, opened = _rpc(url, init)
            sid = response.getheader(mcp_http.SESSION_HEADER)
            assert status == 200 and sid and opened["result"]["protocolVersion"] == "2025-11-25"
            assert response.getheader("Content-Type").startswith("application/json")
            versioned = {mcp_http.VERSION_HEADER: "2025-11-25"}
            status, _, body = _rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                                   session=sid, headers=versioned)
            assert (status, body) == (202, None)

            _, _, listed = _rpc(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                                session=sid, headers=versioned)
            offered = {t["name"]: t["inputSchema"]["properties"] for t in listed["result"]["tools"]}
            assert sorted(offered) == sorted(mcp.HANDLERS)
            assert "files" not in offered["mailbox_post"], "no file on this machine is offered"
            assert "code_file" not in offered["mailbox_invite"]

            _, _, posted = _rpc(url, _call("mailbox_post", {"channel": "wave",
                                                            "body": "over streamable http"}),
                                session=sid)
            assert posted["result"]["isError"] is False
            assert _said(posted["result"])["channel"] == "wave"
            assert _bodies(cli_run, ops, "operator", "wave") == ["over streamable http"]
            secret = tmp_path / "id_ed25519"
            secret.write_text("a key an HTTP client must not upload")
            _, _, refused = _rpc(url, _call("mailbox_post", {"channel": "wave", "body": "x",
                                                             "files": [str(secret)]}),
                                 session=sid)
            said = _said(refused["result"])
            assert refused["result"]["isError"] is True
            assert (said["code"], said["field"]) == ("unknown_argument", "files")
            assert "names a file on the server's machine" in said["hint"]
            assert said["next"] == {"tool": "mailbox_post",
                                    "arguments": {"channel": "wave", "body": "x"}}
            assert len(relay.blossom.blobs) == 0, "nothing was uploaded"

            _, _, batch = _rpc(url, [{"jsonrpc": "2.0", "id": 3, "method": "ping"},
                                     {"jsonrpc": "2.0", "method": "notifications/cancelled"},
                                     _call("mailbox_list", {}, 4)], session=sid)
            assert [r["id"] for r in batch] == [3, 4]
            assert _said(batch[1]["result"])["persona"] == "operator"

            status, response, raw = _http(url, "POST", "/mcp",
                                          {"jsonrpc": "2.0", "id": 5, "method": "ping"},
                                          headers={"Accept": "text/event-stream",
                                                   mcp_http.SESSION_HEADER: sid})
            assert status == 200 and response.getheader("Content-Type").startswith(
                "text/event-stream")
            event = _event(io.BytesIO(raw))
            assert event["event"] == "message" and json.loads(event["data"]) == {
                "jsonrpc": "2.0", "id": 5, "result": {}}

            status, _, body = _rpc(url, {"jsonrpc": "2.0", "id": 6, "method": "ping"},
                                   session=sid, headers={mcp_http.VERSION_HEADER: "1999-01-01"})
            assert status == 400 and "is not one this server speaks" in body["error"]["message"]
            status, _, body = _rpc(url, {"jsonrpc": "2.0", "id": 6, "method": "ping"},
                                   session="never-opened")
            assert status == 404 and body["error"]["code"] == -32001
            status, _, body = _rpc(url, {"jsonrpc": "2.0", "id": 6, "method": "ping"})
            assert status == 200 and body["result"] == {}, "no session named: served as is"

            # CORS: a loopback origin (a local inspector) is answered, another site is not
            local = {"Origin": "http://localhost:6274"}
            status, response, _ = _http(url, "OPTIONS", "/mcp", token=None, headers={
                **local, "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization, content-type, mcp-session-id"})
            assert status == 204
            assert response.getheader("Access-Control-Allow-Origin") == local["Origin"]
            assert response.getheader("Access-Control-Allow-Methods") == \
                "GET, POST, DELETE, OPTIONS"
            allowed = {h.strip() for h in response.getheader(
                "Access-Control-Allow-Headers").split(",")}
            assert {"Authorization", "Content-Type", "Accept", "Mcp-Session-Id"} <= allowed
            assert response.getheader("Access-Control-Expose-Headers") == "Mcp-Session-Id"
            status, response, _ = _rpc(url, {"jsonrpc": "2.0", "id": 8, "method": "ping"},
                                       headers=local)
            assert status == 200 and response.getheader("Access-Control-Allow-Origin") == \
                local["Origin"]
            status, _, body = _rpc(url, _call("mailbox_post", {"channel": "wave", "body": "no"}),
                                   headers={"Origin": "https://evil.example"})
            assert status == 403 and "another site is not served" in body["error"]
            assert _bodies(cli_run, ops, "operator", "wave") == ["over streamable http"]

            # a body over the frame cap is refused from its declared length, unread
            parts = urlsplit(url)
            conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
            conn.putrequest("POST", "/mcp")
            for name, value in {"Authorization": f"Bearer {BEARER}",
                                "Content-Type": "application/json",
                                "Content-Length": str(4 * mcp.MAX_FRAME_BYTES)}.items():
                conn.putheader(name, value)
            conn.endheaders()
            response = conn.getresponse()
            said = json.loads(response.read())["error"]["message"]
            conn.close()
            assert response.status == 413
            assert f"400% of the {mcp.MAX_FRAME_BYTES:,}-byte cap" in said and "unread" in said

            # GET /mcp holds a stream for the session; DELETE /mcp ends both
            conn, stream = _open_stream(url, "/mcp", {mcp_http.SESSION_HEADER: sid})
            assert stream.status == 200 and stream.getheader(mcp_http.SESSION_HEADER) == sid
            assert _event(stream)["comment"].startswith("ready")
            status, _, raw = _http(url, "DELETE", "/mcp", headers={mcp_http.SESSION_HEADER: sid})
            assert status == 200 and json.loads(raw) == {"closed": sid}
            assert stream.read() == b"", "the stream ended when its session closed"
            conn.close()
            status, _, body = _rpc(url, {"jsonrpc": "2.0", "id": 9, "method": "ping"},
                                   session=sid)
            assert status == 404, "a closed session is not served again"
            assert _http(url, "GET", "/mcp", headers={"Accept": "application/json"})[0] == 406


def test_the_sse_transport_answers_on_the_stream_and_in_the_body(cli_run, tmp_path):
    """MCP 2024-11-05: `GET /sse` names its `/messages` endpoint first. Every request
    posted there is answered both in the response body and as an `event: message` on the
    stream, a post landing on the real relay; a notification is answered 202 and puts
    nothing on the stream. When the client leaves, its session ends with it."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        with mcp_http.McpServer(token=BEARER, port=0, home_dir=ops, default_persona="operator",
                                timeout_seconds=WAIT, quiet=True) as server:
            url = server.url
            assert _http(url, "GET", "/sse", token=None)[0] == 401
            conn, stream = _open_stream(url, "/sse", {})
            assert stream.getheader("Content-Type").startswith("text/event-stream")
            endpoint = _event(stream)
            assert endpoint["event"] == "endpoint"
            assert endpoint["data"].startswith("/messages?session_id=")
            sid = endpoint["data"].split("=", 1)[1]

            def message(body) -> tuple[int, object]:
                status, _, raw = _http(url, "POST", endpoint["data"], body)
                return status, json.loads(raw) if raw else None

            status, opened = message({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                      "params": {"protocolVersion": "2024-11-05"}})
            assert status == 200 and opened["result"]["protocolVersion"] == "2024-11-05"
            pushed = _event(stream)
            assert pushed["event"] == "message" and json.loads(pushed["data"]) == opened
            assert message({"jsonrpc": "2.0", "method": "notifications/initialized"}) == (202, None)

            status, posted = message(_call("mailbox_post", {"channel": "wave",
                                                            "body": "over http+sse"}, 2))
            assert status == 200 and posted["result"]["isError"] is False
            pushed = _event(stream)
            assert json.loads(pushed["data"]) == posted, "the notification put nothing between"
            assert _bodies(cli_run, ops, "operator", "wave") == ["over http+sse"]

            status, _, raw = _http(url, "POST", "/messages?session_id=never-opened",
                                   {"jsonrpc": "2.0", "id": 3, "method": "ping"})
            assert status == 404 and json.loads(raw)["error"]["code"] == -32001
            status, _, raw = _http(url, "POST", "/messages",
                                   {"jsonrpc": "2.0", "id": 3, "method": "ping"})
            assert status == 400 and "names its session" in json.loads(raw)["error"]["message"]
            status, _, raw = _http(url, "POST", "/mcp", {"jsonrpc": "2.0", "id": 3,
                                                         "method": "ping"},
                                   headers={mcp_http.SESSION_HEADER: sid})
            assert status == 404, "an SSE session is not a Streamable HTTP one"

            assert server.routes.sessions() == 1
            stream.close()
            conn.close()
            deadline = time.monotonic() + WAIT          # the server learns it at once; the
            while server.routes.sessions() and time.monotonic() < deadline:   # test waits
                time.sleep(0.01)                        # only for its own thread to see it
            assert server.routes.sessions() == 0, "the session ended with its stream"
            assert message({"jsonrpc": "2.0", "id": 4, "method": "ping"})[0] == 404


def test_openapi_describes_each_tool_and_its_route_runs_it(cli_run, tmp_path):
    """`GET /openapi.json` (no bearer: ChatGPT imports it by URL) is an OpenAPI 3.1
    document with one operation per tool and a bearer scheme, its server the origin the
    request reached. `POST /tools/<tool>` runs the tool on the real relay and answers what
    it says, or a status and why."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        with mcp_http.McpServer(token=BEARER, port=0, home_dir=ops, default_persona="operator",
                                timeout_seconds=WAIT, quiet=True) as server:
            url = server.url
            status, _, raw = _http(url, "GET", "/openapi.json", token=None)
            doc = json.loads(raw)
            assert status == 200 and doc["openapi"] == "3.1.0"
            assert doc["servers"] == [{"url": url}]
            assert doc["components"]["securitySchemes"]["bearerAuth"] == {
                **doc["components"]["securitySchemes"]["bearerAuth"],
                "type": "http", "scheme": "bearer"}
            assert doc["security"] == [{"bearerAuth": []}]
            assert sorted(doc["paths"]) == sorted(f"/tools/{n}" for n in mcp.HANDLERS)
            for name in mcp.HANDLERS:
                operation = doc["paths"][f"/tools/{name}"]["post"]
                assert operation["operationId"] == name and operation["summary"]
                assert len(operation["description"]) <= \
                    mcp_http.GPT_OPERATION_DESCRIPTION_CHARS
                schema = operation["requestBody"]["content"]["application/json"]["schema"]
                assert schema["type"] == "object"
                assert {"200", "400", "401", "422"} <= set(operation["responses"])
            assert "files" not in doc["paths"]["/tools/mailbox_post"]["post"]["requestBody"][
                "content"]["application/json"]["schema"]["properties"]
            proxied = json.loads(_http(url, "GET", "/openapi.json", token=None, headers={
                "X-Forwarded-Proto": "https", "X-Forwarded-Host": "mcp.example.org"})[2])
            assert proxied["servers"] == [{"url": "https://mcp.example.org"}]

            assert _http(url, "POST", "/tools/mailbox_list", {}, token=None)[0] == 401
            status, _, raw = _http(url, "POST", "/tools/mailbox_list", {})
            assert status == 200 and json.loads(raw)["persona"] == "operator"
            status, _, raw = _http(url, "POST", "/tools/mailbox_list",
                                   headers={"Content-Length": "0"})
            assert status == 200, "a tool without arguments takes an empty body"

            status, _, raw = _http(url, "POST", "/tools/mailbox_post",
                                   {"channel": "wave", "body": "from a GPT action"})
            assert status == 200 and json.loads(raw)["channel"] == "wave"
            assert _bodies(cli_run, ops, "operator", "wave") == ["from a GPT action"]
            status, _, raw = _http(url, "POST", "/tools/mailbox_history",
                                   {"channel": "wave", "headers_only": False})
            assert [m["body"] for m in json.loads(raw)["messages"]] == ["from a GPT action"]
            assert {op for op, path in ((p["post"]["operationId"], p["post"]) for p in
                                        doc["paths"].values())
                    if path.get("x-openai-isConsequential") is False} == {
                "mailbox_list", "mailbox_watch", "mailbox_history"}, "the read-only tools"

            for body, want, code, said in [
                    ({"channel": "wavee", "body": "typo"}, 422, "unknown_channel",
                     "holds no channel 'wavee'"),
                    ({"channel": "wave"}, 400, "missing_field", "body is required"),
                    ({"channel": "wave", "body": "x", "files": ["/etc/hosts"]}, 400,
                     "unknown_argument", "names a file on the server's machine")]:
                status, _, raw = _http(url, "POST", "/tools/mailbox_post", body)
                refused = json.loads(raw)
                assert (status, refused["code"]) == (want, code), body
                assert said in refused["error"], body
            assert refused["next"] == {"tool": "mailbox_post",
                                       "arguments": {"channel": "wave", "body": "x"}}
            status, _, raw = _http(url, "POST", "/tools/mailbox_board", {"limit": 5})
            refused = json.loads(raw)
            assert (status, refused["code"], refused["next"]) == (
                400, "wrong_tool", {"tool": "mailbox_history", "arguments": {"limit": 10}})
            status, _, raw = _http(url, "POST", "/tools/mailbox_teleport", {})
            assert status == 404 and "mailbox_teleport" in json.loads(raw)["error"]
            assert _http(url, "GET", "/tools/mailbox_list")[0] == 405
            status, _, raw = _http(url, "POST", "/tools/mailbox_list",
                                   headers={"Content-Type": "text/plain", "Content-Length": "2"})
            assert status == 415 and "send JSON" in json.loads(raw)["error"]


def test_http_usage_records_name_their_transport_and_never_the_bearer_or_session_id(
        tmp_path):
    """Each POST to an RPC route leaves one usage record, refused ones included: the
    transport (`streamable-http`, `openapi`), the client its session's initialize named,
    and a random session tag, never the Mcp-Session-Id. A request refused before its
    JSON-RPC was read is `refused` with its HTTP status. Neither the bearer (in a header
    or a capability path), nor the session id, nor a secret pasted as a channel is
    written."""
    pasted = "nsec1" + secrets.token_hex(29)
    with mcp_http.McpServer(token=BEARER, port=0, home_dir=tmp_path / "home",
                            default_persona="scout", quiet=True, watch=False) as server:
        url = server.url
        status, response, _ = _rpc(url, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                         "params": {"clientInfo": {"name": "Witness HTTP"}}})
        sid = response.getheader(mcp_http.SESSION_HEADER)
        assert status == 200 and sid
        status, _, listed = _rpc(url, _call("mailbox_list", {}, 2), session=sid)
        assert status == 200 and _said(listed["result"])["persona"] == "scout"
        status, _, _ = _rpc(url, {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                            token=f"wrong-{secrets.token_hex(8)}")
        assert status == 401
        status, _, _ = _http(url, "POST", mcp_http.capability_url("", BEARER),
                             {"jsonrpc": "2.0", "id": 4, "method": "ping"}, token=None,
                             headers=STREAMABLE)
        assert status == 200
        status, _, direct = _http(url, "POST", "/tools/mailbox_list", {})
        assert status == 200
        status, _, _ = _http(url, "POST", "/tools/mailbox_history", {"channel": pasted})
        assert status == 422
        records = _usage_log(6)
    raw = telemetry.path().read_text()
    assert BEARER not in raw and sid not in raw and pasted not in raw
    assert len(records) == 6 and all(list(r) == list(telemetry.FIELDS) for r in records)

    def one(**match) -> dict:
        [found] = [r for r in records if all(r[k] == v for k, v in match.items())]
        return found

    opened = one(method="initialize")
    assert (opened["transport"], opened["client"], opened["harness"]) == (
        "streamable-http", "witness-http", "witness-http")
    assert opened["session"].startswith("h-") and opened["session"] != sid
    call = one(method="tools/call", transport="streamable-http")
    assert (call["tool"], call["outcome"], call["row_count"], call["session"],
            call["client"], call["results"], call["structured_bytes"]) == (
        "mailbox_list", "ok", 0, opened["session"], "witness-http", "text", 0)
    assert call["total_response_bytes"] == len(_compact_json(listed).encode())
    refused = one(outcome="refused")
    assert (refused["method"], refused["error_code"], refused["request_bytes"],
            refused["session"]) == ("invalid", "http_401", 0, None)
    assert one(method="ping", outcome="ok")["transport"] == "streamable-http"
    route = one(transport="openapi", outcome="ok")
    assert (route["tool"], route["text_bytes"], route["results"]) == ("mailbox_list", 0, None)
    assert route["structured_bytes"] == route["total_response_bytes"] == len(direct)
    failed = one(transport="openapi", outcome="tool_error")
    assert (failed["tool"], failed["error_code"], failed["channel"]) == (
        "mailbox_history", "unknown_channel", "other")


def test_mcp_http_keeps_its_bearer_0600_and_off_stdout_and_serves_until_ctrl_c(tmp_path):
    """`nostr-mailbox mcp --http 127.0.0.1:0`, a real process: one JSON line names the
    URL, the bearer header and the magic URL with `<token>` where the bearer goes, and
    the file keeping it; the bearer itself is on neither stdout nor stderr. The token it
    made is 0600 in the home and the same on the next start, and Ctrl-C stops it with
    exit 0. `--no-auth` serves loopback only, to a Host naming loopback; a bind beyond
    loopback without a bearer, a token file others can read, and an HTTP flag without
    HTTP each exit 1."""
    env = {**{k: v for k, v in os.environ.items() if k not in ENV}, "PYTHONPATH": str(SKILL)}
    home = tmp_path / "home"

    printed: list[str] = []

    def start(*flags, at: Path = home) -> tuple[subprocess.Popen, dict]:
        proc = subprocess.Popen([sys.executable, "-m", "nostr_mailbox", "--home", str(at),
                                 "--persona", "scout", "mcp", *flags], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = proc.stdout.readline()
        assert line, proc.stderr.read()
        printed.append(line)
        return proc, json.loads(line)

    def stop(proc: subprocess.Popen) -> dict:
        proc.send_signal(signal.SIGINT)
        out, err = proc.communicate(timeout=WAIT)
        assert proc.returncode == 0, err
        printed.extend([out, err])
        return json.loads(out)

    proc, up = start("--http", "127.0.0.1:0")
    try:
        token = (home / "mcp.token").read_text().strip()
        assert stat.S_IMODE((home / "mcp.token").stat().st_mode) == 0o600
        assert (up["token_file"], up["header"], up["persona"]) == (
            str(home / "mcp.token"), "Authorization: Bearer <token>", "scout")
        assert up["mcp"] == up["serving"] + "/mcp" and up["auth"] == "bearer"
        assert list(up)[:2] == ["magic_mcp_url", "magic_openapi_url"], "the one URL comes first"
        assert up["magic_mcp_url"] == f"{up['serving']}/mcp/s/<token>"
        assert up["magic_openapi_url"] == up["magic_mcp_url"] + "/openapi.json"
        assert str(home / "mcp.token") in up["magic_note"], "it says where the bearer is"
        magic = up["magic_mcp_url"].replace("<token>", token)   # filled in, as the note says
        status, _, body = _http(up["serving"], "POST", urlsplit(magic).path,
                                {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=None,
                                headers=STREAMABLE)
        assert (status, json.loads(body)["result"]) == (200, {}), "it serves with no header"
        assert up["claude_code"] == (f"claude mcp add --transport http nostr-mailbox "
                                     f"{up['mcp']} --header \"Authorization: Bearer "
                                     f"$(cat {home / 'mcp.token'})\""), \
            "the command reads the bearer from its file as it runs"
        status, response, body = _rpc(up["serving"], {"jsonrpc": "2.0", "id": 1,
                                                      "method": "initialize", "params": {}},
                                      token=token)
        assert status == 200 and response.getheader(mcp_http.SESSION_HEADER)
        assert body["result"]["protocolVersion"] == mcp.PROTOCOL_VERSIONS[0]
    finally:
        stopped = stop(proc)
    assert stopped == {"stopped": up["serving"]}
    proc, again = start("--port", "0")
    stop(proc)
    assert (home / "mcp.token").read_text().strip() == token, "the bearer is kept, not made anew"
    assert not any(token in text for text in printed), "the bearer is never printed"

    bare = tmp_path / "bare"
    proc, up = start("--http", "127.0.0.1:0", "--no-auth", at=bare)
    try:
        assert up["auth"].startswith("none") and up["header"] is None
        assert up["magic_mcp_url"] == up["serving"] + "/mcp", "no bearer: the plain URL"
        assert not (bare / "mcp.token").exists(), "--no-auth makes no token"
        port = urlsplit(up["serving"]).port
        status, _, body = _rpc(up["serving"], {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                               token=None)
        assert (status, body["result"]) == (200, {})
        status, _, body = _rpc(up["serving"], {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                               token=None, headers={"Host": f"rebound.example:{port}"})
        assert status == 403 and "another name" in body["error"]
    finally:
        stop(proc)

    loose = tmp_path / "loose.token"
    loose.write_text("a-token-others-can-read\n")
    os.chmod(loose, 0o644)
    for flags, said in [(["--http", "0.0.0.0:0", "--no-auth"], "not a loopback address"),
                        (["--http", "127.0.0.1:0", "--token-file", str(loose)], "must be 0600"),
                        (["--token", "abc"], "stdio has none"),
                        (["--http", "7000", "--bind", "127.0.0.1:7001"], "give one"),
                        (["--http", "127.0.0.1:7000", "--port", "7001"], "two ports")]:
        done = subprocess.run([sys.executable, "-m", "nostr_mailbox", "--home", str(bare),
                               "mcp", *flags], env=env, capture_output=True, text=True,
                              timeout=WAIT, stdin=subprocess.DEVNULL)
        assert done.returncode == 1 and said in done.stderr, (flags, done.stderr)
    assert not (bare / "mcp.token").exists()


def _console_session(server: ui.ConsoleServer) -> dict[str, str]:
    """Redeem a running console's one-time sign-in URL and return Cookie + X-NM-Token."""
    parts = urlsplit(server.url)
    name, _, code = urlsplit(server.sign_in_url()).fragment.partition("=")
    assert name == ui.BOOT_FRAGMENT and code
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
    try:
        conn.request("POST", ui.SESSION_PATH, body=json.dumps({"code": code}).encode(),
                     headers={"Host": parts.netloc, "Content-Type": "application/json"})
        response = conn.getresponse()
        got = json.loads(response.read())
        assert response.status == 200, got
        cookie = response.getheader("Set-Cookie").partition(";")[0]
        return {"Cookie": cookie, ui.TOKEN_HEADER: got["token"]}
    finally:
        conn.close()


def test_the_console_serves_the_same_mcp_routes_at_its_own_mcp(cli_run, tmp_path):
    """While `nostr-mailbox ui` runs, `<console>/mcp` is an MCP server: it asks for the
    home's bearer (made 0600 at start), never the page's session token, keeps the console's
    Host rule, and runs as the persona X-NM-Persona names, else as the console's default. A
    post through it lands on the real relay; `/api/state` says where it is."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        cli_run(ops, "scout", "init")
        console = ui.Console(base=ops, identity="operator", timeout_s=WAIT, quiet=True)
        with ui.ConsoleServer(console, port=0) as server:
            url = server.url
            session = _console_session(server)
            token = (ops / "mcp.token").read_text().strip()
            assert stat.S_IMODE((ops / "mcp.token").stat().st_mode) == 0o600
            assert _rpc(url, {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                        token=session[ui.TOKEN_HEADER])[0] == 401, \
                "the page's session token is not the bearer"
            port = urlsplit(url).port
            status, _, body = _rpc(url, {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                   token=token, headers={"Host": f"rebound.example:{port}"})
            assert status == 403

            _, _, listed = _rpc(url, _call("mailbox_list", {}), token=token)
            assert _said(listed["result"])["persona"] == "operator"
            _, _, listed = _rpc(url, _call("mailbox_list", {}), token=token,
                                headers={ui.PERSONA_HEADER: "scout"})
            assert _said(listed["result"])["persona"] == "scout"
            status, _, body = _rpc(url, _call("mailbox_list", {}), token=token,
                                   headers={ui.PERSONA_HEADER: "Not A Name"})
            assert status == 400 and "must match" in body["error"]

            _, _, posted = _rpc(url, _call("mailbox_post", {"channel": "wave",
                                                            "body": "through the console"}),
                                token=token)
            assert posted["result"]["isError"] is False
            assert _bodies(cli_run, ops, "operator", "wave") == ["through the console"]
            status, _, raw = _http(url, "POST", "/tools/mailbox_list", {}, token=token)
            assert status == 200 and json.loads(raw)["persona"] == "operator"
            assert json.loads(_http(url, "GET", "/openapi.json", token=None)[2])[
                "servers"] == [{"url": url}]

            parts = urlsplit(url)
            conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
            conn.request("GET", "/api/state", headers=session)
            state = json.loads(conn.getresponse().read())
            conn.close()
            assert state["mcp"] == {"path": "/mcp", "sse": "/sse", "openapi": "/openapi.json",
                                    "tools": "/tools/", "auth": "bearer",
                                    "token_file": str(ops / "mcp.token")}
            status, response, _ = _http(url, "OPTIONS", "/api/state", token=None,
                                        headers={"Origin": "http://localhost:6274"})
            assert status == 404 and response.getheader("Access-Control-Allow-Origin") is None, \
                "the console's own API still answers no CORS"


def test_two_agents_on_one_http_server_talk_while_a_watch_waits(cli_run, tmp_path):
    """Two agents connected to one HTTP MCP server talk in real time. Agent A's
    `mailbox_watch` on `wave` waits up to 10 s as alice; once its subscription is open,
    and 200 ms later, agent B posts there as bob, another persona of the same home. B's
    post is not queued behind A's wait: both calls answer in under 2.5 s, and A's watch
    wakes with B's message. While the calls overlap, stdout is the process's stderr;
    once both are done, it is stdout again."""
    with LoopbackRelay(member_claims=True) as relay:
        ops, laptop = tmp_path / "ops", tmp_path / "laptop"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        for persona in ("alice", "bob"):          # no --for: a join then announces nothing
            cli_run(laptop, persona, "join",
                    cli_run(ops, "operator", "topic", "invite", "wave")["token"])
        assert cli_run(laptop, "alice", "--topic", "wave", "watch", "bus", "--wait-seconds",
                       "0")["messages"] == [], "nothing is pending: A's watch has to wait"
        stdout = sys.stdout
        with mcp_http.McpServer(token=BEARER, port=0, home_dir=laptop, default_persona="alice",
                                timeout_seconds=WAIT, quiet=True) as server:
            answered: dict = {}

            def call(key: str, name: str, arguments: dict) -> None:
                began = time.monotonic()
                try:
                    status, _, body = _rpc(server.url, _call(name, arguments))
                except TimeoutError:        # no answer within the connection's WAIT
                    answered[key] = None
                    return
                answered[key] = (status, body, time.monotonic() - began)

            listening = relay.subscriptions()
            watcher = threading.Thread(target=call, args=(
                "watch", "mailbox_watch", {"channel": "wave", "wait_seconds": 10,
                                           "headers_only": False,
                                           "persona": "alice"}))
            watcher.start()
            deadline = time.monotonic() + WAIT
            while relay.subscriptions() == listening:       # A is listening on the relay
                assert time.monotonic() < deadline, "the watch never subscribed"
                time.sleep(0)
            time.sleep(0.2)
            poster = threading.Thread(target=call, args=(
                "post", "mailbox_post", {"channel": "wave", "body": "hello", "persona": "bob"}))
            poster.start()
            poster.join(WAIT)
            watcher.join(WAIT)
            assert not poster.is_alive() and not watcher.is_alive()

        assert answered["post"] is not None, f"the post had no answer in {WAIT} s: it was " \
                                             "held behind the watch"
        assert answered["watch"] is not None, f"the watch had no answer in {WAIT} s"
        (post_status, posted, post_took), (watch_status, watched, watch_took) = (
            answered["post"], answered["watch"])
        assert (post_status, watch_status) == (200, 200)
        assert posted["result"]["isError"] is False, posted
        assert post_took < 2.5, f"the post waited {post_took:.2f} s behind the watch"
        assert watch_took < 2.5, f"the watch took {watch_took:.2f} s: it woke on the timeout"
        heard = _said(watched["result"])["messages"]
        assert [(m["id"], m["body"]) for m in heard] == [
            (_said(posted["result"])["id"], "hello")], "A heard B"
        assert sys.stdout is stdout, "the last call to finish put stdout back"


CALLBACK = "https://chat.example.org/connector/oauth/callback"
PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


def _pkce() -> tuple[str, str]:
    """A PKCE verifier and its S256 challenge (RFC 7636 §4.1, §4.2)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _form_post(url: str, path: str, fields: dict, *, headers: dict | None = None):
    """A form post, as a browser sends one (or an OAuth client its token request)."""
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
    try:
        conn.request("POST", path, body=urlencode(fields).encode(), headers={
            "Content-Type": "application/x-www-form-urlencoded", **(headers or {})})
        response = conn.getresponse()
        payload = response.read()
    finally:
        conn.close()
    return response.status, response, payload


def _hidden(page: bytes) -> dict:
    """The hidden fields of the consent form, as a browser posts them back."""
    return {name: html.unescape(value) for name, value in re.findall(
        r'<input type="hidden" name="([^"]+)" value="([^"]*)">', page.decode())}


def _register(url: str, **metadata) -> dict:
    status, _, raw = _http(url, "POST", "/oauth/register",
                           {"client_name": "Witness GPT", "redirect_uris": [CALLBACK],
                            **metadata}, token=None)
    assert status == 201, raw
    return json.loads(raw)


def _consent(url: str, client: dict, challenge: str, *, headers: dict | None = None,
             persona: str | None = None) -> dict:
    """GET the card, then click Authorize on it: the query the client's callback gets."""
    asked = {"client_id": client["client_id"], "redirect_uri": CALLBACK,
             "response_type": "code", "state": "st-1", "code_challenge": challenge,
             "code_challenge_method": "S256", "resource": url + "/mcp"}
    status, _, page = _http(url, "GET", "/oauth/authorize?" + urlencode(asked), token=None,
                            headers=headers)
    assert status == 200 and b'name="owner_token"' not in page, page
    picked = {"persona": persona} if persona else {}
    status, response, _ = _form_post(url, "/oauth/authorize", {
        **_hidden(page), **picked, "decision": "approve"}, headers={"Origin": url,
                                                                    **(headers or {})})
    assert status == 302
    back = urlsplit(response.getheader("Location"))
    assert f"{back.scheme}://{back.netloc}{back.path}" == CALLBACK
    return dict(parse_qsl(back.query))


def _token(url: str, **fields) -> tuple[int, dict]:
    status, _, raw = _form_post(url, "/oauth/token", fields)
    return status, json.loads(raw)


def test_oauth_signs_a_client_in_with_pkce_and_its_token_acts_as_one_persona(cli_run,
                                                                           tmp_path):
    """A client handed only `<server>/mcp` signs itself in, as the MCP authorization spec
    has it: the 401 names the resource metadata (RFC 9728), that names this server as
    its authorization server (RFC 8414), the client registers itself (RFC 7591) and
    sends its user to the consent card. The person running the server proves it once
    with its token (or its magic URL); a session cookie makes every later consent one
    click, and the card alone (its CSRF token, its own origin) can answer. The code is
    bound to its PKCE challenge and spent by its first use. The access token reaches
    every route as the persona picked, and only as it; a refresh rotates both tokens;
    the grant, kept as digests in a 0600 file, outlives the server and is honored by
    another server of the same home; a code used twice revokes it."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        cli_run(ops, "scout", "init")
        with mcp_http.McpServer(token=BEARER, port=0, home_dir=ops, default_persona="operator",
                                timeout_seconds=WAIT, quiet=True) as server:
            url = server.url
            # discovery, from nothing but the 401
            status, response, _ = _rpc(url, PING, token=None)
            assert status == 401
            found = re.fullmatch(r'Bearer resource_metadata="([^"]+)"',
                                 response.getheader("WWW-Authenticate"))
            assert found and found.group(1) == f"{url}/.well-known/oauth-protected-resource"
            resource = json.loads(_http(url, "GET", urlsplit(found.group(1)).path,
                                        token=None)[2])
            assert resource == {"resource": url + "/mcp", "authorization_servers": [url],
                                "bearer_methods_supported": ["header", "query"],
                                "resource_name": "Nostr Mailbox"}
            assert json.loads(_http(url, "GET", "/.well-known/oauth-protected-resource/mcp",
                                    token=None)[2]) == resource
            meta = json.loads(_http(url, "GET", "/.well-known/oauth-authorization-server",
                                    token=None)[2])
            assert {k: meta[k] for k in ("issuer", "authorization_endpoint", "token_endpoint",
                                         "registration_endpoint")} == {
                "issuer": url, "authorization_endpoint": url + "/oauth/authorize",
                "token_endpoint": url + "/oauth/token",
                "registration_endpoint": url + "/oauth/register"}
            assert (meta["response_types_supported"], meta["grant_types_supported"],
                    meta["code_challenge_methods_supported"],
                    meta["token_endpoint_auth_methods_supported"]) == (
                ["code"], ["authorization_code", "refresh_token"], ["S256", "plain"],
                ["none", "client_secret_post", "client_secret_basic"])
            assert json.loads(_http(url, "GET", "/.well-known/openid-configuration",
                                    token=None)[2]) == meta

            # registration: open, and nothing of it is kept
            client = _register(url)
            assert {k: client[k] for k in ("client_name", "redirect_uris", "grant_types",
                                           "response_types", "token_endpoint_auth_method")} == {
                "client_name": "Witness GPT", "redirect_uris": [CALLBACK],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"], "token_endpoint_auth_method": "none"}
            assert "client_secret" not in client
            store = ops / "mcp-oauth.json"
            assert stat.S_IMODE(store.stat().st_mode) == 0o600
            assert json.loads(store.read_text())["grants"] == {}, "a registration keeps nothing"
            for uris, said in [(["http://evil.example/cb"], "neither https nor http on a loop"),
                               (["https://chat.example.org/cb#x"], "fragment"),
                               ([], "non-empty list")]:
                status, _, raw = _http(url, "POST", "/oauth/register", {"redirect_uris": uris},
                                       token=None)
                assert status == 400, uris
                assert json.loads(raw)["error"] == "invalid_redirect_uri"
                assert said in json.loads(raw)["error_description"]

            # the consent card: before the owner proves it, one field and no persona names
            verifier, challenge = _pkce()
            asked = {"client_id": client["client_id"], "redirect_uri": CALLBACK,
                     "response_type": "code", "state": "st-1", "code_challenge": challenge,
                     "code_challenge_method": "S256"}
            status, response, page = _http(url, "GET", "/oauth/authorize?" + urlencode(asked),
                                           token=None)
            assert status == 200 and page.startswith(b"<!doctype html>")
            assert b"Authorize <code>Witness GPT</code> to connect to Nostr Mailbox" in page
            assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")
            assert b'name="owner_token"' in page and b"scout" not in page
            fields = _hidden(page)
            for extra, headers, said in [
                    ({"owner_token": BEARER}, {"Origin": "https://evil.example"}, b"another site"),
                    ({"owner_token": BEARER}, {"Sec-Fetch-Site": "cross-site"}, b"cross-site"),
                    ({"owner_token": BEARER, "csrf": "forged"}, {}, b"CSRF"),
                    ({"owner_token": "guess"}, {}, b"not this server&#x27;s token")]:
                status, response, body = _form_post(url, "/oauth/authorize",
                                                    {**fields, **extra}, headers=headers)
                assert status == 403 and said in body, (extra, headers, body[:300])
                assert response.getheader("Set-Cookie") is None
            status, _, page = _http(url, "GET", "/oauth/authorize?" + urlencode(
                {**asked, "redirect_uri": "https://evil.example/cb"}), token=None)
            assert status == 400 and b"not one this client registered" in page, \
                "a redirect URI never registered is not redirected to"

            # the magic URL proves it too; then the card names the personas
            status, response, page = _form_post(url, "/oauth/authorize", {
                **fields, "owner_token": mcp_http.capability_url(url, BEARER)})
            assert status == 200 and b'<option value="scout">scout</option>' in page
            assert b'<option value="operator" selected>operator (default)</option>' in page
            set_cookie = response.getheader("Set-Cookie")
            assert "HttpOnly" in set_cookie and "SameSite=Lax" in set_cookie
            assert "Path=/oauth" in set_cookie
            owner = {"Cookie": set_cookie.split(";")[0]}
            forged = {k: v for k, v in fields.items() if k != "step"}
            status, _, body = _form_post(url, "/oauth/authorize", {
                **forged, "persona": "operator", "decision": "approve"}, headers=owner)
            assert status == 403 and b"CSRF" in body, \
                "the cookie and a token anyone can load approve nothing: the card's is the owner's"
            cancelled = _form_post(url, "/oauth/authorize", {**_hidden(page),
                                                             "decision": "deny"})[1]
            assert dict(parse_qsl(urlsplit(cancelled.getheader("Location")).query))[
                "error"] == "access_denied"

            # with the cookie, one click; the code is spent by its first use, right or wrong
            got = _consent(url, client, challenge, headers=owner, persona="scout")
            assert (got["state"], got["iss"]) == ("st-1", url) and got["code"].startswith("nmo_")
            exchange = {"grant_type": "authorization_code", "code": got["code"],
                        "redirect_uri": CALLBACK, "client_id": client["client_id"]}
            status, refused = _token(url, **exchange, code_verifier=_pkce()[0])
            assert (status, refused["error"]) == (400, "invalid_grant")
            assert "does not match the code_challenge" in refused["error_description"]
            status, refused = _token(url, **exchange, code_verifier=verifier)
            assert (status, refused["error"]) == (400, "invalid_grant"), "spent when it failed"
            got = _consent(url, client, challenge, headers=owner, persona="scout")
            exchange["code"] = got["code"]
            status, issued = _token(url, **exchange, code_verifier=verifier)
            assert status == 200, issued
            assert (issued["token_type"], issued["expires_in"]) == ("Bearer", 2592000)
            assert issued["access_token"].startswith("nma_") and issued["refresh_token"]

            # the token: every route, as scout alone
            access = issued["access_token"]
            _, _, listed = _rpc(url, _call("mailbox_list", {}), token=access)
            assert _said(listed["result"])["persona"] == "scout"
            _, _, other = _rpc(url, _call("mailbox_list", {"persona": "operator"}), token=access)
            assert other["result"]["isError"] is True
            assert "granted persona 'scout'" in _said(other["result"])["hint"]
            status, _, raw = _http(url, "POST", "/tools/mailbox_list", {"persona": "operator"},
                                   token=access)
            assert status == 403 and "acts as it alone" in json.loads(raw)["error"]
            status, _, raw = _http(url, "POST", "/tools/mailbox_list", {}, token=access)
            assert status == 200 and json.loads(raw)["persona"] == "scout"
            # its catalog offers no choice of persona it cannot make, and costs less
            catalogs = {}
            for bearer in (BEARER, access):
                _, _, offered = _rpc(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                                     token=bearer)
                catalogs[bearer] = offered["result"]
            assert all("persona" in t["inputSchema"]["properties"]
                       for t in catalogs[BEARER]["tools"])
            assert not any("persona" in t["inputSchema"]["properties"]
                           for t in catalogs[access]["tools"])
            assert len(_compact_json(catalogs[access])) < len(_compact_json(catalogs[BEARER])) \
                <= CATALOG_BUDGET_CHARS
            status, _, _ = _http(url, "POST", "/mcp?" + urlencode({"access_token": access}),
                                 PING, token=None, headers=STREAMABLE)
            assert status == 200, "RFC 6750 §2.3: the bearer in the query"
            status, _, raw = _http(url, "POST", urlsplit(mcp_http.capability_url(
                url, access)).path + "/tools/mailbox_list", {}, token=None)
            assert status == 200 and json.loads(raw)["persona"] == "scout"
            init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            sid = _rpc(url, init, token=access)[1].getheader(mcp_http.SESSION_HEADER)
            assert _rpc(url, PING, session=sid, token=access)[0] == 200
            assert _rpc(url, PING, session=sid)[0] == 404, \
                "a session answers the bearer that opened it alone"
            kept = store.read_text()
            [grant] = json.loads(kept)["grants"].values()
            assert (grant["persona"], grant["client_name"]) == ("scout", "Witness GPT")
            assert access not in kept and issued["refresh_token"] not in kept, "digests only"

            # a refresh rotates both tokens
            refresh = {"grant_type": "refresh_token", "client_id": client["client_id"]}
            status, again = _token(url, **refresh, refresh_token=issued["refresh_token"])
            assert status == 200 and again["access_token"] != access
            assert _rpc(url, PING, token=access)[0] == 401, "the old access token stops"
            status, refused = _token(url, **refresh, refresh_token=issued["refresh_token"])
            assert (status, refused["error"]) == (400, "invalid_grant")

            # another server of this home (the console beside `mcp --http`) honors it
            with mcp_http.McpServer(token=BEARER, port=0, home_dir=ops,
                                    default_persona="operator", timeout_seconds=WAIT,
                                    quiet=True) as beside:
                _, _, listed = _rpc(beside.url, _call("mailbox_list", {}),
                                    token=again["access_token"])
                assert _said(listed["result"])["persona"] == "scout"

            # a code used twice revokes what it was exchanged for
            status, refused = _token(url, **exchange, code_verifier=verifier)
            assert (status, refused["error"]) == (400, "invalid_grant")
            assert _rpc(url, PING, token=again["access_token"])[0] == 401
            assert json.loads(store.read_text())["grants"] == {}

            # a client registered with a secret must send it
            secret = _register(url, token_endpoint_auth_method="client_secret_basic")
            assert secret["client_secret"] and secret["client_secret_expires_at"] == 0
            status, refused = _token(url, grant_type="authorization_code", code="nmo_x",
                                     client_id=secret["client_id"])
            assert (status, refused["error"]) == (401, "invalid_client")
            basic = base64.b64encode(
                f"{secret['client_id']}:{secret['client_secret']}".encode()).decode()
            status, _, raw = _form_post(url, "/oauth/token", {
                "grant_type": "authorization_code", "code": "nmo_x"},
                headers={"Authorization": f"Basic {basic}"})
            assert (status, json.loads(raw)["error"]) == (400, "invalid_grant"), "authenticated"


def test_one_magic_url_carries_the_whole_server_with_no_auth_settings(cli_run, tmp_path,
                                                                      capsys):
    """`/mcp/s/<token>` is the server under the bearer in its path, for a client that
    takes one URL and no auth settings: Streamable HTTP at the URL itself, HTTP+SSE whose
    endpoint event stays under it, `POST <url>/tools/<tool>`, and an OpenAPI document
    whose server is that URL and which asks for no authentication (a GPT Action imports
    it with Authentication: None). No request sends an Authorization header. A wrong
    token in the path runs nothing, and the server's log never names the token."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "operator", "topic", "create", "wave")
        with mcp_http.McpServer(token=BEARER, port=0, home_dir=ops, default_persona="operator",
                                timeout_seconds=WAIT, quiet=False) as server:
            url = server.url
            magic = mcp_http.capability_url(url, BEARER)
            assert magic == f"{url}/mcp/s/{BEARER}"
            prefix = urlsplit(magic).path
            init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25"}}
            status, response, _ = _http(url, "POST", prefix, init, token=None, headers=STREAMABLE)
            assert status == 200 and response.getheader(mcp_http.SESSION_HEADER)
            status, _, raw = _http(url, "POST", prefix, _call("mailbox_post", {
                "channel": "wave", "body": "by the magic url"}), token=None, headers=STREAMABLE)
            assert status == 200 and json.loads(raw)["result"]["isError"] is False
            assert _bodies(cli_run, ops, "operator", "wave") == ["by the magic url"]

            status, _, raw = _http(url, "GET", prefix + "/openapi.json", token=None)
            doc = json.loads(raw)
            assert status == 200 and doc["servers"] == [{"url": magic}]
            assert doc["security"] == [] and "securitySchemes" not in doc["components"]
            assert not any("401" in op["post"]["responses"] for op in doc["paths"].values())
            status, _, raw = _http(url, "POST", prefix + "/tools/mailbox_list", {}, token=None)
            assert status == 200 and json.loads(raw)["persona"] == "operator"

            parts = urlsplit(url)
            conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
            conn.request("GET", prefix + "/sse", headers={"Accept": "text/event-stream"})
            stream = conn.getresponse()
            endpoint = _event(stream)
            assert endpoint["event"] == "endpoint"
            assert endpoint["data"].startswith(prefix + "/messages?session_id=")
            status, _, raw = _http(url, "POST", endpoint["data"],
                                   {"jsonrpc": "2.0", "id": 4, "method": "ping"}, token=None)
            assert status == 200 and json.loads(raw)["id"] == 4
            assert json.loads(_event(stream)["data"])["id"] == 4, "answered on the stream too"
            conn.close()

            status, _, raw = _http(url, "POST", "/mcp/s/guess/tools/mailbox_post",
                                   {"channel": "wave", "body": "no"}, token=None)
            assert status == 401 and "neither this server's" in json.loads(raw)["error"]
            assert _http(url, "GET", prefix + "/elsewhere", token=None)[0] == 404
            status, response, _ = _http(url, "OPTIONS", prefix, token=None, headers={
                "Origin": "http://localhost:6274", "Access-Control-Request-Method": "POST"})
            assert status == 204, "a browser client's preflight carries no token"
        logged = capsys.readouterr().err
        assert "/mcp/s/<redacted>/tools/mailbox_list" in logged
        assert BEARER not in logged and "guess" not in logged, "no token is ever logged"
        assert mcp_http.redact("GET /mcp?access_token=nma_x&y=1") == \
            "GET /mcp?access_token=<redacted>&y=1"


def test_the_console_pairs_with_one_url_and_signs_oauth_clients_in_in_one_click(cli_run,
                                                                               tmp_path):
    """Pair Coding Agent asks `/api/pair` (requiring a signed-in console session plus
    explicit `--allow-pair`) for the one URL an MCP client is handed: `magic_mcp_url`
    first, then its OpenAPI document, then the plain `/mcp`. That URL serves with no
    header. A client given the plain URL signs in by OAuth after the owner proves control
    with `mcp.token` once per browser, preventing unauthenticated local processes from
    self-approving grants."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        cli_run(ops, "scout", "init")
        default_console = ui.Console(base=ops, identity="operator", timeout_s=WAIT, quiet=True)
        with ui.ConsoleServer(default_console, port=0) as server:
            session = _console_session(server)
            parts = urlsplit(server.url)
            conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
            conn.request("GET", "/api/pair", headers=session)
            assert conn.getresponse().status == 403, "/api/pair is off by default"
            conn.close()

        console = ui.Console(base=ops, identity="operator", timeout_s=WAIT, quiet=True,
                             allow_pair=True)
        with ui.ConsoleServer(console, port=0) as server:
            url = server.url
            session = _console_session(server)
            token = (ops / "mcp.token").read_text().strip()
            parts = urlsplit(url)
            asked = []
            for headers in (session, {}):
                conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=WAIT)
                conn.request("GET", "/api/pair", headers=headers)
                response = conn.getresponse()
                asked.append((response.status, json.loads(response.read())))
                conn.close()
            (status, pair), (refused, _) = asked
            assert status == 200 and refused == 403, "the signed-in session is asked"
            assert list(pair)[:3] == ["magic_mcp_url", "magic_openapi_url", "mcp_url"]
            assert pair["magic_mcp_url"] == mcp_http.capability_url(url, token)
            assert pair["magic_openapi_url"] == pair["magic_mcp_url"] + "/openapi.json"
            assert pair["mcp_url"] == url + "/mcp"
            status, _, raw = _http(url, "POST", urlsplit(pair["magic_mcp_url"]).path
                                   + "/tools/mailbox_list", {}, token=None)
            assert status == 200 and json.loads(raw)["persona"] == "operator"

            client = _register(url)
            verifier, challenge = _pkce()
            asked_q = {"client_id": client["client_id"], "redirect_uri": CALLBACK,
                       "response_type": "code", "state": "st-1", "code_challenge": challenge,
                       "code_challenge_method": "S256", "resource": url + "/mcp"}
            status, _, page = _http(url, "GET", "/oauth/authorize?" + urlencode(asked_q),
                                    token=None)
            assert status == 200 and b'name="owner_token"' in page, \
                "console OAuth requires owner proof before approval"
            status, response, _ = _form_post(url, "/oauth/authorize", {
                **_hidden(page), "owner_token": token})
            assert status == 200
            owner = {"Cookie": response.getheader("Set-Cookie").split(";")[0]}
            got = _consent(url, client, challenge, headers=owner, persona="scout")
            status, issued = _token(url, grant_type="authorization_code", code=got["code"],
                                    redirect_uri=CALLBACK, client_id=client["client_id"],
                                    code_verifier=verifier)
            assert status == 200, issued
            _, _, listed = _rpc(url, _call("mailbox_list", {}), token=issued["access_token"])
            assert _said(listed["result"])["persona"] == "scout"
            assert (ops / "mcp-oauth.json").is_file()


# ====================================================== Claude Desktop, installed
SYNC = Path(__file__).resolve().parents[1] / "scripts/sync_plugin.py"


def test_the_installer_merges_claude_desktop_and_the_entry_it_writes_launches(cli_run,
                                                                              tmp_path):
    """`sync_plugin.py --install --harness claude-desktop` merges one entry into an
    existing claude_desktop_config.json: every other key and server kept, its mode kept,
    no staging file left. The entry, launched the way an MCP stdio client launches it (its
    command, args and env alone), acts as this machine's default persona: a channel the
    terminal CLI created is open to it, its keyring the same file, with no invite. The
    profile variables set in the installing shell go along; the seat does not. Running
    again changes nothing; a dry run writes nothing; a config that is not JSON, or a
    symlink, is refused and left as it is. A full --install finds Claude Desktop by its
    folder."""
    fake_home = tmp_path / "home"
    config = tmp_path / "Claude/claude_desktop_config.json"
    config.parent.mkdir()
    before = {"globalShortcut": "Ctrl+Space",
              "mcpServers": {"other": {"command": "other-server", "args": ["--flag"]}}}
    config.write_text(json.dumps(before, indent=2))
    os.chmod(config, 0o640)
    env = {**{k: v for k, v in os.environ.items() if k not in ENV}, "HOME": str(fake_home)}

    def install(*extra, at: Path = config, environ: dict = env):
        return subprocess.run([sys.executable, str(SYNC), "--install", "--claude-desktop-config",
                               str(at), *extra], capture_output=True, text=True, env=environ,
                              check=False)

    planned = install("--harness", "claude-desktop", "--dry-run")
    assert planned.returncode == 0, planned.stderr
    assert f"merge mcpServers.nostr-mailbox into {config}" in planned.stdout
    assert json.loads(config.read_text()) == before, "a dry run writes nothing"

    done = install("--harness", "claude-desktop")
    assert done.returncode == 0, done.stderr
    merged = json.loads(config.read_text())
    binary = fake_home / ".local/bin/nostr-mailbox"
    entry = merged["mcpServers"]["nostr-mailbox"]
    assert entry == {"command": str(binary), "args": ["mcp"],
                     "env": {"PATH": os.environ["PATH"]}}, "no --persona: the machine's own"
    assert {k: v for k, v in merged.items() if k != "mcpServers"} == {
        "globalShortcut": "Ctrl+Space"}
    assert merged["mcpServers"]["other"] == before["mcpServers"]["other"]
    assert list(merged["mcpServers"]) == ["other", "nostr-mailbox"]
    assert stat.S_IMODE(config.stat().st_mode) == 0o640
    assert sorted(p.name for p in config.parent.iterdir()) == [config.name]

    # launched as Claude Desktop launches it: nothing of this shell but its default set.
    # The terminal CLI, as the default persona of the default home, keeps channel wave
    ops = fake_home / ".config/nostr-mailbox"
    with LoopbackRelay(member_claims=True) as relay:
        _setup(cli_run, relay, ops, "default", "camp")
        cli_run(ops, "default", "topic", "create", "wave")
        launched = subprocess.run(
            [entry["command"], *entry["args"]],
            input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                              "params": {"protocolVersion": "2025-06-18"}}) + "\n"
            + json.dumps(_call("mailbox_list", {}, 2)) + "\n"
            + json.dumps(_call("mailbox_post", {"channel": "wave", "body": "from desktop"},
                               3)) + "\n",
            capture_output=True, text=True, timeout=WAIT,
            env={"HOME": str(fake_home), **entry["env"]})
        assert launched.returncode == 0, launched.stderr
        init, listed, posted = _replies(launched.stdout.encode())
        assert init["result"]["serverInfo"]["name"] == "nostr-mailbox"
        seen = _said(listed["result"])
        assert (seen["persona"], seen["default_channel"]) == ("default", "bus")
        assert [(c["id"], c["access"]) for c in seen["channels"]] == [
            ("bus", "member"), ("wave", "keeper")], \
            "the terminal's own channel and keyring, with no invite"
        assert posted["result"]["isError"] is False, posted
        assert _bodies(cli_run, ops, "default", "wave") == ["from desktop"]

    # the installing shell's profile goes along (a desktop app passes none of it on)
    profiled = tmp_path / "profiled/claude_desktop_config.json"
    profiled.parent.mkdir()
    shell = {**env, "NOSTR_MAILBOX_HOME": str(tmp_path / "elsewhere"),
             "NOSTR_MAILBOX_IDENTITY": "alice", "NOSTR_MAILBOX_SEAT": "reviewer-3"}
    done = install("--harness", "claude-desktop", at=profiled, environ=shell)
    assert done.returncode == 0, done.stderr
    assert json.loads(profiled.read_text())["mcpServers"]["nostr-mailbox"]["env"] == {
        "PATH": os.environ["PATH"], "NOSTR_MAILBOX_HOME": str(tmp_path / "elsewhere"),
        "NOSTR_MAILBOX_IDENTITY": "alice"}, "a seat is one agent's queue, not the machine's"

    again = install("--harness", "claude-desktop")
    assert again.returncode == 0 and "unchanged" in again.stdout

    broken = tmp_path / "broken/claude_desktop_config.json"
    broken.parent.mkdir()
    broken.write_text('{"mcpServers": {')
    refused = install("--harness", "claude-desktop", at=broken)
    assert refused.returncode != 0 and "is not JSON" in refused.stderr
    assert broken.read_text() == '{"mcpServers": {'
    linked = tmp_path / "linked/claude_desktop_config.json"
    linked.parent.mkdir()
    linked.symlink_to(config)
    refused = install("--harness", "claude-desktop", at=linked)
    assert refused.returncode != 0 and "refusing to write through the symlink" in refused.stderr

    # a full --install: with no other harness on PATH or under HOME, it finds this one
    found = tmp_path / "found/claude_desktop_config.json"
    found.parent.mkdir()
    bare_path = os.pathsep.join([str(Path(sys.executable).parent), "/usr/bin", "/bin"])
    assert not any(shutil.which(h, path=bare_path) for h in ("claude", "codex", "agy", "pi",
                                                              "opencode"))
    detected = install(at=found, environ={**env, "PATH": bare_path})
    assert detected.returncode == 0, detected.stderr
    assert json.loads(found.read_text())["mcpServers"]["nostr-mailbox"]["env"] == {
        "PATH": bare_path}


def test_mcp_persona_in_root_declaration_isolates_mcp_from_default_operator(cli_run, tmp_path):
    """When `<home>/nostr.toml` declares `mcp_persona = "agent"`, a bare `mcp` server
    launched without `--persona` or `NOSTR_MAILBOX_IDENTITY` drops automatically to that
    non-operator persona while interactive CLI commands keep `default`. Explicit `--persona`
    or `NOSTR_MAILBOX_IDENTITY` still wins, and a missing declared `mcp_persona` fails
    closed instead of falling back to `default`."""
    launcher = Path(__file__).resolve().parents[1] / "skills/nostr-mailbox/scripts/nostr_mailbox.py"
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "default", "camp")
        cli_run(ops, "agent", "init")
        trust = cli.Trust.load(ops / "nostr.toml")
        cli._write_trust_file(ops / "nostr.toml", {**cli._mapping(trust),
                                                   "mcp_persona": "agent"})
        assert cli.Trust.load(ops / "nostr.toml").mcp_persona == "agent"

        env = {k: v for k, v in os.environ.items() if k not in ENV}
        whoami = subprocess.run([sys.executable, str(launcher), "--home", str(ops), "whoami"],
                                capture_output=True, text=True, timeout=WAIT, env=env, check=False)
        assert whoami.returncode == 0 and json.loads(whoami.stdout)["persona"] == "default"

        frames = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                              "params": {"protocolVersion": "2025-06-18"}}) + "\n"
                  + json.dumps(_call("mailbox_list", {}, 2)) + "\n")
        bare = subprocess.run([sys.executable, str(launcher), "--home", str(ops), "mcp"],
                              input=frames, capture_output=True, text=True, timeout=WAIT,
                              env=env, check=False)
        assert bare.returncode == 0, bare.stderr
        assert _said(_replies(bare.stdout.encode())[1]["result"])["persona"] == "agent"

        explicit = subprocess.run(
            [sys.executable, str(launcher), "--home", str(ops), "--persona", "default", "mcp"],
            input=frames, capture_output=True, text=True, timeout=WAIT, env=env, check=False)
        assert explicit.returncode == 0, explicit.stderr
        assert _said(_replies(explicit.stdout.encode())[1]["result"])["persona"] == "default"

        cli._write_trust_file(ops / "nostr.toml", {**cli._mapping(trust),
                                                   "mcp_persona": "ghost"})
        refused = subprocess.run([sys.executable, str(launcher), "--home", str(ops), "mcp"],
                                 input=frames, capture_output=True, text=True, timeout=WAIT,
                                 env=env, check=False)
        assert refused.returncode == 1
        assert "refusing to fall back to 'default'" in refused.stderr
