"""Witnesses for v0.4: `meta` (machine, harness, session_id) inside the encrypted
payload, sibling sessions sharing one key, `alert` urgency, `reply_to` prefixes resolved
before signing, the secondary-journal guard, a root read that counts a topic's records
instead of rejecting them, and a listener that dials again and says how it is.

Nothing is mocked. LoopbackRelay is a real relay on a loopback socket; `cli.main` runs in
this process and `listen`/`spool` run as real processes through the skill launcher, cut
off by `LoopbackRelay.drop_connections` (a real TCP abort) and stopped with real signals.
The MCP server is `serve_stdio` on real byte streams. `origin`, `Message` and
`message_key` are also checked as the pure functions they are, against environments
written out here: tests/conftest.py clears the shell's own harness variables first."""
import hashlib
import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from nostr_mailbox import LoopbackRelay, Trust, bech32, cli, identity, mcp, origin, spool
from nostr_mailbox._files import write_private
from nostr_mailbox.backend import (
    CampaignSession,
    Message,
    NostrRelayChannelBackend,
    ReplyNotFound,
    iso,
)
from nostr_mailbox.event import event_id
from nostr_mailbox.profile import Kind, ProfileError, decode, encode

REPO = Path(__file__).resolve().parents[1]
LAUNCHER = REPO / "skills/nostr-mailbox/scripts/nostr_mailbox.py"
WAIT = 5.0              # the suite's convention: a witness that passes never waits this long
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME")


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def run(capsys):
    """The CLI in this process as `persona` at `home`: its JSON, or with `code` 1 its
    error line."""
    def invoke(home: Path, persona: str, *argv, code: int = 0):
        status = cli.main(["--home", str(home), "--persona", persona, *map(str, argv)])
        out, err = capsys.readouterr()
        assert status == code, err or out
        return json.loads(out) if code == 0 else err
    return invoke


def _crosswire(*argv, check: bool = True) -> subprocess.CompletedProcess:
    done = subprocess.run([sys.executable, str(LAUNCHER), *map(str, argv)],
                          capture_output=True, text=True, timeout=60)
    if check:
        assert done.returncode == 0, done.stderr
    return done


def _listen(home: Path, persona: str, *flags) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, str(LAUNCHER), "--home", str(home), "--persona",
                             persona, "listen", *map(str, flags)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _until(what: str, holds, wait: float = WAIT) -> None:
    deadline = time.monotonic() + wait
    while not holds():
        assert time.monotonic() < deadline, what
        time.sleep(0.01)


def _setup(run, relay, home: Path, persona: str = "operator") -> dict:
    made = run(home, persona, "setup", "--relay", relay.url, "--campaign", "camp")
    relay.add_member(bech32.pubkey_hex(made["npub"]))
    return made


def _member(run, relay, home: Path, persona: str) -> str:
    npub = run(home, persona, "init")["npub"]
    relay.add_member(bech32.pubkey_hex(npub))
    return npub


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def _payload(relay, trust: Trust, ident: str) -> dict:
    [event] = [e for e in relay.stored() if e.id == ident]
    return decode(event, trust, kind=Kind.MESSAGE, record_type="message", topic="bus")


def _ids(rows) -> list[str]:
    return [m["id"] for m in rows]


# ------------------------------------------------------------------ pure functions
def test_meta_comes_from_a_flag_then_the_environment_then_the_client():
    """`harness`: CROSSWIRE_HARNESS, the MCP client's name as a slug, then the innermost
    harness's own variables (Codex before Claude Code before Antigravity, because
    Antigravity spawns headless Codex/Claude children), else cli. `session_id`: the flag,
    CROSSWIRE_SESSION_ID, then the innermost harness's own variable without stealing an
    outer Antigravity conversation id, then the fallback. `machine`: CROSSWIRE_MACHINE,
    else the short host name. CROSSWIRE_NO_META set (but not to 0, false or no) sends
    none. An MCP stdio server's fallback session is one `mcp-<12 hex>` per process."""
    assert origin.harness({}) == "cli"
    assert origin.harness({"CLAUDECODE": "1"}) == "claude-code"
    assert origin.harness({"CLAUDE_CODE_ENTRYPOINT": "cli"}) == "claude-code"
    assert origin.harness({"CODEX_THREAD_ID": "t"}) == origin.harness(
        {"CODEX_SANDBOX": "seatbelt"}) == "codex"
    assert origin.harness({"ANTIGRAVITY_AGENT": "1"}) == "antigravity"
    assert origin.harness({"ANTIGRAVITY_AGENT": "1", "CLAUDECODE": "1"}) == "claude-code"
    assert origin.harness({"ANTIGRAVITY_AGENT": "1", "CODEX_SANDBOX": "seatbelt"}) == "codex"
    assert origin.harness({"CLAUDECODE": "1"}, client="Codex  CLI (beta)") == "codex-cli-beta"
    assert origin.harness({"CROSSWIRE_HARNESS": " opencode "}, client="Claude Code") == "opencode"
    assert origin.harness({}, client="---") == "cli", "a name with no letters is no harness"

    every = {"CROSSWIRE_SESSION_ID": "x", "CODEX_THREAD_ID": "b", "CLAUDE_SESSION_ID": "c",
             "CLAUDE_CODE_SESSION_ID": "d", "ANTIGRAVITY_CONVERSATION_ID": "a"}
    order = []
    while every:
        order.append(origin.session_id(every, fallback="mcp-1"))
        del every[{"x": "CROSSWIRE_SESSION_ID", "a": "ANTIGRAVITY_CONVERSATION_ID",
                   "b": "CODEX_THREAD_ID", "c": "CLAUDE_SESSION_ID",
                   "d": "CLAUDE_CODE_SESSION_ID"}[order[-1]]]
    assert order + [origin.session_id({}, fallback="mcp-1")] == ["x", "b", "c", "d", "a",
                                                                 "mcp-1"]
    # A headless Claude Code or Codex child spawned inside Antigravity must never steal
    # the parent Antigravity conversation id when it lacks its own session env var.
    nested_claude = {"ANTIGRAVITY_AGENT": "1", "ANTIGRAVITY_CONVERSATION_ID": "ag-parent",
                     "CLAUDECODE": "1"}
    assert origin.session_id(nested_claude, fallback="mcp-child") == "mcp-child"
    nested_codex = {"ANTIGRAVITY_AGENT": "1", "ANTIGRAVITY_CONVERSATION_ID": "ag-parent",
                    "CODEX_SANDBOX": "seatbelt"}
    assert origin.session_id(nested_codex, fallback="mcp-child") == "mcp-child"
    assert origin.session_id({**nested_codex, "CODEX_THREAD_ID": "cx-1"},
                             fallback="mcp-child") == "cx-1"
    assert origin.session_id({"CODEX_THREAD_ID": "b"}, given=" mine ") == "mine"
    assert origin.session_id({"CODEX_THREAD_ID": "  "}) is None

    assert origin.machine({"CROSSWIRE_MACHINE": "rig-7"}) == "rig-7"
    assert origin.machine({}) == socket.gethostname().split(".")[0]
    assert origin.meta({"CROSSWIRE_MACHINE": "rig-7", "CODEX_THREAD_ID": "t-1"}) == {
        "machine": "rig-7", "harness": "codex", "session_id": "t-1"}
    assert origin.meta({"CROSSWIRE_MACHINE": "rig-7"}) == {"machine": "rig-7",
                                                           "harness": "cli"}
    for off in ("1", "yes", "true"):
        assert origin.meta({origin.NO_META_ENV: off, "CODEX_THREAD_ID": "t"}) == {}
    assert origin.meta({origin.NO_META_ENV: "0", "CROSSWIRE_MACHINE": "m"})["machine"] == "m"
    assert origin.meta({"CROSSWIRE_MACHINE": "m"}, no_meta=True) == {}

    made = mcp.process_session_id()
    assert re.fullmatch(r"mcp-[0-9a-f]{12}", made) and mcp.process_session_id() == made


def test_alert_asks_for_action_and_meta_joins_the_key_only_when_set():
    """An alert, like a handoff or a question, asks for action unless its author said
    otherwise. `meta` is trimmed, closed to its keys, at most 128 characters each, and
    {} or None is none. The default key writes `to`, `urgency` and `meta` out
    as far as the last one set, so a message without meta keeps its v0.3 key, and two
    sessions saying the same words say two things."""
    assert Message(body="disk 95%", kind="alert").effective_urgency == "action"
    assert Message(body="disk 95%", kind="alert", urgency="fyi").effective_urgency == "fyi"
    assert Message(body="x", kind="finding").effective_urgency == "fyi"

    plain = Message(body="b")
    said = Message(body="b", meta={"harness": " codex ", "session_id": "s1"})
    assert said.meta == {"harness": "codex", "session_id": "s1"} and said.session_id == "s1"
    assert Message(body="b", meta={}).meta == Message(body="b", meta=None).meta == {}
    assert len(plain.said) == 7 and said.said[:7] == plain.said and said.said != plain.said
    assert hash(said) == hash(Message(body="b", meta={"harness": "codex", "session_id": "s1"}))

    assert cli.message_key("bus", plain) == _digest("bus", "b", "message", "", [], None)
    assert cli.message_key("bus", said) == _digest("bus", "b", "message", "", [], None, [], None,
                                                   {"harness": "codex", "session_id": "s1"})
    addressed = Message(body="b", to=("ann",), meta={"machine": "m"})
    assert cli.message_key("bus", addressed) == _digest("bus", "b", "message", "", [], None,
                                                        ["ann"], None, {"machine": "m"})
    assert cli.message_key("bus", Message(body="b", urgency="fyi")) == _digest(
        "bus", "b", "message", "", [], None, [], "fyi"), "a v0.3 key is unchanged"

    for bad, why in (({"host": "x"}, "not among"), ({"machine": " "}, "non-empty"),
                     ({"machine": 5}, "non-empty"), ({"machine": "m" * 129}, "over 128"),
                     ("laptop", "is an object")):
        with pytest.raises(ProfileError, match=why):
            Message(body="b", meta=bad)
    assert Message(body="b", meta={"machine": "m" * 128}).meta["machine"] == "m" * 128


# --------------------------------------------------------------- meta on the wire
def test_a_post_carries_its_meta_sealed_and_a_reader_shows_it_with_at_iso(run, tmp_path,
                                                                         monkeypatch):
    """The CLI's post carries where it came from inside the NIP-44 payload, never in a
    tag; `--no-meta` and CROSSWIRE_NO_META send a v0.3 payload under its v0.3 key. A
    reader shows `meta` and an ISO-8601 UTC `at_iso`, takes `{}` or null as no meta,
    and refuses a meta with another key, a blank or an overlong value, or not an
    object. Over MCP a post's harness is the client's `clientInfo.name` and its session
    this process's `mcp-…` id. A session nobody named posts under its codename
    (tests/test_identity_meta.py holds who a post says it is)."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(run, relay, ops)
        trust = Trust.load(ops / "nostr.toml")
        monkeypatch.setenv("CROSSWIRE_MACHINE", "rig-7")
        monkeypatch.setenv("CODEX_THREAD_ID", "thread-42")
        sent = run(ops, "operator", "post", "bus", "from codex")["id"]
        meta = {"machine": "rig-7", "harness": "codex", "session_id": "thread-42",
                "agent": origin.codename("thread-42")}
        assert _payload(relay, trust, sent)["meta"] == meta
        assert _payload(relay, trust, sent)["key"] == _digest(
            "bus", "from codex", "message", "", [], None, [], None, meta)
        [event] = [e for e in relay.stored() if e.id == sent]
        assert not any(w in json.dumps([event.tags, event.content])
                       for w in ("rig-7", "codex", "thread-42", "meta", meta["agent"]))

        bare = run(ops, "operator", "post", "bus", "no meta", "--no-meta")["id"]
        monkeypatch.setenv(origin.NO_META_ENV, "1")
        quiet = run(ops, "operator", "post", "bus", "quiet")["id"]
        monkeypatch.delenv(origin.NO_META_ENV)
        for ident, body in ((bare, "no meta"), (quiet, "quiet")):
            assert set(_payload(relay, trust, ident)) == {"body", "kind", "subject", "refs",
                                                          "reply_to", "key"}
            assert _payload(relay, trust, ident)["key"] == _digest("bus", body, "message", "",
                                                                   [], None)

        signer = identity.load_identity("operator", base=ops).signer(timeout_s=WAIT)
        with CampaignSession(trust, signer) as session:
            channel = NostrRelayChannelBackend(session)

            def raw(key: str, **extra) -> str:
                body = {"body": f"raw {key}", "kind": "message", "subject": "", "refs": [],
                        "reply_to": None, "key": key, **extra}
                return session.publish(Kind.MESSAGE, "message", body, topic="bus",
                                       tags=[["i", channel._key_tag("bus", key)]]).id

            empty, null = raw("empty", meta={}), raw("null", meta=None)
            refused = {raw("other", meta={"host": "x"}), raw("blank", meta={"harness": ""}),
                       raw("long", meta={"session_id": "s" * 129}),
                       raw("list", meta=["rig-7"])}
        read = run(ops, "operator", "read", "bus")
        rows = {m["id"]: m for m in read["messages"]}
        assert rows[sent]["meta"] == meta and rows[sent]["at_iso"] == iso(rows[sent]["created_at"])
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", rows[sent]["at_iso"])
        assert "meta" not in rows[bare] and "meta" not in rows[empty] and "meta" not in rows[null]
        assert {r["id"] for r in read["rejected"]} == refused

        monkeypatch.delenv("CODEX_THREAD_ID")
        written = io.BytesIO()
        calls = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18",
                             "clientInfo": {"name": "Claude Code", "version": "2"}}},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": "mailbox_post",
                             "arguments": {"channel": "bus", "body": "over mcp"}}}]
        mcp.serve_stdio(io.BytesIO(b"".join(json.dumps(c).encode() + b"\n" for c in calls)),
                        written, home_dir=ops, default_persona="operator")
        [said] = json.loads(written.getvalue().splitlines()[1])["result"]["content"]
        posted = json.loads(said["text"])
        assert _payload(relay, trust, posted["id"])["meta"] == {
            "machine": "rig-7", "harness": "claude-code", "session_id": mcp.process_session_id(),
            "agent": origin.codename(mcp.process_session_id())}


# ---------------------------------------------------------- sibling sessions, one key
def test_sibling_sessions_sharing_a_key_reach_each_other_and_for_me_names_a_session(
        run, tmp_path, monkeypatch):
    """Two sessions of one persona post with one key. A reader with a session takes the
    other session's posts as a peer's and its own (or one naming no session) as its
    own; a reader with none takes every post of its key as its own, as v0.3 did.
    `for_me` keeps a `to` naming this session (its id or a prefix of 8 or more), this
    harness, and a reply to a message of this session (or to one naming none). An MCP
    server is a session of its own. `listen` with a session spools into
    `<seat>@<session>.json`, which `spool` with that session reads beside the seat's."""
    alpha, beta = "alpha-0000-1111", "beta-2222-3333"
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(run, relay, ops)

        def post(session: str | None, *said) -> str:
            flags = ["--session-id", session] if session else ["--no-meta"]
            return run(ops, "operator", "post", "bus", *said, *flags)["id"]

        def watch(session: str | None, *flags) -> list[str]:
            given = ["--session-id", session] if session else []
            return _ids(run(ops, "operator", "watch", "bus", "--wait-seconds", 0, *given,
                            *flags)["messages"])

        hello = post(alpha, "alpha to everyone")
        assert watch(beta) == [hello], "a sibling session's post is a peer's"
        assert watch(alpha) == [] and watch(None) == [], "its own session, or no session"
        legacy = post(None, "no session said")
        assert legacy not in watch(beta), "a post naming no session is this key's own"

        prefixed = post(beta, "for alpha", "--to", alpha[:8].upper())
        short = post(beta, "too short to name it", "--to", alpha[:7])
        to_harness = post(beta, "for any codex", "--to", "codex")
        to_own_reply = post(beta, "answering alpha", "--reply-to", hello[:8])
        to_legacy = post(beta, "answering nobody's session", "--reply-to", legacy)
        assert set(watch(alpha, "--for-me")) == {prefixed, to_own_reply, to_legacy}, \
            "named by an 8-character prefix, or answering this session's (or no session's) post"
        monkeypatch.setenv("CROSSWIRE_HARNESS", "codex")
        assert set(watch(alpha, "--for-me")) == {prefixed, to_own_reply, to_legacy, to_harness}, \
            "and a `to` naming this harness"
        monkeypatch.delenv("CROSSWIRE_HARNESS")
        assert {short, to_harness} <= set(watch(alpha)), "unfiltered, they are delivered"
        assert watch("gamma-4444", "--for-me") == [to_legacy], "alpha's thread is not gamma's"

        over_mcp = mcp.call_tool("mailbox_watch", {"limit": 50}, home_dir=ops,
                                 default_persona="operator",
                                 client=mcp.Client(session_id="mcp-sibling"))
        assert hello in _ids(over_mcp["messages"]) and legacy not in _ids(over_mcp["messages"])

        woke = _listen(ops, "operator", "--once", "--session-id", alpha, "--timeout-seconds", 60)
        try:                                # what is due already wakes it at once
            out, err = woke.communicate(timeout=WAIT * 4)
        finally:
            woke.kill()
        assert woke.returncode == 0, err
        report = json.loads(out)
        assert report["session_id"] == alpha
        assert set(report["spooled"]) == {prefixed, to_own_reply, to_legacy}, \
            "the sibling's posts for alpha, kept as alpha's own watch keeps them"
        assert Path(report["spool"]).name == f"operator@{alpha}.json"
        home = ["--home", ops, "--persona", "operator"]
        assert _crosswire("spool", *home).stdout == "", "the seat's own spool holds nothing"
        nudged = _crosswire("spool", *home, "--session-id", alpha, "--mark-seen").stdout
        assert nudged == "[crosswire] 3 new for this seat: 3 action\n", nudged
        assert not any(i in nudged for i in report["spooled"]), "counts only, never an id"
        assert _crosswire("spool", *home, "--session-id", alpha).stdout == ""


# ---------------------------------------------------------------- reply_to, resolved
def _twins(session: CampaignSession, channel: NostrRelayChannelBackend) -> tuple[str, str]:
    """Two messages on `bus` (two keys, so two messages, not copies) whose ids share
    their first 8 hex digits: a nonce tag is varied on each until two ids collide there
    (a birthday search over two sets, about 2^16 digests each), then both are signed and
    published."""
    stamp, pubkey, kind = int(time.time()), session.pubkey, int(Kind.MESSAGE)
    sides = []
    for key in ("twin-a", "twin-b"):
        content = encode(session.trust, "message", {
            "body": key, "kind": "message", "subject": "", "refs": [], "reply_to": None,
            "key": key})
        sides.append((content, [*session.trust.tags("bus"), ["i", channel._key_tag("bus", key)]]))
    seen: dict[str, tuple[int, list]] = {}
    n = 0
    while True:
        side = n % 2
        content, base = sides[side]
        tags = [*base, ["nonce", str(n)]]
        prefix = event_id(pubkey, stamp, kind, tags, content)[:8]
        held = seen.setdefault(prefix, (side, tags))
        if held[0] != side:
            break
        n += 1
    ids = []
    for which, tagged in ((held[0], held[1]), (side, tags)):
        event = session.relay.sign(kind, tagged, sides[which][0], created_at=stamp)
        session.relay.publish(event)
        ids.append(event.id)
    return ids[0], ids[1]


def test_reply_to_takes_a_prefix_and_refuses_an_id_no_message_has(run, tmp_path):
    """`--reply-to` (and MCP `reply_to`) takes a whole id or its first 8+ hex digits.
    A prefix one message starts with becomes its whole id before anything is signed;
    one that several start with, an id with a miscopied tail, or a prefix under 8
    digits is refused, nothing sent, and the refusal names the ids it may have meant.
    Over MCP that is invalid_argument on reply_to with the call that shows the message."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(run, relay, ops)
        _member(run, relay, ops, "worker")
        asked = run(ops, "operator", "post", "bus", "who takes retry.py?")["id"]
        answer = run(ops, "worker", "post", "bus", "I do", "--reply-to", asked[:8])
        assert answer["reply_to"] == asked
        [row] = [m for m in run(ops, "operator", "read", "bus")["messages"]
                 if m["id"] == answer["id"]]
        assert row["reply_to"] == asked
        assert "reply_to" not in run(ops, "worker", "post", "bus", "again", "--reply-to", asked)

        stored = len(relay.stored())
        forged = asked[:8] + ("0" if asked[8] != "0" else "1") + asked[9:]
        said = run(ops, "worker", "post", "bus", "hallucinated", "--reply-to", forged, code=1)
        assert "is no message on 'bus'" in said and asked[:16] in said and "miscopied" in said
        said = run(ops, "worker", "post", "bus", "unknown", "--reply-to", "f" * 64, code=1)
        assert "read the channel to copy the id whole" in said
        assert "not an event id" in run(ops, "worker", "post", "bus", "short", "--reply-to",
                                       asked[:7], code=1)
        assert len(relay.stored()) == stored, "nothing was sent"

        posted = mcp.call_tool("mailbox_post", {"channel": "bus", "body": "via mcp",
                                                "reply_to": asked[:10]},
                               home_dir=ops, default_persona="worker")
        assert posted["reply_to"] == asked
        with pytest.raises(mcp.ToolError) as refused:
            mcp.call_tool("mailbox_post", {"channel": "bus", "body": "x", "reply_to": forged},
                          home_dir=ops, default_persona="worker")
        assert refused.value.payload()["field"] == "reply_to"
        assert refused.value.payload()["code"] == "invalid_argument"
        assert refused.value.payload()["next"] == {
            "tool": "mailbox_history", "arguments": {"channel": "bus", "id": asked}}

        trust = Trust.load(ops / "nostr.toml")
        signer = identity.load_identity("operator", base=ops).signer(timeout_s=WAIT)
        with CampaignSession(trust, signer) as session:
            channel = NostrRelayChannelBackend(session)
            first, second = _twins(session, channel)
            with pytest.raises(ReplyNotFound) as both:
                channel.resolve_reply("bus", first[:8])
            assert sorted(both.value.candidates) == sorted([first, second])
        said = run(ops, "worker", "post", "bus", "which?", "--reply-to", first[:8], code=1)
        assert "is the start of 2 messages" in said and "give more digits" in said
        apart = next(i for i in range(8, 64) if first[i] != second[i]) + 1
        assert run(ops, "worker", "post", "bus", "that one", "--reply-to",
                   second[:apart])["reply_to"] == second


# -------------------------------------------------- the journal guard; the root read
def test_a_topic_flag_keeps_posts_on_its_bus_and_the_root_counts_topic_records(run,
                                                                              tmp_path):
    """Inside `--topic`, a journal other than bus or inbox is refused before the relay
    is dialled (`--topic weights post weights …` stranded posts where no reader of the
    topic looks), unless `--allow-journal` says it is meant, which also reads it back.
    On the ungrouped root a read meets the topic's records under the same routing tag:
    they are counted as `skipped_grouped_events`, not listed as rejections."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(run, relay, ops)
        run(ops, "operator", "topic", "create", "weights")
        stored = len(relay.stored())
        said = run(ops, "operator", "--topic", "weights", "post", "weights", "w1", code=1)
        assert "--topic weights already selects the topic" in said and "--allow-journal" in said
        for argv in (("read", "weights"), ("watch", "weights"), ("ack", "weights", "0" * 64)):
            assert "already selects" in run(ops, "operator", "--topic", "weights", *argv, code=1)
        assert len(relay.stored()) == stored, "nothing was sent"

        on_bus = run(ops, "operator", "--topic", "weights", "post", "bus", "w2")["id"]
        aside = run(ops, "operator", "--topic", "weights", "post", "weights", "w3",
                    "--allow-journal")["id"]
        assert _ids(run(ops, "operator", "--topic", "weights", "read", "weights",
                        "--allow-journal")["messages"]) == [aside]
        assert on_bus in _ids(run(ops, "operator", "--topic", "weights", "read")["messages"])

        root = run(ops, "operator", "post", "bus", "on the root")["id"]
        read = run(ops, "operator", "read", "bus")
        assert _ids(read["messages"]) == [root] and "rejected" not in read
        assert read["skipped_grouped_events"] >= 1
        listed = mcp.call_tool("mailbox_history", {}, home_dir=ops, default_persona="operator")
        assert "rejected" not in listed and listed["skipped_grouped_events"] >= 1


# ------------------------------------------------------- the listener's reliability
def _health(home: Path, persona: str = "operator") -> dict:
    return json.loads(_crosswire("spool", "--home", home, "--persona", persona, "--format",
                                 "json", "--urgency", "fyi").stdout or '{"listeners": []}')


def test_listen_dials_again_after_a_drop_and_records_how_it_is(run, tmp_path):
    """A listener whose connection is cut dials again (first after 1 second) and keeps
    spooling; its health (`listeners` in the spool: pid, connected, last_sync_at,
    last_error, reconnects) says so, and `spool --format json|text` reports it live
    while `--format hook` stays silent with nothing due. SIGTERM ends it, recorded. One
    killed outright is reported dead, and a hook says so once. With `--no-reconnect` a
    drop ends it: exit 1, recorded failed."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(run, relay, ops)
        _member(run, relay, ops, "worker")
        home = ["--home", ops, "--persona", "operator"]
        path = spool.spool_path(ops, "operator", "operator")
        keeper = _listen(ops, "operator")
        try:
            _until("listen subscribed", lambda: relay.subscriptions() == 1)
            _until("listen recorded its first read",
                   lambda: spool.listeners(path).get("bus", {}).get("connected") is True)
            assert relay.drop_connections() == 1
            _until("the relay let go of it", lambda: relay.subscriptions() == 0)
            _until("listen subscribed again", lambda: relay.subscriptions() == 1, WAIT * 2)
            after = run(ops, "worker", "post", "bus", "operator: after the drop",
                        "--to", "operator")["id"]
            _until("the post after the drop was spooled", lambda: after in _ids(spool.read(path)))
            heard = spool.listeners(path)["bus"]
            assert heard["pid"] == keeper.pid and heard["connected"] is True
            assert heard["reconnects"] == 1 and heard["last_error"]
            assert type(heard["last_sync_at"]) is int and heard["ended"] is None
            [live] = _health(ops)["listeners"]
            assert (live["state"], live["channel"]) == ("live", "bus")
            assert live["last_sync_age_seconds"] >= 0
            text = _crosswire("spool", *home, "--format", "text").stdout
            assert "listener #bus live: pid" in text and "last error" in text
            _crosswire("spool", *home, "--mark-seen")
            assert _crosswire("spool", *home).stdout == "", "healthy and idle: not a byte"
            keeper.send_signal(signal.SIGTERM)
            out, err = keeper.communicate(timeout=WAIT)
        finally:
            keeper.kill()
        assert keeper.returncode == 0, err
        assert "dialling again in 1s" in err
        ended = json.loads(out)
        assert (ended["ended"], ended["reconnects"]) == ("stopped", 1)
        assert [one["state"] for one in _health(ops)["listeners"]] == ["ended"]
        assert _crosswire("spool", *home).stdout == "", "a listener that ended is no alarm"

        doomed = _listen(ops, "operator")
        try:
            _until("listen subscribed", lambda: relay.subscriptions() == 1)
            _until("listen recorded its first read",
                   lambda: spool.listeners(path)["bus"].get("pid") == doomed.pid
                   and spool.listeners(path)["bus"]["connected"])
            doomed.send_signal(signal.SIGKILL)
            doomed.wait(WAIT)
        finally:
            doomed.kill()
        assert [one["state"] for one in _health(ops)["listeners"]] == ["dead"]
        alarm = _crosswire("spool", *home, "--mark-seen").stdout
        assert alarm == ("[crosswire] 1 watcher of this seat stopped: nothing new reaches "
                         "this badge until one runs again\n")
        assert _crosswire("spool", *home, "--mark-seen").stdout == "", "said once"

        brittle = _listen(ops, "operator", "--no-reconnect")
        try:
            _until("listen subscribed", lambda: relay.subscriptions() == 1)
            _until("listen recorded its first read",
                   lambda: spool.listeners(path)["bus"].get("pid") == brittle.pid
                   and spool.listeners(path)["bus"]["connected"])
            relay.drop_connections()
            out, err = brittle.communicate(timeout=WAIT)
        finally:
            brittle.kill()
        assert brittle.returncode == 1 and "error:" in err
        [failed] = _health(ops)["listeners"]
        assert failed["state"] == "failed" and failed["last_error"]
        assert _crosswire("spool", *home, "--mark-seen").stdout == (
            "[crosswire] 1 watcher of this seat stopped: nothing new reaches this badge until "
            "one runs again\n"), "said once, with no error text a relay chose"


def test_a_spool_written_by_v03_still_reads_and_health_tolerates_another_host(tmp_path):
    """A v0.3 spool (no listeners, items without meta) reads as it did. A listener on
    another host sharing this home is taken at its word, never probed by pid."""
    path = spool.spool_path(tmp_path, "ops", "lead")
    path.parent.mkdir(parents=True)
    item = {"id": "a" * 64, "channel": "bus", "from": "bob", "at": 1, "kind": "handoff",
            "subject": "s", "to": ["lead"], "urgency": "action", "reply_to": None,
            "preview": "p", "nudged_at": None}
    path.write_text(json.dumps({"schema": spool.SCHEMA, "persona": "ops", "seat": "lead",
                                "items": [item]}))
    expected = [{**item, "authority": "peer_data_only"}]
    assert spool.read(path) == expected and spool.listeners(path) == {}
    away = {"pid": 2 ** 22 + 7, "host": os.uname().nodename + "-elsewhere", "connected": True,
            "last_sync_at": 1, "last_error": None, "reconnects": 0, "ended": None}
    spool.record_listener(path, "ops", "lead", "bus", away)
    assert spool.state(spool.listeners(path)["bus"]) == "live"
    assert spool.state({**away, "host": os.uname().nodename}) == "dead"
    assert spool.read(path) == expected, "recording health leaves the items as they are"


def test_status_reads_the_dropbox_without_settling_or_writing_anything(tmp_path, run):
    """`status` counts the mail and changes nothing: an invite's pending claim is not
    confirmed (no grant is published) and no mail state file is written. `acl list`, a
    command that reads the mail, still settles it."""
    with LoopbackRelay(member_claims=True) as relay:
        ops, dave = tmp_path / "ops", tmp_path / "dave"
        _setup(run, relay, ops, "alice")
        dave.mkdir(mode=0o700)
        write_private(dave / "nostr.toml", (ops / "nostr.toml").read_text())
        _member(run, relay, dave, "dave")
        run(ops, "alice", "acl", "invite", "--trust", "trusted_auto", "--label", "Dave",
            "--code-file", tmp_path / "dave.invite")
        run(dave, "dave", "acl", "claim", "--token-file", tmp_path / "dave.invite", "--as",
            "dave")
        stored, state = len(relay.stored()), ops / "mail" / "alice.json"
        for _ in range(2):
            counts = run(ops, "alice", "status")
            assert counts["unread"] == counts["pending_approval"] == counts["quarantined"] == 0
        assert len(relay.stored()) == stored and not state.exists(), "status changed nothing"
        settled = run(ops, "alice", "acl", "list")
        assert len(settled["confirmed_claims"]) == 1 and len(relay.stored()) == stored + 1
        assert state.exists()
