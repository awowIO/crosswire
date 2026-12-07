"""Witnesses for the watcher inside `crosswire mcp`: the server a harness already starts
and stops with each session keeps this seat's spool current (so the plugin's hooks speak
with no `crosswire listen` daemon), carries a `pending_for_me` digest on its results for
harnesses that run no hooks, and serves a for_me `mailbox_watch` from what it holds.

Nothing is mocked. LoopbackRelay is a real relay on a loopback socket. The MCP server is
`serve_stdio` on real OS pipes, on a thread of this process, or the real `crosswire mcp`
process stopped with real signals; `--http` is `McpServer` on a loopback port. The hook's
`crosswire spool` and `crosswire listen` run as real processes through the skill
launcher, as a harness runs them. Peers post through `mcp.call_tool` or the CLI, on the
same relay. Two writers sharing one spool are also driven through `spool.reconcile`, the
writer both use, from real `Message` values."""
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from nostr_mailbox import LoopbackRelay, bech32, cli, mcp, mcp_http, origin, spool, watcher
from nostr_mailbox.backend import Message

REPO = Path(__file__).resolve().parents[1]
SKILL = REPO / "skills/nostr-mailbox"
LAUNCHER = SKILL / "scripts/nostr_mailbox.py"
WAIT = 5.0              # the suite's convention: a witness that passes never waits this long
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME",
       watcher.NO_WATCHER_ENV)
WATCHING = "crosswire-watch-"


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def run(capsys):
    """The CLI in this process as `persona` at `home`: its JSON."""
    def invoke(home: Path, persona: str, *argv):
        status = cli.main(["--home", str(home), "--persona", persona, *map(str, argv)])
        out, err = capsys.readouterr()
        assert status == 0, err or out
        return json.loads(out)
    return invoke


def _until(what: str, holds) -> None:
    deadline = time.monotonic() + WAIT
    while not holds():
        assert time.monotonic() < deadline, what
        time.sleep(0.01)


def _environment() -> dict:
    return {k: v for k, v in os.environ.items() if k not in ENV}


def _crosswire(*argv) -> subprocess.CompletedProcess:
    done = subprocess.run([sys.executable, str(LAUNCHER), *map(str, argv)], capture_output=True,
                          text=True, env=_environment(), timeout=60)
    assert done.returncode == 0, done.stderr
    return done


def _hook(home: Path, *flags) -> str:
    """What the plugin's Stop hook runs, as a process: `crosswire spool --format hook`."""
    return _crosswire("spool", "--home", home, "--persona", "operator", "--format", "hook",
                      *flags).stdout


def _camp(run, relay, ops: Path) -> None:
    """One machine: the operator's org (its `bus`) and the worker, a member."""
    made = run(ops, "operator", "setup", "--relay", relay.url, "--campaign", "camp")
    relay.add_member(bech32.pubkey_hex(made["npub"]))
    relay.add_member(bech32.pubkey_hex(run(ops, "worker", "init")["npub"]))


def _post(home: Path, persona: str, client: mcp.Client | None = None, **said) -> str:
    """A post through the tool itself, in this process, with no watcher."""
    return mcp.call_tool("mailbox_post", {"channel": "bus", **said}, home_dir=home,
                         default_persona=persona, client=client)["id"]


def _watching(path: Path, *channels: str) -> bool:
    """Whether the server's watcher has read each channel: its health in the spool."""
    found = {entry["channel"]: entry for entry in spool.listeners(path).values()
             if entry.get("by") == "mcp" and entry.get("connected")}
    return set(channels) <= set(found)


def _spooled(path: Path) -> set[str]:
    return {one["id"] for one in spool.read(path)}


def _lanes() -> list[str]:
    return sorted(t.name for t in threading.enumerate() if t.name.startswith(WATCHING))


class _Server:
    """`serve_stdio` on a thread of this process, over real pipes, as a harness runs
    `crosswire mcp`: requests go as JSON lines, replies are read back by id. `close`
    ends its stdin and returns what serve_stdio returned."""

    def __init__(self, home: Path, persona: str = "operator", **server):
        (into, self._to), (self._from, out) = os.pipe(), os.pipe()
        self._to = os.fdopen(self._to, "wb", buffering=0)
        stdin, stdout = os.fdopen(into, "rb"), os.fdopen(out, "wb")
        self.status: int | None = None
        self._replies: queue.Queue = queue.Queue()
        self._held: dict = {}
        self._ids = iter(range(1, 10_000))

        def serve() -> None:
            try:
                self.status = mcp.serve_stdio(stdin, stdout, home_dir=home,
                                              default_persona=persona, **server)
            finally:
                stdin.close()
                stdout.close()              # the reader's end of input

        def read() -> None:
            with os.fdopen(self._from, "rb") as replies:
                for line in replies:
                    self._replies.put(json.loads(line))

        self._serving = threading.Thread(target=serve, daemon=True)
        self._reading = threading.Thread(target=read, daemon=True)
        self._serving.start()
        self._reading.start()

    def send(self, message: dict) -> None:
        self._to.write(json.dumps(message).encode() + b"\n")

    def request(self, name: str, arguments: dict) -> int:
        req_id = next(self._ids)
        self.send({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments}})
        return req_id

    def reply(self, req_id: int, wait: float = WAIT) -> dict:
        deadline = time.monotonic() + wait
        while req_id not in self._held:
            self._held.update({one["id"]: one for one in [self._replies.get(
                timeout=max(0.0, deadline - time.monotonic()))]})
        return self._held.pop(req_id)

    def result(self, req_id: int) -> dict:
        result = self.reply(req_id)["result"]
        said = json.loads(result["content"][0]["text"])      # the default results: text
        assert result["isError"] is False, said
        return said

    def call(self, name: str, **arguments) -> dict:
        return self.result(self.request(name, arguments))

    def close(self) -> int | None:
        self._to.close()
        self._serving.join(WAIT)
        assert not self._serving.is_alive(), "serve_stdio did not return at the end of input"
        return self.status


@pytest.fixture
def served():
    """Start `_Server`s; any a witness left open is closed after it."""
    servers: list[_Server] = []

    def start(home: Path, **server) -> _Server:
        servers.append(_Server(home, **server))
        return servers[-1]
    yield start
    for one in servers:
        if one._serving.is_alive():
            one.close()


def test_the_stdio_server_watches_its_channels_into_the_spool_a_hook_reads(
        run, served, tmp_path, monkeypatch):
    """`serve_stdio` starts a watcher by itself: one thread per channel the persona can
    read here (its bus and a topic it keeps). A peer's message for this seat, and a
    sibling session's (same key, another session id) for this session, land in the
    spool the session's hook reads, `<seat>@<session>.json` when the environment names
    the session, so `crosswire spool --format hook --mark-seen` surfaces them once, with
    no `crosswire listen` running. The server's own post is never news to it. At the end
    of input every watcher thread is joined and its health entry removed."""
    alpha = "alpha-session-0001"
    monkeypatch.setenv(origin.SESSION_ENV, alpha)
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _camp(run, relay, ops)
        run(ops, "operator", "topic", "create", "wave")
        path = spool.spool_path(ops, "operator", "operator", alpha)
        assert path.name == f"operator@{alpha}.json"

        server = served(ops)
        _until("the watcher read bus and wave", lambda: _watching(path, "bus", "wave"))
        assert _lanes() == [f"{WATCHING}bus", f"{WATCHING}wave"]

        own = server.call("mailbox_post", channel="bus", body="main is red",
                          urgency="blocker")["id"]
        peer = _post(ops, "worker", body="take retry.py", kind="handoff", subject="retry.py",
                     to=["operator"])
        sibling = run(ops, "operator", "--topic", "wave", "post", "bus", "alpha: rebase wave",
                      "--to", alpha, "--session-id", "beta-session-0002")["id"]
        chatter = _post(ops, "worker", body="lunch at noon")
        _until("both were spooled", lambda: {peer, sibling} <= _spooled(path))
        held = {one["id"]: one for one in spool.read(path)}
        assert own not in held and chatter not in held, "its own post, and chatter, are not news"
        assert (held[peer]["channel"], held[sibling]["channel"]) == ("bus", "wave")
        assert held[sibling]["meta"]["session_id"] == "beta-session-0002"

        nudged = _hook(ops, "--mark-seen")
        assert nudged == "[crosswire] 2 new for this seat: 2 action\n", nudged
        for chosen_by_a_peer in (peer, sibling, "retry.py", "rebase", "worker", "wave", "bus"):
            assert chosen_by_a_peer not in nudged
        assert _hook(ops, "--mark-seen") == "", "surfaced once, then silent"

        assert server.close() == 0
        assert _lanes() == [], "every watcher thread was joined"
        assert spool.listeners(path) == {}, "a clean stop leaves no health entry behind"
        assert {peer, sibling} <= _spooled(path), "what is unsettled stays spooled"


def test_with_no_session_in_the_environment_the_seats_own_spool_is_written(
        run, served, tmp_path):
    """With no session id in the environment (as under Claude Code), the server is the
    session `mcp-<12 hex>`, which a hook's `crosswire spool` cannot know: its watcher
    writes the seat's own `<seat>.json`, which the hook reads, and still takes a sibling
    session's post addressed to `mcp-…` as news and its own posts as not. A `crosswire
    listen --once` writing the same file wakes on a new message whichever writer spooled
    it first, and prints its header."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _camp(run, relay, ops)
        me = mcp.process_session_id()
        assert origin.session_id() is None and me.startswith("mcp-") and len(me) == 16
        path = spool.spool_path(ops, "operator", "operator")
        assert path.name == "operator.json"

        server = served(ops)
        _until("the watcher read bus", lambda: _watching(path, "bus"))
        own = server.call("mailbox_post", channel="bus", body="for whoever", urgency="blocker",
                          to=["operator"])["id"]
        sibling = _post(ops, "operator", client=mcp.Client(session_id="mcp-0000sibling0"),
                        body="you take the flaky test", to=[me])
        _until("the sibling's post was spooled", lambda: sibling in _spooled(path))
        assert own not in _spooled(path)
        assert not list(path.parent.glob("operator@*.json")), "no session file nobody reads"
        line = _hook(ops)
        assert line == "[crosswire] 1 new for this seat: 1 action\n"
        assert sibling not in line and "you take the flaky test" not in line

        listening = relay.subscriptions()
        woke = subprocess.Popen([sys.executable, str(LAUNCHER), "--home", str(ops), "--persona",
                                 "operator", "listen", "--once", "--timeout-seconds", "60"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=_environment())
        try:
            _until("listen subscribed", lambda: relay.subscriptions() > listening)
            red = _post(ops, "worker", body="main is red", urgency="blocker")
            out, err = woke.communicate(timeout=WAIT * 4)
        finally:
            woke.kill()
        assert woke.returncode == 0, err
        report = json.loads(out)
        assert (report["ended"], report["spooled"]) == ("woke", [red])
        assert [(one["id"], one["urgency"], one["preview"]) for one in report["items"]] == [
            (red, "action", "main is red")], "a peer's blocker is spooled capped at action"
        assert server.close() == 0 and _lanes() == []


def test_two_writers_of_one_spool_keep_each_others_items_until_settled(tmp_path):
    """Two sessions' servers (or a server and `listen`) may write one seat's file. Each
    reconciles with `alive`, the channel's unsettled ids: an item the other spooled stays
    while its message is unsettled, keeping its `nudged_at`, and goes once it is settled.
    Each records its health under its own key."""
    path = spool.spool_path(tmp_path, "operator", "operator")
    peer = Message(body="from a sibling", urgency="blocker", id="a" * 64, created_at=1,
                   author="b" * 64, meta={"session_id": "mcp-aaaaaaaaaaaa"})
    item = spool.item(peer, "bus", "operator")
    spool.reconcile(path, "operator", "operator", "bus", [item], alive={peer.id},
                    listener={"by": "mcp", "channel": "bus"}, key="bus@mcp-bbbbbbbbbbbb:2")
    spool.show(tmp_path, "operator", "operator", mark_seen=True)
    spool.reconcile(path, "operator", "operator", "bus", [], alive={peer.id},
                    listener={"by": "mcp", "channel": "bus"}, key="bus@mcp-aaaaaaaaaaaa:1")
    [kept] = spool.read(path)
    assert kept["id"] == peer.id and kept["nudged_at"] is not None, \
        "the writer whose own post it is keeps it, and its mark"
    assert sorted(spool.listeners(path)) == ["bus@mcp-aaaaaaaaaaaa:1", "bus@mcp-bbbbbbbbbbbb:2"]
    spool.reconcile(path, "operator", "operator", "bus", [], alive=set())
    assert spool.read(path) == [], "settled: gone"


def test_results_carry_pending_for_me_once_and_nothing_when_nothing_is_due(
        run, served, tmp_path):
    """For a harness that runs no hooks: a successful mailbox_list, _post, _board,
    _history or _ack carries `pending_for_me`, a count badge of the action and blocker
    messages for this session not yet surfaced, and not one byte a peer chose (no id,
    channel, sender, subject or preview). Each is counted once. A blocker counts as one
    only when an operator signed it: a peer's is counted as action. Nothing due adds no
    key at all. A message the caller has read by id, acked, or been handed by
    mailbox_watch is never counted."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _camp(run, relay, ops)
        path = spool.spool_path(ops, "operator", "operator")
        server = served(ops)
        _until("the watcher read bus", lambda: _watching(path, "bus"))
        assert "pending_for_me" not in server.call("mailbox_list")

        chatter = _post(ops, "worker", body="lunch at noon")
        asked = _post(ops, "worker", body="take retry.py\n\nsteps", kind="handoff",
                      subject="retry.py", to=["operator"])
        _until("the handoff reached the watcher", lambda: asked in _spooled(path))
        listed = server.call("mailbox_list")
        assert listed["pending_for_me"] == {"count": 1, "urgency": {"action": 1}}
        assert chatter not in json.dumps(listed), "fyi chatter is not due"
        posted = server.call("mailbox_post", channel="bus", body="on it", reply_to=asked[:8])
        assert "pending_for_me" not in posted, "counted once"

        news = [_post(ops, "worker", body=f"step {n}", to=["operator"]) for n in range(6)]
        red = _post(ops, "worker", body="main is red", urgency="blocker")
        freeze = _post(ops, "operator", client=mcp.Client(session_id="mcp-0000sibling0"),
                       body="freeze deploys", subject="freeze", urgency="blocker")
        everything = {*news, red, freeze}
        _until("all eight reached the watcher", lambda: everything <= _spooled(path))
        urgency = {one["id"]: one["urgency"] for one in spool.read(path)}
        assert (urgency[red], urgency[freeze]) == ("action", "blocker"), \
            "a peer's blocker is capped at action; an operator-signed one stands"
        first = server.call("mailbox_board", action="route_list")
        assert first["pending_for_me"] == {"count": 8, "urgency": {"blocker": 1, "action": 7}}
        badge = json.dumps(first["pending_for_me"])
        for chosen_by_a_peer in (*everything, "step", "main is red", "freeze", "worker", "bus"):
            assert chosen_by_a_peer not in badge
        assert "pending_for_me" not in server.call("mailbox_history", channel="bus", limit=1)
        assert "pending_for_me" not in server.call("mailbox_list")

        read = _post(ops, "worker", body="read me", to=["operator"])
        acked = _post(ops, "worker", body="ack me", to=["operator"])
        handed = _post(ops, "worker", body="watch me", to=["operator"], urgency="blocker")
        _until("three more reached the watcher", lambda: {read, acked, handed} <= _spooled(path))
        assert "pending_for_me" not in json.dumps(server.call(
            "mailbox_watch", channel="bus", for_me=True, kinds=["message"], limit=50)), \
            "a watch returns them; it carries no digest"
        whole = server.call("mailbox_history", channel="bus", id=read)
        assert whole["message"]["body"] == "read me" and "pending_for_me" not in whole
        settled = server.call("mailbox_ack", channel="bus", id=acked)
        assert settled["pending"] is False and "pending_for_me" not in settled
        assert "pending_for_me" not in server.call("mailbox_list"), \
            "read by id, acked, or handed by a watch: never named"
        assert server.close() == 0


def test_a_for_me_watch_is_served_by_the_watcher_and_wakes_when_a_message_lands(
        run, served, tmp_path):
    """`mailbox_watch({for_me: true, headers_only: true})` on a channel the watcher
    follows dials nothing: it answers at once from what the watcher holds, or waits on
    it and wakes as soon as a message for this seat lands, chatter never ending the
    wait. A cancel ends such a wait at once, unanswered. A watch that is not for_me reads
    the relay itself, as before."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _camp(run, relay, ops)
        waiting = _post(ops, "worker", body="already here", to=["operator"])
        path = spool.spool_path(ops, "operator", "operator")
        server = served(ops)
        _until("the watcher read bus", lambda: _watching(path, "bus"))

        dialled = relay.heard.count("AUTH")
        now = server.call("mailbox_watch", channel="bus", for_me=True, wait_seconds=20)
        assert [m["id"] for m in now["messages"]] == [waiting] and "body" not in now["messages"][0]
        assert relay.heard.count("AUTH") == dialled, "served from memory: no socket dialled"
        server.call("mailbox_ack", channel="bus", id=waiting)

        dialled = relay.heard.count("AUTH")
        began = time.monotonic()
        req = server.request("mailbox_watch", {"channel": "bus", "for_me": True,
                                               "headers_only": True, "wait_seconds": 20})
        server.send({"jsonrpc": "2.0", "id": "p", "method": "ping"})
        assert server.reply("p")["result"] == {}
        _post(ops, "worker", body="lunch at noon")
        landed = _post(ops, "worker", body="review retry.py", to=["operator"])
        woke = server.result(req)
        assert time.monotonic() - began < WAIT, "it woke on the post, not at 20 seconds"
        assert [(m["id"], m["from"]) for m in woke["messages"]] == [(landed, "worker")]
        assert "body" not in woke["messages"][0] and "timed_out" not in woke
        assert relay.heard.count("AUTH") - dialled == 2, "the two posters' sockets, no other"

        dialled = relay.heard.count("AUTH")
        cold = server.call("mailbox_watch", channel="bus")
        assert landed in [m["id"] for m in cold["messages"]]
        assert relay.heard.count("AUTH") - dialled == 1, "not for_me: it read the relay"

        server.call("mailbox_ack", channel="bus", id=landed)
        cancelled = server.request("mailbox_watch", {"channel": "bus", "for_me": True,
                                                     "wait_seconds": 20})
        server.send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                     "params": {"requestId": cancelled}})
        server.send({"jsonrpc": "2.0", "id": "q", "method": "ping"})
        assert server.reply("q")["result"] == {}
        began = time.monotonic()
        assert server.close() == 0
        assert time.monotonic() - began < WAIT, "the cancel ended the 20-second wait"
        with pytest.raises(queue.Empty):
            server.reply(cancelled, wait=0)


def _mcp(ops: Path, *flags) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "nostr_mailbox", "--home", str(ops), "--persona", "operator",
         "mcp", *flags], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**_environment(), "PYTHONPATH": str(SKILL)})


def _listed(proc: subprocess.Popen) -> dict:
    """One mailbox_list over the process's stdin, its reply read off its stdout."""
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "mailbox_list", "arguments": {}}}).encode() + b"\n")
    proc.stdin.flush()
    return json.loads(json.loads(proc.stdout.readline())["result"]["content"][0]["text"])


def test_no_watcher_and_the_environment_switch_it_off_and_signals_stop_it_cleanly(
        run, served, tmp_path, monkeypatch):
    """`crosswire mcp --no-watcher`, CROSSWIRE_NO_WATCHER=1 and `serve_stdio(watch=False)`
    start no watcher: no thread, no spool, no digest. `crosswire mcp` without them
    watches, and SIGTERM or SIGINT stops it at once with exit 0, its health entry
    removed. `mcp --http` watches while it serves, and its stop joins the watcher."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _camp(run, relay, ops)
        _post(ops, "worker", body="take retry.py", to=["operator"])
        path = spool.spool_path(ops, "operator", "operator")

        quiet = _mcp(ops, "--no-watcher")
        try:
            assert "pending_for_me" not in _listed(quiet)
            quiet.stdin.close()
            assert quiet.wait(timeout=WAIT) == 0, quiet.stderr.read().decode()
        finally:
            quiet.kill()
            quiet.wait()
            quiet.stdout.close()
            quiet.stderr.close()
        for server in (dict(watch=False), {}):
            if not server:
                monkeypatch.setenv(watcher.NO_WATCHER_ENV, "1")
            off = served(ops, **server)
            assert _lanes() == [] and "pending_for_me" not in off.call("mailbox_list")
            assert off.close() == 0
        monkeypatch.delenv(watcher.NO_WATCHER_ENV)
        assert not path.exists(), "nothing watched, nothing spooled"

        for stop in (signal.SIGTERM, signal.SIGINT):
            proc = _mcp(ops)
            try:
                _until("the process's watcher read bus", lambda: _watching(path, "bus"))
                assert _listed(proc)["pending_for_me"] == {"count": 1,
                                                           "urgency": {"action": 1}}, \
                    "surfaced is per process: a new one counts it again"
                began = time.monotonic()
                proc.send_signal(stop)
                assert proc.wait(timeout=WAIT) == 0, proc.stderr.read().decode()
                assert time.monotonic() - began < WAIT
                assert spool.listeners(path) == {}, f"{stop.name}: its health entry removed"
            finally:
                proc.kill()
                proc.wait()
                proc.stdin.close()
                proc.stdout.close()
                proc.stderr.close()

        http = mcp_http.McpServer(token=None, port=0, home_dir=ops, default_persona="operator",
                                  quiet=True).start()
        try:
            _until("the HTTP server's watcher read bus", lambda: _watching(path, "bus"))
            assert _lanes() == [f"{WATCHING}bus"]
            request = urllib.request.Request(http.url + "/tools/mailbox_list", data=b"{}",
                                             headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=WAIT) as answer:
                listed = json.loads(answer.read())
            assert listed["pending_for_me"] == {"count": 1, "urgency": {"action": 1}}
        finally:
            http.stop()
        assert _lanes() == [] and spool.listeners(path) == {}
