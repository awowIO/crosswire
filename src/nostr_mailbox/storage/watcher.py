"""The watcher inside `crosswire mcp`: while the server runs (stdio, or `--http`), it
holds a live subscription to every channel its persona can read here, so that the MCP
server a harness already starts and stops with each session is all it takes for this
seat's messages to reach that session. No LaunchAgent, systemd unit or `crosswire listen`
is needed, on macOS, Linux or Windows.

What it watches. The server's default `bus` (its --trust, or `<home>/nostr.toml`), and
each topic in `<home>/topics/*.toml` this persona holds a read key of (`mailbox_list`
names the same channels); with --topic, `bus` is that topic and is watched under its
name. Each channel is one lane: one thread, one socket, dialled again when the relay
drops it or stops answering (`spool.RECONNECT_FIRST_SECONDS`, doubling to
`spool.RECONNECT_MAX_SECONDS`, the v0.4 contract), and ended at once by `stop`. A
refusal that dialling again cannot mend (not a member, a broken declaration) ends that
lane, said on stderr and recorded as `failed` in the spool. A topic joined through
`mailbox_join` is watched from then on (`discover`).

Who it watches as. The server's persona and seat, and its session: `origin.session_id`,
else the stdio process's own `mcp-<12 hex>` (`mcp.process_session_id`). So this
session's own posts are never news to it, and a sibling session posting with the same
key is a peer whose messages wake it (`backend.Relevance`, for_me).

What it keeps current.

- The spool (`spool`): each lane writes what is for this seat (for_me) into the file a
  harness hook reads with `crosswire spool --format hook --mark-seen`, and its health
  under a key of its own (`by: "mcp"`). When the environment names the session, both
  this server and the hook know it, and the file is `<seat>@<session>.json`. When it
  names none (common under Claude Code), the hook cannot know this server's `mcp-…` id,
  so the file is the seat's own `<seat>.json`, which every hook of the seat reads. Two
  sessions' servers may then write one file: each keeps the other's items while their
  messages stay unsettled (`spool.reconcile(alive=…)`), so neither drops what the other
  spooled, and a session may be told of a sibling's post it wrote itself. A clean stop
  removes this server's health entries; one a crash left behind is reported once by
  the hook, and pruned by the next server watching that channel.
- In memory, for the tools this process serves (`mcp`): each lane's last pass, what
  the seat has not settled and what this key signed, so that relevance is worked out
  at read time for the calling session and harness, exactly as a relay read would.
  `digest` is the `pending_for_me` a successful mailbox_post, _list, _history, _board
  or _ack carries: a count badge of the action and blocker messages for the caller
  that this process has not counted or shown yet, and nothing a peer chose (no id,
  channel, sender, kind, subject or preview); nothing at all when none is due. A
  `blocker` counts as one only when an operator signed it (`spool.capped_urgency`). A
  message counted, or shown (a watch, a history read by id, an ack), is never counted
  again. `watch` serves a `mailbox_watch` with
  for_me and no cursor from memory, waiting on the lane instead of opening a socket and
  reading the channel again; when no lane serves the call in sync, the tool reads the
  relay itself.

`handle_rpc` and `call_tool` start nothing: a watcher runs only where a transport made
one (`serve_stdio`, `mcp_http.McpServer`), and only unless --no-watcher or
CROSSWIRE_NO_WATCHER is given."""
from __future__ import annotations

import contextlib
import os
import sys
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..cli import commands as cli
from ..cli.output import safe_text
from ..crypto.event import DEFAULT_WAIT_S
from ..errors import NostrError
from ..mcp import server as mcp
from ..protocol.backend import (
    BUS,
    Message,
    NostrRelayChannelBackend,
    Relevance,
    kept,
    own_ids,
)
from ..protocol.keyring import KeyRing
from . import origin, spool
from .identity import DEFAULT_NAME, home
from .profile import Trust

if TYPE_CHECKING:
    from ..protocol.backend import CampaignSession

NO_WATCHER_ENV = "CROSSWIRE_NO_WATCHER"
# What a digest counts: the urgencies that ask for action.
DUE = ("action", "blocker")
# The tools whose successful results carry a digest. mailbox_watch is not one: it
# returns the pending messages themselves.
DIGESTED = frozenset({"mailbox_post", "mailbox_list", "mailbox_history", "mailbox_board",
                      "mailbox_ack"})


def disabled(env: Mapping[str, str] = os.environ, *, flag: bool = False) -> bool:
    """`--no-watcher`, or CROSSWIRE_NO_WATCHER set to anything but empty, 0, false or
    no."""
    return flag or (env.get(NO_WATCHER_ENV) or "").strip().lower() not in (
        "", "0", "false", "no")


@dataclass
class _Lane:
    """One watched channel: where it is (`where`, as the server resolves the channel
    id), its listener entry in the spool (`key`), and what its last pass read, guarded
    by the watcher's condition."""
    channel: str
    where: mcp._Where
    key: str
    health: dict
    thread: threading.Thread | None = None
    pubkey: str | None = None
    unsettled: tuple[Message, ...] = ()
    signed: tuple[Message, ...] = ()
    synced: bool = False
    ended: str | None = None                # "stopped" or "failed"
    delay: float = spool.RECONNECT_FIRST_SECONDS
    rejected: dict[str, str] = field(default_factory=dict)
    notices: list[str] = field(default_factory=list)
    grouped: set[str] = field(default_factory=set)


class Watcher:
    """The watcher of one MCP server: `start`, `stop`, and what the tools ask of it
    (`serves`, `watch`, `digest`, `seen`, `discover`). Built from the server's own
    keywords (`of_server`)."""

    def __init__(self, *, home_dir=None, default_persona: str | None = None,
                 trust: str | None = None, topic: str | None = None,
                 timeout_seconds: float = DEFAULT_WAIT_S, client: mcp.Client | None = None):
        root = home(home_dir)
        persona = default_persona or DEFAULT_NAME
        self._call = mcp._Call(root=root, persona=persona, trust=trust, topic=topic,
                               timeout_seconds=timeout_seconds, client=client)
        fallback = client.session_id if client is not None and client.session_id else None
        self.session_id = origin.session_id(fallback=fallback or mcp.process_session_id())
        # The session the environment names, which a hook's `crosswire spool` also knows:
        # it alone picks a session's own spool file over the seat's.
        self.spool_session = origin.session_id()
        self.seat = cli._seat(self._call.parse(["watch"], positionals=[BUS]))
        try:
            self.path = spool.spool_path(root, persona, self.seat, self.spool_session)
        except spool.SpoolError as exc:
            self._say(f"keeps no spool, so no hook hears from it ({exc}); the tools it "
                      "serves still do")
            self.path = None
        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._lanes: dict[str, _Lane] = {}
        self._sessions: set[CampaignSession] = set()
        self._surfaced: set[str] = set()
        # Settled through this server: served no more, before its lane reads the ack. A
        # terminal settlement stands for good, so this never goes stale.
        self._settled: set[str] = set()

    @classmethod
    def of_server(cls, server: dict) -> Watcher:
        """The watcher of a server run with `server`, `mcp.call_tool`'s keywords."""
        return cls(**{k: server[k] for k in ("home_dir", "default_persona", "trust", "topic",
                                             "timeout_seconds", "client") if k in server})

    @property
    def root(self):
        return self._call.root

    @property
    def persona(self) -> str:
        return self._call.persona

    def channels(self) -> list[str]:
        with self._cond:
            return list(self._lanes)

    def threads(self) -> list[threading.Thread]:
        with self._cond:
            return [lane.thread for lane in self._lanes.values() if lane.thread is not None]

    @staticmethod
    def _say(text: str) -> None:
        print(f"crosswire mcp watcher: {safe_text(text, single_line=True)}", file=sys.stderr)

    # ------------------------------------------------------------------ life
    def start(self) -> Watcher:
        self.discover()
        return self

    def stop(self) -> None:
        """End every lane at once (its socket is shut down under it), wait for each,
        and remove this server's health entries from the spool. A lane inside a dial
        ends when the dial does, within the relay patience the server was given."""
        with self._cond:
            self._stop.set()
            sessions = list(self._sessions)
            lanes = list(self._lanes.values())
            self._cond.notify_all()
        for session in sessions:
            session.relay.interrupt()
        for lane in lanes:
            if lane.thread is not None:
                lane.thread.join()
        if self.path is not None and lanes:
            mine = {lane.key for lane in lanes}
            spool.forget_listeners(self.path, lambda key, entry: key in mine)

    def discover(self) -> list[str]:
        """Start a lane for each readable channel that has none yet; the channels
        started."""
        if self._stop.is_set():
            return []
        found = self._readable()
        started = []
        with self._cond:
            if self._stop.is_set():
                return []
            held = {lane.where.flags for lane in self._lanes.values()}
            for channel, where in found:
                if where.flags in held or channel in self._lanes:
                    continue
                lane = _Lane(channel, where, key=f"{channel}@{self.session_id}:{os.getpid()}",
                             health={"by": "mcp", "channel": channel,
                                     "session_id": self.session_id, "pid": os.getpid(),
                                     "host": spool.host(), "connected": False,
                                     "started_at": int(time.time()), "last_sync_at": None,
                                     "last_error": None, "reconnects": 0, "ended": None})
                lane.thread = threading.Thread(target=self._run, args=(lane,), daemon=True,
                                               name=f"crosswire-watch-{channel}")
                self._lanes[channel] = lane
                held.add(where.flags)
                started.append(lane)
        for lane in started:
            lane.thread.start()
        return [lane.channel for lane in started]

    def _readable(self) -> list[tuple[str, mcp._Where]]:
        """The channels this persona can read here, as the server names them: its
        default `bus` (unless --topic makes that a topic), then each topic it holds a
        read key of. One that does not load is said on stderr and left out."""
        call, found = self._call, []
        try:
            if mcp._own_pubkey(call) is None:
                return []                   # no key here yet: a join makes one
        except NostrError as exc:
            self._say(f"watches nothing: persona {call.persona!r} does not load ({exc})")
            return []
        try:
            default = mcp._bus(call)
            if default is not None and default["topic"] is None:
                found.append((BUS, mcp._resolve(call, BUS)))
        except NostrError as exc:
            self._say(f"does not watch the default channel: {exc}")
        for name in mcp._channels(call.root):
            try:
                trust = Trust.load(mcp._topic_file(call.root, name))
                if (trust.keyring is not None
                        and not KeyRing.open(call.root, trust, call.persona).epochs):
                    continue                # write-only: no key to read it with
                found.append((name, mcp._resolve(call, name)))
            except NostrError as exc:
                self._say(f"does not watch topic {name!r}: {exc}")
        return found

    # ------------------------------------------------------------------ one lane
    def _run(self, lane: _Lane) -> None:
        try:
            ended = self._watch(lane)
        except BaseException as exc:        # a bug: recorded, then said whole by threading
            lane.health.update(connected=False, ended="failed",
                               last_error=f"{type(exc).__name__}: {exc}")
            self._finish(lane, "failed")
            self._record(lane)
            raise
        self._finish(lane, ended)

    def _finish(self, lane: _Lane, ended: str) -> None:
        with self._cond:
            lane.synced, lane.ended = False, ended
            self._cond.notify_all()

    def _watch(self, lane: _Lane) -> str:
        """Follow the lane's channel until `stop`: "stopped". A refusal that dialling
        again cannot mend: "failed", recorded in the spool and said on stderr."""
        if self.path is not None:
            spool.forget_listeners(self.path, lambda key, entry: (
                entry.get("by") == "mcp" and entry.get("channel") == lane.channel
                and key != lane.key and spool.state(entry) in ("dead", "ended")))
        self._record(lane)
        while not self._stop.is_set():
            try:
                self._follow(lane)
            except (NostrError, OSError) as exc:
                if self._stop.is_set():
                    break
                said = f"{type(exc).__name__}: {exc}"
                if not spool.transient(exc):
                    lane.health.update(connected=False, last_error=said, ended="failed")
                    self._record(lane)
                    self._say(f"stopped watching #{lane.channel}: {said} (not a dropped "
                              "connection, so dialling again would not mend it)")
                    return "failed"
                lane.health.update(connected=False, last_error=said,
                                   reconnects=lane.health["reconnects"] + 1)
                self._record(lane)
                self._say(f"#{lane.channel}: {said}; dialling again in {lane.delay:g}s")
            with self._cond:
                lane.synced = False
                self._cond.notify_all()
            if self._stop.wait(lane.delay):
                break
            lane.delay = min(2 * lane.delay, spool.RECONNECT_MAX_SECONDS)
        return "stopped"

    def _follow(self, lane: _Lane) -> None:
        """One connection: each pass read into memory, then into the spool, until the
        connection fails or `stop` shuts it down. Returns at once when `stop` came first."""
        ctx = self._call.context(lane.where)
        session = cli._session(ctx)
        with self._cond:
            if self._stop.is_set():
                return
            self._sessions.add(session)
        try:
            with session:
                if self._stop.is_set():     # stopped while it dialled: nothing to read
                    return
                backend = NostrRelayChannelBackend(session, session_id=self.session_id)
                with contextlib.closing(backend.tail(BUS, self.seat)) as passes:
                    for unsettled, signed in passes:
                        if self._rotated(lane, session):
                            unsettled, signed = backend._unsettled(BUS, self.seat)
                        self._passed(lane, session, unsettled, signed)
        finally:
            with self._cond:
                self._sessions.discard(session)
                lane.notices += [n for n in session.relay.notices if n not in lane.notices]

    def _rotated(self, lane: _Lane, session: CampaignSession) -> bool:
        """A pass that met records it could not admit, on a topic with an epoch keyring,
        fetches the keys delivered since it connected (a rotation may have made them),
        and is read again: True."""
        fresh = [ident for ident, _ in session.rejected if ident not in lane.rejected]
        if not fresh or session.keyring is None:
            return False
        session.rejected.clear()
        session.sync_keyring()
        return True

    def _passed(self, lane: _Lane, session: CampaignSession, unsettled: list[Message],
                signed: list[Message]) -> None:
        for ident, why in session.rejected:             # said once, then counted
            if ident not in lane.rejected:
                self._say(f"#{lane.channel}: skipped {ident}: {why}")
        with self._cond:
            lane.rejected.update(dict(session.rejected))
            lane.grouped |= session.skipped_grouped
            lane.pubkey, lane.unsettled, lane.signed = (session.pubkey, tuple(unsettled),
                                                        tuple(signed))
            lane.synced = True
            lane.delay = spool.RECONNECT_FIRST_SECONDS      # read: the backoff starts over
            self._cond.notify_all()
        session.rejected.clear()
        lane.health.update(connected=True, last_sync_at=int(time.time()), last_error=None)
        if self.path is None:
            return
        keep = Relevance(self.seat, session.pubkey, for_me=True, session_id=self.session_id,
                         harness=self._call.harness)
        label = mcp._labels(self._call)
        items = [spool.item(m, lane.channel, label(m.author))
                 for m in kept(unsettled, own_ids(signed, self.session_id), keep)]
        spool.reconcile(self.path, self.persona, self.seat, lane.channel, items,
                        listener=dict(lane.health), session=self.spool_session, key=lane.key,
                        alive={m.id for m in unsettled})

    def _record(self, lane: _Lane) -> None:
        if self.path is not None:
            spool.record_listener(self.path, self.persona, self.seat, lane.channel,
                                  dict(lane.health), session=self.spool_session, key=lane.key)

    # ------------------------------------------------------------ for the tools
    def serves(self, call: mcp._Call) -> bool:
        """Whether `call` acts as this watcher's persona, in its home, with its server's
        defaults: only then does what it holds answer the call."""
        mine = self._call
        return (call.root, call.persona, call.trust, call.topic) == (
            mine.root, mine.persona, mine.trust, mine.topic)

    def _lane(self, call: mcp._Call, where: mcp._Where) -> _Lane | None:
        if not self.serves(call):
            return None
        return next((lane for lane in self._lanes.values() if lane.where.flags == where.flags),
                    None)

    def _kept(self, lane: _Lane, call: mcp._Call, kinds: Iterable[str] | None) -> list[Message]:
        """What a relay read for `call` (its session, its harness) would return of the
        lane's last pass: for_me, of `kinds` when given."""
        if lane.pubkey is None:
            return []
        session = call.session_id
        keep = Relevance(self.seat, lane.pubkey, for_me=True,
                         kinds=frozenset(kinds) if kinds else None, session_id=session,
                         harness=call.harness)
        return [m for m in kept(lane.unsettled, own_ids(lane.signed, session), keep)
                if m.id not in self._settled]

    def watch(self, call: mcp._Call, where: mcp._Where, *, wait: float,
              kinds: Iterable[str] | None) -> tuple[list[Message], dict, str] | None:
        """A `mailbox_watch` with for_me and no cursor, from memory: its pending
        messages, the lane's warnings and the seat, at once when any is pending, else
        when one lands, `wait` seconds pass or the call is cancelled. None when no lane
        serves the call in sync, or its lane ends while it waits: the caller reads the
        relay itself."""
        def poke() -> None:
            with self._cond:
                self._cond.notify_all()

        deadline = time.monotonic() + wait
        with call.cancelling(poke), self._cond:
            lane = self._lane(call, where)
            if lane is None or not lane.synced:
                return None
            while True:
                pending = self._kept(lane, call, kinds)
                left = deadline - time.monotonic()
                if pending or left <= 0 or (call.cancel is not None and call.cancel.is_set()):
                    warnings = mcp._warnings(list(lane.rejected.items()), list(lane.notices),
                                             len(lane.grouped))
                    return pending, warnings, self.seat
                if lane.ended is not None:
                    return None
                self._cond.wait(left)

    def seen(self, call: mcp._Call, ids: Iterable[str], *, settled: bool = False) -> None:
        """The caller was shown these messages: never digest them again. `settled`: it
        settled them for good (an ack), so no watch is served them again either, even
        before the lane reads the ack."""
        if self.serves(call):
            ids = set(ids)
            with self._cond:
                self._surfaced |= ids
                if settled:
                    self._settled |= ids

    def digest(self, call: mcp._Call) -> dict:
        """`{"pending_for_me": {"count": n, "urgency": {"blocker": b, "action": a}}}` for
        the action and blocker messages for `call` this process has not counted or shown
        yet; `{}` when none is due. Counts only, so a result never carries a byte a peer
        chose, nor asks the caller to fetch anything. What it counts is surfaced."""
        if not self.serves(call):
            return {}
        with self._cond:
            due = {m.id: urgency for lane in self._lanes.values()
                   for m in self._kept(lane, call, None) if m.id not in self._surfaced
                   if (urgency := spool.capped_urgency(m.effective_urgency,
                                                       m.operator_signed)) in DUE}
            self._surfaced.update(due)
        if not due:
            return {}
        urgency = {u: n for u in reversed(DUE) if (n := sum(v == u for v in due.values()))}
        return {"pending_for_me": {"count": len(due), "urgency": urgency}}
