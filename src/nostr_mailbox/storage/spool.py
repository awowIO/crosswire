"""The spool: a seat's relevant peer messages, kept current in one local file by
`crosswire listen`, and read back by `crosswire spool` without touching the relay.

`listen` holds one live subscription to a channel. On every message or ack that lands
there it re-reads what this seat has not settled, keeps what is for it (the `for_me`
rules of `backend.Relevance`, unless `--include-broadcasts`), and rewrites the spool:
`<home>/spool/<persona>/<seat>.json`, mode 0600 in 0700 directories, replaced whole
(`_files.write_private`) under an flock of `<seat>.json.lock`, so two listeners on two
channels and a `spool --mark-seen` never lose each other's writes. Each item is a
header only (`ITEM_FIELDS`, and `meta` when the sender said where it wrote from): never
a body, at most a `PREVIEW_CHARS` preview. An item leaves the spool once the seat
settles its message.

A listener that knows its session (`--session-id`, or the harness's own: `origin`)
writes `<seat>@<session>.json` instead: this key's posts from other sessions are peer
messages to it, so sibling sessions sharing one persona wake each other. `spool` with a
session reads that file and the seat's own, as one.

A listener dials again when the relay drops it or stops answering, waiting 1 second,
then twice as long each time up to 30 (the v0.4 contract), unless `--once` or
`--no-reconnect`. Each listener records its health in the spool, under `listeners` by
channel: its pid and host, whether it is connected, when it last read the channel
(`last_sync_at`), the last error, and how it ended. `spool --format json|text` reports
each one as live, reconnecting, ended, failed or dead (its process is gone without
saying so).

`crosswire mcp` keeps the same files current itself, while it runs, for every channel
it watches (`watcher`): with no daemon at all, the hooks then speak in every session that
runs the MCP server. Several writers may share one spool (that server and `listen`, or
the servers of two sessions writing one seat's file), so a writer that passes `alive`
keeps another's items while their messages stay unsettled, and each writer records its
health under a key of its own; an MCP server's says `by: "mcp"`.

`spool` is what a harness hook runs, so it reads files and nothing else. No file, or no
matching item it has not already surfaced, prints zero bytes: a hook then puts nothing
into a session. `--mark-seen` records which items it surfaced (`nudged_at`), so the next
run stays silent until something new arrives. A hook also says, once, that a listener
died or failed: until one runs again nothing wakes this session.

What a hook prints is a count badge, and nothing a peer chose: how many items are new
and how urgent, never a channel, sender, kind, id, subject or preview, and no call to
make. The plugin's hooks print it and exit 0, so a session that runs unattended is never
kept working by a peer's message, nor told to fetch one; a person reads their mail
deliberately. An urgency of `blocker` is the operator's alone: an item whose author is
not on the campaign's operator roster (`operator_signed`, set by the writer from the
signed event) is kept and read back as `action` at most.

This module imports only lightweight presentation, file and environment helpers at the top:
the skill launcher (`scripts/nostr_mailbox.py`) runs `spool` from it without loading the
rest of the package, because a harness runs it after every tool call. `listen` imports
the relay side when it starts."""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import signal
import sys
import threading
import time
from collections.abc import Callable, Collection, Iterator
from pathlib import Path

from ..cli.output import PEER, display, safe_text
from ..errors import NostrError
from . import origin
from ._files import PRIVATE, make_private_dirs, write_private

SCHEMA = "crosswire.spool/1"
# The profile variables, as `identity` and `cli` name them (tests/test_spool.py holds them
# equal): this module reads them itself so that it needs neither.
HOME_ENV, DEFAULT_HOME = "NOSTR_MAILBOX_HOME", "~/.config/nostr-mailbox"
IDENTITY_ENV, SEAT_ENV, DEFAULT_NAME = "NOSTR_MAILBOX_IDENTITY", "NOSTR_MAILBOX_SEAT", "default"
URGENCIES = ("fyi", "action", "blocker")            # backend.URGENCIES, least first
FORMATS = ("hook", "json", "text")
# The v0.3 contract's bounds: a preview of at most 120 characters, and a hook that names
# at most five items and counts the rest.
PREVIEW_CHARS = 120
ITEM_FIELDS = ("id", "channel", "from", "at", "kind", "subject", "to", "urgency", "reply_to",
               "preview", "nudged_at")
OPTIONAL_ITEM_FIELDS = ("meta", "authority", "operator_signed")
# The most a message whose author is not an operator may ask for.
PEER_URGENCY_CAP = "action"
# The v0.4 contract's reconnect backoff: the first redial after 1 second, each next one
# after twice as long, never more than 30 seconds apart.
RECONNECT_FIRST_SECONDS, RECONNECT_MAX_SECONDS = 1.0, 30.0
ENDINGS = ("timed_out", "stopped", "woke", "failed")
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")   # a persona's and a seat's own rule
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def host() -> str:
    """This machine's name as a listener records it: the POSIX node name, or on Windows
    (which has no `os.uname`) the host name."""
    if hasattr(os, "uname"):
        return os.uname().nodename
    import socket
    return socket.gethostname()


class SpoolError(NostrError):
    """A spool this seat cannot use: a bad persona or seat name, or a file that is not a
    spool."""


class Stopped(NostrError):
    """`listen` was asked to stop (SIGINT, SIGTERM)."""


# ------------------------------------------------------------------------- the file
def session_name(session: str) -> str:
    """A session id as it names a spool file: itself when it is a plain name (a UUID,
    `mcp-…`), else a digest of it."""
    if _NAME.fullmatch(session):
        return session
    import hashlib
    return "s-" + hashlib.sha256(session.encode()).hexdigest()[:16]


def spool_path(root: str | Path, persona: str, seat: str, session: str | None = None) -> Path:
    for what, name in (("persona", persona), ("seat", seat)):
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            raise SpoolError(f"{what} {name!r} must match {_NAME.pattern}")
    name = seat if session is None else f"{seat}@{session_name(session)}"
    return Path(root).expanduser() / "spool" / persona / f"{name}.json"


def capped_urgency(urgency: str, operator_signed: bool) -> str:
    """`urgency`, but never above PEER_URGENCY_CAP unless an operator signed it."""
    rank = URGENCIES.index
    if operator_signed or rank(urgency) <= rank(PEER_URGENCY_CAP):
        return urgency
    return PEER_URGENCY_CAP


def _item(raw, where: Path) -> dict:
    if (not isinstance(raw, dict) or not set(ITEM_FIELDS) <= set(raw)
            or set(raw) - set(ITEM_FIELDS) - set(OPTIONAL_ITEM_FIELDS)
            or not isinstance(raw["id"], str) or not _HEX64.fullmatch(raw["id"])
            or not isinstance(raw["channel"], str) or raw["urgency"] not in URGENCIES
            or not (raw["nudged_at"] is None or type(raw["nudged_at"]) is int)
            or not isinstance(raw.get("meta", {}), dict)
            or raw.get("operator_signed", True) is not True):
        raise SpoolError(f"{where} holds an item that is not a spool item "
                         f"({ITEM_FIELDS})")
    # A writer from before the cap may have kept a peer's blocker: read back, capped.
    urgency = capped_urgency(raw["urgency"], "operator_signed" in raw)
    return {**display(raw, single_line=True), "urgency": urgency, "authority": PEER}


def _document(path: Path) -> dict | None:
    """The whole spool: its items and its listeners' health; None when there is no file."""
    try:
        text = path.read_text()
    except FileNotFoundError:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SpoolError(f"{path} is not JSON ({exc}); `crosswire listen` rewrites it, or "
                         "move it aside") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(
            data.get("items"), list):
        raise SpoolError(f"{path} is not a {SCHEMA} spool")
    heard = data.get("listeners", {})
    if not isinstance(heard, dict) or not all(isinstance(v, dict) for v in heard.values()):
        raise SpoolError(f"{path} has listeners that are not a map of channel to health")
    return {**data, "items": [_item(raw, path) for raw in data["items"]], "listeners": heard}


def read(path: Path) -> list[dict]:
    """The spool's items; none when there is no file yet."""
    found = _document(path)
    return [] if found is None else found["items"]


def listeners(path: Path) -> dict[str, dict]:
    """Each listener's health as it last recorded it, by channel; none without a file."""
    found = _document(path)
    return {} if found is None else found["listeners"]


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """An exclusive lock of `<spool>.lock` around one read-modify-write of the spool: an
    flock, or on Windows a byte-range lock (`msvcrt`), which retries on its own while
    another writer holds it."""
    make_private_dirs(path.parent)              # the home, spool/ and spool/<persona>/
    fd = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT, PRIVATE)
    try:
        if os.name == "nt":
            import msvcrt  # Windows; imported where it is used
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl  # POSIX; imported where it is used
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
    finally:
        os.close(fd)                                # and with it the flock


def _write(path: Path, persona: str, seat: str, items: list[dict], heard: dict,
           session: str | None) -> None:
    doc: dict = {"schema": SCHEMA, "persona": persona, "seat": seat}
    if session is not None:
        doc["session_id"] = session
    doc["items"] = items
    if heard:
        doc["listeners"] = heard
    write_private(path, json.dumps(doc, indent=1, ensure_ascii=False) + "\n")


def _clip(text: str) -> str:
    """One line of at most PREVIEW_CHARS characters: every run of whitespace (a line
    break included) is one space, and a cut is marked with an ellipsis."""
    line = " ".join(safe_text(text).split())
    return line if len(line) <= PREVIEW_CHARS else line[:PREVIEW_CHARS - 1] + "…"


def item(message, channel: str, sender: str) -> dict:
    """A `backend.Message` as the spool keeps it: its header, its effective urgency
    (capped below `blocker` unless an operator signed it), a preview of its body (never
    the body), and where it was written from, when said."""
    signed = bool(getattr(message, "operator_signed", False))
    out = {"authority": PEER, "id": message.id, "channel": channel, "from": sender,
           "at": message.created_at,
           "kind": message.kind, "subject": _clip(message.subject), "to": list(message.to),
           "urgency": capped_urgency(message.effective_urgency, signed),
           "reply_to": message.reply_to, "preview": _clip(message.body), "nudged_at": None}
    if message.meta:
        out["meta"] = dict(message.meta)
    if signed:
        out["operator_signed"] = True
    return display(out, single_line=True)


def reconcile(path: Path, persona: str, seat: str, channel: str, pending: list[dict], *,
              listener: dict | None = None, session: str | None = None,
              key: str | None = None, alive: Collection[str] | None = None) -> list[str]:
    """Make the spool's items on `channel` `pending` (what this writer keeps and the
    seat has not settled there now), each keeping the `nudged_at` it had, and record
    the writer's `listener` health, under `key` (default: the channel), when given.
    With `alive`, the ids on `channel` the seat has not settled, an item already held
    stays while its message is alive though `pending` leaves it out: another writer of
    this file keeps it. Without it, items `pending` leaves out go. Items of other
    channels are left as they are. Returns the ids that were not in the spool before;
    the file is rewritten only when something changed."""
    with _locked(path):
        found = _document(path) or {"items": [], "listeners": {}}
        current = found["items"]
        held = {one["id"]: one for one in current if one["channel"] == channel}
        fresh = [{**one, "nudged_at": held[one["id"]]["nudged_at"]} if one["id"] in held
                 else one for one in pending]
        if alive is not None:
            listed = {one["id"] for one in pending}
            fresh += [one for ident, one in held.items()
                      if ident not in listed and ident in alive]
        items = sorted([one for one in current if one["channel"] != channel] + fresh,
                       key=lambda one: (one["at"], one["id"]))
        heard = dict(found["listeners"])
        if listener is not None:
            heard[key or channel] = listener
        if items != current or heard != found["listeners"]:
            _write(path, persona, seat, items, heard, session)
    return [one["id"] for one in pending if one["id"] not in held]


def record_listener(path: Path, persona: str, seat: str, channel: str, listener: dict, *,
                    session: str | None = None, key: str | None = None) -> None:
    """Record one listener's health, under `key` (default: the channel), leaving every
    item as it is."""
    with _locked(path):
        found = _document(path) or {"items": [], "listeners": {}}
        heard = {**found["listeners"], (key or channel): listener}
        if heard != found["listeners"]:
            _write(path, persona, seat, found["items"], heard, session)


def forget_listeners(path: Path, drop: Callable[[str, dict], bool]) -> list[str]:
    """Remove the listener entries `drop(key, entry)` names, leaving every item and
    every other entry as it is. Returns the keys removed; no file is made."""
    with _locked(path):
        found = _document(path)
        if found is None:
            return []
        gone = [key for key, entry in found["listeners"].items() if drop(key, entry)]
        if gone:
            heard = {k: v for k, v in found["listeners"].items() if k not in gone}
            _write(path, found["persona"], found["seat"], found["items"], heard,
                   found.get("session_id"))
    return gone


# ------------------------------------------------------------- reading it back
def select(items: list[dict], least: str) -> list[dict]:
    """The items not yet surfaced whose urgency is `least` or more: blockers first,
    then oldest first."""
    rank = URGENCIES.index
    return sorted((one for one in items
                   if one["nudged_at"] is None and rank(one["urgency"]) >= rank(least)),
                  key=lambda one: (-rank(one["urgency"]), one["at"], one["id"]))


def _alive(pid) -> bool:
    if type(pid) is not int or pid <= 0:
        return False
    if os.name == "nt":                             # os.kill(pid, 0) there ends the process
        return _alive_on_windows(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:                         # there, and someone else's
        return True
    return True


def _alive_on_windows(pid: int) -> bool:
    """Whether process `pid` runs, asked of the kernel: on Windows `os.kill` with any
    signal but the console ones terminates the process it names."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    query_limited_information, still_active, access_denied = 0x1000, 259, 5
    handle = kernel32.OpenProcess(query_limited_information, False, pid)
    if not handle:                                  # gone, or there and someone else's
        return ctypes.get_last_error() == access_denied
    try:
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        return code.value == still_active
    finally:
        kernel32.CloseHandle(handle)


def state(entry: dict) -> str:
    """What a listener's recorded health comes to now: `ended` (it stopped as asked or
    timed out), `failed` (it stopped on an error), `dead` (its process on this host is
    gone without saying so), `live` or `reconnecting`. A listener on another host (a
    shared home) is taken at its word."""
    if entry.get("ended") == "failed":
        return "failed"
    if entry.get("ended"):
        return "ended"
    if entry.get("host") == host() and not _alive(entry.get("pid")):
        return "dead"
    return "live" if entry.get("connected") else "reconnecting"


def _health(path: Path, key: str, entry: dict, stamp: int) -> dict:
    out = {"channel": entry.get("channel", key), "spool": path.name, "state": state(entry),
           **{k: v for k, v in entry.items() if k != "nudged_at"}}
    if type(entry.get("last_sync_at")) is int:
        out["last_sync_age_seconds"] = stamp - entry["last_sync_at"]
    return out


def _badge(chosen: list[dict], health: list[dict]) -> str:
    """The hook's text: counts, and not one byte a peer chose. No channel, sender, kind,
    id, subject or preview, and no call to make."""
    lines = []
    if chosen:
        counts = {u: sum(one["urgency"] == u for one in chosen) for u in URGENCIES}
        said = ", ".join(f"{counts[u]} {u}" for u in reversed(URGENCIES) if counts[u])
        lines.append(f"[crosswire] {len(chosen)} new for this seat: {said}")
    if health:
        lines.append(f"[crosswire] {len(health)} watcher{'s' if len(health) > 1 else ''} of "
                     "this seat stopped: nothing new reaches this badge until one runs again")
    return "\n".join(lines) + "\n" if lines else ""


def _listener_text(health: dict) -> str:
    seen = ("never read the channel" if health.get("last_sync_at") is None else
            f"last read {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(health['last_sync_at']))}"
            f" ({health['last_sync_age_seconds']}s ago)")
    error = f"; last error: {health['last_error']}" if health.get("last_error") else ""
    return (f"listener #{health['channel']} {health['state']}: pid {health.get('pid')}, "
            f"{seen}{error}\n")


def render(chosen: list[dict], fmt: str, health: list[dict] = ()) -> tuple[str, list[dict]]:
    """The text for `chosen` and the listeners' `health` in `fmt`, and the items it
    surfaces: a hook counts them all in one badge (`_badge`, and says nothing of a
    listener that is well), the other formats name them all."""
    chosen = [{**display(one, single_line=True), "authority": PEER} for one in chosen]
    health = display(health, single_line=True)
    if fmt == "json":
        return json.dumps({"items": chosen, "listeners": list(health)},
                          ensure_ascii=False) + "\n", chosen
    if fmt == "text":
        return ("".join(f"{one['urgency']:<7} #{one['channel']} {one['kind']} from "
                        f"{one['from']} {one['id']} ({PEER}): {one['subject'] or one['preview']}\n"
                        for one in chosen)
                + "".join(_listener_text(one) for one in health)), chosen
    return _badge(chosen, list(health)), chosen


def show(root: str | Path, persona: str, seat: str, *, fmt: str = "hook",
         least: str = "action", mark_seen: bool = False, clock=time.time,
         session: str | None = None) -> str:
    """What `crosswire spool` prints: "" when there is no spool or nothing in it to
    surface. With `session`, that session's spool and the seat's are read as one. A hook
    surfaces due items, and a listener that died or failed and has not been reported;
    json and text also report every listener's health. With `mark_seen`, what a run
    surfaces is marked and stays silent from then on."""
    if fmt not in FORMATS or least not in URGENCIES:
        raise SpoolError(f"format must be one of {FORMATS} and urgency one of {URGENCIES}")
    paths = [spool_path(root, persona, seat, session)] if session is not None else []
    paths.append(spool_path(root, persona, seat))
    docs = [(path, found) for path in paths if (found := _document(path)) is not None]
    if not docs:
        return ""
    stamp = int(clock())
    merged: dict[str, dict] = {}
    for _, found in docs:
        for one in found["items"]:
            merged.setdefault(one["id"], one)
    chosen = select(list(merged.values()), least)
    rows = [(path, key, entry) for path, found in docs
            for key, entry in sorted(found["listeners"].items())]
    reports = [(row, _health(*row, stamp)) for row in rows]
    if fmt == "hook":                   # a hook speaks of a listener only once it is down
        reports = [(row, one) for row, one in reports
                   if one["state"] in ("dead", "failed") and row[2].get("nudged_at") is None]
    health = [one for _, one in reports]
    if not chosen and not health:
        return ""
    text, surfaced = render(chosen, fmt, health)
    if mark_seen:
        _mark(docs, {one["id"] for one in surfaced},
              {(path.name, key, entry.get("pid")) for (path, key, entry), _ in reports}
              if fmt == "hook" else set(), stamp)
    return text


def _mark(docs: list[tuple[Path, dict]], ids: set[str], down: set[tuple], stamp: int) -> None:
    """Mark the surfaced items, and the dead listeners a hook reported, in each spool
    that holds them."""
    for path, found in docs:
        with _locked(path):
            now = _document(path)
            if now is None:
                continue
            items = [{**one, "nudged_at": stamp} if one["id"] in ids
                     and one["nudged_at"] is None else one for one in now["items"]]
            heard = {key: {**entry, "nudged_at": stamp}
                     if (path.name, key, entry.get("pid")) in down else entry
                     for key, entry in now["listeners"].items()}
            if items != now["items"] or heard != now["listeners"]:
                _write(path, found["persona"], found["seat"], items, heard,
                       found.get("session_id"))


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """The `spool` command's own flags, shared by the CLI and the launcher's fast path."""
    parser.add_argument("--format", choices=FORMATS, default="hook",
                        help="hook: one line per item, at most 5 and a count of the rest "
                             "(default); json; text (both with each listener's health)")
    parser.add_argument("--urgency", choices=URGENCIES, default="action",
                        help="the least urgency shown: blocker shows blockers only, fyi "
                             "everything (default: action, so action and blocker)")
    parser.add_argument("--mark-seen", action="store_true",
                        help="mark what is printed as surfaced: later runs leave it out")
    parser.add_argument("--session-id",
                        help=f"also read this session's spool (or {origin.SESSION_ENV}, "
                             "else the harness's own)")


def main(argv: list[str] | None = None, *, prog: str = "crosswire spool") -> int:
    """`crosswire spool` on its own, for the launcher's fast path: the profile flags it
    needs, read as the CLI reads them (a flag, else its variable, else the default)."""
    parser = argparse.ArgumentParser(prog=prog, description=__doc__.split("\n\n")[0])
    parser.add_argument("--home", help=f"identity directory (or {HOME_ENV})")
    parser.add_argument("--identity", "--persona", dest="identity",
                        help=f"persona (or {IDENTITY_ENV}; default: {DEFAULT_NAME})")
    parser.add_argument("--seat", help=f"seat (or {SEAT_ENV}; default: the persona)")
    add_arguments(parser)
    args = parser.parse_args(argv)
    persona = args.identity or os.environ.get(IDENTITY_ENV) or DEFAULT_NAME
    root = args.home or os.environ.get(HOME_ENV) or DEFAULT_HOME
    try:
        sys.stdout.write(show(root, persona, args.seat or os.environ.get(SEAT_ENV) or persona,
                              fmt=args.format, least=args.urgency, mark_seen=args.mark_seen,
                              session=origin.session_id(given=args.session_id)))
    except (NostrError, OSError) as exc:
        print(f"error: {safe_text(str(exc), single_line=True)}", file=sys.stderr)
        return 1
    return 0


# ------------------------------------------------------------------------ listen
@contextlib.contextmanager
def _stoppable() -> Iterator[None]:
    """SIGINT and SIGTERM raise `Stopped` while this holds (in the main thread, the only
    one a signal handler runs in), even where the shell that started it ignores SIGINT,
    as one does for a background job; the previous handlers come back after."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(signum, _frame):
        raise Stopped(f"stopped by {signal.Signals(signum).name}")

    saved = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)


def transient(exc: BaseException) -> bool:
    """A failure that dialling again can mend: the connection dropped, could not be
    made, the relay stopped answering in time, or it asked this client to slow down
    (a `rate-limited:` refusal, NIP-01's prefix for exactly that). Any other refusal
    (membership, a CLOSED subscription), a misbehaving relay or a history it cannot
    page is not one."""
    from ..protocol.relay import (
        EventTooLargeForRelay,
        HistoryTruncated,
        RelayAdminError,
        RelayError,
        RelayProtocolError,
        RelayRejected,
    )
    from ..protocol.ws import CleartextRefused, WebSocketError
    if isinstance(exc, CleartextRefused):
        return False
    if isinstance(exc, (WebSocketError, ConnectionError, TimeoutError)):
        return True
    if isinstance(exc, RelayRejected) and exc.prefix == "rate-limited":
        return True                         # the backoff is what it asks for
    return isinstance(exc, RelayError) and not isinstance(exc, (
        RelayRejected, HistoryTruncated, RelayProtocolError, EventTooLargeForRelay,
        RelayAdminError))


def listen(args) -> dict:
    """`crosswire listen`: see the module docstring. Ends when the timeout passes,
    when a signal stops it, or, with `--once`, once an item that was not in the spool
    when it started is there (exit 1 if the timeout passes first), whichever writer of
    the spool put it there: an MCP server watching the same channel may spool it first.
    `spooled` lists those ids, and a wake prints their spool `items` too. A dropped
    connection is dialled again with backoff (`RECONNECT_FIRST_SECONDS` doubling to
    `RECONNECT_MAX_SECONDS`) unless `--once` or `--no-reconnect`, which end on it with
    the error."""
    from ..cli import commands as cli
    from ..mcp import server as mcp
    from ..protocol.backend import BUS, NostrRelayChannelBackend, Relevance, kept, own_ids
    from .identity import home
    from .profile import Trust

    root, persona, seat = home(args.home), args.identity, cli._seat(args)
    me = origin.session_id(given=args.session_id)
    path = spool_path(root, persona, seat, me)
    call = mcp._Call(root=root, persona=persona, trust=args.trust, topic=args.topic_trust,
                     timeout_seconds=args.timeout_seconds)
    where = mcp._resolve(call, args.channel)
    channel = where.topic or where.channel
    if channel == BUS and call.trust:           # as a server started with no flags names it
        plain = mcp._bus(mcp._Call(root=root, persona=persona))
        channel = mcp._bus_id(call, Trust.load(call.trust).campaign, plain)
    ctx = call.parse(["watch"], options=[("seat", seat)], scope=where.flags,
                     positionals=[BUS])
    relevance = {"for_me": not args.include_broadcasts, "kinds": cli._kinds(args),
                 "session_id": me, "harness": origin.harness()}
    label = mcp._labels(call)
    deadline = None if args.listen_seconds is None else time.monotonic() + args.listen_seconds
    redial = not (args.once or args.no_reconnect)
    out: dict = {"channel": channel, "seat": seat, "spool": str(path), "spooled": [],
                 "ended": "timed_out"}
    if me is not None:
        out["session_id"] = me
    health = {"pid": os.getpid(), "host": host(), "connected": False,
              "started_at": int(time.time()), "last_sync_at": None, "last_error": None,
              "reconnects": 0, "ended": None}

    def record(**changes) -> None:
        health.update(changes)
        record_listener(path, persona, seat, channel, dict(health), session=me)

    rejected: dict[str, str] = {}
    notices: list[str] = []
    delay = RECONNECT_FIRST_SECONDS
    baseline = {one["id"] for one in read(path) if one["channel"] == channel}
    with _stoppable():
        try:
            record()
            while True:
                try:
                    with cli._session(ctx) as session:
                        try:
                            keep = Relevance(seat, session.pubkey, **relevance)
                            backend = NostrRelayChannelBackend(session, session_id=me)
                            passes = backend.tail(BUS, seat, deadline=deadline)
                            with contextlib.closing(passes):
                                for unsettled, signed in passes:
                                    pending = kept(unsettled, own_ids(signed, me),
                                                   keep if keep.filters else None)
                                    for ident, why in session.rejected:  # said once, dropped
                                        if ident not in rejected:
                                            rejected[ident] = why
                                            why = safe_text(why, single_line=True)
                                            print(f"crosswire listen: skipped {ident}: {why}",
                                                  file=sys.stderr)
                                    session.rejected.clear()
                                    health.update(connected=True, last_sync_at=int(time.time()))
                                    items = [item(m, channel, label(m.author)) for m in pending]
                                    reconcile(path, persona, seat, channel, items,
                                              listener=dict(health), session=me,
                                              alive={m.id for m in unsettled})
                                    delay = RECONNECT_FIRST_SECONDS
                                    new = [one for one in items if one["id"] not in baseline
                                           and one["id"] not in out["spooled"]]
                                    out["spooled"] += [one["id"] for one in new]
                                    if args.once and new:
                                        out["ended"] = "woke"
                                        out["items"] = new
                                        break
                        finally:
                            notices += [n for n in session.relay.notices if n not in notices]
                    break
                except Stopped:
                    raise
                except (NostrError, OSError) as exc:
                    if not (redial and transient(exc)):
                        raise
                    left = None if deadline is None else deadline - time.monotonic()
                    wait = delay if left is None else max(0.0, min(delay, left))
                    record(connected=False, last_error=f"{type(exc).__name__}: {exc}",
                           reconnects=health["reconnects"] + 1)
                    reason = safe_text(str(exc), single_line=True)
                    print(f"crosswire listen: {reason}; dialling again in {wait:g}s",
                          file=sys.stderr)
                    time.sleep(wait)
                    if left is not None and left <= delay:
                        break                       # the timeout came first
                    delay = min(2 * delay, RECONNECT_MAX_SECONDS)
        except Stopped as exc:
            out["ended"] = "stopped"
            print(f"crosswire listen: {safe_text(str(exc), single_line=True)}", file=sys.stderr)
        except (NostrError, OSError) as exc:
            record(connected=False, last_error=f"{type(exc).__name__}: {exc}", ended="failed")
            raise
        with contextlib.suppress(Stopped):      # a second signal while it says it ended
            record(connected=False, ended=out["ended"])
    if health["reconnects"]:
        out["reconnects"] = health["reconnects"]
    if rejected:
        out["rejected"] = [{"id": ident, "reason": why} for ident, why in rejected.items()]
    if notices:
        out["relay_notices"] = notices
    if args.once and not out["spooled"]:
        out["_exit"] = 1
    return out
