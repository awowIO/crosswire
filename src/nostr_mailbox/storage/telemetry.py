"""Local MCP usage telemetry: one JSON line per logical JSON-RPC message an MCP server
answered or refused (`crosswire mcp` on stdio or `--http`, and the console's `/mcp`),
appended to `mcp-usage.jsonl`; and `crosswire telemetry`, its summary.

Where. CROSSWIRE_TELEMETRY_PATH, else `$XDG_STATE_HOME/crosswire/mcp-usage.jsonl`, else
`~/.local/state/crosswire/mcp-usage.jsonl`. Its directory is made 0700 and refused unless
it is this user's and 0700. The file is opened append-only, never through a symlink and
never blocking on a FIFO, and refused unless it is a regular file of this user, mode
0600, with one link. Several servers append to it at once under an flock of the file.
CROSSWIRE_NO_TELEMETRY=1 writes nothing.

What a record holds (`FIELDS`) and nothing else: when (`ts`, UTC); the `transport`; who
called (`harness`, `client`: the MCP client's `clientInfo.name` as a slug, `session`);
the `method` and `tool` from fixed sets (any other is `other`); the `channel` (one the
server resolved, or one this home holds: a typo or a pasted secret is `other`); the
`outcome` and its `error_code`; `duration_ms`; and sizes: `request_bytes` (the JSON
read), `text_bytes` (a tool result's text), `structured_bytes` (its structuredContent),
`total_response_bytes` (the JSON written; framing excluded), `row_count` (the rows a page
carried, or the tools a catalog offered), `estimated_tokens`, and the server's `results`
mode. No argument, body, subject, message id, cursor, URL, header, bearer, key or
exception text is written. An HTTP session is a random tag the server made for it, never
its Mcp-Session-Id. Nothing here rotates or prunes the file.

A record that cannot be written (the directory or file is not private, the disk is full)
leaves the call's answer as it was: the first failure of each kind is said on stderr
with its reason, and the next record that lands carries how many were dropped
(`dropped`)."""
from __future__ import annotations

import json
import math
import os
import stat
import sys
import threading
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path

from ..cli.output import safe_text
from ._files import PRIVATE, NotPrivate, make_private_dirs, require_private_dirs

PATH_ENV, NO_TELEMETRY_ENV = "CROSSWIRE_TELEMETRY_PATH", "CROSSWIRE_NO_TELEMETRY"
FILE_NAME = "mcp-usage.jsonl"
SCHEMA = 1
FIELDS = ("v", "ts", "transport", "harness", "client", "session", "method", "tool",
          "channel", "outcome", "error_code", "duration_ms", "request_bytes", "text_bytes",
          "structured_bytes", "total_response_bytes", "row_count", "estimated_tokens",
          "results")
# What ended a call short of its answer: counted as errors in a summary. `cancelled`,
# `no_reply` (a notification) and `disconnected` (the client left) are not the server's.
FAILURES = frozenset({"tool_error", "rpc_error", "refused", "internal_error"})
# estimated_tokens is total_response_bytes / BYTES_PER_TOKEN. Crosswire's own replies
# measured 4.0 bytes per o200k_base token (tools/list, a six-channel mailbox_list and an
# empty watch: 6,562 bytes, 1,642 tokens, in the MCP telemetry audit). It is an estimate:
# the standard library carries no tokenizer, and what a provider bills depends on what
# the client puts in the model's context.
BYTES_PER_TOKEN = 4.0
TOKEN_NOTE = (f"estimated_tokens = total_response_bytes / {BYTES_PER_TOKEN} (o200k_base "
              "measured 4.0 bytes per token on crosswire's replies); billed tokens depend on "
              "what the client puts in context")


def path(env: Mapping[str, str] = os.environ) -> Path:
    """Where records go: CROSSWIRE_TELEMETRY_PATH, else under XDG_STATE_HOME (when it
    names an absolute directory), else under ~/.local/state."""
    named = (env.get(PATH_ENV) or "").strip()
    if named:
        return Path(named).expanduser()
    state = (env.get("XDG_STATE_HOME") or "").strip()
    base = Path(state) if state and Path(state).is_absolute() else Path.home() / ".local/state"
    return base / "crosswire" / FILE_NAME


def disabled(env: Mapping[str, str] = os.environ) -> bool:
    """CROSSWIRE_NO_TELEMETRY set to anything but empty, 0, false or no."""
    return (env.get(NO_TELEMETRY_ENV) or "").strip().lower() not in ("", "0", "false", "no")


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def tokens(response_bytes: int | None) -> int:
    return math.ceil((response_bytes or 0) / BYTES_PER_TOKEN)


def _require_private_file(fd: int, where: Path) -> None:
    if os.name != "posix":
        return
    info = os.fstat(fd)
    mode = stat.S_IMODE(info.st_mode)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or mode & 0o077):
        raise NotPrivate(
            f"{where} is mode {mode:04o}, owner uid {info.st_uid}, {info.st_nlink} link(s)"
            f"{'' if stat.S_ISREG(info.st_mode) else ', not a regular file'}; the telemetry "
            f"file must be a regular file of this user, 0600, with one link. Nothing was "
            f"written (chmod 600 {where})")


def _append(where: Path, line: bytes) -> None:
    make_private_dirs(where.parent)
    require_private_dirs(where.parent)
    flags = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    fd = os.open(where, flags, PRIVATE)
    try:
        _require_private_file(fd, where)
        if os.name == "posix":
            import fcntl  # POSIX; imported where it is used
            fcntl.flock(fd, fcntl.LOCK_EX)
        view = memoryview(line)
        while view:
            view = view[os.write(fd, view):]
    finally:
        os.close(fd)                            # and with it the flock


class _Sink:
    """Appends records, one line each, from any thread of this process."""

    def __init__(self):
        self._lock = threading.Lock()
        self._dropped = 0
        self._said: set[str] = set()

    def append(self, record: dict) -> bool:
        where = path()
        with self._lock:
            if self._dropped:
                record = {**record, "dropped": self._dropped}
            line = json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n"
            try:
                _append(where, line.encode())
            except (OSError, NotPrivate) as exc:
                self._dropped += 1
                reason = f"{type(exc).__name__}: {exc}"
                if reason not in self._said:
                    self._said.add(reason)
                    print(safe_text(
                        f"crosswire telemetry: a usage record was not written to {where} "
                        f"({reason}); the call was answered as usual, and the next record "
                        f"written says how many were dropped ({self._dropped} so far)",
                        single_line=True), file=sys.stderr)
                return False
            self._dropped = 0
            return True


_SINK = _Sink()


def record(fields: Mapping) -> bool:
    """Append one record: `fields` keyed by `FIELDS` (a missing one is null), with `v`,
    `ts` and `estimated_tokens` filled in. False when it was not written."""
    if disabled():
        return False
    out = {name: fields.get(name) for name in FIELDS}
    out["v"], out["ts"] = SCHEMA, fields.get("ts") or now()
    out["estimated_tokens"] = tokens(out["total_response_bytes"])
    return _SINK.append(out)


# ------------------------------------------------------------------- the summary
def read(where: Path) -> tuple[list[dict], int]:
    """The records in `where`, and how many lines are not one (a torn or foreign line)."""
    records, unreadable = [], 0
    with open(where, encoding="utf-8", errors="replace") as fh:
        if os.name == "posix":
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH)     # no writer's line read half-written
        for line in fh:
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                unreadable += 1
                continue
            if isinstance(value, dict) and value.get("v") == SCHEMA:
                records.append(value)
            else:
                unreadable += 1
    return records, unreadable


def instant(text: str) -> datetime:
    """An ISO 8601 date or time, UTC unless it names a zone."""
    value = datetime.fromisoformat(text.strip())
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _percentile(ordered: list[float], pct: int) -> float | None:
    """Nearest rank: the smallest value at or above `pct`% of them."""
    if not ordered:
        return None
    return ordered[max(0, math.ceil(pct / 100 * len(ordered)) - 1)]


def _total(group: list[dict], key: str) -> int:
    return sum(r[key] for r in group if isinstance(r.get(key), (int, float)))


def _stats(group: list[dict]) -> dict:
    durations = sorted(r["duration_ms"] for r in group
                       if isinstance(r.get("duration_ms"), (int, float)))
    outcomes = Counter(r.get("outcome") or "unknown" for r in group)
    codes = Counter(str(r["error_code"]) for r in group if r.get("error_code") is not None)
    calls, errors = len(group), sum(n for o, n in outcomes.items() if o in FAILURES)
    estimated = _total(group, "estimated_tokens")
    return {"calls": calls, "errors": errors,
            "error_pct": round(100 * errors / calls, 1) if calls else 0.0,
            "outcomes": dict(outcomes.most_common()), "error_codes": dict(codes.most_common()),
            "latency_ms": {"p50": _percentile(durations, 50), "p95": _percentile(durations, 95),
                           "max": durations[-1] if durations else None},
            "request_bytes": _total(group, "request_bytes"),
            "text_bytes": _total(group, "text_bytes"),
            "structured_bytes": _total(group, "structured_bytes"),
            "total_response_bytes": _total(group, "total_response_bytes"),
            "estimated_tokens": estimated,
            "mean_estimated_tokens": round(estimated / calls, 1) if calls else 0.0}


def _grouped(records: Iterable[dict], key: str, *, unknown: str | None = None) -> dict:
    """Stats per value of `key`, costliest first. Records without one are left out, or
    gathered under `unknown` when given."""
    groups: dict[str, list[dict]] = {}
    for r in records:
        value = r.get(key)
        if value is None:
            if unknown is None:
                continue
            value = unknown
        groups.setdefault(str(value), []).append(r)
    stats = {name: _stats(group) for name, group in groups.items()}
    return dict(sorted(stats.items(),
                       key=lambda item: (-item[1]["estimated_tokens"], -item[1]["calls"],
                                         item[0])))


def summary(where: str | Path | None = None, *, since: datetime | None = None) -> dict:
    """What `crosswire telemetry` prints: totals, then calls, errors, latency and
    byte/token cost by tool, channel, harness, transport and method."""
    where = Path(where).expanduser() if where else path()
    if not where.exists():
        return {"path": str(where), "records": 0,
                "note": "no usage recorded at this path yet: a crosswire MCP server appends "
                        f"one record per call here (unless {NO_TELEMETRY_ENV}=1)"}
    records, unreadable = read(where)
    if since is not None:
        records = [r for r in records if isinstance(r.get("ts"), str)
                   and instant(r["ts"]) >= since]
    return {"path": str(where), "records": len(records), "unreadable_lines": unreadable,
            "since": since.isoformat() if since is not None else None,
            "first": records[0]["ts"] if records else None,
            "last": records[-1]["ts"] if records else None,
            "token_estimate": TOKEN_NOTE,
            "totals": _stats(records),
            "by_tool": _grouped(records, "tool"),
            "by_channel": _grouped(records, "channel"),
            "by_harness": _grouped(records, "harness", unknown="unknown"),
            "by_transport": _grouped(records, "transport", unknown="unknown"),
            "by_method": _grouped(records, "method", unknown="unknown")}
