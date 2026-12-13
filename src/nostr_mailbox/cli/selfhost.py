"""Self-hosting: `relay probe` reads any relay without writing to it, and `relay init`
stands up this repository's Docker Compose relay in one step.

`probe` asks a relay two things and publishes nothing: its NIP-11 document (over HTTPS,
or HTTP to loopback or with `allow_cleartext`), and whether one WebSocket opened to it
is sent a NIP-42 AUTH challenge before anything is said. From those it states whether
the relay is ready for Crosswire's private mode: a blocker is something the client
refuses to work without, a warning something it works around at a cost.

`init` writes `compose.yaml`, `Caddyfile` and `relay.yaml` (the copies in `stack/`,
held byte-identical to `deploy/nostr-relay/` by the test suite) and a 0600 `.env`
holding `RELAY_HOST` and a fresh relay signing key. It is safe to run again: a file
already there is kept unless `force` is given, and an existing signing key is never
replaced, with `force` or without. Everything is checked before the first byte is
written, so a refused run leaves the directory as it found it. Starting the stack
(`compose_up`), waiting for its gates (`wait_for_gates`) and enrolling the operator
are separate steps the CLI runs in order."""
from __future__ import annotations

import contextlib
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ..crypto.event import HEX64
from ..errors import NostrError
from ..protocol import ws
from ..protocol.relay import (
    EVENT_ENVELOPE_BYTES,
    PAGE_LIMIT,
    RelayError,
    RelayInfo,
    RelayTimeout,
    fetch_info,
    http_origin,
    listen_for_challenge,
    page_limit_for,
)
from ..storage._files import write_private
from ..storage.profile import MAX_EVENT_BYTES

STACK = Path(__file__).with_name("stack")
STACK_FILES = ("compose.yaml", "Caddyfile", "relay.yaml")
ENV_FILE = ".env"
DATA_DIR = "data"
DEFAULT_DIR = "crosswire-relay"
# compose.yaml runs the relay as `user: "65532:65532"`; the test suite holds the two
# together. On Linux its bind-mounted data directory must belong to that UID.
RELAY_UID = 65532
# One NIP-11 read a second while a fresh stack starts. A refused connection comes back
# at once, so without a pause the wait would spin; a second is the resolution every
# timestamp here has, and nothing beside the image pull and the TLS certificate a cold
# start waits for. The bound that matters is the caller's timeout.
GATE_POLL_S = 1.0
# A DNS name or an IP literal, with an optional port: what Caddy serves as its site
# address and the relay puts in `wss://…`. Nothing a .env line could be broken by.
_HOST = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
                   r"(?::[0-9]{1,5})?$")
# The NIPs a probe reports on, and what each is for here.
PROBED_NIPS = {42: "authentication", 43: "membership and invite claims",
               29: "groups (topics)", 86: "relay management API"}
ENV_HEADER = (
    "# The relay's settings for compose.yaml, written by `crosswire relay init`.\n"
    "# RELAY_SIGNING_KEY is the relay's own signing key (its NIP-11 `self`), not an\n"
    "# operator key. Keep this file at mode 0600, in the host's secret backup, and out\n"
    "# of Git: a lost key changes the relay's identity, a leaked one lets anyone sign as\n"
    "# the relay.\n")


class SelfHostError(NostrError):
    """A self-hosting step that cannot go ahead as asked."""


# ------------------------------------------------------------------------- probe
def probe(url: str, *, timeout_s: float, allow_cleartext: bool = False,
          vpn_only: bool = False, dial_address: str | None = None) -> dict:
    """Whether the relay at `url` is ready for Crosswire's private mode, from its NIP-11
    document and one passive WebSocket. Read-only: nothing is published, and no AUTH,
    REQ or EVENT is sent. A cleartext URL to a host that is not loopback is refused
    before anything is dialled, unless `allow_cleartext`."""
    scheme, host, _, _ = http_origin(url)
    if scheme == "http" and not allow_cleartext and not ws.is_loopback(host):
        raise ws.CleartextRefused(
            f"{url} is cleartext to a host that is not loopback; probe its wss:// URL, or "
            "pass --allow-cleartext for a relay reached over a private network. Nothing "
            "was dialled")
    parts = urlsplit(url)
    nip11_url = f"{scheme}://{parts.netloc}{parts.path or '/'}"
    info, nip11_error = None, None
    try:
        info = fetch_info(url, timeout_s=timeout_s, allow_cleartext=allow_cleartext,
                          vpn_only=vpn_only, dial_address=dial_address)
    except RelayError as exc:
        nip11_error = str(exc)
    try:
        socket = listen_for_challenge(url, timeout_s=timeout_s,
                                      allow_cleartext=allow_cleartext, vpn_only=vpn_only,
                                      dial_address=dial_address)
    except ws.WebSocketError as exc:
        socket = {"challenge_on_connect": False, "waited_seconds": None, "heard": [],
                  "closed_by_relay": False, "error": str(exc)}
    flags = _flags(info, nip11_error, socket)
    page_limit = event_cap = None
    if info is not None:
        with contextlib.suppress(RelayError):     # max_limit < 1: flagged as a blocker
            page_limit = page_limit_for(info.max_limit)
        length = info.max_message_length
        event_cap = (MAX_EVENT_BYTES if length is None
                     else min(MAX_EVENT_BYTES, length - EVENT_ENVELOPE_BYTES))
    return {
        "relay": url, "nip11_url": nip11_url,
        "ready_for_private_mode": not any(f["severity"] == "blocker" for f in flags),
        "nip11": None if info is None else {
            "name": info.name, "software": info.software, "version": info.version,
            "auth_required": info.auth_required,
            "membership_required": info.membership_required,
            "supported_nips": list(info.supported_nips), "max_limit": info.max_limit,
            "max_message_length": info.max_message_length, "self": info.self_pubkey},
        "nip11_error": nip11_error,
        "nips": None if info is None else {
            f"NIP-{nip}": info.advertises(nip) for nip in PROBED_NIPS},
        "websocket": socket,
        "client_would_use": {"page_limit": page_limit, "event_cap_bytes": event_cap},
        "flags": flags,
        "published": "nothing: one NIP-11 read and one WebSocket that sent no message",
    }


def _flags(info: RelayInfo | None, nip11_error: str | None, socket: dict) -> list[dict]:
    flags: list[dict] = []

    def flag(severity: str, what: str, why: str) -> None:
        flags.append({"severity": severity, "what": what, "why": why})

    challenged = socket["challenge_on_connect"]
    if info is None:
        flag("blocker", "the NIP-11 document cannot be read",
             f"{nip11_error}. The client reads a relay's gates and limits from it, and "
             "pages history and publishes only under what it says")
    else:
        if not info.auth_required:
            flag("blocker", "auth_required is not advertised",
                 "a relay that does not require NIP-42 authentication lets a socket read "
                 "before it has proved any key")
        if not info.membership_required:
            flag("blocker", "membership_required is not advertised",
                 "an authenticated key that was never invited may read and write: the "
                 "relay is not private, and `relay join` will not spend an invite on it")
    if not challenged:
        said = socket.get("error") or (
            f"it closed the socket first ({socket['closed_by_relay']})"
            if socket.get("closed_by_relay") else
            f"nothing arrived within {socket['waited_seconds']}s")
        flag("blocker", "no NIP-42 AUTH challenge on connect",
             f"{said}. The client answers the relay's challenge before it does anything "
             "else, and does not use a relay that sends none")
    if info is None:
        return flags
    if not info.advertises(42):
        flag("note" if challenged else "warning", "NIP-42 is not in supported_nips",
             "the relay challenged anyway, which is what counts" if challenged else
             "nor did a challenge arrive")
    if not info.advertises(43):
        flag("warning", "NIP-43 is not in supported_nips",
             "invite claims (`relay join`, join links) may not be honoured; members "
             "would then be enrolled through the relay's own admin CLI (`relay add`)")
    if not info.advertises(29):
        flag("warning", "NIP-29 is not in supported_nips",
             "topics (`topic create`) are NIP-29 groups; the bus and inbox do not need it")
    if not info.advertises(86):
        flag("note", "NIP-86 is not in supported_nips",
             "Crosswire does not use it; membership is managed through member claims "
             "or the relay's own admin CLI")
    if info.max_limit is None:
        flag("warning", "max_limit is not advertised",
             f"history is read in pages of {PAGE_LIMIT}; a relay that silently serves "
             "fewer per page could hide events of a busy second from a history read, "
             "and nothing on the client can see that")
    elif info.max_limit < 1:
        flag("blocker", f"max_limit {info.max_limit}",
             "a page that holds no event cannot be read")
    elif info.max_limit < PAGE_LIMIT:
        flag("warning", f"max_limit {info.max_limit:,} is below {PAGE_LIMIT:,}",
             f"history is read in pages of {info.max_limit:,}; {info.max_limit:,} or more "
             "matching events inside one second cannot be paged past, and such a read "
             "fails (HistoryTruncated) rather than return a partial history")
    length = info.max_message_length
    needed = MAX_EVENT_BYTES + EVENT_ENVELOPE_BYTES
    if length is None:
        flag("note", "max_message_length is not advertised",
             f"events are capped at the campaign's own {MAX_EVENT_BYTES:,} bytes")
    elif length < needed:
        room = length - EVENT_ENVELOPE_BYTES
        flag("warning", f"max_message_length {length:,} is below {needed:,}",
             f"an event is capped at {max(room, 0):,} bytes here instead of the campaign's "
             f"{MAX_EVENT_BYTES:,} ({EVENT_ENVELOPE_BYTES} bytes go to the EVENT envelope); "
             "a larger post fails before it is sent, so put its body in a blob")
    return flags


def render_probe(report: dict) -> str:
    """The probe report for a person: the verdict first, then what it rests on."""
    lines: list[str] = []
    blockers = [f for f in report["flags"] if f["severity"] == "blocker"]
    if report["ready_for_private_mode"]:
        lines.append(f"{report['relay']}: READY for Crosswire private mode")
    else:
        lines.append(f"{report['relay']}: NOT READY for Crosswire private mode "
                     f"({len(blockers)} blocker{'s' if len(blockers) != 1 else ''})")
    lines.append("")
    info = report["nip11"]
    lines.append(f"NIP-11 document ({report['nip11_url']})")
    if info is None:
        lines.append(f"  unreadable: {report['nip11_error']}")
    else:
        def yes(value) -> str:
            return "yes" if value else "no"

        use = report["client_would_use"]
        software = " ".join(part for part in (info["software"], info["version"]) if part)
        rows = [("name", info["name"] or "(none)"),
                ("software", software or "(not advertised)"),
                ("auth_required", yes(info["auth_required"])),
                ("membership_required", yes(info["membership_required"])),
                ("max_limit", "(not advertised)" if info["max_limit"] is None
                 else f"{info['max_limit']:,}"),
                ("max_message_length", "(not advertised)"
                 if info["max_message_length"] is None
                 else f"{info['max_message_length']:,}"),
                ("supported_nips", ", ".join(map(str, info["supported_nips"])) or "(none)")]
        rows += [(f"NIP-{nip} {what}", "advertised" if report["nips"][f"NIP-{nip}"]
                  else "not advertised") for nip, what in PROBED_NIPS.items()]
        if use["page_limit"] is not None:
            rows.append(("client page size", f"{use['page_limit']:,} events"))
        if use["event_cap_bytes"] is not None:
            rows.append(("client event cap", f"{use['event_cap_bytes']:,} bytes"))
        width = max(len(name) for name, _ in rows)
        lines += [f"  {name.ljust(width)}  {value}" for name, value in rows]
    lines.append("")
    socket = report["websocket"]
    lines.append("WebSocket (opened, nothing sent)")
    if socket.get("error"):
        lines.append(f"  could not open: {socket['error']}")
    elif socket["challenge_on_connect"]:
        lines.append(f"  NIP-42 AUTH challenge on connect: yes, after {socket['waited_seconds']}s")
    else:
        lines.append(f"  NIP-42 AUTH challenge on connect: no (waited "
                     f"{socket['waited_seconds']}s)")
    for heard in socket.get("heard") or []:
        lines.append(f"  the relay said first: {heard}")
    for severity, title in (("blocker", "Blockers"), ("warning", "Warnings"),
                            ("note", "Notes")):
        picked = [f for f in report["flags"] if f["severity"] == severity]
        if picked:
            lines += ["", title]
            lines += [f"  - {f['what']}: {f['why']}" for f in picked]
    lines += ["", f"Published {report['published']}."]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------- the stack
def relay_url(host: str) -> str:
    return f"wss://{host}"


def check_host(host: str) -> str:
    """`host` if it is a bare DNS name or IP literal (with an optional port)."""
    if "://" in host:
        raise SelfHostError(f"--host takes the bare name the relay is reached at (e.g. "
                            f"relay.example.com), not a URL: {host!r}. Nothing was written")
    if not _HOST.fullmatch(host):
        raise SelfHostError(f"{host!r} is not a DNS name or IP address (with an optional "
                            ":port). Nothing was written")
    return host


@dataclass(frozen=True)
class Step:
    """What `init` does to one file. `text` is what it writes; None writes nothing."""
    name: str
    outcome: str
    text: str | None = None
    exclusive: bool = False         # the file must not exist when it is written
    private: bool = False           # mode 0600


def template(name: str) -> str:
    return (STACK / name).read_text()


def read_env(text: str) -> dict[str, str]:
    """The KEY=VALUE settings of a compose .env (comments and blank lines skipped, one
    layer of matching quotes taken off a value)."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if sep:
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            values[key.strip()] = value
    return values


def _set_line(lines: list[str], key: str, value: str) -> list[str]:
    """`lines` with `key`'s line set to `value`, appended when it has none."""
    out, done = [], False
    for line in lines:
        if line.strip().partition("=")[0].strip() == key and not line.lstrip().startswith("#"):
            if not done:
                out.append(f"{key}={value}")
                done = True
            continue
        out.append(line)
    return out if done else [*out, f"{key}={value}"]


def plan(directory: Path, host: str, *, force: bool) -> list[Step]:
    """What `init` would do to each file in `directory`, or `SelfHostError` naming why it
    will not. Nothing is written here."""
    steps = []
    for name in STACK_FILES:
        path, text = directory / name, template(name)
        if not path.exists():
            steps.append(Step(name, "written", text, exclusive=True))
        elif not path.is_file():
            raise SelfHostError(f"{path} exists and is not a file. Nothing was written")
        elif path.read_bytes() == text.encode():
            steps.append(Step(name, "unchanged"))
        elif force:
            steps.append(Step(name, "replaced with the shipped template (--force)", text))
        else:
            steps.append(Step(name, "kept: it differs from the shipped template, and "
                                    "--force would replace it"))
    steps.append(_plan_env(directory / ENV_FILE, host, force=force))
    return steps


def _plan_env(path: Path, host: str, *, force: bool) -> Step:
    if not path.exists():
        text = f"{ENV_HEADER}RELAY_HOST={host}\nRELAY_SIGNING_KEY={secrets.token_hex(32)}\n"
        return Step(ENV_FILE, "written with a fresh signing key (mode 0600)", text,
                    exclusive=True, private=True)
    if not path.is_file():
        raise SelfHostError(f"{path} exists and is not a file. Nothing was written")
    held_text = path.read_text()
    held = read_env(held_text)
    key, named = held.get("RELAY_SIGNING_KEY"), held.get("RELAY_HOST")
    if key and not HEX64.fullmatch(key):
        raise SelfHostError(
            f"{path} holds a RELAY_SIGNING_KEY that is not 64 lowercase hex characters. "
            "init never replaces a signing key, even with --force: fix or move that file "
            "yourself. Nothing was written")
    lines, changes = held_text.splitlines(), []
    if not key:
        if not force:
            raise SelfHostError(
                f"{path} has no RELAY_SIGNING_KEY. Pass --force to add a fresh one (nothing "
                "else in the file changes). Nothing was written")
        lines = _set_line(lines, "RELAY_SIGNING_KEY", secrets.token_hex(32))
        changes.append("a fresh signing key added (--force)")
    if named != host:
        if not force:
            raise SelfHostError(
                f"{path} names RELAY_HOST={named or '(unset)'}, not {host}. Pass --force to "
                "change it; its signing key is kept either way. Nothing was written")
        lines = _set_line(lines, "RELAY_HOST", host)
        changes.append(f"RELAY_HOST set to {host} (--force); the signing key kept")
    if not changes:
        return Step(ENV_FILE, "unchanged: its RELAY_HOST matches and its signing key is kept",
                    private=True)
    return Step(ENV_FILE, "; ".join(changes), "\n".join(lines) + "\n", private=True)


def _write_public(path: Path, text: str, *, exclusive: bool) -> None:
    """`text` at `path`, mode 0644 (the relay container reads relay.yaml as UID 65532),
    whole or not at all; under `exclusive` only where nothing is."""
    fd, staged = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "w") as fh:
            os.fchmod(fh.fileno(), 0o644)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if exclusive:
            os.link(staged, path)
        else:
            os.replace(staged, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(staged)


def apply(directory: Path, steps: list[Step]) -> dict[str, str]:
    """Carry out `steps`, and tighten an existing .env that others could read to 0600.
    Returns what happened to each file."""
    directory.mkdir(parents=True, exist_ok=True)
    done = {}
    for step in steps:
        path = directory / step.name
        if step.text is not None:
            if step.private:
                write_private(path, step.text, exclusive=step.exclusive)
            else:
                _write_public(path, step.text, exclusive=step.exclusive)
        outcome = step.outcome
        if step.private and path.stat().st_mode & 0o077:
            os.chmod(path, 0o600)
            outcome += "; its mode tightened to 0600"
        done[step.name] = outcome
    return done


def data_dir(directory: Path, *, platform: str = sys.platform,
             euid: int | None = None) -> str:
    """Make sure the relay's bind-mounted data directory exists, and say how. On Linux
    it must belong to the relay's UID, which takes root: as root it is created that
    way, and otherwise the command that does it is named and nothing is created. Docker
    Desktop maps a bind mount's ownership, so elsewhere it is created as this user."""
    path = directory / DATA_DIR
    if path.is_dir():
        return f"{path} was already there; the relay (UID {RELAY_UID}) writes its store in it"
    if path.exists():
        raise SelfHostError(f"{path} exists and is not a directory. Nothing was started")
    if platform.startswith("linux"):
        if (os.geteuid() if euid is None else euid) != 0:
            raise SelfHostError(
                f"{path} does not exist. On Linux the relay runs as UID {RELAY_UID} and must "
                "own its data directory, and making it so takes root once: "
                f"`sudo install -d -o {RELAY_UID} -g {RELAY_UID} {path}`. Run that, then this "
                "command again. Nothing was started")
        directory.mkdir(parents=True, exist_ok=True)
        path.mkdir(mode=0o700)
        os.chown(path, RELAY_UID, RELAY_UID)
        return f"created {path}, owned by {RELAY_UID}:{RELAY_UID}"
    directory.mkdir(parents=True, exist_ok=True)
    path.mkdir(mode=0o700)
    return (f"created {path} (Docker Desktop maps a bind mount's ownership; on Linux it would "
            f"have to belong to UID {RELAY_UID})")


def require_docker() -> str:
    found = shutil.which("docker")
    if found is None:
        raise SelfHostError("--up runs `docker compose`, and there is no `docker` on PATH. "
                            "Install Docker Engine with Compose v2, or leave out --up and "
                            "start the stack yourself. Nothing was written")
    return found


def compose_up(compose_file: Path, *, echo: Callable[[str], object]) -> list[str]:
    """`docker compose -f <compose_file> up -d`, its output passed to `echo` line by line
    as it comes (image pulls take as long as they take; nothing here cuts them off).
    Returns the argv; raises if it fails."""
    argv = ["docker", "compose", "-f", str(compose_file), "up", "-d"]
    shown = " ".join(argv)
    try:
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, errors="replace")
    except OSError as exc:
        raise SelfHostError(f"`{shown}` could not run: {exc}") from exc
    with process:
        for line in process.stdout:
            echo(line)
    if process.returncode != 0:
        raise SelfHostError(f"`{shown}` exited {process.returncode} (its output is on stderr "
                            "above); nothing after it was run")
    return argv


def wait_for_gates(url: str, *, timeout_s: float, poll_s: float = GATE_POLL_S,
                   vpn_only: bool = False) -> dict:
    """Read the relay's NIP-11 document until it advertises both gates (auth_required and
    membership_required), for at most `timeout_s`. Returns that document and how long it
    took; `RelayTimeout` with the last answer seen when it never does."""
    started = time.monotonic()
    deadline, reads, last = started + timeout_s, 0, "no answer yet"
    while (remaining := deadline - time.monotonic()) > 0:
        reads += 1
        try:
            info = fetch_info(url, timeout_s=remaining, vpn_only=vpn_only)
        except RelayError as exc:
            last = str(exc)
        else:
            if info.advertises_private:
                return {"advertised": info.to_dict(), "nip11_reads": reads,
                        "waited_seconds": round(time.monotonic() - started, 3),
                        "poll_seconds": poll_s}
            last = (f"it answered with auth_required {info.auth_required} and "
                    f"membership_required {info.membership_required}")
        time.sleep(max(0.0, min(poll_s, deadline - time.monotonic())))
    raise RelayTimeout(
        f"{url} did not advertise both gates within {timeout_s:g}s ({reads} NIP-11 "
        f"read{'s' if reads != 1 else ''}, one each {poll_s:g}s); the last: {last}")
