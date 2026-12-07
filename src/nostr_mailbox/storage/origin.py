"""Where a post comes from: the `meta` a message carries inside its encrypted payload
(`machine`, `harness`, `session_id`, and who is posting: `owner`, `agent`, `workspace`),
and the session a reader is, worked out from a flag, then the environment, then (under
MCP) the client.

- `machine`: `CROSSWIRE_MACHINE`, else this host's short name.
- `harness`: `CROSSWIRE_HARNESS`, else the MCP client's `clientInfo.name` as a slug,
  else the innermost harness this process runs under (`CODEX_THREAD_ID` or
  `CODEX_SANDBOX` codex; `CLAUDECODE` or any `CLAUDE_CODE_*` claude-code;
  `ANTIGRAVITY_AGENT` antigravity), else `cli`.
- `session_id`: `--session-id` or `CROSSWIRE_SESSION_ID`, else the innermost harness's
  own variable (`HARNESS_SESSION_ENVS` — a nested Claude Code or Codex process never
  inherits an outer `ANTIGRAVITY_CONVERSATION_ID`), else what the caller falls back to
  (an MCP stdio server's id for its process).
- `owner`: whose seat this is, as a person reads it: what the caller was given, else
  `CROSSWIRE_OWNER`, else the display name saved on the seat (`identity.display_name`).
  Never guessed: a seat that declared none sends none.
- `agent`: this session's role or handle: what the caller was given (`--agent`, a
  client's own), else `CROSSWIRE_AGENT`, else the handle saved for this session
  (`identity.session_agent`), else the seat the launcher named (`NOSTR_MAILBOX_SEAT`,
  when it is not just the identity's name), else, for a session on this machine that
  has an id, `codename`: two words worked out from the id, the same for every post of
  that session and with nothing to store. A person at a terminal has no session and so
  no agent.
- `workspace`: `CROSSWIRE_WORKSPACE`, else `<repo>@<branch>` of the Git repository the
  working directory is in (`git_workspace`: two small files read, no `git` run), else
  none.

The three that say who (`who`) are a seat's own word, as `machine` and `harness` are:
a reader shows them as what the author said, never as proof. What this process's
environment and working directory say holds for a caller on this machine only
(`local`): a server answering clients elsewhere (`mcp --http`, a gateway) would label
every one of them as itself, so there only what the caller was given, and what is saved
in the home it acts in, count.

`CROSSWIRE_NO_META` (or `--no-meta`) sends no `meta` at all. `CROSSWIRE_META_KEYS` names
the only keys a post carries (`machine,harness,session_id` is the v0.4 shape, for a room
with readers that refuse a key they do not know). A reader's session never depends on
either: it decides which of this key's posts are this session's own.

Standard library only, and nothing from this package at the top: the launcher's `spool`
fast path imports it, so it loads nothing there beyond `os` and `re`."""
from __future__ import annotations

import os
import re
from collections.abc import Mapping

# The v0.4 keys, then (v0.5) the three that say who is posting. A reader of an earlier
# version refuses a message whose meta names a key it does not know.
WHERE_KEYS = ("machine", "harness", "session_id")
WHO_KEYS = ("owner", "agent", "workspace")
META_KEYS = (*WHERE_KEYS, *WHO_KEYS)
META_MAX_CHARS = 128
NO_META_ENV = "CROSSWIRE_NO_META"
META_KEYS_ENV = "CROSSWIRE_META_KEYS"
OWNER_ENV, AGENT_ENV, WORKSPACE_ENV = ("CROSSWIRE_OWNER", "CROSSWIRE_AGENT",
                                       "CROSSWIRE_WORKSPACE")
AGENT_NAME_ENV = "CROSSWIRE_AGENT_NAME"
CONTEXTFEED_STATE_ENV = "CONTEXTFEED_STATE_DIR"
CONTEXTFEED_FILE = "session-identities.json"
# The most of Contextfeed's file that is read: 64 KiB. One session's entry is some 300
# bytes, so that is about two hundred sessions enrolled at once on one machine.
CONTEXTFEED_MAX_BYTES = 64 * 1024
_CONTEXTFEED_SAID: set[str] = set()
MACHINE_ENV, HARNESS_ENV, SESSION_ENV = ("CROSSWIRE_MACHINE", "CROSSWIRE_HARNESS",
                                         "CROSSWIRE_SESSION_ID")
HARNESS_SESSION_ENVS = ("CODEX_THREAD_ID", "CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID",
                        "ANTIGRAVITY_CONVERSATION_ID")
_OWN_SESSION_ENVS: dict[str, tuple[str, ...]] = {
    "codex": ("CODEX_THREAD_ID",),
    "claude-code": ("CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID"),
    "antigravity": ("ANTIGRAVITY_CONVERSATION_ID",),
}
# Contextfeed writes short harness prefixes (`agy:<id>`, `claude:<id>`) in its client-side
# session-identities.json; Crosswire maps its canonical harness names to both forms.
_CONTEXTFEED_HARNESS_ALIASES: dict[str, tuple[str, ...]] = {
    "antigravity": ("antigravity", "agy"),
    "claude-code": ("claude-code", "claude"),
    "codex": ("codex",),
}
# Every variable this module reads, but the open-ended CLAUDE_CODE_* family and
# XDG_STATE_HOME (read only while CONTEXTFEED_STATE_DIR is unset): what a test clears, or
# sets, so that the shell it runs in decides nothing.
ENVIRONMENT = (NO_META_ENV, MACHINE_ENV, HARNESS_ENV, SESSION_ENV, *HARNESS_SESSION_ENVS,
               "ANTIGRAVITY_AGENT", "CLAUDECODE", "CODEX_SANDBOX", META_KEYS_ENV, OWNER_ENV,
               AGENT_ENV, AGENT_NAME_ENV, WORKSPACE_ENV, CONTEXTFEED_STATE_ENV)
_NOT_SLUG = re.compile(r"[^a-z0-9]+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_SHA = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")       # a detached HEAD: SHA-1 or SHA-256
# The longest line read from a repository's own files (`.git`, `HEAD`, `commondir`): a
# path or a ref name, and neither outgrows PATH_MAX (4,096 on Linux, less elsewhere).
_GIT_LINE_CHARS = 4096
_SHORT_SHA = 7                      # Git's own default abbreviation of a commit id
# A session's `codename`: one of each, chosen by its id. Plain words, a-z only.
_ADJECTIVES = (
    "amber", "brisk", "calm", "clear", "crisp", "deft", "eager", "even", "fair", "firm",
    "fleet", "glad", "keen", "kind", "light", "lucid", "mild", "neat", "nimble", "noble",
    "plain", "prime", "quick", "quiet", "ready", "sharp", "sleek", "solid", "sound", "spry",
    "steady", "still", "tidy", "true", "vivid", "warm", "wise", "brave", "bright", "bold")
_NOUNS = (
    "alder", "aspen", "badger", "birch", "bison", "cedar", "crane", "egret", "falcon",
    "finch", "gecko", "hare", "hazel", "heron", "ibex", "ibis", "kestrel", "larch", "lark",
    "lynx", "maple", "marten", "moose", "newt", "orca", "osprey", "otter", "plover",
    "puffin", "raven", "robin", "rowan", "sable", "seal", "stoat", "tern", "willow", "wren",
    "fox", "elm")


def _set(env: Mapping[str, str], name: str) -> str | None:
    value = (env.get(name) or "").strip()
    return value or None


def slug(name: str) -> str | None:
    """A client's name as a harness: lowercase, every run of anything but a-z and 0-9
    one `-`, none at either end ("Claude Code" is claude-code). None if nothing is left."""
    return _NOT_SLUG.sub("-", name.lower()).strip("-") or None


def machine(env: Mapping[str, str] = os.environ) -> str | None:
    # imported here: the `spool` fast path never asks for a machine
    import socket
    return _set(env, MACHINE_ENV) or socket.gethostname().split(".")[0].strip() or None


def _env_harness(env: Mapping[str, str]) -> str | None:
    """The innermost harness signaled by environment variables: Codex and Claude Code
    can run as children of Antigravity and inherit its variables, so they win over it."""
    if _set(env, "CODEX_THREAD_ID") or _set(env, "CODEX_SANDBOX"):
        return "codex"
    if _set(env, "CLAUDECODE") or any(name.startswith("CLAUDE_CODE_") for name in env):
        return "claude-code"
    if _set(env, "ANTIGRAVITY_AGENT"):
        return "antigravity"
    return None


def harness(env: Mapping[str, str] = os.environ, *, client: str | None = None) -> str:
    """The harness this process posts from: see the module docstring."""
    named = _set(env, HARNESS_ENV)
    if named:
        return named
    if client and slug(client):
        return slug(client)
    return _env_harness(env) or "cli"


def session_id(env: Mapping[str, str] = os.environ, *, given: str | None = None,
               fallback: str | None = None) -> str | None:
    """This session's id: `given` (a `--session-id` flag), else CROSSWIRE_SESSION_ID,
    else this harness's own session variable (never stealing an outer Antigravity
    conversation id when running under Claude Code or Codex), else `fallback`."""
    if given is not None and given.strip():
        return given.strip()
    explicit = _set(env, SESSION_ENV)
    if explicit:
        return explicit
    detected = _env_harness(env)
    candidates = _OWN_SESSION_ENVS.get(detected or "", HARNESS_SESSION_ENVS)
    for name in candidates:
        if _set(env, name):
            return _set(env, name)
    return fallback


def _said(value: str | None) -> str | None:
    """A name as it was given: trimmed, or None when nothing is left."""
    return (value or "").strip() or None


def codename(session: str) -> str:
    """The handle of a session nobody named: `<adjective>-<noun>`, worked out from its
    id, so every post of the session carries the same one and a reader can work it out
    for a message that carries none. It reads better than the id; it identifies no more
    (two sessions can share one, and the id still tells them apart)."""
    import hashlib
    digest = hashlib.sha256(session.encode()).digest()
    return (f"{_ADJECTIVES[digest[0] % len(_ADJECTIVES)]}-"
            f"{_NOUNS[digest[1] % len(_NOUNS)]}")


def contextfeed_path(env: Mapping[str, str] = os.environ) -> str:
    """Where Contextfeed keeps `session-identities.json`, worked out as Contextfeed itself
    does (its `session_identities_path`): under CONTEXTFEED_STATE_DIR when that is set,
    else `$XDG_STATE_HOME/contextfeed`, else `~/.local/state/contextfeed`."""
    named = _set(env, CONTEXTFEED_STATE_ENV)
    if named:
        return os.path.join(os.path.expanduser(named), CONTEXTFEED_FILE)
    state = os.path.expanduser(_set(env, "XDG_STATE_HOME") or "~/.local/state")
    return os.path.join(state, "contextfeed", CONTEXTFEED_FILE)


def _contextfeed_ignored(path: str, why: str) -> None:
    """Say once per process why a `session-identities.json` that is there labels no post:
    on stderr, where a person or a harness log sees it. The post itself goes out."""
    said = f"crosswire: {path} names no agent or owner here: {why}"
    if said not in _CONTEXTFEED_SAID:
        _CONTEXTFEED_SAID.add(said)
        import sys
        print(said, file=sys.stderr)


def _contextfeed_sessions(path: str) -> dict | None:
    """The `sessions` of the version-1 file at `path`, or None when there is none to
    trust. The file is another program's, so it is read as one: never through a symbolic
    link (O_NOFOLLOW), never waiting on a FIFO (O_NONBLOCK), and only when what was
    opened is a regular file with one name that this user owns and nobody else may read
    or write (`fstat` of the open descriptor: the file checked is the file read). At most
    CONTEXTFEED_MAX_BYTES of it are read, and a longer one is refused whole, not cut. A
    file that is not there is the usual case and says nothing; one that is there and
    refused says why (`_contextfeed_ignored`)."""
    import errno
    import json
    import stat
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        why = ("it is a symbolic link, which is never followed" if exc.errno == errno.ELOOP
               else f"it cannot be opened ({exc.strerror or exc})")
        _contextfeed_ignored(path, why)
        return None
    try:
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            _contextfeed_ignored(path, "it must be a regular file with one name")
            return None
        if os.name == "posix" and (info.st_uid != os.geteuid() or mode & 0o077):
            _contextfeed_ignored(
                path, f"it is mode {mode:04o}, owner uid {info.st_uid}; it must belong to "
                      f"this user (uid {os.geteuid()}) and be 0600 (chmod 600 {path})")
            return None
        raw = bytearray()
        while len(raw) <= CONTEXTFEED_MAX_BYTES:
            chunk = os.read(fd, CONTEXTFEED_MAX_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    except OSError as exc:
        _contextfeed_ignored(path, f"it cannot be read ({exc.strerror or exc})")
        return None
    finally:
        os.close(fd)
    if len(raw) > CONTEXTFEED_MAX_BYTES:
        size = max(info.st_size, len(raw))
        _contextfeed_ignored(
            path, f"it is {size:,} bytes, over the {CONTEXTFEED_MAX_BYTES:,}-byte cap on "
                  f"what is read of it ({100 * size / CONTEXTFEED_MAX_BYTES:.0f}%)")
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        _contextfeed_ignored(path, f"it is not JSON ({exc})")
        return None
    if not isinstance(data, dict) or data.get("version") != 1:
        _contextfeed_ignored(path, "it is not a version 1 session-identities file")
        return None
    sessions = data.get("sessions")
    return sessions if isinstance(sessions, dict) else None


def contextfeed_identity(env: Mapping[str, str] = os.environ, *,
                         harness_name: str | None = None,
                         session: str | None = None) -> tuple[str | None, str | None]:
    """`(handle, owner)` from Contextfeed's local `session-identities.json` (version 1,
    at `contextfeed_path`, read as `_contextfeed_sessions` reads it) for the active
    session `(harness_name, session)`, or `(None, None)`. Never fails a post.

    The entry must be this harness's own and this session's whole id: the key
    `<harness>:<session>`, the harness under the name Crosswire gives it or the one
    Contextfeed does (`_CONTEXTFEED_HARNESS_ALIASES`). No other harness's entry is taken
    for sharing the id, and none for sharing its end: a session is named by the two
    together, and a handle is never lent to a session that did not enrol for it."""
    if not session or not harness_name:
        return None, None
    sessions = _contextfeed_sessions(contextfeed_path(env))
    if sessions is None:
        return None, None
    entry = None
    for alias in _CONTEXTFEED_HARNESS_ALIASES.get(harness_name, (harness_name,)):
        entry = sessions.get(f"{alias}:{session}")
        if isinstance(entry, dict):
            break
    if not isinstance(entry, dict) or entry.get("state") != "active":
        return None, None
    handle = _said(entry.get("handle")) if isinstance(entry.get("handle"), str) else None
    owner = _said(entry.get("owner")) if isinstance(entry.get("owner"), str) else None
    return handle, owner


def owner_of(env: Mapping[str, str] = os.environ, *, given: str | None = None,
             saved: str | None = None, contextfeed: str | None = None,
             local: bool = True) -> str | None:
    """Whose seat this is: `given`, else CROSSWIRE_OWNER (a caller on this machine
    only), else `saved` (the display name kept on the seat), else `contextfeed` (from an
    active Contextfeed enrollment on this machine). None when none says."""
    return (_said(given) or (_set(env, OWNER_ENV) if local else None) or _said(saved)
            or (_said(contextfeed) if local else None))


def agent_of(env: Mapping[str, str] = os.environ, *, given: str | None = None,
             saved: str | None = None, contextfeed: str | None = None,
             seat: str | None = None, session: str | None = None,
             local: bool = True) -> str | None:
    """This session's handle: `given`, else CROSSWIRE_AGENT / CROSSWIRE_AGENT_NAME (a caller
    on this machine only), else `saved` (kept for this session), else `contextfeed` (from an
    active Contextfeed enrollment on this machine), else `seat` (the one its launcher
    named), else, on this machine, the `codename` of `session`. None for a caller with
    no session, and for one elsewhere that named itself nowhere: a browser tab or a
    hosted client is given no name it did not take."""
    env_agent = (_set(env, AGENT_ENV) or _set(env, AGENT_NAME_ENV)) if local else None
    return (_said(given) or env_agent or _said(saved)
            or (_said(contextfeed) if local else None)
            or _said(seat) or (codename(session) if session and local else None))


def _first_line(path: str) -> str | None:
    """The first line of one of a repository's own small files, or None when it cannot
    be read: no repository, no workspace."""
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.readline(_GIT_LINE_CHARS).strip()
    except (OSError, UnicodeDecodeError):
        return None


def _repository(start: str) -> tuple[str, str] | None:
    """The working tree holding `start` and its Git directory: the nearest `.git` at or
    above it, a directory, or the one-line file a linked worktree or submodule has."""
    path = os.path.abspath(start)
    while True:
        dot = os.path.join(path, ".git")
        if os.path.isdir(dot):
            return path, dot
        if os.path.isfile(dot):
            said = _first_line(dot) or ""
            if not said.startswith("gitdir:"):
                return None
            return path, os.path.normpath(os.path.join(path, said[len("gitdir:"):].strip()))
        parent = os.path.dirname(path)
        if parent == path:
            return None
        path = parent


def _one_line(text: str) -> str:
    return " ".join(_CONTROL.sub(" ", text).split())


def git_workspace(cwd: str | None = None) -> str | None:
    """`<repo>@<branch>` of the Git repository `cwd` (default: the working directory)
    is in, read from the repository's own files: no `git` is run, so none need be
    installed and a post waits on no process. The repo is the main working tree's
    directory name, also from a linked worktree; a detached HEAD is named by the start
    of its commit id. None outside a repository, or in one whose files cannot be read
    or say something else: a post never fails for where it was written. GIT_DIR and
    GIT_WORK_TREE are not consulted."""
    try:
        found = _repository(cwd or os.getcwd())
    except OSError:                         # the working directory is gone
        return None
    if found is None:
        return None
    root, git_dir = found
    head = _first_line(os.path.join(git_dir, "HEAD")) or ""
    if head.startswith("ref:"):
        branch = head[len("ref:"):].strip().removeprefix("refs/heads/")
    elif _SHA.fullmatch(head):
        branch = head[:_SHORT_SHA]
    else:
        return None
    shared = _first_line(os.path.join(git_dir, "commondir"))
    if shared:                              # a linked worktree: name the repo it belongs to
        common = os.path.normpath(os.path.join(git_dir, shared))
        repo = (os.path.basename(os.path.dirname(common))
                if os.path.basename(common) == ".git"
                else os.path.basename(common).removesuffix(".git"))
    else:
        repo = os.path.basename(root)
    repo, branch = _one_line(repo), _one_line(branch)
    if not repo or not branch:
        return None
    said = f"{repo}@{branch}"
    # The wire refuses a longer value, and what Git names must not stop a post.
    return said if len(said) <= META_MAX_CHARS else said[:META_MAX_CHARS - 1] + "…"


def workspace_of(env: Mapping[str, str] = os.environ, *, given: str | None = None,
                 cwd: str | None = None, local: bool = True) -> str | None:
    """Where this session works: `given`, else, for a caller on this machine,
    CROSSWIRE_WORKSPACE, else `git_workspace(cwd)`. None when none says."""
    if _said(given) or not local:
        return _said(given)
    return _set(env, WORKSPACE_ENV) or git_workspace(cwd)


def who(env: Mapping[str, str] = os.environ, *, session: str | None = None,
        local: bool = True, owner: str | None = None, agent: str | None = None,
        workspace: str | None = None, saved_owner: str | None = None,
        saved_agent: str | None = None, seat: str | None = None,
        cwd: str | None = None) -> dict[str, str]:
    """Who posts: `owner`, `agent` and `workspace` (the module docstring), each only
    when it has a value. `owner`, `agent` and `workspace` are what the caller was given;
    `saved_owner` and `saved_agent` what the home keeps for this seat and session;
    `seat` the seat its launcher named. `local` is whether the caller shares this
    machine: when it does not, this process's environment and working directory say
    nothing about it."""
    cf_handle, cf_owner = (
        contextfeed_identity(env, harness_name=harness(env), session=session)
        if local and session else (None, None)
    )
    found = {"owner": owner_of(env, given=owner, saved=saved_owner, contextfeed=cf_owner,
                               local=local),
             "agent": agent_of(env, given=agent, saved=saved_agent, contextfeed=cf_handle,
                               seat=seat, session=session, local=local),
             "workspace": workspace_of(env, given=workspace, cwd=cwd, local=local)}
    return {key: value for key, value in found.items() if value}


def switched_on(name: str, env: Mapping[str, str] = os.environ) -> bool:
    """An opt-out a person sets by hand (CROSSWIRE_NO_META, CROSSWIRE_NO_WATCHER,
    CROSSWIRE_NO_TELEMETRY): on when set to anything but empty, 0, false or no."""
    return (env.get(name) or "").strip().lower() not in ("", "0", "false", "no")


def suppressed(env: Mapping[str, str] = os.environ, *, flag: bool = False) -> bool:
    """`--no-meta`, or CROSSWIRE_NO_META switched on."""
    return flag or switched_on(NO_META_ENV, env)


def sent_keys(env: Mapping[str, str] = os.environ) -> tuple[str, ...]:
    """The meta keys a post may carry: every one, or only those CROSSWIRE_META_KEYS
    names (comma or space separated). A name that is no meta key is refused: a typo
    must not quietly send what it meant to hold back."""
    named = (env.get(META_KEYS_ENV) or "").replace(",", " ").split()
    if not named:
        return META_KEYS
    unknown = sorted(set(named) - set(META_KEYS))
    if unknown:
        from ..errors import NostrError
        raise NostrError(f"{META_KEYS_ENV} names {unknown}, which are not among "
                         f"{list(META_KEYS)}; nothing was sent")
    return tuple(key for key in META_KEYS if key in named)


def meta(env: Mapping[str, str] = os.environ, *, no_meta: bool = False,
         session: str | None = None, client: str | None = None,
         fallback_session: str | None = None, owner: str | None = None,
         agent: str | None = None, workspace: str | None = None) -> dict[str, str]:
    """The `meta` a post carries: {} when suppressed, else every key that has a value
    and that `sent_keys` lets through. `owner`, `agent` and `workspace` are placed as
    given (`who` works them out): the environment alone names where, never who."""
    if suppressed(env, flag=no_meta):
        return {}
    found = {"machine": machine(env), "harness": harness(env, client=client),
             "session_id": session_id(env, given=session, fallback=fallback_session),
             "owner": _said(owner), "agent": _said(agent), "workspace": _said(workspace)}
    keep = sent_keys(env)
    return {key: value for key, value in found.items() if value and key in keep}
