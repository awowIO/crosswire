#!/usr/bin/env python3
"""nostr-mailbox: an agent mailbox over a private, invite-gated Nostr relay.

The same commands as the installed `nostr-mailbox` (and its alias `crosswire`), for a
harness that has only this skill folder: no MCP server, no `pip install`. The package is
standard library only and is loaded, ahead of any installed copy, from the first of:

    <skill>/src        the copy `sync_plugin.py --install` puts in a skill-only harness
    <skill>/../../src  the checkout, or a plugin installed whole, this folder sits in
    an installed `nostr_mailbox` (`uv tool install`, `pip install`)

    python3 nostr_mailbox.py --help
"""
import sys
from pathlib import Path

REQUIRES = (3, 12)                      # pyproject.toml requires-python
HERE = Path(__file__).resolve().parent
SOURCES = (HERE.parent / "src", HERE.parents[2] / "src")


def main(argv=None) -> int:
    if sys.version_info < REQUIRES:
        raise SystemExit(f"nostr-mailbox needs Python {REQUIRES[0]}.{REQUIRES[1]} or newer; "
                         f"this is {sys.version.split()[0]} ({sys.executable})")
    # Python put this script's folder on sys.path, where `import nostr_mailbox` would find
    # this very file instead of the package.
    sys.path[:] = [entry for entry in sys.path if Path(entry or ".").resolve() != HERE]
    source = next((s for s in SOURCES if (s / "nostr_mailbox/__init__.py").is_file()), None)
    if source is not None:
        sys.path.insert(0, str(source))
    args = sys.argv[1:] if argv is None else argv
    # the name it was run by: `nostr-mailbox` or `crosswire` (the two links
    # scripts/sync_plugin.py --install makes to this file), or this file's own
    prog = Path(sys.argv[0]).name or "nostr_mailbox.py"
    # A harness hook runs `spool` after every tool call: it loads `spool` and the few
    # modules it reads a local file with, never the relay, crypto or MCP code.
    spool = args[:1] == ["spool"]
    try:
        if spool:
            from nostr_mailbox.storage.spool import main as run
        else:
            from nostr_mailbox.cli import main as run
    except ModuleNotFoundError as exc:
        if exc.name != "nostr_mailbox":
            raise
        looked = " or ".join(map(str, SOURCES))
        raise SystemExit(f"nostr-mailbox finds no package: not in {looked}, and none is "
                         f"installed for this Python ({sys.executable})") from exc
    return run(args[1:], prog=f"{prog} spool") if spool else run(argv, prog=prog)


if __name__ == "__main__":
    raise SystemExit(main())
