"""Private files: a key, a keyring, a trust declaration, a ledger. Each is written whole
or not at all, mode 0600 in a 0700 directory. Every directory it makes is 0700, the
missing parents included (`Path.mkdir(parents=True)` would give those the umask's mode).

A home and the directories that hold its keys (`identities/`, `keyrings/`,
`keyrings/<persona>/`) are refused, before a key is read or written there, unless this
user owns them and nobody else may read, write or enter them (`require_private_dirs`):
the key files' own 0600 means little in a directory others can list and replace.

The bytes go to a sibling `mkstemp` made in the target's own directory (a name nobody
can predict, opened `O_EXCL`, so a symlink planted at a fixed `.tmp` name is never
followed), are forced to 0600 and to disk, and only then take the real name: by
`os.replace` (atomic, the old file or the new one, never half of either), or with
`exclusive` by a hard link, which fails when the name is already taken."""
from __future__ import annotations

import contextlib
import os
import stat
import tempfile
from pathlib import Path

from ..errors import NostrError

PRIVATE, PRIVATE_DIR = 0o600, 0o700


class NotPrivate(NostrError):
    """A home or key directory another user owns, or that others may read, write or
    enter."""


def make_private_dirs(path: str | Path) -> None:
    """Make `path` and every missing parent, each 0700."""
    missing = []
    path = Path(path)
    while not path.is_dir():
        missing.append(path)
        if path.parent == path:
            break
        path = path.parent
    for directory in reversed(missing):
        with contextlib.suppress(FileExistsError):     # another writer made it meanwhile
            directory.mkdir(mode=PRIVATE_DIR)


def require_private_dirs(*paths: str | Path) -> None:
    """`NotPrivate` unless each of `paths` that exists is a directory this user owns with
    mode 0700 (no group or other bits). One that does not exist yet is skipped: the
    writer that makes it makes it 0700. POSIX only, as the modes are."""
    if os.name != "posix":
        return
    for path in paths:
        try:
            info = os.stat(path)
        except FileNotFoundError:
            continue
        mode = stat.S_IMODE(info.st_mode)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or mode & 0o077:
            raise NotPrivate(
                f"{path} is mode {mode:04o} (owner uid {info.st_uid}); a crosswire home and "
                "the directories holding its keys must belong to this user and be 0700. "
                f"Nothing was read or written there (chmod 700 {path})")


def write_private(path: str | Path, text: str | bytes, *, exclusive: bool = False) -> None:
    """Put `text` (UTF-8 when it is a str) at `path`, 0600. `FileExistsError` under
    `exclusive` if it exists."""
    path = Path(path)
    make_private_dirs(path.parent)
    data = text.encode("utf-8") if isinstance(text, str) else text
    fd, staged = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), PRIVATE)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if exclusive:
            os.link(staged, path)
        else:
            os.replace(staged, path)
    finally:
        with contextlib.suppress(FileNotFoundError):    # replaced: nothing left to clean
            os.unlink(staged)
