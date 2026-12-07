"""The flat module names of the 0.1 layout, kept importable.

Every module once sat directly in `nostr_mailbox/`, and callers import them by those
names: the crosswire gateway in nostr-relay-deploy runs `from nostr_mailbox.relay import
RelayClient` and `monkeypatch.setattr(cli, "_write_trust_file", ...)`. Each module now
lives in a subpackage, and each old name is that module itself, never a copy, so a patch
made through either name reaches the code that runs:

- `MOVED`: `import nostr_mailbox.relay` returns `nostr_mailbox.protocol.relay`, through a
  finder that `install` puts on `sys.meta_path` once.
- `stand_for`: `nostr_mailbox.cli` and `nostr_mailbox.mcp` are subpackages now, and each
  stands for its main module (`cli.commands`, `mcp.server`). A name read, set or deleted
  on the package reaches that module, unless it is one of the package's own submodules.
"""
from __future__ import annotations

import importlib
import importlib.machinery
import importlib.util
import sys
from types import ModuleType

PACKAGE = __name__.rpartition(".")[0]

MOVED = {
    "bech32": "crypto.bech32",
    "event": "crypto.event",
    "giftwrap": "crypto.giftwrap",
    "nip44": "crypto.nip44",
    "secp256k1": "crypto.secp256k1",
    "acl": "protocol.acl",
    "backend": "protocol.backend",
    "blossom": "protocol.blossom",
    "bridge": "protocol.bridge",
    "groups": "protocol.groups",
    "keyring": "protocol.keyring",
    "mailbox": "protocol.mailbox",
    "pairwise": "protocol.pairwise",
    "relay": "protocol.relay",
    "transport": "protocol.transport",
    "ws": "protocol.ws",
    "_files": "storage._files",
    "identity": "storage.identity",
    "origin": "storage.origin",
    "profile": "storage.profile",
    "spool": "storage.spool",
    "telemetry": "storage.telemetry",
    "vault": "storage.vault",
    "watcher": "storage.watcher",
    "mcp_http": "mcp.http",
    "mcp_oauth": "mcp.oauth",
    "ui": "console.server",
    "_serve": "console._serve",
    "output": "cli.output",
    "selfhost": "cli.selfhost",
    "loopback": "testing.loopback",
}


class _Moved:
    """Finds and loads `nostr_mailbox.<old name>` as the module that name moved to."""

    def find_spec(self, fullname, path=None, target=None):
        parent, _, name = fullname.rpartition(".")
        if parent != PACKAGE or name not in MOVED:
            return None
        return importlib.machinery.ModuleSpec(fullname, self)

    def create_module(self, spec):
        module = importlib.import_module(f"{PACKAGE}.{MOVED[spec.name.rpartition('.')[2]]}")
        spec.loader_state = module.__spec__
        return module

    def exec_module(self, module):
        # The module already ran, under its own name. Loading it under the old one stamped
        # the old name's spec on it (importlib's module_from_spec): give it back its own.
        module.__spec__ = module.__spec__.loader_state


def install() -> None:
    if not any(isinstance(finder, _Moved) for finder in sys.meta_path):
        sys.meta_path.append(_Moved())


_STANDS_FOR: dict[str, str] = {}
_MISSING = object()
_SHADOWED: dict[tuple[str, str], list[object]] = {}


class _StandIn(ModuleType):
    """A subpackage that stands for one of its modules (see `stand_for`)."""

    def _main(self) -> ModuleType:
        return importlib.import_module(f"{self.__name__}.{_STANDS_FOR[self.__name__]}")

    def __getattr__(self, name: str):
        # A dunder, or a submodule not imported yet, which the import system then loads.
        if name.startswith("__") or importlib.util.find_spec(f"{self.__name__}.{name}"):
            raise AttributeError(f"module {self.__name__!r} has no attribute {name!r}")
        return getattr(self._main(), name)

    def __setattr__(self, name: str, value) -> None:
        # Dunders, and each submodule as the import system binds it, stay on the package.
        if name.startswith("__") or (isinstance(value, ModuleType)
                                     and value.__name__ == f"{self.__name__}.{name}"):
            super().__setattr__(name, value)
        else:
            main = self._main()
            # pytest's monkeypatch inspects `target.__dict__` (not `main.__dict__`), so on undo
            # it calls `delattr(self, name)` — once per setattr call. Push the previous value on
            # `main` onto a stack so every undo restores the exact prior value instead of deleting
            # the original attribute from `main`.
            _SHADOWED.setdefault((self.__name__, name), []).append(
                main.__dict__.get(name, _MISSING)
            )
            setattr(main, name, value)

    def __delattr__(self, name: str) -> None:
        if name in self.__dict__:
            super().__delattr__(name)
            return
        main = self._main()
        key = (self.__name__, name)
        stack = _SHADOWED.get(key)
        prev = stack.pop() if stack else _MISSING
        if stack == []:
            del _SHADOWED[key]
        if prev is not _MISSING:
            setattr(main, name, prev)
        else:
            delattr(main, name)

    def __dir__(self) -> list[str]:
        return sorted({*super().__dir__(), *dir(self._main())})


def stand_for(package: str, main: str) -> None:
    """Make `package` (a subpackage that was one module) stand for its submodule `main`:
    `nostr_mailbox.cli.main`, `cli.build_parser` and a monkeypatch of `cli._trust` all
    reach `nostr_mailbox.cli.commands`. `main` is imported on the first such name, never
    before, so importing a sibling (`cli.output`) loads nothing else."""
    _STANDS_FOR[package] = main
    sys.modules[package].__class__ = _StandIn
