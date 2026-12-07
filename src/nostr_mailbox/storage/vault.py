"""Custody of a home's keys: the operating system holds one key per home, and the
identity files, the keyrings and the transport declarations hold only what that key
seals.

A home's identity files (a `local` identity's nsec) and keyrings (its topics' epoch
keys; those of a topic set aside under `archived-topics/` too) are files at fixed paths,
mode 0600. In a home that declares a vault they stay those files at those paths, each
sealed under a 32-byte home key that only the OS keeps:

- `keychain`        the macOS Keychain, a generic password (`security`);
- `secret-service`  the Freedesktop Secret Service: GNOME Keyring, KWallet
                    (`secret-tool`);
- `systemd-creds`   sealed by systemd to this host's credential key and/or its TPM2
                    (per user from systemd 256, `--user`) into `<home>/vault-<ref>.cred`.

No key travels in a command line, where `ps` and process accounting would show it:
`security -i` reads its command on stdin, `secret-tool store` and `systemd-creds
encrypt` read the key on stdin, and every key read comes back on stdout.

A sealed file is one line of JSON that names its own vault and key, so it opens without
the declaration beside it:

    {"schema":"cf.sealed/1","kind":"identity","vault":"keychain","ref":"<32 hex>",
     "payload":"<NIP-44 v2>"}

`payload` is the file's plaintext under NIP-44 v2 (`nip44`: ChaCha20, HMAC-SHA256,
padding), its conversation key HKDF-extracted from the home key, the file's kind and the
key's ref: a sealed keyring never opens as an identity, nor under another home's key.

A transport declaration (`nostr.toml`) stays TOML a person reads: its relay, campaign and
rosters are no secret. The one secret it may hold, a campaign's `campaign_key`, is sealed
in place, as one value that names its vault and key as a sealed file does:

    campaign_key = "cf.sealed/1:keychain:<32 hex>:<NIP-44 v2>"

That holds for the declarations a home keeps (`declarations`: its own `nostr.toml`, each
other org's, each topic's and each archived topic's). `profile.Trust.load` opens the
value wherever it reads one (`campaign_key`), and `cli` writes one through
`write_declaration`. A declaration kept anywhere else (a `--trust` file of the user's
own) is no home's: it is read and written as it is.

A home's custody is declared once, in `<home>/vault.json` (0600):

- the home's first identity declares it (`prepare`, from `identity.create_identity`).
  CROSSWIRE_SECRET_STORE chooses: `auto` (the default: the Keychain on macOS; the
  Secret Service, else systemd-creds, elsewhere), one vault by name, or `plaintext`.
  Unless a vault stores the new key and gives the same key back, the identity is
  refused, naming the opt-in: a home never turns plaintext unasked;
- `plaintext` is the explicit opt-in for headless CI, containers and tests. It is
  recorded, so the home stays plaintext whatever the next shell sets;
- a home that declares nothing yet holds keys predates vaults, or was laid out by
  another program: crosswire-gateway writes each account's home onto a tmpfs from its
  own sealed database and reads the keyring files back. Every library call reads and
  writes such a home as plaintext, as before, its declaration's `campaign_key`
  included. Only a crosswire process started from its command line (`cli.main`: the
  CLI, `crosswire mcp`, `crosswire ui`) moves it into a vault by itself (`autosecure`);
  `crosswire vault migrate` does so on request.

`migrate` never gives up a plaintext key it has not seen sealed and read back. The new
home key is stored, read back from the vault and compared before anything is declared.
Each file's sealed copy is staged beside it, read back from disk, opened with the key as
the vault gives it back and compared with the plaintext before it takes the file's name.
A declaration's staged copy must also still declare everything else it declared. A file
that fails any step is left as it was. Every key-file write takes a shared lock on the
home directory and a migration takes it exclusively, so no plaintext write lands over a
file mid-migration.

The Linux kernel keyring (`keyctl`) is not offered as a custodian. Its keys live in
kernel memory and are gone after a reboot (a persistent keyring also expires after days
unused); a home key held only there would take every nsec and epoch key sealed under it
along.

What a vault does not do: a process running as this user can ask the same tools for the
key, as it can read a plaintext file today. What it removes is the key at rest: a
backup, copy, sync or `cat` of the home no longer carries a usable nsec, epoch key or
campaign key. A sealed home also stays on its machine: copying it, or its `nostr.toml`,
elsewhere copies no Keychain item and no systemd host key, so `crosswire vault migrate
--to plaintext` comes first (an invite hands a teammate the campaign key without it)."""
from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..crypto import nip44
from ..errors import NostrError
from ._files import (
    PRIVATE,
    NotPrivate,
    make_private_dirs,
    require_private_dirs,
    write_private,
)

SCHEMA = "cf.vault/1"
SEALED_SCHEMA = "cf.sealed/1"
DECLARATION = "vault.json"
STORE_ENV = "CROSSWIRE_SECRET_STORE"
KEYCHAIN_ENV = "CROSSWIRE_KEYCHAIN"       # a keychain file to use instead of the default
AUTO, PLAINTEXT = "auto", "plaintext"
KEYCHAIN, SECRET_SERVICE, SYSTEMD_CREDS = "keychain", "secret-service", "systemd-creds"
BACKENDS = (KEYCHAIN, SECRET_SERVICE, SYSTEMD_CREDS)
CHOICES = (AUTO, *BACKENDS, PLAINTEXT)
KINDS = ("identity", "keyring")
CAMPAIGN_KEY = "campaign_key"             # the kind of the one value a declaration seals
ARCHIVE = "archived-topics"               # topics set aside: a declaration and a keyring each
SERVICE = "crosswire-home-key"            # the vault item's service; its account is the ref
LABEL = "crosswire home key"
USER_CREDS_SINCE = 256                    # the systemd release that added `systemd-creds --user`
_REF = re.compile(r"^[0-9a-f]{32}$")
_KEY_HEX = re.compile(r"^[0-9a-f]{64}$")
_SEALED_PREFIX = '{"schema":"' + SEALED_SCHEMA + '",'
_VALUE_PREFIX = SEALED_SCHEMA + ":"
_VALUE = re.compile(r"^" + re.escape(SEALED_SCHEMA) + r":([a-z-]+):([0-9a-f]{32}):"
                    r"([A-Za-z0-9+/=]+)$")
# The one line a declaration writes its campaign_key on: the key, a single-line TOML
# string, and whatever follows it (a comment).
_KEY_LINE = re.compile(
    r"""^(?P<lead>[ \t]*(?:campaign_key|"campaign_key"|'campaign_key')[ \t]*=[ \t]*)"""
    r"""(?P<value>"(?:[^"\\\n]|\\[^\n])*"|'[^'\n]*')(?P<rest>[ \t]*(?:#[^\n]*)?)$""",
    re.MULTILINE)
_DOMAIN = b"crosswire/sealed/v1"


class VaultError(NostrError):
    """A vault that refused, failed, or gave back something other than it was given, or
    a sealed file or declaration that is malformed."""


class VaultUnavailable(VaultError):
    """No vault took a new home key and gave the same key back."""


def _run(argv: list[str], stdin: bytes = b"") -> subprocess.CompletedProcess:
    """One run of a vault tool. No time limit: an unlock prompt waits for its person."""
    try:
        return subprocess.run(argv, input=stdin, capture_output=True, check=False)
    except OSError as exc:
        raise VaultError(f"{argv[0]} could not run: {exc}") from exc


def _said(done: subprocess.CompletedProcess, *secret: str) -> str:
    """The last line of a tool's stderr, with anything secret struck out of it."""
    lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
    text = lines[-1] if lines else f"exit status {done.returncode}"
    for value in secret:
        text = text.replace(value, "…")
    return text


def _hex_key(raw: bytes, where: str) -> bytes:
    text = raw.decode("ascii", "replace").strip()
    if not _KEY_HEX.fullmatch(text):        # never repeated: it may be somebody's secret
        raise VaultError(f"{where} gave back something other than a 32-byte home key")
    return bytes.fromhex(text)


class _Keychain:
    name, where = KEYCHAIN, "the macOS Keychain"

    def unavailable(self) -> str | None:
        if sys.platform != "darwin":
            return "the Keychain is macOS's"
        if shutil.which("security") is None:
            return "`security` is not on PATH"
        try:
            self._keychain()
        except VaultError as exc:
            return str(exc)
        return None

    @staticmethod
    def _tool() -> str:
        tool = shutil.which("security")
        if tool is None:
            raise VaultError("`security` (the macOS Keychain's tool) is not on PATH")
        return tool

    @staticmethod
    def _keychain() -> list[str]:
        """The keychain file CROSSWIRE_KEYCHAIN names, or none: the default keychain. A
        name that is no file is refused before `security` runs: it stores an item it is
        given a missing keychain for into the default keychain, and says nothing."""
        path = os.environ.get(KEYCHAIN_ENV, "")
        if not path:
            return []
        if any(c in path for c in '"\\\n\r'):
            raise VaultError(f"{KEYCHAIN_ENV} names a path `security -i` cannot quote")
        if not Path(path).is_file():
            raise VaultError(f"{KEYCHAIN_ENV}={path} is no keychain file, and `security` "
                             "would store into the default keychain instead")
        return [path]

    def store(self, home: Path, ref: str, key: bytes) -> None:
        line = " ".join([f"add-generic-password -U -a {ref} -s {SERVICE} -l \"{LABEL}\"",
                         f"-w {key.hex()}", *(f'"{k}"' for k in self._keychain())])
        done = _run([self._tool(), "-i"], (line + "\n").encode())     # on stdin, not argv
        if done.returncode != 0:
            raise VaultError(f"the Keychain did not store home key {ref}: "
                             f"{_said(done, key.hex())}")

    def load(self, home: Path, ref: str) -> bytes:
        done = _run([self._tool(), "find-generic-password", "-a", ref, "-s", SERVICE, "-w",
                     *self._keychain()])
        if done.returncode == 44:                                   # errSecItemNotFound
            raise VaultError(f"the Keychain holds no {SERVICE} item for home key {ref}")
        if done.returncode != 0:
            raise VaultError(f"the Keychain did not give home key {ref} back: {_said(done)}")
        return _hex_key(done.stdout, self.where)

    def discard(self, home: Path, ref: str) -> None:
        done = _run([self._tool(), "delete-generic-password", "-a", ref, "-s", SERVICE,
                     *self._keychain()])
        if done.returncode not in (0, 44):
            raise VaultError(f"the Keychain did not delete home key {ref}: {_said(done)}")


class _SecretService:
    name, where = SECRET_SERVICE, "the Secret Service"

    def unavailable(self) -> str | None:
        if shutil.which("secret-tool") is None:
            return "`secret-tool` (libsecret) is not on PATH"
        runtime = os.environ.get("XDG_RUNTIME_DIR")
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and not (
                runtime and Path(runtime, "bus").exists()):
            return "no D-Bus session bus (DBUS_SESSION_BUS_ADDRESS is unset)"
        return None

    @staticmethod
    def _tool() -> str:
        tool = shutil.which("secret-tool")
        if tool is None:
            raise VaultError("`secret-tool` (libsecret) is not on PATH")
        return tool

    def store(self, home: Path, ref: str, key: bytes) -> None:
        done = _run([self._tool(), "store", "--label", f"{LABEL} {ref}",
                     "service", SERVICE, "account", ref], key.hex().encode())
        if done.returncode != 0:
            raise VaultError(f"the Secret Service did not store home key {ref}: "
                             f"{_said(done, key.hex())}")

    def load(self, home: Path, ref: str) -> bytes:
        done = _run([self._tool(), "lookup", "service", SERVICE, "account", ref])
        if done.returncode != 0 or not done.stdout.strip():
            raise VaultError(f"the Secret Service gave no home key {ref} back: {_said(done)}")
        return _hex_key(done.stdout, self.where)

    def discard(self, home: Path, ref: str) -> None:
        done = _run([self._tool(), "clear", "service", SERVICE, "account", ref])
        if done.returncode != 0:
            raise VaultError(f"the Secret Service did not clear home key {ref}: {_said(done)}")


class _SystemdCreds:
    name, where = SYSTEMD_CREDS, "systemd-creds"

    @staticmethod
    def _scope() -> list[str]:
        """root seals with the host's key; anyone else per user (`--user`)."""
        return [] if os.geteuid() == 0 else ["--user"]

    @staticmethod
    def _version(tool: str) -> int | None:
        found = re.search(r"systemd (\d+)", _run([tool, "--version"]).stdout.decode(
            "utf-8", "replace"))
        return int(found.group(1)) if found else None

    def unavailable(self) -> str | None:
        tool = shutil.which("systemd-creds")
        if tool is None:
            return "`systemd-creds` is not on PATH"
        if os.geteuid() != 0:
            version = self._version(tool)
            if version is None or version < USER_CREDS_SINCE:
                return (f"systemd {version or 'of unknown release'} seals per-user "
                        f"credentials (systemd-creds --user) from {USER_CREDS_SINCE} on, "
                        "and this is not root")
        return None

    @staticmethod
    def _tool() -> str:
        tool = shutil.which("systemd-creds")
        if tool is None:
            raise VaultError("`systemd-creds` is not on PATH")
        return tool

    @staticmethod
    def path(home: Path, ref: str) -> Path:
        return Path(home) / f"vault-{ref}.cred"

    def store(self, home: Path, ref: str, key: bytes) -> None:
        done = _run([self._tool(), "encrypt", *self._scope(), f"--name={SERVICE}-{ref}",
                     "-", "-"], key.hex().encode())
        if done.returncode != 0 or not done.stdout:
            raise VaultError(f"systemd-creds did not seal home key {ref}: "
                             f"{_said(done, key.hex())}")
        try:
            write_private(self.path(home, ref), done.stdout, exclusive=True)
        except OSError as exc:
            raise VaultError(f"cannot write {self.path(home, ref)}: {exc}") from exc

    def load(self, home: Path, ref: str) -> bytes:
        path = self.path(home, ref)
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise VaultError(f"home key {ref} is sealed in {path}, and that file is "
                             "missing") from exc
        mode = stat.S_IMODE(info.st_mode)
        if not stat.S_ISREG(info.st_mode) or mode & ~PRIVATE:
            raise VaultError(f"{path} must be a regular file of mode 0600 (it is {mode:04o}; "
                             f"chmod 600 {path})")
        sealed = path.read_bytes()
        done = _run([self._tool(), "decrypt", *self._scope(), f"--name={SERVICE}-{ref}",
                     "-", "-"], sealed)
        if done.returncode != 0:
            raise VaultError(f"systemd-creds did not open home key {ref} in {path}: "
                             f"{_said(done)}")
        return _hex_key(done.stdout, self.where)

    def discard(self, home: Path, ref: str) -> None:
        self.path(home, ref).unlink(missing_ok=True)


_BACKENDS = {b.name: b for b in (_Keychain(), _SecretService(), _SystemdCreds())}
_KEYS: dict[tuple[str, str, str], bytes] = {}
_KEYS_LOCK = threading.Lock()


def _slot(home: Path, backend: str, ref: str) -> tuple[str, str, str]:
    """A systemd-creds key is a file of its home; a Keychain or Secret Service item is
    the user's, wherever the home is."""
    return backend, ref, str(Path(home).resolve()) if backend == SYSTEMD_CREDS else ""


def _home_key(home: Path, backend: str, ref: str, *, fresh: bool = False) -> bytes:
    """Home key `ref` from `backend`: remembered for the life of this process (the
    signer holds the nsec as long), or asked of the vault again when `fresh`."""
    slot = _slot(home, backend, ref)
    if not fresh:
        with _KEYS_LOCK:
            held = _KEYS.get(slot)
        if held is not None:
            return held
    key = _BACKENDS[backend].load(Path(home), ref)
    with _KEYS_LOCK:
        _KEYS[slot] = key
    return key


def forget_keys() -> None:
    """Drop every home key this process remembers: the next use asks the vault."""
    with _KEYS_LOCK:
        _KEYS.clear()


# ------------------------------------------------------------------ declaration
@dataclass(frozen=True)
class Custody:
    backend: str                # one of BACKENDS, or PLAINTEXT
    ref: str | None = None      # the home key's name in its vault; None when plaintext

    @property
    def sealed(self) -> bool:
        return self.backend != PLAINTEXT


def declared(home: str | Path) -> Custody | None:
    """The custody `home` declares, or None when it declares none."""
    path = Path(home) / DECLARATION
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    mode = stat.S_IMODE(info.st_mode)
    if not stat.S_ISREG(info.st_mode) or mode & ~PRIVATE:
        raise VaultError(f"{path} must be a regular file of mode 0600 (it is {mode:04o}); "
                         "nothing in this home was read or written")
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError(f"cannot read {path}: {exc}") from exc
    backend = body.get("backend") if isinstance(body, dict) else None
    ref = body.get("ref") if isinstance(body, dict) else None
    if (not isinstance(body, dict) or body.get("schema") != SCHEMA
            or backend not in (*BACKENDS, PLAINTEXT)
            or (backend == PLAINTEXT) != (ref is None)
            or (ref is not None and not (isinstance(ref, str) and _REF.fullmatch(ref)))):
        raise VaultError(f"{path} is not a {SCHEMA} declaration: it must name a backend of "
                         f"{', '.join((*BACKENDS, PLAINTEXT))}, and a 32-hex ref for a vault")
    return Custody(backend, ref)


def _declare(home: Path, custody: Custody) -> None:
    body = {"schema": SCHEMA, "backend": custody.backend}
    if custody.ref is not None:
        body["ref"] = custody.ref
    write_private(home / DECLARATION, json.dumps(body, indent=2) + "\n")


def choice() -> str:
    """What CROSSWIRE_SECRET_STORE asks for: `auto` when it is unset."""
    wanted = os.environ.get(STORE_ENV, "").strip() or AUTO
    if wanted not in CHOICES:
        raise VaultError(f"{STORE_ENV}={wanted!r} is not one of {', '.join(CHOICES)}")
    return wanted


def _candidates(wanted: str) -> tuple[str, ...]:
    if wanted != AUTO:
        return (wanted,)
    return (KEYCHAIN,) if sys.platform == "darwin" else (SECRET_SERVICE, SYSTEMD_CREDS)


def _discard(backend, home: Path, ref: str) -> None:
    """Remove a home key that never came into use. Failing to is reported, not raised:
    an orphan item seals nothing, and the error that led here is the one to see."""
    try:
        backend.discard(home, ref)
    except VaultError as exc:
        print(f"crosswire: home key {ref} was left unused in {backend.where} and could not "
              f"be removed: {exc}", file=sys.stderr)


def _new_home_key(home: Path, wanted: str) -> Custody:
    """A fresh home key, stored in the first vault `wanted` names (or, for `auto`, the
    first this platform offers) that gives the same key back."""
    tried = []
    for name in _candidates(wanted):
        backend = _BACKENDS[name]
        why = backend.unavailable()
        if why:
            tried.append(f"{name}: {why}")
            continue
        ref, key = secrets.token_hex(16), secrets.token_bytes(32)
        try:
            backend.store(home, ref, key)
            back = backend.load(home, ref)
        except VaultError as exc:
            tried.append(f"{name}: {exc}")
            _discard(backend, home, ref)
            continue
        if not hmac.compare_digest(back, key):
            tried.append(f"{name}: the key it gave back is not the key it was given")
            _discard(backend, home, ref)
            continue
        with _KEYS_LOCK:
            _KEYS[_slot(home, name, ref)] = key
        return Custody(name, ref)
    raise VaultUnavailable(f"no OS vault stored a home key for {home} and gave it back "
                           f"({'; '.join(tried)})")


@contextlib.contextmanager
def _locked(home: Path, *, shared: bool = False):
    """The home directory's own flock: shared by key-file writers, exclusive for a
    migration or a first declaration. No lock file is left in the home."""
    # POSIX only, as the 0600 / 0700 modes are; imported here so the package still loads
    import fcntl

    make_private_dirs(home)
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)                        # closing it releases the lock


def _identity_files(home: Path) -> list[Path]:
    return sorted((home / "identities").glob("*.json"))


def key_files(home: str | Path) -> list[tuple[Path, str]]:
    """Every identity and keyring file of `home` with its kind: the unowned keyrings from
    before personas included, and those of the topics set aside under `archived-topics/`
    (a ring moved there still holds every epoch key it held), laid out either way."""
    home = Path(home)
    rings = [ring for folder in (home / "keyrings", home / ARCHIVE)
             for ring in (*sorted(folder.glob("*.json")), *sorted(folder.glob("*/*.json")))]
    return [(p, "identity") for p in _identity_files(home)] + [(p, "keyring") for p in rings]


def declarations(home: str | Path) -> list[Path]:
    """Every transport declaration `home` keeps, where a home keeps one: its own
    `nostr.toml`, each other org's (`orgs/<campaign>/nostr.toml`), each topic's
    (`topics/<topic>.toml`) and each archived topic's (`archived-topics/<topic>.toml`).
    An org's registry entry (`orgs/<campaign>.toml`) declares no transport and holds no
    key."""
    home = Path(home)
    found = [home / "nostr.toml", *sorted((home / "orgs").glob("*/nostr.toml")),
             *sorted((home / "topics").glob("*.toml")), *sorted((home / ARCHIVE).glob("*.toml"))]
    return [path for path in found if path.is_file()]


def home_of(path: str | Path) -> Path | None:
    """The home that keeps the transport declaration at `path`: the directory a home's
    layout puts such a file in (`declarations`), when that directory declares a custody.
    None for a declaration kept anywhere else: it is no home's."""
    folder = Path(path).absolute().parent
    candidates = [folder]
    if folder.name in ("topics", ARCHIVE):
        candidates.append(folder.parent)
    if folder.parent.name == "orgs":
        candidates.append(folder.parent.parent)
    return next((c for c in candidates if (c / DECLARATION).is_file()), None)


def prepare(home: str | Path) -> Custody | None:
    """Before an identity is written into `home`: the custody the home declares. A home
    that declares none and holds no identity yet declares one now, as
    CROSSWIRE_SECRET_STORE asks (`VaultUnavailable` when no vault answers). One that
    declares none and already holds an identity stays as it is (None): plaintext."""
    home = Path(home)
    custody = declared(home)
    if custody is not None or _identity_files(home):
        return custody
    with _locked(home):
        custody = declared(home)
        if custody is not None or _identity_files(home):
            return custody
        wanted = choice()
        try:
            custody = Custody(PLAINTEXT) if wanted == PLAINTEXT else _new_home_key(home, wanted)
        except VaultUnavailable as exc:
            raise VaultUnavailable(
                f"{exc}. No key was made. Set {STORE_ENV}=plaintext to keep this home's "
                "keys in 0600 files instead (headless CI, containers), or name a vault that "
                f"answers ({', '.join(BACKENDS)})") from exc
        _declare(home, custody)
        return custody


# ------------------------------------------------------------------ sealed files
def _file_key(home_key: bytes, kind: str, ref: str) -> bytes:
    return nip44.hkdf_extract(home_key, b"|".join((_DOMAIN, kind.encode(), ref.encode())))


def seal(text: str, kind: str, custody: Custody, home_key: bytes) -> str:
    """`text` as a sealed `kind` file under `custody`'s home key."""
    body = {"schema": SEALED_SCHEMA, "kind": kind, "vault": custody.backend,
            "ref": custody.ref,
            "payload": nip44.encrypt(text, _file_key(home_key, kind, custody.ref))}
    return json.dumps(body, separators=(",", ":")) + "\n"


def is_sealed(text: str) -> bool:
    return text.startswith(_SEALED_PREFIX)


def _head_sealed(path: Path) -> bool:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return is_sealed(fh.read(len(_SEALED_PREFIX)))


def _envelope(text: str, what: str) -> tuple[str, str, str, str]:
    try:
        body = json.loads(text)
    except json.JSONDecodeError as exc:
        raise VaultError(f"{what} begins as a sealed file and is not JSON: {exc}") from exc
    if not isinstance(body, dict):
        body = {}
    kind, backend, ref, payload = (body.get(k) for k in ("kind", "vault", "ref", "payload"))
    if (kind not in KINDS or backend not in BACKENDS or not isinstance(ref, str)
            or not _REF.fullmatch(ref) or not isinstance(payload, str)):
        raise VaultError(f"{what} is not a {SEALED_SCHEMA} file: it must name its kind, its "
                         "vault, its home key's 32-hex ref and a payload")
    return kind, backend, ref, payload


def unseal(text: str, *, home: str | Path, kind: str, what: str,
           home_key: bytes | None = None) -> str:
    """The plaintext of the sealed `kind` file `text`, opened with its home key (from the
    vault it names, unless `home_key` is given)."""
    sealed_kind, backend, ref, payload = _envelope(text, what)
    if sealed_kind != kind:
        raise VaultError(f"{what} is a sealed {sealed_kind} file, opened where {kind} files "
                         "belong; nothing of it was read")
    key = home_key if home_key is not None else _home_key(Path(home), backend, ref)
    try:
        return nip44.decrypt(payload, _file_key(key, kind, ref))
    except nip44.Nip44Error as exc:
        raise VaultError(f"{what} does not open under home key {ref} in "
                         f"{_BACKENDS[backend].where} ({exc}); nothing of it was "
                         "read") from exc


def read_text(path: str | Path, home: str | Path, kind: str) -> str:
    """The plaintext of the key file `path`: opened when sealed, as it is when not."""
    text = Path(path).read_text(encoding="utf-8")
    return unseal(text, home=home, kind=kind, what=str(path)) if is_sealed(text) else text


def write_text(path: str | Path, home: str | Path, kind: str, text: str, *,
               exclusive: bool = False) -> None:
    """Write the key file `path` as `home` keeps its keys: sealed under the home key when
    it declares a vault; plaintext 0600 when it declares `plaintext`, or nothing (a home
    from before vaults, or another program's, such as crosswire-gateway's)."""
    home = Path(home)
    with _locked(home, shared=True):
        custody = declared(home)
        if custody is not None and custody.sealed:
            text = seal(text, kind, custody, _home_key(home, custody.backend, custody.ref))
        write_private(path, text, exclusive=exclusive)


# ------------------------------------------------------------------ sealed values
def seal_value(text: str, kind: str, custody: Custody, home_key: bytes) -> str:
    """`text` as one sealed `kind` value under `custody`'s home key: a string that names
    its vault and key, to stand where the plaintext stood in a file that stays readable
    around it."""
    payload = nip44.encrypt(text, _file_key(home_key, kind, custody.ref))
    return f"{_VALUE_PREFIX}{custody.backend}:{custody.ref}:{payload}"


def is_sealed_value(text: str) -> bool:
    return text.startswith(_VALUE_PREFIX)


def _value(text: str, what: str) -> tuple[str, str, str]:
    """(vault, ref, payload) of the sealed value `text`."""
    found = _VALUE.fullmatch(text)
    if found is None or found.group(1) not in BACKENDS:
        raise VaultError(f"{what} begins as a sealed value and is not {_VALUE_PREFIX}<vault>:"
                         "<the home key's 32-hex ref>:<payload>")
    return found.group(1), found.group(2), found.group(3)


def unseal_value(text: str, *, home: str | Path, kind: str, what: str,
                 home_key: bytes | None = None) -> str:
    """The plaintext of the sealed `kind` value `text`, opened with its home key (from
    the vault it names, unless `home_key` is given)."""
    backend, ref, payload = _value(text, what)
    key = home_key if home_key is not None else _home_key(Path(home), backend, ref)
    try:
        return nip44.decrypt(payload, _file_key(key, kind, ref))
    except nip44.Nip44Error as exc:
        raise VaultError(f"{what} does not open under home key {ref} in "
                         f"{_BACKENDS[backend].where} ({exc}); nothing of it was "
                         "read") from exc


def campaign_key(value: str, path: str | Path) -> str:
    """The campaign_key the declaration at `path` holds as `value`: opened when it is
    sealed, as it is when not. A sealed value names its own vault and key, so it opens
    wherever the file lies; only systemd-creds also needs the home, for the file that
    holds the key."""
    if not is_sealed_value(value):
        return value
    return unseal_value(value, home=home_of(path) or Path(path).absolute().parent,
                        kind=CAMPAIGN_KEY, what=f"the campaign_key in {path}")


def write_declaration(path: str | Path, text: Callable[[str | None], str],
                      key: str | None) -> None:
    """Write the transport declaration `path`, 0600: `text(key)`, with `key` (its
    campaign_key, None when it has none) as the home that keeps the file keeps its keys:
    sealed under the home key when that home declares a vault; as it is when the home
    declares `plaintext` or nothing, and when no home keeps the file (`home_of`)."""
    home = home_of(path) if key is not None else None
    if home is None:
        write_private(path, text(key))
        return
    with _locked(home, shared=True):
        custody = declared(home)
        if custody is not None and custody.sealed:
            key = seal_value(key, CAMPAIGN_KEY, custody,
                             _home_key(home, custody.backend, custody.ref))
        write_private(path, text(key))


def _campaign_key_of(path: Path) -> tuple[str, str] | None:
    """(text, value) of the declaration at `path` when it holds a campaign_key. None
    when it holds none, or is no TOML this client could use at all (`Trust.load` says
    that to whoever asks for it)."""
    try:
        text = path.read_text(encoding="utf-8")
        value = tomllib.loads(text).get(CAMPAIGN_KEY)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    except OSError as exc:
        raise VaultError(f"cannot read {path}: {exc}") from exc
    return (text, value) if isinstance(value, str) and value else None


def _with_campaign_key(text: str, value: str, path: Path) -> str:
    """The declaration `text` with `value` as its campaign_key and every other line as
    it was. The key must stand on one line of its own, and the result must declare
    exactly what `text` declared but for the key; otherwise nothing is rewritten."""
    lines = list(_KEY_LINE.finditer(text))
    if len(lines) == 1:
        at = lines[0]
        new = text[:at.start("value")] + json.dumps(value) + text[at.end("value"):]
        try:
            if tomllib.loads(new) == {**tomllib.loads(text), CAMPAIGN_KEY: value}:
                return new
        except tomllib.TOMLDecodeError:
            pass                            # refused just below, with the others
    raise VaultError(f"{path} does not write its campaign_key on one line of its own "
                     '(campaign_key = "…"), so it cannot be rewritten in place; it is '
                     "unchanged. Write it so, and run `crosswire vault migrate` again")


# ------------------------------------------------------------------ migration
def _replace_verified(path: Path, was: str, new: str, opens) -> None:
    """Give `path` the contents `new` once a staged copy, read back from disk, passes
    `opens` and `path` still holds `was`. Otherwise `path` is left as it was."""
    fd, staged = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), PRIVATE)
            fh.write(new.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if not opens(Path(staged).read_text(encoding="utf-8")):
            raise VaultError(f"the new copy of {path}, read back from disk, does not give "
                             f"its contents back; {path} is unchanged")
        if path.read_text(encoding="utf-8") != was:
            raise VaultError(f"{path} changed while it was being migrated; it is unchanged. "
                             "Run `crosswire vault migrate` again")
        os.replace(staged, path)
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(folder)                # the rename itself survives a power cut
        finally:
            os.close(folder)
    finally:
        with contextlib.suppress(FileNotFoundError):    # replaced: nothing left to clean
            os.unlink(staged)


def _private_folders(home: Path) -> None:
    rings = [home / "keyrings", home / ARCHIVE]
    personas = sorted(p for folder in rings if folder.is_dir()
                      for p in folder.iterdir() if p.is_dir())
    require_private_dirs(home, home / "identities", *rings, *personas)


def _require_key_file(path: Path) -> None:
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if not stat.S_ISREG(info.st_mode):
        raise VaultError(f"{path} is not a regular file; nothing was migrated")
    if mode & ~PRIVATE:
        raise VaultError(f"{path} is mode {mode:04o}; a key file must be 0600 (chmod "
                         f"600 {path}). Nothing was migrated")


def migrate(home: str | Path, to: str = AUTO) -> dict:
    """Move every identity and keyring file of `home`, and the campaign_key of every
    declaration it keeps, under custody `to`: `auto` (the vault the home declares, else
    the first this platform offers), a vault by name, or `plaintext`. Safe to repeat: a
    file already where `to` puts it is left alone."""
    home = Path(home)
    if to not in CHOICES:
        raise VaultError(f"unknown custody {to!r}: choose one of {', '.join(CHOICES)}")
    if not home.is_dir():
        raise VaultError(f"there is no home at {home}")
    _private_folders(home)
    with _locked(home):
        return _migrate_locked(home, to)


def _migrate_locked(home: Path, to: str) -> dict:
    # Every file read first: one unreadable file stops it all. Each is held with its
    # kind, its text, the plaintext that text keeps (a declaration's: its campaign_key)
    # and the ref of the home key it is sealed under now (None: it is plaintext).
    held = []
    for path, kind in key_files(home):
        _require_key_file(path)
        text = path.read_text(encoding="utf-8")
        sealed = is_sealed(text)
        plain = unseal(text, home=home, kind=kind, what=str(path)) if sealed else text
        held.append((path, kind, text, plain,
                     _envelope(text, str(path))[2] if sealed else None))
    for path in declarations(home):
        found = _campaign_key_of(path)
        if found is None:
            continue                        # it holds no key: nothing of it to move
        _require_key_file(path)
        text, value = found
        sealed, what = is_sealed_value(value), f"the campaign_key in {path}"
        plain = (unseal_value(value, home=home, kind=CAMPAIGN_KEY, what=what) if sealed
                 else value)
        held.append((path, CAMPAIGN_KEY, text, plain, _value(value, what)[1] if sealed else None))
    current = declared(home)
    if to == PLAINTEXT:
        target = Custody(PLAINTEXT)
    elif current is not None and current.sealed and to in (AUTO, current.backend):
        target = current
    else:
        target = _new_home_key(home, to)
    # the key as the vault gives it back now, never as this process remembers it
    home_key = _home_key(home, target.backend, target.ref, fresh=True) if target.sealed else None
    _declare(home, target)
    # Key files and campaign keys are counted apart: a declaration is no key file, and
    # stays a file a person reads.
    moved, unchanged = {False: [], True: []}, {False: 0, True: 0}
    for path, kind, text, plain, ref in held:
        if ref == target.ref:               # where `to` puts it already (None: plaintext)
            unchanged[kind == CAMPAIGN_KEY] += 1
            continue
        if kind == CAMPAIGN_KEY:
            new = _with_campaign_key(
                text, seal_value(plain, kind, target, home_key) if target.sealed else plain,
                path)

            def opens(back: str, text=text, plain=plain, path=path) -> bool:
                try:
                    said = tomllib.loads(back)
                except tomllib.TOMLDecodeError:
                    return False
                value = said.pop(CAMPAIGN_KEY, None)
                if not isinstance(value, str):
                    return False
                if target.sealed:
                    value = unseal_value(value, home=home, kind=CAMPAIGN_KEY,
                                         what=f"the sealed campaign_key of {path}",
                                         home_key=home_key)
                rest = {k: v for k, v in tomllib.loads(text).items() if k != CAMPAIGN_KEY}
                return value == plain and said == rest
        elif target.sealed:
            new = seal(plain, kind, target, home_key)

            def opens(back: str, kind=kind, plain=plain, path=path) -> bool:
                return unseal(back, home=home, kind=kind, what=f"the sealed copy of {path}",
                              home_key=home_key) == plain
        else:
            new = plain

            def opens(back: str, plain=plain) -> bool:
                return back == plain
        _replace_verified(path, text, new, opens)
        moved[kind == CAMPAIGN_KEY].append(str(path))
    return {"home": str(home), "custody": target.backend, "ref": target.ref,
            "previous": current.backend if current is not None else "undeclared",
            "moved": moved[False], "unchanged": unchanged[False],
            "moved_campaign_keys": moved[True], "unchanged_campaign_keys": unchanged[True]}


def _kept(home: Path) -> list[tuple[Path, str, bool]]:
    """Every file of `home` that holds a key, with its kind and whether the key is
    sealed there: the key files, and each declaration that holds a campaign_key. Opens
    no vault."""
    held = [(path, kind, _head_sealed(path)) for path, kind in key_files(home)]
    for path in declarations(home):
        found = _campaign_key_of(path)
        if found is not None:
            held.append((path, CAMPAIGN_KEY, is_sealed_value(found[1])))
    return held


def status(home: str | Path) -> dict:
    """How `home` keeps its keys, file by file, then declaration by declaration for
    each that holds a campaign_key (`campaign_keys`), and which vaults this machine
    offers. Opens no vault."""
    home = Path(home)
    custody = declared(home) if home.is_dir() else None
    kept = _kept(home)
    files = [{"path": str(p), "kind": kind, "sealed": sealed}
             for p, kind, sealed in kept if kind != CAMPAIGN_KEY]
    keys = [{"path": str(p), "sealed": sealed} for p, kind, sealed in kept if kind == CAMPAIGN_KEY]
    plaintext, loose = sum(not f["sealed"] for f in files), sum(not k["sealed"] for k in keys)
    if custody is None:
        state = "undeclared: plaintext 0600 files, as before vaults"
        hint = "`crosswire vault migrate` seals them under an OS vault"
    elif not custody.sealed:
        state = "plaintext (declared)"
        hint = "`crosswire vault migrate` seals them under an OS vault"
    else:
        state = f"sealed under a home key in {_BACKENDS[custody.backend].where}"
        hint = ("`crosswire vault migrate` seals the plaintext files left" if plaintext
                else "`crosswire vault migrate` seals the campaign keys left in the clear"
                if loose else "nothing to do")
    return {"home": str(home), "custody": custody.backend if custody else None,
            "ref": custody.ref if custody else None, "state": state,
            "chosen_by": {STORE_ENV: os.environ.get(STORE_ENV) or AUTO},
            "vaults": {name: b.unavailable() or "available" for name, b in _BACKENDS.items()},
            "files": files, "plaintext_files": plaintext,
            "sealed_files": len(files) - plaintext, "campaign_keys": keys,
            "plaintext_campaign_keys": loose, "sealed_campaign_keys": len(keys) - loose,
            "next": hint}


def autosecure(home: str | Path) -> str | None:
    """What a crosswire process started from its command line does to its home before
    its command: a home that declares nothing yet holds plaintext keys is migrated into a
    vault, and a vault home's plaintext leftovers (a file an older crosswire wrote, a
    campaign_key it left in a declaration, a keyring set aside under `archived-topics/`)
    are sealed. Returns the one line to tell the person, or None when nothing happened.

    CROSSWIRE_SECRET_STORE=plaintext turns it off: the process touches nothing on its
    own. A home that declares `plaintext` is left so. When no vault answers, or a file
    cannot be migrated, the keys stay where they are and the line says why: the command
    the person asked for still runs."""
    home = Path(home)
    if choice() == PLAINTEXT or not home.is_dir():
        return None
    custody = declared(home)
    if custody is not None and not custody.sealed:
        return None
    try:
        files = _kept(home)
        if custody is None:
            if not files:
                return None         # a new home: its first identity declares its custody
            wanted = choice()
        else:
            if all(sealed for _, _, sealed in files):
                return None
            wanted = custody.backend
        done = migrate(home, wanted)
    except (VaultError, NotPrivate) as exc:     # a folder of keys others may enter, too
        return (f"{home} keeps its keys where they are ({exc}). `crosswire vault migrate` "
                f"seals them once that is mended; {STORE_ENV}=plaintext keeps them in "
                "plaintext 0600 files and ends this notice")
    files, keys = done["moved"], done["moved_campaign_keys"]
    if not files and not keys:
        return None
    also = f" and {len(keys)} campaign key(s)" if keys else ""
    return (f"sealed {len(files)} key file(s){also} of {home} under a home key in "
            f"{_BACKENDS[done['custody']].where}, each read back before its plaintext "
            "was replaced (`crosswire vault status` shows them)")
