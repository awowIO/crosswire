"""Witnesses for OS-held key custody (`vault`): identity and keyring files sealed under a
home key that only the operating system keeps, a declaration's `campaign_key` and the
keyrings of archived topics among them; migration off plaintext 0600 files that reads
every key back before its plaintext goes; the explicit plaintext opt-in; the plaintext
homes crosswire-gateway lays out, which stay the files the gateway reads; and the 0600
a transport declaration must have to be read at all (`Trust.load`).

Nothing is mocked. The macOS witnesses drive the real `security` tool against a real
keychain: a throwaway keychain file made for the witness, never the login keychain, and
the user's keychain search list is checked unchanged afterwards. `LoopbackRelay` is a real
relay on a loopback socket, and every command is the real CLI in this process. One
witness puts a recording program in front of `security` on PATH: it logs the command line
and runs the real tool with the same arguments and stdin.

The Secret Service and systemd-creds witnesses run only where those tools answer and the
run opts in (CROSSWIRE_TEST_SECRET_SERVICE=1, CROSSWIRE_TEST_SYSTEMD_CREDS=1): they write
into the machine's own Secret Service and systemd credential key, so they belong in a
disposable session or container, not on a workstation's login keyring."""
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from nostr_mailbox import LoopbackRelay, bech32, cli, secp256k1, vault
from nostr_mailbox._files import write_private
from nostr_mailbox.identity import SCHEMA as IDENTITY_SCHEMA
from nostr_mailbox.identity import create_identity, load_identity
from nostr_mailbox.keyring import KeyRing
from nostr_mailbox.profile import ProfileError, Trust

WAIT = 5.0              # the suite's convention: a witness that passes never waits this long
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME")
SECURITY = shutil.which("security")
SEALED = '{"schema":"cf.sealed/1",'
SEALED_VALUE = "cf.sealed/1:"


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch):
    """Each witness names its home and persona; nothing comes from the caller's shell."""
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


def _search_list() -> str:
    return subprocess.run([SECURITY, "list-keychains", "-d", "user"], capture_output=True,
                          text=True, check=True).stdout


@pytest.fixture
def keychain(tmp_path, monkeypatch):
    """A real keychain file of this witness's own: unlocked, never on the user's search
    list, deleted afterwards. CROSSWIRE_SECRET_STORE=keychain and CROSSWIRE_KEYCHAIN point
    every home key a witness makes at it."""
    if sys.platform != "darwin" or SECURITY is None:
        pytest.skip("the Keychain witnesses need macOS and its `security` tool")
    before = _search_list()
    path = tmp_path / "crosswire-witness.keychain-db"
    subprocess.run([SECURITY, "create-keychain", "-p", secrets.token_hex(16), str(path)],
                   check=True, capture_output=True)
    # no lock on a timer or on sleep, so no unlock prompt can land mid-witness
    subprocess.run([SECURITY, "set-keychain-settings", str(path)], check=True,
                   capture_output=True)
    monkeypatch.setenv(vault.STORE_ENV, vault.KEYCHAIN)
    monkeypatch.setenv(vault.KEYCHAIN_ENV, str(path))
    try:
        yield path
    finally:
        subprocess.run([SECURITY, "delete-keychain", str(path)], capture_output=True,
                       check=False)
        assert _search_list() == before, "the user's keychain search list is as it was"


def _refs(keychain: Path) -> list[str]:
    """The refs (accounts) of every crosswire home key in `keychain`."""
    dump = subprocess.run([SECURITY, "dump-keychain", str(keychain)], capture_output=True,
                          text=True, check=True).stdout
    return sorted(re.search(r'"acct"<blob>="([0-9a-f]{32})"', item).group(1)
                  for item in dump.split("keychain: ")[1:]
                  if f'"svce"<blob>="{vault.SERVICE}"' in item)


def _home_key(keychain: Path, ref: str) -> str:
    """Home key `ref` as the Keychain holds it, asked of the real tool directly."""
    return subprocess.run([SECURITY, "find-generic-password", "-a", ref, "-s", vault.SERVICE,
                           "-w", str(keychain)], capture_output=True, text=True,
                          check=True).stdout.strip()


def _all_bytes(home: Path) -> bytes:
    return b"".join(p.read_bytes() for p in sorted(home.rglob("*")) if p.is_file())


@pytest.fixture
def run(capsys):
    """The CLI in this process, as `persona` on the machine at `home`. Returns what it
    printed, parsed; with `code=1`, what it said on stderr."""
    def invoke(home: Path, persona: str, *argv, code: int = 0):
        status = cli.main(["--home", str(home), "--persona", persona, *map(str, argv)])
        out, err = capsys.readouterr()
        assert status == code, err or out
        return json.loads(out) if status == 0 else err
    return invoke


@pytest.fixture
def relay():
    with LoopbackRelay(member_claims=True) as running:
        yield running


def _keeper(run, relay, home: Path, topic: str = "wave") -> dict:
    """An operator's machine: campaign `camp` set up, enrolled, keeping `topic`."""
    made = run(home, "operator", "setup", "--relay", relay.url, "--campaign", "camp")
    relay.add_member(bech32.pubkey_hex(made["npub"]))
    run(home, "operator", "topic", "create", topic)
    return made


# ================================================================ the sealed file
def test_a_sealed_file_opens_only_as_its_kind_under_its_own_home_key(tmp_path):
    """A sealed file is one line naming its vault and key. It opens to the very text it
    sealed, past NIP-44's short length prefix (a keyring's `seen` list grows), and under
    no other key, ref or kind."""
    key, ref = os.urandom(32), secrets.token_hex(16)
    epoch = secrets.token_hex(32)
    ring = json.dumps({"schema": "cf.keyring-file/1", "epochs": {"1": epoch},
                       "seen": [secrets.token_hex(32) for _ in range(1000)]}, indent=2) + "\n"
    assert len(ring) > 65_535
    sealed = vault.seal(ring, "keyring", vault.Custody(vault.KEYCHAIN, ref), key)
    assert vault.is_sealed(sealed) and sealed.startswith(SEALED) and sealed.count("\n") == 1
    assert epoch not in sealed and not vault.is_sealed(ring)

    def opened(text: str, *, kind: str = "keyring", home_key: bytes = key) -> str:
        return vault.unseal(text, home=tmp_path, kind=kind, what="the ring", home_key=home_key)

    assert opened(sealed) == ring
    with pytest.raises(vault.VaultError, match="sealed keyring file, opened where identity"):
        opened(sealed, kind="identity")
    with pytest.raises(vault.VaultError, match="does not open under home key"):
        opened(sealed, home_key=os.urandom(32))
    moved = json.loads(sealed) | {"ref": secrets.token_hex(16)}
    with pytest.raises(vault.VaultError, match="does not open under home key"):
        opened(json.dumps(moved, separators=(",", ":")))


def test_a_sealed_value_opens_only_as_its_kind_and_a_declaration_keeps_its_other_lines(
        tmp_path):
    """A campaign_key is sealed as one value that names its vault and key, and opens
    under no other key, ref or kind. Put into a declaration it takes the key's place on
    its one line: every other line, a comment after the key included, stays as written,
    and a declaration that does not write its key on a line of its own is left alone."""
    key, ref, secret = os.urandom(32), secrets.token_hex(16), secrets.token_hex(32)
    custody = vault.Custody(vault.KEYCHAIN, ref)
    value = vault.seal_value(secret, vault.CAMPAIGN_KEY, custody, key)
    assert value.startswith(f"{SEALED_VALUE}keychain:{ref}:") and secret not in value
    assert vault.is_sealed_value(value) and not vault.is_sealed_value(secret)
    assert value != vault.seal_value(secret, vault.CAMPAIGN_KEY, custody, key), "a fresh nonce"

    def opened(text: str, *, kind: str = vault.CAMPAIGN_KEY, home_key: bytes = key) -> str:
        return vault.unseal_value(text, home=tmp_path, kind=kind, what="the key",
                                  home_key=home_key)

    assert opened(value) == secret
    for wrong in ({"kind": "keyring"}, {"home_key": os.urandom(32)}):
        with pytest.raises(vault.VaultError, match="does not open under home key"):
            opened(value, **wrong)
    with pytest.raises(vault.VaultError, match="does not open under home key"):
        opened(value.replace(ref, secrets.token_hex(16)))
    for broken in (f"{SEALED_VALUE}keychain:{ref}", f"{SEALED_VALUE}floppy:{ref}:AAAA",
                   f"{SEALED_VALUE}keychain:{ref[:-1]}:AAAA"):
        with pytest.raises(vault.VaultError, match="begins as a sealed value and is not"):
            opened(broken)

    path = tmp_path / "nostr.toml"
    written = ('# our campaign\nschema = "cf.transport/1"\nrelay = "wss://relay.example"\n'
               f'campaign_key = "{secret}"  # rotate in spring\ncampaign = "camp"\n'
               'operator_pubkeys = [\n  "npub1example",\n]\n')
    sealed = vault._with_campaign_key(written, value, path)
    assert sealed == written.replace(secret, value) and secret not in sealed
    assert vault._with_campaign_key(sealed, secret, path) == written, "and back, byte for byte"
    for odd in (written.replace(f'"{secret}"', f'"""\n{secret}"""'),      # over two lines
                written.replace("campaign_key =", "transport.campaign_key =")):
        with pytest.raises(vault.VaultError, match="on one line of its own"):
            vault._with_campaign_key(odd, value, path)


# ================================================================ a keychain home
def test_a_keychain_home_keeps_no_key_on_disk_from_setup_to_a_read(keychain, run, relay,
                                                                   tmp_path):
    """With the Keychain asked for, an operator's setup, a topic, a teammate's join and a
    read run as ever, and no nsec or epoch key of either home is on its disk: each
    identity and keyring file is sealed under its home's own key in the Keychain. A
    process that forgets the keys asks the Keychain again; a tampered or misplaced
    sealed file is refused, not read."""
    ops, laptop = tmp_path / "ops", tmp_path / "laptop"
    made = _keeper(run, relay, ops)
    token = run(ops, "operator", "topic", "invite", "wave", "--for", "alice")["token"]
    assert run(laptop, "alice", "join", token)["held_epochs"] == [1]
    run(ops, "operator", "--topic", "wave", "post", "bus", "sealed at rest", "--kind",
        "finding")
    seen = run(laptop, "alice", "--topic", "wave", "read", "bus", "--kind", "finding")
    assert [m["body"] for m in seen["messages"]] == ["sealed at rest"]

    trust = Trust.load(ops / "topics/wave.toml")
    epochs = dict(KeyRing.open(ops, trust, "operator").epochs)
    nsecs = [load_identity(n, base=h).signer_spec["nsec"]
             for h, n in ((ops, "operator"), (laptop, "alice"))]
    campaign_key = Trust.load(ops / "nostr.toml").campaign_key
    assert re.fullmatch(r"[0-9a-f]{64}", campaign_key), "a Trust holds the key itself"
    for home in (ops, laptop):
        assert vault.declared(home).backend == vault.KEYCHAIN
        files = vault.key_files(home)
        assert [kind for _, kind in files] == ["identity", "keyring"]
        assert all(p.read_text().startswith(SEALED) for p, _ in files)
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p, _ in files)
        on_disk = _all_bytes(home)
        assert b"nsec1" not in on_disk and not any(n.encode() in on_disk for n in nsecs)
        assert not any(key.encode() in on_disk for key in epochs.values())
        assert campaign_key.encode() not in on_disk, "nor the campaign's own key"
    declared = (ops / "nostr.toml").read_text()
    assert f'campaign_key = "{SEALED_VALUE}keychain:{vault.declared(ops).ref}:' in declared
    assert 'campaign = "camp"\n' in declared and f'relay = "{relay.url}"\n' in declared, \
        "what is no secret stays TOML a person reads"
    assert vault.status(ops)["campaign_keys"] == [{"path": str(ops / "nostr.toml"),
                                                   "sealed": True}]
    assert _refs(keychain) == sorted(vault.declared(h).ref for h in (ops, laptop)), \
        "one home key per home, in the witness's own keychain"

    vault.forget_keys()                     # the next open asks the Keychain
    assert load_identity("operator", base=ops).npub == made["npub"]
    assert KeyRing.open(ops, trust, "operator").epochs == epochs

    ring = ops / "keyrings/operator/wave.json"
    stray = ops / "identities/stray.json"
    shutil.copy2(ring, stray)
    with pytest.raises(vault.VaultError, match="sealed keyring file, opened where identity"):
        load_identity("stray", base=ops)
    stray.unlink()
    body = json.loads(ring.read_text())
    flipped = "A" if body["payload"][60] != "A" else "B"
    body["payload"] = body["payload"][:60] + flipped + body["payload"][61:]
    write_private(ring, json.dumps(body, separators=(",", ":")) + "\n")
    with pytest.raises(vault.VaultError, match="does not open under home key"):
        KeyRing.open(ops, trust, "operator")


def test_a_keychain_home_seals_its_campaign_key_and_the_keyrings_it_set_aside(
        keychain, run, relay, tmp_path, capsys):
    """Under the Keychain a campaign's key never rests in the clear: `setup` writes it
    sealed into nostr.toml, a teammate's join seals the one its invite carried under
    that home's own key, and both still read and write the encrypted bus. A keyring set
    aside under `archived-topics/` and a campaign_key an older crosswire (or a hand)
    left in the clear are sealed the next time a command starts, each read back first,
    and what was archived opens again where a keyring belongs. Run again, `setup` keeps
    the campaign's key. A sealed declaration carried to a machine without the home key
    says so and how to hand the key over, and one with a flipped payload is refused.
    `vault migrate --to plaintext` gives the declaration back as it was written."""
    ops, laptop = tmp_path / "ops", tmp_path / "laptop"
    _keeper(run, relay, ops)
    alice = run(laptop, "alice", "join", run(ops, "operator", "invite", "--for", "alice")["token"])
    relay.add_member(bech32.pubkey_hex(alice["npub"]))
    campaign_key = Trust.load(ops / "nostr.toml").campaign_key
    assert Trust.load(laptop / "nostr.toml").campaign_key == campaign_key
    sealed = {home: (home / "nostr.toml").read_text() for home in (ops, laptop)}
    for home, text in sealed.items():
        assert f'campaign_key = "{SEALED_VALUE}keychain:{vault.declared(home).ref}:' in text
        assert campaign_key.encode() not in _all_bytes(home)
    run(ops, "operator", "post", "bus", "under the campaign key", "--kind", "finding")
    assert [m["body"] for m in run(laptop, "alice", "read", "bus", "--kind", "finding")[
        "messages"]] == ["under the campaign key"]
    assert not any(b"under the campaign key" in e.content.encode() for e in relay.stored())
    again = run(ops, "operator", "setup", "--relay", relay.url, "--campaign", "camp")
    assert again["encrypted_nip44_v2"] is True
    assert Trust.load(ops / "nostr.toml").campaign_key == campaign_key, "setup keeps the key"

    # a topic set aside by hand, as plaintext, and a key an older crosswire left in the clear
    ring, archive = ops / "keyrings/operator/wave.json", ops / vault.ARCHIVE
    trust = Trust.load(ops / "topics/wave.toml")
    epochs = dict(KeyRing.open(ops, trust, "operator").epochs)
    plain_ring = vault.read_text(ring, ops, "keyring")
    write_private(archive / "wave.json", plain_ring)
    write_private(archive / "default/older.json", plain_ring)     # kept under its persona
    (ops / "topics/wave.toml").rename(archive / "wave.toml")
    ring.unlink()
    plain_declared = sealed[ops].replace(
        re.search(rf'{SEALED_VALUE}[^"]+', sealed[ops]).group(0), campaign_key)
    write_private(ops / "nostr.toml", plain_declared)
    before = vault.status(ops)
    assert (before["plaintext_files"], before["plaintext_campaign_keys"]) == (2, 1)
    assert "seals the plaintext files left" in before["next"]

    assert cli.main(["--home", str(ops), "--persona", "operator", "id"]) == 0
    said = capsys.readouterr().err
    assert "crosswire: sealed 2 key file(s) and 1 campaign key(s)" in said and "read back" in said
    for kept in (archive / "wave.json", archive / "default/older.json"):
        assert kept.read_text().startswith(SEALED)
        assert vault.read_text(kept, ops, "keyring") == plain_ring
    assert campaign_key.encode() not in _all_bytes(ops)
    assert not any(key.encode() in _all_bytes(ops) for key in epochs.values())
    after = vault.status(ops)
    assert (after["plaintext_files"], after["sealed_files"], after["plaintext_campaign_keys"],
            after["sealed_campaign_keys"], after["next"]) == (0, 3, 0, 1, "nothing to do")
    assert len(_refs(keychain)) == 2, "one home key per home still: none was made for this"
    assert cli.main(["--home", str(ops), "--persona", "operator", "id"]) == 0
    assert "crosswire:" not in capsys.readouterr().err, "nothing left to seal"

    # a folder of set-aside keys that others may enter: said, and the command still runs
    write_private(archive / "late.json", plain_ring)
    archive.chmod(0o755)
    assert cli.main(["--home", str(ops), "--persona", "operator", "id"]) == 0
    said = capsys.readouterr().err
    assert "keeps its keys where they are" in said and f"chmod 700 {archive}" in said
    assert (archive / "late.json").read_text() == plain_ring
    archive.chmod(0o700)
    assert cli.main(["--home", str(ops), "--persona", "operator", "id"]) == 0
    assert "crosswire: sealed 1 key file(s) of" in capsys.readouterr().err
    (archive / "late.json").unlink()

    # what was set aside comes back as it went: the sealed ring opens where rings belong
    (archive / "wave.json").rename(ring)
    (archive / "wave.toml").rename(ops / "topics/wave.toml")
    vault.forget_keys()
    assert KeyRing.open(ops, trust, "operator").epochs == epochs

    # on a machine that holds no such home key, and with a payload that was changed
    held = (ops / "nostr.toml").read_text()
    value = re.search(rf'{SEALED_VALUE}[^"]+', held).group(0)
    write_private(ops / "nostr.toml", held.replace(vault.declared(ops).ref,
                                                   secrets.token_hex(16)))
    with pytest.raises(ProfileError, match="sealed under a home key.*holds no .* item.*"
                                           "vault migrate --to plaintext"):
        Trust.load(ops / "nostr.toml")
    flipped = value[:-9] + ("A" if value[-9] != "A" else "B") + value[-8:]
    write_private(ops / "nostr.toml", held.replace(value, flipped))
    with pytest.raises(ProfileError, match="does not open under home key"):
        Trust.load(ops / "nostr.toml")
    assert "does not open under home key" in run(ops, "operator", "read", "bus", code=1)
    write_private(ops / "nostr.toml", held)

    back = run(ops, "operator", "vault", "migrate", "--to", "plaintext")
    assert back["moved_campaign_keys"] == [str(ops / "nostr.toml")]
    assert (ops / "nostr.toml").read_text() == plain_declared
    assert Trust.load(ops / "nostr.toml").campaign_key == campaign_key
    assert run(ops, "operator", "vault", "migrate")["moved_campaign_keys"] == [
        str(ops / "nostr.toml")]


def test_a_plaintext_home_keeps_its_campaign_key_as_written_and_says_so(run, relay, tmp_path,
                                                                        monkeypatch, capsys):
    """Where no vault is asked for (CROSSWIRE_SECRET_STORE=plaintext: this suite, headless
    CI, containers) nothing changes: `setup` writes the campaign_key in the clear, a
    command started later leaves it and an archived keyring alone, and `vault status`
    counts both as plaintext. A declaration no home keeps (a `--trust` file of the
    user's own) is written in the clear whatever vault is asked for."""
    ops = tmp_path / "ops"
    _keeper(run, relay, ops)
    declared = (ops / "nostr.toml").read_text()
    campaign_key = Trust.load(ops / "nostr.toml").campaign_key
    assert f'campaign_key = "{campaign_key}"\n' in declared
    (ops / vault.ARCHIVE).mkdir(mode=0o700)
    (ops / "keyrings/operator/wave.json").rename(ops / vault.ARCHIVE / "wave.json")
    archived = (ops / vault.ARCHIVE / "wave.json").read_bytes()
    assert cli.main(["--home", str(ops), "--persona", "operator", "id"]) == 0
    assert "crosswire:" not in capsys.readouterr().err
    assert (ops / "nostr.toml").read_text() == declared
    assert (ops / vault.ARCHIVE / "wave.json").read_bytes() == archived
    status = vault.status(ops)
    assert (status["custody"], status["plaintext_files"], status["sealed_files"]) == (
        "plaintext", 2, 0)
    assert status["files"][1] == {"path": str(ops / vault.ARCHIVE / "wave.json"),
                                  "kind": "keyring", "sealed": False}
    assert status["campaign_keys"] == [{"path": str(ops / "nostr.toml"), "sealed": False}]
    assert (status["plaintext_campaign_keys"], status["sealed_campaign_keys"]) == (1, 0)

    (ops / vault.ARCHIVE).chmod(0o755)      # a folder of keys others may enter
    assert "must belong to this user and be 0700" in run(ops, "operator", "vault", "migrate",
                                                         code=1)
    (ops / vault.ARCHIVE).chmod(0o700)

    elsewhere = tmp_path / "shared" / "nostr.toml"
    monkeypatch.setenv(vault.STORE_ENV, vault.KEYCHAIN)     # asked for, and not this file's
    cli._write_trust_file(elsewhere, cli._mapping(Trust.load(ops / "nostr.toml")))
    assert f'campaign_key = "{campaign_key}"\n' in elsewhere.read_text()
    assert vault.home_of(elsewhere) is None and vault.home_of(ops / "nostr.toml") == ops
    assert vault.home_of(ops / "topics/wave.toml") == ops
    assert vault.home_of(ops / "orgs/other/nostr.toml") == ops


def test_a_declaration_is_read_only_when_nobody_else_may_read_or_write_it(run, relay,
                                                                          tmp_path):
    """A transport declaration pins the relay and the operator keys and may hold the
    campaign key. `Trust.load` reads one only when it is a regular file with no group or
    other permission (0600, as the CLI writes one; 0400 too): a looser one is refused
    with the chmod that mends it, by the library and by a command alike, and nothing is
    read from it. The file that was opened is the file checked: a symbolic link to a
    private file is read, one to a loose file is not. A directory or a FIFO in its place
    is refused without waiting."""
    ops = tmp_path / "ops"
    _keeper(run, relay, ops)
    path = ops / "nostr.toml"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and Trust.load(path).campaign == "camp"
    for loose in (0o644, 0o640, 0o604, 0o660, 0o700, 0o666):
        path.chmod(loose)
        with pytest.raises(ProfileError, match=rf"nostr.toml is mode {loose:04o}.*"
                                               rf"chmod 600 {re.escape(str(path))}"):
            Trust.load(path)
    said = run(ops, "operator", "read", "bus", code=1)
    assert "is mode 0666" in said and f"chmod 600 {path}" in said and "Nothing was read" in said
    assert "is mode 0666" in run(ops, "operator", "--topic", "wave", "read", "bus", code=1), \
        "a topic's command reads the home's own declaration for its policy"
    path.chmod(0o400)
    assert Trust.load(path).campaign == "camp", "read-only for its owner is private too"
    path.chmod(0o600)
    assert run(ops, "operator", "read", "bus")["messages"] == []

    topic = ops / "topics/wave.toml"
    topic.chmod(0o644)
    assert "wave.toml is mode 0644" in run(ops, "operator", "--topic", "wave", "read", "bus",
                                           code=1)
    topic.chmod(0o600)

    link, loose = tmp_path / "link.toml", tmp_path / "loose.toml"
    link.symlink_to(path)
    assert Trust.load(link).campaign == "camp"
    loose.write_bytes(path.read_bytes())
    loose.chmod(0o644)
    link.unlink()
    link.symlink_to(loose)
    with pytest.raises(ProfileError, match="link.toml is mode 0644"):
        Trust.load(link)
    with pytest.raises(ProfileError, match="is not a regular file"):
        Trust.load(ops / "topics")
    os.mkfifo(tmp_path / "pipe.toml", 0o600)
    with pytest.raises(ProfileError, match="is not a regular file"):
        Trust.load(tmp_path / "pipe.toml")
    with pytest.raises(ProfileError, match="no transport declaration"):
        Trust.load(tmp_path / "absent.toml")


# ================================================================ migration
def test_migration_reads_every_key_back_before_its_plaintext_goes(keychain, run, relay,
                                                                  tmp_path, monkeypatch):
    """A home from before vaults (plaintext files, no declaration) moves into the
    Keychain with `vault migrate`: each file is sealed, and opens to exactly the bytes it
    held. Running it again changes nothing. The keeper still posts and its teammate (a
    plaintext home) still reads. `--to plaintext` gives the files back byte for byte, to
    carry the home to another machine."""
    ops, laptop = tmp_path / "ops", tmp_path / "laptop"
    monkeypatch.setenv(vault.STORE_ENV, vault.PLAINTEXT)
    _keeper(run, relay, ops)
    run(laptop, "alice", "join",
        run(ops, "operator", "topic", "invite", "wave", "--for", "alice")["token"])
    (ops / vault.DECLARATION).unlink()      # a home from before vaults declares nothing
    before = {p: (kind, p.read_bytes()) for p, kind in vault.key_files(ops)}
    assert len(before) == 2 and all(b"cf.sealed" not in raw for _, raw in before.values())
    assert vault.status(ops)["custody"] is None and vault.status(ops)["plaintext_files"] == 2

    declared = (ops / "nostr.toml").read_text()
    campaign_key = Trust.load(ops / "nostr.toml").campaign_key
    assert f'campaign_key = "{campaign_key}"' in declared, "plaintext, as the home was"

    monkeypatch.setenv(vault.STORE_ENV, vault.KEYCHAIN)
    moved = run(ops, "operator", "vault", "migrate")
    assert (moved["custody"], moved["previous"]) == ("keychain", "undeclared")
    assert sorted(moved["moved"]) == sorted(map(str, before))
    assert moved["moved_campaign_keys"] == [str(ops / "nostr.toml")]
    assert campaign_key not in (ops / "nostr.toml").read_text()
    assert Trust.load(ops / "nostr.toml").campaign_key == campaign_key
    assert _refs(keychain) == [moved["ref"]] == [vault.declared(ops).ref]
    for path, (kind, raw) in before.items():
        assert path.read_text().startswith(SEALED) and b"nsec1" not in path.read_bytes()
        assert vault.read_text(path, ops, kind).encode() == raw
    assert list(ops.rglob("*.part")) == [], "no staged copy is left behind"
    status = vault.status(ops)
    assert (status["custody"], status["plaintext_files"], status["sealed_files"]) == (
        "keychain", 0, 2)

    again = run(ops, "operator", "vault", "migrate")
    assert (again["moved"], again["unchanged"], again["ref"]) == ([], 2, moved["ref"])
    assert (again["moved_campaign_keys"], again["unchanged_campaign_keys"]) == ([], 1)

    vault.forget_keys()
    run(ops, "operator", "--topic", "wave", "post", "bus", "after the move", "--kind",
        "finding")
    read = run(laptop, "alice", "--topic", "wave", "read", "bus", "--kind", "finding")
    assert [m["body"] for m in read["messages"]] == ["after the move"]

    held = {p: vault.read_text(p, ops, kind) for p, kind in vault.key_files(ops)}
    back = run(ops, "operator", "vault", "migrate", "--to", "plaintext")
    assert (back["custody"], len(back["moved"])) == ("plaintext", 2)
    assert {p: p.read_text() for p, _ in vault.key_files(ops)} == held
    assert (ops / "nostr.toml").read_text() == declared, "the declaration too, as it was"
    assert vault.declared(ops) == vault.Custody(vault.PLAINTEXT)


def test_the_cli_seals_a_home_from_before_vaults_on_its_own(keychain, tmp_path, monkeypatch,
                                                            capsys):
    """A crosswire command started from its command line seals a home that declares
    nothing yet holds plaintext keys, before it runs, and says so on stderr. It leaves a
    declared plaintext home alone, does nothing under CROSSWIRE_SECRET_STORE=plaintext,
    never acts from the hooks' spool read, and seals a plaintext file an older crosswire
    writes into a sealed home the next time it starts."""
    legacy, opted, quiet = tmp_path / "legacy", tmp_path / "opted", tmp_path / "quiet"
    monkeypatch.setenv(vault.STORE_ENV, vault.PLAINTEXT)
    for home in (legacy, opted, quiet):
        create_identity("default", base=home)
    for home in (legacy, quiet):
        (home / vault.DECLARATION).unlink()
    plain = {h: (h / "identities/default.json").read_bytes() for h in (legacy, opted, quiet)}

    def cli_id(home: Path) -> tuple[dict, str]:
        assert cli.main(["--home", str(home), "id"]) == 0
        out, err = capsys.readouterr()
        return json.loads(out), err

    assert "crosswire:" not in cli_id(quiet)[1]
    assert (quiet / "identities/default.json").read_bytes() == plain[quiet]

    monkeypatch.setenv(vault.STORE_ENV, vault.KEYCHAIN)
    assert cli.main(["--home", str(legacy), "spool"]) == 0
    capsys.readouterr()
    assert (legacy / "identities/default.json").read_bytes() == plain[legacy]

    shown, said = cli_id(legacy)
    assert "crosswire: sealed 1 key file(s)" in said and "read back" in said
    assert shown["npub"] == json.loads(plain[legacy])["npub"]
    assert vault.declared(legacy).backend == vault.KEYCHAIN
    assert vault.read_text(legacy / "identities/default.json", legacy,
                           "identity").encode() == plain[legacy]

    assert "crosswire:" not in cli_id(opted)[1], "a declared plaintext home stays so"
    assert (opted / "identities/default.json").read_bytes() == plain[opted]

    write_private(legacy / "identities/default.json", plain[legacy])     # an older crosswire
    assert "crosswire: sealed 1 key file(s)" in cli_id(legacy)[1]
    assert (legacy / "identities/default.json").read_text().startswith(SEALED)
    assert len(_refs(keychain)) == 1, "the leftover is sealed under the home's one key"


def test_no_key_crosses_a_command_line(keychain, run, tmp_path, monkeypatch):
    """`ps` never shows a key: the Keychain stores through `security -i`, which reads its
    command on stdin, and every read comes back on stdout. A recording program in front
    of the real `security` logs each command line of a first identity, a fresh load, and
    a migration out of the Keychain and back in."""
    log, shim = tmp_path / "argv.log", tmp_path / "bin"
    shim.mkdir()
    (shim / "security").write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log}"\n'
                                   f'exec "{SECURITY}" "$@"\n')
    (shim / "security").chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim}{os.pathsep}{os.environ['PATH']}")
    home = tmp_path / "home"
    nsec = create_identity("default", base=home).signer_spec["nsec"]
    vault.forget_keys()
    assert load_identity("default", base=home).signer(timeout_s=WAIT).pubkey
    run(home, "default", "vault", "migrate", "--to", "plaintext")
    run(home, "default", "vault", "migrate")
    lines = log.read_text().splitlines()
    keys = [_home_key(keychain, ref) for ref in _refs(keychain)]
    assert len(keys) == 2 and lines.count("-i") == 2, "both home keys went in on stdin"
    assert any(line.startswith("find-generic-password") for line in lines)
    assert not [line for line in lines if nsec in line or any(k in line for k in keys)]


# ================================================================ no vault
def test_no_vault_refuses_a_new_home_and_leaves_plaintext_homes_as_they_are(
        tmp_path, monkeypatch, capsys):
    """Asked for a vault this machine does not have, a new home's first identity is
    refused, naming the plaintext opt-in, and nothing is written. A home from before
    vaults keeps its files byte for byte: the CLI says why and runs the command, and an
    explicit migration fails whole. The Keychain is never asked to store into a keychain
    file that is not there (`security` would quietly use the login keychain)."""
    missing = next(name for name in (vault.SECRET_SERVICE, vault.SYSTEMD_CREDS, vault.KEYCHAIN)
                   if vault._BACKENDS[name].unavailable())
    legacy = tmp_path / "legacy"
    create_identity("default", base=legacy)                 # under the suite's plaintext
    (legacy / vault.DECLARATION).unlink()
    key_file = legacy / "identities/default.json"
    plain = key_file.read_bytes()

    monkeypatch.setenv(vault.STORE_ENV, missing)
    fresh = tmp_path / "fresh"
    with pytest.raises(vault.VaultUnavailable, match=f"{vault.STORE_ENV}=plaintext"):
        create_identity("default", base=fresh)
    assert [p for p in fresh.rglob("*") if p.is_file()] == []

    assert cli.main(["--home", str(legacy), "id"]) == 0
    said = capsys.readouterr().err
    assert "keeps its keys where they are" in said and f"{vault.STORE_ENV}=plaintext" in said
    assert key_file.read_bytes() == plain and not (legacy / vault.DECLARATION).exists()

    assert cli.main(["--home", str(legacy), "vault", "migrate", "--to", missing]) == 1
    assert "no OS vault stored a home key" in capsys.readouterr().err
    assert key_file.read_bytes() == plain and not (legacy / vault.DECLARATION).exists()
    assert list(legacy.rglob("*.part")) == []

    monkeypatch.setenv(vault.STORE_ENV, vault.KEYCHAIN)
    monkeypatch.setenv(vault.KEYCHAIN_ENV, str(tmp_path / "gone.keychain-db"))
    with pytest.raises(vault.VaultUnavailable, match="is no keychain file|macOS's"):
        create_identity("default", base=tmp_path / "fresh-2")


# ================================================================ crosswire-gateway
def test_a_gateway_home_stays_the_plaintext_files_the_gateway_reads(tmp_path, monkeypatch,
                                                                    relay, request):
    """crosswire-gateway writes each account's home itself (identity `default` and its
    nostr.toml, onto a tmpfs, from its own sealed database), runs nostr-mailbox commands
    in it in-process (`build_parser().parse_args`, then `args.func`, never `cli.main`),
    and reads each keyring back as JSON to seal it in its database. Such a home declares
    nothing, so it stays those plaintext files even with a vault on offer and asked for."""
    armed = None
    if sys.platform == "darwin" and SECURITY is not None:
        armed = request.getfixturevalue("keychain")       # a wrong turn would land here
    else:
        monkeypatch.delenv(vault.STORE_ENV)                # `auto`
    home = tmp_path / "homes/account"
    secret = secp256k1.generate_secret()
    pubkey = secp256k1.pubkey_gen(secret).hex()
    npub = bech32.encode(bech32.NPUB, bytes.fromhex(pubkey))
    identity_file = home / "identities/default.json"
    write_private(identity_file, json.dumps(            # as provisioning._write_identity
        {"schema": IDENTITY_SCHEMA, "name": "default", "pubkey": pubkey, "npub": npub,
         "signer": {"type": "local", "nsec": bech32.encode(bech32.NSEC, secret)}},
        indent=2) + "\n", exclusive=True)
    cli._write_trust_file(home / "nostr.toml", {
        "schema": "cf.transport/1", "relay": relay.url, "campaign": "camp",
        "operator_pubkeys": [npub], "campaign_key": secrets.token_hex(32)})
    relay.add_member(pubkey)
    written = identity_file.read_bytes()

    def gateway_cli(*argv: str):                        # provisioning.Provisioner._cli
        args = cli.build_parser().parse_args(
            ["--home", str(home), "--identity", "default", "--timeout-seconds", str(WAIT),
             *argv])
        cli._from_environment(args)
        return args.func(args)

    gateway_cli("topic", "create", "room")
    gateway_cli("--topic", "room", "post", "bus", "from the gateway")

    ring = home / "keyrings/default/room.json"
    held = json.loads(ring.read_text())                 # provisioning.snapshot reads it so
    assert held["schema"] == "cf.keyring-file/1" and held["epochs"]
    assert identity_file.read_bytes() == written
    assert not (home / vault.DECLARATION).exists()
    status = vault.status(home)
    assert (status["custody"], status["plaintext_files"], status["sealed_files"]) == (
        None, 2, 0)
    assert status["campaign_keys"] == [{"path": str(home / "nostr.toml"), "sealed": False}]
    assert SEALED_VALUE not in (home / "nostr.toml").read_text(), "as the gateway wrote it"
    if armed is not None:
        assert _refs(armed) == [], "no home key was made for a gateway home"
    write_private(ring, json.dumps(held, indent=2) + "\n")   # written back from its database
    reopened = KeyRing.open(home, Trust.load(home / "topics/room.toml"), "default")
    assert sorted(reopened.epochs) == sorted(int(e) for e in held["epochs"])


# ================================================================ Linux vaults
@pytest.mark.parametrize(("backend", "tool", "opt_in"), [
    (vault.SECRET_SERVICE, "secret-tool", "CROSSWIRE_TEST_SECRET_SERVICE"),
    (vault.SYSTEMD_CREDS, "systemd-creds", "CROSSWIRE_TEST_SYSTEMD_CREDS"),
])
def test_a_linux_vault_seals_a_home_and_gives_it_back(backend, tool, opt_in, run, tmp_path,
                                                      monkeypatch):
    """The Secret Service and systemd-creds hold a home key as the Keychain does: the
    first identity is sealed, opens after the process forgets its keys, and migrates back
    to plaintext; no key crosses a command line (a recording program logs each one)."""
    if os.environ.get(opt_in) != "1":
        pytest.skip(f"{backend} writes into this machine's own vault: set {opt_in}=1 in a "
                    "disposable session or container")
    why = vault._BACKENDS[backend].unavailable()
    if why:
        pytest.skip(f"{backend} does not answer here: {why}")
    log, shim = tmp_path / "argv.log", tmp_path / "bin"
    shim.mkdir()
    (shim / tool).write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log}"\n'
                             f'exec "{shutil.which(tool)}" "$@"\n')
    (shim / tool).chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv(vault.STORE_ENV, backend)
    home = tmp_path / "home"
    custody = None
    try:
        made = create_identity("default", base=home)
        custody = vault.declared(home)
        assert custody.backend == backend
        text = (home / "identities/default.json").read_text()
        assert text.startswith(SEALED) and made.signer_spec["nsec"] not in text
        key = vault._KEYS[vault._slot(home, backend, custody.ref)].hex()
        vault.forget_keys()
        assert load_identity("default", base=home).npub == made.npub
        run(home, "default", "vault", "migrate", "--to", "plaintext")
        body = json.loads((home / "identities/default.json").read_text())
        assert body["signer"]["nsec"] == made.signer_spec["nsec"]
        lines = log.read_text().splitlines()
        assert lines and not [line for line in lines if key in line]
    finally:
        if custody is not None:
            vault._BACKENDS[backend].discard(home, custody.ref)
