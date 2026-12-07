"""What every witness shares: the shell the suite runs in decides nothing.

A post's `meta` and a reader's session come from the environment (`origin`): a harness
variable in the shell that runs pytest (CLAUDECODE, CLAUDE_CODE_SESSION_ID, CODEX_THREAD_ID,
ANTIGRAVITY_*) would label every post and split every spool by session. Each witness
starts without them; one that wants a session or a harness sets it. Nor does the
checkout the suite runs from: a post's `workspace` is the Git repository and branch of
the working directory, so each witness starts in a directory of its own, in no
repository. Nor does an MCP usage log: each witness writes its own. Nor does an OS vault:
each witness keeps its keys in plaintext files unless it asks for a vault of its own
(tests/test_vault.py)."""
import os

import pytest

from nostr_mailbox import mcp, origin, telemetry, vault


@pytest.fixture(autouse=True)
def _no_ambient_harness(monkeypatch, tmp_path_factory):
    for name in [*origin.ENVIRONMENT, *(k for k in os.environ if k.startswith("CLAUDE_CODE_"))]:
        monkeypatch.delenv(name, raising=False)
    # Never read the operator's real ~/.local/state/contextfeed/session-identities.json in tests.
    monkeypatch.setenv(origin.CONTEXTFEED_STATE_ENV,
                       str(tmp_path_factory.mktemp("no-contextfeed")))


@pytest.fixture(autouse=True)
def _no_ambient_workspace(monkeypatch, tmp_path_factory):
    """Each witness runs in a fresh directory outside any Git repository, and so do the
    processes it starts: no post is labelled with this checkout's name and branch
    (`origin.git_workspace`). One that wants a workspace makes a repository, or sets
    CROSSWIRE_WORKSPACE."""
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))
    assert origin.git_workspace() is None, "pytest's temporary directory is inside a repository"


@pytest.fixture(autouse=True)
def _private_usage_log(monkeypatch, tmp_path_factory):
    """Every MCP server a witness runs, in this process or a child, records its usage in a
    log of the witness's own (`telemetry`), never the user's: CROSSWIRE_TELEMETRY_PATH is
    set to a fresh 0700 directory, and the shell's results mode and opt-out are cleared."""
    monkeypatch.setenv(telemetry.PATH_ENV,
                       str(tmp_path_factory.mktemp("usage") / telemetry.FILE_NAME))
    for name in (telemetry.NO_TELEMETRY_ENV, mcp.RESULTS_ENV):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _keys_in_plaintext_files(monkeypatch, tmp_path_factory):
    """No witness reaches the user's Keychain or Secret Service by accident. Every home a
    witness makes keeps plaintext 0600 files (CROSSWIRE_SECRET_STORE=plaintext, the opt-in
    for headless CI and tests), and CROSSWIRE_KEYCHAIN names a keychain file that does not
    exist, which the Keychain backend refuses before `security` runs: a witness that did
    reach for the Keychain fails, and writes nothing into the login keychain. Children
    inherit both. A witness that wants a vault sets its own (a throwaway keychain file)."""
    monkeypatch.setenv(vault.STORE_ENV, vault.PLAINTEXT)
    monkeypatch.setenv(vault.KEYCHAIN_ENV,
                       str(tmp_path_factory.mktemp("no-keychain") / "absent.keychain-db"))
    yield
    vault.forget_keys()
