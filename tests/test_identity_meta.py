"""Witnesses for who a post says it is: `owner`, `agent` and `workspace` inside the
encrypted `meta`, beside the v0.4 `machine`, `harness` and `session_id`.

Nothing is mocked. The repositories `origin.git_workspace` reads are made by the real
`git` (a branch, a linked worktree, a detached HEAD, an unborn branch), and its answer is
held against `git rev-parse`; the layouts Git itself would never write (a HEAD that says
nothing, a `.git` file that points nowhere) are written by hand. Seat files are real
files in a home of the witness's own. Posts travel over LoopbackRelay, a real relay on a
loopback socket, through `cli.main` in this process, `serve_stdio` on real byte streams,
and `mcp.call_tool` called as crosswire-gateway calls it (`local_files=False`, a `Client`
with a name and a session). `origin` is also checked as the pure functions it is.

tests/conftest.py starts each witness outside any repository and without the shell's
harness variables. Here each one also gets a HOME of its own, and is checked afterwards
never to have made `~/.config/nostr-mailbox` there: a home is always named."""
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from nostr_mailbox import LoopbackRelay, Trust, bech32, cli, identity, mcp, origin
from nostr_mailbox._files import write_private
from nostr_mailbox.backend import CampaignSession, Message, NostrRelayChannelBackend
from nostr_mailbox.errors import NostrError
from nostr_mailbox.identity import IdentityError
from nostr_mailbox.profile import PROFILE_KIND, Kind, ProfileError, decode, profile_name

WAIT = 5.0              # the suite's convention: a witness that passes never waits this long
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, identity.HOME_ENV)
V04 = "machine,harness,session_id"
GIT = shutil.which("git")
needs_git = pytest.mark.skipif(GIT is None, reason="no git on PATH to make a real repository")


@pytest.fixture(autouse=True)
def _a_home_of_its_own(monkeypatch, tmp_path):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    user_home = tmp_path / "user-home"
    user_home.mkdir()
    monkeypatch.setenv("HOME", str(user_home))
    yield
    assert not (user_home / ".config" / "nostr-mailbox").exists(), \
        "a witness reached for the default home"


@pytest.fixture
def run(capsys):
    """The CLI in this process as `persona` at `home`: its JSON, or with `code` 1 its
    error line."""
    def invoke(home: Path, persona: str, *argv, code: int = 0):
        status = cli.main(["--home", str(home), "--persona", persona, *map(str, argv)])
        out, err = capsys.readouterr()
        assert status == code, err or out
        return json.loads(out) if code == 0 else err
    return invoke


def _git(cwd: Path, *argv: str) -> str:
    """The real git, deaf to this machine's own configuration."""
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "witness", "GIT_AUTHOR_EMAIL": "witness@example.invalid",
           "GIT_COMMITTER_NAME": "witness", "GIT_COMMITTER_EMAIL": "witness@example.invalid"}
    done = subprocess.run([GIT, *argv], cwd=cwd, env=env, capture_output=True, text=True,
                          timeout=60, check=False)
    assert done.returncode == 0, f"git {' '.join(argv)}: {done.stderr}"
    return done.stdout.strip()


def _repo(path: Path, branch: str = "main") -> Path:
    path.mkdir(parents=True)
    _git(path, "init", "-q", "-b", branch)
    (path / "README").write_text("witness\n")
    _git(path, "add", "README")
    _git(path, "commit", "-q", "-m", "first")
    return path


def _setup(run, relay, home: Path, persona: str = "operator") -> Trust:
    made = run(home, persona, "setup", "--relay", relay.url, "--campaign", "camp")
    relay.add_member(bech32.pubkey_hex(made["npub"]))
    return Trust.load(home / "nostr.toml")


def _payload(relay, trust: Trust, ident: str) -> dict:
    [event] = [e for e in relay.stored() if e.id == ident]
    return decode(event, trust, kind=Kind.MESSAGE, record_type="message", topic="bus")


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def _stdio(home: Path, persona: str, *calls: tuple[str, dict], client: str | None = None):
    """One stdio MCP session: `initialize` as `client` when named, then each call. The
    JSON each tool said, in order."""
    frames = []
    if client:
        frames.append({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                       "params": {"protocolVersion": "2025-06-18",
                                  "clientInfo": {"name": client, "version": "1"}}})
    frames += [{"jsonrpc": "2.0", "id": n, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}
               for n, (name, arguments) in enumerate(calls, 1)]
    written = io.BytesIO()
    assert mcp.serve_stdio(io.BytesIO(b"".join(json.dumps(f).encode() + b"\n" for f in frames)),
                           written, home_dir=home, default_persona=persona, watch=False) == 0
    replies = {r["id"]: r for r in map(json.loads, written.getvalue().splitlines())}
    return [(replies[n]["result"]["isError"],
             json.loads(replies[n]["result"]["content"][0]["text"]))
            for n in range(1, len(calls) + 1)]


# ------------------------------------------------------------------ pure functions
def test_who_is_what_was_given_then_the_environment_then_what_the_home_keeps():
    """`owner`: given, CROSSWIRE_OWNER, the saved display name; never guessed. `agent`:
    given, CROSSWIRE_AGENT, the handle saved for the session, the seat its launcher
    named, then the session's codename; none for a caller with no session. `workspace`:
    given, CROSSWIRE_WORKSPACE, the repository of the working directory. For a caller on
    another machine the environment, the working directory and the codename say nothing:
    only what its connection gave and what the home keeps."""
    env = {origin.OWNER_ENV: " Env Owner ", origin.AGENT_ENV: "env-agent",
           origin.WORKSPACE_ENV: "env/space"}
    saved = {"saved_owner": "Saved Owner", "saved_agent": "saved-agent"}
    given = {"owner": "Given", "agent": "given-agent", "workspace": "given@space"}

    assert origin.who({}, cwd="/") == {}, "nobody said, and a person at a terminal has no session"
    assert origin.who({}, session="s-1", cwd="/") == {"agent": origin.codename("s-1")}
    assert origin.who({}, session="s-1", seat="reviewer-2", cwd="/") == {"agent": "reviewer-2"}
    assert origin.who({}, session="s-1", seat="reviewer-2", cwd="/", **saved) == {
        "owner": "Saved Owner", "agent": "saved-agent"}
    assert origin.who(env, session="s-1", seat="reviewer-2", cwd="/", **saved) == {
        "owner": "Env Owner", "agent": "env-agent", "workspace": "env/space"}
    assert origin.who(env, session="s-1", cwd="/", **saved, **given) == given
    assert origin.who({origin.OWNER_ENV: "  "}, saved_owner=" ", cwd="/") == {}, "blank is unset"

    assert origin.who(env, session="hosted-1", local=False) == {}, \
        "a server's environment names the server, not its client: and no codename"
    assert origin.who(env, session="hosted-1", local=False, seat=None, **saved) == {
        "owner": "Saved Owner", "agent": "saved-agent"}
    assert origin.who(env, session="hosted-1", local=False, **saved, **given) == given

    one, other = origin.codename("thread-42"), origin.codename("thread-43")
    assert one == origin.codename("thread-42") != other, "a session keeps its codename"
    assert re.fullmatch(r"[a-z]+-[a-z]+", one) and re.fullmatch(r"[a-z]+-[a-z]+", other)
    for words in (origin._ADJECTIVES, origin._NOUNS):
        assert len(set(words)) == len(words) and all(re.fullmatch(r"[a-z]+", w) for w in words)


def test_meta_places_who_it_is_given_and_sends_only_the_keys_it_may():
    """`origin.meta` still says where from the environment alone, exactly as v0.4 did;
    who is placed as given. CROSSWIRE_META_KEYS names the only keys sent (the v0.4
    three hold a seat at the v0.4 shape), a name that is no meta key is refused, and
    CROSSWIRE_NO_META still sends none. The wire takes the six keys and no other."""
    where = {"CROSSWIRE_MACHINE": "rig-7", "CODEX_THREAD_ID": "t-1"}
    v04 = {"machine": "rig-7", "harness": "codex", "session_id": "t-1"}
    who = {"owner": "Casper", "agent": "reviewer", "workspace": "crosswire@main"}
    assert origin.META_KEYS == (*origin.WHERE_KEYS, *origin.WHO_KEYS) == (
        "machine", "harness", "session_id", "owner", "agent", "workspace")
    assert origin.meta(where) == v04, "who is never read from the environment here"
    assert origin.meta({**where, origin.AGENT_ENV: "x", origin.OWNER_ENV: "y"}) == v04
    assert origin.meta(where, **who) == {**v04, **who}
    assert origin.meta(where, owner=" Casper ", agent=" ", workspace=None) == {
        **v04, "owner": "Casper"}

    assert origin.meta({**where, origin.META_KEYS_ENV: V04}, **who) == v04
    assert origin.meta({**where, origin.META_KEYS_ENV: "harness agent, owner"}, **who) == {
        "harness": "codex", "owner": "Casper", "agent": "reviewer"}
    assert origin.sent_keys({origin.META_KEYS_ENV: "  "}) == origin.META_KEYS
    with pytest.raises(NostrError, match=r"\['host'\].*nothing was sent"):
        origin.meta({**where, origin.META_KEYS_ENV: "machine,host"}, **who)
    assert origin.meta({**where, origin.NO_META_ENV: "1"}, **who) == {}
    assert origin.meta(where, no_meta=True, **who) == {}
    assert {origin.OWNER_ENV, origin.AGENT_ENV, origin.WORKSPACE_ENV,
            origin.META_KEYS_ENV} <= set(origin.ENVIRONMENT), "what a test clears"

    said = Message(body="b", meta={**v04, **who, "owner": " Casper "})
    assert said.meta == {**v04, **who}
    assert cli.message_key("bus", said) == _digest("bus", "b", "message", "", [], None, [],
                                                   None, {**v04, **who})
    for bad, why in (({"role": "x"}, "not among"), ({"owner": " "}, "non-empty"),
                     ({"agent": 5}, "non-empty"), ({"workspace": "w" * 129}, "over 128"),
                     ("casper", "is an object of machine, harness, session_id, owner")):
        with pytest.raises(ProfileError, match=why):
            Message(body="b", meta=bad)


# ------------------------------------------------------------------ the workspace
@needs_git
def test_a_workspace_is_the_repository_and_branch_git_itself_names(tmp_path):
    """`<repo>@<branch>` from a repository's own files, held against `git rev-parse`: in
    the working tree and below it, on a branch with a slash, in a linked worktree (the
    repository's name, not the worktree's directory), on a detached HEAD (the start of
    the commit id), and on a branch with no commit yet."""
    repo = _repo(tmp_path / "crosswire")
    assert origin.git_workspace(str(repo)) == "crosswire@main"
    (repo / "pkg" / "deep").mkdir(parents=True)
    assert origin.git_workspace(str(repo / "pkg" / "deep")) == "crosswire@main"

    _git(repo, "checkout", "-q", "-b", "feat/agent-identity")
    assert _git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "feat/agent-identity"
    assert origin.git_workspace(str(repo)) == "crosswire@feat/agent-identity"

    linked = tmp_path / "elsewhere" / "wt-review"
    linked.parent.mkdir()
    _git(repo, "worktree", "add", "-q", "-b", "review", str(linked))
    assert (linked / ".git").is_file(), "a linked worktree: .git is a file"
    assert origin.git_workspace(str(linked)) == "crosswire@review"
    assert origin.git_workspace(str(repo)) == "crosswire@feat/agent-identity"

    _git(linked, "checkout", "-q", "--detach")
    commit = _git(linked, "rev-parse", "HEAD")
    assert origin.git_workspace(str(linked)) == f"crosswire@{commit[:7]}"
    assert commit.startswith(_git(linked, "rev-parse", "--short=7", "HEAD"))

    unborn = tmp_path / "fresh"
    unborn.mkdir()
    _git(unborn, "init", "-q", "-b", "trunk")
    assert origin.git_workspace(str(unborn)) == "fresh@trunk"


@needs_git
def test_a_workspace_never_stops_a_post_whatever_the_directory_holds(tmp_path, monkeypatch):
    """Outside a repository there is no workspace. Nor is there one where the files say
    nothing usable: a HEAD that is neither a ref nor a commit, an empty HEAD, a `.git`
    file that is no pointer or points nowhere, a HEAD that is not text, a working
    directory that was removed. A name longer than the wire carries is cut to what it
    carries. None of them raises."""
    assert origin.git_workspace(str(tmp_path)) is None
    assert origin.who({}, cwd=str(tmp_path)) == {}

    repo = _repo(tmp_path / "repo")
    head = repo / ".git" / "HEAD"
    ref = head.read_text()
    for said in ("gibberish\n", "", "ref:\n", "0123abc\n"):
        head.write_text(said)
        assert origin.git_workspace(str(repo)) is None, said
    head.write_bytes(b"\xff\xfe\x00 not text")
    assert origin.git_workspace(str(repo)) is None
    head.write_text(ref)
    assert origin.git_workspace(str(repo)) == "repo@main"

    for said in ("not a pointer\n", f"gitdir: {tmp_path / 'nowhere'}\n"):
        stray = tmp_path / f"stray-{len(said)}"
        stray.mkdir()
        (stray / ".git").write_text(said)
        assert origin.git_workspace(str(stray)) is None, said

    long = "b" * 200
    _git(repo, "checkout", "-q", "-b", long)
    clipped = origin.git_workspace(str(repo))
    assert len(clipped) == origin.META_MAX_CHARS and clipped.startswith("repo@bbb")
    assert clipped.endswith("…")
    assert Message(body="b", meta={"workspace": clipped}).meta["workspace"] == clipped

    gone = tmp_path / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    gone.rmdir()
    assert origin.git_workspace() is None and origin.who({}) == {}

    assert origin.workspace_of({origin.WORKSPACE_ENV: "pod-7/ws"}, cwd=str(repo)) == "pod-7/ws"
    assert origin.workspace_of({}, cwd=str(repo), local=False) is None


# ------------------------------------------------------------------- the seat card
def test_a_seat_keeps_its_display_name_and_a_sessions_handle_beside_its_key(tmp_path):
    """The display name and each session's handle are 0600 files under `seats/`, in 0700
    directories, read back as saved and replaced whole. The key file is never written
    again. A name that a post could not carry (blank, over the wire's 128 characters,
    more than one line) is refused when it is saved; a file that is no seat file is an
    error naming it; a home that saved nothing says none."""
    home = tmp_path / "home"
    key = identity.create_identity("scout", base=home)
    written = key.path.read_bytes()
    assert identity.display_name("scout", base=home) is None
    assert identity.session_agent("scout", "s-1", base=home) is None
    assert not (home / identity.SEATS).exists(), "reading saves nothing"

    card = identity.save_display_name("scout", "  Casper de Vries ", base=home)
    assert card == home / "seats" / "scout.json"
    assert json.loads(card.read_text()) == {"schema": "cf.seat/1",
                                            "display_name": "Casper de Vries"}
    assert identity.display_name("scout", base=home) == "Casper de Vries"
    assert identity.display_name("other", base=home) is None, "a name is one seat's"

    kept = identity.save_session_agent("scout", "s-1", "reviewer", base=home)
    assert kept == home / "seats" / "scout" / f"{hashlib.sha256(b's-1').hexdigest()}.json"
    assert json.loads(kept.read_text()) == {"schema": "cf.seat/1", "session_id": "s-1",
                                            "agent": "reviewer"}
    odd = "a session/with ../ and \n in it"
    identity.save_session_agent("scout", odd, "odd-one", base=home)
    assert identity.session_agent("scout", odd, base=home) == "odd-one"
    assert identity.session_agent("scout", "s-1", base=home) == "reviewer"
    assert identity.session_agent("scout", "s-2", base=home) is None
    assert sorted(p.parent for p in (home / "seats").rglob("*.json")) == [
        home / "seats", home / "seats" / "scout", home / "seats" / "scout"], \
        "a session id never names a path"
    for path in (card, kept):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700

    identity.save_session_agent("scout", "s-1", " ", base=home)
    identity.save_display_name("scout", None, base=home)
    assert identity.session_agent("scout", "s-1", base=home) is None
    assert identity.display_name("scout", base=home) is None

    for bad, why in (("x" * 129, "129 characters, 101% of the 128"),
                     ("two\nlines", "one line"), ("tab\there", "one line")):
        with pytest.raises(IdentityError, match=why):
            identity.save_display_name("scout", bad, base=home)
        with pytest.raises(IdentityError, match=why):
            identity.save_session_agent("scout", "s-1", bad, base=home)
    with pytest.raises(IdentityError, match="names none"):
        identity.save_session_agent("scout", " ", "reviewer", base=home)
    with pytest.raises(IdentityError, match="must match"):
        identity.save_display_name("../escape", "x", base=home)
    assert identity.save_display_name("scout", "x" * 128, base=home) == card

    for text, why in (("{not json", "is not JSON"), ("[]", "seat file"),
                      ('{"schema": "cf.identity/1"}', "seat file"),
                      ('{"schema": "cf.seat/1", "display_name": 7}', "is empty")):
        card.write_text(text)
        with pytest.raises(IdentityError, match=why) as refused:
            identity.display_name("scout", base=home)
        assert str(card) in str(refused.value)
    assert key.path.read_bytes() == written and identity.load_identity(
        "scout", base=home).pubkey == key.pubkey, "the key file is as it was made"


def test_a_profile_names_a_key_only_as_its_own_word():
    """A kind 0 event's `display_name`, else its `name`, as one line; none when it gives
    neither, or is not an object."""
    assert profile_name('{"name": "casper", "display_name": " Casper\\n de  Vries "}') == (
        "Casper de Vries")
    assert profile_name('{"name": "casper", "display_name": " "}') == "casper"
    assert profile_name('{"name": 7, "about": "x"}') is None
    for nothing in ("", "not json", "[]", '"casper"', "{}", "[" * 100_000):
        assert profile_name(nothing) is None


# ------------------------------------------------------------- over a real relay
@needs_git
def test_a_cli_post_says_who_it_is_sealed_and_a_v04_seat_still_reads_and_writes(
        run, tmp_path, monkeypatch):
    """A post carries its owner (the seat's saved display name), its agent (the handle
    the session saved; `--agent` for one post; CROSSWIRE_AGENT for a shell) and its
    workspace (the repository it runs in), inside the NIP-44 payload and in no tag. A
    session nobody named posts under its codename, a person at a terminal under none.
    CROSSWIRE_META_KEYS holds a seat at the v0.4 payload under its v0.4 key, and
    `--no-meta` at the v0.3 one. A reader shows all of it, and a message written before
    any of this reads as it always did."""
    repo = _repo(tmp_path / "crosswire", "feat/identity")
    monkeypatch.chdir(repo)
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        trust = _setup(run, relay, ops)
        monkeypatch.setenv("CROSSWIRE_MACHINE", "rig-7")
        where = {"machine": "rig-7", "harness": "cli"}

        human = run(ops, "operator", "post", "bus", "a person at a terminal")["id"]
        assert _payload(relay, trust, human)["meta"] == {
            **where, "workspace": "crosswire@feat/identity"}, "no session, no owner said"

        monkeypatch.setenv("CODEX_THREAD_ID", "thread-42")
        session = {"machine": "rig-7", "harness": "codex", "session_id": "thread-42"}
        unnamed = run(ops, "operator", "post", "bus", "nobody named me")["id"]
        assert _payload(relay, trust, unnamed)["meta"] == {
            **session, "agent": origin.codename("thread-42"),
            "workspace": "crosswire@feat/identity"}

        said = run(ops, "operator", "whoami", "--owner", "Casper", "--agent", "vault-fix")
        full = {**session, "owner": "Casper", "agent": "vault-fix",
                "workspace": "crosswire@feat/identity"}
        assert (said["meta"], said["display_name"], said["session_agent"]) == (
            full, "Casper", "vault-fix") and "next" not in said
        named = run(ops, "operator", "post", "bus", "named", "--subject", "s")["id"]
        payload = _payload(relay, trust, named)
        assert payload["meta"] == full
        assert payload["key"] == _digest("bus", "named", "message", "s", [], None, [], None, full)
        [event] = [e for e in relay.stored() if e.id == named]
        assert not any(w in json.dumps([event.tags, event.content]) for w in (
            "Casper", "vault-fix", "feat/identity", "crosswire@", "owner", "workspace"))
        assert sorted(t[0] for t in event.tags) == sorted(
            t[0] for t in next(e for e in relay.stored() if e.id == human).tags), \
            "no tag the relay did not already see"

        once = run(ops, "operator", "post", "bus", "one post", "--agent", "reviewer")["id"]
        assert _payload(relay, trust, once)["meta"]["agent"] == "reviewer"
        monkeypatch.setenv(origin.AGENT_ENV, "env-agent")
        monkeypatch.setenv(origin.OWNER_ENV, "Env Owner")
        monkeypatch.setenv(origin.WORKSPACE_ENV, "pod-7/ws")
        shell = run(ops, "operator", "post", "bus", "this shell")["id"]
        assert _payload(relay, trust, shell)["meta"] == {
            **session, "owner": "Env Owner", "agent": "env-agent", "workspace": "pod-7/ws"}
        for name in (origin.AGENT_ENV, origin.OWNER_ENV, origin.WORKSPACE_ENV):
            monkeypatch.delenv(name)
        monkeypatch.setenv(cli.SEAT_ENV, "reviewer-2")
        other = run(ops, "operator", "post", "bus", "a sibling", "--session-id", "thread-43")["id"]
        assert _payload(relay, trust, other)["meta"]["agent"] == "reviewer-2", \
            "the seat its launcher named, for a session that saved no handle"
        monkeypatch.setenv(cli.SEAT_ENV, "operator")
        plain = run(ops, "operator", "post", "bus", "seat is the persona", "--session-id",
                    "thread-43")["id"]
        assert _payload(relay, trust, plain)["meta"]["agent"] == origin.codename("thread-43")
        monkeypatch.delenv(cli.SEAT_ENV)

        monkeypatch.setenv(origin.META_KEYS_ENV, V04)
        held = run(ops, "operator", "post", "bus", "held at v0.4")["id"]
        monkeypatch.delenv(origin.META_KEYS_ENV)
        assert _payload(relay, trust, held) == {
            "body": "held at v0.4", "kind": "message", "subject": "", "refs": [],
            "reply_to": None, "meta": session,
            "key": _digest("bus", "held at v0.4", "message", "", [], None, [], None, session)}
        bare = run(ops, "operator", "post", "bus", "no meta", "--no-meta")["id"]
        assert set(_payload(relay, trust, bare)) == {"body", "kind", "subject", "refs",
                                                     "reply_to", "key"}
        monkeypatch.setenv(origin.META_KEYS_ENV, "machine,host")
        assert "['host']" in run(ops, "operator", "post", "bus", "typo", code=1)
        monkeypatch.delenv(origin.META_KEYS_ENV)

        read = run(ops, "operator", "read", "bus")
        rows = {m["id"]: m for m in read["messages"]}
        assert "rejected" not in read and len(rows) == 9
        assert rows[named]["meta"] == full and rows[held]["meta"] == session
        assert "meta" not in rows[bare]
        assert rows[human]["meta"] == {**where, "workspace": "crosswire@feat/identity"}

        monkeypatch.setenv(origin.NO_META_ENV, "1")
        quiet = run(ops, "operator", "whoami")
        assert quiet["meta"] == {} and origin.NO_META_ENV in quiet["note"]


def test_whoami_saves_nothing_it_cannot_keep_and_joining_as_a_name_saves_it_once(
        run, tmp_path, monkeypatch):
    """`whoami` alone reads. A handle needs a session to be kept for; a name a post could
    not carry is refused; `--owner ""` saves that there is none. `join --as` saves the
    name as the seat's display name when it has none, and never over one it has: an
    inviter's own label for the newcomer is announced and not saved."""
    with LoopbackRelay(member_claims=True) as relay:
        ops, laptop = tmp_path / "ops", tmp_path / "laptop"
        trust = _setup(run, relay, ops)
        first = run(ops, "operator", "whoami")
        assert first["meta"] == {"machine": origin.machine(), "harness": "cli"}
        assert (first["display_name"], first["session_agent"]) == (None, None)
        assert "whoami --owner" in first["next"] and not (ops / "seats").exists()

        assert "kept for a session" in run(ops, "operator", "whoami", "--agent", "x", code=1)
        assert "129 characters" in run(ops, "operator", "whoami", "--owner", "x" * 129, code=1)
        assert "choose one" in run(ops, "operator", "whoami", "--owner", "x", "--from-profile",
                                   code=1)
        assert not (ops / "seats").exists(), "a refusal saved nothing"
        kept = run(ops, "operator", "whoami", "--agent", "lead", "--session-id", "s-9")
        assert kept["meta"]["agent"] == kept["session_agent"] == "lead"
        assert run(ops, "operator", "whoami", "--session-id", "s-8")["meta"]["agent"] == (
            origin.codename("s-8")), "a handle is one session's"
        cleared = run(ops, "operator", "whoami", "--agent", "", "--session-id", "s-9")
        assert cleared["session_agent"] is None
        assert cleared["meta"]["agent"] == origin.codename("s-9")
        run(ops, "operator", "whoami", "--owner", "Ops")
        assert run(ops, "operator", "whoami", "--owner", "")["display_name"] is None

        for_ann = run(ops, "operator", "invite", "--for", "annie")["token"]
        joined = run(laptop, "ann", "join", for_ann)
        assert joined["member"] == "annie" and "display_name" not in joined
        assert identity.display_name("ann", base=laptop) is None, "the inviter's label"

        own = run(laptop, "bob", "join", run(ops, "operator", "invite")["token"], "--as",
                  " Bob B. ")
        assert own["display_name"] == "Bob B."
        assert identity.display_name("bob", base=laptop) == "Bob B."
        posted = run(laptop, "bob", "post", "bus", "hello from bob")["id"]
        assert _payload(relay, trust, posted)["meta"]["owner"] == "Bob B."

        again = run(laptop, "bob", "join", run(ops, "operator", "invite")["token"], "--as",
                    "Robert")
        assert "display_name" not in again and identity.display_name(
            "bob", base=laptop) == "Bob B.", "a name already saved stands"

        monkeypatch.setenv(origin.OWNER_ENV, "x" * 129)
        assert "meta.owner is 129 characters" in run(laptop, "bob", "post", "bus", "too long",
                                                     code=1)


def test_a_seat_can_take_the_name_its_own_profile_gives_it(run, tmp_path):
    """`profile_names` reads each key's newest kind 0 event from the relay, and
    `whoami --from-profile` saves this key's as the seat's display name: one read, and
    nothing published. A key with no profile, or one that names nobody, saves nothing."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        trust = _setup(run, relay, ops)
        me = identity.load_identity("operator", base=ops)
        before = len(relay.stored())
        assert "no kind 0 profile" in run(ops, "operator", "whoami", "--from-profile", code=1)
        assert identity.display_name("operator", base=ops) is None

        with CampaignSession(trust, me.signer(timeout_s=WAIT)) as session:
            assert session.profile_names([]) == {} == session.profile_names([me.pubkey])
            stamp = int(session.clock())
            for age, content in ((2, '{"name": "old-handle"}'),
                                 (1, '{"name": "casper", "display_name": "Casper"}')):
                session.relay.publish(session.relay.sign(PROFILE_KIND, [], content,
                                                         created_at=stamp - age))
            assert session.profile_names([me.pubkey, "f" * 64]) == {me.pubkey: "Casper"}
        published = len(relay.stored())
        assert published > before

        said = run(ops, "operator", "whoami", "--from-profile")
        assert (said["display_name"], said["meta"]["owner"]) == ("Casper", "Casper")
        assert len(relay.stored()) == published, "reading a profile publishes nothing"


# ---------------------------------------------------------------------- over MCP
@needs_git
def test_an_mcp_session_names_itself_once_and_its_posts_carry_who_it_is(
        run, tmp_path, monkeypatch):
    """`mailbox_list` with `agent` keeps the handle for the session and says so; every
    later post of that session carries it, also from a server started again. The post
    also carries the seat's display name and the repository the stdio server runs in.
    A handle the wire could not carry, or one asked for beside `detail`, is refused and
    nothing is saved; a blank one gives the session its codename back."""
    repo = _repo(tmp_path / "crosswire")
    monkeypatch.chdir(repo)
    monkeypatch.setenv("CROSSWIRE_MACHINE", "rig-7")
    monkeypatch.setenv(origin.SESSION_ENV, "claude-session-1")
    session = {"machine": "rig-7", "harness": "claude-code", "session_id": "claude-session-1"}
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        trust = _setup(run, relay, ops)
        identity.save_display_name("operator", "Casper", base=ops)

        [(error, listed)] = _stdio(ops, "operator", ("mailbox_list", {}), client="Claude Code")
        assert not error and "agent" not in listed, "a plain list is the list it was"
        [(_, unnamed)] = _stdio(ops, "operator", ("mailbox_post", {"channel": "bus",
                                                                   "body": "unnamed"}),
                                client="Claude Code")
        assert _payload(relay, trust, unnamed["id"])["meta"] == {
            **session, "owner": "Casper", "agent": origin.codename("claude-session-1"),
            "workspace": "crosswire@main"}

        [(error, refused)] = _stdio(ops, "operator", ("mailbox_list", {"agent": "x" * 129}))
        assert error and (refused["code"], refused["field"]) == ("invalid_argument", "agent")
        [(error, refused)] = _stdio(ops, "operator", ("mailbox_list", {
            "agent": "reviewer", "detail": "diagnostics"}))
        assert error and refused["code"] == "conflicting_arguments"
        assert refused["next"] == {"tool": "mailbox_list", "arguments": {"agent": "reviewer"}}
        assert not (ops / "seats" / "operator").exists(), "a refusal saved nothing"

        # One call a session: a stdio server runs its calls at once, each on a thread of
        # its own, so a post sent before the list answered could be signed before the
        # handle is kept. A client names itself, reads the answer, then posts.
        [(_, named)] = _stdio(ops, "operator", ("mailbox_list", {"agent": " reviewer "}),
                              client="Claude Code")
        assert named["agent"] == "reviewer" and named["persona"] == "operator"
        [(_, first)] = _stdio(ops, "operator", ("mailbox_post", {"channel": "bus",
                                                                 "body": "named"}),
                              client="Claude Code")
        full = {**session, "owner": "Casper", "agent": "reviewer", "workspace": "crosswire@main"}
        assert _payload(relay, trust, first["id"])["meta"] == full

        [(_, later)] = _stdio(ops, "operator", ("mailbox_post", {"channel": "bus",
                                                                 "body": "another server"}),
                              client="Claude Code")
        assert _payload(relay, trust, later["id"])["meta"] == full, "kept for the session"
        cli_post = run(ops, "operator", "post", "bus", "the same session's CLI")["id"]
        assert _payload(relay, trust, cli_post)["meta"] == {**full, "harness": "cli"}

        [(_, history)] = _stdio(ops, "operator", ("mailbox_history", {"channel": "bus"}))
        shown = {m["id"]: m for m in history["messages"]}
        assert shown[first["id"]]["meta"] == full and shown[first["id"]]["from"] == "operator", \
            "who a post says it is rides in meta: `from` stays the persona this home trusts"

        [(_, reset)] = _stdio(ops, "operator", ("mailbox_list", {"agent": " "}))
        assert reset["agent"] == origin.codename("claude-session-1")


@needs_git
def test_a_client_on_another_machine_is_never_labelled_as_the_server(run, tmp_path,
                                                                    monkeypatch):
    """Called as crosswire-gateway calls it (`local_files=False`, a `Client` with a name
    and a session), a post carries nothing this process's environment or working
    directory says about who: no CROSSWIRE_OWNER, CROSSWIRE_AGENT or CROSSWIRE_WORKSPACE,
    no seat, no repository, no codename. It carries what the home keeps (the display
    name, the handle that connection's session took) and what its transport gave the
    `Client`; a `Client` built as before, with a name and a session alone, still works."""
    repo = _repo(tmp_path / "gateway-checkout")
    monkeypatch.chdir(repo)
    for name, value in ((origin.OWNER_ENV, "The Server"), (origin.AGENT_ENV, "server-agent"),
                        (origin.WORKSPACE_ENV, "server/ws"), (cli.SEAT_ENV, "server-seat"),
                        ("CROSSWIRE_MACHINE", "gw-1")):
        monkeypatch.setenv(name, value)
    with LoopbackRelay(member_claims=True) as relay:
        home = tmp_path / "account"
        trust = _setup(run, relay, home, "default")
        hosted = {"home_dir": str(home), "local_files": False, "bound_persona": "default",
                  "timeout_seconds": WAIT}

        def post(client: mcp.Client, body: str) -> dict:
            said = mcp.call_tool("mailbox_post", {"channel": "bus", "body": body},
                                 client=client, **hosted)
            return _payload(relay, trust, said["id"])["meta"]

        chatgpt = mcp.Client(name="ChatGPT", session_id="hosted-0123456789ab")
        where = {"machine": "gw-1", "harness": "chatgpt", "session_id": "hosted-0123456789ab"}
        assert post(chatgpt, "from a hosted client") == where

        identity.save_display_name("default", "Account Owner", base=home)
        listed = mcp.call_tool("mailbox_list", {"agent": "researcher"}, client=chatgpt, **hosted)
        assert listed["agent"] == "researcher"
        assert post(chatgpt, "named") == {**where, "owner": "Account Owner",
                                          "agent": "researcher"}
        console = mcp.Client(name="web-console", session_id="web-0123456789ab")
        assert post(console, "a person in a browser") == {
            "machine": "gw-1", "harness": "web-console", "session_id": "web-0123456789ab",
            "owner": "Account Owner"}, "another connection took no handle, and is given none"

        told = mcp.Client(name="openapi", session_id="openapi-1", owner="Dana",
                          agent="planner", workspace="docs@main")
        assert post(told, "its transport said who") == {
            "machine": "gw-1", "harness": "openapi", "session_id": "openapi-1",
            "owner": "Dana", "agent": "planner", "workspace": "docs@main"}

        signer = identity.load_identity("default", base=home).signer(timeout_s=WAIT)
        with CampaignSession(trust, signer) as session:
            assert len(list(NostrRelayChannelBackend(session).history("bus"))) == 4
            assert session.rejected == []


def test_contextfeed_session_identities_v1_carryover(tmp_path):
    """origin.who inherits active handle and owner from Contextfeed's version-1
    session-identities.json (mapping antigravity->agy and claude-code->claude), ignores
    non-active sessions, lets explicit env/saved names win, and never reads local state
    for remote (local=False) callers."""
    state_dir = tmp_path / "cf-state"
    state_dir.mkdir(mode=0o700)
    write_private(state_dir / "session-identities.json", json.dumps({   # 0600, as it writes
        "version": 1,
        "sessions": {
            "agy:example-agy-session": {
                "handle": "contextfeed-lead",
                "owner": "casper",
                "campaign": "example-campaign",
                "role": "owner",
                "stance": "owner",
                "state": "active",
                "updated_at": "2000-01-01T00:00:00Z",
            },
            "claude:example-claude-session": {
                "handle": "example-worker",
                "owner": "casper",
                "state": "active",
            },
            "codex:done-session-1": {
                "handle": "retired-worker",
                "owner": "casper",
                "state": "done",
            },
        },
    }))

    agy_env = {
        origin.CONTEXTFEED_STATE_ENV: str(state_dir),
        "ANTIGRAVITY_AGENT": "1",
        "ANTIGRAVITY_CONVERSATION_ID": "example-agy-session",
    }
    assert origin.who(agy_env, session="example-agy-session") == {
        "owner": "casper", "agent": "contextfeed-lead",
    }
    # Saved seat owner & explicit env override Contextfeed cleanly.
    assert origin.who({**agy_env, origin.AGENT_NAME_ENV: "override-lead"},
                      session="example-agy-session",
                      saved_owner="Casper") == {
        "owner": "Casper", "agent": "override-lead",
    }
    # Remote callers (local=False) never read local Contextfeed state.
    assert origin.who(agy_env, session="example-agy-session", local=False) == {}

    # Claude harness alias (`claude-code` -> `claude`) resolves cleanly.
    claude_env = {
        origin.CONTEXTFEED_STATE_ENV: str(state_dir),
        "CLAUDECODE": "1",
        "CLAUDE_CODE_SESSION_ID": "example-claude-session",
    }
    assert origin.who(claude_env, session="example-claude-session") == {
        "owner": "casper", "agent": "example-worker",
    }

    # Done/inactive sessions are ignored (falls back to codename, no owner).
    done_env = {origin.CONTEXTFEED_STATE_ENV: str(state_dir), "CODEX_THREAD_ID": "done-session-1"}
    assert origin.who(done_env, session="done-session-1") == {
        "agent": origin.codename("done-session-1"),
    }


def test_contextfeed_identities_are_read_from_a_private_file_and_matched_whole(tmp_path, capsys):
    """Contextfeed's session-identities.json is another program's file, so it is read as
    one. An entry names a post only for its own harness and its whole session id: a
    session of another harness that shares the id, or only its end, takes nothing. The
    file is read where Contextfeed writes it (CONTEXTFEED_STATE_DIR, else under
    XDG_STATE_HOME, else ~/.local/state), and only when it is a regular file of this
    user's, mode 0600, with one name, reached through no symbolic link, within the 64 KiB
    cap. Refused, it names nobody, the post still gets its codename, and stderr says why
    once. Every file below is a real file; the FIFO is a real FIFO, opened without
    waiting on a writer.

    Not witnessed: a file another user owns (making one needs root)."""
    session, tail = "example-agy-session", "agy-session"
    entry = {"handle": "contextfeed-lead", "owner": "casper", "state": "active"}

    def kept(folder: Path, sessions: dict, *, pad: int = 0) -> Path:
        folder.mkdir(mode=0o700, parents=True)
        body = json.dumps({"version": 1, "sessions": sessions})
        write_private(folder / origin.CONTEXTFEED_FILE, body + " " * (pad - len(body)))
        return folder / origin.CONTEXTFEED_FILE

    def named(folder: Path, harness: str = "antigravity", sid: str = session):
        return origin.contextfeed_identity({origin.CONTEXTFEED_STATE_ENV: str(folder)},
                                           harness_name=harness, session=sid)

    # exact (harness, session): Crosswire's name for a harness, or Contextfeed's own
    exact = tmp_path / "exact"
    kept(exact, {f"agy:{session}": entry, f"codex:outer-{session}": entry})
    assert named(exact) == named(exact, "agy") == ("contextfeed-lead", "casper")
    assert named(exact, "claude-code") == (None, None), "another harness with the same id"
    assert named(exact, "codex") == (None, None), "an entry that only ends in the id"
    assert named(exact, sid=tail) == (None, None), "the end of an id is not the id"
    assert named(exact, sid=session.upper()) == (None, None)
    assert origin.who({origin.CONTEXTFEED_STATE_ENV: str(exact), "CLAUDECODE": "1"},
                      session=session) == {"agent": origin.codename(session)}
    assert capsys.readouterr().err == "", "a file that is read, or not there, says nothing"

    # where Contextfeed writes it: its own variable, else XDG_STATE_HOME, else ~/.local/state
    xdg, home_state = tmp_path / "xdg", Path(os.environ["HOME"]) / ".local/state"
    kept(xdg / "contextfeed", {f"agy:{session}": {**entry, "handle": "from-xdg"}})
    kept(home_state / "contextfeed", {f"agy:{session}": {**entry, "handle": "from-home"}})
    ask = {"harness_name": "antigravity", "session": session}
    assert origin.contextfeed_identity({"XDG_STATE_HOME": str(xdg)}, **ask)[0] == "from-xdg"
    assert origin.contextfeed_identity({}, **ask)[0] == "from-home"
    assert origin.contextfeed_identity({"XDG_STATE_HOME": str(xdg),
                                        origin.CONTEXTFEED_STATE_ENV: str(exact)},
                                       **ask)[0] == "contextfeed-lead"
    assert origin.contextfeed_path({"XDG_STATE_HOME": str(xdg)}) == str(
        xdg / "contextfeed" / origin.CONTEXTFEED_FILE)

    # a file that is not this user's own private file names nobody, and says why
    def refused(folder: Path, why: str) -> None:
        assert named(folder) == (None, None)
        said = capsys.readouterr().err
        assert said.startswith("crosswire: ") and why in said and str(folder) in said, said
        assert said.count("\n") == 1
        assert named(folder) == (None, None) and capsys.readouterr().err == "", "said once"

    loose = tmp_path / "loose"
    kept(loose, {f"agy:{session}": entry}).chmod(0o640)
    refused(loose, "it is mode 0640")
    (loose / origin.CONTEXTFEED_FILE).chmod(0o600)
    assert named(loose) == ("contextfeed-lead", "casper"), "mended with the chmod it named"

    linked = tmp_path / "linked"
    linked.mkdir(mode=0o700)
    (linked / origin.CONTEXTFEED_FILE).symlink_to(exact / origin.CONTEXTFEED_FILE)
    refused(linked, "symbolic link")

    twice = tmp_path / "twice"
    os.link(kept(twice, {f"agy:{session}": entry}), twice / "another-name.json")
    refused(twice, "a regular file with one name")

    piped = tmp_path / "piped"
    piped.mkdir(mode=0o700)
    os.mkfifo(piped / origin.CONTEXTFEED_FILE, 0o600)
    refused(piped, "a regular file with one name")      # and no writer was waited for

    garbled = tmp_path / "garbled"
    garbled.mkdir(mode=0o700)
    write_private(garbled / origin.CONTEXTFEED_FILE, '{"version": 1, "sessions": {')
    refused(garbled, "it is not JSON")

    # the cap: a file of exactly 64 KiB is read whole, one byte more is refused whole
    cap = origin.CONTEXTFEED_MAX_BYTES
    assert cap == 64 * 1024
    full, over = tmp_path / "full", tmp_path / "over"
    assert kept(full, {f"agy:{session}": entry}, pad=cap).stat().st_size == cap
    assert named(full) == ("contextfeed-lead", "casper")
    assert kept(over, {f"agy:{session}": entry}, pad=cap + 1).stat().st_size == cap + 1
    refused(over, f"it is {cap + 1:,} bytes, over the {cap:,}-byte cap")
