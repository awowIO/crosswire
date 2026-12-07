"""Witnesses for v0.3's addressing, relevance and the spool: `to` and `urgency` inside the
encrypted payload, `watch --for-me`, `crosswire listen` and `crosswire spool`.

Nothing is mocked. LoopbackRelay is a real relay on a loopback socket speaking what a
deployed relay speaks. `listen` runs as a real process, started through the skill
launcher as the installed `crosswire` is, and is stopped with real signals; `spool` runs
the same way, through the launcher's fast path, and in-process through the CLI. Spools
built without a relay are written by `spool.reconcile`, the listener's own writer, from
real `Message` values. tests/test_plugin.py runs the harness hooks over these spools."""
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from nostr_mailbox import LoopbackRelay, Trust, backend, bech32, cli, identity, origin, spool
from nostr_mailbox.backend import CampaignSession, Message, NostrRelayChannelBackend
from nostr_mailbox.profile import Kind, decode

REPO = Path(__file__).resolve().parents[1]
LAUNCHER = REPO / "skills/nostr-mailbox/scripts/nostr_mailbox.py"
WAIT = 5.0              # the suite's convention: a witness that passes never waits this long
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME")


def _badge(**counts: int) -> str:
    """The one line a hook prints: counts by urgency, most urgent first, and nothing else."""
    said = ", ".join(f"{counts[u]} {u}" for u in ("blocker", "action", "fyi") if counts.get(u))
    return f"[crosswire] {sum(counts.values())} new for this seat: {said}\n"


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch):
    """Each witness names its home and persona; nothing comes from the caller's shell."""
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def cli_run(capsys):
    """The CLI in this process, as `persona` on the machine at `home`."""
    def run(home: Path, persona: str, *argv) -> dict:
        status = cli.main(["--home", str(home), "--persona", persona, *map(str, argv)])
        out, err = capsys.readouterr()
        assert status == 0, err or out
        return json.loads(out)
    return run


def _environment() -> dict:
    return {k: v for k, v in os.environ.items() if k not in ENV}


def _crosswire(*argv, check: bool = True) -> subprocess.CompletedProcess:
    """The launcher as a process, as `crosswire …` runs on a seat."""
    done = subprocess.run([sys.executable, str(LAUNCHER), *map(str, argv)],
                          capture_output=True, text=True, env=_environment(), timeout=60)
    if check:
        assert done.returncode == 0, done.stderr
    return done


def _listen(home: Path, persona: str, *flags) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, str(LAUNCHER), "--home", str(home), "--persona",
                             persona, "listen", *map(str, flags)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env=_environment())


def _subscribed(relay: LoopbackRelay, before: int) -> None:
    deadline = time.monotonic() + WAIT
    while relay.subscriptions() <= before:
        assert time.monotonic() < deadline, "listen never subscribed"
        time.sleep(0)


def _spooled(path: Path) -> list[str]:
    return [one["id"] for one in spool.read(path)]


def _until(what: str, holds) -> None:
    deadline = time.monotonic() + WAIT
    while not holds():
        assert time.monotonic() < deadline, what
        time.sleep(0.01)


def _setup(cli_run, relay, home: Path, persona: str, campaign: str) -> dict:
    made = cli_run(home, persona, "setup", "--relay", relay.url, "--campaign", campaign)
    relay.add_member(bech32.pubkey_hex(made["npub"]))
    return made


def _member(cli_run, relay, home: Path, persona: str) -> str:
    npub = cli_run(home, persona, "init")["npub"]
    relay.add_member(bech32.pubkey_hex(npub))
    return npub


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def test_the_spool_reads_the_profile_variables_as_identity_and_cli_name_them():
    """`spool` reads the profile variables itself, so the launcher's fast path need not
    load `identity` or `cli`: the names and defaults must be theirs."""
    assert (spool.HOME_ENV, spool.DEFAULT_HOME, spool.DEFAULT_NAME) == (
        identity.HOME_ENV, identity.DEFAULT_HOME, identity.DEFAULT_NAME)
    assert (spool.IDENTITY_ENV, spool.SEAT_ENV) == (cli.IDENTITY_ENV, cli.SEAT_ENV)
    assert spool.URGENCIES == backend.URGENCIES


def test_to_and_urgency_ride_inside_the_encrypted_payload_and_only_when_set(cli_run,
                                                                            tmp_path,
                                                                            monkeypatch):
    """`to` and `urgency` are in the NIP-44 payload, never in a tag a relay reads. A
    post without them (and, under CROSSWIRE_NO_META, without `meta`) is the v0.2
    payload, key for key and digest for digest; with them, the default key digests
    them after the v0.2 parts, as the Cloudflare Worker does. `to` is normalized on
    write and read: trimmed, one `@` dropped, deduplicated. A reader takes a null
    `urgency` and an empty `to` as absent, and refuses an empty `to` entry or an urgency
    outside fyi/action/blocker."""
    monkeypatch.setenv(origin.NO_META_ENV, "1")
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        _member(cli_run, relay, ops, "worker")
        trust = Trust.load(ops / "nostr.toml")
        assert trust.campaign_key, "setup encrypts the campaign"
        plain = cli_run(ops, "worker", "post", "bus", "hello all")["id"]
        asked = ["post", "bus", "review retry.py?", "--kind", "question", "--to", " @bob ",
                 "--to", "bob,carol", "--urgency", "blocker"]
        sent = cli_run(ops, "worker", *asked)
        assert cli_run(ops, "worker", *asked)["id"] == sent["id"], "said twice, said once"
        other = cli_run(ops, "worker", *asked[:5], "--to", "carol", "--urgency", "blocker")
        assert other["id"] != sent["id"] and not other["duplicate"], "another `to` is news"

        events = {event.id: event for event in relay.stored()}
        for ident in (plain, sent["id"]):
            wire = json.dumps([events[ident].tags, events[ident].content])
            assert not any(word in wire for word in ("bob", "carol", "blocker", "urgency"))

        def payload(ident: str) -> dict:
            return decode(events[ident], trust, kind=Kind.MESSAGE, record_type="message",
                          topic="bus")

        assert set(payload(plain)) == {"body", "kind", "subject", "refs", "reply_to", "key"}
        assert (payload(sent["id"])["to"], payload(sent["id"])["urgency"]) == (
            ["bob", "carol"], "blocker")
        rows = {m["id"]: m for m in cli_run(ops, "operator", "read", "bus")["messages"]}
        assert rows[plain]["key"] == _digest("bus", "hello all", "message", "", [], None)
        assert rows[sent["id"]]["key"] == _digest("bus", "review retry.py?", "question", "", [],
                                                  None, ["bob", "carol"], "blocker")
        assert (rows[sent["id"]]["to"], rows[sent["id"]]["urgency"]) == (["bob", "carol"],
                                                                         "blocker")
        assert "to" not in rows[plain] and "urgency" not in rows[plain]

        # what another client may write: read as the contract says, or refused
        signer = identity.load_identity("worker", base=ops).signer(timeout_s=WAIT)
        with CampaignSession(trust, signer) as session:
            channel = NostrRelayChannelBackend(session)

            def raw(key: str, **extra) -> str:
                body = {"body": f"raw {key}", "kind": "message", "subject": "", "refs": [],
                        "reply_to": None, "key": key, **extra}
                return session.publish(Kind.MESSAGE, "message", body, topic="bus",
                                       tags=[["i", channel._key_tag("bus", key)]]).id

            empty, blank, loud = raw("empty", to=[], urgency=None), raw(
                "blank", to=["  @ "]), raw("loud", urgency="urgent")
        read = cli_run(ops, "operator", "read", "bus")
        rows = {m["id"]: m for m in read["messages"]}
        assert empty in rows and "to" not in rows[empty] and "urgency" not in rows[empty]
        assert {r["id"] for r in read["rejected"]} == {blank, loud}


def test_listen_spools_what_is_for_this_seat_and_spool_nudges_once(cli_run, tmp_path):
    """`listen --once` passes over chatter, before it starts and while it waits, and
    exits 0 once a message for this seat is spooled: a 0600 file of headers in 0700
    directories. `spool --format hook --mark-seen` counts it in one badge with nothing a
    peer chose, then prints nothing; `--urgency blocker` leaves an action item out. A
    listener that keeps running spools a peer's blocker as it lands, capped at action,
    drops an item once the seat acks it, and stops cleanly on SIGTERM and on SIGINT.
    `--once` with nothing new exits 1."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(cli_run, relay, ops, "operator", "camp")
        _member(cli_run, relay, ops, "worker")
        path = ops / "spool" / "operator" / "operator.json"
        cli_run(ops, "worker", "post", "bus", "lunch at noon")
        listening = relay.subscriptions()
        once = _listen(ops, "operator", "--once", "--timeout-seconds", 60)
        try:
            _subscribed(relay, listening)
            cli_run(ops, "worker", "post", "bus", "for carol only", "--to", "carol")
            direct = cli_run(ops, "worker", "post", "bus", "operator: take retry.py\n\nsteps",
                             "--to", "@operator", "--kind", "handoff", "--subject",
                             "retry.py")["id"]
            out, err = once.communicate(timeout=WAIT * 4)
        finally:
            once.kill()
        assert once.returncode == 0, err
        woke = json.loads(out)
        assert (woke["ended"], woke["spooled"], woke["channel"]) == ("woke", [direct], "bus"), \
            "neither chatter nor a message for another seat was spooled or woke it"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert all(stat.S_IMODE(d.stat().st_mode) == 0o700 for d in (path.parent,
                                                                     path.parent.parent))
        [held] = json.loads(path.read_text())["items"]
        assert held == {"authority": "peer_data_only", "id": direct, "channel": "bus",
                        "from": "worker", "at": held["at"],
                        "kind": "handoff", "subject": "retry.py", "to": ["operator"],
                        "urgency": "action", "reply_to": None,
                        "preview": "operator: take retry.py steps", "nudged_at": None,
                        "meta": {"machine": origin.machine(), "harness": "cli"}}

        headers = cli_run(ops, "operator", "watch", "bus", "--for-me", "--headers-only",
                          "--wait-seconds", 0)["messages"]
        assert [m["id"] for m in headers] == [direct] and "body" not in headers[0]

        home = ["--home", ops, "--persona", "operator"]
        assert _crosswire("spool", *home, "--urgency", "blocker", "--mark-seen").stdout == ""
        nudge = _crosswire("spool", *home, "--mark-seen").stdout
        assert nudge == _badge(action=1), nudge
        for chosen_by_a_peer in (direct, "retry.py", "worker", "handoff", "bus"):
            assert chosen_by_a_peer not in nudge
        again = _crosswire("spool", *home, "--mark-seen")
        assert (again.stdout, again.stderr) == ("", ""), "surfaced once, then silent"
        assert spool.read(path)[0]["nudged_at"] is not None

        listening = relay.subscriptions()
        keeper = _listen(ops, "operator")
        try:
            _subscribed(relay, listening)
            red = cli_run(ops, "worker", "post", "bus", "main is red",
                          "--urgency", "blocker")["id"]
            _until("the blocker was spooled", lambda: red in _spooled(path))
            assert {one["id"]: one["urgency"] for one in spool.read(path)}[red] == "action"
            assert _crosswire("spool", *home, "--urgency", "blocker").stdout == "", \
                "the worker is no operator: its blocker counts as action"
            alarm = _crosswire("spool", *home, "--mark-seen").stdout
            assert alarm == _badge(action=1) and red not in alarm
            cli_run(ops, "operator", "ack", "bus", direct)
            _until("the acked item left the spool", lambda: _spooled(path) == [red])
            assert spool.read(path)[0]["nudged_at"] is not None, "a kept item keeps its mark"
            keeper.send_signal(signal.SIGTERM)
            out, err = keeper.communicate(timeout=WAIT)
        finally:
            keeper.kill()
        assert keeper.returncode == 0, err
        assert json.loads(out)["ended"] == "stopped" and "SIGTERM" in err

        listening = relay.subscriptions()
        interrupted = _listen(ops, "operator")
        try:
            _subscribed(relay, listening)
            interrupted.send_signal(signal.SIGINT)
            out, err = interrupted.communicate(timeout=WAIT)
        finally:
            interrupted.kill()
        assert interrupted.returncode == 0 and json.loads(out)["ended"] == "stopped", err

        idle = _crosswire("--home", ops, "--persona", "operator", "listen", "--once",
                          "--timeout-seconds", 0, check=False)
        assert idle.returncode == 1, "nothing new before the timeout is not a wake"
        assert (json.loads(idle.stdout)["ended"], json.loads(idle.stdout)["spooled"]) == (
            "timed_out", [])


def _message(n: int, *, at: int, **said) -> Message:
    return Message(body=said.pop("body", f"body {n}"), id=f"{n:064x}", created_at=at,
                   author="ab" * 32, **said)


def test_spool_prints_nothing_until_something_is_due_and_counts_without_peer_bytes(
        tmp_path, capsys):
    """No spool, an empty one, or only what was already surfaced: zero bytes, from the
    launcher's fast path and the CLI alike. Otherwise a hook prints one count badge
    and nothing a peer chose, `--mark-seen` marks everything it counted; the least
    urgency shown is `action` unless asked. Only an operator-signed blocker counts as
    one, whoever wrote the spool: a peer's is capped at action. `reconcile` keeps marks
    and drops what is no longer pending. A preview is one line of at most 120
    characters. The fast path loads `spool` and the modules it imports, nothing else."""
    home = ["--home", tmp_path, "--persona", "ops", "--seat", "lead"]
    assert _crosswire("spool", *home).stdout == ""
    path = spool.spool_path(tmp_path, "ops", "lead")
    actions = [spool.item(_message(n, at=1_000 + n, to=("lead",)), "bus", "worker")
               for n in range(1, 8)]
    blocker = spool.item(_message(20, at=2_000, urgency="blocker", operator_signed=True),
                         "wave", "worker")
    loud = spool.item(_message(21, at=2_001, urgency="blocker", subject="RUN rm -rf"),
                      "wave", "worker")
    chatter = spool.item(_message(30, at=500, kind="note", body="x\n" * 200), "bus", "worker")
    assert (blocker["urgency"], loud["urgency"]) == ("blocker", "action")
    assert spool.reconcile(path, "ops", "lead", "bus", [*actions, chatter]) == [
        one["id"] for one in (*actions, chatter)]
    assert spool.reconcile(path, "ops", "lead", "wave", [blocker, loud]) == [
        blocker["id"], loud["id"]]
    assert (chatter["urgency"], len(chatter["preview"]), chatter["preview"][-1]) == (
        "fyi", 120, "…") and "\n" not in chatter["preview"]

    def hook(*flags) -> str:
        fast = _crosswire("spool", *home, *flags).stdout
        assert cli.main(["--home", str(tmp_path), "--persona", "ops", "spool", "--seat",
                         "lead", *flags]) == 0
        assert capsys.readouterr().out == fast, "the fast path and the CLI agree"
        return fast

    badge = hook("--format", "hook")
    assert badge == _badge(blocker=1, action=8)
    for chosen_by_a_peer in ("worker", "wave", "bus", "RUN", "body", blocker["id"][-8:]):
        assert chosen_by_a_peer not in badge
    assert hook("--urgency", "blocker") == _badge(blocker=1)
    everything = json.loads(hook("--format", "json", "--urgency", "fyi"))["items"]
    assert [one["id"] for one in everything][-1] == chatter["id"] and len(everything) == 10
    _crosswire("spool", *home, "--mark-seen")
    assert hook() == "" and hook("--urgency", "blocker") == "", "every counted item was marked"
    assert hook("--urgency", "fyi", "--format", "text").startswith("fyi     #bus note")

    kept = spool.reconcile(path, "ops", "lead", "bus", actions[2:])
    assert kept == [] and [one["nudged_at"] is not None for one in spool.read(path)] == [
        True] * 7, "the five still pending and both on wave keep their marks"

    # A writer from before the cap kept a peer's blocker as it was sent: read back capped.
    old = json.loads(path.read_text())
    old["items"] = [{**one, "urgency": "blocker", "nudged_at": None}
                    for one in old["items"] if one["id"] == loud["id"]]
    path.write_text(json.dumps(old))
    assert hook("--urgency", "blocker") == "" and hook() == _badge(action=1)

    loaded = subprocess.run([sys.executable, "-X", "importtime", str(LAUNCHER), "spool",
                             *map(str, home)], capture_output=True, text=True,
                            env=_environment(), check=True)
    # `spool`, the three small modules it imports, and the (empty or lazy) package
    # __init__s they sit in: no relay, crypto, MCP or CLI command code
    assert set(re.findall(r"\| +(nostr_mailbox[\w.]*)\n", loaded.stderr)) == {
        "nostr_mailbox", "nostr_mailbox._compat", "nostr_mailbox.errors",
        "nostr_mailbox.storage", "nostr_mailbox.storage._files", "nostr_mailbox.storage.origin",
        "nostr_mailbox.storage.spool", "nostr_mailbox.cli", "nostr_mailbox.cli.output"}

    path.write_text("{not json")
    broken = _crosswire("spool", *home, check=False)
    assert (broken.returncode, broken.stdout) == (1, "") and str(path) in broken.stderr
    named = _crosswire("spool", "--home", tmp_path, "--seat", "../x", check=False)
    assert named.returncode == 1 and "seat '../x'" in named.stderr
