"""Witnesses for `listen --all-topics` (one process following every topic a persona holds
a keyring of, into one spool) and `post`'s spellings: `--channel`/`--topic` after the
command, `--body`, and a lone word as the message inside a topic, whose journal is bus.

Nothing is mocked. LoopbackRelay is a real relay on a loopback socket; `cli.main` runs in
this process, and `listen` runs as a real process through the skill launcher, stopped with
a real signal. A second home joins the topics from real `nm1_` tokens."""
import io
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from nostr_mailbox import LoopbackRelay, bech32, cli, spool

REPO = Path(__file__).resolve().parents[1]
LAUNCHER = REPO / "skills/nostr-mailbox/scripts/nostr_mailbox.py"
WAIT = 5.0              # the suite's convention: a witness that passes never waits this long
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME")


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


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


def _listen(home: Path, persona: str, *flags) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, str(LAUNCHER), "--home", str(home), "--persona",
                             persona, "listen", *map(str, flags)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _until(what: str, holds) -> None:
    deadline = time.monotonic() + WAIT
    while not holds():
        assert time.monotonic() < deadline, what
        time.sleep(0.01)


def _setup(run, relay, home: Path) -> None:
    made = run(home, "operator", "setup", "--relay", relay.url, "--campaign", "camp")
    relay.add_member(bech32.pubkey_hex(made["npub"]))


def _ids(rows) -> list[str]:
    return [m["id"] for m in rows]


# ------------------------------------------------------------------ listen --all-topics
def test_listen_all_topics_follows_every_held_topic_into_one_spool(run, tmp_path):
    """Bob's laptop joins topics alpha and beta, and `dropbox` write-only (a ring with no
    read key). `listen --all-topics --once` follows alpha and beta from one process, one
    subscription each, says it leaves dropbox out, passes over a broadcast, and wakes on
    the message for bob, spooled as beta's. Kept running with `--include-broadcasts`, it
    spools every peer message of both topics into `<home>/spool/bob/bob.json`, each
    tagged with its topic, records each topic's health under its own name, and ends
    both on SIGTERM. A persona that holds no topic is refused."""
    with LoopbackRelay(member_claims=True) as relay:
        ops, laptop = tmp_path / "ops", tmp_path / "laptop"
        _setup(run, relay, ops)
        for topic in ("alpha", "beta", "dropbox"):
            run(ops, "operator", "topic", "create", topic)
        for topic, role in (("alpha", "read-write"), ("beta", "read-write"),
                            ("dropbox", "write-only")):
            run(laptop, "bob", "join", run(ops, "operator", "topic", "invite", topic, "--for",
                                           "bob", "--role", role)["token"])
        path = laptop / "spool" / "bob" / "bob.json"

        listening = relay.subscriptions()
        once = _listen(laptop, "bob", "--all-topics", "--once", "--timeout-seconds", 60)
        try:
            _until("listen subscribed to both topics",
                   lambda: relay.subscriptions() >= listening + 2)
            run(ops, "operator", "--topic", "alpha", "post", "chatter on alpha")
            direct = run(ops, "operator", "post", "--channel", "beta", "--body",
                         "bob: take the beta review", "--to", "bob")["id"]
            out, err = once.communicate(timeout=WAIT * 4)
        finally:
            once.kill()
        assert once.returncode == 0, err
        woke = json.loads(out)
        assert (woke["channels"], woke["ended"], woke["spooled"]) == (
            ["alpha", "beta"], "woke", [direct]), "the broadcast was not spooled"
        assert [(one["id"], one["channel"]) for one in woke["items"]] == [(direct, "beta")]
        [left_out] = woke["skipped_topics"]
        assert left_out["topic"] == "dropbox" and "no read key" in left_out["reason"]
        assert "not following topic 'dropbox'" in err
        assert [(one["id"], one["channel"]) for one in spool.read(path)] == [(direct, "beta")]

        listening = relay.subscriptions()
        keeper = _listen(laptop, "bob", "--all-topics", "--include-broadcasts")
        try:
            _until("listen subscribed to both topics",
                   lambda: relay.subscriptions() >= listening + 2)
            on_alpha = run(ops, "operator", "--topic", "alpha", "post", "alpha for all")["id"]
            on_beta = run(ops, "operator", "--topic", "beta", "post", "beta for all")["id"]
            _until("both broadcasts were spooled",
                   lambda: {on_alpha, on_beta} <= {one["id"] for one in spool.read(path)})
            tagged = {one["id"]: one["channel"] for one in spool.read(path)}
            assert (tagged[on_alpha], tagged[on_beta], tagged[direct]) == (
                "alpha", "beta", "beta")
            heard = spool.listeners(path)
            assert {key: (entry["pid"], entry["connected"]) for key, entry in heard.items()} \
                == {"alpha": (keeper.pid, True), "beta": (keeper.pid, True)}
            keeper.send_signal(signal.SIGTERM)
            out, err = keeper.communicate(timeout=WAIT)
        finally:
            keeper.kill()
        assert keeper.returncode == 0, err
        ended = json.loads(out)
        assert ended["ended"] == "stopped" and "SIGTERM" in err
        assert {on_alpha, on_beta} <= set(ended["spooled"])
        assert {key: entry["ended"] for key, entry in spool.listeners(path).items()} == {
            "alpha": "stopped", "beta": "stopped"}

        run(ops, "carol", "init")
        said = run(ops, "carol", "listen", "--all-topics", "--timeout-seconds", 0, code=1)
        assert "holds no topic it can read here" in said


# ------------------------------------------------------------------------------- post
def test_post_takes_its_channel_and_body_as_flags_and_a_lone_message_inside_a_topic(
        run, tmp_path, monkeypatch):
    """Inside a topic the journal is bus, so `--topic infra post "msg"` posts "msg" on
    it, exactly as `--topic infra post bus "msg"` does (the same key: said once).
    `post --channel infra --body …` and `post --topic infra …` are the top-level
    --topic; `--channel bus` and `--channel org/<campaign>/bus` name the root bus, as
    `listen --channel` and the MCP tools do, and with no journal at all a post goes to
    bus. `bus` or `inbox` alone is still the journal, with the message on stdin. A
    message given twice, a second place beside --topic, an unknown channel and a second
    journal inside a topic are refused before anything is sent."""
    with LoopbackRelay(member_claims=True) as relay:
        ops = tmp_path / "ops"
        _setup(run, relay, ops)
        for topic in ("infra", "wave"):
            run(ops, "operator", "topic", "create", topic)
        me = (ops, "operator")

        lone = run(*me, "--topic", "infra", "post", "a lone message")
        spelled = run(*me, "--topic", "infra", "post", "bus", "a lone message")
        assert (spelled["id"], spelled["duplicate"]) == (lone["id"], True), \
            "a lone word inside a topic is the message, on its bus"
        flagged = run(*me, "post", "--channel", "infra", "--body", "by flags")["id"]
        assert run(*me, "--topic", "infra", "post", "bus", "by flags")["id"] == flagged
        after = run(*me, "post", "--topic", "infra", "--body", "after the command")["id"]
        both = run(*me, "--topic", "infra", "post", "--channel", "infra", "--body",
                   "the same topic twice")["id"]
        monkeypatch.setattr(sys, "stdin", io.StringIO("piped in"))
        piped = run(*me, "--topic", "infra", "post", "bus")["id"]
        on_topic = {m["id"]: m["body"] for m in
                    run(*me, "--topic", "infra", "read")["messages"]}
        assert {lone["id"]: "a lone message", flagged: "by flags",
                after: "after the command", both: "the same topic twice",
                piped: "piped in"}.items() <= on_topic.items()

        root = run(*me, "post", "--body", "no journal: bus")["id"]
        assert run(*me, "post", "bus", "--body", "no journal: bus")["id"] == root
        assert run(*me, "post", "--channel", "bus", "--body", "no journal: bus")["id"] == root
        assert run(*me, "post", "--channel", "org/camp/bus", "--body",
                   "no journal: bus")["id"] == root
        assert root in _ids(run(*me, "read", "bus")["messages"])
        assert root not in on_topic

        stored = len(relay.stored())
        assert "given twice" in run(*me, "post", "bus", "text", "--body", "body", code=1)
        assert "name two places" in run(*me, "--topic", "infra", "post", "--channel", "wave",
                                        "--body", "where?", code=1)
        assert "holds no channel 'nowhere'" in run(*me, "post", "--channel", "nowhere",
                                                   "--body", "lost", code=1)
        second = run(*me, "--topic", "infra", "post", "weights", "stranded", code=1)
        assert "already selects the topic" in second and "leave it out" in second
        assert len(relay.stored()) == stored, "nothing was sent"
