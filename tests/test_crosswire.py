"""Witnesses for crosswire.sh, the public community switchboard: `setup` declares it when
no relay is named, and the CLI answers to `crosswire` as well as `nostr-mailbox`. And for
`relay probe`, which tells whether any relay qualifies for Crosswire's private mode.

Nothing is mocked and nothing reaches the network: `setup` with no admin reach writes
the declaration and contacts no relay, and `relay probe` reads LoopbackRelays, real
relays on loopback sockets. The installer runs as a real process under a HOME of its
own, and the commands it links run as real processes, as a person's shell runs them."""
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from nostr_mailbox import LoopbackBlossom, LoopbackRelay, Trust, cli

REPO = Path(__file__).resolve().parents[1]
SYNC = REPO / "scripts/sync_plugin.py"
LAUNCHER = REPO / "skills/nostr-mailbox/scripts/nostr_mailbox.py"
NAMES = ("nostr-mailbox", "crosswire")
ENV = (cli.TRUST_ENV, cli.IDENTITY_ENV, cli.SEAT_ENV, "NOSTR_MAILBOX_HOME")
PUBLIC = ("wss://crosswire.sh", "crosswire")


@pytest.fixture(autouse=True)
def _no_ambient_profile(monkeypatch, tmp_path):
    """Each witness names its home; nothing comes from the caller's shell or real ~/.config."""
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NOSTR_MAILBOX_HOME", str(tmp_path / "no-ambient-home"))


@pytest.fixture
def run(capsys):
    """The CLI in this process on the machine at `home`. Returns what it printed,
    parsed; with `code=1`, what it said on stderr."""
    def invoke(home: Path, *argv, code: int = 0):
        status = cli.main(["--home", str(home), *map(str, argv)])
        out, err = capsys.readouterr()
        assert status == code, err or out
        return json.loads(out) if status == 0 else err
    return invoke


def _declared(made: dict) -> tuple[str, str]:
    trust = Trust.load(Path(made["trust_file"]))
    return trust.relay, trust.campaign


def test_setup_declares_the_public_switchboard_unless_a_relay_is_named(run, tmp_path):
    """`setup` alone declares wss://crosswire.sh, campaign `crosswire`, encrypted, in the
    declaration and the org registry alike. A named relay or campaign is kept exactly
    as given, and either one left out takes its own default. An admin reach with no
    relay named is refused before anything is written: it runs one relay's own admin
    CLI, and the public switchboard is no local relay."""
    assert (cli.DEFAULT_PUBLIC_RELAY, cli.DEFAULT_PUBLIC_CAMPAIGN) == PUBLIC
    public = run(tmp_path / "public", "setup")
    assert (public["relay"], public["campaign"]) == PUBLIC == _declared(public)
    assert public["encrypted_nip44_v2"] and Trust.load(Path(public["trust_file"])).campaign_key
    org = tomllib.loads(Path(public["org_file"]).read_text())
    assert (org["relay"], org["campaign"]) == PUBLIC

    for argv, wanted in (
            (("--relay", "wss://relays.awow.io", "--campaign", "team"),
             ("wss://relays.awow.io", "team")),
            (("--relay", "wss://relays.awow.io"), ("wss://relays.awow.io", "crosswire")),
            (("--campaign", "team"), ("wss://crosswire.sh", "team"))):
        made = run(tmp_path / "-".join(wanted).replace("/", "_"), "setup", *argv)
        assert (made["relay"], made["campaign"]) == wanted == _declared(made), argv

    reach = tmp_path / "reach"
    refused = run(reach, "setup", "--exec", "ncli-somewhere", code=1)
    assert "name that relay with --relay" in refused and "Nothing was written" in refused
    assert not reach.exists(), "no key, no declaration, no admin reach"


def test_the_installer_links_both_names_and_crosswire_runs_the_cli(tmp_path):
    """`sync_plugin.py --install` links `~/.local/bin/nostr-mailbox` and
    `~/.local/bin/crosswire` to the skill's launcher, replacing whatever was at either
    name; a dry run plans both and writes neither. Each link runs the CLI under its own
    name, and `crosswire setup`, with no relay named, declares the public switchboard."""
    home, agent, mailbox = tmp_path / "home", tmp_path / "pi-agent", tmp_path / "mailbox"
    env = {**{k: v for k, v in os.environ.items() if k not in ENV}, "HOME": str(home),
           "PI_CODING_AGENT_DIR": str(agent)}
    bin_dir = home / ".local/bin"

    def install(*extra):
        done = subprocess.run([sys.executable, str(SYNC), "--install", "--harness", "pi",
                               *extra], capture_output=True, text=True, env=env, check=False)
        assert done.returncode == 0, done.stderr
        return done.stdout

    planned = install("--dry-run")
    for name in NAMES:
        assert f"ln -sf {LAUNCHER} {bin_dir / name}" in planned
    assert not home.exists(), "a dry run writes nothing"

    assert "~/.local/bin/nostr-mailbox and ~/.local/bin/crosswire" in install()
    (bin_dir / "crosswire").unlink()
    (bin_dir / "crosswire").write_text("a stale file at the name\n")
    install()
    assert sorted(p.name for p in bin_dir.iterdir()) == sorted(NAMES)
    for name in NAMES:
        link = bin_dir / name
        assert link.is_symlink() and link.resolve() == LAUNCHER.resolve(), name
        helped = subprocess.run([str(link), "--help"], capture_output=True, text=True,
                                env=env, check=False)
        assert helped.returncode == 0, helped.stderr
        assert helped.stdout.startswith(f"usage: {name} "), helped.stdout[:80]

    made = subprocess.run([str(bin_dir / "crosswire"), "--home", str(mailbox), "setup"],
                          capture_output=True, text=True, env=env, check=False)
    assert made.returncode == 0, made.stderr
    out = json.loads(made.stdout)
    assert (out["relay"], out["campaign"]) == PUBLIC == _declared(out)
    assert Path(out["trust_file"]).parent == mailbox


def _probe(capsys, *argv, code: int):
    status = cli.main(["relay", "probe", *map(str, argv)])
    out, err = capsys.readouterr()
    assert status == code, err or out
    return json.loads(out) if "--json" in argv else (out or err)


def _flagged(report: dict, severity: str) -> list[str]:
    return [f["what"] for f in report["flags"] if f["severity"] == severity]


def test_probe_finds_a_private_relay_ready_and_sends_it_nothing(capsys):
    """The pinned relay's shape: both gates advertised and a challenge on connect. The
    probe says READY and exits 0, as text for a person and as JSON with --json, and the
    relay heard not one client message: no AUTH, no REQ, no EVENT."""
    with LoopbackRelay(member_claims=True) as gated:
        report = _probe(capsys, gated.url, "--json", code=0)
        assert report["ready_for_private_mode"] is True
        assert report["nip11"]["auth_required"] and report["nip11"]["membership_required"]
        assert report["nip11"]["software"] == "nostr-mailbox loopback relay"
        assert report["nips"] == {"NIP-42": True, "NIP-43": True, "NIP-29": True,
                                  "NIP-86": False}
        assert report["websocket"]["challenge_on_connect"] is True
        assert report["client_would_use"] == {"page_limit": 1024, "event_cap_bytes": 16_384}
        assert _flagged(report, "blocker") == _flagged(report, "warning") == []
        assert _flagged(report, "note") == ["NIP-86 is not in supported_nips"]

        text = _probe(capsys, gated.url, code=0)
        assert text.startswith(f"{gated.url}: READY for Crosswire private mode\n")
        for line in ("auth_required                        yes",
                     "NIP-43 membership and invite claims  advertised",
                     "NIP-42 AUTH challenge on connect: yes", "Published nothing"):
            assert line in text, line
        assert gated.heard == [], "the probe sent the relay nothing at all"
        assert gated.stored() == [] and gated.subscriptions() == 0


def test_probe_names_every_gate_an_open_relay_lacks_and_every_low_limit(capsys):
    """A public relay: no challenge, no membership, and strfry's limits (max_limit 500,
    here with a small max_message_length too). Not ready, exit 1, each missing gate a
    blocker and each low limit a warning saying what the client does about it. A
    --timeout-seconds after the subcommand bounds the wait for a challenge."""
    with LoopbackRelay(auth_required=False, membership_required=False, page_cap=500,
                       max_message_length=8192, supported_nips=(1, 11)) as public:
        report = _probe(capsys, public.url, "--json", "--timeout-seconds", "0.3", code=1)
        assert report["ready_for_private_mode"] is False
        assert _flagged(report, "blocker") == [
            "auth_required is not advertised", "membership_required is not advertised",
            "no NIP-42 AUTH challenge on connect"]
        assert _flagged(report, "warning") == [
            "NIP-42 is not in supported_nips", "NIP-43 is not in supported_nips",
            "NIP-29 is not in supported_nips", "max_limit 500 is below 1,024",
            "max_message_length 8,192 is below 16,394"]
        assert report["websocket"] == {"challenge_on_connect": False, "waited_seconds": 0.3,
                                       "heard": [], "closed_by_relay": False}
        assert report["client_would_use"] == {"page_limit": 500, "event_cap_bytes": 8182}
        text = _probe(capsys, "--timeout-seconds", "0.3", public.url, code=1)
        assert text.startswith(f"{public.url}: NOT READY for Crosswire private mode "
                               "(3 blockers)\n")
        assert "history is read in pages of 500" in text
        assert public.heard == []

    status = cli.main(["--timeout-seconds", "0.3", "relay", "probe", "--json",
                       "ws://127.0.0.1:9"])          # the top-level flag works too
    unreachable = json.loads(capsys.readouterr().out)
    assert status == 1 and unreachable["nip11"] is None
    assert _flagged(unreachable, "blocker") == ["the NIP-11 document cannot be read",
                                                "no NIP-42 AUTH challenge on connect"]
    with LoopbackBlossom(lambda _: True) as not_a_relay:
        report = _probe(capsys, "ws" + not_a_relay.url[4:], "--json", code=1)
        assert "HTTP 404" in report["nip11_error"] and report["websocket"]["error"]


def test_probe_dials_nothing_in_cleartext_unless_told_to(capsys):
    """ws:// to a host that is not loopback is refused before any socket opens."""
    said = _probe(capsys, "ws://relay.example.com", code=1)
    assert "--allow-cleartext" in said and "Nothing was dialled" in said
    said = _probe(capsys, "https://relay.example.com", code=1)
    assert "not a ws:// or wss:// URL" in said
