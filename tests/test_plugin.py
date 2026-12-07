"""The plugin package: what is generated matches plugin.json, Claude Code's own validator
accepts the plugin and its marketplace, and the hooks it ships say nothing until a
spooled message is due."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from nostr_mailbox import spool
from nostr_mailbox.backend import Message

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "skills/nostr-mailbox/scripts/nostr_mailbox.py"


def test_manifests_and_skill_links_are_generated_from_plugin_json():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/sync_plugin.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.skipif(
    shutil.which("claude") is None, reason="Claude Code CLI not installed; cannot run its validator"
)
@pytest.mark.parametrize("target", [".", ".claude-plugin/marketplace.json"])
def test_claude_code_validator_accepts_the_package(target):
    proc = subprocess.run(
        ["claude", "plugin", "validate", target], cwd=ROOT, capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv not installed; cannot build the package")
def test_the_wheel_built_from_the_sdist_carries_the_package(tmp_path):
    """`uv build` makes the wheel from the sdist, as an index installer does. Both must
    carry the package, and the wheel nothing but it. The wheel installs the CLI under
    both of its names, `nostr-mailbox` and crosswire.sh's `crosswire`."""
    subprocess.run(["uv", "build", "-q", "-o", str(tmp_path)], cwd=ROOT, check=True)
    with tarfile.open(next(tmp_path.glob("*.tar.gz"))) as archive:
        sdist = archive.getnames()
    with zipfile.ZipFile(next(tmp_path.glob("*.whl"))) as archive:
        wheel = archive.namelist()
        scripts = archive.read("nostr_mailbox-0.1.0.dist-info/entry_points.txt").decode()
    console = dict(line.split(" = ") for line in
                   scripts.split("[console_scripts]\n", 1)[1].strip().splitlines())
    assert console == {"nostr-mailbox": "nostr_mailbox.cli:main",
                       "crosswire": "nostr_mailbox.cli:main"}
    package = ROOT / "skills/nostr-mailbox/nostr_mailbox"
    # the modules, the console page `ui.py` serves (web/index.html), and the Compose
    # stack `relay init` writes (stack/compose.yaml, Caddyfile, relay.yaml)
    modules = sorted(p.name for pattern in ("*.py", "web/*", "stack/*")
                     for p in package.glob(pattern))
    assert sorted(n.split("/")[-1] for n in sdist
                  if "/skills/nostr-mailbox/nostr_mailbox/" in n) == modules
    assert sorted(n.split("/")[-1] for n in wheel if n.startswith("nostr_mailbox/")) == modules
    assert {n.split("/")[0] for n in wheel} == {"nostr_mailbox", "nostr_mailbox-0.1.0.dist-info"}


def test_the_hooks_say_nothing_until_a_spooled_message_is_due(tmp_path):
    """Each command in hooks/hooks.json, run by a real `sh` as a harness runs it, with
    `crosswire` on PATH a link to the launcher (as `sync_plugin.py --install` links it).
    No `crosswire` on PATH, or no spool: exit 0 and not a byte. A due item: exit 0 with
    a count badge on stdout and not one byte a peer chose (no channel, sender, kind, id,
    subject or preview, and no call to make), so it never holds a session or keeps an
    unattended one working; silence the next time. PostToolUse speaks for blockers only,
    and only an operator's: a peer's blocker counts as action. A spool it cannot read
    exits 1, an error shown to the user that never holds the session."""
    hooks = json.loads((ROOT / "hooks/hooks.json").read_text())["hooks"]
    assert json.loads((ROOT / "plugin.json").read_text())["hooks"] == "./hooks/hooks.json"
    [stop], [after] = ([h["command"] for h in hooks[event][0]["hooks"]]
                       for event in ("Stop", "PostToolUse"))
    with_cli = tmp_path / "bin"
    with_cli.mkdir()
    (with_cli / "python3").symlink_to(sys.executable)
    (with_cli / "crosswire").symlink_to(LAUNCHER)
    base = {k: v for k, v in os.environ.items() if not k.startswith("NOSTR_MAILBOX_")}
    home = tmp_path / "home"

    def run(command: str, *, cli: bool = True) -> tuple[int, str, str]:
        path = os.pathsep.join([str(with_cli)] * cli + ["/usr/bin", "/bin"])
        done = subprocess.run(["sh", "-c", command], capture_output=True, text=True,
                              env={**base, "PATH": path, "NOSTR_MAILBOX_HOME": str(home)})
        return done.returncode, done.stdout, done.stderr

    assert run(stop, cli=False) == run(after, cli=False) == (0, "", "")
    assert run(stop) == run(after) == (0, "", ""), "no spool yet: nothing at all"

    path = spool.spool_path(home, "default", "default")
    asked = Message(body="take retry.py", kind="handoff", to=("default",), id="a" * 64,
                    created_at=1, author="b" * 64)
    spool.reconcile(path, "default", "default", "bus", [spool.item(asked, "bus", "bob")])
    assert run(after) == (0, "", ""), "an action item waits for the end of the turn"
    assert run(stop) == (0, "[crosswire] 1 new for this seat: 1 action\n", "")
    assert run(stop) == (0, "", ""), "surfaced once"

    red = Message(body="main is red", urgency="blocker", id="c" * 64, created_at=2,
                  author="b" * 64)
    spool.reconcile(path, "default", "default", "bus",
                    [spool.item(m, "bus", "bob") for m in (asked, red)])
    assert run(after) == (0, "", ""), "bob is no operator: his blocker is an action item"
    halt = Message(body="stop the deploy", subject="halt", urgency="blocker", id="d" * 64,
                   created_at=3, author="e" * 64, operator_signed=True)
    spool.reconcile(path, "default", "default", "bus",
                    [spool.item(m, "bus", "bob") for m in (asked, red, halt)])
    code, out, err = run(after)
    assert (code, out, err) == (0, "[crosswire] 1 new for this seat: 1 blocker\n", "")
    assert run(stop) == (0, "[crosswire] 1 new for this seat: 1 action\n", "")
    assert run(after) == run(stop) == (0, "", "")

    path.write_text("[]")
    code, out, err = run(stop)
    assert (code, out) == (1, "") and "is not a crosswire.spool/1 spool" in err
