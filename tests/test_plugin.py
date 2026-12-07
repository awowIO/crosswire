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
    package = ROOT / "src/nostr_mailbox"
    # every file by its path in the package: the modules of each subpackage, the page
    # console/server.py serves (console/web/index.html), and the Compose stack `relay
    # init` writes (cli/stack/compose.yaml, Caddyfile, relay.yaml)
    files = sorted(p.relative_to(package).as_posix() for p in package.rglob("*")
                   if p.is_file() and "__pycache__" not in p.parts)
    assert {"cli/stack/relay.yaml", "console/web/index.html", "crypto/secp256k1.py",
            "mcp/server.py", "protocol/relay.py", "storage/spool.py",
            "testing/loopback.py"} <= set(files)
    assert sorted(n.split("/src/nostr_mailbox/", 1)[1] for n in sdist
                  if "/src/nostr_mailbox/" in n) == files
    assert sorted(n.removeprefix("nostr_mailbox/") for n in wheel
                  if n.startswith("nostr_mailbox/")) == files
    assert {n.split("/")[0] for n in wheel} == {"nostr_mailbox", "nostr_mailbox-0.1.0.dist-info"}


def test_the_flat_names_of_the_01_layout_are_the_modules_they_moved_to(monkeypatch):
    """Downstream callers (the crosswire gateway) import `nostr_mailbox.relay`,
    `.keyring`, `.loopback`, … and patch `cli`: each flat name is the very module it
    moved to, never a copy, and `cli` / `mcp` stand for `cli.commands` / `mcp.server`,
    a patch through them included. `import nostr_mailbox` loads none of it, and the
    launcher's `spool` path loads no relay, crypto, MCP or CLI code."""
    import importlib

    import nostr_mailbox
    from nostr_mailbox import _compat, cli, mcp
    from nostr_mailbox.cli import commands
    from nostr_mailbox.mcp import server

    for flat, moved in _compat.MOVED.items():
        module = importlib.import_module(f"nostr_mailbox.{flat}")
        assert module is importlib.import_module(f"nostr_mailbox.{moved}"), flat
        assert module.__spec__.name == f"nostr_mailbox.{moved}", "its own spec, kept"
        assert getattr(nostr_mailbox, flat) is module
    assert (cli.main, cli.build_parser, mcp.call_tool) == (
        commands.main, commands.build_parser, server.call_tool)
    for name in nostr_mailbox.__all__:
        assert getattr(nostr_mailbox, name) is not None, name

    monkeypatch.setattr(cli, "_write_trust_file", "patched")
    monkeypatch.setattr(mcp, "PAGE_ROWS", -1)
    assert (commands._write_trust_file, server.PAGE_ROWS) == ("patched", -1)
    monkeypatch.undo()
    assert callable(commands._write_trust_file) and server.PAGE_ROWS > 0

    probe = ("import sys; sys.path.insert(0, sys.argv[1]); import nostr_mailbox; "
             "print(*sorted(sys.modules)); from nostr_mailbox.storage import spool; "
             "print(*sorted(sys.modules))")
    done = subprocess.run([sys.executable, "-I", "-S", "-c", probe, str(ROOT / "src")],
                          capture_output=True, text=True, check=True)
    bare, fast = ({n for n in line.split() if n.startswith("nostr_mailbox")}
                  for line in done.stdout.splitlines())
    assert bare == {"nostr_mailbox", "nostr_mailbox._compat"}
    assert not {n for n in fast if n.startswith(("nostr_mailbox.crypto", "nostr_mailbox.protocol",
                                                 "nostr_mailbox.mcp", "nostr_mailbox.console",
                                                 "nostr_mailbox.cli.commands"))}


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
