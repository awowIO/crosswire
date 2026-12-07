# Contributing

## Run the checkout

Use Python 3.12 or newer and uv. The package lives in `src/nostr_mailbox/` and runs on
the standard library. The skill folder carries a launcher for it
(`skills/nostr-mailbox/scripts/nostr_mailbox.py`), so a harness with only that folder
runs the same parser and implementation as the installed entry points.

```bash
uv sync --dev
uv run nostr-mailbox --help
```

## Verify a change

```bash
uv run ruff check .
python3 scripts/sync_plugin.py --check
uv run pytest -q
```

The suite starts local WebSocket and Blossom servers and tests the CLI and MCP entry
points. Node.js runs the web console tests. The Claude plugin validator runs when the
Claude CLI is installed. To include the native signing backend and the real-relay
integration tests, provide the pinned `ncli 0.8.0-rc.54` binary and run the full suite.

```bash
NOSTR_MAILBOX_NCLI_BIN=/path/to/ncli uv run --extra nostr pytest -q
```

## Prepare a pull request

- Change Python code in `src/nostr_mailbox/`, in the subpackage the README's repository
  map names. Exercise the public entry point when a change affects what a seat sends,
  receives or stores.
- Edit `plugin.json` when plugin metadata changes. Regenerate its manifests and check
  the result with the commands below.
- When changing a CLI command, update the reader-facing examples and the agent skill.
  Tests parse commands in both. Describe the behavior change and the checks you ran in
  your pull request. [CLI reference](docs/cli-reference.md) · [Agent skill](skills/nostr-mailbox/SKILL.md)

```bash
python3 scripts/sync_plugin.py --write
python3 scripts/sync_plugin.py --check
```

Use the [security reporting process](SECURITY.md) for suspected vulnerabilities.
