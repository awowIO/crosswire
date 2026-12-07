**PUBLIC REPO — do not push without approval.**

# crosswire (`nostr-mailbox`)

- Never write operator domains, private cluster hostnames, secrets, or `nm1_`/`nsec1` tokens into tracked files, tests, or commit messages.
- Checks: `./.venv/bin/ruff check .` and `./.venv/bin/pytest -q`.
- Standard library only (Python 3.12+). No third-party runtime dependencies.
- `deploy/nostr-relay/relay.yaml` and `skills/nostr-mailbox/nostr_mailbox/stack/relay.yaml` must stay in sync with `nostr-relay-deploy/templates/shared/relay.yaml`.
