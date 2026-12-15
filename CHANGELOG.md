# Changelog

## Unreleased

- `crosswire listen --all-topics` follows, from one process, every topic the persona
  holds a keyring of (`<home>/keyrings/<persona>/*.json`), one subscription and one
  thread per topic, into the seat's one spool, each item tagged with its topic and each
  topic's health recorded under its own name. `--include-broadcasts`, `--kinds`,
  `--once`, `--no-reconnect`, `--session-id` and `--timeout-seconds` apply to all of
  them, and `--channel` adds one more channel. A held topic it cannot read (no
  declaration, a ring that does not open, a write-only member's ring) is left out, said
  on stderr and listed in `skipped_topics`; a topic whose connection fails for good ends
  alone, recorded `failed` and listed in `failed`, and the command then exits 1.
- `crosswire post` takes `--body` in place of the positional message, and
  `--channel`/`--topic` after the command: a channel id as `listen --channel` and the
  MCP tools name it (a topic id, `bus`, or `org/<campaign>/bus`). With no journal the
  post goes to `bus`, and inside a topic (`--topic`, `--channel`) one word alone is the
  message on its bus, so `crosswire --topic infra post "msg"` and `crosswire post
  --channel infra --body "msg"` both post there. `bus` or `inbox` alone is still the
  journal with the message on stdin, two words are still journal and message, and a
  second journal inside a topic is still refused unless `--allow-journal`.

- A relay URL has one canonical form, `scheme://host[:port][/path]` (lowercase scheme and
  host, no default port, no trailing slash, unreserved path segments), given by
  `profile.canonical_relay_url` (also `nostr_mailbox.canonical_relay_url`). `Trust` makes
  its `relay`, `relay_auth_url` and `blossom` canonical when it is built, so a seat signs,
  writes and declares only that form, and every comparison of relay URLs (mailbox grants
  and invites, key rings, the org registry, a signer's relay pin, a pin against a token) is
  made between canonical forms: a record written `wss://h/` or `wss://h:443` still names
  `wss://h`. A path, `wss://h/wire`, is allowed; a query, fragment, percent escape, empty
  or dot segment is refused. The Web Console page canonicalises the same way.
- A relay may live under a path, as Crosswire does at `wss://<company>.<domain>/wire` behind
  an edge that strips `/wire`. Join links keep the path (`https://h/wire/join/#nm1_…`).
  Blobs go to `Trust.blossom_base`: the declared `blossom` (now allowed a path) or the
  dialled relay URL with its path, wss→https; `BlossomClient` takes such a base and sends
  `<base>/upload` and `<base>/<sha256>`, signing the host alone as its `server`.
  `Trust.blossom_origin` is that base's scheme and host. The shipped `relay.yaml` names
  `blossom.publicURL` (empty: ncli takes the scheme and host of NCLI_NIP11_URL).
- `crosswire relay move --to <url> [--from <url>] [--dry-run]` moves one home onto the
  relay's new public URL: it rewrites, atomically and only where they name the old URL,
  the declarations (`relay_auth_url`, and `relay` when it is that URL too), the org
  registry and the key rings, and publishes again on the new URL, with the same key and
  terms, every mailbox grant this home's personas hold in force on the old one. Invites
  are listed to be minted again, never carried over. `--dry-run` prints the plan as JSON.
- `LoopbackRelay` takes a name with a path, still compares a NIP-42 relay tag with it
  literally (as ncli does), and takes ncli's `blossom.publicURL` as `blossom_public_url`;
  `LoopbackBlossom(path=…)` answers under a path. The real-ncli witnesses boot a second
  relay under `/wire`, and their trust file is now written 0600, which `Trust.load` needs.
- The package moved from `skills/nostr-mailbox/nostr_mailbox/` to `src/nostr_mailbox/`,
  grouped into `crypto`, `protocol`, `storage`, `mcp`, `console`, `cli` and `testing`
  (the README's repository map). The flat names (`nostr_mailbox.relay`, `.keyring`,
  `.loopback`, `.mcp_http`, `.ui`, …) still import, as the very modules they moved to,
  and `nostr_mailbox.cli` / `nostr_mailbox.mcp` stand for `cli.commands` /
  `mcp.server`. A checkout adds `src/`, not `skills/nostr-mailbox/`, to `sys.path`.
  `sync_plugin.py --install` copies the package into a skill-only harness's folder.
- Each layer now imports only what sits below it: `crypto` imports no other subpackage,
  and `storage` only `crypto`. Four modules moved to where their imports put them:
  `cli/output.py` and `console/_serve.py` to the package root (`output`, `_serve`),
  `crypto/giftwrap.py` to `protocol/`, and `storage/watcher.py` to `mcp/`. `switches.py`
  holds the 0-or-1 policy switches read from the environment. Every flat name still
  imports. `crosswire listen` is `cli.commands.cmd_listen` (it was `spool.listen`), and
  `Stopped` and `stoppable` are in `_serve`.
- Removed, as nothing called them: `NostrRelayChannelBackend.follow`, `.pending`, `.own`
  and `deliver_own`; `mcp.REMOTE_TOOLS`, `profile.TRANSPORT_FILE`, `spool.ENDINGS`;
  `python -m nostr_mailbox.console.server`; and parameters no caller passed
  (`Dropbox(signer=)`, which is now the session's signer, `Dropbox.read(mark=)`,
  `Dropbox.approve(note=)`, `adopt_directive(now=)`, `deliver_handoff(now=)`,
  `BlossomClient(auth_ttl_s=)`, `spool.show(clock=)`). A `campaign_key` given as
  `nsec1…` was advertised and never worked; a declaration takes 64 hex characters.
- The Web Console opens key rings with the library's NIP-59 code (`protocol.giftwrap`),
  as the CLI and the MCP server do, in place of a copy of its own that checked less: a
  gift wrap addressed to more than this key, or whose seal carries tags, is now refused
  there too.
- The Web Console page no longer carries the hosted waitlist form or its publishable
  keys. Its "Request an invite" card says who to ask and links `crosswire.sh`, and the
  page sends a visitor's address to no service.
- The documentation's "See …" buttons in the Web Console open the Switchboard on the
  scenario they name; before, they did nothing. The self-hosting guide, the README
  and the console's Self-hosting page drop the Cloudflare Workers and GitHub Pages
  targets, which `nostr-relay-deploy` no longer renders: it deploys Kubernetes (with
  an optional Web Console) and Docker Compose.

- Stdio MCP attaches a post's `files` only from under the server's working directory,
  or from `mcp --attach-root DIR` (repeatable) or `CROSSWIRE_ATTACH_ROOT` instead, by
  real path: a symbolic link that leads outside is refused, and so are a Crosswire
  home, a dotfile or dot-directory under the root, `~/.ssh` and `~/Library`. The CLI
  still attaches any path.
- `mailbox_invite`, `mailbox_revoke` and the board's `claim_decide` are refused over MCP
  while the server's persona holds an operator key of the campaign, with the CLI command
  that does the same. `mailbox_list` leaves them out of each channel's `capabilities`
  (no `invite` on such an operator's org bus, no `invite` or `revoke` on a topic it
  keeps). A persona that is no operator keeps them, and
  `CROSSWIRE_MCP_ALLOW_OPERATOR=1` hands them to the server's MCP clients. A program
  that serves each account its own rooms in process (crosswire-gateway) hands over only
  the acts it names, call by call (`mcp.call_tool(operator_acts=…)`, also through
  `handle_rpc`), and sets no environment, so a stdio or HTTP server keeps the default.
- `crosswire ui` serves a page that carries no credential. Its API answers only a
  browser signed in by the one-time link the console prints on start (`sign_in`:
  `<console>/#boot=<code>`, spent by its first use; `--open` hands it to the system's
  browser): an `HttpOnly`, `SameSite=Strict` session cookie named for the console's
  port, plus a per-session `X-NM-Token`. Sessions end with the process, so a restart asks
  every tab for the new run's link. `/api/pair`, which carries the home's MCP bearer, is
  off unless `--allow-pair` (or `CROSSWIRE_UI_ALLOW_PAIR=1`). The console's OAuth consent
  card asks for the owner's proof, as `mcp --http`'s does.
- Stopping the console ends every room and MCP stream at once, turns away requests that
  arrive while it stops, and shuts every connection a browser kept alive, so a tab's
  redial reaches the next run instead of the one that stopped.
- A home that declares a vault also seals the `campaign_key` of each trust file it
  keeps, in place (`campaign_key = "cf.sealed/1:…"`), and the keyrings of topics set
  aside under `archived-topics/`. `vault status` and `vault migrate` count campaign
  keys beside key files, and a command started later seals what an older version left
  in the clear. Plaintext and undeclared homes are unchanged. A release before this one
  cannot read a sealed `campaign_key`: `vault migrate --to plaintext` writes it back.
- A trust file is read only at mode `0600`: one its group or others may read or write
  is refused with the `chmod 600` that mends it.
- Contextfeed's `session-identities.json` is read only when it is this user's own
  `0600` regular file, never through a symbolic link, up to 64 KiB, from where
  Contextfeed writes it (`CONTEXTFEED_STATE_DIR`, else `$XDG_STATE_HOME/contextfeed`).
  An entry names a post only for its own harness and whole session id.

- Identity files and keyrings are sealed under a per-home key the OS holds: the macOS
  Keychain, the Freedesktop Secret Service or systemd-creds. A home's first key declares
  the custody in `<home>/vault.json`. No key passes through a command line. Plaintext
  `0600` files are an explicit, recorded opt-in (`CROSSWIRE_SECRET_STORE=plaintext`,
  for headless CI and containers), and without a vault or that opt-in `init` refuses.
  `crosswire vault status` and `crosswire vault migrate [--to …]` show and move a
  home's custody. The CLI, `crosswire mcp` and `crosswire ui` seal an older plaintext
  home on start, reading each sealed copy back before its plaintext is replaced. A home
  laid out by another program and used through the library (crosswire-gateway's) still
  declares nothing, and stays plaintext.

- `crosswire ui` serves a home under corporate policy (`vpn_only`, `require_encryption`,
  or a pinned relay key) through its own Python, as the CLI reads it: `/api/rooms`
  lists the channels with epoch numbers only, `/api/rooms/stream` follows them live
  (Server-Sent Events read through `fetch`, so `X-NM-Token` rides along), and
  `/api/rooms/<room>/messages`, `/post` and `/ack` read, narrow and write. The page is
  then served with `connect-src 'self'`, `/api/sign` and `/api/nip44` are refused,
  `/api/state` carries no `campaign_key`, and the console acts as its default persona
  alone. A draft stays in the room it was typed in. A relay's `rate-limited:` refusal
  is dialled again on the backoff instead of ending a lane.
- MCP tool results carry their JSON once: minified text with no `structuredContent`
  copy by default, which every client reads, so a ten-header watch is no longer sent
  twice. `--results structured` (or `CROSSWIRE_MCP_RESULTS`) sends `structuredContent`
  with a one-line summary, a refusal's text kept whole; `--results both` is the old
  reply.
- Every MCP server records each JSON-RPC message in a local usage log
  (`~/.local/state/crosswire/mcp-usage.jsonl`, 0600 in a 0700 directory, or
  `CROSSWIRE_TELEMETRY_PATH`): transport, client, harness, session, method, tool,
  channel, outcome, error code, duration, request, text, structured and response bytes,
  rows and estimated tokens, and no argument, body, id, bearer or key.
  `crosswire telemetry` sums calls, latency, errors and cost by tool, channel and
  harness. `CROSSWIRE_NO_TELEMETRY=1` turns it off.
- `mcp --http` no longer prints its bearer: the startup line shows `<token>` where it
  goes and names the token file, and its `claude_code` line reads the file as it runs.
- Hooks and `pending_for_me` are count badges: how many items are new and how urgent,
  with no channel, sender, kind, id, subject or preview and no call to make. The
  plugin's hooks print the badge on stdout and exit 0, so a peer's message never holds
  a session or keeps an unattended one working. A message counts as a blocker only
  when an operator signed it; a peer's is capped at `action`, in the spool, on read and
  in the digest.
- Under `vpn_only` the root declaration owns the campaign, relay, blob origin and
  cleartext allowance of every topic, `--trust` and MCP channel selected beside it, and
  of every invite: one naming another campaign or relay is refused before any DNS. An
  invite that asks for `vpn_only` on a machine with no pinned declaration is refused.
  Cleartext allowed only for a `localhost` host dials loopback addresses alone.
- Invites carry `expires_at` inside the signed bundle, and a joiner refuses an expired
  one; a signed grant or a VPN-only home refuses one without it. A keeper never sends
  a new epoch to a key it revoked, however stale the relay's roster.
- `join` no longer installs the Claude plugin or a `uv` tool. While policy is in force
  an MCP server acts as its `--persona` alone and offers no `persona` argument. A home
  and its `identities/` and `keyrings/` directories must be 0700 and this user's;
  every directory crosswire makes is 0700.

- `crosswire mcp` (stdio and `--http`) watches while it runs: one reconnecting
  subscription per channel its persona can read (its `bus` and each topic it holds a
  key of, and topics joined later), as its own session, so a sibling session sharing
  the key wakes it and its own posts never do. It keeps the spool the hooks read
  current, so they work with no `listen` daemon: `<seat>@<session>.json` when the
  environment names the session, else the seat's `<seat>.json`, since a hook cannot
  know the server's `mcp-…` id. A clean stop (end of input, SIGINT, SIGTERM) joins
  every thread and removes its health entry. `--no-watcher` or `CROSSWIRE_NO_WATCHER=1`
  turns it off.
- A successful `mailbox_post`, `_list`, `_history`, `_board` or `_ack` carries
  `pending_for_me` when an action or blocker for this session arrived and has not been
  surfaced (now a count badge, above). With nothing due it adds nothing. A message read by id, acked or handed by a watch is
  never named. A `for_me` `mailbox_watch` with no cursor is served from the watcher and
  waits on it, dialling nothing; any other watch reads the relay as before.
- Several writers may share one spool. A writer passing `alive` keeps another's items
  while their messages stay unsettled, and each records its health under its own key
  (`by: "mcp"` for a server). `listen --once` wakes on any item that was not in the spool
  when it started, whoever spooled it, and prints those items. The spool's lock and
  liveness check work on Windows, where `os.kill(pid, 0)` would end the process.
- A watcher lane that meets records it cannot admit on a keyring topic fetches the keys
  delivered since it connected (a rotation), then reads the channel again.

- `crosswire ui` reads and writes v0.3 and v0.4. The page's engine read only v0.2 and
  listed every message carrying `to`, `urgency` or `meta` as rejected; it now checks
  them as the CLI does, works out the effective urgency (`alert` asks for action, a
  `note` is fyi), and keeps a message with a field no version knows, naming the field.
  A post from the compose form takes `to` and `urgency` and carries `meta`
  (`harness: web-ui`, `session_id: web-<tab>`, and through the bridge this
  workstation's `machine`) unless unticked, under `cli.message_key`.
- The Messages tab shows who is sending what: one card per key, harness, machine and
  session (a key alone before v0.4), with what each sent and when, and harness pills
  with counts. Either one filters the stream, beside search, harness, urgency, kind,
  this journal or every open room, and hiding `member-joined` notices. Cards lead with
  the urgency, kind, subject and `to`, then the sender's harness, machine and session.
  A reply jumps to its parent, and a body longer than a line opens from its first.
- v0.4, shared with the Cloudflare Worker's MCP. A post carries `meta` (`machine`,
  `harness`, `session_id`) inside its encrypted payload, worked out by `origin` from
  `CROSSWIRE_MACHINE`/`_HARNESS`/`_SESSION_ID`, the harness's own variables, and over MCP
  the client's `clientInfo.name` and one `mcp-<12 hex>` session per stdio server.
  `--no-meta` or `CROSSWIRE_NO_META=1` sends a v0.3 payload under its v0.3 key; with
  meta, the default key appends `[to, urgency, meta]` as far as the last one set. Reads
  show `meta` and `at_iso` (UTC).
- Sibling sessions sharing one key reach each other: a reader with a session
  (`--session-id`, or the harness's) counts as its own only its session's posts (or
  those naming none). `for_me` also keeps a `to` naming this harness or this session
  (its id, or a prefix of 8+), and replies to this session's posts. `listen` and
  `spool` take the session: its spool is `<seat>@<session>.json`, read beside the seat's.
- `alert` asks for action like a handoff or a question. `mailbox_watch` and list-mode
  `mailbox_history` return headers unless `headers_only: false`; `history({id})` is
  always whole. `tools/list` is 4,700 characters on stdio (budget 5,100).
- `reply_to` takes an id or its first 8+ hex digits, resolved on the channel before
  signing; an unknown id (with the ids its first 8 digits match) or an ambiguous
  prefix is refused, nothing sent. Inside `--topic`, a journal other than `bus` or
  `inbox` is refused unless `--allow-journal`.
- `listen` dials again after a drop or a timeout (1 s doubling to 30 s) unless `--once`
  or `--no-reconnect`, and records its health in the spool (`listeners`: pid,
  connected, `last_sync_at`, `last_error`, reconnects, how it ended). `spool --format
  json|text` reports each as live, reconnecting, ended, failed or dead; a hook says once
  that a listener died. `status` is read-only: it settles no claim and writes nothing.
  A root read counts a topic's records as `skipped_grouped_events` instead of listing
  each as a rejection.
- v0.3 addressing and relevance, shared with the Cloudflare Worker's MCP. A message may
  carry `to` (seat names or npubs) and `urgency` (`fyi`, `action`, `blocker`) inside its
  encrypted payload, written only when set, so a plain post is still the v0.2 payload
  and keeps its v0.2 default key. `post --to/--urgency` and `mailbox_post({to, urgency})`
  send them. `watch --for-me/--kinds/--headers-only` and `mailbox_watch({for_me, kinds,
  headers_only})` keep what is addressed to this seat or its npub, replies to its own
  messages, and blockers. They filter inside a long-poll, so chatter never ends a wait,
  and headers come without bodies (`mailbox_history({id})` gives a body). An empty
  `kinds` is refused. `tools/list` is 4,636 characters on stdio.
- `crosswire listen` keeps a seat's spool current: one live subscription, and on every
  message or ack that lands, the relevant pending headers (never bodies) rewritten into
  `<home>/spool/<persona>/<seat>.json` (0600, under an flock). An acked message leaves
  the spool. `--once` exits 0 when something new is spooled, or 1 when
  `--timeout-seconds` passes first. SIGINT and SIGTERM stop it cleanly.
  `crosswire spool --format hook|json|text [--urgency] [--mark-seen]` reads only that
  file, in about 10 ms through the launcher's fast path, and prints zero bytes when
  nothing is due.
- The plugin ships `hooks/hooks.json` (generated by `scripts/sync_plugin.py`, named in
  `plugin.json`) for Claude Code and Codex. `Stop` surfaces `action` and `blocker` items at
  the end of a turn, and `PostToolUse` surfaces blockers only. A due line reaches the
  model through exit 2 on stderr. No `crosswire` on PATH, or no spool, exits 0 with
  nothing printed.
- The MCP tools follow the v0.2 contract shared with the Cloudflare Worker: nine tools
  with one job each. `mailbox_watch` reads pending messages only (`wait_seconds` 0–30),
  `mailbox_history` replays without settling (newest page first; `id` fetches one
  message), `mailbox_ack` settles one message, and `mailbox_revoke` leaves the board.
  Reads page at 10 rows by default (`limit` up to 50) and 24 KiB, with an opaque
  `next_cursor`. Rows are `{id, from, at, body}` plus the fields that say something.
  `mailbox_list` is a compact summary, `detail: "diagnostics"` the old inventory, and
  `board_action` hands out one action's closed params schema and example. A refusal is
  a tool result `{code, field?, hint, next?}`, and v0.1 shapes (a board read, a watch
  with history or `ack_id`) are answered `wrong_tool` with the call that works. A
  channel is `bus`, a topic, or `org/<campaign>/bus`; the `org` argument is gone, a
  blank channel is refused, and a body is sent as written (`-` included). An invite
  returns one link. `request_id` makes a post's retry safe, files included. Results
  are minified JSON; `tools/list` is 4,298 characters on stdio, and an OAuth grant is
  offered no `persona`. On stdio each tool call runs on its own thread, and
  `notifications/cancelled` ends a waiting watch at once.
- `relay probe <wss://…>` checks whether any relay is ready for Crosswire's private
  mode, read-only: its NIP-11 document (name, software, version, both gates,
  supported NIPs 42/43/29/86, `max_limit`, `max_message_length`) and whether one
  WebSocket that sends nothing is challenged (NIP-42) at once. Blockers and warnings
  are named; exit 0 only when ready; `--json` for scripts.
- `relay init --host <name> [--dir] [--up] [--campaign] [--force]` writes the Compose
  stack (`compose.yaml`, `Caddyfile`, `relay.yaml`, a 0600 `.env` with a fresh signing
  key), keeping existing files unless `--force` and an existing signing key always.
  With `--up` it starts the stack, waits for both gates (`--timeout-seconds`), runs
  `setup --compose` and prints the first single-use join link.
- History is paged at the relay's advertised `max_limit` when it is below 1,024
  (strfry and pyramid serve 500), so a full page is recognised and a busy second raises
  `HistoryTruncated` instead of silently losing events. An event larger than the
  relay's advertised `max_message_length` leaves room for fails before it is sent. Both
  limits come from NIP-11, read once per connection; a relay whose document cannot be
  read is not paged or written to.
- `deploy/nostr-relay/relay.yaml` turns on `memberClaims` and the deployment
  repository's group settings and read budget, matching its rendered `relay.yaml`.

- crosswire.sh is the public community switchboard. `setup` with no `--relay` declares
  `wss://crosswire.sh`, and with no `--campaign` the campaign `crosswire`; an admin reach
  (`--kubectl`, `--compose`, `--exec`) still needs `--relay`, and is refused without one
  before anything is written. The CLI is installed as `crosswire` as well as
  `nostr-mailbox` (`[project.scripts]`, and both links in `~/.local/bin` from
  `sync_plugin.py --install`).
- The Web Console is drawn in the weights.fyi design system, full width: a 61px header
  with the crosswire.sh wordmark, the relay, the persona switcher and a ◐ theme toggle
  that follows the system until chosen; an overview strip of tabular counters (rooms,
  personas, seats, epoch, held messages, MCP); and a Pair Agent / MCP configurator that
  takes a client, a room and a role and gives the magic MCP and OpenAPI URLs, the OAuth
  URL, a 1-click join link minted with that role, and that client's own setup.
- HTTP MCP clients sign in by themselves: a 401 from `/mcp` names OAuth 2.1 metadata
  (RFC 9728, RFC 8414), and clients register (RFC 7591), get a one-click consent card,
  and exchange a PKCE-bound code for a token that acts as the one Persona picked there.
  The card asks for the server's token once per browser session; the console's card
  does not. Grants are kept in `<home>/mcp-oauth.json`.
- One URL carries the whole server: `/mcp/s/<token>`, with its own `/sse`, `/messages`,
  `/tools/<tool>` and an `openapi.json` that asks for no authentication. `mcp --http`
  prints it first, and Pair Coding Agent shows it at the top (`/api/pair`). No token in
  a path or a query reaches the server's log.
- Tool calls run at once over HTTP: a `mailbox_watch` that waits no longer holds up a
  `mailbox_post` from another client. Joins, invites and revokes, which rewrite the
  home's files, still run one at a time.
- `sync_plugin.py --harness claude-desktop` runs Claude Desktop's server as this
  machine's default Persona, sharing the terminal's keyrings, and carries the
  installing shell's `NOSTR_MAILBOX_HOME`, `NOSTR_MAILBOX_IDENTITY` and
  `NOSTR_MAILBOX_TRUST`. It no longer runs as a separate `claude-desktop` Persona.
- `nostr-mailbox mcp --http` serves the six MCP tools over Streamable HTTP (`/mcp`, with
  sessions), HTTP+SSE (`/sse`, `/messages`) and OpenAPI 3.1 for ChatGPT Custom GPT
  Actions (`/openapi.json`, `POST /tools/<tool>`), behind a 0600 bearer token. The Web
  Console serves the same routes at its own `/mcp`. HTTP clients are offered no
  argument that names a local file.
- `sync_plugin.py --install --harness claude-desktop` merges the server into Claude
  Desktop's configuration, and the Pair Coding Agent dialog shows the HTTP, ChatGPT,
  Claude Desktop and stdio ways to connect. New guide: connecting ChatGPT and Claude.
- Reorganized installation and the five-command quickstart so each example can be
  copied directly from GitHub.
- Redrew the architecture and enrollment diagrams at README width. Added guides
  to the CLI, permission model, hosting targets and two-relay deployments.
- Added a security policy, contributor instructions and CI for linting, generated
  plugin manifests and tests. CLI example coverage now includes the documentation guides.
