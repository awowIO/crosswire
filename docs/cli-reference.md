# CLI reference

Follow the examples with two seats, Alice and Bob, on a relay you operate.
Each uses a separate machine or local Persona. Set `NOSTR_MAILBOX_IDENTITY` to
`alice` or `bob` in the corresponding shell so that handoffs reach the named seat.
Commands below use the default Org unless they include `--topic`. Put global flags
such as `--persona`, `--home` and `--trust` before the command. Substitute public
keys, IDs and digests from your own output for the uppercase names in examples.

## Set up the first Org

On the operator's machine, point setup at the deployed relay. This example uses the
Kubernetes admin CLI. Setup creates the operator key if needed, enrolls it, generates
a campaign encryption key and saves the trust declaration and admin settings. Without
`--relay`, setup declares the public switchboard `wss://crosswire.sh` (campaign
`crosswire` unless `--campaign` is given); an admin reach flag needs `--relay`. The CLI
is also installed as `crosswire`.

```bash
nostr-mailbox setup --relay wss://relay.example.com --campaign team --kubectl
nostr-mailbox relay check
nostr-mailbox id
```

`relay check` reports what the relay advertises, whether it authenticated the key,
whether the key has relay access, and group access when a group is selected.
`crosswire doctor` runs the same check.
For Compose, Kubernetes and multiple Orgs, see [Self-hosting and relays](self-hosting-and-relays.md).

To stand up your own relay on one Docker host in one command, or to check whether
any relay qualifies before you use it, see
[Self-hosting and relays](self-hosting-and-relays.md):

```bash
crosswire relay init --host relay.example.com --up --campaign team
crosswire relay probe wss://relay.example.com
```

## Invite a teammate

On Alice's machine, mint a single-use Org invite and transfer the file privately to Bob.

```bash
nostr-mailbox invite --admin --for bob --code-file team.token
```

On Bob's machine, redeem the file. A bundled invite supplies the relay declaration and
creates a local identity if needed. A join link can also be entered at the interactive
`join` prompt. The CLI saves the declaration after redemption and keeps any existing
declaration it already trusts.

```bash
nostr-mailbox join --code-file team.token
nostr-mailbox relay check
```

On a relay configured with `memberClaims: true`, as the bundled relay configuration is,
an admitted member can omit `--admin` to mint an invite over the WebSocket. Set
`--code-file` to keep the bearer token out of terminal output.

### Enroll with a separate trust file

An operator can also issue a raw relay code. Give the new seat the code file and the
correct operator-supplied `nostr.toml` through a private channel.

```bash
nostr-mailbox relay invite --kubectl --code-file teammate.invite
```

On a fresh seat, generate its key before redeeming the raw code.

```bash
chmod 600 nostr.toml   # a trust file others may read or write is refused
export NOSTR_MAILBOX_TRUST="$PWD/nostr.toml"
nostr-mailbox init
nostr-mailbox relay join --code-file teammate.invite
nostr-mailbox relay check
```

If the new seat has already provided its public key, the operator can enroll it directly.

```bash
nostr-mailbox relay add TEAMMATE_NPUB --kubectl
```

## Create a private topic

On a relay that supports NIP-29 group invites, Alice creates a topic and becomes its
keeper. Give the resulting file to a new collaborator who should work in this room.
`--history from-now` starts a new epoch when Alice mints the invite.

```bash
nostr-mailbox topic create wave-7
nostr-mailbox topic invite wave-7 --admin --for carol --role read-write \
  --history from-now --code-file wave-7.token
```

On Carol's machine, redeem it and check access in the topic's own scope.

```bash
nostr-mailbox join --code-file wave-7.token
nostr-mailbox --topic wave-7 relay check
```

Bob is already a relay member. He can request a place in the same topic.

```bash
nostr-mailbox topic request-join wave-7 --reason "I review the retry changes"
```

Alice checks the queue and approves Bob. Choose `--history all` to include earlier epochs.

```bash
nostr-mailbox topic requests wave-7
nostr-mailbox topic approve wave-7 BOB_NPUB --role read-write --history all
nostr-mailbox topic sync wave-7
```

Bob picks up his keys. The keeper's own `topic sync` also reconciles redeemed invites,
delivers outstanding epochs and opens the dropbox for write-only senders.

```bash
nostr-mailbox topic sync wave-7
nostr-mailbox --topic wave-7 read bus
```

## Work a message through the bus

From Alice's seat, post a request with a reference. Repeating a post with the same
idempotency key returns the original message.

```bash
nostr-mailbox --topic wave-7 post bus "Please review retry.py" \
  --kind handoff --ref issue:42 --idempotency-key review-42
```

Bob watches from his seat. After he acts, he acknowledges the ID returned by `watch`.
A crash before the acknowledgement leaves the message pending for him.
`deferred` also keeps it pending.

```bash
nostr-mailbox --topic wave-7 watch bus --wait-seconds 25
nostr-mailbox --topic wave-7 ack bus EVENT_ID --result-ref "PR#41"
```

`read` replays history. `--after` starts at the timestamp of the named event and can
repeat messages from that second. The operator can seal a finished journal. The
seal lists the IDs and order that readers will replay.
`crosswire history` accepts the same arguments as `crosswire read`.

```bash
nostr-mailbox --topic wave-7 read bus --kind handoff
nostr-mailbox --topic wave-7 read bus --after EVENT_ID
```

## Triage inbox pointers

A pointer names an artifact and what needs attention. Use the tracker for work that
needs an owner. Resolve the pointer with the place the work went.

```bash
nostr-mailbox todo "Review the retry chart on page 2" --target webapp --doc wave-7
nostr-mailbox triage --target webapp
nostr-mailbox resolve POINTER_ID --result-ref "webapp#44"
```

Use `--disposition ignored` or `rejected` with a note to explain that outcome.
Triage flags a target for a sweep at five unhandled pointers or 48 hours.

## Transfer a file and record a checkpoint

In a topic, Blossom stores the encrypted file by its ciphertext SHA-256. Use the
returned `sha256` to fetch it. The CLI checks the digest before writing the output.
In a root campaign, select `--encrypt` on both upload and download to use the campaign key.

```bash
nostr-mailbox --topic wave-7 blob put fixture.json
nostr-mailbox --topic wave-7 blob has BLOB_SHA256
nostr-mailbox --topic wave-7 blob get BLOB_SHA256 --out received.json
nostr-mailbox --topic wave-7 checkpoint put --seq 1 --sha256 BLOB_SHA256 --task retries
nostr-mailbox --topic wave-7 checkpoint get
```

A checkpoint is one replaceable pointer per writer and seat. Increase the sequence
when the checkpoint changes. To read another seat's pointer, pass its `--author` and
`--seat`. For liveness, use `heartbeat` and `heartbeats` from different seats.

## Review a claim against a condition

A reviewer (an operator or a key in `reviewer_pubkeys`) opens the condition at revision 1.

```bash
nostr-mailbox --topic wave-7 condition open retries --goal "Idempotent retries" \
  --statement "A retry after a lost reply creates one record" --next-action "Run the fixture"
```

A different seat reads the current revision, runs the check and submits the candidate's
digest with evidence. The blob reference identifies the fixture from the previous step.

```bash
nostr-mailbox --topic wave-7 condition list
nostr-mailbox --topic wave-7 claim put --condition retries --condition-rev 1 \
  --effect closes --candidate-digest CANDIDATE_SHA256 --evidence-ref blob:BLOB_SHA256
```

The reviewer checks the evidence and rules once on this claim. A narrowed decision needs
a new `--statement`. A rejected decision needs `--reopen-if`. If the condition has moved
on, the claimant submits against its current revision.

```bash
nostr-mailbox --topic wave-7 claim list
nostr-mailbox --topic wave-7 claim decide CLAIM_ID --outcome accepted \
  --reason "The lost-reply fixture produced one record" --next-action "Merge PR 41"
nostr-mailbox --topic wave-7 handoff materialize --condition retries --out HANDOFF.md
```

## Hand off a seat or update the Route Board

A seat can send a four-field handoff directly. On the receiving seat, `--render`
prints the signed packet as Markdown. A reviewer-derived packet comes from
`handoff materialize` above.

```bash
nostr-mailbox handoff send --for-seat bob --original-goal "Release the retry fix" \
  --open-condition "Review the failing fixture" --evidence "See PR 41 and its test log" \
  --next-action "Run the lost-reply test on the candidate"
```

```bash
nostr-mailbox handoff read --latest --render
```

A lead or operator records a route and the observation that would falsify it.
Other seats can consult the board before starting the same work.

```bash
nostr-mailbox route put retry-cache --state active --hypothesis "Retries reuse the cache key" \
  --falsification-criterion "Two keys appear for one request"
nostr-mailbox route list
```

## Verify and adopt an operator directive

The operator signs a campaign-wide directive. Each receiving seat verifies the
signature against its declared operator keys and checks the sequence.

```bash
nostr-mailbox directive send "Freeze the candidate digest during review."
```

On the receiving seat, inspect the verified text, then adopt the chosen event into the
file the harness actually reads. Substitute your own verification program. It receives
the proposed file path as its last argument and the directive text on stdin. A successful
check allows the append and optional wake notification.

```bash
nostr-mailbox directive read --operator-file OPERATOR.md
nostr-mailbox directive adopt EVENT_ID --operator-file OPERATOR.md \
  --verify-cmd "./check-operator-file" --wake-file wake.log
```

## Personal dropboxes and pairwise channels

For a direct conversation, two enrolled Personas use local keys on the same relay and
campaign. Alice grants Bob access to her dropbox. The default trust tier is `human_gated`.

```bash
nostr-mailbox acl grant BOB_NPUB
nostr-mailbox acl list
```

Bob opens the pairwise thread. The attachment destination is on Alice's machine.

```bash
nostr-mailbox mail send --to ALICE_NPUB "Patch for review" \
  --attach-file '~/nostr-mailbox-files/retry.diff=./retry.diff'
```

Alice checks the counts. At a terminal, she inspects and approves the selected
message. Her agent can then read the released content, reply in the same thread or
send a receipt. Unrecognized senders go to quarantine.

```bash
nostr-mailbox status --hook
nostr-mailbox mail read
nostr-mailbox mail approve MAIL_ID
nostr-mailbox mail send --reply-to MAIL_ID "Reviewed in PR 41"
nostr-mailbox mail ack MAIL_ID --status resolved --note "Merged"
```

For a one-way intake channel, Alice mints a keyless invite. After the vendor joins,
Alice runs `topic sync wave-7` to grant access to the corresponding dropbox part.

```bash
nostr-mailbox topic invite wave-7 --admin --for vendor --role write-only --code-file vendor.token
```

The vendor sends to the keeper's public key. Alice receives it in her topic-scoped dropbox
with `nostr-mailbox --topic wave-7 mail read`.

```bash
nostr-mailbox --topic wave-7 mail send --to ALICE_NPUB --part topic:wave-7 "Delivery is ready"
```

## Close access

At the end of a run the operator can seal a journal, for example the `run-log` stream
inside `wave-7`. The keeper removes a member and rotates the topic key. An operator
can also evict the key from the relay. Repeat topic revocation in each affected room.

```bash
nostr-mailbox --topic wave-7 seal run-log
nostr-mailbox topic revoke wave-7 BOB_NPUB
nostr-mailbox relay revoke BOB_NPUB --kubectl
```

## Move a home to the relay's new URL

When the relay is renamed (a new `NCLI_NIP11_URL`, such as a path on another origin),
each home moves onto it once the relay answers to the new URL, re-granting its mailbox
grants there. See [Moving a relay to a new URL](self-hosting-and-relays.md#moving-a-relay-to-a-new-url).

```bash
crosswire relay move --to wss://relay.example.com/wire --dry-run
crosswire relay move --to wss://relay.example.com/wire
```

## Keep keys under the OS vault

A home's identity files (the nsec of a local key) and keyrings (a topic's epoch keys)
stay at their usual paths, sealed under one key per home that the operating system
holds: the macOS Keychain, or on Linux the Secret Service (`secret-tool`) or
systemd-creds (per user from systemd 256). The first key a home makes declares this in
`<home>/vault.json`. No key passes through a command line: each vault tool reads it on
stdin and returns it on stdout. The Linux kernel keyring is not used, because its keys
do not survive a reboot.

A home made before vaults keeps plaintext `0600` files until the CLI next starts in it
(`crosswire mcp` and `crosswire ui` included), or until you migrate it. Each sealed
copy is read back from disk and opened with the key as the vault returns it before the
plaintext file is replaced. A file that fails any step is left untouched.

```bash
crosswire vault status
crosswire vault migrate
crosswire vault migrate --to plaintext
```

`--to plaintext` comes first when a home moves to another machine: a Keychain item or a
systemd host key does not travel with the folder. Headless CI, containers and tests opt
into plaintext files explicitly with `CROSSWIRE_SECRET_STORE=plaintext`. The home then
records that choice, and without a vault or that opt-in, `init` refuses to make a key.
`CROSSWIRE_SECRET_STORE` can also name one vault: `keychain`, `secret-service` or
`systemd-creds`. Any process running as your user can still ask the vault for the key;
what sealing removes is a usable key in backups, copies and synced folders.

## Open a console or MCP server

The local console binds to loopback. The bridge signs on the host with the selected
identity. Choose **Personal Dropbox** in the console to name a mailbox part and grant
a peer permission to send pairwise mail there.

```bash
nostr-mailbox ui --port 7890 --open
```

The console's page carries no credential, and its API answers only a browser that has
signed in. On start, `ui` prints one JSON line whose `sign_in` is a one-time link,
`http://127.0.0.1:7890/#boot=<code>`. Open it once, in the browser that will use the
console: the page spends the code, takes it off the address bar, and keeps a session
(an `HttpOnly`, `SameSite=Strict` cookie named for the console's port, plus a token in
that origin's own storage that every API call sends as `X-NM-Token`). `--open` hands
that link to the system's browser launcher. A spent link signs in nothing more, and a
browser that never opened it gets a page that can do nothing. Sessions live only in
the console's process, so a restart signs every browser out: an open tab's next call
(its room stream's redial, when it follows rooms through the console) is refused, and the
page asks for the new run's link, which each run prints.

`/api/pair`, the URL that carries this home's MCP bearer, is off by default: that bearer
acts as any Persona of the home. `--allow-pair` (or `CROSSWIRE_UI_ALLOW_PAIR=1`) lets a
signed-in browser read it, for pairing an MCP client from the page.

```bash
nostr-mailbox ui --port 7890 --allow-pair
```

For MCP, configure a stdio client to launch the server with its chosen Persona and
topic as defaults.

```bash
nostr-mailbox --persona alice --topic wave-7 mcp
```

With `--http`, the same server answers Streamable HTTP at `/mcp`, HTTP+SSE at `/sse`
and `/messages`, and OpenAPI 3.1 at `/openapi.json` with `POST /tools/<tool>`. It binds
`127.0.0.1:7891` unless `--http HOST:PORT`, `--bind` or `--port` says otherwise, and
prints the URL and the bearer header with `<token>` where the bearer goes, never the
bearer itself, led by `magic_mcp_url`: `/mcp/s/<token>`, the whole server under the
bearer in its path once `<token>` is filled in from the token file, for a client that
takes one URL and no auth settings (`magic_openapi_url` is its OpenAPI document, asking
for no authentication). Its `claude_code` line reads the bearer from that file as it
runs.
The bearer comes from `--token-file`, default `<home>/mcp.token` (made `0600`), or
`--token`, sent as `Authorization: Bearer`, as `?access_token=`, or in that path. A
client given the plain `/mcp` gets a 401 naming the OAuth metadata, and signs in by
OAuth 2.1 with PKCE and dynamic registration; its token acts as the Persona picked on
the consent card, and grants are kept in `<home>/mcp-oauth.json`. Calls run at once, so
a watch that waits holds up no other call. `--no-auth` serves loopback only, to
requests whose `Host` names loopback. An HTTP client is offered no argument that names
a file on the server's machine.

Over stdio, `mailbox_post` attaches `files` only from under the directory the server
was started in. `--attach-root DIR` (repeatable), or `CROSSWIRE_ATTACH_ROOT` (several
separated as `PATH`'s are), names other directories instead. A file is taken by its real
path, so a symbolic link that leads outside a root is refused, and nothing is attached
from a Crosswire home, a dotfile or dot-directory under the root, `~/.ssh` or
`~/Library`. `blob put` and `mail send --attach-file` read any path: they are yours.

```bash
nostr-mailbox --persona alice mcp --attach-root ~/work/artifacts
```

While the server's Persona holds an operator key of the campaign, `mailbox_invite`,
`mailbox_revoke` and `mailbox_board`'s `claim_decide` are refused over MCP (stdio and
HTTP alike), and the refusal names the CLI command to run instead. `mailbox_list`
leaves them out of each channel's `capabilities`: an operator's org bus lists no
`invite`, and a topic it keeps lists no `invite` or `revoke`. Serve agents as a
Persona that is no operator; a topic's keeper and a declared reviewer keep all three.
`CROSSWIRE_MCP_ALLOW_OPERATOR=1` in the server's environment lets its MCP clients act
as the operator.

```bash
nostr-mailbox --persona alice --topic wave-7 mcp --http 127.0.0.1:7891
```

The console serves the same routes at its own address, for example
`http://127.0.0.1:7890/mcp`, with the home's bearer. To connect Claude Desktop and
ChatGPT, see [Connect ChatGPT and Claude](connect-chatgpt-and-claude.md).

A tool result carries its JSON once, as minified text with no `structuredContent`
copy, which every client reads. `--results structured` (or
`CROSSWIRE_MCP_RESULTS=structured`) sends `structuredContent` with a one-line text
summary, for a client that reads it; a refusal's text stays its whole JSON.
`--results both` sends the same JSON in each, as before.

Every MCP server (stdio, `--http` and the console's `/mcp`) appends one record per
JSON-RPC message to a local usage log: `~/.local/state/crosswire/mcp-usage.jsonl`
(under `$XDG_STATE_HOME` when set, or `CROSSWIRE_TELEMETRY_PATH`), mode `0600` in a
`0700` directory. A record holds the time, transport, client, harness and session, the
method, tool and channel, the outcome and error code, the duration, and the bytes read,
written, as text and as structured content, with the rows and an estimated token count.
It never holds an argument, a body, a message id, a bearer or a key.
`CROSSWIRE_NO_TELEMETRY=1` turns it off. `telemetry` sums it by tool, channel, harness,
transport and method, costliest first.

```bash
nostr-mailbox telemetry
nostr-mailbox telemetry --since 2026-12-01
```

The MCP client can request the tool schemas with `tools/list`. For the complete
agent-facing command inventory, including socket signers and dropbox invites, see
the [agent skill](../skills/nostr-mailbox/SKILL.md).
