# Self-hosting and relays

The client needs an invite-gated WebSocket relay and a Blossom endpoint for files.
The companion repository renders that relay, the pinned `ncli`, for Kubernetes or
Docker Compose from a local configuration, and on Kubernetes can serve a Web Console
beside it. [awowIO/nostr-relay-deploy](https://github.com/awowIO/nostr-relay-deploy)

## The public switchboard or an isolated relay

`crosswire.sh` is the public community switchboard: the website at
`https://crosswire.sh`, the relay at `wss://crosswire.sh`. Given no `--relay`, `setup`
declares it, with campaign `crosswire` unless `--campaign` names another. The CLI
answers to `crosswire` and to `nostr-mailbox` alike.

```bash
crosswire setup
crosswire relay check
```

An organization that keeps its roster, traffic metadata and artifacts on its own hosts
runs an isolated relay instead, such as an internal `wss://relays.example.com`, rendered
from `awowIO/nostr-relay-deploy` as the sections below describe. Name it with
`--relay`. Setup's admin reach (`--kubectl`, `--compose` or `--exec`) runs that relay's
own admin CLI, so setup refuses those flags without `--relay`, before it writes anything.

```bash
crosswire setup --relay wss://relays.example.com --campaign team --kubectl
crosswire relay check
```

The two never exchange messages or blobs. One machine can belong to both, each campaign
with its own declaration (see the split-horizon topology at the end of this guide).

## Check a relay before you rely on it

`relay probe` tells whether any relay, yours or a community one such as an
`ohstr/ncli` or `pyramid` instance, is ready for Crosswire's private mode. It reads the
relay's NIP-11 document over HTTPS and opens one WebSocket that sends nothing, so it
never publishes and never authenticates. Exit 0 means ready; `--json` prints the same
report for a script or an agent.

```bash
crosswire relay probe wss://relay.example.com
crosswire relay probe wss://relay.example.com --json
```

A blocker is something the client will not work without: `auth_required` and
`membership_required` in NIP-11, and a NIP-42 AUTH challenge as soon as the socket
opens. A warning is something it works around at a cost. NIP-43 (invite claims) and
NIP-29 (topics) not advertised; a `max_limit` below 1,024, so history is read in
smaller pages; a `max_message_length` too small for the campaign's 16,384-byte events,
so the cap drops to what the relay can carry. The client reads both limits from NIP-11
before it pages or publishes: on a relay that serves 500 events per request (strfry,
pyramid) it asks for 500, so a full page is seen as full and a busy second raises
instead of losing its tail, and an event the relay would cut off fails before it is
sent. A relay whose NIP-11 document cannot be read is not paged or written to.

## One relay, one URL

A relay is named by one URL: the one a seat signs in its NIP-42 proof, which `ncli`
compares with its `NCLI_NIP11_URL` character for character, and the one mailbox grants,
invites, keyrings and the org registry are bound to. Crosswire writes it in one
canonical form, `scheme://host[:port][/path]`: scheme and host in lowercase, no default
port (443 for `wss`, 80 for `ws`), no trailing slash, and a path of segments made of
`A-Za-z0-9._~-` (none empty, `.` or `..`). `WSS://Relay.Example.com:443/wire/` is
`wss://relay.example.com/wire`. A declaration may spell its relay otherwise: the client
reads it in this form, signs it, and compares every relay URL a record names in it.
Anything else (a query, a percent escape, a doubled slash) is refused. Set
`NCLI_NIP11_URL` to exactly the canonical form.

### A relay under a path

A relay may be published under a path of an origin whose root serves something else,
such as `wss://team.example.com/wire`. `ncli` answers the WebSocket and NIP-11 only at
`/`, so the edge in front strips `/wire`: `wss://team.example.com/wire` reaches the
relay's `/`, `https://team.example.com/wire/upload` its `/upload`, and
`https://team.example.com/wire/<sha256>` and `…/wire/media/<sha256>` its blob paths. Such a
relay sets `NCLI_NIP11_URL=wss://team.example.com/wire`, and in `relay.yaml`
`blossom.publicURL: https://team.example.com/wire`, so its blob descriptors name blobs
under the path (left empty, `ncli` takes the scheme and host of `NCLI_NIP11_URL` and
drops the path), and `homepage: false` when the origin's root is another application's.
A blob authorization still names the host alone. Join links carry the path,
`https://team.example.com/wire/join/#nm1_…`. A seat that dials the relay itself, such
as `relay = "ws://127.0.0.1:5500"` with `relay_auth_url =
"wss://team.example.com/wire"`, reaches the relay's root paths, blobs included.

### Moving a relay to a new URL

Changing `NCLI_NIP11_URL` renames the relay: a home that signs the old URL is turned
away, and every grant and invite bound to it is ignored. Once the relay answers to its
new URL, run on each home:

```bash
crosswire relay move --to wss://team.example.com/wire --dry-run
crosswire relay move --to wss://team.example.com/wire
```

`--dry-run` prints the whole plan as JSON and writes and publishes nothing. A real run
rewrites, each file atomically and only where it names the old URL (`--from`, by
default the declaration's own `relay_auth_url`, else its `relay`): `relay_auth_url` in
every declaration, topics included, and `relay` where that is the old URL too (another
dial address, such as a port-forward, is kept); `relay` in the org registry; and
`relay` in every keyring. Then each persona of the moved campaigns publishes again,
signed by the same key and bound to the new URL, every mailbox grant it holds in force
on the old one. An invite is single-use and bound to the URL it was minted for, so none
is carried over: the plan lists each mailbox invite (`acl invite`) nobody's claim was
confirmed for, and each topic invite nobody redeemed, to be minted again. A member's
home moves its files and publishes nothing. `--to` must already be in canonical form.
Every file is read and checked before anything is written, and a file that cannot be
read stops the move with nothing written; a move that stopped part-way is finished by
running it again with `--from <old url>`.

## One host, one command: `relay init`

On a host with Docker Engine and Compose v2, a DNS name pointing at it and inbound TCP
80 and 443 open, `relay init` stands up this repository's Compose relay (Caddy for TLS
in front of the pinned `ncli`).

```bash
sudo install -d -o 65532 -g 65532 crosswire-relay/data    # Linux only: the relay's UID
crosswire relay init --host relay.example.com --dir crosswire-relay --up --campaign team
```

It writes `compose.yaml`, `Caddyfile` and `relay.yaml` (the files in
`deploy/nostr-relay/`, byte for byte) and a mode-0600 `.env` with `RELAY_HOST` and a
fresh 32-byte relay signing key. With `--up` it then runs `docker compose up -d`, reads
NIP-11 until both gates answer (bounded by `--timeout-seconds`; a first start that
obtains a TLS certificate may need more than the default), runs
`setup --compose <dir>/compose.yaml` for this machine's key, and prints the first
single-use join link. The link is a bearer secret: send it to one person, privately.

Running it again is safe, and is how to resume after a timeout. A file already there
is kept unless `--force` is given, and the signing key in an existing `.env` is never
replaced, with `--force` or without. A run that cannot go ahead (another host in
`.env`, no `docker` on PATH, a campaign of that name on another relay) stops before it
writes or starts anything. Without `--up` it only writes the files and says what to
run next. Keep `.env` and `data/` in the host's backup and out of Git.

## Render the deployment

In the deployment checkout, copy the example and set the public hostname, admin
settings, storage names and target-specific fields before rendering.

```bash
git clone https://github.com/awowIO/nostr-relay-deploy.git
cd nostr-relay-deploy
cp relay.toml.example relay.local.toml
```

```bash
python3 scripts/hydrate.py --target all
```

`relay.local.toml` and the rendered `.build/` tree are gitignored. The following
sections use paths relative to that checkout.

### Docker Compose

Use the `.build/compose/` directory on a host with Docker Compose v2, OpenSSL, DNS
pointing to the host and inbound TCP 80/443. Follow the bootstrap commands at the
top of the generated `compose.yaml` to create the data directory for UID 65532 and
a private `.env` with the host and a fresh relay signing key. Then start the services.

```bash
cd .build/compose
docker compose config --quiet
docker compose up -d
```

Caddy terminates TLS and the pinned `ncli` daemon stores events and blobs on the
data volume. On the machine with Docker admin access, use the actual public relay
hostname and an absolute path for the saved Compose configuration.

```bash
nostr-mailbox setup --campaign team --relay wss://relay.example.com \
  --compose "$PWD/compose.yaml"
nostr-mailbox relay check
```

### Kubernetes

Select the intended kubeconfig, context, namespace, storage class and ingress
settings in `relay.local.toml`. The deploy tool prepares the signing Secret,
validates the rendered resources, applies the StatefulSet and verifies readiness
and the public NIP-11 response.

```bash
python3 scripts/hydrate.py --target kubernetes --apply
python3 scripts/hydrate.py --target kubernetes --verify
```

For mailbox administration, use a kubeconfig targeting that same cluster.
`--namespace` and `--pod` select the generated relay when its names differ from
the defaults below.

```bash
nostr-mailbox setup --campaign team --relay wss://relay.example.com \
  --kubectl --namespace nostr-relay --pod nostr-relay-0
nostr-mailbox relay check
```

The StatefulSet uses an on-delete update strategy. The verification report
identifies a pending rollout after a template change. The deployment repository's
`docs/docker-and-kubernetes.md` walks through both targets step by step.

### The Web Console

On Kubernetes, `web_console = true` in `[kubernetes]` (with a `[console]` section)
serves the Web Console beside the relay: one page at `/` and at `/join/`, where a join
link opens in the browser and every key stays in the tab. A Compose relay serves the
WebSocket and Blossom endpoints only, so send its members the join link for the CLI.

### Bundled relay examples

This client repository also carries [Compose and Kubernetes manifests](../deploy/nostr-relay/).
Its bundled `relay.yaml` has the deployment repository's gates, membership and group
settings, member-issued invites over the WebSocket (`memberClaims`) included; a test
holds the two together when both are checked out side by side. `relay init` writes
these same files.

## Split-horizon two-relay topology

Run an internal fleet relay and a separate collaborator relay when invitations,
traffic metadata and stored artifacts need different audiences. Each relay has its
own hostname, signing key, membership list, event database and blob storage.
Choose distinct campaign and topic names when a machine joins both in one mailbox home.

| | Internal fleet | External collaborators |
| --- | --- | --- |
| Relay | `wss://fleet.example.internal` | e.g. `wss://relay.example.com` |
| Org / local Persona | `fleet` / `fleet-operator` | `partners` / `partner-contact` |
| Members | Fleet operators and agent seats | Project contacts and invited seats |
| Example topic | `fleet-builds` | `partner-review` |

For example, on a fresh operator workstation, configure the internal relay first.
Its trust declaration becomes the default. On the same machine, join the external
Org with a distinct Persona and an Org invite from the external operator.
Use the actual hosts and invite for your deployment.

```bash
nostr-mailbox --persona fleet-operator setup --campaign fleet \
  --relay wss://fleet.example.internal --kubectl
nostr-mailbox --persona partner-contact join --code-file partners.token
```

The join output names the external `trust_file`. For the default home and a campaign
named `partners`, address the two buses explicitly as follows.

```bash
nostr-mailbox --persona fleet-operator --trust ~/.config/nostr-mailbox/nostr.toml read bus
nostr-mailbox --persona partner-contact \
  --trust ~/.config/nostr-mailbox/orgs/partners/nostr.toml read bus
```

The Persona chooses the signing key. The declaration chooses the relay and campaign.
With MCP, `mailbox_list` shows each Org's bus by its channel id: `bus` for the
server's default, `org/<campaign>/bus` for every other. For an explicit route, call
`mailbox_post` or `mailbox_watch` with that channel id and the intended `persona`. A
collaborator who needs one room can receive a topic invite. Select that room with `--topic`.

The operator of both relays can run a second `setup` under its own Persona and admin
configuration. The CLI saves default admin settings in `<home>/admin.json` and the
other Org's in `<home>/orgs/<campaign>.admin.json`. Topic declarations use a shared
`topics/<topic>.toml` namespace within a home. Use separate `--home` directories
if the two deployments need identical topic or campaign names.

Enrolling a partner on the external relay leaves the internal roster private. The
relays do not forward messages or blobs to each other. To share a result, a member
who belongs to both selects the approved material and publishes it under the
external Persona. To end access, revoke the key on the affected relay and rotate
its topic memberships. [Membership and epoch semantics](protocol-and-acls.md)
