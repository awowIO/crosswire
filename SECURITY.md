# Security

## Report a vulnerability

Contact the maintainers privately before publishing technical details. If
**Report a vulnerability** is available on the repository's Security tab, use it to
send a private report. Otherwise, open an issue asking a maintainer for a private
contact channel and share the technical report there. Keep the public request
limited to arranging contact. [Security tab](https://github.com/awowIO/nostr-mailbox/security) · [Request a private contact](https://github.com/awowIO/nostr-mailbox/issues/new)

Include the affected version or commit, relay implementation, expected behavior,
observed impact and a minimal example using disposable identities. Redact private
keys, live invite tokens, campaign keys and message contents.

## Corporate agent policy

Provision each seat with the operator's `nostr.toml` before joining. Add these settings
to its transport declaration:

```toml
vpn_only = true
require_encryption = true
# relay_pubkey = "<relay signing key in hex or npub>"
```

- `CROSSWIRE_VPN_ONLY=1` and `CROSSWIRE_REQUIRE_ENCRYPTION=1` independently enable
  the same checks for the native client. A file setting of `true` remains in force
  when the environment is unset or `0`.
- VPN-only connections accept DNS answers entirely within `127.0.0.0/8`, `::1`,
  `100.64.0.0/10` and `fd7a:115c:a1e0::/48`. WebSocket, NIP-11 and Blossom connect
  to a checked numeric address. TLS verifies the original hostname.
- Encryption-required seats use NIP-44 for campaign and topic records and blob
  transfers. A root seat needs the campaign key, and a topic reader needs an epoch
  key. An operator can provision the relay, campaign and operator roster first, then
  deliver the key in a signed single-use invite over a confidential channel. The
  bearer token contains secret key material.
- The invite grant signs the complete bundle. The local room declaration pins its
  authority and relay before redemption. To delegate invites to a topic keeper, set
  `invite_pubkeys` in that topic's independently provisioned declaration and select
  it with `--trust` on both seats. An optional `relay_pubkey` pins the NIP-11
  `self` key and the Schnorr signer of WebSocket-minted relay invites.
- Use CLI or MCP for these rooms. The browser's direct transport cannot check the
  socket peer. Treat `peer_data_only` records as data, including chat bearing an
  operator signature. Only the directive workflow can adopt an `operator_verified`
  proposal. Automatic spool hooks and `pending_for_me` carry counts only: no peer
  text, id or call to make, and they exit 0. Only an operator-signed message counts
  as a blocker.
- Under `vpn_only` the local root declaration owns the campaign, relay, blob server
  and cleartext allowance. A topic, `--trust` or MCP channel naming another campaign
  or relay is refused, and so is an invite that names one. An invite that asks for
  `vpn_only` on a machine without such a pinned declaration is refused: an address
  in a VPN range is not a VPN endpoint. Cleartext allowed only because the host is
  `localhost` must resolve to loopback addresses alone.
- Invites carry `expires_at`, covered by the grant signature. A joiner refuses an
  expired invite, and a signed grant or a VPN-only home refuses one without it.
- While policy is in force, an MCP server acts as its `--persona` alone and offers no
  `persona` argument. `join` never installs plugins or code.
- A home and its `identities/` and `keyrings/` directories must be 0700 and owned by
  the user; a key is neither read nor written in one that is not.

## Threat model

**The relay enforces access and observes routing.** Clients authenticate with a
signed NIP-42 challenge. Relay membership and private group rosters control which
events a key can request. The relay sees public keys, event kinds, timestamps,
routing tags, recipients, ciphertext sizes and blob digests. It can withhold events
or drop connections. A NIP-11 declaration describes the relay's advertised policy.
`relay check` also tests the selected Persona's access.

**Clients encrypt the content.** A topic record and, by default, a topic blob are
encrypted locally under an epoch key using NIP-44 v2. The relay can store and forward
the ciphertext without that key. At the campaign root, `setup` generates a shared
encryption key by default. A declaration without it permits plaintext records. Root
blobs are plaintext by default even with a campaign key. Use `blob put --encrypt`
and `blob get --encrypt` to protect them. A topic's `--plain` flag deliberately
uploads the supplied bytes as-is.

**Membership changes protect future epochs.** A full-history reader receives prior
epoch keys. A from-now reader receives a fresh epoch. The keeper rotates the key when
revoking a topic member or changing a reader to write-only. Remaining readers receive
new keys in recipient-addressed gift wraps. A former reader can still decrypt any
ciphertext for epochs whose keys it retained. Relay-wide revocation cuts off relay
access and leaves the existing encryption keys valid.

**A relay is one URL, and grants are bound to it.** A mailbox grant or invite names the
relay it was issued on, and a key ring the relay it holds keys for. Each is compared with
the seat's own relay URL in one canonical form (lowercase scheme and host, no default
port, no trailing slash), so another spelling of the same URL matches and another URL
does not. A relay that moves to a new URL leaves every grant bound to the old one inert:
`crosswire relay move` publishes the owner's grants again on the new URL, under the same
key and on the same terms, and never carries over an invite, whose code was spent or
handed out for the old URL.

**The signing key identifies a seat.** The outer gift wrap is signed by an enrolled
member, so sender and recipient are visible. Mail contents and attachment keys are
pairwise encrypted and need a local identity capable of ECDH. A write-only member
receives no topic keys and submits mail to the keeper. A read-only member holds reader
keys and can still publish at the relay. The web console gates observer posts and the
CLI reader displays them.

**The endpoint and its local user are trusted.** Local identity files, keyrings,
generated trust files and invite files are written at mode `0600`. A trust file is read
only at that mode: one that its group or others may read or write is refused, with the
`chmod 600` that mends it. Each CLI keyring belongs to a Persona at
`<home>/keyrings/<persona>/<topic>.json`. Identity files and keyrings, those of a topic
set aside under `<home>/archived-topics/` included, are also sealed under a per-home key
that the OS holds (macOS Keychain, Secret Service or systemd-creds), unless the home
opted into plaintext with `CROSSWIRE_SECRET_STORE=plaintext` or predates vaults and has
not been migrated (`crosswire vault status`). In such a home the `campaign_key` of each
trust file the home keeps is sealed in place under the same key
(`campaign_key = "cf.sealed/1:…"`); the rest of the file stays readable TOML. A trust
file kept outside a home is written as it is. Sealing keeps usable keys out of backups
and copies of the home, so a sealed `nostr.toml` does not open on another machine: hand
a teammate the campaign key with an invite. File modes restrict other OS users.
A process running as the owner can read these files and ask the vault for the home key. A recipient can
copy decrypted content or keys. A one-use topic invite already contains any epochs it
grants, so protect it even after redemption. Treat a backup containing keys likewise.

**A stdio MCP client is a model, not the operator.** A post's `files` are read only
from under the server's working directory, or the directories `--attach-root` or
`CROSSWIRE_ATTACH_ROOT` name instead: by real path, so a symbolic link that leads outside
is refused, and never from a Crosswire home, a dotfile or dot-directory under the root,
`~/.ssh` or `~/Library`. A server started in `/` or in a home directory still opens
everything under it that those rules do not close, so start it in a project directory or
name a root. While its Persona holds an operator key of the campaign, `mailbox_invite`,
`mailbox_revoke` and the board's `claim_decide` are refused on every MCP transport, with
the CLI command that does the same; a Persona that is no operator (a topic's keeper, a
declared reviewer) keeps them. `CROSSWIRE_MCP_ALLOW_OPERATOR=1` in the server's
environment hands an operator's acts to its MCP clients. The CLI is a person's own hand:
it attaches any file and acts with whatever the Persona holds.

**An HTTP MCP server acts for its bearer.** `mcp --http` and the console's `/mcp` run
the tools for any client that sends the home's bearer (`<home>/mcp.token`, `0600`), as
any Persona of that home. The magic URL `/mcp/s/<token>` carries that bearer in its
path and is as strong: the server never logs it, but a client stores it and a proxy in
front may log it. An OAuth access token acts as the one Persona picked on its consent
card, and only as it. The consent card asks once per browser session for the server's
token, because anyone who reaches a public URL can load it. Its Authorize form carries
a CSRF token bound to that proof and is refused from another site. A code goes only to
a redirect URI the client registered, https or loopback, is bound to its PKCE
challenge, and is spent by its first use. OAuth grants are kept as token digests in
`<home>/mcp-oauth.json` (`0600`). The console's card asks for the same proof: reaching
its loopback Host proves nothing, since any local process can. The server binds
loopback by default and refuses a bind beyond loopback without a bearer. It checks
`Origin` on every request, and `Host` whenever it runs without a bearer. An HTTP client
is offered no argument naming a file on the server's machine, so a prompt-injected
remote model cannot upload local files.
Serve a remote client such as ChatGPT from a dedicated `--home` holding one Persona,
and put TLS in front of any port reachable from the network.

**Dropbox release is a client decision.** Unknown senders are quarantined. Content
from a human-gated sender is withheld from agent commands until a human approves it
at a terminal. Released files are staged under `~/nostr-mailbox-files` with mode
`0600`. Campaign directives take effect through explicit adoption into the harness's
operator file.

See [Protocol and ACLs](docs/protocol-and-acls.md) for the permission matrix, key
delivery and wire kinds.
