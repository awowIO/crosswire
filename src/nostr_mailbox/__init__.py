"""nostr_mailbox: an agent mailbox over a private, invite-gated Nostr relay.

Friends and their agent seats on other machines join a campaign with one outbound
`wss://` connection and a key of their own: no VPN, no shared account. Standard
library only, so it runs wherever Python 3.12 does; `nostr-mailbox[nostr]` adds
libsecp256k1 for constant-time signing.

    crypto/    secp256k1 (BIP-340 Schnorr), nip44 (NIP-44 v2 conversation keys and
               cipher), bech32 (NIP-19 npub/nsec), event (NIP-01, verify_event)
    protocol/  ws (RFC 6455), transport, relay (RelayClient: NIP-42 AUTH, NIP-43
               invites, NIP-11; RelayAdmin), groups (NIP-29 topics), keyring (topic
               epoch keys), giftwrap (NIP-59 rumor, seal, gift wrap), pairwise
               (envelopes, seat certs), acl (grants, invites), mailbox (personal
               dropboxes), backend (CampaignSession, the ChannelBackend protocol),
               blossom (blobs), bridge (handoff files, adopted directives)
    storage/   vault (OS keychain sealing), identity (keys and signers), profile
               (campaign kinds, Trust, epoch keys), origin (where a post was written),
               spool (a seat's pending headers), telemetry, _files (0600/0700)
    mcp/       server (the mailbox_* tools over stdio), http (Streamable HTTP, SSE,
               OpenAPI), oauth (sign-in as a Persona), watcher (the server's live
               subscriptions, which keep the spool current)
    console/   server (the local Web Console) and the page it serves (web/)
    cli/       commands (`nostr-mailbox …` / `crosswire …`), selfhost (`relay init` and
               the Compose stack it writes, stack/)
    testing/   loopback: an in-process relay and blob server for offline witnesses
    errors     NostrError, the root of every error raised on purpose
    output     peer-controlled text made safe to show; signed bytes stay intact
    switches   policy switches read from the environment, 0 or 1 and nothing else
    _serve     the accept loop of the small in-process servers (signer socket, loopback)

Each public name below loads its module on first use: `import nostr_mailbox` costs
nothing, and `crosswire spool`, which a harness hook runs after every tool call, loads
only what it reads. The flat module names of the 0.1 layout (`nostr_mailbox.relay`,
`nostr_mailbox.keyring`, `nostr_mailbox.loopback`, …) import as the very modules they
moved to (`_compat`)."""
from importlib import import_module

from . import _compat

__version__ = "0.1.0"

_compat.install()

_EXPORTS = {
    "errors": ("NostrError",),
    "crypto.event": ("Event", "InvalidEvent", "kind_class", "verify_event"),
    "protocol.acl": ("AclError", "Grant"),
    "protocol.backend": (
        "BUS", "INBOX", "CampaignSession", "ChannelBackend", "IdempotencyConflict", "Message",
        "NostrRelayChannelBackend", "NotAuthorized", "PartialBatch", "Receipt", "SealBroken",
        "StaleRecord", "TopicSealed", "UnknownMessage"),
    "protocol.blossom": ("Blob", "BlossomClient", "BlossomError", "DigestMismatch"),
    "protocol.bridge": ("BridgeError", "adopt_directive", "deliver_handoff"),
    "protocol.giftwrap": ("GiftWrapError", "Rumor"),
    "protocol.groups": ("Topic", "TopicError"),
    "protocol.keyring": ("KeyRing", "KeyRingError"),
    "protocol.mailbox": ("Dropbox", "MailError"),
    "protocol.pairwise": ("EnvelopeError",),
    "protocol.relay": (
        "HistoryTruncated", "RelayAdmin", "RelayAdminError", "RelayClient", "RelayError",
        "RelayInfo", "RelayProtocolError", "RelayRejected", "RelayTimeout", "fetch_info"),
    "storage.identity": (
        "CommandSigner", "Identity", "IdentityError", "LocalSigner", "Signer", "SignerError",
        "SignerServer", "SocketSigner", "create_identity", "load_identity"),
    "storage.profile": (
        "MAX_EVENT_BYTES", "Checkpoint", "Claim", "Condition", "Decision", "Directive",
        "DirectiveLedger", "DirectiveRejected", "EpochKeys", "EventTooLarge", "Handoff",
        "Heartbeat", "Kind", "ProfileError", "Route", "Trust", "canonical_relay_url",
        "resolve_directives", "verify_directive"),
    "testing.loopback": ("LoopbackBlossom", "LoopbackRelay"),
}
_HOME = {name: module for module, names in _EXPORTS.items() for name in names}
__all__ = sorted(_HOME)


def __getattr__(name: str):
    if name in _HOME:
        value = getattr(import_module(f".{_HOME[name]}", __name__), name)
    elif name in _compat.MOVED:
        value = import_module(f".{name}", __name__)
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *_HOME, *_compat.MOVED})
