"""Talking to a relay, and the mailbox built on what it carries.

    transport  outbound TCP policy shared by the relay WebSocket and HTTP clients
    ws         RFC 6455 WebSocket
    relay      RelayClient (NIP-42 AUTH, NIP-43 invite claims, kind-28935 invite
               minting), NIP-11, RelayAdmin (ncli)
    groups     NIP-29 topics: create, admit, remove, invite codes, join requests
    keyring    the Topic Epoch Key Ring: delivery, sync, the keeper
    giftwrap   NIP-59 rumor, seal (13) and gift wrap (1059), which deliver epoch keys
    pairwise   agent-mailbox envelopes (4410/4411), seals (4412), seat certs (34410)
    acl        mailbox grants, revokes, one-time invites and BIP-340 claim proofs
    mailbox    personal dropboxes: quarantine, the human gate, 0600 file staging
    backend    CampaignSession, NostrRelayChannelBackend (the ChannelBackend protocol)
    blossom    content-addressed blobs with digest verification
    bridge     where a signed event leaves the relay as a file a harness reads: a
               four-field handoff file and an adopted entry in an OPERATOR.md
"""
