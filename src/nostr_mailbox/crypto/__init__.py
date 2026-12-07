"""The primitives every signed or sealed byte rests on, standard library only.

    secp256k1  BIP-340 Schnorr sign / verify (libsecp256k1 through coincurve when present)
    nip44      NIP-44 v2: campaign and pairwise (ECDH) conversation keys, the cipher
    bech32     npub1… / nsec1… (NIP-19)
    event      the NIP-01 event, its id, signing and verify_event
    giftwrap   NIP-59 rumor, seal (13) and gift wrap (1059)
"""
