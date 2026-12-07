"""What a seat keeps on its own disk, and how.

    _files     0600 files and 0700 directories, written whole or not at all
    vault      custody of a home's keys: the OS holds one key, the files what it seals
    identity   key files, local / command / socket signers, NIP-44 ECDH
    profile    campaign kinds, Trust, epoch keys, handoffs, claims, decisions,
               conditions, routes, verified directives
    origin     where a post was written from: machine, harness, session, workspace
    spool      a seat's relevant headers in a local file, read back with no relay
    watcher    the MCP server's background watch that keeps the spool current
    telemetry  the local MCP usage log (no arguments, bodies or secrets)
"""
