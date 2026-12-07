"""The MCP server: the nine mailbox_* tools.

    server     the tools and their JSON-RPC over stdio (`nostr-mailbox mcp`)
    http       Streamable HTTP, HTTP+SSE and OpenAPI (`nostr-mailbox mcp --http`)
    oauth      OAuth sign-in as one Persona, for a client given the plain /mcp
    watcher    the server's background watch that keeps the spool current

`nostr_mailbox.mcp` stands for `server` (see `nostr_mailbox._compat.stand_for`):
`mcp.call_tool`, `mcp.Client` and a patch of any other name reach that module.
"""
from .._compat import stand_for

stand_for(__name__, "server")
del stand_for
