"""`nostr-mailbox ui`: the Visual Web Console, served from this workstation.

A standard-library HTTP server on loopback serves `web/index.html` at `/` and a small
JSON API backed by this machine's own files: the campaign's `nostr.toml`, the admin
reach `setup` saved for that campaign (`cli.admin_file`) and the 0600 identity key. The
page talks to the relay itself (a browser WebSocket, NIP-42) and asks this server to
sign, so the key never enters the browser. The same `index.html` also runs on its own,
served from the relay's origin, with a key held in the tab or in a NIP-07 extension.

Who may call it. The server binds loopback only and refuses any other address. Loopback
is not a boundary by itself: every process and container on this machine reaches it, and
any of them can write whatever `Host` it likes. So the page it serves at `/` carries no
credential at all, and the API answers a signed-in browser session only. A session is
made once per browser, from a one-time sign-in link the console prints when it starts
(`<console>/#boot=<code>`; the code rides in the fragment, which no browser sends to a
server and no access log holds). The page spends the code at `POST /api/session`, which
answers with two things, and every `/api/` request must carry both: a session cookie
(`HttpOnly; SameSite=Strict; Path=/`, named for this console's port, since a browser
keeps one cookie jar for every port of a host) and that session's bridge token
(`X-NM-Token`), which the page keeps in this origin's own storage. Neither opens
anything alone. The cookie alone is what another server on this host is sent when this
browser visits it, and what a request forged from another page would ride: without the
token it is refused. The token alone is what a script could read: without the cookie it
is refused. A code is spent by its first use; sessions live in this process's memory and
end with it, so a restart signs every browser out and prints a new link. Every request
must also name this server in its `Host` header, which a DNS-rebinding page cannot (it
names its own). A write must also send JSON, and when it carries an `Origin`, that
origin must be this one. Nothing here answers CORS.

What it signs. `/api/sign` applies `identity.SignerServer`'s own policy: the kinds the
console uses plus those of the role this key holds in the campaign (`cli.ROLE_KINDS`), a
NIP-42 proof for the pinned relay only, and a blob authorization for the campaign's blob
server only. `/api/nip44` is the NIP-07 `nip44.encrypt/decrypt` pair, for key rings
and mailbox envelopes; it needs a key held in the identity file (`local` signer).

Personas. Every identity file under `<home>/identities/` is a persona; `/api/state`
lists them. A tab names the persona it shows in `X-NM-Persona` on every request, and the
request runs as that persona start to finish, whatever another tab switched to
meanwhile. A request that names none runs as the console's default persona: the one it
was started as (`--identity`, else `default`), which is what a freshly opened tab starts
from. `/api/persona` switches the tab that asks (or creates a persona, 0600) and nothing
else: other open tabs, new tabs and MCP calls that name no persona keep the default, so
one tab's switch never decides who the next tab signs as.

Blobs. Outside a topic a blob is stored as it is, as the CLI does for the root campaign:
`POST /api/blob` uploads the body, `GET /api/blob/<sha256>` returns the blob as stored.
Inside a topic, `POST /api/topics/<topic>/blob` seals the body under the topic's current
epoch and `GET /api/topics/<topic>/blob/<sha256>` opens a blob under every epoch this key
holds, newest first, as `blob put` and `blob get` do (`X-NM-Epoch` names the epoch that
opened it). The digest of what the blob server returned is checked before anything is
opened; a topic blob that no held epoch opens is refused (`Unopened`), and
`GET /api/blob/<sha256>` is the explicit way to fetch it as stored (the CLI's --plain).

Invite links. The page is also served at `/join` and `/join/`, so a link such as
`http://127.0.0.1:7890/join/#nm1_…&topic=retry&role=read-only&ticket=…` opens the
console with the invite filled in. The token stays in the fragment, which a browser
never sends to a server; redeeming it takes one click on the page, in a browser that is
signed in to this console (one that is not is told so, and keeps the link for after).

Topics. A shared topic is a NIP-29 group whose records are ordinary campaign records
tagged `["epoch", n]` and encrypted under `nip44.campaign_conversation_key(K_n,
campaign)`, so `Trust(group=topic, campaign_key=K_n)` reads epoch n with the unchanged
CLI. The keys travel as NIP-59 key rings (rumor 8892 → seal 13 → gift wrap 1059) signed
by the granter's member key: a private relay refuses events whose author is not the key
that authenticated, so there is no ephemeral wrapper key. `TopicDesk` below is the
Python half of that protocol; the page carries the other half, and the witnesses in
tests/test_web_ui.py hold the two to the same wire.

Roles. The admin's 9000 names each member's role in its NIP-29 role slot:
`read-write` (written `member`, as every 9000 before roles was), `read-only` or
`write-only`. A read-only member is given the key ring, and every console reader holds
the messages it writes at the human gate, as it holds a revoked key's late writes. A
write-only member is never given a key ring: it writes sealed mail (kind 4410) into the
admin's `topic:<topic>` dropbox part, under a `topic_scoped`, `human_gated` grant. The relay
does not enforce roles, and neither does the CLI's reader; the console's readers do.

Invite tickets. `/api/topics/<group>/invite` mints a relay invite and a ticket, and
records only the ticket's sha256 with the role and history it was minted for, in
`<home>/invites/<group>.json` (0600). The token of a topic invite declares the topic
(its group and keyring) and never the campaign's own `campaign_key`: whoever is invited
into one topic is not handed the key to everything else. The newcomer's join request
(9021) presents the ticket, and the admin's `/api/topic/grant` with that ticket applies
those recorded terms to that one key, once.

Pair Coding Agent. `/api/topic/export` gives a coding agent on this workstation a topic
the way the CLI holds one: its declaration under `<home>/topics/` and this persona's own
keyring, every epoch under its own number. `/api/state` names the command prefix
(`--home`, `--persona` when they are not the defaults) that makes the CLI act as this
console does.

MCP. The routes of `nostr-mailbox mcp --http` (`mcp_http`) are served here too: `/mcp`
(Streamable HTTP), `/sse` and `/messages` (HTTP+SSE), `/openapi.json` and
`/tools/<tool>`, so while the console runs, `<console>/mcp` is an MCP server. They keep
this console's Host rule and ask for the home's bearer (`<home>/mcp.token`, made 0600 on
first start), never a browser session's token, and they answer CORS for loopback origins
only. A call runs as the persona its request names in `X-NM-Persona`, else as the
console's default persona, like every request here. `/api/state` says where they are. A
client given `<console>/mcp` alone signs in by OAuth (`mcp_oauth`), and the token it
gets acts as the persona picked on the consent card alone. That card asks whoever
answers it to prove they run this home, with the bearer in `<home>/mcp.token`, once per
browser, exactly as `mcp --http` asks: reaching this console's Host proves nothing (any
local process can), so the console does not vouch for its caller. `/api/pair` gives Pair
Coding Agent the one URL to paste (`/mcp/s/<bearer>`) and its OpenAPI document. That URL
is this home's bearer, so the route is off unless the console was started with
`--allow-pair` (or CROSSWIRE_UI_ALLOW_PAIR=1), and then answers a signed-in session only.

Declarations. Every declaration this console reads (the campaign's `nostr.toml` or the
`--trust` it was started with, each topic's file, a room's) is read through
`cli._load_declaration`, the CLI's own loader: the policy of the home's `nostr.toml`
binds every file read beside it. A `--trust` file that leaves out `vpn_only` or
`require_encryption`, or names another relay under a VPN-only home, cannot make this
console less strict than the CLI in the same home: the flags are carried over, and the
other relay is refused.

Native rooms. A home whose declaration (or environment) puts corporate policy in force,
`vpn_only` or `require_encryption`, or that pins its relay's key, is one the browser
cannot honour: it has no VPN-only dialler, no relay pin and no keyring revocation. Such
a home's rooms are served here, by the same Python the CLI and the MCP server run, and
the page never dials the relay. `/api/rooms` lists the channels this persona can name
(`mailbox_list`'s rows: the org buses and `<home>/topics/*.toml`), with the epoch numbers it
holds and never a key. A `RoomHub` keeps one lane per readable room, a CLI session
(`cli._session`, so every transport, pin and encryption check is the CLI's) following the
journal live and dialled again on the v0.4 backoff. `/api/rooms/stream` is Server-Sent
Events over a plain `fetch` (so it carries the session's cookie and `X-NM-Token` like
every call, and a stream dialled again after a drop is checked afresh): a snapshot of
each room, then what lands. A console that stops ends every stream and shuts every
connection a browser kept alive (`ConsoleServer.stop`), so a tab notices at once and its
redial reaches the next run. `/api/rooms/<room>/messages` answers the decrypted journal
and narrows it (`q`, `kind`, `urgency`, `harness`, `limit`, `before`);
`/api/rooms/<room>/post` and `/ack` write as the CLI writes. While policy is in force the
page is served with `connect-src 'self'`, `/api/sign` and `/api/nip44` are refused,
`/api/state` carries no `campaign_key`, and the console acts as its default persona
alone, as the MCP server does (`mcp.policy_persona`). Each room's row also says where
its key is kept (`key_source`): a topic's in this persona's keyring, a bus's in its
declaration.

The inspector. Three reads fill the page's drawer, each asked for when its tab opens and
none of them a write. `/api/rooms/<room>/board` is the room's campaign records in one
CLI session: the Route Board, conditions and the claims against them with every ruling,
handoff packets, the operator's directives and the newest checkpoint of each seat, each
row saying whose word it is (`authority`). `/api/rooms/<room>/members` is who is in the
room and as what: a topic's roster as its admins signed it, its waiting join requests,
and the CLI commands that invite, approve and revoke (admission stays in the CLI, which
holds the keyring: the page is handed a command to copy, never a token). `/api/vault` is
how this home keeps its keys (`vault.status`): its custody and how many key files are
sealed, in counts and names, never a path, a home-key ref or anything a key file holds."""
from __future__ import annotations

import argparse
import base64
import contextlib
import copy
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import socket
import stat
import sys
import threading
import time
import traceback
import webbrowser
from dataclasses import dataclass, field, replace
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from .. import __version__
from ..cli import commands as cli
from ..cli.output import PEER
from ..crypto import bech32, nip44
from ..crypto.event import (
    DEFAULT_WAIT_S,
    Event,
    InvalidEvent,
    NostrError,
    dumps,
    event_id,
    now,
    order,
    supersedes,
)
from ..crypto.event import verify_event as _verify_event
from ..mcp import server as mcp
from ..mcp.http import (
    MCP,
    OPENAPI,
    TOKEN_FILE,
    McpHttp,
    capability_url,
    is_loopback,
    load_token,
    redact,
)
from ..mcp.oauth import OAUTH_FILE, WELL_KNOWN_SERVER, _cookies
from ..protocol import transport
from ..protocol.backend import (
    BUS,
    DISPOSITIONS,
    INBOX,
    CampaignSession,
    Message,
    NostrRelayChannelBackend,
    NotAuthorized,
    iso,
    normalize_meta,
)
from ..protocol.blossom import MAX_BLOB_BYTES, BlossomError
from ..protocol.groups import ROLE_TAG, ROLES, role_of
from ..protocol.keyring import KeyRing
from ..protocol.mailbox import Dropbox
from ..protocol.relay import (
    INVITE_CLAIM_KIND,
    INVITE_TTL,
    NCLI_CONFIG,
    RelayAdmin,
    RelayError,
    fetch_info,
)
from ..storage import spool, vault
from ..storage._files import write_private
from ..storage.identity import (
    AUTH_KIND,
    BLOSSOM_AUTH_KIND,
    DEFAULT_HOME,
    DEFAULT_NAME,
    MAX_REQUEST_BYTES,
    Identity,
    IdentityError,
    SignerServer,
    create_identity,
    home,
    load_identity,
)
from ..storage.profile import Checkpoint, EpochKeys, Kind, ProfileError, Trust, slug
from ..storage.vault import VaultError

DEFAULT_PORT = 7890
DEFAULT_HOST = "127.0.0.1"
PAGE = Path(__file__).with_name("web") / "index.html"
# The one line of the page this console rewrites. As the file holds it (empty), the page
# runs on its own, served from a relay's origin. As this console serves it, it says only
# that a workstation console is behind it: a mark, never a credential. The same bytes go
# to whoever asks, signed in or not.
CONSOLE_SLOT = '<meta name="nm-console" content="">'
CONSOLE_MARK = '<meta name="nm-console" content="session">'
TOKEN_HEADER = "X-NM-Token"             # a browser session's bridge token, on every call
PERSONA_HEADER = "X-NM-Persona"         # the persona the asking tab shows
SESSION_PATH = "/api/session"           # where a one-time sign-in code is spent
SESSION_COOKIE = "nm_console"           # the session cookie, with this console's port
BOOT_FRAGMENT = "boot"                  # `<console>/#boot=<code>`: the sign-in link
ALLOW_PAIR_ENV = "CROSSWIRE_UI_ALLOW_PAIR"

# The wire of shared topics and mailboxes, beside the campaign kinds of profile.Kind.
NIP59_SEAL, GIFT_WRAP = 13, 1059
KEYRING_KIND = 8892
PUT_USER, REMOVE_USER, DELETE_EVENT, CREATE_GROUP, JOIN_REQUEST = 9000, 9001, 9005, 9007, 9021
MAIL_KINDS = frozenset({4410, 4411, 4412, 4420, 4421})
KEYRING_SCHEMA = "cf.keyring/1"
GRANT_MODES = ("full_history", "forward_only")
TOPIC_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")   # a NIP-29 id that is also a slug
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
# What the console signs whatever role the key holds: its profile, the NIP-59 seal and
# wrap of a key ring, the agent-mailbox envelope, and the NIP-29 topic moderation that
# the relay and every reader check against the topic's admins anyway.
CONSOLE_KINDS = frozenset({0, NIP59_SEAL, GIFT_WRAP, PUT_USER, REMOVE_USER, DELETE_EVENT,
                           CREATE_GROUP, JOIN_REQUEST, *MAIL_KINDS})
JOIN_PATHS = ("/join", "/join/")
INVITES = "invites"
INVITE_BOOK_SCHEMA = "cf.topic-invites/1"
_TOPIC_INVITE = re.compile(r"^/api/topics/([a-z0-9][a-z0-9_-]{0,63})/invite$")
_TOPIC_BLOB = re.compile(r"^/api/topics/([a-z0-9][a-z0-9_-]{0,63})/blob$")
# A room as `/api/rooms` names it, percent-encoded into one path segment (an org's bus,
# `org/<campaign>/bus`, carries slashes).
_ROOM = re.compile(r"^/api/rooms/([^/]+)/(messages|post|ack|board|members)$")
_ROOM_INSPECTS = ("board", "members")    # the inspector's reads of one room: `RoomHub`'s own


def ticket_digest(ticket: str) -> str:
    return hashlib.sha256(ticket.encode("utf-8")).hexdigest()


_digest = ticket_digest     # how a sign-in code and a session cookie are kept, too


class ConsoleError(NostrError):
    """A request this console will not carry out as asked."""

    status = HTTPStatus.BAD_REQUEST


class NotSetUp(ConsoleError):
    """The workstation has no identity or no campaign yet."""

    status = HTTPStatus.CONFLICT


class Refused(ConsoleError):
    """A request outside what this console lets a page do."""

    status = HTTPStatus.FORBIDDEN


class NotSignedIn(Refused):
    """A request that carries no browser session of this run: no session cookie, one
    this process never issued (a restart ended it), or not that session's token. The
    page tells it apart by this type and asks for a sign-in link instead of trying
    again."""


class Stopping(ConsoleError):
    """A request that reaches a console while it stops (`ConsoleServer.stop`). The page
    takes a 5xx on its room stream as a drop and dials again on its backoff, which finds
    the console's next run, or nothing."""

    status = HTTPStatus.SERVICE_UNAVAILABLE


STOPPING = ("this console is stopping: dial it again, and a console started again on "
            "this port will ask for a new sign-in link")


class Unopened(ConsoleError):
    """A topic blob that none of the epoch keys this key holds opens: sealed in an epoch
    it was not given, or uploaded in plaintext. The page tells it apart by this type."""


class TopicError(ProfileError):
    """A topic, key ring or gift wrap that is not well formed, or an action on a topic
    this key may not take."""


# =========================================================== NIP-59 key rings
def gift_wrap(session: CampaignSession, secret: bytes, recipient: str, kind: int,
              tags: list, content: str) -> Event:
    """rumor → seal (13) → wrap (1059), both signed by this session's member key."""
    stamp = now(session.clock)
    me = session.pubkey
    rumor = {"id": event_id(me, stamp, kind, tags, content), "pubkey": me,
             "created_at": stamp, "kind": kind, "tags": tags, "content": content}
    conv = nip44.conversation_key(secret, bytes.fromhex(recipient))
    seal = session.relay.sign(NIP59_SEAL, [], nip44.encrypt(dumps(rumor), conv))
    return session.relay.sign(GIFT_WRAP, [["p", recipient]],
                              nip44.encrypt(dumps(seal.to_dict()), conv))


def unwrap(wrap: Event, secret: bytes) -> dict:
    """The rumor inside a gift wrap addressed to `secret`'s key, or `TopicError`."""
    if wrap.kind != GIFT_WRAP:
        raise TopicError(f"kind {wrap.kind} is not a gift wrap")
    try:
        seal = _verify_event(json.loads(nip44.decrypt(
            wrap.content, nip44.conversation_key(secret, bytes.fromhex(wrap.pubkey)))))
        if seal.kind != NIP59_SEAL:
            raise TopicError(f"the wrap holds kind {seal.kind}, not a seal (13)")
        rumor = json.loads(nip44.decrypt(
            seal.content, nip44.conversation_key(secret, bytes.fromhex(seal.pubkey))))
    except (nip44.Nip44Error, InvalidEvent, json.JSONDecodeError) as exc:
        raise TopicError(f"the gift wrap does not open: {exc}") from exc
    if not isinstance(rumor, dict) or set(rumor) != {"id", "pubkey", "created_at", "kind",
                                                     "tags", "content"}:
        raise TopicError("the rumor is not an unsigned event")
    if rumor["pubkey"] != seal.pubkey:
        raise TopicError("the rumor names another author than the key that sealed it")
    try:
        ident = event_id(rumor["pubkey"], rumor["created_at"], rumor["kind"], rumor["tags"],
                         rumor["content"])
    except (InvalidEvent, TypeError) as exc:
        raise TopicError(f"the rumor cannot be hashed: {exc}") from exc
    if ident != rumor["id"]:
        raise TopicError("the rumor id is not the hash of the rumor")
    return rumor


def keyring_content(campaign: str, topic: str, name: str, epochs: dict[int, str],
                    current: int, mode: str) -> str:
    return json.dumps({"schema": KEYRING_SCHEMA, "campaign": campaign, "topic": topic,
                       "name": name, "epochs": {str(n): epochs[n] for n in sorted(epochs)},
                       "current": current, "mode": mode}, separators=(",", ":"))


def parse_keyring(rumor: dict, campaign: str) -> dict:
    if rumor["kind"] != KEYRING_KIND:
        raise TopicError(f"kind {rumor['kind']} is not a key ring ({KEYRING_KIND})")
    try:
        body = json.loads(rumor["content"])
    except json.JSONDecodeError as exc:
        raise TopicError(f"key ring content is not JSON: {exc}") from exc
    if not isinstance(body, dict) or body.get("schema") != KEYRING_SCHEMA:
        raise TopicError(f"a key ring carries schema {KEYRING_SCHEMA}")
    if body.get("campaign") != campaign:
        raise TopicError(f"key ring of campaign {body.get('campaign')!r}, not {campaign!r}")
    topic = body.get("topic")
    if not isinstance(topic, str) or not TOPIC_ID.fullmatch(topic):
        raise TopicError(f"key ring topic {topic!r} is not a topic id")
    if [t[1] for t in rumor["tags"] if t[0] == "h" and len(t) > 1] != [topic]:
        raise TopicError("key ring h tag does not name its topic")
    raw = body.get("epochs")
    epochs: dict[int, str] = {}
    for n, key in (raw.items() if isinstance(raw, dict) else ()):
        if not re.fullmatch(r"[1-9][0-9]*", n) or not isinstance(key, str) \
                or not _SHA256.fullmatch(key):
            raise TopicError(f"key ring epoch {n!r} is malformed")
        epochs[int(n)] = key
    if not epochs:
        raise TopicError("key ring holds no epoch")
    name = body.get("name") if isinstance(body.get("name"), str) else topic
    return {"topic": topic, "name": name, "epochs": epochs, "granter": rumor["pubkey"],
            "created_at": rumor["created_at"], "mode": str(body.get("mode", ""))}


@dataclass(frozen=True)
class TopicState:
    """One topic as this key sees it: its roster from admin-signed NIP-29 events, and
    the epoch keys from the key rings its admins (or this key) sent. `epochs` maps each
    epoch to the first key delivered for it; a second, different key for the same epoch
    is a rotation race and is named in `conflicts`."""
    topic: str
    name: str
    creator: str | None
    admins: frozenset[str]
    members: tuple[str, ...]
    roles: dict[str, str]
    epochs: dict[int, str]
    conflicts: tuple[int, ...]
    requests: tuple[dict, ...]

    @property
    def current(self) -> int | None:
        return max(self.epochs) if self.epochs else None

    def to_dict(self) -> dict:
        """What the page may see. Never a key."""
        npub = _npub
        return {"topic": self.topic, "name": self.name,
                "creator": npub(self.creator) if self.creator else None,
                "admins": sorted(npub(k) for k in self.admins),
                "members": [npub(k) for k in self.members],
                "roles": {npub(k): self.roles[k] for k in self.members},
                "epochs": sorted(self.epochs), "current": self.current,
                "conflicts": list(self.conflicts),
                "requests": [{**r, "npub": npub(r["pubkey"])} for r in self.requests]}


def topic_state(trust: Trust, topic: str, group_events: list[Event], rings: list[dict],
                me: str) -> TopicState:
    """The rules of web/index.html's `topicScope`, in Python."""
    created = order(e for e in group_events
                    if e.kind == CREATE_GROUP and e.values("h")[:1] == [topic])
    creator = created[0].pubkey if created else None
    admins = frozenset(trust.operator_pubkeys | ({creator} if creator else set()))
    member: dict[str, bool] = {creator: True} if creator else {}
    role: dict[str, str] = {creator: "read-write"} if creator else {}
    touched: dict[str, int] = {creator: created[0].created_at} if creator else {}
    for e in order(group_events):
        if (e.kind not in (PUT_USER, REMOVE_USER) or e.values("h")[:1] != [topic]
                or e.pubkey not in admins):
            continue
        for tag in e.tags:
            if len(tag) > 1 and tag[0] == "p" and _SHA256.fullmatch(tag[1]):
                member[tag[1]] = e.kind == PUT_USER
                role[tag[1]] = role_of(tag) if e.kind == PUT_USER else role.get(tag[1],
                                                                                 "read-write")
                touched[tag[1]] = e.created_at
    declined = {ident for e in group_events
                if e.kind == DELETE_EVENT and e.pubkey in admins and e.values("h")[:1] == [topic]
                for ident in e.values("e")}
    requests = tuple(
        {"id": e.id, "pubkey": e.pubkey, "created_at": e.created_at, "reason": e.content,
         "ticket": (e.values("ticket") or [None])[0]}
        for e in order(group_events)
        if e.kind == JOIN_REQUEST and e.values("h")[:1] == [topic] and e.id not in declined
        and not member.get(e.pubkey) and touched.get(e.pubkey, -1) < e.created_at)
    epochs: dict[int, str] = {}
    conflicts: set[int] = set()
    authorities = (trust.operator_pubkeys | trust.invite_pubkeys
                   if trust.require_encryption else admins)
    standing = sorted((r for r in rings if r["topic"] == topic
                       and (r["granter"] in authorities or r["granter"] == me)),
                      key=lambda r: r["created_at"])
    for ring in standing:
        for n, key in ring["epochs"].items():
            if n in epochs and epochs[n] != key:
                conflicts.add(n)
            epochs.setdefault(n, key)
    members = tuple(pk for pk, yes in member.items() if yes)
    return TopicState(topic=topic, name=standing[-1]["name"] if standing else topic,
                      creator=creator, admins=admins, members=members,
                      roles={pk: role[pk] for pk in members}, epochs=epochs,
                      conflicts=tuple(sorted(conflicts)), requests=requests)


class TopicSession(CampaignSession):
    """A `CampaignSession` whose records go to one epoch of one scope: `enter` swaps in
    the scope's trust (its group and that epoch's key) and every record it signs carries
    `["epoch", n]`. The relay connection is the same one throughout."""

    epoch: int | None = None

    def enter(self, trust: Trust, epoch: int | None) -> TopicSession:
        if epoch is not None and trust.campaign_key:
            trust = replace(trust, epoch_keys=EpochKeys(
                trust.campaign, {epoch: trust.campaign_key}, epoch))
        self.trust, self.epoch = trust, epoch
        return self

    def sign_record(self, kind, record_type, payload, *, topic=None, tags=(), created_at=None):
        extra = ([["epoch", str(self.epoch)]]
                 if self.epoch is not None and self.trust.ring is None else [])
        return super().sign_record(kind, record_type, payload, topic=topic,
                                   tags=[*tags, *extra], created_at=created_at)


class TopicDesk:
    """Create, grant and revoke shared topics, and resolve their key rings, for the key
    of one session. `secret` is that key: a key ring is pairwise NIP-44. `dropbox` is
    this key's mailbox, which a write-only grant opens a part of."""

    def __init__(self, session: TopicSession, secret: bytes, dropbox: Dropbox | None = None):
        self.session, self.secret, self.dropbox = session, secret, dropbox
        self._rings: list[dict] | None = None

    @property
    def trust(self) -> Trust:
        return self.session.trust

    @property
    def me(self) -> str:
        return self.session.pubkey

    def rings(self) -> list[dict]:
        """Every key ring addressed to this key, opened. A wrap that does not open is
        recorded in the session's `rejected` with the reason."""
        if self._rings is None:
            out = []
            for wrap in self.session.relay.query_all({"kinds": [GIFT_WRAP], "#p": [self.me]}):
                try:
                    rumor = unwrap(wrap, self.secret)
                    if rumor["kind"] == KEYRING_KIND:
                        out.append(parse_keyring(rumor, self.trust.campaign))
                except TopicError as exc:
                    self.session.rejected.append((wrap.id, f"gift wrap: {exc}"))
            self._rings = out
        return self._rings

    def state(self, topic: str) -> TopicState:
        if not TOPIC_ID.fullmatch(topic):
            raise TopicError(f"topic id {topic!r} must match {TOPIC_ID.pattern}")
        events = self.session.relay.query_all({
            "kinds": [CREATE_GROUP, PUT_USER, REMOVE_USER, DELETE_EVENT, JOIN_REQUEST],
            "#h": [topic]})
        return topic_state(self.trust, topic, events, self.rings(), self.me)

    def topics(self) -> list[TopicState]:
        created = self.session.relay.query_all({"kinds": [CREATE_GROUP],
                                                "authors": [self.me]})
        names = {r["topic"] for r in self.rings()} | {
            t for e in created for t in e.values("h")[:1] if TOPIC_ID.fullmatch(t)}
        return [self.state(name) for name in sorted(names)]

    def scope_trust(self, state: TopicState, epoch: int | None = None) -> tuple[Trust, int]:
        """The trust that reads and writes one epoch of `state` (the current one unless
        named): the campaign's, with the topic as its group and that epoch's key."""
        n = state.current if epoch is None else epoch
        if n is None or n not in state.epochs:
            held = sorted(state.epochs) or "none"
            raise TopicError(f"this key holds no key for epoch {n} of topic {state.topic!r} "
                             f"(held: {held})")
        return replace(self.trust, group=state.topic, campaign_key=state.epochs[n]), n

    def _ring(self, recipient: str, state_topic: str, name: str, epochs: dict[int, str],
              current: int, mode: str) -> str:
        wrap = gift_wrap(self.session, self.secret, recipient, KEYRING_KIND,
                         [["h", state_topic], ["t", self.trust.campaign]],
                         keyring_content(self.trust.campaign, state_topic, name, epochs,
                                         current, mode))
        self.session.relay.publish(wrap)
        self._rings = None
        return wrap.id

    def _publish(self, kind: int, tags: list) -> Event:
        event = self.session.relay.sign(kind, tags, "")
        self.session.relay.publish(event)
        return event

    def create(self, topic: str, name: str | None = None) -> dict:
        if not TOPIC_ID.fullmatch(topic):
            raise TopicError(f"topic id {topic!r} must match {TOPIC_ID.pattern}")
        taken = self.session.relay.query_all({"kinds": [CREATE_GROUP], "#h": [topic]})
        if taken:
            raise TopicError(f"topic {topic!r} already exists (created by "
                             f"{_npub(order(taken)[0].pubkey)})")
        created = self._publish(CREATE_GROUP, [["h", topic], ["private"], ["restricted"],
                                               ["closed"]])
        wrap = self._ring(self.me, topic, name or topic, {1: os.urandom(32).hex()}, 1,
                          "create")
        return {"topic": topic, "created": created.id, "epoch": 1, "keyring": wrap}

    def _admin(self, state: TopicState) -> None:
        if self.me not in state.admins:
            raise NotAuthorized(f"only an admin of topic {state.topic!r} grants or revokes; "
                                "nothing was sent")

    def grant(self, topic: str, member: str, mode: str, role: str = "read-write") -> dict:
        """full_history: every epoch held goes to the newcomer. forward_only: the topic
        rotates to epoch k+1 for every member, and the newcomer gets that epoch alone.
        A read-only member gets the same key ring; a write-only one gets none, and a
        grant into this key's `topic:<topic>` dropbox part instead (`mode` does not
        apply)."""
        if role not in ROLES:
            raise TopicError(f"role {role!r} must be one of {ROLES}")
        if role != "write-only" and mode not in GRANT_MODES:
            raise TopicError(f"grant mode {mode!r} must be one of {GRANT_MODES}")
        if role == "write-only" and self.dropbox is None:
            raise TopicError("a write-only grant opens a part of this key's dropbox, and this "
                             "desk was given none; nothing was sent")
        state = self.state(topic)
        self._admin(state)
        member = bech32.pubkey_hex(member)
        put = self._publish(PUT_USER, [["h", topic], ["p", member, ROLE_TAG[role]]])
        out: dict = {"put_user": put.id, "role": role}
        if role == "write-only":
            part = f"topic:{topic}"
            mail = self.dropbox.grant(member, scope="topic_scoped", parts=[part],
                                      trust="human_gated", read_replies=True)
            out.update(mode=None, mailbox={"owner": _npub(self.me), "part": part,
                                           "scope": mail.scope, "trust": mail.trust})
            if member in state.members and state.roles.get(member) != "write-only":
                out.update(self._rotate(state, remove=member))   # it held keys until now
            return out
        if mode == "full_history":
            wrap = self._ring(member, topic, state.name, state.epochs, state.current,
                              "full_history")
            return {**out, "mode": mode, "epochs": sorted(state.epochs), "wraps": [wrap]}
        return {**out, "mode": mode, **self._rotate(state, add=member)}

    def revoke(self, topic: str, member: str) -> dict:
        state = self.state(topic)
        self._admin(state)
        member = bech32.pubkey_hex(member)
        if member == state.creator:
            raise TopicError("the creator of a topic is its admin and is not removed from it")
        removed = self._publish(REMOVE_USER, [["h", topic], ["p", member]])
        return {"remove_user": removed.id, **self._rotate(state, remove=member)}

    def _rotate(self, state: TopicState, *, add: str | None = None,
                remove: str | None = None) -> dict:
        n = (state.current or 0) + 1
        fresh = os.urandom(32).hex()
        readers = {pk for pk in state.members if state.roles.get(pk) != "write-only"}
        members = (readers | {self.me} | ({add} if add else set())) - {remove}
        wraps = []
        for pk in sorted(members):
            ring = {**state.epochs, n: fresh} if pk == self.me else {n: fresh}
            wraps.append(self._ring(pk, state.topic, state.name, ring, n,
                                    "forward_only" if pk == add else "rotate"))
        return {"epoch": n, "recipients": [_npub(pk) for pk in sorted(members)],
                "wraps": wraps}


def _npub(pubkey: str) -> str:
    return bech32.encode(bech32.NPUB, bytes.fromhex(pubkey))


_INVITE_NOTE = ("a bearer invite: whoever holds the token joins once. Both links keep it in "
                "the URL fragment, which a browser never sends to a server. join_url opens "
                "the newcomer's own `nostr-mailbox ui` at its default address; web_link "
                "opens the page only where the relay's origin serves it")


def _join_url(token: str, *, topic: str | None = None, role: str | None = None,
              ticket: str | None = None) -> str:
    """The 1-click link: `nostr-mailbox ui`'s own `/join/` page with the token, and the
    topic, role and ticket beside it, in the fragment."""
    extra = "".join(f"&{name}={value}" for name, value in
                    (("topic", topic), ("role", role), ("ticket", ticket)) if value)
    return f"http://{DEFAULT_HOST}:{DEFAULT_PORT}/join/#{token}{extra}"


def _invite_token(trust: Trust, invite: dict, member: str | None, topic: str | None,
                  signer) -> str:
    """The nm1_ token of a relay invite. One that names a topic declares that topic (its
    group and keyring, as `cli._as_topic`) and so carries no `campaign_key`: the
    campaign's own key is for those invited into the campaign, not into one topic. It
    carries the invite's expiry, which a joiner enforces."""
    declared = cli._as_topic(trust, topic) if topic else trust
    return cli._encode_invite_token(declared, invite["code"], member=member, signer=signer,
                                    expires_at=cli._invite_expiry(invite))


def _one_liner(token: str) -> str:
    return f"uvx --from git+https://github.com/awowIO/crosswire nostr-mailbox join {token}"


# ================================================================ the console
# What the page may connect to: in a browser-dialled home, this console and any relay or
# blob server; in a native home (corporate policy, a pinned relay key), this console alone,
# so the browser itself refuses a WebSocket to the relay whatever a script asks.
CONNECT_BROWSER = "'self' ws: wss: https:"
CONNECT_NATIVE = "'self'"


def _page_csp(page: str, connect: str = CONNECT_BROWSER) -> str:
    """The page's Content-Security-Policy: its own inline scripts by hash and nothing
    else, so markup that ever slipped into the DOM could not run, and `connect` as the
    places it may connect to."""
    hashes = [base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
              for body in re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", page, re.S)]
    if not hashes:
        raise ConsoleError(f"{PAGE} holds no script; the console page is incomplete")
    scripts = " ".join(f"'sha256-{h}'" for h in hashes)
    return ("default-src 'none'; " f"script-src {scripts}; style-src 'unsafe-inline'; "
            f"img-src 'self' data: blob:; connect-src {connect}; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Console:
    """What every request needs: where this workstation keeps its files, which persona
    it signs as by default, and how long to wait for a relay. Files are read per
    request, so `setup` or `join` run elsewhere is picked up without a restart. A
    request works on `pinned()`, a copy that keeps the persona its tab named (or the
    default one) to the end."""

    def __init__(self, *, base: str | Path | None = None, identity: str = DEFAULT_NAME,
                 trust_path: str | Path | None = None, timeout_s: float = DEFAULT_WAIT_S,
                 quiet: bool = False, allow_pair: bool = False):
        self.home = home(base)
        self.identity_name, self.timeout_s, self.quiet = identity, timeout_s, quiet
        self.trust_path = Path(trust_path) if trust_path else self.home / "nostr.toml"
        self.allow_pair = allow_pair            # whether /api/pair hands out the bearer URL
        raw = PAGE.read_text(encoding="utf-8")
        if raw.count(CONSOLE_SLOT) != 1:
            raise ConsoleError(f"{PAGE} must hold exactly one {CONSOLE_SLOT!r}")
        self.page = raw.replace(CONSOLE_SLOT, CONSOLE_MARK)
        self.csp = _page_csp(self.page)
        self.native_csp = _page_csp(self.page, CONNECT_NATIVE)
        self.root = self                        # the console every pinned copy came from
        self._book_lock = threading.Lock()
        self._hubs: dict[str, RoomHub] = {}     # persona -> its native rooms, made on use
        self._hubs_lock = threading.Lock()
        self._closed = False                    # `close` ran: no hub is made again
        # Browser sessions, in this process's memory alone: the digest of each sign-in
        # code not yet spent, and of each session cookie with that session's bridge token.
        self._auth_lock = threading.Lock()
        self._codes: set[str] = set()
        self._sessions: dict[str, str] = {}

    # ---- browser sessions
    def sign_in_code(self) -> str:
        """A fresh one-time sign-in code, for whoever runs this process to hand to one
        browser (`ConsoleServer.sign_in_url` puts it in a link). Only its digest is
        kept. Nothing reachable over HTTP mints one: a second browser, or a browser
        whose session ended, is signed in with a code from a new run."""
        code = secrets.token_urlsafe(32)
        with self.root._auth_lock:
            self.root._codes.add(_digest(code))
        return code

    def sign_in(self, code) -> tuple[str, str]:
        """Spend a one-time code: the session cookie's value and the bridge token of a
        new browser session. A code this run did not mint, or one already spent, is
        refused, and nothing is made."""
        if not isinstance(code, str) or not code:
            raise ConsoleError("a sign-in needs the one-time code from this console's "
                               "sign-in link")
        spent = _digest(code)
        with self.root._auth_lock:
            if spent not in self.root._codes:
                raise NotSignedIn(
                    "this sign-in link is not one this run of the console printed, or it "
                    "was already used: a link signs in one browser, once. Start "
                    "`crosswire ui` again for a new one (that also signs out every "
                    "browser of this run)")
            self.root._codes.discard(spent)
            cookie, token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            self.root._sessions[_digest(cookie)] = token
        return cookie, token

    def session_token(self, cookie: str | None) -> str | None:
        """The bridge token of the session `cookie` names; None when this run issued no
        such session."""
        if not cookie:
            return None
        with self.root._auth_lock:
            return self.root._sessions.get(_digest(cookie))

    def pinned(self, persona: str | None = None) -> Console:
        """This console as one request sees it, for the whole request: as `persona` (the
        one its tab shows) when named, else as the console's default persona. A name that
        is not an identity name is refused; one with no usable identity fails as a
        missing identity does. While corporate policy is in force the console acts as
        its default persona alone (`policy`), and a request naming another is refused."""
        mine = copy.copy(self.root)
        if persona is not None:
            name = slug(persona, PERSONA_HEADER)
            locked = self.root.policy()["persona"]
            if locked is not None and name != locked:
                raise Refused(f"corporate policy (vpn_only / require_encryption) locks this "
                              f"console to persona {locked!r}, as it locks the MCP server; "
                              f"this request names {name!r}. Nothing was read or signed")
            mine.identity_name = name
        return mine

    # ---- corporate policy
    def policy(self) -> dict:
        """What this home pins: the declaration this console serves and the home's own
        `nostr.toml`, each as the CLI reads it (`declared`), and the environment. The
        home's file counts even when the console was started on another `--trust`, and
        even while that other file does not exist yet, so no choice of `--trust` takes
        policy out of force; `mcp.policy_persona` answers the same for the MCP server.
        `persona` is the one persona the console acts as while vpn_only or
        require_encryption is in force (None: no policy). `native`: the browser may not
        dial this relay, because policy is in force or the declaration pins the relay's
        key (which the page cannot check); its rooms are served by `/api/rooms` alone."""
        trust = self.trust()
        own = trust if self.trust_arg is None else self._home_declaration()
        binding = [t for t in (trust, own) if t is not None]
        vpn = transport.enabled("CROSSWIRE_VPN_ONLY", any(t.vpn_only for t in binding))
        sealed = transport.enabled("CROSSWIRE_REQUIRE_ENCRYPTION",
                                   any(t.require_encryption for t in binding))
        locked = self.root.identity_name if vpn or sealed else None
        pinned_key = bool(trust and trust.relay_pubkey)
        return {"persona": locked, "native": locked is not None or pinned_key,
                "vpn_only": vpn, "require_encryption": sealed, "relay_pubkey": pinned_key}

    def _browser_dials(self, what: str) -> None:
        """Refuse `what`, a service only a page that dials the relay itself uses, in a
        native home: there the browser holds no key, opens no payload and signs nothing
        for a relay it may not reach."""
        if self.policy()["native"]:
            raise Refused(f"{what} is refused: {self.trust_path} pins this home to a policy "
                          "the browser cannot enforce (vpn_only, require_encryption or a "
                          "relay key), so the page never dials the relay and holds no key. "
                          "Its rooms are served by this console at /api/rooms")

    def hub(self) -> RoomHub:
        """This persona's native rooms (`RoomHub`), made and started on first use and
        kept while the console runs, so a reload finds them already read. Once the console
        is closed there are none: a request that comes after `close` (a tab's redial while
        its server stops) is refused, and starts no lane that nothing would stop."""
        root = self.root
        with root._hubs_lock:
            if root._closed:
                raise Stopping(STOPPING)
            hub = root._hubs.get(self.identity_name)
            if hub is None or hub.stopped:
                hub = root._hubs[self.identity_name] = RoomHub(self)
        return hub

    def close(self) -> None:
        """Stop every room lane and end every room stream, for good: no hub is made
        again (`hub`)."""
        with self.root._hubs_lock:
            self.root._closed = True
            hubs = list(self.root._hubs.values())
            self.root._hubs.clear()
        for hub in hubs:
            hub.stop()

    # ---- files
    def identity(self) -> Identity | None:
        """The identity, None when it was never created; a file that exists but is
        unusable (wrong mode, malformed) raises."""
        if not (self.home / "identities" / f"{self.identity_name}.json").exists():
            return None
        return load_identity(self.identity_name, base=self.home)

    def need_identity(self) -> Identity:
        ident = self.identity()
        if ident is None:
            raise NotSetUp(f"no identity {self.identity_name!r} under {self.home}: run "
                           "`nostr-mailbox setup` or join with an nm1_ token first")
        return ident

    @property
    def trust_arg(self) -> str | None:
        """The `--trust` this console was started with, as a CLI flag's value: None when
        it serves the home's own nostr.toml."""
        return None if self.trust_path == self.home / "nostr.toml" else str(self.trust_path)

    def _cli_args(self) -> argparse.Namespace:
        """This console as the CLI's own loaders read a command line: its home and its
        `--trust`."""
        return argparse.Namespace(home=str(self.home), trust=self.trust_arg)

    def declared(self, path: str | Path) -> Trust:
        """One declaration of this home, as the CLI reads it (`cli._load_declaration`):
        the policy of the home's nostr.toml, and of this console's `--trust`, binds
        every file read beside them. vpn_only and require_encryption are carried over;
        under a VPN-only root, a file naming another campaign or relay is refused and
        the root's relay, blob origin and cleartext allowance replace its own; a pinned
        relay key and a sealed campaign's rosters are the root's. Every declaration this
        console reads comes through here, so no file it is pointed at reads weaker than
        the CLI would read it in the same home."""
        return cli._load_declaration(self._cli_args(), Path(path))

    def trust(self) -> Trust | None:
        """The declaration this console serves (`declared`), None when the file is not
        there yet."""
        return self.declared(self.trust_path) if self.trust_path.is_file() else None

    def _home_declaration(self) -> Trust | None:
        """The home's own nostr.toml, whose policy binds this console whatever `--trust`
        it serves: read as the CLI reads it when no `--trust` is given, so it states its
        own policy and this console's `--trust` is not laid over it (a VPN-only
        `--trust` beside a home on another relay is a setup the CLI serves). None when
        the home has none."""
        path = self.home / "nostr.toml"
        if not path.is_file():
            return None
        return cli._load_declaration(argparse.Namespace(home=str(self.home), trust=None), path)

    def need_trust(self) -> Trust:
        trust = self.trust()
        if trust is None:
            raise NotSetUp(f"no campaign at {self.trust_path}: run `nostr-mailbox setup` "
                           "or join with an nm1_ token first")
        return trust

    def secret(self) -> bytes:
        """The raw key, for NIP-44 pairwise work. Only a `local` identity holds one."""
        ident = self.need_identity()
        if ident.signer_spec["type"] != "local":
            raise Refused(f"identity {ident.name!r} signs out of process "
                          f"({ident.signer_spec['type']}); pairwise NIP-44 needs the key, "
                          "so key rings and mailbox envelopes cannot be opened here")
        secret = bech32.decode(bech32.NSEC, ident.signer_spec["nsec"])
        ident.signer(timeout_s=self.timeout_s)        # proves the secret is this pubkey's
        return secret

    def role(self, trust: Trust, pubkey: str) -> str:
        if pubkey in trust.operator_pubkeys:
            return "operator"
        if pubkey in trust.reviewer_pubkeys:
            return "reviewer"
        if pubkey in trust.lead_pubkeys:
            return "lead"
        return "seat"

    @property
    def admin_path(self) -> Path:
        """Where the admin reach of this console's campaign is kept: `cli.admin_file`,
        so a second org's `setup` in this home is never mistaken for this one's."""
        trust = self.trust()
        return (self.home / "admin.json" if trust is None
                else cli.admin_file(self.home, trust.campaign))

    def admin(self) -> RelayAdmin:
        """The relay admin `setup` saved for this campaign, read loudly: none saved
        means no invites."""
        saved = cli.load_admin(self.home, self.need_trust().campaign, timeout_s=self.timeout_s,
                               config=NCLI_CONFIG)
        if saved is None:
            raise NotSetUp(f"no {self.admin_path}: run `nostr-mailbox setup --kubectl` (or "
                           "--compose / --exec) once so this workstation can mint invites")
        return saved

    def session(self) -> TopicSession:
        trust, ident = self.need_trust(), self.need_identity()
        return TopicSession(trust, ident.signer(timeout_s=self.timeout_s),
                            timeout_s=self.timeout_s)

    def enter_scope(self, session: TopicSession, group: str | None,
                    epoch: int | None = None) -> TopicDesk | None:
        """Point `session` at the root campaign (no group, or the campaign's own) or at
        one epoch of a shared topic, whose key comes from this key's key rings. A
        workstation invited into one topic declares that topic's keyring and holds no
        campaign key: everything it writes goes to that topic, under its epoch keys."""
        trust = session.trust
        if trust.keyring is None and group in (None, "", trust.group):
            session.enter(trust, 1 if trust.campaign_key else None)
            return None
        desk = TopicDesk(session, self.secret())
        scoped, n = desk.scope_trust(desk.state(group or trust.keyring), epoch)
        session.enter(scoped, n)
        return desk

    # ---- personas
    def personas(self) -> list[dict]:
        """Every identity file under `<home>/identities/`, by name. One that does not load
        is listed with the reason, never left out."""
        folder = self.home / "identities"
        out = []
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else ():
            entry: dict = {"name": path.stem, "active": path.stem == self.identity_name}
            try:
                ident = load_identity(path.stem, base=self.home)
            except (IdentityError, VaultError) as exc:     # e.g. a locked Keychain
                entry["error"] = str(exc)
            else:
                entry.update(npub=ident.npub, pubkey=ident.pubkey,
                             signer=ident.signer_spec["type"])
            out.append(entry)
        return out

    def persona(self, body: dict) -> dict:
        """Switch the persona of the tab that asks: it names the new one from its next
        request on. The console's default persona, which new tabs and requests naming
        none run as, stays the one it was started as. `create: true` makes a fresh 0600
        key under that name first, and never replaces one that exists."""
        name = body.get("name")
        if not isinstance(name, str) or not name:
            raise ConsoleError("persona needs a name")
        name = slug(name, "persona")
        locked = self.policy()["persona"]
        if locked is not None and (name != locked or body.get("create") is True):
            raise Refused(f"corporate policy (vpn_only / require_encryption) locks this "
                          f"console to persona {locked!r}, as it locks the MCP server: it "
                          "neither switches to another persona nor makes one. Nothing was "
                          "written")
        if body.get("create") is True:
            create_identity(name, base=self.home)
        else:
            load_identity(name, base=self.home)       # it exists and it loads, or it says why
        self.identity_name = name
        return self.state()

    def cli_prefix(self, *scope: str) -> str:
        """`nostr-mailbox` with the root flags a coding agent on this workstation needs to
        act as this console does: --home and --persona when they are not the CLI's own
        defaults, then `scope`. Quoted for a shell."""
        flags = []
        if self.home != Path(DEFAULT_HOME).expanduser():
            flags += ["--home", str(self.home)]
        if self.identity_name != DEFAULT_NAME:
            flags += ["--persona", self.identity_name]
        return shlex.join(["nostr-mailbox", *flags, *scope])

    def exports(self) -> tuple[dict[str, list[int]], dict[str, str]]:
        """Which topics a coding agent on this workstation reads as this persona, and at
        which epochs: the persona's own CLI keyrings (`/api/topic/export` fills one, and
        so does a CLI join). Epoch numbers only, never a key. A ring that does not open
        is named with the reason, never left out."""
        held: dict[str, list[int]] = {}
        unreadable: dict[str, str] = {}
        folder = self.home / "topics"
        for path in sorted(folder.glob("*.toml")) if folder.is_dir() else ():
            try:
                trust = self.declared(path)
                ring = (KeyRing.open(self.home, trust, self.identity_name)
                        if trust.keyring else None)
            except (ProfileError, VaultError) as exc:
                unreadable[path.stem] = str(exc)
                continue
            if ring is not None and ring.epochs:
                held[trust.keyring] = sorted(ring.epochs)
        return held, unreadable

    # ---- invite tickets
    def _book_path(self, topic: str) -> Path:
        return self.home / INVITES / f"{topic}.json"

    def _book(self, topic: str) -> dict:
        """The invites minted for one topic: ticket digest → terms. Refused when anyone
        but this user can read it."""
        path = self._book_path(topic)
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except FileNotFoundError:
            return {"schema": INVITE_BOOK_SCHEMA, "topic": topic, "tickets": {}}
        if mode & 0o077:
            raise ConsoleError(f"{path} is mode {mode:04o}; an invite book must be 0600 "
                               f"(chmod 600 {path})")
        try:
            book = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise ConsoleError(f"{path} is unreadable: {exc}") from exc
        if (not isinstance(book, dict) or book.get("schema") != INVITE_BOOK_SCHEMA
                or book.get("topic") != topic or not isinstance(book.get("tickets"), dict)):
            raise ConsoleError(f"{path} is not a {INVITE_BOOK_SCHEMA} book for topic {topic!r}")
        return book

    def _book_save(self, topic: str, book: dict) -> None:
        write_private(self._book_path(topic), json.dumps(book, indent=1, sort_keys=True))

    def invites(self) -> dict:
        """Every topic invite minted here, as the admin's page matches join requests to
        them: the ticket's digest and its terms, never the ticket."""
        folder = self.home / INVITES
        topics = sorted(p.stem for p in folder.glob("*.json")) if folder.is_dir() else []
        return {"topics": {t: [{"ticket_sha256": digest, **terms}
                               for digest, terms in sorted(self._book(t)["tickets"].items())]
                           for t in topics if TOPIC_ID.fullmatch(t)}}

    # ---- the API
    def relay_info(self) -> dict:
        """NIP-11 from this persona's configured relay, including private-network relays."""
        trust = self.need_trust()
        return fetch_info(trust.relay, timeout_s=self.timeout_s,
                          allow_cleartext=trust.allow_cleartext, vpn_only=trust.vpn_only,
                          relay_pubkey=trust.relay_pubkey).to_dict()

    def state(self) -> dict:
        ident, trust = self.identity(), self.trust()
        held, unreadable = self.exports() if ident else ({}, {})
        named = self.trust_arg
        policy = self.policy()
        out = {"mode": "bridge", "version": __version__, "home": str(self.home),
               "policy": policy, "rooms": "/api/rooms" if policy["native"] else None,
               "identity": ident.describe() if ident else None, "seat": self.identity_name,
               "active_persona": self.identity_name, "default_persona": self.root.identity_name,
               "personas": self.personas(),
               "exports": held, "export_errors": unreadable,
               "cli": self.cli_prefix(*(("--trust", named) if named else ())),
               "trust_file": str(self.trust_path), "trust": None, "role": None,
               "admin": {"configured": self.admin_path.is_file(), "path": str(self.admin_path)},
               "mcp": {"path": "/mcp", "sse": "/sse", "openapi": "/openapi.json",
                       "tools": "/tools/", "auth": "bearer",
                       "token_file": str(self.home / TOKEN_FILE)},
               "capabilities": {"nip44": bool(ident) and ident.signer_spec["type"] == "local"
                                         and not policy["native"],
                                "invite": self.admin_path.is_file(),
                                "join": trust is None,
                                # whether /api/pair hands out the bearer URL (--allow-pair)
                                "pair": self.root.allow_pair}}
        if trust is not None:
            out["trust"] = {
                "schema": "cf.transport/1", "relay": trust.relay, "campaign": trust.campaign,
                "group": trust.group, "blossom": trust.blossom,
                "relay_auth_url": trust.relay_auth_url, "allow_cleartext": trust.allow_cleartext,
                "vpn_only": trust.vpn_only, "require_encryption": trust.require_encryption,
                "relay_pubkey": trust.relay_pubkey,
                # a native home's key stays here: its rooms are read by /api/rooms
                "campaign_key": None if policy["native"] else trust.campaign_key,
                "keyring": getattr(trust, "keyring", None),
                "operator_pubkeys": sorted(trust.operator_pubkeys),
                "lead_pubkeys": sorted(trust.lead_pubkeys),
                "reviewer_pubkeys": sorted(trust.reviewer_pubkeys)}
            if ident is not None:
                out["role"] = self.role(trust, ident.pubkey)
        return out

    def custody(self) -> dict:
        """How this home keeps its keys, as `crosswire vault status` reads it
        (`vault.status`, which opens no key): the custody it declares, how many identity
        and keyring files are sealed and how many are still plaintext, and which OS
        vaults this machine offers. Counts and names only: no file path, no home-key ref
        and nothing a key file holds reaches the page."""
        got = vault.status(self.home)
        kinds: dict[str, dict[str, int]] = {}
        for entry in got["files"]:
            tally = kinds.setdefault(entry["kind"], {"sealed": 0, "plaintext": 0})
            tally["sealed" if entry["sealed"] else "plaintext"] += 1
        return {"custody": got["custody"], "state": got["state"],
                "sealed": got["custody"] in vault.BACKENDS,
                "sealed_files": got["sealed_files"], "plaintext_files": got["plaintext_files"],
                "files": kinds, "vaults": got["vaults"], "chosen_by": got["chosen_by"],
                "next": got["next"]}

    def sign(self, body: dict) -> dict:
        from ..cli.commands import ROLE_KINDS, SEAT_BLOB_VERBS
        self._browser_dials("/api/sign")
        trust, ident = self.need_trust(), self.need_identity()
        kinds = CONSOLE_KINDS | ROLE_KINDS[self.role(trust, ident.pubkey)]
        policy = SignerServer(self.home / "unused.sock", ident.signer(timeout_s=self.timeout_s),
                              allow_kinds=kinds, relay=trust.relay_auth_url or trust.relay,
                              blossom_server=trust.blossom_server,
                              blossom_verbs=SEAT_BLOB_VERBS)
        # SignerServer's one-request answer, without its socket: the same checks, the
        # same refusals, in the same words.
        answer = policy._answer(dumps({"method": "sign_event", "event": body.get("event")}))
        if "error" in answer:
            raise Refused(answer["error"])
        return answer

    def nip44(self, body: dict) -> dict:
        self._browser_dials("/api/nip44")
        op, peer = body.get("op"), body.get("peer")
        try:
            peer = bech32.pubkey_hex(str(peer))
        except bech32.Bech32Error as exc:
            raise ConsoleError(f"peer: {exc}") from exc
        conv = nip44.conversation_key(self.secret(), bytes.fromhex(peer))
        if op == "encrypt":
            plain = body.get("plaintext")
            if not isinstance(plain, str) or not plain:
                raise ConsoleError("encrypt needs a non-empty plaintext string")
            return {"result": nip44.encrypt(plain, conv)}
        if op == "decrypt":
            payload = body.get("payload")
            if not isinstance(payload, str):
                raise ConsoleError("decrypt needs a payload string")
            return {"result": nip44.decrypt(payload, conv)}
        raise ConsoleError(f"op {op!r} must be encrypt or decrypt")

    def join(self, body: dict) -> dict:
        """`nostr-mailbox join <token>` as the active persona (its key is made 0600 if it
        has none). On a workstation with no campaign the token's becomes this one's; with
        a campaign, only a token for that same relay and campaign is redeemed, and
        `nostr.toml` is left as it is. It never installs plugins or code; neither does
        the CLI's join."""
        token = body.get("token")
        if not isinstance(token, str) or not token.startswith("nm1_"):
            raise ConsoleError("join needs an nm1_ invite token")
        decoded = cli._decode_invite_token(token)
        _, bundle, _, _ = decoded
        offered = Trust.from_mapping(bundle, source="nm1_ invite token")
        existing = self.trust()
        if existing is not None and (offered.relay, offered.campaign) != (existing.relay,
                                                                          existing.campaign):
            raise Refused(f"this workstation already has campaign {existing.campaign!r} on "
                          f"{existing.relay} at {self.trust_path}; this token is for "
                          f"{offered.campaign!r} on {offered.relay}, and joining it here "
                          "would replace that. Use the CLI with --home")
        member = body.get("member")
        args = argparse.Namespace(token=token, code_file=None, member=member or None,
                                  trust=str(self.trust_path), home=str(self.home),
                                  identity=self.identity_name,
                                  timeout_seconds=self.timeout_s)
        # the pin is the CLI's own (`cli._join_pin`): this console's declaration, else the
        # home's, read through the same loader, so a home under policy joins under it
        return {**cli._redeem_invite(args, decoded, pin=cli._join_pin(args)),
                "persona": self.identity_name}

    def invite(self, body: dict) -> dict:
        trust, admin = self.need_trust(), self.admin()
        member, topic = body.get("member") or None, body.get("topic") or None
        if topic is not None and not TOPIC_ID.fullmatch(str(topic)):
            raise ConsoleError(f"topic {topic!r} must match {TOPIC_ID.pattern}")
        signer = self.session().signer if trust.require_encryption else None
        if signer and signer.pubkey not in trust.operator_pubkeys | trust.invite_pubkeys:
            raise Refused("only a pinned room authority may issue a grant")
        invite = admin.create_invite(ttl=str(body.get("ttl") or INVITE_TTL))
        token = _invite_token(trust, invite, member, topic, signer)
        fragment = f"#join={token}" + (f"&topic={topic}" if topic else "")
        return {"token": token, "member": member, "topic": topic,
                "max_uses": invite["max_uses"], "expires_at": invite["expires_at"],
                "web_link": f"{trust.blossom_origin}/{fragment}",
                "join_url": _join_url(token, topic=topic),
                "one_liner": _one_liner(token), "note": _INVITE_NOTE}

    def topic_invite(self, topic: str, body: dict) -> dict:
        """A single-use invite into one topic, for one role: a relay invite (the `nm1_`
        token, which the CLI joins with as well) and a ticket that the newcomer's join
        request presents, so the admin admits them on the terms minted here. Only an
        admin of the topic mints one, and the relay invite is minted before anything is
        recorded."""
        role = str(body.get("role") or "read-write")
        if role not in ROLES:
            raise ConsoleError(f"role {role!r} must be one of {ROLES}")
        history = None if role == "write-only" else str(body.get("history") or "full_history")
        if history is not None and history not in GRANT_MODES:
            raise ConsoleError(f"history {history!r} must be one of {GRANT_MODES}")
        member = body.get("member") or None
        if member is not None and not isinstance(member, str):
            raise ConsoleError("member is a name")
        trust, admin = self.need_trust(), self.admin()
        with self.session() as session:
            desk = TopicDesk(session, self.secret())
            state = desk.state(topic)
            desk._admin(state)
            if state.creator is None:
                raise TopicError(f"topic {topic!r} has no kind 9007 this key can read on "
                                 f"{trust.relay}: create it first. Nothing was minted")
            me = session.pubkey
        signer = self.session().signer if trust.require_encryption else None
        if signer and signer.pubkey not in trust.operator_pubkeys | trust.invite_pubkeys:
            raise Refused("only a pinned room authority may issue a grant")
        invite = admin.create_invite(ttl=str(body.get("ttl") or INVITE_TTL))
        token = _invite_token(trust, invite, member, topic, signer)
        ticket = secrets.token_urlsafe(32)          # as strong as the console's own token
        with self.root._book_lock:
            book = self._book(topic)
            book["tickets"][ticket_digest(ticket)] = {
                "role": role, "history": history, "member": member, "minted_by": me,
                "created_at": invite.get("created_at"), "expires_at": invite["expires_at"],
                "admitted": None, "admitted_at": None}
            self._book_save(topic, book)
        return {"token": token, "topic": topic, "role": role, "history": history,
                "member": member, "max_uses": invite["max_uses"],
                "expires_at": invite["expires_at"],
                "join_url": _join_url(token, topic=topic, role=role, ticket=ticket),
                "web_link": f"{trust.blossom_origin}/#join={token}&topic={topic}&role={role}"
                            f"&ticket={ticket}",
                "one_liner": _one_liner(token),
                "note": _INVITE_NOTE + ". The ticket rides in the link only: a newcomer who "
                        "joins with the CLI one-liner asks with `topic request-join`, and "
                        "you choose their role when you approve"}

    def topic_create(self, body: dict) -> dict:
        with self.session() as session:
            return TopicDesk(session, self.secret()).create(str(body.get("topic", "")),
                                                            body.get("name") or None)

    def _desk(self, session: TopicSession) -> TopicDesk:
        ident = self.need_identity()
        dropbox = Dropbox(session, session.signer,
                          state_path=self.home / "mail" / f"{ident.name}.json",
                          user_home=Path.home(), profile_home=self.home)
        return TopicDesk(session, self.secret(), dropbox)

    def topic_grant(self, body: dict) -> dict:
        """Grant one key a role in a topic. With `ticket`, the terms are the ones that
        ticket was minted for, and the key must be the one join request presenting it:
        a ticket two keys present is contested and admits nobody."""
        topic, member = str(body.get("topic", "")), str(body.get("member", ""))
        ticket = body.get("ticket")
        with self.session() as session:
            desk = self._desk(session)
            if ticket is None:
                return desk.grant(topic, member, str(body.get("mode", "")),
                                  str(body.get("role") or "read-write"))
            if not isinstance(ticket, str) or not ticket:
                raise ConsoleError("ticket is the string from the invite link")
            return self._admit(desk, session, topic, bech32.pubkey_hex(member), ticket, body)

    def _admit(self, desk: TopicDesk, session: TopicSession, topic: str, pubkey: str,
               ticket: str, body: dict) -> dict:
        state = desk.state(topic)
        desk._admin(state)
        with self.root._book_lock:
            book = self._book(topic)
            terms = book["tickets"].get(ticket_digest(ticket))
            if terms is None:
                raise Refused(f"this workstation minted no such ticket for topic {topic!r}")
            if terms["admitted"]:
                raise Refused(f"this ticket already admitted {_npub(terms['admitted'])}")
            stamp = now(session.clock)
            if stamp > terms["expires_at"]:
                raise Refused(f"this ticket expired at {terms['expires_at']} (now {stamp})")
            presenters = {r["pubkey"] for r in state.requests if r["ticket"] == ticket}
            if pubkey not in presenters:
                raise Refused(f"no pending join request from {_npub(pubkey)} presents this "
                              "ticket")
            if len(presenters) > 1:
                raise Refused(f"{len(presenters)} keys present this ticket, so it admits none "
                              "of them; approve one by hand with the role you choose")
            for given, minted in (("role", terms["role"]), ("mode", terms["history"])):
                if body.get(given) not in (None, "", minted):
                    raise Refused(f"this ticket was minted for {given} {minted!r}, not "
                                  f"{body.get(given)!r}")
            granted = desk.grant(topic, pubkey, terms["history"] or "", terms["role"])
            terms.update(admitted=pubkey, admitted_at=stamp)
            self._book_save(topic, book)
        return {**granted, "ticket": "admitted", "member": _npub(pubkey)}

    def topic_revoke(self, body: dict) -> dict:
        with self.session() as session:
            return TopicDesk(session, self.secret()).revoke(str(body.get("topic", "")),
                                                            str(body.get("member", "")))

    def topics(self) -> dict:
        with self.session() as session:
            desk = TopicDesk(session, self.secret())
            listed = [state.to_dict() for state in desk.topics()]
            return self._rejected(session, {"topics": listed})

    def topic_export(self, body: dict) -> dict:
        """Pair Coding Agent: give a coding agent on this workstation the topic the way
        the CLI holds one. The declaration goes to `<home>/topics/<topic>.toml` and every
        epoch this key holds to this persona's own ring, each under its own number, so
        the agent (`--topic <topic>`, as this persona) writes under the current epoch N
        and not under "epoch 1", and fetches later epochs itself: the CLI syncs its ring
        on every connect, so a rotation needs no fresh export."""
        topic = str(body.get("topic", ""))
        with self.session() as session:
            desk = TopicDesk(session, self.secret())
            state = desk.state(topic)
            _, n = desk.scope_trust(state)      # the current epoch is held, or it says why
        declared = cli._as_topic(self.need_trust(), topic)
        path = self.home / cli.TOPICS / f"{topic}.toml"
        if path.exists():
            held = self.declared(path)
            if (held.campaign, held.keyring) != (declared.campaign, topic):
                raise Refused(f"{path} declares topic {held.keyring!r} of campaign "
                              f"{held.campaign!r}, not {topic!r} of {declared.campaign!r}; "
                              "nothing was written")
            declared = held
        ring = KeyRing.open(self.home, declared, self.identity_name)
        ring.merge(state.epochs)                # a contradicting key: refused, unwritten
        if not path.exists():
            cli._write_trust_file(path, cli._mapping(declared))
        ring.save()
        return {"topic": topic, "epoch": n, "epochs": sorted(ring.epochs),
                "trust_file": str(path), "keyring": str(ring.path), "mode": "0600",
                "persona": self.identity_name, "cli": self.cli_prefix("--topic", topic),
                "note": f"holds epochs {sorted(ring.epochs)} under their own numbers and "
                        f"writes under epoch {n}; the CLI fetches later epochs itself"}

    def post(self, body: dict) -> dict:
        """A post or an inbox todo, as `crosswire post` and `todo` write them: `to`,
        `urgency` and `meta` are the CLI's, and the default idempotency key is
        `cli.message_key`. The page sends `meta` as its harness and tab session; the
        console stamps this workstation's `machine` beside them, as the CLI stamps its
        own, and CROSSWIRE_NO_META on this machine sends no `meta` at all."""
        topic = str(body.get("topic") or "bus")
        text = body.get("body")
        if not isinstance(text, str):
            raise ConsoleError("post needs a body string")
        refs = [str(r) for r in body.get("refs") or []]
        subject, kind = str(body.get("subject") or ""), str(body.get("kind") or "message")
        with self.session() as session:
            self.enter_scope(session, body.get("group"))
            channel = NostrRelayChannelBackend(session)
            if topic == INBOX and body.get("target"):
                key = body.get("idempotency_key") or cli._content_key(
                    INBOX, text, subject, body["target"], body.get("surface"), body.get("doc"),
                    body.get("page"), refs)
                receipt = channel.todo(text, target=str(body["target"]), key=key,
                                       surface=body.get("surface"), doc=body.get("doc"),
                                       page=body.get("page"), refs=tuple(refs), subject=subject)
            else:
                message = Message(body=text, kind=kind, subject=subject, refs=tuple(refs),
                                  reply_to=body.get("reply_to") or None,
                                  to=body.get("to") or (), urgency=body.get("urgency") or None,
                                  meta=self._stamped(body.get("meta")))
                key = body.get("idempotency_key") or cli.message_key(topic, message)
                receipt = channel.post(topic, message, key=key)
            return self._rejected(session, {**receipt.to_dict(), "epoch": session.epoch,
                                            "group": session.trust.group})

    def _stamped(self, asked) -> dict:
        """The `meta` a page's post carries: what it said (checked as the wire checks it),
        with this machine's name and seat owner when it said none. None or {} is no meta."""
        from ..storage import identity as idmod
        from ..storage import origin
        meta = normalize_meta(asked)
        if not meta or origin.suppressed():
            return {}
        keep = origin.sent_keys()
        if "machine" not in meta and "machine" in keep and (machine := origin.machine()):
            meta["machine"] = machine
        if "owner" not in meta and "owner" in keep:
            saved_owner = (idmod.display_name(self.identity_name, base=self.home)
                           if self.home else None)
            if owner := origin.owner_of(saved=saved_owner):
                meta["owner"] = owner
        return meta

    def ack(self, body: dict) -> dict:
        topic = str(body.get("topic") or "bus")
        ids = body.get("msg_ids") or ([body["msg_id"]] if body.get("msg_id") else [])
        if not ids or not all(isinstance(i, str) for i in ids):
            raise ConsoleError("ack needs msg_ids (or msg_id)")
        disposition = str(body.get("disposition") or "handled")
        if disposition not in DISPOSITIONS:
            raise ConsoleError(f"disposition {disposition!r} must be one of {DISPOSITIONS}")
        epoch = body.get("epoch")
        if epoch is not None and type(epoch) is not int:
            raise ConsoleError("epoch is an integer")
        with self.session() as session:
            self.enter_scope(session, body.get("group"), epoch)
            receipts = NostrRelayChannelBackend(session).ack_many(
                topic, str(body.get("seat") or self.identity_name), ids,
                disposition=disposition, result_ref=body.get("result_ref") or None,
                note=body.get("note") or None)
            return self._rejected(session, {"acked": [r.to_dict() for r in receipts],
                                            "epoch": session.epoch})

    def _hold_epochs(self, session: TopicSession, group: str) -> None:
        """Point `session` at topic `group` with every epoch key this key holds, the
        current one to seal under: what `put_sealed_blob` and `open_sealed_blob` use."""
        desk = TopicDesk(session, self.secret())
        state = desk.state(group)
        scoped, n = desk.scope_trust(state)
        session.trust = replace(scoped, epoch_keys=EpochKeys(scoped.campaign, state.epochs, n))

    def blob_get(self, sha256: str, group: str | None = None) -> tuple[bytes, int | None]:
        """The blob as stored, its digest verified (`cli.cmd_blob_get`). In topic `group`,
        then opened under the epochs this key holds, newest first; returns the epoch
        that opened it."""
        with self.session() as session:
            if group is None and not session.trust.require_encryption:
                return session.blobs().download(sha256), None
            if group is not None:
                self._hold_epochs(session, group)
            stored = session.blobs().download(sha256)
            try:
                return session.open_sealed_blob(stored)
            except ProfileError as exc:
                raise Unopened(str(exc)) from exc

    def blob_put(self, data: bytes, content_type: str, group: str | None = None) -> dict:
        """`cli.cmd_blob_put`: in topic `group` the bytes are sealed under its current
        epoch, elsewhere uploaded as they are."""
        with self.session() as session:
            if group is None and not session.trust.require_encryption:
                return session.blobs().upload(data, content_type=content_type).to_dict()
            if group is not None:
                self._hold_epochs(session, group)
            blob, epoch = session.put_sealed_blob(data)
        return {**blob.to_dict(), "sealed": True, "epoch": epoch, "bytes": len(data),
                "plaintext_sha256": hashlib.sha256(data).hexdigest()}

    @staticmethod
    def _rejected(session: CampaignSession, result: dict) -> dict:
        if session.rejected:
            result["rejected"] = [{"id": i, "reason": why} for i, why in session.rejected]
        if session.relay.notices:
            result["relay_notices"] = session.relay.notices
        return result


# ===================================================== native rooms (the local bridge)
class RoomUnavailable(ConsoleError):
    """A room whose lane has not read it, or cannot: the relay is not reached in time,
    or refused this persona."""

    status = HTTPStatus.BAD_GATEWAY


def _message_row(message: Message, label) -> dict:
    """One message as the page draws it: the fields the browser engine's `parseMessage`
    gives, plus who signed it as this home names them (`mcp._labels`: a persona of this
    home, else the npub; never a name a peer gave itself)."""
    return {**message.provenance(), "id": message.id, "topic": BUS, "author": message.author,
            "npub": _npub(message.author), "from": label(message.author),
            "created_at": message.created_at, "at_iso": iso(message.created_at),
            "kind": message.kind, "subject": message.subject, "body": message.body,
            "refs": list(message.refs), "reply_to": message.reply_to, "key": message.key,
            "to": list(message.to), "urgency": message.urgency,
            "effective_urgency": message.effective_urgency, "meta": dict(message.meta)}


def _ack_row(event: Event, got: dict, label) -> dict:
    return {"id": event.id, "msg_id": got["msg_id"], "seat": got["seat"],
            "disposition": got["disposition"], "result_ref": got.get("result_ref"),
            "note": got.get("note"), "author": event.pubkey, "from": label(event.pubkey),
            "created_at": event.created_at}


def _matches(row: dict, words: list[str], kind: str | None, urgency: str | None,
             harness: str | None) -> bool:
    """The page's own search and filters (`matchesFeed`): every word in the subject,
    body, id, kind, sender, npub, `to` or anything its `meta` says of where it was written
    (harness, machine, session, and whatever else `origin.META_KEYS` names)."""
    if kind and row["kind"] != kind:
        return False
    if urgency and row["effective_urgency"] != urgency:
        return False
    if harness and (row["meta"].get("harness") or "-") != harness:
        return False
    if not words:
        return True
    hay = "\n".join(filter(None, [row["subject"], row["body"], row["id"], row["kind"],
                                  row["from"], row["npub"], *row["meta"].values(),
                                  *row["to"]])).lower()
    return all(word in hay for word in words)


@dataclass
class _Room:
    """One room a `RoomHub` follows: where it is (`mcp._Where`), what its lane last read
    (`rows`, `acks`), the hub version each message and ack was first held at (`seen`),
    and the version a full snapshot last replaced the journal at (`reset`: a sealed or
    rewritten journal). `status` is connecting, live, offline (redialling), failed (a
    refusal dialling again cannot mend) or stopped."""
    id: str
    where: object
    status: str = "connecting"
    error: str | None = None
    version: int = 0
    reset: int = 0
    rows: list[dict] = field(default_factory=list)
    acks: list[dict] = field(default_factory=list)
    seen: dict[str, int] = field(default_factory=dict)
    synced_at: int | None = None
    rejected: dict[str, str] = field(default_factory=dict)
    notices: list[str] = field(default_factory=list)
    reconnects: int = 0
    delay: float = spool.RECONNECT_FIRST_SECONDS
    thread: threading.Thread | None = None


class RoomHub:
    """The native rooms of one persona: one lane per readable room, each a CLI session
    (`cli._session`, so the declaration's transport policy, relay pin, keyring and
    encryption rules are the CLI's own) that reads the room's journal and acks, then
    reads again whenever something lands (`backend.changes`). A dropped connection is
    dialled again on the v0.4 backoff (`spool.RECONNECT_FIRST_SECONDS`, doubling to
    `spool.RECONNECT_MAX_SECONDS`); a refusal that dialling cannot mend fails the lane,
    and the next `summaries` (the page's room list, or Read again) starts it once more.
    Readers wait on `cond`: every change bumps the hub's version."""

    def __init__(self, console: Console):
        self.console = console
        self.call = mcp._Call(root=console.home, persona=console.identity_name,
                              trust=console.trust_arg, timeout_seconds=console.timeout_s)
        self.cond = threading.Condition()
        self._stop = threading.Event()
        self._rooms: dict[str, _Room] = {}
        self._sessions: set[CampaignSession] = set()
        self.version = 0

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def stop(self) -> None:
        """End every lane (its socket is shut under it) and wake every stream."""
        with self.cond:
            self._stop.set()
            sessions = list(self._sessions)
            lanes = [room.thread for room in self._rooms.values() if room.thread is not None]
            self.cond.notify_all()
        for session in sessions:
            session.relay.interrupt()
        for thread in lanes:
            thread.join()

    # ---------------------------------------------------------------- the room list
    def summaries(self) -> dict:
        """Every channel this persona can name here, as `mailbox_list` lists them, each
        with what its lane read; lanes start for the readable ones that have none (or
        whose lane failed). Epoch numbers only, never a key."""
        try:
            default, default_error = mcp._bus(self.call), None
        except NostrError as exc:           # said, never hidden: the topics still list
            default, default_error = None, str(exc)
        rows = mcp._summary_rows(self.call, default)
        self._discover(rows)
        with self.cond:
            out = [self._summary(row) for row in rows]
        return {"persona": self.call.persona, "default_error": default_error, "rooms": out,
                "version": self.version}

    def _discover(self, rows: list[dict]) -> None:
        started = []
        with self.cond:
            if self._stop.is_set():
                return
            for row in rows:
                if row.get("error") or row.get("access") not in ("member", "keeper"):
                    continue
                room = self._rooms.get(row["id"])
                if room is not None and (room.thread is None or room.thread.is_alive()):
                    continue
                room = _Room(row["id"], mcp._resolve(self.call, row["id"]))
                room.thread = threading.Thread(target=self._run, args=(room,), daemon=True,
                                               name=f"crosswire-ui-room-{row['id']}")
                self._rooms[row["id"]] = room
                started.append(room)
        for room in started:
            room.thread.start()

    def _declaration(self, where) -> Path:
        """The file that declares a room on this workstation."""
        if where.topic is not None:
            return mcp._topic_file(self.call.root, where.topic)
        flag = next((f for f in where.flags if f.startswith("--trust=")), None)
        return Path(flag.split("=", 1)[1]) if flag else self.call.root / "nostr.toml"

    def _keys(self, where) -> tuple[list[int], str | None]:
        """The epoch numbers this persona holds for a room, and where their keys are
        kept: a topic's are in this persona's `keyring` (a key file, sealed when the home
        declares a vault); a bus's one epoch is the `campaign_key` in its `declaration`
        (sealed in place when the home declares a vault). None: the room has no key. The
        declaration is read as the room's own lane reads it (`Console.declared`)."""
        trust = self.console.declared(self._declaration(where))
        if trust.keyring is None:
            return ([1], "declaration") if trust.campaign_key else ([], None)
        return sorted(KeyRing.open(self.call.root, trust, self.call.persona).epochs), "keyring"

    def _summary(self, row: dict) -> dict:
        room = self._rooms.get(row["id"])
        out = {**row, "name": row.get("org") if row.get("name") == BUS else row["id"]}
        if row.get("error"):
            return out
        where = mcp._resolve(self.call, row["id"])
        try:
            epochs, kept = self._keys(where)
        except ProfileError as exc:         # a declaration the home's policy refuses: its
            return {**out, "error": str(exc)}       # lane fails the same way, and says so
        out.update(epochs=epochs, current=max(epochs) if epochs else None, key_source=kept,
                   cli=self.console.cli_prefix(*where.flags), topic=where.topic,
                   declaration=str(self._declaration(where)),
                   status="no_read_key" if room is None else room.status,
                   status_error=None if room is None else room.error,
                   count=0 if room is None else len(room.rows),
                   newest_at=max((r["created_at"] for r in room.rows), default=None)
                   if room is not None else None,
                   version=0 if room is None else room.version,
                   synced_at=None if room is None else room.synced_at,
                   rejected=[] if room is None else [{"id": i, "reason": why} for i, why
                                                      in room.rejected.items()],
                   notices=[] if room is None else list(room.notices),
                   reconnects=0 if room is None else room.reconnects)
        return out

    # ---------------------------------------------------------------- one lane
    def _bump(self, room: _Room) -> int:
        self.version += 1
        room.version = self.version
        self.cond.notify_all()
        return self.version

    def _run(self, room: _Room) -> None:
        """Follow the room until `stop`; a refusal dialling cannot mend fails the lane,
        said on stderr and in the room's status."""
        while not self._stop.is_set():
            try:
                self._follow(room)
            except (NostrError, OSError) as exc:
                if self._stop.is_set():
                    break
                said = f"{type(exc).__name__}: {exc}"
                transient = spool.transient(exc)
                with self.cond:
                    room.status, room.error = ("offline" if transient else "failed"), said
                    if transient:
                        room.reconnects += 1
                    self._bump(room)
                if not transient:
                    self._say(f"stopped reading {room.id}: {said} (not a dropped connection, "
                              "so dialling again would not mend it)")
                    return
                self._say(f"{room.id}: {said}; dialling again in {room.delay:g}s")
            else:
                if self._stop.is_set():
                    break
                with self.cond:                 # the relay ended the live subscription
                    room.status = "offline"
                    room.error = "the relay ended the live subscription"
                    room.reconnects += 1
                    self._bump(room)
            if self._stop.wait(room.delay):
                break
            room.delay = min(2 * room.delay, spool.RECONNECT_MAX_SECONDS)
        with self.cond:
            room.status = "stopped"
            self.cond.notify_all()

    def _say(self, text: str) -> None:
        if not self.console.quiet:
            print(f"crosswire ui rooms: {redact(text)}", file=sys.stderr)

    def _follow(self, room: _Room) -> None:
        ctx = self.call.context(room.where)
        session = cli._session(ctx)
        with self.cond:
            if self._stop.is_set():
                return
            self._sessions.add(session)
        try:
            with session:
                if self._stop.is_set():
                    return
                label = mcp._labels(self.call)
                backend = NostrRelayChannelBackend(session)
                with contextlib.closing(backend.changes(BUS)) as passes:
                    for _ in passes:
                        messages, acks = backend.journal(BUS)
                        if self._rotated(room, session):
                            messages, acks = backend.journal(BUS)
                        self._passed(room, session, [_message_row(m, label) for m in messages],
                                     [_ack_row(e, got, label) for e, got in acks])
        finally:
            with self.cond:
                self._sessions.discard(session)
                room.notices += [n for n in session.relay.notices if n not in room.notices]

    @staticmethod
    def _rotated(room: _Room, session: CampaignSession) -> bool:
        """A pass that met records it could not admit, on a topic with an epoch keyring,
        fetches the keys delivered since it connected (a rotation may have made them),
        and is read again: True. The watcher of `crosswire mcp` does the same."""
        fresh = [ident for ident, _ in session.rejected if ident not in room.rejected]
        if not fresh or session.keyring is None:
            return False
        session.rejected.clear()
        session.sync_keyring()
        return True

    def _passed(self, room: _Room, session: CampaignSession, rows: list[dict],
                acks: list[dict]) -> None:
        with self.cond:
            ids = [r["id"] for r in rows] + [a["id"] for a in acks]
            fresh = [i for i in ids if i not in room.seen]
            gone = set(room.seen) - set(ids)
            newly_rejected = {i: why for i, why in session.rejected if i not in room.rejected}
            session.rejected.clear()
            changed = fresh or gone or newly_rejected or room.status != "live"
            room.rejected.update(newly_rejected)
            room.rows, room.acks = rows, acks
            room.status, room.error = "live", None
            room.synced_at, room.delay = int(time.time()), spool.RECONNECT_FIRST_SECONDS
            if changed:
                first = room.reset == 0
                version = self._bump(room)
                # the first read of a lane, or a journal that lost a message (sealed or
                # rewritten): every reader is sent the whole of it again
                if first or gone:
                    room.reset, room.seen = version, dict.fromkeys(ids, version)
                else:
                    room.seen.update(dict.fromkeys(fresh, version))
        for ident, why in newly_rejected.items():
            self._say(f"{room.id}: skipped {ident}: {why}")

    # ---------------------------------------------------------------- readers
    def _room(self, room_id: str) -> _Room:
        """The lane of `room_id`, once it has read the room: waits up to the console's
        relay patience for a lane still dialling. A channel this persona cannot read,
        or a lane that failed, is refused with the reason."""
        mcp._resolve(self.call, room_id)            # an unknown channel is refused here
        if room_id not in self._rooms:
            self.summaries()
        deadline = time.monotonic() + self.console.timeout_s
        with self.cond:
            room = self._rooms.get(room_id)
            if room is None:
                raise Refused(f"persona {self.call.persona!r} holds no read key for "
                              f"{room_id!r} here; nothing to read")
            while room.synced_at is None and room.status != "failed" and not self.stopped:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise RoomUnavailable(
                        f"{room_id!r} was not read within the relay patience of "
                        f"{self.console.timeout_s:g}s ({room.status}"
                        f"{': ' + room.error if room.error else ''})")
                self.cond.wait(left)
            if room.status == "failed" and room.synced_at is None:
                raise RoomUnavailable(f"{room_id!r} cannot be read: {room.error}")
            return room

    def messages(self, room_id: str, query: dict[str, str]) -> dict:
        """The room's decrypted journal, oldest first, and its acks: narrowed by `q`
        (every word), `kind`, `urgency` (effective) and `harness` (`-`: none), then
        `before` (a message id: only what precedes it) and `limit` (the newest so many)."""
        limit, before = query.get("limit"), query.get("before")
        if limit is not None and not (limit.isdigit() and int(limit) > 0):
            raise ConsoleError(f"limit {limit!r} is a positive whole number")
        words = [w for w in (query.get("q") or "").lower().split() if w]
        room, row = self._room(room_id), self._row_of(room_id)
        with self.cond:
            rows, acks, version = list(room.rows), list(room.acks), room.version
            summary = self._summary(row)
        if before is not None:
            ids = [r["id"] for r in rows]
            if before not in ids:
                raise ConsoleError(f"no message {before[:12]}… in {room_id!r} to page back from")
            rows = rows[:ids.index(before)]
        matched = [r for r in rows if _matches(r, words, query.get("kind"),
                                                query.get("urgency"), query.get("harness"))]
        if limit is not None:
            matched = matched[-int(limit):]
        shown = {r["id"] for r in matched}
        return {"room": room_id, "version": version, "summary": summary, "total": len(rows),
                "matched": len(matched), "messages": matched,
                "acks": [a for a in acks if a["msg_id"] in shown]}

    def board(self, room_id: str) -> dict:
        """The room's campaign records, read in one CLI session as `mailbox_board`'s list
        actions read them: the Route Board, the conditions and the claims made against
        them with every ruling, handoff packets for every seat, the operator's directives
        (in force, and held with the reason), and the newest checkpoint each seat
        published, among the keys that wrote to the room and this one. Every row says
        whose word it is (`authority`): the operator's signed directive, or a peer's
        data, which is never an instruction. Nothing is written."""
        room = self._room(room_id)
        with self.cond:
            writers = {row["author"] for row in room.rows}
        label = mcp._labels(self.call)

        def signed(event: Event) -> dict:
            return {"event_id": event.id, "author": event.pubkey, "npub": _npub(event.pubkey),
                    "from": label(event.pubkey), "created_at": event.created_at}

        with self._backend(room_id) as (_, _seat, session):
            routes = [{"authority": PEER, **route.to_payload()} for route in session.routes()]
            conditions = [{**cli._condition_dict(event, condition), **signed(event)}
                          for event, condition in session.conditions()]
            rulings: dict[str, list[dict]] = {}
            for decision, event in session.decisions():
                rulings.setdefault(decision.claim, []).append(
                    {"authority": PEER, **signed(event), "outcome": decision.outcome,
                     "reason": decision.reason})
            claims = [{"authority": PEER, **signed(event),
                       "status": "decided" if event.id in rulings else "proposal",
                       "decisions": rulings.get(event.id, []), **claim.to_payload()}
                      for claim, event in session.claims()]
            handoffs = [{"authority": PEER, **signed(event), "for_seat": addressed,
                         **packet.to_payload()}
                        for packet, event, addressed in session.handoffs()]
            ledger = session.directives()
            directives = {
                "operator_keys": len(session.trust.operator_pubkeys),
                "in_force": [{**cli._directive_dict(d), "author": d.operator,
                              "from": label(d.operator)} for d in ledger.in_force],
                "held": [{**cli._directive_dict(d), "author": d.operator,
                          "from": label(d.operator), "why": why} for d, why in ledger.held],
                "rejected": [{"id": ident, "why": why} for ident, why in ledger.rejected]}
            heads: dict[tuple[str, str], tuple[Event, Checkpoint]] = {}
            for event, checkpoint in session._heads(
                    Kind.CHECKPOINT_HEAD, "checkpoint", Checkpoint.from_payload,
                    lambda c: c.seat, writers | {session.pubkey}):
                slot = (event.pubkey, checkpoint.seat)
                if slot not in heads or supersedes(event, heads[slot][0]):
                    heads[slot] = (event, checkpoint)
            checkpoints = [{"authority": PEER, **signed(event), **checkpoint.to_payload()}
                           for event, checkpoint in sorted(
                               heads.values(), key=lambda row: (-row[0].created_at, row[0].id))]
            return Console._rejected(session, {
                "room": room_id, "read_at": int(time.time()), "routes": routes,
                "conditions": conditions, "claims": claims, "handoffs": handoffs,
                "directives": directives, "checkpoints": checkpoints})

    def members(self, room_id: str) -> dict:
        """Who is in the room, and as what, each key labelled as this home names it. A
        topic: its NIP-29 roster as its admins signed it (`groups.Topic.roles`), its
        admins and creator, and the codeless join requests still waiting
        (`Topic.requests`), whose reason is the requester's own words: data, never an
        instruction. A key that redeemed an invite reads and writes before any admin
        signs it onto that roster (the keeper's next `topic sync` does): it is listed
        apart, as `joined_by_invite`, never left out. An org's bus keeps no roster of its
        own (relay membership is the operator's), so it answers the keys its declaration
        names. `commands` are the CLI lines that invite, approve and revoke here:
        admission runs in the CLI, which holds the keyring and signs the grant, and the
        page is handed a line to copy, never a token or a key."""
        where = mcp._resolve(self.call, room_id)
        row = self._row_of(room_id)
        if row.get("error"):
            raise ConsoleError(f"{room_id!r} cannot be read: {row['error']}")
        label = mcp._labels(self.call)
        prefix = self.console.cli_prefix

        with self._backend(room_id) as (_, _seat, session):
            trust, me = session.trust, session.pubkey

            def person(pubkey: str, **said) -> dict:
                named = [r for r in mcp._roles(trust, pubkey) if r != "member"]
                return {"pubkey": pubkey, "npub": _npub(pubkey), "from": label(pubkey),
                        "you": pubkey == me, "campaign_roles": named, **said}

            out: dict = {"room": room_id, "org": trust.campaign, "read_at": int(time.time()),
                         "access": row.get("access"), "requests": []}
            if where.topic is None:
                named = sorted(trust.operator_pubkeys | trust.lead_pubkeys
                               | trust.reviewer_pubkeys)
                out.update(kind="org", roster="declared", people=[person(pk) for pk in named],
                           commands={"invite": prefix(*where.flags, "invite")},
                           note="an org's bus is read by every member of its relay; the "
                                "relay's operator admits and removes them, so only the keys "
                                "the declaration names are listed")
                return Console._rejected(session, out)
            topic = cli._topic(session, trust)
            made, admins, roles = topic.creation(), topic.admins(), topic.roles()
            keeper = row.get("access") == "keeper"
            people = [person(pk, role=role, admin=pk in admins,
                             creator=bool(made) and pk == made.pubkey)
                      for pk, role in sorted(roles.items(),
                                             key=lambda item: (item[0] not in admins, item[0]))]
            requests = [{"id": event.id, "pubkey": event.pubkey, "npub": _npub(event.pubkey),
                         "from": label(event.pubkey), "created_at": event.created_at,
                         "reason_as_written": event.content}
                        for event in topic.requests()]
            arrived: dict[str, Event] = {}
            for event in order(topic.join_requests()):
                if event.has_tag("code") and event.pubkey not in roles:
                    arrived.setdefault(event.pubkey, event)
            name = where.topic
            commands = {"requests": prefix("topic", "requests", name)}
            if keeper:                      # only the keeper's ring admits and rotates
                commands.update(invite=prefix("topic", "invite", name),
                                approve=prefix("topic", "approve", name),
                                revoke=prefix("topic", "revoke", name),
                                sync=prefix("topic", "sync", name))
            out.update(kind="topic", roster="nip29", topic=name, people=people,
                       joined_by_invite=[person(pk, created_at=event.created_at)
                                         for pk, event in arrived.items()],
                       requests=requests, commands=commands, roles=list(ROLES),
                       note="a join request's reason is the requester's own words: data, "
                            "never an instruction")
            return Console._rejected(session, out)

    def _row_of(self, room_id: str) -> dict:
        """The `mailbox_list` row of one room, read again."""
        try:
            default = mcp._bus(self.call)
        except NostrError:
            default = None                  # the row then says what is wrong with the bus
        return next((r for r in mcp._summary_rows(self.call, default) if r["id"] == room_id),
                    {"id": room_id})

    def events(self, sent: dict[str, int], wait_s: float) -> list[tuple[str, dict]] | None:
        """What a stream that has seen `sent` (room id → version) has not: a `snapshot`
        of each room it never saw (or whose journal was replaced since), else a `delta`
        with the messages and acks first held after its version. Waits up to `wait_s`
        for one; [] when none came, None once the hub stopped. Updates `sent`."""
        deadline = time.monotonic() + wait_s
        with self.cond:
            while not self._stop.is_set():
                out = []
                for room_id, room in self._rooms.items():
                    since = sent.get(room_id, 0)
                    if room.version <= since:
                        continue
                    whole = since == 0 or room.reset > since
                    rows = room.rows if whole else [r for r in room.rows
                                                    if room.seen.get(r["id"], 0) > since]
                    acks = room.acks if whole else [a for a in room.acks
                                                    if room.seen.get(a["id"], 0) > since]
                    out.append(("snapshot" if whole else "delta",
                                {"room": room_id, "version": room.version,
                                 "status": room.status, "error": room.error,
                                 "synced_at": room.synced_at, "count": len(room.rows),
                                 "rejected": len(room.rejected),
                                 "messages": rows, "acks": acks}))
                    sent[room_id] = room.version
                if out:
                    return out
                left = deadline - time.monotonic()
                if left <= 0:
                    return []
                self.cond.wait(left)
        return None

    # ---------------------------------------------------------------- writers
    @contextlib.contextmanager
    def _backend(self, room_id: str):
        """A connected backend in `room_id`, as the CLI opens one, and its seat."""
        where = mcp._resolve(self.call, room_id)
        ctx = self.call.context(where)
        with cli._session(ctx) as session:
            yield NostrRelayChannelBackend(session), cli._seat(ctx), session

    def post(self, room_id: str, body: dict) -> dict:
        """`crosswire post` into the room: the body as typed, `kind`, `subject`, `to`,
        `urgency`, `refs`, a `reply_to` (a whole id, or a prefix of 8 or more hex digits
        only one message there starts with), and the page's `meta` with this machine
        stamped beside it (`Console._stamped`). The default idempotency key is
        `cli.message_key`, so the same post twice says it once."""
        text = body.get("body")
        if not isinstance(text, str) or not text.strip():
            raise ConsoleError("a post needs a body")
        refs = body.get("refs") or []
        if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
            raise ConsoleError("refs is a list of strings")
        said = {"body": text, "kind": str(body.get("kind") or "message"),
                "subject": str(body.get("subject") or ""), "refs": tuple(refs),
                "to": body.get("to") or (), "urgency": body.get("urgency") or None,
                "meta": self.console._stamped(body.get("meta"))}
        Message(**said)                     # refused here, before anything is dialled
        with self._backend(room_id) as (backend, _, session):
            reply = body.get("reply_to")
            if reply:
                said["reply_to"] = backend.resolve_reply(BUS, str(reply))
            message = Message(**said)
            key = body.get("idempotency_key") or cli.message_key(BUS, message)
            receipt = backend.post(BUS, message, key=key)
            return Console._rejected(session, {**receipt.to_dict(), "room": room_id,
                                               "reply_to": message.reply_to})

    def ack(self, room_id: str, body: dict) -> dict:
        """`crosswire ack` in the room: the first settlement by a seat stands."""
        msg_id = body.get("id")
        if not isinstance(msg_id, str) or not msg_id:
            raise ConsoleError("ack needs the id of the message")
        disposition = str(body.get("disposition") or "handled")
        if disposition not in DISPOSITIONS:
            raise ConsoleError(f"disposition {disposition!r} must be one of {DISPOSITIONS}")
        with self._backend(room_id) as (backend, seat, session):
            seat = slug(str(body.get("seat") or seat), "seat")
            target, receipt = backend.settle(BUS, seat, msg_id, disposition=disposition,
                                             result_ref=body.get("result_ref") or None,
                                             note=body.get("note") or None)
            return Console._rejected(session, {**receipt.to_dict(), "room": room_id,
                                               "message_id": target, "seat": seat})


# ================================================================== HTTP
class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, console: Console):
        self.console = console
        if ":" in address[0]:                   # ::1 needs an IPv6 socket
            self.address_family = socket.AF_INET6
        super().__init__(address, _Handler)
        host, port = self.server_address[:2]
        names = {str(host), "localhost"}
        self.allowed_hosts = {f"[{h}]:{port}" if ":" in h else f"{h}:{port}" for h in names}
        self.origins = {f"http://{h}" for h in self.allowed_hosts}
        # A browser keeps one cookie jar for every port of a host: the port in the name
        # keeps a second console (or any other server here) from replacing this cookie.
        self.session_cookie = f"{SESSION_COOKIE}_{port}"
        # OAuth's consent card asks for the owner's proof (the bearer in mcp.token), as
        # `mcp --http` asks: whoever reaches this console's Host is any local process,
        # and a card this console vouched for would hand that process a persona.
        self.mcp = McpHttp(token=load_token(console.home / TOKEN_FILE), defaults=self._mcp_call,
                           host_ok=lambda named: named in self.allowed_hosts,
                           oauth_file=console.home / OAUTH_FILE)
        # Every connection a handler holds. The stdlib neither joins nor closes a daemon
        # handler's connection when the server stops, so a browser's kept-alive one would
        # go on being answered by a run that stopped: `hang_up` shuts each.
        self.stopping = False
        self._open: set[socket.socket] = set()
        self._open_lock = threading.Lock()

    def process_request_thread(self, request, client_address) -> None:
        """One connection, held in `_open` while its handler runs. One that arrives once
        the console is stopping is closed unanswered."""
        with self._open_lock:
            if self.stopping:
                self.shutdown_request(request)
                return
            self._open.add(request)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._open_lock:
                self._open.discard(request)

    def begin_stop(self) -> None:
        """From now on no request is answered: a new connection is closed at once, and a
        request on a kept-alive one is told the console is stopping (`_Handler.parse_request`)."""
        with self._open_lock:
            self.stopping = True

    def hang_up(self) -> None:
        """Shut every connection a handler still holds, both ways. An idle kept-alive
        connection's handler reads its end and returns; a stream's next write fails, and
        it ends; the browser sees each close at once and its next call dials afresh. A
        handler still waiting on the relay finishes within its patience and answers no one."""
        with self._open_lock:
            held = list(self._open)
        for connection in held:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError as exc:  # its handler closed it meanwhile, or its peer left first
                if exc.errno not in (errno.ENOTCONN, errno.EBADF):
                    raise

    def _mcp_call(self, handler: BaseHTTPRequestHandler) -> dict:
        """What an MCP call through the console runs as: the persona its request names in
        X-NM-Persona, else the console's default persona, as every request here; in the
        console's own home and campaign, with its patience."""
        console = self.console.pinned(handler.headers.get(PERSONA_HEADER))
        return {"home_dir": console.home, "default_persona": console.identity_name,
                "trust": console.trust_arg, "timeout_seconds": console.timeout_s}


class _Handler(BaseHTTPRequestHandler):
    server: _Server
    protocol_version = "HTTP/1.1"
    server_version = f"nostr-mailbox-ui/{__version__}"

    def log_message(self, format: str, *args) -> None:       # noqa: A002 (stdlib name)
        if not self.server.console.quiet:
            sys.stderr.write(redact(f"ui: {self.address_string()} {format % args}") + "\n")

    def parse_request(self) -> bool:
        """The request line and headers, as the stdlib reads them. A request on a
        kept-alive connection once the console is stopping is answered 503 and the
        connection closed: no tab is served by a run that is ending."""
        if not super().parse_request():
            return False
        if self.server.stopping:
            self.close_connection = True
            self._send(HTTPStatus.SERVICE_UNAVAILABLE,
                       json.dumps({"error": STOPPING, "type": Stopping.__name__}).encode(),
                       "application/json; charset=utf-8", {"Connection": "close"})
            return False
        return True

    # ---- plumbing
    def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, value) -> None:
        self._send(status, json.dumps(value, ensure_ascii=False).encode(),
                   "application/json; charset=utf-8")

    def _error(self, status: int, exc: BaseException) -> None:
        if self._streaming:     # a stream already answering cannot answer again: it ends
            sys.stderr.write(redact(f"ui: a room stream ended: {type(exc).__name__}: {exc}")
                             + "\n")
            self.close_connection = True
            return
        self._json(status, {"error": str(exc), "type": type(exc).__name__})

    _streaming = False

    def _chunk(self, data: bytes) -> None:
        """One chunk of a chunked response, sent at once (b"" ends the response)."""
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def _stream(self, console: Console) -> None:
        """`/api/rooms/stream`: Server-Sent Events over a plain fetch, which carries the
        session cookie and X-NM-Token as every call does, so a stream dialled again
        after a drop passes the gate again. First every room's snapshot, then each change as
        it lands (`RoomHub.events`). A comment line goes out whenever the console's relay
        patience passes quietly, so a tab that went away is noticed by the next write and
        its thread ends; so does every stream when the console stops."""
        hub = console.hub()
        listed = hub.summaries()            # starts the lanes; refused here, before any byte
        self.send_response(HTTPStatus.OK)
        for name, value in (("Content-Type", "text/event-stream; charset=utf-8"),
                            ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                            ("Referrer-Policy", "no-referrer"), ("Transfer-Encoding", "chunked")):
            self.send_header(name, value)
        self.end_headers()
        self._streaming = True
        self.close_connection = True

        def say(event: str, payload: dict) -> None:
            data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            self._chunk(f"event: {event}\ndata: {data}\n\n".encode())

        sent: dict[str, int] = {}
        try:
            say("rooms", listed)
            while (events := hub.events(sent, console.timeout_s)) is not None:
                if not events:
                    self._chunk(b": quiet\n\n")
                for event, payload in events:
                    say(event, payload)
            say("stopped", {"reason": "the console is stopping"})
            self._chunk(b"")
        except (BrokenPipeError, ConnectionResetError) as exc:
            # the tab closed or reloaded, or the stopping console shut the connection
            # (`_Server.hang_up`) before its last event went out: the stream ends
            if not console.quiet and not self.server.stopping:
                sys.stderr.write(f"ui: a room stream closed by its tab ({exc})\n")

    def _gate(self, *, write: bool, session: bool = True) -> None:
        """What every API call passes before anything is read or signed: this console's
        Host; a browser session of this run, named by its cookie, and that session's own
        token (`session` False for the one call that makes a session); and, for a write,
        this console's Origin."""
        if self.headers.get("Host") not in self.server.allowed_hosts:
            raise Refused(f"Host {self.headers.get('Host')!r} is not this console; a page "
                          "that reaches loopback under another name is turned away")
        if session:
            held = self.server.console.session_token(
                _cookies(self.headers.get("Cookie")).get(self.server.session_cookie))
            if held is None:
                raise NotSignedIn(
                    "not signed in: this console answers a browser session only, and this "
                    "request carries none of this run. Open the one-time sign-in link "
                    "`crosswire ui` printed when it started; if it was used, or the "
                    "console restarted since, start `crosswire ui` again for a new one")
            given = self.headers.get(TOKEN_HEADER, "")
            if not hmac.compare_digest(given.encode(), held.encode()):
                raise NotSignedIn(
                    f"missing or wrong {TOKEN_HEADER}: a call carries the token its "
                    "browser session was answered with at sign-in, beside the session "
                    "cookie. Open a new sign-in link in this browser")
        if write:
            origin = self.headers.get("Origin")
            if origin is not None and origin not in self.server.origins:
                raise Refused(f"Origin {origin!r} is not this console")
            if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
                raise Refused("a cross-site request is not served")

    def _body(self, *, json_body: bool = True):
        length = self.headers.get("Content-Length")
        if length is None or not length.isdigit():
            raise ConsoleError("a request body needs a Content-Length")
        size = int(length)
        if json_body:
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                raise ConsoleError("send JSON (Content-Type: application/json)")
            if size > MAX_REQUEST_BYTES:
                raise ConsoleError(f"a request is at most {MAX_REQUEST_BYTES:,} bytes (twice the "
                                   f"campaign event cap); this one is {size:,}")
        elif size > MAX_BLOB_BYTES:
            raise ConsoleError(f"a blob is at most {MAX_BLOB_BYTES:,} bytes (the relay's own "
                               f"maxBlobBytes); this one is {size:,}, "
                               f"{100 * size / MAX_BLOB_BYTES:.0f}% of that. Nothing was read")
        raw = self.rfile.read(size)
        if not json_body:
            return raw
        try:
            value = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ConsoleError(f"the body is not JSON: {exc}") from exc
        if not isinstance(value, dict):
            raise ConsoleError("the body is a JSON object")
        return value

    def _serve(self, route, *, write: bool, session: bool = True) -> None:
        """Gate the request, then run `route` on the console pinned to the persona the
        request names, and answer a refusal with its status and its words. A request
        that is not signed in yet (`session` False) names no persona."""
        try:
            self._gate(write=write, session=session)
            route(self.server.console.pinned(self.headers.get(PERSONA_HEADER)
                                             if session else None))
        except NotAuthorized as exc:
            self._error(HTTPStatus.FORBIDDEN, exc)
        except ConsoleError as exc:
            self._error(exc.status, exc)
        except (IdentityError, ProfileError) as exc:
            self._error(HTTPStatus.BAD_REQUEST, exc)
        except (RelayError, BlossomError) as exc:
            self._error(HTTPStatus.BAD_GATEWAY, exc)
        except NostrError as exc:
            self._error(HTTPStatus.BAD_REQUEST, exc)
        except Exception as exc:                # a bug: logged whole, and the page told
            traceback.print_exc(file=sys.stderr)
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, exc)

    # ---- routes
    def _mcp(self) -> bool:
        """Serve the MCP routes (`mcp_http`) when the request is for one of them."""
        if not McpHttp.owns(self.path):
            return False
        self.server.mcp.handle(self)
        return True

    def do_GET(self) -> None:                   # noqa: N802 (stdlib name)
        if self._mcp():
            return
        path = urlsplit(self.path).path
        if path in ("/", "/index.html", *JOIN_PATHS):
            if self.headers.get("Host") not in self.server.allowed_hosts:
                self._error(HTTPStatus.FORBIDDEN, Refused("not this console's Host"))
                return
            console = self.server.console
            try:
                native = console.policy()["native"]
            except NostrError as exc:       # an unreadable declaration: the page dials nothing
                sys.stderr.write(redact(f"ui: serving the page with connect-src 'self' alone, "
                                        f"as the declaration does not load: {exc}") + "\n")
                native = True
            self._send(HTTPStatus.OK, console.page.encode(), "text/html; charset=utf-8",
                       {"Content-Security-Policy": console.native_csp if native
                        else console.csp})
            return
        where, _, sha256 = path.rpartition("/")
        topic = _TOPIC_BLOB.fullmatch(where)
        room = _ROOM.fullmatch(path)
        if path == "/api/rooms":
            self._serve(lambda c: self._json(200, {**c.hub().summaries(),
                                                   "policy": c.policy()}), write=False)
        elif path == "/api/rooms/stream":
            self._serve(self._stream, write=False)
        elif room and room.group(2) == "messages":
            query = {k: v[-1] for k, v in parse_qs(urlsplit(self.path).query).items()}
            self._serve(lambda c: self._json(200, c.hub().messages(unquote(room.group(1)),
                                                                   query)), write=False)
        elif room and room.group(2) in _ROOM_INSPECTS:
            name, read = unquote(room.group(1)), room.group(2)
            self._serve(lambda c: self._json(200, getattr(c.hub(), read)(name)), write=False)
        elif path == "/api/vault":
            self._serve(lambda c: self._json(200, c.custody()), write=False)
        elif path == "/api/state":
            self._serve(lambda c: self._json(200, c.state()), write=False)
        elif path == "/api/relay-info":
            self._serve(lambda c: self._json(200, c.relay_info()), write=False)
        elif path == "/api/topics":
            self._serve(lambda c: self._json(200, c.topics()), write=False)
        elif path == "/api/invites":
            self._serve(lambda c: self._json(200, c.invites()), write=False)
        elif path == "/api/pair":
            self._serve(lambda c: self._json(200, self._pair(c)), write=False)
        elif path == SESSION_PATH:
            self._error(HTTPStatus.METHOD_NOT_ALLOWED,
                        ConsoleError(f"a sign-in code is spent with POST {SESSION_PATH}"))
        elif where == "/api/blob" or topic:
            def blob(c: Console) -> None:
                if not _SHA256.fullmatch(sha256):
                    raise ConsoleError(f"{sha256!r} is not a sha256 in lowercase hex")
                data, epoch = c.blob_get(sha256, topic.group(1) if topic else None)
                opened = {} if epoch is None else {"X-NM-Epoch": str(epoch)}
                self._send(HTTPStatus.OK, data, "application/octet-stream",
                           {"X-Digest-Verified": "sha256", **opened})
            self._serve(blob, write=False)
        else:
            self._error(HTTPStatus.NOT_FOUND, ConsoleError(f"nothing at {path}"))

    do_HEAD = do_GET

    _POSTS = {"/api/sign": Console.sign, "/api/nip44": Console.nip44,
              "/api/join": Console.join, "/api/invite": Console.invite,
              "/api/topic/create": Console.topic_create, "/api/topic/grant": Console.topic_grant,
              "/api/topic/revoke": Console.topic_revoke,
              "/api/topic/export": Console.topic_export,
              "/api/persona": Console.persona,
              "/api/post": Console.post, "/api/ack": Console.ack}

    def do_POST(self) -> None:                  # noqa: N802 (stdlib name)
        if self._mcp():
            return
        path = urlsplit(self.path).path
        if path == SESSION_PATH:
            self._serve(self._sign_in, write=True, session=False)
            return
        topic = _TOPIC_BLOB.fullmatch(path)
        if path == "/api/blob" or topic:
            def put(c: Console) -> None:
                kind = self.headers.get("Content-Type") or "application/octet-stream"
                self._json(200, c.blob_put(self._body(json_body=False), kind,
                                           topic.group(1) if topic else None))
            self._serve(put, write=True)
            return
        room = _ROOM.fullmatch(path)
        if room and room.group(2) in ("post", "ack"):
            name, act = unquote(room.group(1)), room.group(2)
            self._serve(lambda c: self._json(200, getattr(c.hub(), act)(name, self._body())),
                        write=True)
            return
        method = self._POSTS.get(path)
        invited = _TOPIC_INVITE.fullmatch(path)
        if invited:
            def method(c: Console, body: dict) -> dict:
                return c.topic_invite(invited.group(1), body)
        if method is None:
            self._error(HTTPStatus.NOT_FOUND, ConsoleError(f"nothing at {path}"))
            return
        self._serve(lambda c: self._json(200, method(c, self._body())), write=True)

    def _sign_in(self, console: Console) -> None:
        """`POST /api/session`: spend a one-time sign-in code. The answer sets the
        session cookie (HttpOnly, so no script reads it; SameSite=Strict, so no other
        site's request carries it; no lifetime, so it ends with the browser's session
        at the latest, and with this process at the soonest) and carries the session's
        bridge token, which the page sends back as X-NM-Token on every call. Nothing
        here is answered to a request that is not this console's own page: the gate held
        Host, Origin and Sec-Fetch-Site before the code was read."""
        cookie, token = console.sign_in(self._body().get("code"))
        self._send(HTTPStatus.OK, json.dumps({"token": token, "header": TOKEN_HEADER}).encode(),
                   "application/json; charset=utf-8",
                   {"Set-Cookie": f"{self.server.session_cookie}={cookie}; Path=/; HttpOnly; "
                                  "SameSite=Strict"})

    def _pair(self, console: Console) -> dict:
        """Pair Coding Agent's MCP block: first the one URL an MCP client is handed
        (`magic_mcp_url`, which carries this home's bearer in its path, and its OpenAPI
        document for a GPT Action with Authentication: None), then the plain URL a
        client signs in to by OAuth itself. The bearer acts as any persona of this home,
        so it leaves this process only when whoever started the console said so."""
        if not console.root.allow_pair:
            raise Refused(
                "/api/pair is off: it answers this home's MCP bearer inside a URL, and "
                "whoever holds that acts as any persona of this home. Start the console "
                f"with --allow-pair (or {ALLOW_PAIR_ENV}=1) to let a signed-in browser "
                f"read it; without it, an MCP client signs in by OAuth at {MCP}, or reads "
                f"the bearer from {console.home / TOKEN_FILE} itself")
        origin = f"http://{self.headers.get('Host')}"   # one of allowed_hosts: the gate held
        magic = capability_url(origin, self.server.mcp.token)
        return {"magic_mcp_url": magic, "magic_openapi_url": magic + OPENAPI,
                "mcp_url": origin + MCP, "openapi_url": origin + OPENAPI,
                "oauth_metadata": origin + WELL_KNOWN_SERVER,
                "token_file": str(console.home / TOKEN_FILE),
                "persona": console.identity_name,
                "note": "magic_mcp_url is the bearer: whoever holds it acts as any persona "
                        "of this home. mcp_url alone makes an MCP client sign in by OAuth, "
                        "as the persona picked on this console's consent card"}

    def _mcp_only(self) -> None:
        """DELETE and OPTIONS: MCP's (a session's end, a CORS preflight), nothing else's."""
        if not self._mcp():
            self._error(HTTPStatus.NOT_FOUND,
                        ConsoleError(f"nothing at {urlsplit(self.path).path} for {self.command}"))

    do_DELETE = do_OPTIONS = _mcp_only          # noqa: N815 (stdlib names)


class ConsoleServer:
    """The console on a background thread: `start()`, `url`, `stop()`. Port 0 picks a
    free port, which is how the witnesses run it."""

    def __init__(self, console: Console, *, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
        if not is_loopback(host):
            raise Refused(f"{host!r} is not a loopback address. This console signs as "
                          "your key for whoever loads its page, so it listens on "
                          "127.0.0.1, ::1 or localhost only")
        self.console = console
        self._server = _Server((host, port), console)
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        name="nostr-mailbox-ui", daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{'[' + host + ']' if ':' in str(host) else host}:{port}"

    def sign_in_url(self) -> str:
        """A fresh one-time sign-in link for one browser (`Console.sign_in_code`): the
        console's address with the code in its fragment, which the browser keeps to
        itself and the page spends at once."""
        return f"{self.url}/#{BOOT_FRAGMENT}={self.console.sign_in_code()}"

    def start(self) -> ConsoleServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        """Stop at once, and leave no connection of this run behind. Requests are turned
        away first, so a tab's redial cannot start a room lane after the lanes stopped;
        then every room stream is woken (it sends `stopped` and ends) and every MCP stream
        ends; then the listener closes, and every connection still open, a kept-alive one
        included, is shut (`_Server.hang_up`). A tab sees its stream drop when stop()
        begins, and its redial reaches the console's next run or nothing, never this
        one. Stopping twice is stopping once."""
        self._server.begin_stop()
        self.console.close()                    # the room lanes end, and their streams
        self._server.mcp.close()                # its open streams end, and their threads
        self._server.shutdown()
        self._server.server_close()
        self._server.hang_up()
        self._thread.join()

    def __enter__(self) -> ConsoleServer:
        return self.start()

    def __exit__(self, *exc_info) -> None:
        self.stop()


def serve(args) -> dict:
    """`nostr-mailbox ui`: serve until Ctrl-C. Prints one JSON line when it is up."""
    console = Console(base=args.home, identity=args.identity, trust_path=args.trust,
                      timeout_s=args.timeout_seconds,
                      allow_pair=transport.enabled(ALLOW_PAIR_ENV, args.allow_pair))
    server = ConsoleServer(console, host=args.host, port=args.port).start()
    ident = console.identity()
    link = server.sign_in_url()
    print(json.dumps({"serving": server.url,
                      "sign_in": link,
                      "sign_in_note": "open this link once, in the browser that will use "
                                      "the console: it signs that browser in and is spent. "
                                      "Without it the console serves a page that can do "
                                      "nothing. A restart prints a new one",
                      "npub": ident.npub if ident else None,
                      "trust_file": str(console.trust_path),
                      "campaign": (t.campaign if (t := console.trust()) else None),
                      "mcp": server.url + "/mcp",
                      "mcp_token_file": str(console.home / TOKEN_FILE),
                      "allow_pair": console.allow_pair,
                      "stop": "Ctrl-C"}), flush=True)
    if args.open:
        webbrowser.open(link)
    try:
        with contextlib.suppress(KeyboardInterrupt):    # Ctrl-C is how this command ends
            threading.Event().wait()
    finally:
        server.stop()
    return {"stopped": server.url}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"port to listen on (default {DEFAULT_PORT}; 0 picks a free one)")
    parser.add_argument("--host", default=DEFAULT_HOST,
                        help=f"loopback address to bind (default {DEFAULT_HOST})")
    parser.add_argument("--open", action="store_true",
                        help="open the console in a browser, signed in: the one-time "
                             "sign-in link is handed to the system's browser launcher")
    parser.add_argument("--allow-pair", action="store_true",
                        help="let a signed-in browser read /api/pair, the URL that carries "
                             f"this home's MCP bearer (or {ALLOW_PAIR_ENV}=1; off by default: "
                             "that bearer acts as any persona of this home)")


def main(argv: list[str] | None = None) -> int:
    """`python -m nostr_mailbox.console.server`: the same as `nostr-mailbox ui`."""
    from ..cli.commands import IDENTITY_ENV, TRUST_ENV, _patience
    ap = argparse.ArgumentParser(prog="python -m nostr_mailbox.console.server", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--trust", default=os.environ.get(TRUST_ENV))
    ap.add_argument("--identity", default=os.environ.get(IDENTITY_ENV) or DEFAULT_NAME)
    ap.add_argument("--home", default=None)
    ap.add_argument("--timeout-seconds", type=_patience, default=DEFAULT_WAIT_S)
    add_arguments(ap)
    args = ap.parse_args(argv)
    try:
        print(json.dumps(serve(args)))
    except NostrError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:              # the port is taken, the page is missing
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

__all__ = ["AUTH_KIND", "BLOSSOM_AUTH_KIND", "CONSOLE_KINDS", "Console", "ConsoleServer",
           "GRANT_MODES", "INVITE_CLAIM_KIND", "KEYRING_KIND", "NotSignedIn", "ROLES", "RoomHub",
           "Stopping",
           "TopicDesk",
           "TopicSession", "TopicState", "gift_wrap", "parse_keyring", "role_of", "serve",
           "ticket_digest", "topic_state", "unwrap"]
