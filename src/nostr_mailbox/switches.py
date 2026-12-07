"""Policy switches set in the environment: CROSSWIRE_VPN_ONLY, CROSSWIRE_REQUIRE_ENCRYPTION,
CROSSWIRE_MCP_ALLOW_OPERATOR, CROSSWIRE_UI_ALLOW_PAIR. Each is 0 or 1. Any other value is
refused, never read as off: a policy somebody meant to turn on must not fail open on a
typo."""
import os

from .errors import NostrError


def enabled(name: str, configured: bool = False) -> bool:
    """Whether `name` is on: `configured` (what a declaration or a flag said), or 1 in
    the environment. The environment can turn a switch on, never off."""
    value = os.environ.get(name, "0")
    if value not in ("0", "1"):
        raise NostrError(f"{name} must be 0 or 1")
    return configured or value == "1"
