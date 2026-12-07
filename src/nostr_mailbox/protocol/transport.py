"""Outbound TCP policy shared by the relay WebSocket and both HTTP clients."""
import http.client
import ipaddress
import os
import socket
import time

from ..errors import NostrError

_LOOPBACK = tuple(map(ipaddress.ip_network, ("127.0.0.0/8", "::1/128")))
_NETWORKS = _LOOPBACK + tuple(map(ipaddress.ip_network, (
    "100.64.0.0/10", "fd7a:115c:a1e0::/48",
)))


def enabled(name: str, configured: bool = False) -> bool:
    value = os.environ.get(name, "0")
    if value not in ("0", "1"):
        raise NostrError(f"{name} must be 0 or 1")
    return configured or value == "1"


def _within(address: str, networks) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in networks)


def _allowed(address: str) -> bool:
    return _within(address, _NETWORKS)


def _loopback(address: str) -> bool:
    return _within(address, _LOOPBACK)


def dial(address, timeout: float, source_address=None, *, vpn_only: bool = False,
         loopback_only: bool = False) -> socket.socket:
    """A TCP socket to `address`. Under VPN-only policy every address the name resolves
    to must be loopback or on the corporate VPN. `loopback_only` is the caller's
    cleartext condition (a `localhost` URL without allow_cleartext): every address must
    then be loopback, whatever the policy, so a resolver cannot move that cleartext
    onto another host. Either way only a numeric address from the checked answer is
    dialled."""
    vpn = enabled("CROSSWIRE_VPN_ONLY", vpn_only)
    if not vpn and not loopback_only:
        return socket.create_connection(address, timeout, source_address)

    host, port = address
    deadline = time.monotonic() + timeout
    targets = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    accept, why = ((_loopback, "loopback: cleartext was allowed only for a loopback host")
                   if loopback_only else
                   (_allowed, "loopback or on the corporate VPN"))
    if not targets or any(family not in (socket.AF_INET, socket.AF_INET6)
                          or not accept(addr[0]) for family, _, _, _, addr in targets):
        policy = "VPN-only transport" if vpn else "cleartext transport"
        raise NostrError(f"{policy} refused {host}: every address must be {why}")

    last_error = None
    for family, kind, proto, _, addr in targets:
        sock = socket.socket(family, kind, proto)
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("VPN dial deadline passed")
            sock.settimeout(remaining)
            if source_address:
                sock.bind(source_address)
            sock.connect(addr)  # numeric sockaddr from the checked answer, never the hostname
            if sock.getpeername()[:2] != addr[:2]:
                raise NostrError("transport refused an unexpected socket peer")
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()
        except BaseException:
            sock.close()
            raise
    raise last_error


def http_connection(scheme: str, host: str, port: int | None, timeout: float, *,
                    vpn_only: bool, loopback_only: bool = False) -> http.client.HTTPConnection:
    cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = cls(host, port, timeout=timeout)
    # HTTPConnection and HTTPSConnection both use this factory before HTTP or TLS.
    # Leave host intact for Host, certificate verification and TLS SNI.
    conn._create_connection = lambda *args: dial(*args, vpn_only=vpn_only,
                                                 loopback_only=loopback_only)
    return conn
