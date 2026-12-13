"""Outbound TCP policy shared by the relay WebSocket and both HTTP clients."""
import http.client
import ipaddress
import socket
import time

from ..errors import NostrError
from ..switches import enabled

_LOOPBACK = tuple(map(ipaddress.ip_network, ("127.0.0.0/8", "::1/128")))
_NETWORKS = _LOOPBACK + tuple(map(ipaddress.ip_network, (
    "100.64.0.0/10", "fd7a:115c:a1e0::/48",
)))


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


def parse_ip_port(
    value: str, what: str, *, loopback_only: bool = False, vpn_only: bool = False,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int, str]:
    """Parse a numeric `ip:port` or `[ipv6]:port` endpoint. Hostnames are refused so DNS
    can never redirect a pinned private endpoint."""
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        raise NostrError(f"{what} must be a numeric ip:port (or [ipv6]:port), got {value!r}")
    if value.startswith("["):
        host_part, sep, port_part = value[1:].partition("]:")
        if not sep:
            raise NostrError(f"{what} {value!r} must be [ipv6]:port")
    else:
        host_part, sep, port_part = value.rpartition(":")
        if not sep or ":" in host_part:
            raise NostrError(f"{what} {value!r} must be ip:port (bracket IPv6 as [ipv6]:port)")
    try:
        ip = ipaddress.ip_address(host_part)
    except ValueError as exc:
        raise NostrError(
            f"{what} {value!r} must name a numeric IP address, not a hostname"
        ) from exc
    if not port_part.isdigit():
        raise NostrError(f"{what} {value!r} has an invalid port")
    port = int(port_part)
    if not 1 <= port <= 65535:
        raise NostrError(f"{what} {value!r} port must be between 1 and 65535")
    if loopback_only and not _loopback(str(ip)):
        raise NostrError(f"{what} refused {value!r}: address must be loopback")
    if vpn_only and not _allowed(str(ip)):
        raise NostrError(
            f"{what} refused {value!r}: address must be loopback or on the corporate VPN"
        )
    canonical = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    return ip, port, canonical


def dial(address, timeout: float, source_address=None, *, vpn_only: bool = False,
         loopback_only: bool = False, dial_address: str | None = None) -> socket.socket:
    """A TCP socket to `address`. Under VPN-only policy every address dialled must be
    loopback or on the corporate VPN. `loopback_only` is the caller's cleartext condition
    (a `localhost` URL without allow_cleartext): every address must then be loopback,
    whatever the policy, so a resolver cannot move that cleartext onto another host.

    When `dial_address` (a numeric `ip:port` or `[ipv6]:port`) is set, DNS is skipped and
    that numeric endpoint is dialled directly while callers keep `address[0]` for TLS SNI,
    certificate verification, and HTTP `Host`."""
    vpn = enabled("CROSSWIRE_VPN_ONLY", vpn_only)
    if dial_address is None and not vpn and not loopback_only:
        return socket.create_connection(address, timeout, source_address)

    host, port = address
    deadline = time.monotonic() + timeout
    accept, why = ((_loopback, "loopback: cleartext was allowed only for a loopback host")
                   if loopback_only else
                   (_allowed, "loopback or on the corporate VPN"))
    policy = "VPN-only transport" if vpn else "cleartext transport"

    if dial_address is not None:
        target_ip, target_port, _ = parse_ip_port(dial_address, "dial_address")
        if (vpn or loopback_only) and not accept(str(target_ip)):
            raise NostrError(f"{policy} refused {dial_address}: every address must be {why}")
        family = socket.AF_INET6 if target_ip.version == 6 else socket.AF_INET
        sockaddr = (
            (str(target_ip), target_port, 0, 0)
            if target_ip.version == 6
            else (str(target_ip), target_port)
        )
        targets = [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, sockaddr)]
    else:
        resolved = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        if not resolved or any(family not in (socket.AF_INET, socket.AF_INET6)
                               or not accept(addr[0]) for family, _, _, _, addr in resolved):
            raise NostrError(f"{policy} refused {host}: every address must be {why}")
        targets = [(family, kind, proto, addr) for family, kind, proto, _, addr in resolved]

    last_error = None
    for family, kind, proto, addr in targets:
        sock = socket.socket(family, kind, proto)
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("dial deadline passed")
            sock.settimeout(remaining)
            if source_address:
                sock.bind(source_address)
            sock.connect(addr)  # numeric sockaddr from the checked answer, never the hostname
            if sock.getpeername()[:2] != addr[:2]:
                raise NostrError("transport refused an unexpected socket peer")
            sock.settimeout(timeout)
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()
        except BaseException:
            sock.close()
            raise
    raise last_error


def http_connection(scheme: str, host: str, port: int | None, timeout: float, *,
                    vpn_only: bool, loopback_only: bool = False,
                    dial_address: str | None = None) -> http.client.HTTPConnection:
    cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = cls(host, port, timeout=timeout)
    # HTTPConnection and HTTPSConnection both use this factory before HTTP or TLS.
    # Leave host intact for Host, certificate verification and TLS SNI.
    conn._create_connection = lambda *args: dial(*args, vpn_only=vpn_only,
                                                 loopback_only=loopback_only,
                                                 dial_address=dial_address)
    return conn
