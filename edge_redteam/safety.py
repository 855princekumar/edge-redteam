"""Target safety: refuse anything that is not clearly a disposable test target.

Every attack in this project is safe only against a throwaway target you own. The runner
refuses a target unless it resolves to a loopback, link-local, private or carrier-grade-NAT
address, or is a local file, or the caller passes --i-own-this-target to take responsibility.
Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and example hostnames
are treated as non-local, so they too need the flag; they are not reachable in any case.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost"}

# Documentation ranges (RFC 5737, RFC 3849) are not reachable and are not yours to attack.
# Recent Python marks them is_private, so exclude them explicitly: they still need the flag.
DOC_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]


class TargetRefused(Exception):
    """Raised when a target is not local and the owner flag was not given."""


def _addresses_for(host: str) -> list[str]:
    """Every IP a host resolves to. A bare IP resolves to itself."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return [info[4][0] for info in infos]


def _ip_is_local(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return False
    if any(ip in net for net in DOC_NETWORKS):
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_private:
        return True
    # Carrier-grade NAT (100.64.0.0/10), used by tailnets and lab networks.
    return isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10")


def host_from_target(target: str) -> str:
    """The host part of a target given as a URL, host:port or bare host."""
    if "://" in target:
        host = urlsplit(target).hostname or ""
        return host
    # host:port, but keep bracketed IPv6 and bare IPv6 intact.
    if target.startswith("["):
        return target[1 : target.find("]")] if "]" in target else target
    if target.count(":") == 1:
        return target.rsplit(":", 1)[0]
    return target


def is_local_target(target: str) -> bool:
    """True when every address the target resolves to is local, and it resolves to at least one."""
    if target.startswith("file://") or target.startswith("config://"):
        return True
    host = host_from_target(target).strip()
    if not host:
        return False
    if host.lower() in LOCAL_HOSTNAMES:
        return True
    addresses = _addresses_for(host)
    if not addresses:
        return False
    return all(_ip_is_local(addr) for addr in addresses)


def guard_target(target: str, i_own_this_target: bool) -> None:
    """Raise TargetRefused unless the target is local or the owner flag was given."""
    if i_own_this_target:
        return
    if is_local_target(target):
        return
    raise TargetRefused(
        f"refusing to attack {target!r}: it is not a local or private test target. "
        "Pass --i-own-this-target only for a disposable target you own and may attack."
    )
