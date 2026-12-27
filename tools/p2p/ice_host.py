"""A second, explicitly pinned host ICE address on the recipient's interface.

The registration address, the server, the interfaces and the pinned process's
socket list are local facts, never input from a remote candidate. No packets
are sent. Never add a port from a wildcard, connected or different socket.
"""
from ipaddress import IPv6Address
import socket


MASK = 'ffff:ffff:ffff:ffff::'


def valid(local, secondary):
    return (isinstance(local, IPv6Address) and isinstance(secondary, IPv6Address)
            and not local.scope_id and not secondary.scope_id and local != secondary
            and local.packed[:8] == secondary.packed[:8] and any(secondary.packed[8:])
            and (local.packed[0] & 0xe0 == 0x20 or local.packed[0] == 0xfd))


def members(interfaces, local):
    groups = []
    for name, entries in interfaces.items():
        ips = [IPv6Address(r.address.split('%')[0]) for r in entries
               if r.family == socket.AF_INET6 and r.netmask
               and IPv6Address(r.netmask.split('%')[0]) == IPv6Address(MASK)]
        if local in ips:
            groups.append((name, [ip for ip in ips if ip == local or valid(local, ip)]))
    if len(groups) != 1:
        return None, []
    return groups[0]


def source(ips):
    """Same source-selection query as rustdesk-org/webrtc 49c89bd, ice/src/util."""
    if len(ips) < 2:
        return None
    first = int(ips[0])
    dest = next((IPv6Address(first ^ (1 << bit)) for bit in range(64)
                 if IPv6Address(first ^ (1 << bit)) not in ips), None)
    if dest is None:
        return None
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(('::', 0))
            s.connect((str(dest), 53))
            return IPv6Address(s.getsockname()[0])
    except OSError:
        return None


def select_pin(interfaces, local, server, pick=source):
    name, ips = members(interfaces, local)
    if not name or len(ips) < 2:
        return None
    chosen = pick(ips)
    if chosen not in ips or chosen == server or not valid(local, chosen):
        return None
    return name, chosen


def sample(interfaces, rows, local, server, pin, pick=source):
    if not pin or select_pin(interfaces, local, server, pick) != pin:
        raise ValueError('Host ICE interface or selected address changed')
    _, ip = pin
    ports = sorted({r.laddr.port for r in rows if r.family == socket.AF_INET6
                    and r.type == socket.SOCK_DGRAM and r.laddr and not r.raddr
                    and 1024 <= r.laddr.port <= 65535 and IPv6Address(r.laddr.ip) == ip})
    return dict(ip=str(ip), udp=ports)
