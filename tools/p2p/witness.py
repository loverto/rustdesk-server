"""Short-lived local RustDesk socket witness for a recipient-approved pair.

No remote interface or process discovery. Run in the account owning the
specified stock process, with a trusted executable pin. Only local sockets
are emitted. The operator supplies an authenticated private output channel.
"""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
import time


def address(text):
    ip = ipaddress.ip_address(text)
    if (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local
            or getattr(ip, 'scope_id', None) or getattr(ip, 'ipv4_mapped', None)):
        raise ValueError("Ineligible address")
    return ip


def local_ports(rows, local, server, server_port):
    """Return ports only. Never project an internal address to an external NAT."""
    import socket
    tcp, udp = set(), set()
    for row in rows:
        if not row.laddr or not 1024 <= row.laddr.port <= 65535:
            continue
        bound = ipaddress.ip_address(row.laddr.ip)
        if bound.version != local.version or (bound != local and not bound.is_unspecified):
            continue
        if row.type == socket.SOCK_STREAM and row.status == 'ESTABLISHED':
            if (bound == local and row.raddr and row.raddr.port == server_port
                    and ipaddress.ip_address(row.raddr.ip) == server):
                tcp.add(row.laddr.port)
        elif row.type == socket.SOCK_DGRAM:
            if not row.raddr or ipaddress.ip_address(row.raddr.ip) != server:
                udp.add(row.laddr.port)
    return sorted(tcp), sorted(udp)


def pin_process(process, path, expected):
    path = path.resolve(strict=True)
    if path.name.lower() not in ('rustdesk', 'rustdesk.exe'):
        raise ValueError("Expected stock RustDesk")
    if Path(process.exe()).resolve(strict=True) != path:
        raise ValueError("Wrong process")
    digest = hashlib.sha256()
    with path.open('rb') as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b''):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise ValueError("Wrong executable pin")
    return path


def main():
    import psutil
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--pid', required=True, type=int)
    cli.add_argument('--exe', required=True, type=Path)
    cli.add_argument('--sha256', required=True)
    cli.add_argument('--grant', required=True)
    cli.add_argument('--local', required=True, type=address)
    cli.add_argument('--hbbs', required=True, type=address)
    cli.add_argument('--port', type=int, default=21116)
    cli.add_argument('--seconds', type=int, default=90)
    cli.add_argument('--role', required=True, choices=['viewer', 'target'])
    args = cli.parse_args()
    if (not re.fullmatch('[0-9a-f]{32}', args.grant) or not 1 <= args.seconds <= 300
            or args.local == args.hbbs or not 1 <= args.port <= 65535 or args.pid <= 0):
        cli.error('Invalid grant or observation settings')
    if sys.stdout.isatty():
        cli.error('Use an authenticated private pipe, not a terminal')
    proc = psutil.Process(args.pid)
    exe = pin_process(proc, args.exe, args.sha256)
    # A wildcard binding is relevant only on an address assigned to this host.
    end = time.monotonic() + args.seconds
    while time.monotonic() < end:
        start = time.time_ns() // 1_000_000
        if not proc.is_running() or Path(psutil.Process(args.pid).exe()).resolve(strict=True) != exe:
            raise ValueError('Process changed')
        local = {ipaddress.ip_address(n.address.split('%')[0])
                 for group in psutil.net_if_addrs().values() for n in group
                 if n.family.name in ('AF_INET', 'AF_INET6')}
        if args.local not in local:
            raise ValueError('Local address unavailable')
        tcp, udp = local_ports(proc.net_connections(kind='inet'), args.local, args.hbbs, args.port)
        if not proc.is_running():
            break
        print(json.dumps(dict(grant=args.grant, role=args.role, ip=str(args.local), ms=start,
                              tcp=tcp if args.role == 'target' else [], udp=udp)), flush=True)
        time.sleep(.025)


if __name__ == '__main__':
    main()
