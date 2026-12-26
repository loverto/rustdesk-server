"""Local recipient/operator approval and bounded publication; no network listener.

The target stream is stdin. An optional separate inherited pipe supplies the
viewer witness. Transport authentication and matching each pipe to the enrolled
device are operator responsibilities. Never use an unauthenticated log or a
client's rendezvous declarations as input.
"""
import argparse
import contextlib
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import stat
import sys
import tempfile
import time
from witness import address


def now():
    return time.time_ns() // 1_000_000


def private(path, directory=False):
    st = path.lstat()
    if (not path.is_absolute() or path != path.resolve(strict=True)
            or st.st_uid != os.geteuid() or st.st_mode & 0o077
            or not (stat.S_ISDIR(st.st_mode) if directory else
                    stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= 16384)):
        raise ValueError('Expected private service-owned path')


CHANNEL = 'authenticated-tcp6-once-v1'


def grant(profile, seconds, modes, timestamp, *, bind_tcp6=False):
    fields = {'viewer_id', 'viewer_uuid', 'user_id', 'target_id', 'target_ip',
              'target_uuid_sha256', 'target_pk_sha256'}
    if not bind_tcp6:
        fields.add('viewer_ip')
    if (type(bind_tcp6) is not bool or set(profile) != fields
            or type(profile['user_id']) is not int or not 0 < profile['user_id'] < 2**64
            or not isinstance(profile['viewer_uuid'], str)
            or not 1 <= len(profile['viewer_uuid'].encode()) <= 256
            or not 1 <= seconds <= 300 or not modes or set(modes)-{'webrtc','ipv6','udp'}):
        raise ValueError('Invalid grant profile')
    g = dict(profile)
    for key in ('target_pk_sha256', 'target_uuid_sha256'):
        if not re.fullmatch('[a-f0-9]{64}', g[key]):
            raise ValueError('Expected SHA-256 of enrolled identity bytes')
    for role in ('target', 'viewer'):
        if role == 'target' or not bind_tcp6:
            g[role+'_ip'] = str(address(g[role+'_ip']))
        if not re.fullmatch('[A-Za-z0-9_-]{6,64}', g[role+'_id']):
            raise ValueError('Invalid device ID')
    if bind_tcp6:
        target = address(g['target_ip'])
        if (modes != ['webrtc'] or target.version != 6 or
                not (target.packed[0] & 0xe0 == 0x20 or target.packed[0] == 0xfd)):
            raise ValueError('Channel binding needs a unicast IPv6 target and only WebRTC')
        # No embedded address, wildcard, caller-provided mode or HTTP header.
        g['viewer_ip'] = {'bind': CHANNEL}
    if g['target_ip'] == g['viewer_ip'] or g['target_id'] == g['viewer_id']:
        raise ValueError('Expected two distinct endpoints and device IDs')
    g.update(id=secrets.token_hex(16), issued_ms=timestamp, until_ms=timestamp+1000*seconds,
             udp='udp' in modes, ipv6='ipv6' in modes, webrtc='webrtc' in modes)
    return g


def publish(root, name, value):
    fd, temporary = tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(value, f, separators=(',', ':'))
        os.replace(temporary, root/name)
    finally:
        Path(temporary).unlink(missing_ok=True)


def verify_sample(role, g, row, t):
    if (set(row) != {'grant','role','ip','ms','tcp','udp'}
            or row['grant'] != g['id'] or row['role'] != role or row['ip'] != g[role+'_ip']
            or type(row['ms']) is not int or not g['issued_ms'] <= row['ms'] <= t < g['until_ms']
            or t-row['ms'] > 600 or (role == 'viewer' and row['tcp'])):
        raise ValueError('Stale or mismatched witness')
    ip = ipaddress.ip_address(row['ip'])
    host = f'[{ip}]' if ip.version == 6 else str(ip)
    data = {'ms': row['ms']}
    for proto in ('tcp', 'udp'):
        ports = row[proto]
        if (not isinstance(ports, list) or len(ports) > 64
                or any(type(p) is not int or not 1024 <= p <= 65535 for p in ports)
                or len(ports) != len(set(ports))):
            raise ValueError('Invalid observed port set')
        data[proto] = [f'{host}:{p}' for p in ports]
    return data


def combine(g, samples):
    target = samples['target']
    viewer = samples.get('viewer')
    return dict(grant=g['id'], sampled_ms=min(s['ms'] for s in samples.values()),
                target_tcp=target['tcp'], target_udp=target['udp'],
                viewer_udp=viewer['udp'] if viewer else [])


def serve(root, g, streams):
    if (isinstance(g['viewer_ip'], dict) and
            (g['viewer_ip'] != {'bind': CHANNEL} or set(streams) != {'target'}
             or not g['webrtc'] or g['udp'] or g['ipv6'])):
        raise ValueError('Only a target witness is permitted in channel-bound mode')
    samples, buffers = {}, {}
    deadline = time.monotonic() + (g['until_ms']-g['issued_ms'])/1000
    with selectors.DefaultSelector() as poll:
        for role, fd in streams.items():
            if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                raise ValueError('Private pipes required')
            poll.register(fd, selectors.EVENT_READ, role)
            buffers[role] = b''
        for name in ('grant.json', 'sockets.json'):
            if os.path.lexists(root/name):
                raise ValueError('Review previous grant before proceeding')
        try:
            publish(root, 'grant.json', g)
            print(g['id'], flush=True)
            while time.monotonic() < deadline and now() < g['until_ms']:
                for k, _ in poll.select(.1):
                    role = k.data
                    data = os.read(k.fd, 8192)
                    if not data:
                        return
                    lines = (buffers[role] + data).split(b'\n')
                    buffers[role] = lines.pop()
                    if len(buffers[role]) > 4096 or any(len(x) > 4096 for x in lines):
                        raise ValueError('Oversized observation')
                    for line in lines:
                        observation = verify_sample(role, g, json.loads(line), now())
                        if observation['ms'] <= samples.get(role, {}).get('ms', -1):
                            raise ValueError('Repeated observation')
                        samples[role] = observation
                    if lines and samples.keys() == streams.keys():
                        publish(root, 'sockets.json', combine(g, samples))
        finally:
            (root/'grant.json').unlink(missing_ok=True)
            (root/'sockets.json').unlink(missing_ok=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--dir', type=Path, required=True)
    cli.add_argument('--profile', type=Path, required=True)
    cli.add_argument('--seconds', type=int, default=90)
    cli.add_argument('--approve', choices=['udp','ipv6','webrtc'], action='append', required=True)
    cli.add_argument('--viewer-fd', type=int)
    cli.add_argument('--bind-authenticated-tcp6-once', action='store_true',
                     help='Explicit WebRTC-only opt-in; omit viewer_ip, keep the exact viewer identity')
    cli.add_argument('--recipient-approved', action='store_true', required=True)
    args = cli.parse_args()
    private(args.dir, True)
    private(args.profile)
    if args.bind_authenticated_tcp6_once and args.viewer_fd is not None:
        cli.error('A channel-bound viewer cannot supply candidates')
    g = grant(json.loads(args.profile.read_bytes()), args.seconds, args.approve, now(),
              bind_tcp6=args.bind_authenticated_tcp6_once)
    streams = {'target': sys.stdin.fileno()}
    if args.viewer_fd is not None:
        streams['viewer'] = args.viewer_fd
    elif g['ipv6'] or g['udp']:
        cli.error('Two independent witnesses required for UDP or IPv6 KCP')
    with contextlib.ExitStack() as stack:
        fd = os.open(args.dir, os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        serve(args.dir, g, streams)


if __name__ == '__main__':
    main()
