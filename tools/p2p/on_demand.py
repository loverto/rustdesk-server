"""Explicitly delegated WebRTC signaling for one reviewed pair, over private IPC.

No entry point, network listener, account lookup, desktop access or startup
hook. The caller must supply a fixed, independently reviewed enrollment, a
live recheck and an authenticated duplex pipe to the enrolled recipient.
"""
import contextlib
import fcntl
import ipaddress
import json
import os
import select
import socket
import struct
import tempfile
import time
from pathlib import Path

import approve
import ios_viewer


def require(ok):
    if not ok:
        raise ValueError('Invalid or withdrawn recipient delegation')


def send(fd, message):
    data = message + b'\n'
    require(len(data) <= 4096 and os.write(fd, data) == len(data))


def receive(fd, timeout, *, control=False):
    end = time.monotonic() + timeout
    buf = b''
    while not buf.endswith(b'\n'):
        remaining = end - time.monotonic()
        require(remaining > 0 and select.select([fd], [], [], remaining)[0])
        # E (cleanup) can immediately precede G (next offer) or X (expiry)
        # on a stream. Read exactly one short command. Observations in the
        # other direction must still be lockstep: no queued sample batch.
        data = os.read(fd, 1 if control else 4096)
        if not data:
            raise EOFError
        buf += data
        require(len(buf) <= (256 if control else 4096) and b'\n' not in buf[:-1])
    return buf[:-1]


def inode(path):
    s = path.lstat()
    return s.st_dev, s.st_ino


def remove(path, expected):
    require(inode(path) == expected)
    path.unlink()


@contextlib.contextmanager
def listener(root):
    approve.private(root, True)
    path = root/'request.sock'
    with contextlib.ExitStack() as cleanup:
        fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
        cleanup.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not any(os.path.lexists(root/k) for k in
                         ('request.sock', 'grant.json', 'request.json', 'sockets.json')))
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        cleanup.callback(sock.close)
        sock.bind(str(path))
        cleanup.callback(remove, path, inode(path))
        path.chmod(0o600)
        sock.listen(1)
        yield sock


def accept(server, expected_pid):
    conn, _ = server.accept()
    try:
        conn.settimeout(.25)
        pid, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(uid == os.geteuid() and (expected_pid is None or expected_pid == pid))
        require(conn.recv(12, socket.MSG_WAITALL) == b'rd-webrtc-1\n')
        return conn
    except BaseException:
        conn.close()
        raise


def verified_row(g, row, now):
    """Keep the extra host pin out of the generic TCP, UDP and viewer lists."""
    extra = []
    if 'target_ice_ip' in g:
        row = row.copy()
        ice = row.pop('ice', None)
        require(type(ice) is dict and set(ice) == {'ip', 'udp'} and ice['ip'] == g['target_ice_ip'])
        ports = ice['udp']
        require(type(ports) is list and len(ports) <= 64
                and all(type(n) is int and 1024 <= n <= 65535 for n in ports)
                and len(set(ports)) == len(ports))
        extra = [f"[{ice['ip']}]:{n}" for n in ports]
    return approve.verify_sample('target', g, row, now), extra


def exchange(conn, root, viewer, reviewed, port, rx, tx, seconds, stats, ice_ip):
    profile, anchor, login, pair = reviewed
    require(all(pair[k] == profile[k] for k in ('viewer_uuid', 'viewer_id', 'user_id')))
    with tempfile.TemporaryDirectory(dir=root) as tmp, contextlib.ExitStack() as cleanup:
        profile_file = Path(tmp)/'controller'
        profile_file.write_bytes(json.dumps(profile).encode())
        profile_file.chmod(0o600)
        cleanup.enter_context(ios_viewer.confirmed(viewer, profile_file, anchor, login, seconds))
        g = approve.grant(pair, seconds, ['webrtc'], approve.now(), bind_tcp6=True)
        if ice_ip is not None:
            g['target_ice_ip'] = ice_ip
        deadline = time.monotonic() + seconds
        request, sockets = root/'request.json', root/'sockets.json'
        require(not any(os.path.lexists(p) for p in (request, sockets, root/'grant.json')))
        previous = 0
        current = None
        synchronized = False
        def clear():
            if current:
                remove(sockets, current)
        cleanup.callback(clear)
        # An idle helper never publishes an identity confirmation, a grant
        # or a sample. Publish the first verified observation BEFORE the
        # receipt; until then request.json is not accessible to hbbs.
        send(tx, b'G' + g['id'].encode() + b' ' + str(g['issued_ms']).encode())
        while True:
            due = time.monotonic() + .65
            raw = receive(rx, .65)
            if raw.startswith((b'T', b'W')):
                # A time check is NOT an observation. W is only for the gap
                # after sample 1. T handles one delayed ACK. Neither can be
                # nested, refresh the proof, or restart the receive timeout.
                require(current and not synchronized and raw[1:] == g['id'].encode())
                if raw.startswith(b'W'):
                    require(stats['samples'] == 1)
                else:
                    synchronized = True
                if (select.select([conn], [], [], 0)[0] or time.monotonic() + .85 >= deadline
                        or os.path.lexists(root/'grant.json')):
                    send(tx, b'N')
                    break
                require(inode(sockets) == current)
                floor = approve.now()
                if floor + 850 >= g['until_ms'] or floor < previous:
                    send(tx, b'N')
                    break
                send(tx, raw + b' ' + str(floor).encode())
                raw = receive(rx, due - time.monotonic())
                require(time.monotonic() <= due)
            else:
                floor = 0
            if raw == b'C':
                # Never continue this exchange after a late control or sample.
                # The peer must wait for E, after removal, before another G.
                break
            row = json.loads(raw, object_pairs_hook=ios_viewer.unique)
            now = approve.now()
            sample, extra = verified_row(g, row, now)
            require(sample['ms'] > previous and sample['ms'] >= floor and port in row['tcp'])
            previous = sample['ms']
            if select.select([conn], [], [], 0)[0]:
                try:
                    require(not conn.recv(1))
                except ConnectionResetError:
                    pass
                break
            if now + 850 >= g['until_ms'] or time.monotonic() + .85 >= deadline:
                break
            require(not os.path.lexists(root/'grant.json'))
            if current:
                require(inode(sockets) == current)
            proof = approve.combine(g, {'target': sample})
            if ice_ip is not None:
                proof['target_ice_udp'] = extra
            approve.publish(root, sockets.name, proof)
            current = inode(sockets)
            stats['samples'] += 1
            stats['age_ms'] = max(stats['age_ms'], now - previous)
            if stats['samples'] == 1:
                approve.publish(root, request.name, g)
                cleanup.callback(remove, request, inode(request))
                try:
                    conn.sendall(g['id'].encode() + b'\n')
                except (BrokenPipeError, ConnectionResetError):
                    break
            send(tx, b'A' + str(approve.now()).encode())


def serve(root, viewer, reviewed, review, port, rx, tx, *, seconds, expected_pid, consent, ice_ip=None):
    """One non-transferable, bounded foreground delegation. EOF revokes it."""
    require(consent is True and type(seconds) is int and 25 <= seconds <= 86400)
    require(root != viewer and rx != tx and type(port) is int and 1024 <= port <= 65535)
    require(expected_pid is None or type(expected_pid) is int and expected_pid > 0)
    if ice_ip is not None:
        import ice_host
        require(type(ice_ip) is str and str(ipaddress.IPv6Address(ice_ip)) == ice_ip
                and ice_host.valid(ipaddress.IPv6Address(reviewed[-1]['target_ip']),
                                   ipaddress.IPv6Address(ice_ip)))
    approve.private(viewer, True)
    require(not os.path.lexists(viewer/'ios.json') and review() == reviewed)
    end = time.monotonic() + seconds
    until = approve.now() + 1000*seconds
    with listener(root) as server:
        send(tx, b'R')
        while True:
            left = min(end - time.monotonic(), (until-approve.now())/1000)
            if left <= 1:
                break
            ready = select.select([server, rx], [], [], min(left, 10))[0]
            if rx in ready:
                require(not os.read(rx, 1))
                return
            if not ready:
                # No ongoing desktop sampling or repeated filesystem writes.
                send(tx, b'P')
                require(receive(rx, 3) == b'P')
                continue
            with accept(server, expected_pid) as conn:
                # A parallel request may already have fallen back during
                # another exchange. Do not issue anything for that request.
                if select.select([conn], [], [], 0)[0]:
                    continue
                require(review() == reviewed)
                duration = min(20, int(end-time.monotonic()), (until-approve.now())//1000)
                if duration < 3:
                    break
                stats = dict(samples=0, age_ms=0)
                exchange(conn, root, viewer, reviewed, port, rx, tx, duration, stats, ice_ip)
                require(not any(os.path.lexists(p) for p in
                                (root/'request.json', root/'sockets.json', viewer/'ios.json')))
                send(tx, b'E' + json.dumps(stats, separators=(',', ':')).encode())
        send(tx, b'X')


def await_channels(process, server, first, budget):
    """A readiness hint only. No socket or timestamp here can enter a proof.

    The first receipt *starts* the offer. Sampling immediately on its ACK
    often sees the old registration again. Wait briefly for the stock
    answer and trickle connections plus an explicit host UDP bind, then
    collect a completely new, independently checked sample. A second slice
    needs a new control timestamp. Neither slice changes the hbbs wait.
    """
    deadline = time.monotonic() + min(.080, budget)
    host = first.get('ice', first)
    while time.monotonic() < deadline:
        require(process.is_running())
        tcp = set()
        udp = False
        for r in process.net_connections('inet'):
            if r.family != socket.AF_INET6 or not r.laddr or r.laddr.port < 1024:
                continue
            local = str(ipaddress.IPv6Address(r.laddr.ip))
            if (r.type == socket.SOCK_STREAM and r.status == 'ESTABLISHED'
                    and local == first['ip'] and r.laddr.port not in first['tcp']
                    and r.raddr and r.raddr.port == 21116 and ipaddress.IPv6Address(r.raddr.ip) == server):
                tcp.add(r.laddr.port)
            if (r.type == socket.SOCK_DGRAM and not r.raddr and local == host['ip']
                    and r.laddr.port not in host['udp']):
                udp = True
        if len(tcp) >= 2 and udp:
            return True
        time.sleep(.003)
    return False


def clock_check(rx, tx, tag, grant, previous):
    challenge = tag + grant.encode()
    send(tx, challenge)
    response = receive(rx, .65, control=True)
    if response == b'N':
        return None
    echo, tick = response.split()
    require(echo == challenge and tick.isdigit() and int(tick) >= previous)
    return int(tick)


def respond(rx, tx, observe, check_live, notify, *, seconds, before_second=None):
    """Recipient side. Timestamp before sampling, never refresh a queued row."""
    end = time.monotonic() + seconds + 10
    require(receive(rx, 8, control=True) == b'R')
    notify('ready', {})
    grant = None
    cancelled = None
    late_ack = None
    first = None
    hinted = None
    readiness_clock = False
    while time.monotonic() < end:
        msg = receive(rx, 14 if grant is None else 2, control=True)
        if msg == b'X' and grant is None:
            return
        if msg == b'P' and grant is None:
            check_live()
            send(tx, b'P')
            continue
        if msg.startswith(b'E') and grant:
            stats = json.loads(msg[1:])
            require(set(stats) == {'samples', 'age_ms'} and
                    all(type(n) is int and n >= 0 for n in stats.values()) and stats['age_ms'] <= 600)
            if cancelled:
                stats['cancelled'] = cancelled
            if late_ack is not None:
                stats['late_ack_ms'] = late_ack
            if hinted is not None:
                stats['channels_ready'] = hinted
            if readiness_clock:
                stats['readiness_clock'] = True
            notify('closed', stats)
            grant = None
            cancelled = None
            late_ack = None
            first = hinted = None
            readiness_clock = False
            continue
        require(cancelled is None)
        if grant is None:
            require(msg.startswith(b'G'))
            ident, then = msg[1:].split()
            require(len(ident) == 32 and all(b in b'0123456789abcdef' for b in ident))
            grant = ident.decode()
            notify('requested', {})
        else:
            require(msg.startswith(b'A'))
            then = msg[1:]
        require(then.isdigit())
        tick = int(then)
        delta = approve.now() - tick
        # A delayed ACK does not make the recipient's next, not-yet-taken
        # observation stale. Discard that timing reference. Only one new
        # clock challenge, on this exact duplex link, can precede a NEW
        # sample. Never do this for the initial G, or a slow sample.
        if msg.startswith(b'A') and 150 < delta <= 400 and late_ack is None:
            late_ack = delta
            check_live()
            tick = clock_check(rx, tx, b'T', grant, tick)
        # Wait only before the second observation, never on a late ACK.
        # If the first slice ends before the stock offer produces sockets,
        # discard the clock (not a sample) and check once on the same pipe.
        for turn in range(2):
            if tick is None:
                cancelled = 'ended'
                break
            delta = approve.now() - tick
            if not -120 <= delta <= 150:
                cancelled = 'control_late' if delta > 150 else 'clock_ahead'
                break
            if delta < 0:
                time.sleep(-delta/1000)
            if first is None or late_ack is not None:
                break
            check_live()
            budget = max(0, min(.080, .140 - abs(delta)/1000))
            hinted = bool(before_second(first, budget))
            age = approve.now() - tick
            if not 0 <= age <= 150:
                cancelled = 'control_late' if age > 150 else 'clock_ahead'
                break
            if hinted or turn:
                break
            readiness_clock = True
            tick = clock_check(rx, tx, b'W', grant, tick)
        first = None
        stamp = approve.now()
        if not cancelled and not 0 <= stamp - tick <= 150:
            cancelled = 'control_late' if stamp > tick else 'clock_ahead'
        if cancelled:
            if cancelled != 'ended':
                send(tx, b'C')
            continue
        row = observe()
        require(set(row) in ({'ip','tcp','udp'}, {'ip','tcp','udp','ice'}))
        if msg.startswith(b'G') and before_second is not None:
            first = {k:row[k] for k in row}
        row.update(ms=stamp, role='target', grant=grant)
        time.sleep(max(.025, (delta+12)/1000))
        if not 0 <= approve.now()-stamp <= 200:
            cancelled = 'sample_time'
            send(tx, b'C')
            continue
        send(tx, json.dumps(row, separators=(',', ':')).encode())
    raise TimeoutError('Delegation expired')
