"""Linux, temporary directories and private IPC only. No RustDesk or accounts."""
import concurrent.futures
import ipaddress
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace as NS
import unittest
import ice_host
import on_demand as d


class DemandTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.proof, self.viewer = root/'p', root/'i'
        self.proof.mkdir(0o700)
        self.viewer.mkdir(0o700)
        profile = dict(user_id=1, viewer_id='100001', viewer_uuid='fixture')
        self.review = profile, 1, 2, dict(profile, target_id='100002', target_ip='2001:db8::2',
                                         target_pk_sha256='1'*64, target_uuid_sha256='2'*64)
        rx, self.writer = os.pipe()
        self.reader, tx = os.pipe()
        self.fds = {rx, tx, self.reader, self.writer}
        self.addCleanup(self.close_fds)
        self.args = self.proof, self.viewer, self.review, lambda: self.review, 41000, rx, tx
        self.kw = dict(seconds=45, expected_pid=os.getpid(), consent=True)

    def close_fds(self):
        for fd in self.fds:
            os.close(fd)

    def request(self):
        c = socket.socket(socket.AF_UNIX)
        self.addCleanup(c.close)
        c.settimeout(2)
        c.connect(str(self.proof/'request.sock'))
        c.sendall(b'rd-webrtc-1\n')
        return c

    def test_no_implicit_or_unbounded_consent(self):
        for k, value in [('seconds', 86401), ('seconds', -1), ('consent', False)]:
            with self.assertRaises(ValueError):
                d.serve(*self.args, **dict(self.kw, **{k:value}))

    def test_os_selected_host_requires_one_interface_and_exact_unconnected_bind(self):
        reg, alt, server = map(ipaddress.IPv6Address, ['2001:db8::2','2001:db8::3','2001:db8::5'])
        def entry(ip):
            return NS(family=socket.AF_INET6, address=str(ip), netmask=ice_host.MASK)
        interfaces = {'en0':[entry(reg),entry(alt)], 'en1':[entry(server)]}
        pick = lambda ips: alt
        pin = ice_host.select_pin(interfaces, reg, server, pick)
        self.assertEqual(pin, ('en0', alt))
        for chosen in [None, server, reg, ipaddress.IPv6Address('2001:db8::4')]:
            self.assertIsNone(ice_host.select_pin(interfaces, reg, server, lambda ips:chosen))
        def row(ip, n, remote=None, kind=socket.SOCK_DGRAM):
            return NS(family=socket.AF_INET6, type=kind, laddr=NS(ip=str(ip), port=n), raddr=remote)
        rows = [row(alt,42000), row(alt,80), row(reg,42001), row('::',42002), row(alt,42003,True),
                row(alt,42004,kind=socket.SOCK_STREAM), row(server,42005)]
        self.assertEqual(ice_host.sample(interfaces, rows, reg, server, pin, pick),
                         dict(ip=str(alt), udp=[42000]))
        for moved in [{'en0':[entry(reg)], 'en1':[entry(alt)]}, {'en1':interfaces['en0']},
                      dict(interfaces, en1=[entry(reg)])]:
            with self.assertRaises(ValueError):
                ice_host.sample(moved, rows, reg, server, pin, pick)
        with self.assertRaises(ValueError):
            ice_host.sample(interfaces, rows, reg, server, pin, lambda ips:reg)

    def test_host_pin_rejected_for_other_prefix_or_scope(self):
        for invalid in ['2001:db8::2', '2001:db8:0:1::3', '2001:db8::', '::', '192.0.2.3',
                        'fd00::2', 'fe80::3', '2001:db8::3%en0', '2001:db8::03']:
            with self.assertRaises(ValueError):
                d.serve(*self.args, ice_ip=invalid, **self.kw)

    def test_unpinned_malformed_and_moved_host_witness_rejected(self):
        g = d.approve.grant(self.review[-1],20,['webrtc'],1000,bind_tcp6=True)
        row = dict(grant=g['id'], ms=1100, role='target', ip=g['target_ip'], tcp=[41000], udp=[],
                   ice=dict(ip='2001:db8::3', udp=[42000]))
        with self.assertRaises(ValueError):
            d.verified_row(g, row, 1200)
        g['target_ice_ip'] = row['ice']['ip']
        self.assertEqual(d.verified_row(g, row, 1200)[1], ['[2001:db8::3]:42000'])
        for bad in [None, dict(ip='2001:db8::4',udp=[42000]), dict(row['ice'],tcp=[]),
                    *[dict(row['ice'],udp=p) for p in [[0],[True],[65536],[42000,42000],'42000']]]:
            with self.assertRaises(ValueError):
                d.verified_row(g, dict(row, ice=bad), 1200)
        with self.assertRaises(ValueError):
            d.verified_row(g, row, 1701)

    def test_late_command_and_slow_sample_abort_only_that_exchange(self):
        ready, closed = threading.Event(), threading.Event()
        events = []
        active = [0]
        def event(kind, values):
            if kind == 'ready':
                ready.set()
            if kind == 'requested':
                active[0] += 1
                if active[0] == 1:
                    d.time.sleep(.185)
            if kind == 'closed':
                events.append(values)
                closed.set()
        def observe():
            if active[0] == 2:
                d.time.sleep(.215)
            return dict(ip='2001:db8::2', tcp=[41000], udp=[], ice=dict(ip='2001:db8::3',udp=[42000]))
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            broker = pool.submit(d.serve,*self.args,ice_ip='2001:db8::3',**self.kw)
            receiver = pool.submit(d.respond,self.reader,self.writer,observe,lambda:None,event,seconds=45)
            try:
                self.assertTrue(ready.wait(2))
                for cancellation in ('control_late','sample_time',None):
                    closed.clear()
                    c = self.request()
                    reply = c.recv(33,socket.MSG_WAITALL)
                    if cancellation:
                        self.assertEqual(reply,b'')
                    else:
                        g = json.loads((self.proof/'request.json').read_bytes())
                        self.assertEqual(reply,g['id'].encode()+b'\n')
                        self.assertEqual(g['target_ice_ip'],'2001:db8::3')
                        proof = json.loads((self.proof/'sockets.json').read_bytes())
                        self.assertEqual(proof['target_ice_udp'],['[2001:db8::3]:42000'])
                        self.assertEqual(proof['target_udp']+proof['viewer_udp'],[])
                    c.close()
                    self.assertTrue(closed.wait(2))
                    self.assertEqual(events[-1].get('cancelled'), cancellation)
                    self.assertEqual(events[-1]['samples']==0, bool(cancellation))
                    self.assertEqual(list(self.proof.iterdir()),[self.proof/'request.sock'])
                    self.assertFalse(list(self.viewer.iterdir()))
            finally:
                os.close(self.writer)
                self.fds.remove(self.writer)
                broker.result(timeout=3)
                os.close(self.args[-1])
                self.fds.remove(self.args[-1])
                with self.assertRaises(EOFError):
                    receiver.result(timeout=3)
        self.assertFalse(list(self.proof.iterdir()) or list(self.viewer.iterdir()))

    def test_adjacent_close_next_offer_and_expiry_are_framed(self):
        first=b'E{"samples":1,"age_ms":12}\n'
        offer=b'G'+b'a'*32+b' 15000\n'
        os.write(self.args[-1],first+offer+first+b'X\n')
        for line in [first,offer,first,b'X\n']:
            self.assertEqual(d.receive(self.reader,1,control=True),line[:-1])

    def test_witness_batches_still_rejected(self):
        os.write(self.writer,b'{}\n{}\n')
        with self.assertRaises(ValueError):
            d.receive(self.args[-2],1)

    def test_cancelled_waiter_never_reuses_current_exchange(self):
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            task=pool.submit(d.serve,*self.args,**self.kw)
            self.assertEqual(d.receive(self.reader,2),b'R')
            first=self.request()
            msg=d.receive(self.reader,2)
            grant=msg[1:33].decode()
            def sample():
                data=dict(grant=grant,role='target',ip='2001:db8::2',
                          ms=d.approve.now(),tcp=[41000],udp=[])
                d.send(self.writer,json.dumps(data).encode())
            sample()
            self.assertEqual(first.recv(33,socket.MSG_WAITALL),grant.encode()+b'\n')
            self.assertTrue(d.receive(self.reader,2).startswith(b'A'))
            cancelled=self.request()
            cancelled.close()
            first.close()
            d.time.sleep(.005)
            sample()
            self.assertTrue(d.receive(self.reader,2,control=True).startswith(b'E'))
            next_conn=self.request()
            next_offer=d.receive(self.reader,2,control=True)
            self.assertTrue(next_offer.startswith(b'G'))
            self.assertNotEqual(next_offer[1:33].decode(),grant)
            os.close(self.writer)
            self.fds.remove(self.writer)
            with self.assertRaises(EOFError):
                task.result(timeout=2)
            self.assertEqual(next_conn.recv(1),b'')
        self.assertFalse(list(self.proof.iterdir()) or list(self.viewer.iterdir()))

    def test_previous_approval_not_overwritten(self):
        for name in ('grant.json', 'request.json', 'request.sock', 'sockets.json'):
            p = self.proof/name
            p.write_text('old')
            with self.assertRaises(ValueError):
                d.serve(*self.args, **self.kw)
            self.assertEqual(p.read_text(), 'old')
            p.unlink()

    def test_drift_rejected(self):
        for field in ('login', 'pid'):
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                before = self.review
                kw = dict(self.kw, expected_pid=os.getpid()+int(field=='pid'))
                task = pool.submit(d.serve, *self.args, **kw)
                self.assertEqual(d.receive(self.reader, 2), b'R')
                if field == 'login':
                    self.review = None
                # Closing before review cancels the queued request. Keep
                # this one live so the broker must check the changed state.
                conn = self.request()
                with self.assertRaises(ValueError):
                    task.result(timeout=3)
                conn.close()
                self.review = before
            self.assertFalse(list(self.proof.iterdir()) or list(self.viewer.iterdir()))

    def test_bad_witness_revokes_both(self):
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            task = pool.submit(d.serve, *self.args, **self.kw)
            self.assertEqual(d.receive(self.reader, 2), b'R')
            c = self.request()
            msg = d.receive(self.reader, 2)
            data = dict(grant=msg[1:33].decode(), role='target', ip='2001:db8::2',
                        ms=d.approve.now(), tcp=[41099], udp=[])
            d.send(self.writer, json.dumps(data).encode())
            with self.assertRaises(ValueError):
                task.result(timeout=2)
            self.assertEqual(c.recv(1), b'')
        self.assertFalse(list(self.proof.iterdir()) or list(self.viewer.iterdir()))

    def test_two_connections_and_revocation_on_eof(self):
        ready, closed = threading.Event(), threading.Event()
        def event(name, values):
            if name == 'ready':
                ready.set()
            if name == 'closed':
                closed.set()
        def observe():
            return dict(ip='2001:db8::2', tcp=[41000], udp=[42345])
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            broker = pool.submit(d.serve, *self.args, **self.kw)
            recipient = pool.submit(d.respond, self.reader, self.writer, observe, lambda:None, event, seconds=45)
            self.assertTrue(ready.wait(2))
            ids = set()
            try:
                for _ in range(2):
                    self.assertEqual([p.name for p in self.proof.iterdir()], ['request.sock'])
                    self.assertFalse(list(self.viewer.iterdir()))
                    closed.clear()
                    c = self.request()
                    g = c.recv(33, socket.MSG_WAITALL)[:-1].decode()
                    ids.add(g)
                    request = json.loads((self.proof/'request.json').read_bytes())
                    self.assertEqual(request['id'], g)
                    self.assertEqual(request['viewer_ip'], {'bind':d.approve.CHANNEL})
                    self.assertTrue(request['webrtc'] and not request['udp'] and not request['ipv6'])
                    self.assertEqual(request['until_ms']-request['issued_ms'], 20000)
                    self.assertTrue((self.viewer/'ios.json').is_file())
                    self.assertFalse((self.proof/'grant.json').exists())
                    self.assertEqual(json.loads((self.proof/'sockets.json').read_bytes())['viewer_udp'], [])
                    c.close()
                    self.assertTrue(closed.wait(2))
                self.assertEqual(len(ids), 2)
            finally:
                os.close(self.writer)
                self.fds.remove(self.writer)
                broker.result(timeout=3)
                os.close(self.args[-1])
                self.fds.remove(self.args[-1])
                with self.assertRaises(EOFError):
                    recipient.result(timeout=3)
        self.assertFalse(list(self.proof.iterdir()) or list(self.viewer.iterdir()))


if __name__ == '__main__':
    unittest.main()
