"""Linux, temporary directories and private IPC only. No RustDesk or accounts."""
import concurrent.futures
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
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
