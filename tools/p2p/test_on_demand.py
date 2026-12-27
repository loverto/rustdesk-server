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
from unittest.mock import patch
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

    def test_second_ack_delay_requires_a_new_sample_not_a_new_lease(self):
        ready, closed = threading.Event(), threading.Event()
        results, samples, ticks = [], [], []
        count = 0
        send = d.send
        def delayed(fd, message):
            nonlocal count
            if fd == self.args[-1] and message.startswith(b'A'):
                count += 1
                if count == 2:
                    d.time.sleep(.185)
            if fd == self.args[-1] and message.startswith(b'T'):
                ticks.append(int(message.split()[1]))
            send(fd, message)
        def event(kind, stats):
            if kind=='ready':
                ready.set()
            if kind=='closed':
                results.append(stats)
                closed.set()
        def sample():
            samples.append(d.approve.now())
            return dict(ip='2001:db8::2',tcp=[41000],udp=[42000+len(samples)])
        with patch.object(d,'send',delayed), concurrent.futures.ThreadPoolExecutor(2) as pool:
            broker=pool.submit(d.serve,*self.args,**self.kw)
            peer=pool.submit(d.respond,self.reader,self.writer,sample,lambda:None,event,seconds=45)
            try:
                self.assertTrue(ready.wait(2))
                c=self.request()
                reply=c.recv(33,socket.MSG_WAITALL)
                grant=(self.proof/'request.json').read_bytes()
                self.assertEqual(reply,json.loads(grant)['id'].encode()+b'\n')
                limit=d.time.monotonic()+1
                while count<3 and d.time.monotonic()<limit:
                    d.time.sleep(.005)
                self.assertGreaterEqual(count,3)
                self.assertEqual(len(ticks),1)
                self.assertLess(samples[1],ticks[0])
                self.assertGreaterEqual(samples[2],ticks[0])
                self.assertEqual(grant,(self.proof/'request.json').read_bytes())
                proof=json.loads((self.proof/'sockets.json').read_bytes())
                self.assertGreaterEqual(proof['sampled_ms'],ticks[0])
                self.assertNotIn('[2001:db8::2]:42002',proof['target_udp'])
                c.close()
                self.assertTrue(closed.wait(1))
                self.assertNotIn('cancelled',results[0])
                self.assertGreaterEqual(results[0]['late_ack_ms'],180)
                self.assertFalse(list(self.viewer.iterdir()))
            finally:
                os.close(self.writer)
                self.fds.remove(self.writer)
                broker.result(timeout=3)
                os.close(self.args[-1])
                self.fds.remove(self.args[-1])
                with self.assertRaises(EOFError):
                    peer.result(timeout=3)

    def test_clock_request_not_a_sample_or_authorization(self):
        for tag in (b'T', b'W'):
            for case in ('before','mismatch','repeat','old','cancel','closed','nested'):
                with self.subTest(tag=tag,case=case):
                    self.clock_request(tag,case)

    def clock_request(self, tag, case):
        c=None
        try:
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                task=pool.submit(d.serve,*self.args,**self.kw)
                self.assertEqual(d.receive(self.reader,1),b'R')
                c=self.request()
                g=d.receive(self.reader,1)[1:33]
                if case!='before':
                    row=dict(grant=g.decode(),ms=d.approve.now(),ip='2001:db8::2',
                             role='target',tcp=[41000],udp=[])
                    d.send(self.writer,json.dumps(row).encode())
                    self.assertEqual(c.recv(33,socket.MSG_WAITALL),g+b'\n')
                    self.assertTrue(d.receive(self.reader,1).startswith(b'A'))
                    old=(self.proof/'sockets.json').read_bytes()
                    d.time.sleep(.004)
                if case=='closed':
                    c.close()
                d.send(self.writer,tag+(g if case!='mismatch' else b'not-the-id'))
                if case in ('repeat','old','cancel','nested'):
                    self.assertEqual(d.receive(self.reader,1).split()[0],tag+g)
                    self.assertEqual(old,(self.proof/'sockets.json').read_bytes())
                    other=b'W' if tag==b'T' else b'T'
                    d.send(self.writer,{'repeat':tag+g,'nested':other+g,'old':json.dumps(dict(row,ms=row['ms']+1)).encode(),
                                        'cancel':b'C'}[case])
                if case in ('closed','cancel'):
                    if case=='closed':
                        self.assertEqual(d.receive(self.reader,1,control=True),b'N')
                    self.assertTrue(d.receive(self.reader,1,control=True).startswith(b'E'))
                    self.assertFalse((self.proof/'sockets.json').exists())
                    next_conn=self.request()
                    self.assertNotEqual(d.receive(self.reader,1)[1:33],g)
                    d.send(self.writer,tag+g)
                    next_conn.close()
                with self.assertRaises(ValueError):
                    task.result(timeout=2)
        finally:
            if c is not None:
                c.close()
        self.assertFalse(list(self.proof.iterdir()) or list(self.viewer.iterdir()))

    def test_wait_clock_is_for_the_first_gap_only(self):
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            task=pool.submit(d.serve,*self.args,**self.kw)
            self.assertEqual(d.receive(self.reader,1),b'R')
            with self.request() as c:
                g=d.receive(self.reader,1)[1:33]
                for i in range(2):
                    row=dict(grant=g.decode(),ms=d.approve.now(),ip='2001:db8::2',
                             role='target',tcp=[41000],udp=[])
                    d.send(self.writer,json.dumps(row).encode())
                    if i==0:
                        self.assertEqual(c.recv(33,socket.MSG_WAITALL),g+b'\n')
                    self.assertTrue(d.receive(self.reader,1).startswith(b'A'))
                    d.time.sleep(.005)
                    d.send(self.writer,b'W'+g)
                    if i==0:
                        self.assertEqual(d.receive(self.reader,1).split()[0],b'W'+g)
                with self.assertRaises(ValueError):
                    task.result(timeout=2)
        self.assertFalse(list(self.viewer.iterdir()) or list(self.proof.iterdir()))

    def test_delayed_readiness_discards_stale_clock_and_sample(self):
        # Exercise only the observation side. No grant or proof publication.
        g=b'a'*32
        def timestamp():
            return str(d.approve.now()).encode()
        for case in ('overrun','closed','late','wrong','ready','timeout'):
            order=[]
            events=[]
            def observe():
                order.append('sample')
                return dict(ip='2001:db8::2',tcp=[41000],udp=[])
            def hint(first,budget):
                self.assertLessEqual(budget,.08)
                order.append('hint')
                if case=='overrun':
                    d.time.sleep(.17)
                return order.count('hint')==2 and case=='ready'
            with self.subTest(case=case), concurrent.futures.ThreadPoolExecutor(1) as pool:
                job=pool.submit(d.respond,self.reader,self.writer,observe,lambda:None,
                                lambda k,v:events.append((k,v)),seconds=40,before_second=hint)
                tx=self.args[-1]
                rx=self.args[-2]
                d.send(tx,b'R')
                d.send(tx,b'G'+g+b' '+timestamp())
                self.assertEqual(json.loads(d.receive(rx,1))['grant'],g.decode())
                d.send(tx,b'A'+timestamp())
                if case!='overrun':
                    self.assertEqual(d.receive(rx,1),b'W'+g)
                    self.assertEqual(order,['sample','hint'])
                    if case=='closed':
                        d.send(tx,b'N')
                    else:
                        d.send(tx,b'W'+(b'b'*32 if case=='wrong' else g)+b' '+timestamp())
                        if case=='wrong':
                            with self.assertRaises(ValueError):
                                job.result(timeout=1)
                            continue
                if case in ('ready','timeout'):
                    self.assertEqual(json.loads(d.receive(rx,1))['grant'],g.decode())
                    self.assertEqual(order,['sample','hint','hint','sample'])
                elif case=='late':
                    self.assertEqual(json.loads(d.receive(rx,1))['grant'],g.decode())
                    d.send(tx,b'A'+str(d.approve.now()-401).encode())
                    self.assertEqual(d.receive(rx,1),b'C')
                elif case=='overrun':
                    self.assertEqual(d.receive(rx,1),b'C')
                if case in ('closed','overrun'):
                    self.assertEqual(order,['sample','hint'])
                d.send(tx,b'E'+json.dumps(dict(age_ms=12,samples=order.count('sample'))).encode())
                d.send(tx,b'X')
                job.result(timeout=2)
                self.assertEqual(events[-1][0],'closed')
                stats=events[-1][1]
                self.assertEqual(bool(stats.get('readiness_clock')),case!='overrun')
                self.assertEqual(stats['channels_ready'],case=='ready')
                self.assertEqual(stats.get('cancelled'),dict(overrun='control_late',closed='ended',
                                                             late='control_late').get(case))

    def test_readiness_needs_two_new_channels_and_a_host_socket(self):
        server=ipaddress.IPv6Address('2001:db8::1')
        first=dict(ip='2001:db8::2',tcp=[42000],udp=[],ice=dict(ip='2001:db8::3',udp=[41000]))
        def tcp(n):
            return NS(type=socket.SOCK_STREAM,status='ESTABLISHED',family=socket.AF_INET6,
                      laddr=NS(ip=first['ip'],port=n),raddr=NS(ip=str(server),port=21116))
        def udp(ip,port=41001):
            return NS(type=socket.SOCK_DGRAM,family=socket.AF_INET6,laddr=NS(ip=ip,port=port),raddr=None)
        rows=[tcp(42000),tcp(42001),udp('::'),udp('2001:db8::3',41000),udp(first['ip'])]
        p=NS(is_running=lambda:True,net_connections=lambda _:rows)
        self.assertFalse(d.await_channels(p,server,first,.007))
        rows.append(tcp(42002))
        self.assertFalse(d.await_channels(p,server,first,.007))
        rows.append(udp('2001:db8::3'))
        self.assertTrue(d.await_channels(p,server,first,.02))
        self.assertFalse(d.await_channels(p,server,first,0))
        p.is_running=lambda:False
        with self.assertRaises(ValueError):
            d.await_channels(p,server,first,.02)

    def test_readiness_is_not_proof_and_runs_once_before_sampling(self):
        ready, closed = threading.Event(), threading.Event()
        order=[]
        def event(kind,stats):
            if kind=='ready':
                ready.set()
            if kind=='closed':
                closed.set()
        def observe():
            order.append('sample')
            return dict(ip='2001:db8::2',tcp=[41000],udp=[])
        def hint(first,budget):
            order.append('hint')
            self.assertLessEqual(budget,.08)
            self.assertNotIn('grant',first)
            return True
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            broker=pool.submit(d.serve,*self.args,**self.kw)
            peer=pool.submit(d.respond,self.reader,self.writer,observe,lambda:None,event,seconds=45,before_second=hint)
            try:
                self.assertTrue(ready.wait(2))
                c=self.request()
                self.assertEqual(len(c.recv(33,socket.MSG_WAITALL)),33)
                end=d.time.monotonic()+1
                while len(order)<4 and d.time.monotonic()<end:
                    d.time.sleep(.005)
                self.assertEqual(order[:4],['sample','hint','sample','sample'])
                self.assertEqual(order.count('hint'),1)
                proof=json.loads((self.proof/'sockets.json').read_bytes())
                self.assertEqual(proof['target_udp'],[])
                self.assertEqual(proof['target_tcp'],['[2001:db8::2]:41000'])
                c.close()
                self.assertTrue(closed.wait(1))
            finally:
                os.close(self.writer)
                self.fds.remove(self.writer)
                broker.result(timeout=3)
                os.close(self.args[-1])
                self.fds.remove(self.args[-1])
                with self.assertRaises(EOFError):
                    peer.result(timeout=3)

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
