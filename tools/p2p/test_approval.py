import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest

from approve import CHANNEL, combine, grant, now, private, serve, verify_sample
from witness import local_ports


PROFILE = dict(viewer_id='100001', viewer_uuid='fixture', user_id=3, viewer_ip='2001:db8::1',
               target_id='100002', target_ip='2001:db8::2', target_pk_sha256='1'*64,
               target_uuid_sha256='2'*64)


class ApprovalTests(unittest.TestCase):
    def test_no_implicit_mobile_opt_in(self):
        profile = {k:v for k,v in PROFILE.items() if k!='viewer_ip'}
        with self.assertRaises(ValueError):
            grant(profile, 60, ['webrtc'], 100)
        g = grant(profile, 60, ['webrtc'], 100, bind_tcp6=True)
        self.assertEqual(g['viewer_ip'], {'bind': CHANNEL})
        self.assertTrue(g['webrtc'] and not g['udp'] and not g['ipv6'])
        self.assertEqual((g['viewer_id'], g['target_ip']), (PROFILE['viewer_id'], PROFILE['target_ip']))
        for change in (dict(viewer_ip=PROFILE['viewer_ip']), dict(viewer_ip={'bind': CHANNEL}),
                       dict(target_ip='192.0.2.1'), dict(target_ip='fe80::1'), dict(user_id=0),
                       dict(viewer_uuid=''),dict(viewer_id=PROFILE['target_id'])):
            with self.assertRaises(ValueError):
                grant({**profile,**change}, 60, ['webrtc'], 100, bind_tcp6=True)
        for m in (['ipv6'],['udp'],['webrtc','udp'],['webrtc','ipv6'],['webrtc','webrtc']):
            with self.assertRaises(ValueError):
                grant(profile, 60, m, 100, bind_tcp6=True)
        with self.assertRaises(ValueError):
            grant(profile, 301, ['webrtc'], 100, bind_tcp6=True)
        with self.assertRaises(ValueError):
            serve(None, g, {'target':0,'viewer':1})

    def test_channel_target_proof_and_eof(self):
        profile = {k:v for k,v in PROFILE.items() if k!='viewer_ip'}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            f = root/'profile.json'
            f.write_text(json.dumps(profile))
            f.chmod(0o600)
            with subprocess.Popen([sys.executable,'-B',str(Path(__file__).with_name('approve.py')),
                    '--dir',str(root),'--profile',str(f),'--seconds','4','--approve','webrtc',
                    '--bind-authenticated-tcp6-once','--recipient-approved'],stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,text=True) as proc:
                try:
                    gid=proc.stdout.readline().strip()
                    g=json.loads((root/'grant.json').read_bytes())
                    self.assertEqual(g['viewer_ip'],{'bind':CHANNEL})
                    self.assertEqual(gid,g['id'])
                    sample=dict(role='target',grant=gid,ip=PROFILE['target_ip'],ms=now(),
                                tcp=[46000],udp=[46001])
                    proc.stdin.write(json.dumps(sample)+'\n')
                    proc.stdin.flush()
                    path=root/'sockets.json'
                    limit=time.monotonic()+1
                    while not path.exists() and time.monotonic()<limit:
                        time.sleep(.01)
                    proof=json.loads(path.read_bytes())
                    self.assertEqual(proof['viewer_udp'],[])
                    self.assertEqual(proof['sampled_ms'],sample['ms'])
                finally:
                    proc.stdin.close()
                    self.assertEqual(proc.wait(timeout=3),0)
                self.assertFalse((root/'grant.json').exists() or (root/'sockets.json').exists())

    def test_rejects_extra_fields_excess_time_and_ambiguous_pair(self):
        for change in [dict(extra='unexpected'),dict(target_id='100001'),dict(target_pk_sha256=''),
                       dict(viewer_ip='::1'),dict(viewer_ip=PROFILE['target_ip']),dict(user_id=True)]:
            with self.assertRaises(ValueError):
                grant({**PROFILE, **change}, 60, ['webrtc'], 100)
        for duration, modes in [(301, ['webrtc']), (0, ['udp']), (45, []), (45, ['tcp'])]:
            with self.assertRaises(ValueError):
                grant(PROFILE, duration, modes, 100)

    def test_target_only_and_dual_proof(self):
        g = grant(PROFILE, 10, ['webrtc'], 100)
        t = dict(role='target', grant=g['id'], ip=g['target_ip'], ms=100, tcp=[48911], udp=[3000])
        v = dict(role='viewer', grant=g['id'], ip=g['viewer_ip'], ms=110, tcp=[], udp=[63000])
        samples = {'target': verify_sample('target', g, t, 110)}
        self.assertEqual(combine(g, samples)['viewer_udp'], [])
        samples['viewer'] = verify_sample('viewer', g, v, 150)
        data = combine(g, samples)
        self.assertEqual(data['viewer_udp'], ['[2001:db8::1]:63000'])
        self.assertEqual(data['target_tcp'], ['[2001:db8::2]:48911'])
        self.assertEqual(data['sampled_ms'], 100)
        for change in [dict(grant='0'*32), dict(ip=g['viewer_ip']), dict(ms=99), dict(ms=111),
                       dict(udp=[80]), dict(udp=[65536]), dict(udp=[2048]*2), dict(role='viewer')]:
            with self.assertRaises(ValueError):
                verify_sample('target', g, {**t, **change}, 110)
        with self.assertRaises(ValueError):
            verify_sample('target', g, t, 701)

    def test_only_assigned_local_bindings_and_approved_hbbs(self):
        def endpoint(ip,port):
            return SimpleNamespace(ip=ip,port=port)
        def row(proto, ip, port, remote=None):
            return SimpleNamespace(type=proto,laddr=endpoint(ip,port),raddr=remote,status='ESTABLISHED')
        local,server = '2001:db8::2', '2001:db8::3'
        hbbs = endpoint(server,21116)
        rows = [row(socket.SOCK_STREAM,local,53330,hbbs),
                row(socket.SOCK_STREAM,local,53331,endpoint(server,21117)),
                row(socket.SOCK_STREAM,local,53332,endpoint('2001:db8::5',21116)),
                row(socket.SOCK_DGRAM,'::',56123), row(socket.SOCK_DGRAM,local,56124,hbbs),
                row(socket.SOCK_DGRAM,'0.0.0.0',56125), row(socket.SOCK_DGRAM,local,22)]
        self.assertEqual(local_ports(rows,ipaddress.ip_address(local),ipaddress.ip_address(server),21116),
                         ([53330],[56123]))

    def test_permissions_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            private(root,True)
            f=root/'profile'
            f.write_text('{}')
            f.chmod(0o644)
            with self.assertRaises(ValueError):
                private(f)
            f.chmod(0o600)
            private(f)
            link=root/'link'
            link.symlink_to(f)
            with self.assertRaises(ValueError):
                private(link)

    def test_private_pipe_publishes_then_revokes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            profile=root/'test.json'
            profile.write_text(json.dumps(PROFILE))
            profile.chmod(0o600)
            with subprocess.Popen([sys.executable,'-B',str(Path(__file__).with_name('approve.py')),
                    '--dir',str(root),'--profile',str(profile),'--seconds','4',
                    '--approve','webrtc','--recipient-approved'],stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,text=True) as proc:
                gid=proc.stdout.readline().strip()
                self.assertEqual(json.loads((root/'grant.json').read_text())['id'],gid)
                sample=dict(role='target',grant=gid,ip=PROFILE['target_ip'],ms=now(),
                            tcp=[44567],udp=[45000])
                proc.stdin.write(json.dumps(sample)+'\n')
                proc.stdin.flush()
                path=root/'sockets.json'
                limit=time.monotonic()+1
                while not path.exists() and time.monotonic()<limit:
                    time.sleep(.01)
                private(path)
                data=json.loads(path.read_bytes())
                self.assertEqual(data['grant'],gid)
                self.assertEqual(data['viewer_udp'],[])
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=2),0)
                self.assertFalse(path.exists() or (root/'grant.json').exists())


if __name__ == '__main__':
    unittest.main()
