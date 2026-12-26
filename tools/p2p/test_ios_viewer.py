import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

import ios_viewer as ios


class TestViewer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root = base / 'operator'
        self.root.mkdir(mode=0o700)
        self.path = self.root / 'ios.json'
        self.profile = base / 'viewer.json'
        self.data = dict(user_id=5, viewer_id="123456789", viewer_uuid="fixture-only")
        self.profile.write_text(json.dumps(self.data))
        self.profile.chmod(0o600)

    def test_canonical_private_publish_and_remove(self):
        with ios.confirmed(self.root, self.profile, 7, 13, 300):
            value = json.loads(self.path.read_bytes())
            self.assertEqual(value, ios.pin(self.data, 7, 13, 300, value['issued_ms']))
            self.assertEqual(value['until_ms']-value['issued_ms'], 300000)
            self.assertEqual(self.path.stat().st_nlink, 1)
            self.assertEqual(self.path.stat().st_mode & 0o7777, 0o600)
            for field in ('viewer_uuid', 'viewer_id'):
                self.assertNotIn(self.data[field], self.path.read_text())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_no_replace_or_partial_publication(self):
        self.path.write_text("previous")
        with self.assertRaises(FileExistsError):
            with ios.confirmed(self.root, self.profile, 7, 13, 90):
                self.fail()
        self.assertEqual(self.path.read_text(), 'previous')
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_reject_bad_data(self):
        for profile, a, b, duration in [
            (dict(self.data, user_id=True), 7, 13, 90),
            (dict(self.data, token='not-accepted'), 7, 13, 90),
            (dict(self.data, viewer_uuid='a\0b'), 7, 13, 90),
            (self.data, 13, 13, 90), (self.data, 0, 13, 90),
            (self.data, 7, 13, 301), (self.data, 7, 13, 0),
        ]:
            with self.assertRaises(ValueError):
                ios.pin(profile, a, b, duration, 10000)

    def test_confirmed_pipe_revokes_on_eof(self):
        cmd = [sys.executable, '-B', ios.__file__, '--dir', self.root, '--profile',
               self.profile, '--anchor', '7', '--login', '13']
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertFalse(self.path.exists())
        with subprocess.Popen(cmd + ['--viewer-confirmed'], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as p:
            try:
                self.assertTrue(select.select([p.stdout], [], [], 3)[0])
                self.assertEqual(p.stdout.readline(), b'viewer-confirmed\n')
                self.assertTrue(self.path.is_file())
                p.stdin.close()
                self.assertEqual(p.wait(timeout=3), 0)
            finally:
                if p.poll() is None:
                    p.kill()
        self.assertFalse(self.path.exists())


if __name__ == '__main__':
    unittest.main()
