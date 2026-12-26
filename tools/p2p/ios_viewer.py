"""Publish a single independently reviewed controller binding, not a pair grant.

No login tokens, database access, sockets, device creation or ownership changes.
The host operator supplies confirmed login row references and an enrolled profile.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import sys
import tempfile
import time


def check(ok):
    if not ok:
        raise ValueError("Invalid private viewer approval")


def private(path, directory=False):
    st = path.lstat()
    check(path.is_absolute() and path.resolve(strict=True) == path and st.st_uid == os.geteuid())
    if directory:
        check(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700)
    else:
        check(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
              and st.st_nlink == 1 and st.st_size <= 2048)
    return st.st_dev, st.st_ino


def pin(profile, anchor, login, seconds, now_ms):
    check(isinstance(profile, dict) and set(profile) == {'user_id', 'viewer_id', 'viewer_uuid'})
    user, device, uid = (profile[k] for k in ('user_id', 'viewer_id', 'viewer_uuid'))
    check(all(type(v) is int and 0 < v < 2**63 for v in (user, anchor, login, seconds, now_ms)))
    check(anchor < login and seconds <= 300)
    check(isinstance(device, str) and re.fullmatch(r'[A-Za-z0-9_-]{6,64}', device))
    check(isinstance(uid, str) and re.fullmatch(r'[A-Za-z0-9+/=_-]{1,256}', uid))
    binding = hashlib.sha256(f'ios-viewer-v1\0{user}\0{device}\0{uid}'.encode()).hexdigest()
    return dict(version=1, binding=binding, anchor=anchor, login=login,
                issued_ms=now_ms, until_ms=now_ms+seconds*1000)


def unique(items):
    result = dict(items)
    check(len(items) == len(result))
    return result


@contextlib.contextmanager
def confirmed(root, profile, anchor, login, seconds):
    private(root, True)
    private(profile)
    check(root not in profile.parents)
    obj = json.loads(profile.read_bytes(), object_pairs_hook=unique)
    now = time.time_ns() // 1_000_000
    raw = json.dumps(pin(obj, anchor, login, seconds, now), separators=(',', ':')).encode()
    path = root / 'ios.json'
    with tempfile.NamedTemporaryFile(dir=root) as tmp:
        tmp.write(raw)
        tmp.flush()
        ino = private(Path(tmp.name))
        # Atomic no-replace. Until the temporary link is gone the reader
        # rejects the file (nlink != 1), even if we stop unexpectedly.
        os.link(tmp.name, path)
    try:
        check(private(path) == ino)
        yield
    finally:
        if os.path.lexists(path) and private(path) == ino:
            path.unlink()


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--dir', type=Path, required=True)
    cli.add_argument('--profile', type=Path, required=True)
    cli.add_argument('--anchor', type=int, required=True)
    cli.add_argument('--login', type=int, required=True)
    cli.add_argument('--seconds', type=int, default=90)
    cli.add_argument('--viewer-confirmed', action='store_true', required=True)
    args = cli.parse_args()
    os.umask(0o077)
    check(stat.S_ISFIFO(os.fstat(0).st_mode))
    deadline = time.monotonic() + args.seconds
    with confirmed(args.dir, args.profile, args.anchor, args.login, args.seconds):
        print("viewer-confirmed", flush=True)
        # The operator holds the pipe open. Either EOF or input revokes.
        select.select([0], [], [], max(0, deadline - time.monotonic()))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError):
        sys.exit('Viewer approval refused; check profile, directory and prior state')
