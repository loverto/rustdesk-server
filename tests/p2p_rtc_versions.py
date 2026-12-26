"""Compare the reviewed viewer code, not the installed iOS binary or its wire value."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

REF = '244a2dc3e66453747902824b618f5a73dfd17d80'
COMMON = '4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae'
EARLIER = 'fae47e024dd83cef6aaecde0aa7d11731df11649'
REVIEWED = {'1.5.1': '23e5bb471a040d62f0a6ad52591fb30784265b73',
            '1.5.3': '95cca3f661f635b3cc85c04935fe8d96d8f432ef'}


def require(test):
    if not test:
        raise ValueError('Reviewed WebRTC source mismatch')


def read(repo, ref, name):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='', GIT_NO_REPLACE_OBJECTS='1',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
    return subprocess.check_output(['git', '-C', repo, 'rev-parse' if name == 'libs/hbb_common'
                                    else 'show', ref + ':' + name], env=env)


def path(repo, common_repo, version, commit, common):
    require(read(repo, commit, 'libs/hbb_common').decode().strip() == common)
    require(read(repo, commit, 'Cargo.toml').splitlines()[2] == f'version = "{version}"'.encode())
    require(b'let relay = local_proxy || ph.force_relay;' in read(repo, commit, 'src/rendezvous_mediator.rs'))

    def section(text, start, end):
        i = text.index(start)
        return text[i:text.index(end, i)]

    out = {
        'viewer': section(read(repo, commit, 'src/client.rs'),
                          b'async fn race_transports_prefer_webrtc', b'    async fn create_relay('),
        'secure_tcp': section(read(repo, commit, 'src/common.rs'),
                              b'async fn secure_tcp_impl', b'fn get_pk('),
        'send': section(read(common_repo, common, 'src/tcp.rs'),
                        b'    pub async fn send(&mut self,', b'    pub async fn send_bytes('),
        'schema': read(common_repo, common, 'protos/rendezvous.proto'),
        'webrtc': read(common_repo, common, 'src/webrtc.rs'),
    }
    require(all(s in out['viewer'] for s in (b'version: crate::VERSION.to_owned(),',
                b'webrtc_sdp_offer,', b'if !dtls_fingerprint_bound(', b'secure_tcp_required(')))
    require(b'pub async fn secure_tcp_required(' in out['secure_tcp'])
    require(b'msg.write_to_bytes()?' in out['send'])
    return out


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ('client', 'common', 'earlier_client', 'earlier_common'):
        cli.add_argument(key, type=Path)
    a = cli.parse_args()
    ref = path(a.client, a.common, '1.5.4', REF, COMMON)
    for version, commit in REVIEWED.items():
        require(path(a.earlier_client, a.earlier_common, version, commit, EARLIER) == ref)
    print(json.dumps(dict(reference=REF, clients=REVIEWED, common=[COMMON, EARLIER],
                          identical={k: sha256(v).hexdigest() for k, v in ref.items()},
                          observed_phone_release=None), sort_keys=True, indent=2))
