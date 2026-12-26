//! Two independent authorities. A private API login identifies the requester.
//! An operator/recipient grant opts this direction in, and a live OS witness
//! attests exact RustDesk sockets. No file name comes from a network message.
use super::*;
use hbb_common::sodiumoxide::{crypto::hash::sha256, hex};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub id: String,
    pub issued_ms: u64,
    pub until_ms: u64,
    pub user_id: u64,
    pub viewer_id: String,
    pub viewer_uuid: String,
    pub viewer_ip: IpAddr,
    pub target_id: String,
    pub target_ip: IpAddr,
    pub target_uuid_sha256: String,
    pub target_pk_sha256: String,
    pub udp: bool,
    pub ipv6: bool,
    pub webrtc: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sockets {
    grant: String,
    sampled_ms: u64,
    pub target_tcp: Vec<SocketAddr>,
    pub target_udp: Vec<SocketAddr>,
    pub viewer_udp: Vec<SocketAddr>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl Grant {
    fn valid(&self, now: u64) -> bool {
        let valid_id = |s: &str| {
            (6..=64).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        let routable = |ip: IpAddr| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && match ip {
                    IpAddr::V4(v) => !v.is_link_local() && !v.is_broadcast(),
                    IpAddr::V6(v) => v.to_ipv4().is_none() && v.segments()[0] & 0xffc0 != 0xfe80,
                }
        };
        self.issued_ms <= now
            && self.until_ms > now
            && self.until_ms - self.issued_ms <= 300_000
            && self.id.len() == 32
            && self.id.bytes().all(|b| b.is_ascii_hexdigit())
            && self.user_id != 0
            && !self.viewer_uuid.is_empty()
            && self.viewer_uuid.len() <= 256
            && valid_id(&self.viewer_id)
            && valid_id(&self.target_id)
            && self.viewer_id != self.target_id
            && self.viewer_ip != self.target_ip
            && routable(self.viewer_ip)
            && routable(self.target_ip)
            && (self.udp || self.ipv6 || self.webrtc)
    }

    pub fn pinned(&self, uid: &[u8], pk: &[u8]) -> bool {
        !uid.is_empty()
            && pk.len() == 32
            && hex::encode(sha256::hash(uid)) == self.target_uuid_sha256
            && hex::encode(sha256::hash(pk)) == self.target_pk_sha256
    }
}

pub(super) struct Trust(Option<PathBuf>);

impl Trust {
    pub fn new() -> Self {
        Self(
            std::env::var_os("P2P_TRUST_DIR")
                .map(PathBuf::from)
                .filter(|d| cfg!(unix) && d.is_absolute()),
        )
    }
    pub fn enabled(&self) -> bool {
        self.0.is_some()
    }

    #[cfg(unix)]
    fn file<T: serde::de::DeserializeOwned>(&self, name: &str) -> Option<T> {
        use std::{
            fs,
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        let dir = self.0.as_deref()?;
        let owner = unsafe { hbb_common::libc::geteuid() };
        let private = |m: &fs::Metadata| m.uid() == owner && m.mode() & 0o077 == 0;
        let dm = fs::symlink_metadata(dir).ok()?;
        if !private(&dm) || !dm.is_dir() || dir.canonicalize().ok()? != dir {
            return None;
        }
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(hbb_common::libc::O_NOFOLLOW | hbb_common::libc::O_NONBLOCK)
            .open(dir.join(name))
            .ok()?;
        let meta = f.metadata().ok()?;
        if !private(&meta) || !meta.is_file() || meta.nlink() != 1 || meta.len() > 16384 {
            return None;
        }
        let mut data = Vec::new();
        f.take(16385).read_to_end(&mut data).ok()?;
        if data.len() > 16384 {
            return None;
        }
        serde_json::from_slice(&data).ok()
    }
    #[cfg(not(unix))]
    fn file<T: serde::de::DeserializeOwned>(&self, _: &str) -> Option<T> {
        None
    }

    pub fn grant(&self) -> Option<Grant> {
        self.file::<Grant>("grant.json")
            .filter(|g| g.valid(now_ms()))
    }
    pub fn sockets(&self, g: &Grant) -> Option<Sockets> {
        if self.grant().as_ref() != Some(g) {
            return None;
        }
        let s = self.file::<Sockets>("sockets.json")?;
        if !s.matches(g, now_ms()) {
            return None;
        }
        Some(s)
    }
    // A device can bind a socket immediately before sending its declaration.
    // Wait for the independent observer, never infer ownership from the IP.
    pub async fn until(&self, g: &Grant, check: impl Fn(&Sockets) -> bool) -> Option<Sockets> {
        let start = Instant::now();
        loop {
            if let Some(s) = self.sockets(g) {
                if check(&s) {
                    return Some(s);
                }
            }
            if start.elapsed() >= Duration::from_millis(240) {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(6)).await;
        }
    }
    pub async fn logged_in(&self, g: &Grant, token: &str) -> bool {
        #[cfg(unix)]
        if let Some(dir) = self.0.as_deref() {
            let path = Path::new(dir).join("identity.sock");
            use std::os::unix::fs::MetadataExt;
            if !std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.uid() == unsafe { hbb_common::libc::geteuid() })
            {
                return false;
            }
            let future = crate::p2p_identity_client::resolve_local_identity(&path, token);
            if let Ok(Ok(i)) = tokio::time::timeout(Duration::from_millis(350), future).await {
                return i.user_id == g.user_id
                    && i.device_id == g.viewer_id
                    && i.device_uuid == g.viewer_uuid;
            }
        }
        false
    }
}

impl Sockets {
    fn matches(&self, g: &Grant, now: u64) -> bool {
        self.grant == g.id
            && self.sampled_ms >= g.issued_ms
            && now.checked_sub(self.sampled_ms).is_some_and(|n| n <= 600)
            && [
                (&self.target_tcp, g.target_ip),
                (&self.target_udp, g.target_ip),
                (&self.viewer_udp, g.viewer_ip),
            ]
            .iter()
            .all(|(addrs, ip)| {
                addrs.len() <= 64 && addrs.iter().all(|a| a.ip() == *ip && a.port() >= 1024)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> Grant {
        Grant {
            id: "ab".repeat(16),
            issued_ms: 1,
            until_ms: 20_000,
            user_id: 7,
            viewer_id: "100001".into(),
            viewer_uuid: "test-viewer".into(),
            viewer_ip: "192.0.2.1".parse().unwrap(),
            target_id: "100002".into(),
            target_ip: "192.0.2.2".parse().unwrap(),
            target_uuid_sha256: hex::encode(sha256::hash(b"device")),
            target_pk_sha256: hex::encode(sha256::hash(&[42; 32])),
            udp: true,
            ipv6: false,
            webrtc: true,
        }
    }

    #[test]
    fn explicit_pair_and_target_identity_required() {
        let mut g = grant();
        assert!(g.valid(1) && g.pinned(b"device", &[42; 32]));
        assert!(!g.pinned(b"other", &[42; 32]) && !g.pinned(b"device", &[43; 32]));
        assert!(!g.valid(20_000));
        assert!(!g.valid(0));
        g.until_ms = 300_002;
        assert!(!g.valid(1));
        assert!(!g.valid(200_000));
        g = grant();
        g.target_id = g.viewer_id.clone();
        assert!(!g.valid(1));
        g = grant();
        g.udp = false;
        g.webrtc = false;
        assert!(!g.valid(1));
    }

    #[test]
    fn proof_bound_to_owner_grant_time_family_and_port() {
        let g = grant();
        let mut s = Sockets {
            grant: g.id.clone(),
            sampled_ms: 1000,
            target_tcp: vec!["192.0.2.2:43000".parse().unwrap()],
            target_udp: vec!["192.0.2.2:40231".parse().unwrap()],
            viewer_udp: vec![],
        };
        assert!(s.matches(&g, 1100));
        assert!(!s.matches(&g, 999) && !s.matches(&g, 1601));
        s.grant = "cd".repeat(16);
        assert!(!s.matches(&g, 1100));
        s.grant = g.id.clone();
        for invalid in ["192.0.2.1:22", "192.0.2.2:40231", "[2001:db8::1]:42000"] {
            s.viewer_udp = vec![invalid.parse().unwrap()];
            assert!(!s.matches(&g, 1100));
        }
    }
}
