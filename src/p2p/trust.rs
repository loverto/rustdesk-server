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

// The existing string is still an exact IP pin. Mobile use requires an
// explicit, versioned object in a private grant. Missing/null/unspecified
// addresses never select the channel-bound mode.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(untagged, deny_unknown_fields)]
enum ViewerSource {
    Exact(IpAddr),
    Channel { bind: ChannelMode },
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
enum ChannelMode {
    #[serde(rename = "authenticated-tcp6-once-v1")]
    AuthenticatedTcp6Once,
}

#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub id: String,
    pub issued_ms: u64,
    pub until_ms: u64,
    pub user_id: u64,
    pub viewer_id: String,
    pub viewer_uuid: String,
    viewer_ip: ViewerSource,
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
    pub fn channel_bound(&self) -> bool {
        matches!(self.viewer_ip, ViewerSource::Channel { .. })
    }

    pub fn exact_viewer(&self) -> Option<IpAddr> {
        match self.viewer_ip {
            ViewerSource::Exact(ip) => Some(ip),
            ViewerSource::Channel { .. } => None,
        }
    }

    // Unicast IPv6 only. A private IPv6 pair may be tested on an internal
    // network, but never mix a ULA with a global address in this mode.
    fn scope(ip: IpAddr) -> Option<bool> {
        match ip {
            IpAddr::V6(v) if v.octets()[0] & 0xe0 == 0x20 => Some(true),
            IpAddr::V6(v) if v.octets()[0] == 0xfd => Some(false),
            _ => None,
        }
    }

    // Only the kernel peer of a native, encrypted channel is eligible.
    // This is a shape check, not identity authorization or consumption.
    pub fn channel_peer(&self, addr: SocketAddr) -> bool {
        self.channel_bound()
            && addr.port() >= 1024
            && addr.ip() != self.target_ip
            && Self::scope(addr.ip()).is_some()
            && Self::scope(addr.ip()) == Self::scope(self.target_ip)
    }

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
            && match self.viewer_ip {
                ViewerSource::Exact(ip) => ip != self.target_ip && routable(ip),
                ViewerSource::Channel { .. } => {
                    self.webrtc && !self.ipv6 && !self.udp && Self::scope(self.target_ip).is_some()
                }
            }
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

pub(super) struct Trust {
    dir: Option<PathBuf>,
    started_ms: u64,
}

impl Trust {
    pub fn new() -> Self {
        Self {
            dir: std::env::var_os("P2P_TRUST_DIR")
                .map(PathBuf::from)
                .filter(|d| cfg!(unix) && d.is_absolute()),
            started_ms: now_ms(),
        }
    }
    pub fn enabled(&self) -> bool {
        self.dir.is_some()
    }

    #[cfg(unix)]
    fn file<T: serde::de::DeserializeOwned>(&self, name: &str) -> Option<T> {
        use std::{
            fs,
            io::Read,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        let dir = self.dir.as_deref()?;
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
            // A restart must not make an already-spent channel reusable.
            .filter(|g| g.valid(now_ms()) && (!g.channel_bound() || g.issued_ms > self.started_ms))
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
        if let Some(dir) = self.dir.as_deref() {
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
                (&self.target_tcp, Some(g.target_ip)),
                (&self.target_udp, Some(g.target_ip)),
                // No mobile viewer address/port can enter the candidate path.
                (&self.viewer_udp, g.exact_viewer()),
            ]
            .iter()
            .all(|(addrs, ip)| {
                addrs.len() <= 64 && addrs.iter().all(|a| Some(a.ip()) == *ip && a.port() >= 1024)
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
            viewer_ip: ViewerSource::Exact("192.0.2.1".parse().unwrap()),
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

    fn channel() -> Grant {
        let mut g = grant();
        g.viewer_ip = serde_json::from_str(r#"{"bind":"authenticated-tcp6-once-v1"}"#).unwrap();
        g.target_ip = "2001:db8::2".parse().unwrap();
        g.ipv6 = false;
        g.udp = false;
        g
    }

    #[test]
    fn channel_binding_requires_explicit_mode_and_ipv6_peer() {
        for raw in [
            "null", "{}", "42", r#""*""#, r#"{"bind":true}"#, r#"{"bind":"auto"}"#,
            r#"{"bind":"authenticated-tcp6-once-v1","extra":false}"#,
            r#"{"bind":"authenticated-tcp6-once-v1","bind":"authenticated-tcp6-once-v1"}"#,
        ] {
            assert!(serde_json::from_str::<ViewerSource>(raw).is_err());
        }
        let mut fixed = grant();
        fixed.viewer_ip = serde_json::from_str(r#""192.0.2.1""#).unwrap();
        assert!(fixed.valid(11) && !fixed.channel_bound());
        assert!(!fixed.channel_peer("[2001:db8::1]:40000".parse().unwrap()));
        let mut g = channel();
        assert!(g.valid(11) && g.exact_viewer().is_none());
        assert!(g.channel_peer("[2001:db8:1::1]:40000".parse().unwrap()));
        for bad in [
            "192.0.2.1:40000", "[::]:40000", "[::1]:40000", "[::ffff:192.0.2.1]:40000",
            "[ff02::1]:40000", "[fe80::1]:40000", "[fd12::1]:40000",
            "[2001:db8::2]:40000", "[2001:db8::1]:0", "[2001:db8::1]:1023",
        ] {
            assert!(!g.channel_peer(bad.parse().unwrap()));
        }
        g.target_ip = "fd01::1".parse().unwrap();
        assert!(g.valid(11) && g.channel_peer("[fd02::2]:41000".parse().unwrap()));
        g.target_ip = "192.0.2.2".parse().unwrap();
        assert!(!g.valid(11));
    }

    #[test]
    fn channel_binding_never_authorizes_kcp_or_viewer_candidates() {
        for bits in 0..8 {
            let mut g = channel();
            g.webrtc = bits & 1 != 0;
            g.udp = bits & 2 != 0;
            g.ipv6 = bits & 4 != 0;
            assert_eq!(g.valid(10), bits == 1);
        }
        let g = channel();
        let mut s = Sockets {
            grant: g.id.clone(),
            sampled_ms: 10,
            target_tcp: vec!["[2001:db8::2]:43000".parse().unwrap()],
            target_udp: vec!["[2001:db8::2]:43001".parse().unwrap()],
            viewer_udp: vec![],
        };
        assert!(s.matches(&g, 610));
        assert!(!s.matches(&g, 611));
        s.viewer_udp.push("[2001:db8::1]:43002".parse().unwrap());
        assert!(!s.matches(&g, 610));
    }
}
