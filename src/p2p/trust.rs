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
    // Set by this process only after a private, per-offer rendezvous. A
    // request.json left behind by a dead operator is never a file grant.
    #[serde(skip)]
    requested: bool,
    pub id: String,
    pub issued_ms: u64,
    pub until_ms: u64,
    pub user_id: u64,
    pub viewer_id: String,
    pub viewer_uuid: String,
    viewer_ip: ViewerSource,
    pub target_id: String,
    pub target_ip: IpAddr,
    // One OS-selected address for a host ICE socket, never an alias for
    // registration, signaling, a viewer, a mapped port or a KCP endpoint.
    target_ice_ip: Option<IpAddr>,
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
    #[serde(default)]
    target_ice_udp: Vec<SocketAddr>,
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
            && Some(addr.ip()) != self.target_ice_ip
            && Self::scope(addr.ip()).is_some()
            && Self::scope(addr.ip()) == Self::scope(self.target_ip)
    }

    fn valid_ice_pin(&self) -> bool {
        let Some(ip) = self.target_ice_ip else {
            return true;
        };
        let (IpAddr::V6(reg), IpAddr::V6(host)) = (self.target_ip, ip) else {
            return false;
        };
        self.requested && self.channel_bound() && self.webrtc && !self.udp && !self.ipv6
            && self.until_ms.saturating_sub(self.issued_ms) <= 20_000
            && Self::scope(ip).is_some() && reg != host
            && reg.octets()[..8] == host.octets()[..8] && host.octets()[8..] != [0; 8]
    }

    pub fn target_candidate(&self, endpoint: SocketAddr, host: bool) -> bool {
        endpoint.ip() == self.target_ip
            || (host && Some(endpoint.ip()) == self.target_ice_ip && self.valid_ice_pin())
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
            && self.valid_ice_pin()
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

// The operator observes EOF on rejection or when the signaling exchange
// ends. No client data, even an address or target ID, goes to this socket.
pub(super) struct Receipt {
    #[cfg(unix)]
    _link: tokio::net::UnixStream,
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

    fn requested(&self) -> Option<Grant> {
        let mut g = self.file::<Grant>("request.json")?;
        g.requested = true;
        if !g.valid(now_ms()) || !g.channel_bound() || g.issued_ms <= self.started_ms {
            return None;
        }
        Some(g)
    }

    pub fn active(&self, g: &Grant) -> bool {
        let current = if g.requested { self.requested() } else { self.grant() };
        current.as_ref() == Some(g)
    }

    // Never substitute an on-demand approval for a stale, malformed or
    // mismatching manual approval. No listener is installed by the server.
    pub async fn for_offer(&self, eligible: bool) -> Option<(Grant, Option<Arc<Receipt>>)> {
        let dir = self.dir.as_deref()?;
        match std::fs::symlink_metadata(dir.join("grant.json")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Some((self.grant()?, None)),
        }
        if !eligible {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let path = dir.join("request.sock");
            let uid = unsafe { hbb_common::libc::geteuid() };
            let private = |m: &std::fs::Metadata| m.uid() == uid && m.mode() & 0o077 == 0;
            let sm = std::fs::symlink_metadata(&path).ok()?;
            let dm = std::fs::symlink_metadata(dir).ok()?;
            if !private(&dm) || !dm.is_dir() || dir.canonicalize().ok()? != dir
                || !private(&sm) || !sm.file_type().is_socket() || sm.nlink() != 1
            {
                return None;
            }
            let before = now_ms();
            return tokio::time::timeout(Duration::from_millis(650), async {
                let mut link = tokio::net::UnixStream::connect(path).await.ok()?;
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if link.peer_cred().ok()?.uid() != uid {
                    return None;
                }
                link.write_all(b"rd-webrtc-1\n").await.ok()?;
                let mut reply = [0u8; 33];
                link.read_exact(&mut reply).await.ok()?;
                let g = self.requested()?;
                if reply[32] != b'\n' || reply[..32] != *g.id.as_bytes() || g.issued_ms < before
                    || !matches!(std::fs::symlink_metadata(dir.join("grant.json")),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                {
                    return None;
                }
                Some((g, Some(Arc::new(Receipt { _link: link }))))
            }).await.ok()?;
        }
        #[cfg(not(unix))]
        None
    }

    pub fn sockets(&self, g: &Grant) -> Option<Sockets> {
        if !self.active(g) {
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
    pub fn target_witness(&self, g: &Grant, endpoint: SocketAddr, host: bool) -> bool {
        if endpoint.ip() == g.target_ip {
            self.target_udp.contains(&endpoint)
        } else {
            g.target_candidate(endpoint, host) && self.target_ice_udp.contains(&endpoint)
        }
    }

    fn matches(&self, g: &Grant, now: u64) -> bool {
        self.grant == g.id
            && self.sampled_ms >= g.issued_ms
            && now.checked_sub(self.sampled_ms).is_some_and(|n| n <= 600)
            && [
                (&self.target_tcp, Some(g.target_ip)),
                (&self.target_udp, Some(g.target_ip)),
                (&self.target_ice_udp, g.target_ice_ip),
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
            requested: false,
            id: "ab".repeat(16),
            issued_ms: 1,
            until_ms: 20_000,
            user_id: 7,
            viewer_id: "100001".into(),
            viewer_uuid: "test-viewer".into(),
            viewer_ip: ViewerSource::Exact("192.0.2.1".parse().unwrap()),
            target_id: "100002".into(),
            target_ip: "192.0.2.2".parse().unwrap(),
            target_ice_ip: None,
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
            target_ice_udp: vec![],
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
            target_ice_udp: vec![],
            viewer_udp: vec![],
        };
        assert!(s.matches(&g, 610));
        assert!(!s.matches(&g, 611));
        s.viewer_udp.push("[2001:db8::1]:43002".parse().unwrap());
        assert!(!s.matches(&g, 610));
    }

    #[test]
    fn host_pin_is_not_a_prefix_or_a_registration() {
        let mut g = channel();
        let ep = "[2001:db8::3]:41001".parse::<SocketAddr>().unwrap();
        g.target_ice_ip = Some(ep.ip());
        assert!(!g.valid(10)); // not a request
        g.requested = true;
        assert!(g.valid(10));
        assert!(!g.channel_peer(ep));
        assert!(g.target_candidate(ep, true));
        assert!(!g.target_candidate(ep, false));
        assert!(!g.target_candidate("[2001:db8::4]:41001".parse().unwrap(), true));
        for bad in ["::", "2001:db8::", "2001:db8::2", "2001:db8:0:1::3", "192.0.2.3", "fd00::3"] {
            g.target_ice_ip = Some(bad.parse().unwrap());
            assert!(!g.valid(10));
        }
        g.target_ice_ip = Some(ep.ip());
        g.until_ms = g.issued_ms + 20_001;
        assert!(!g.valid(10));
        g.until_ms = g.issued_ms + 20_000;
        g.viewer_ip = ViewerSource::Exact("2001:db8::1".parse().unwrap());
        assert!(!g.valid(10));
    }

    #[test]
    fn separate_udp_witness_needs_exact_ip_port_type_and_grant() {
        let mut g = channel();
        let ep = "[2001:db8::3]:41001".parse::<SocketAddr>().unwrap();
        let mut s = Sockets {
            grant: g.id.clone(), sampled_ms: 100,
            target_tcp: vec!["[2001:db8::2]:41000".parse().unwrap()],
            target_udp: vec!["[2001:db8::2]:41001".parse().unwrap()],
            target_ice_udp: vec![ep], viewer_udp: vec![],
        };
        assert!(!s.matches(&g, 100));
        g.requested = true;
        g.target_ice_ip = Some(ep.ip());
        assert!(s.matches(&g, 700) && !s.matches(&g, 701));
        assert!(s.target_witness(&g, ep, true));
        assert!(!s.target_witness(&g, ep, false));
        assert!(!s.target_witness(&g, "[2001:db8::3]:41002".parse().unwrap(), true));
        s.target_ice_udp.clear();
        assert!(!s.target_witness(&g, ep, true));
        for other in ["[2001:db8::3]:80", "[2001:db8::4]:41001", "[2001:db8::2]:41001"] {
            s.target_ice_udp = vec![other.parse().unwrap()];
            assert!(!s.matches(&g, 100));
        }
        s.target_ice_udp = vec![ep];
        s.target_tcp.push(ep);
        assert!(!s.matches(&g, 100));
        s.target_tcp.pop();
        s.target_udp.push(ep);
        assert!(!s.matches(&g, 100));
        s.target_udp.pop();
        s.grant = "ff".repeat(16);
        assert!(!s.matches(&g, 100));
    }

    #[cfg(unix)]
    mod demand {
        use super::*;
        use std::{fs, os::unix::fs::{DirBuilderExt, PermissionsExt}};

        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn fixture() -> (Temp, Trust, tokio::net::UnixListener) {
            let dir = std::env::temp_dir().canonicalize().unwrap()
                .join(format!("rd-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let socket = dir.join("request.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            fs::set_permissions(socket, fs::Permissions::from_mode(0o600)).unwrap();
            (Temp(dir.clone()), Trust { dir: Some(dir), started_ms: now_ms()-1 }, listener)
        }

        fn publish(root: &Path, name: &str) {
            let at = now_ms();
            let data = serde_json::json!({
                "id":"ab".repeat(16), "issued_ms":at, "until_ms":at+20000,
                "user_id":1, "viewer_id":"100001", "viewer_uuid":"fixture",
                "viewer_ip":{"bind":"authenticated-tcp6-once-v1"},
                "target_id":"100002", "target_ip":"2001:db8::2",
                "target_pk_sha256":"1".repeat(64), "target_uuid_sha256":"2".repeat(64),
                "webrtc":true, "ipv6":false, "udp":false
            });
            fs::write(root.join(name), data.to_string()).unwrap();
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[tokio::test]
        async fn request_needs_private_socket_and_matching_receipt() {
            let (root, trust, server) = fixture();
            for ok in [false, true] {
                let handler = async {
                    let (mut stream, _) = server.accept().await.unwrap();
                    let mut buf = [0; 12];
                    stream.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"rd-webrtc-1\n");
                    publish(&root.0, "request.json");
                    let id = if ok { "ab" } else { "00" };
                    stream.write_all(format!("{}\n", id.repeat(16)).as_bytes()).await.unwrap();
                    stream
                };
                let (result, mut stream) = tokio::join!(trust.for_offer(true), handler);
                assert_eq!(result.is_some(), ok);
                if let Some((g, receipt)) = result {
                    assert!(g.requested && trust.active(&g) && receipt.is_some());
                    assert!(trust.grant().is_none());
                    fs::remove_file(root.0.join("request.json")).unwrap();
                    assert!(!trust.active(&g));
                }
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }
        }

        #[tokio::test]
        async fn no_implicit_activation_or_manual_replacement() {
            let (root, trust, server) = fixture();
            publish(&root.0, "request.json");
            assert!(trust.for_offer(false).await.is_none());
            fs::write(root.0.join("grant.json"), "invalid").unwrap();
            assert!(trust.for_offer(true).await.is_none());
            publish(&root.0, "grant.json");
            assert!(matches!(trust.for_offer(true).await, Some((_, None))));
            fs::remove_file(root.0.join("grant.json")).unwrap();
            fs::set_permissions(root.0.join("request.sock"), fs::Permissions::from_mode(0o666)).unwrap();
            assert!(trust.for_offer(true).await.is_none());
            assert!(tokio::time::timeout(Duration::from_millis(15), server.accept()).await.is_err());
            drop(server);
            assert!(trust.for_offer(true).await.is_none());
        }
    }
}
