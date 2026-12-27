//! Additive fields from public hbb_common 4aa4ed2. Retain the pinned server
//! submodule; never relay an unknown-fields bag from the incoming message.
use hbb_common::{
    protobuf::{Message, UnknownFields, UnknownValueRef},
    rendezvous_proto::RendezvousMessage,
};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

pub(super) const REQUEST_OFFER: u32 = 12;
pub(super) const PUNCH_OFFER: u32 = 10;
pub(super) const SENT_ANSWER: u32 = 8;
pub(super) const RESPONSE_ANSWER: u32 = 12;
pub(super) const ICE: u32 = 29;

fn only(fields: &UnknownFields, tag: u32) -> Option<&[u8]> {
    let mut matches = fields.iter().filter(|(n, _)| *n == tag);
    match (matches.next()?.1, matches.next()) {
        (UnknownValueRef::LengthDelimited(v), None) => Some(v),
        _ => None,
    }
}

pub(super) fn put(m: &mut impl Message, tag: u32, data: &[u8]) {
    m.mut_unknown_fields()
        .add_length_delimited(tag, data.to_vec());
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    r#type: String,
    sdp: String,
    ice_policy: String,
}

pub(super) struct Description {
    pub text: String,
    pub fingerprint: String,
}

fn number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok()
}

fn credential(s: &str, min: usize) -> bool {
    (min..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Only the stock single data-channel description. No candidate, connection
/// address, arbitrary extension, second fingerprint, URL, media or TURN policy.
pub(super) fn description(m: &impl Message, tag: u32, offer: bool) -> Option<Description> {
    let bytes = only(m.unknown_fields(), tag)?;
    if bytes.len() > 1536 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let env: Envelope =
        serde_json::from_slice(&base64::decode(text.strip_prefix("webrtc://")?).ok()?).ok()?;
    if env.ice_policy != "all" || env.r#type != if offer { "offer" } else { "answer" } {
        return None;
    }
    let mut seen = std::collections::HashSet::new();
    let mut fingerprint = None;
    for line in env.sdp.strip_suffix("\r\n")?.split("\r\n") {
        if !seen.insert(line.split(':').next()?) {
            return None;
        }
        match line {
            "v=0"
            | "s=-"
            | "t=0 0"
            | "a=group:BUNDLE 0"
            | "a=extmap-allow-mixed"
            | "m=application 9 UDP/DTLS/SCTP webrtc-datachannel"
            | "c=IN IP4 0.0.0.0"
            | "a=mid:0"
            | "a=sendrecv"
            | "a=sctp-port:5000" => (),
            "a=setup:actpass" if offer => (),
            "a=setup:active" | "a=setup:passive" if !offer => (),
            _ if line.starts_with("o=- ") => {
                let fields = line.strip_prefix("o=- ")?.strip_suffix(" IN IP4 0.0.0.0")?;
                let (session, version) = fields.split_once(' ')?;
                if !number(session) || !number(version) {
                    return None;
                }
            }
            _ if line.starts_with("a=fingerprint:") => {
                let fp = line.strip_prefix("a=fingerprint:")?;
                let hash = fp.strip_prefix("sha-256 ")?;
                if hash.len() != 95
                    || !hash
                        .split(':')
                        .all(|pair| pair.len() == 2 && pair.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return None;
                }
                fingerprint = Some(fp.to_owned());
            }
            _ if line
                .strip_prefix("a=ice-ufrag:")
                .is_some_and(|v| credential(v, 4)) =>
            {
                ()
            }
            _ if line
                .strip_prefix("a=ice-pwd:")
                .is_some_and(|v| credential(v, 22)) =>
            {
                ()
            }
            _ => return None,
        }
    }
    if !env.sdp.starts_with("v=0\r\no=- ")
        || ![
            "a=ice-ufrag",
            "a=ice-pwd",
            "a=setup",
            "a=mid",
            "a=sctp-port",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
            "c=IN IP4 0.0.0.0",
        ]
        .iter()
        .all(|key| seen.contains(key))
    {
        return None;
    }
    Some(Description {
        text: text.to_owned(),
        fingerprint: fingerprint?,
    })
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Candidate {
    candidate: String,
    sdp_mid: Option<String>,
    sdp_m_line_index: Option<u16>,
    username_fragment: Option<String>,
}

pub(in crate::rendezvous_server) struct Ice {
    pub id: String,
    pub route: Vec<u8>,
    pub session: String,
    pub endpoint: SocketAddr,
    pub host: bool,
    json: String,
}

impl Ice {
    pub(in crate::rendezvous_server) fn read(msg: &RendezvousMessage) -> Option<Self> {
        if msg.union.is_some() || msg.unknown_fields().iter().count() != 1 {
            return None;
        }
        let mut bytes = only(msg.unknown_fields(), ICE)?;
        if bytes.len() > 1536 {
            return None;
        }
        // All four stock fields are bounded length-delimited byte strings.
        let mut fields: [Option<&[u8]>; 4] = [None; 4];
        while !bytes.is_empty() {
            let tag = *bytes.first()?;
            if !matches!(tag, 10 | 18 | 26 | 34) {
                return None;
            }
            let slot = &mut fields[(tag / 8 - 1) as usize];
            let (size, tail) = read_length(&bytes[1..])?;
            if slot.replace(tail.get(..size)?).is_some() {
                return None;
            }
            bytes = tail.get(size..)?;
        }
        let id = std::str::from_utf8(fields[0].unwrap_or_default()).ok()?;
        let route = fields[1].unwrap_or_default();
        let session = std::str::from_utf8(fields[2]?).ok()?;
        if id.is_empty() == route.is_empty()
            || route.len() > 18
            || id.len() > 64
            || session.len() != 103
        {
            return None;
        }
        let mut c: Candidate = serde_json::from_slice(fields[3]?).ok()?;
        if !matches!(c.sdp_mid.as_deref(), None | Some("") | Some("0"))
            || c.sdp_m_line_index.unwrap_or_default() != 0
            || c.username_fragment
                .as_deref()
                .is_some_and(|x| !x.is_empty() && !credential(x, 4))
        {
            return None;
        }
        let parts: Vec<_> = c.candidate.strip_prefix("candidate:")?.split(' ').collect();
        let [foundation, "1", "udp", priority, ip, port, "typ", kind, ext @ ..] = &parts[..] else {
            return None;
        };
        if !number(foundation)
            || !number(priority)
            || !number(port)
            || priority.parse::<u32>().is_err()
        {
            return None;
        }
        let ip = ip.parse::<IpAddr>().ok()?;
        let host = *kind == "host";
        let port = port.parse::<u16>().ok()?;
        if port < 1024 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return None;
        }
        match (*kind, ext) {
            ("host", []) => (),
            ("srflx", ["raddr", _, "rport", _]) => {
                // Do not disclose a secondary unapproved address.
                c.candidate = format!(
                    "candidate:{} 1 udp {} {} {} typ srflx raddr {} rport 0",
                    foundation,
                    priority,
                    ip,
                    port,
                    if ip.is_ipv4() { "0.0.0.0" } else { "::" }
                );
            }
            _ => return None,
        }
        Some(Self {
            id: id.to_owned(),
            route: route.to_vec(),
            session: session.to_owned(),
            endpoint: SocketAddr::new(ip, port),
            host,
            json: serde_json::to_string(&c).ok()?,
        })
    }

    /// A recipient needs only the authenticated session key and one checked
    /// candidate. The destination is a server-held channel, never packet data.
    pub(super) fn message(&self) -> RendezvousMessage {
        let mut body = Vec::new();
        for (tag, v) in [(26, &self.session), (34, &self.json)] {
            body.push(tag);
            let n = v.len();
            if n >= 128 {
                body.push((n as u8 & 127) | 128);
                body.push((n >> 7) as u8);
            } else {
                body.push(n as u8);
            }
            body.extend_from_slice(v.as_bytes());
        }
        let mut msg = RendezvousMessage::new();
        put(&mut msg, ICE, &body);
        msg
    }
}

fn read_length(bytes: &[u8]) -> Option<(usize, &[u8])> {
    match bytes {
        [n, rest @ ..] if *n < 128 => Some((*n as usize, rest)),
        [a, b, rest @ ..] if (1..=11).contains(b) => {
            Some(((*a & 127) as usize + 128 * (*b as usize), rest))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::rendezvous_proto::PunchHoleRequest;

    fn sdp(extra: &str) -> PunchHoleRequest {
        let fp = std::iter::repeat("AB")
            .take(32)
            .collect::<Vec<_>>()
            .join(":");
        let sdp=format!("v=0\r\no=- 123 42 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=fingerprint:sha-256 {fp}\r\na=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\na=ice-ufrag:example\r\na=ice-pwd:syntheticExamplePassword1234\r\n{extra}");
        let envelope = serde_json::json!({"sdp":sdp,"type":"offer","ice_policy":"all"});
        let mut p = PunchHoleRequest::new();
        put(
            &mut p,
            REQUEST_OFFER,
            format!("webrtc://{}", base64::encode(envelope.to_string())).as_bytes(),
        );
        p
    }
    #[test]
    fn accepts_stock_trickle_only() {
        let mut p = sdp("");
        assert!(description(&p, REQUEST_OFFER, true).is_some());
        assert!(description(&p, REQUEST_OFFER, false).is_none());
        put(&mut p, REQUEST_OFFER, b"unexpected");
        assert!(description(&p, REQUEST_OFFER, true).is_none());
        for extra in [
            "a=candidate:1 1 udp 1 192.0.2.1 4001 typ host\r\n",
            "a=setup:actpass\r\n",
            "a=end-of-candidates\r\n",
            "a=ice-ufrag:duplicate\r\n",
            "c=IN IP4 192.0.2.3\r\n",
            "a=unknown\r\n",
        ] {
            assert!(description(&sdp(extra), REQUEST_OFFER, true).is_none());
        }
    }
    fn ice(input: &str) -> RendezvousMessage {
        let session = description(&sdp(""), REQUEST_OFFER, true)
            .unwrap()
            .fingerprint;
        let mut raw = vec![10, 6];
        raw.extend(b"123456");
        raw.extend([26, session.len() as u8]);
        raw.extend_from_slice(session.as_bytes());
        let candidate = serde_json::json!({"candidate":format!("candidate:{input}")}).to_string();
        raw.extend([34, candidate.len() as u8]);
        raw.extend_from_slice(candidate.as_bytes());
        let mut m = RendezvousMessage::new();
        put(&mut m, ICE, &raw);
        RendezvousMessage::parse_from_bytes(&m.write_to_bytes().unwrap()).unwrap()
    }
    #[test]
    fn ice_is_single_purpose_and_routing_free_on_output() {
        let mut msg = ice("1 1 udp 2130706431 2001:db8::1 41352 typ host");
        let x = Ice::read(&msg).unwrap();
        assert_eq!(x.id, "123456");
        assert_eq!(x.endpoint, "[2001:db8::1]:41352".parse().unwrap());
        assert!(x.host);
        assert!(!Ice::read(&ice("1 1 udp 1 2001:db8::1 41352 typ srflx raddr :: rport 0")).unwrap().host);
        assert!(Ice::read(&x.message()).is_none());
        put(&mut msg, ICE, b"more");
        assert!(Ice::read(&msg).is_none());
        for bad in [
            "1 1 udp 1 127.0.0.1 4567 typ host",
            "2 1 tcp 1 192.0.2.1 4567 typ host",
            "1 1 udp 1 example.test 4567 typ host",
            "2 1 udp 1 192.0.2.1 4567 typ relay",
            "3 1 udp 1 192.0.2.1 80 typ host",
            "4 1 udp 1 192.0.2.1 4567 typ host extra",
        ] {
            assert!(Ice::read(&ice(bad)).is_none());
        }
    }
}
