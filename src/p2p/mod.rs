//! Authenticated stock direct signaling. Data and final remote-control
//! authentication remain entirely between stock clients. No new listeners.
use super::*;
use crate::p2p_admission::{AdmissionStore, AttemptId, PeerPair, Transport, Verification};
use crate::p2p_ipv6::{stock_ipv6_bytes, verified_ipv6_candidate};
use hbb_common::protobuf::Message as _;
use std::{collections::HashSet, sync::Mutex as Lock};
use trust::{Grant, Trust};
mod trust;
pub(super) mod wire;

const LIMIT: usize = 128;
const LIFETIME: Duration = Duration::from_secs(15);
const MAPPING: Duration = Duration::from_secs(3);
pub(super) type Out = mpsc::Sender<RendezvousMessage>;

fn event(name: &'static str) {
    if review(&ROUTE_BUDGET) {
        log::info!("p2p_verified_v1 phase={}", name);
    }
}

#[derive(Clone)]
struct Registration {
    id: String,
    out: Out,
}
#[derive(Clone)]
struct Session {
    id: AttemptId,
    grant: Arc<Grant>,
    _receipt: Option<Arc<trust::Receipt>>,
    viewer: Out,
    target: Out,
    registered: SocketAddr,
    transport: Transport,
    fingerprint: String,
    route: Bytes,
    relay: String,
    deadline: Instant,
}

struct Exchange {
    session: Session,
    complete: bool,
    relay_only: bool,
    delivered: HashSet<(bool, SocketAddr)>,
}

struct State {
    registered: HashMap<SocketAddr, Registration>,
    sessions: HashMap<SocketAddr, Exchange>,
    // A closed viewer must not make the same offer or return route reusable
    // during the late-answer window. Keep no SDP, ICE or account material here.
    recent: HashMap<SocketAddr, (Instant, String)>,
    // Mobile approvals have one use even if the TCP connection goes away.
    // No address, session credential or SDP is retained in this table.
    spent: HashMap<String, Instant>,
    admission: AdmissionStore,
    probes: HashMap<SocketAddr, (Instant, String)>,
    budget: (Instant, u32),
}

impl State {
    fn prune(&mut self, now: Instant) {
        self.registered.retain(|_, r| !r.out.is_closed());
        self.sessions.retain(|_, x| {
            x.session.deadline > now
                && !x.session.viewer.is_closed()
                && !x.session.target.is_closed()
        });
        self.recent.retain(|_, (deadline, _)| *deadline > now);
        self.spent.retain(|_, deadline| *deadline > now);
        self.probes
            .retain(|_, (t, _)| now.duration_since(*t) < MAPPING);
        if now.duration_since(self.budget.0) >= Duration::from_secs(1) {
            self.budget = (now, 0);
        }
    }
    fn available(&self, addr: SocketAddr, fingerprint: &str) -> bool {
        self.recent.len() < LIMIT
            && !self.recent.contains_key(&addr)
            && (fingerprint.is_empty() || !self.recent.values().any(|(_, fp)| fp == fingerprint))
    }
    fn spend_channel(&mut self, id: &str, now: Instant) -> bool {
        if self.spent.len() >= LIMIT || self.spent.contains_key(id) {
            return false;
        }
        self.spent.insert(id.to_owned(), now + Duration::from_secs(300));
        true
    }
    fn by_route(&self, route: &[u8]) -> Option<(SocketAddr, Session)> {
        self.sessions
            .iter()
            .find(|(_, v)| v.session.route.as_ref() == route)
            .map(|(a, v)| (*a, v.session.clone()))
    }
}

pub(super) struct Broker {
    trust: Trust,
    state: Lock<State>,
    checks: tokio::sync::Semaphore,
    datagrams: Arc<tokio::sync::Semaphore>,
}

impl Broker {
    pub fn new() -> Self {
        Self {
            trust: Trust::new(),
            checks: tokio::sync::Semaphore::new(32),
            datagrams: Arc::new(tokio::sync::Semaphore::new(8)),
            state: Lock::new(State {
                registered: HashMap::new(),
                sessions: HashMap::new(),
                recent: HashMap::new(),
                spent: HashMap::new(),
                probes: HashMap::new(),
                admission: AdmissionStore::new(LIMIT, LIFETIME),
                budget: (Instant::now(), 0),
            }),
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.prune(Instant::now());
        s
    }
    pub fn enabled(&self) -> bool {
        self.trust.enabled()
    }
    pub fn prune(&self) {
        drop(self.lock());
    }
    pub fn register(&self, addr: SocketAddr, id: String, out: &Out) -> bool {
        let mut state = self.lock();
        if state.registered.len() >= LIMIT || id.len() > 64 {
            return false;
        }
        state.registered.insert(
            try_into_v4(addr),
            Registration {
                id,
                out: out.clone(),
            },
        );
        event("secure_registration");
        true
    }
    pub fn notify(&self, addr: SocketAddr, id: &str, msg: &RendezvousMessage) -> Option<bool> {
        let state = self.lock();
        let r = state.registered.get(&try_into_v4(addr))?;
        Some(r.id == id && r.out.try_send(msg.clone()).is_ok())
    }
    pub fn pending(&self, addr: SocketAddr, out: &Out) -> bool {
        self.lock()
            .sessions
            .get(&try_into_v4(addr))
            .is_some_and(|x| x.session.viewer.same_channel(out))
    }
    // A dedicated encrypted answer connection can close immediately after
    // writing. Establish ownership while the stock client awaits our greeting.
    pub async fn witnessed_tcp(&self, addr: SocketAddr) -> Option<String> {
        if !self.enabled() {
            return None;
        }
        let addr = try_into_v4(addr);
        // A logged-in stock client does not wait for the mapping once it
        // receives our greeting. Give its concurrent UDP burst one short
        // scheduling turn, only during this viewer's approved UDP window.
        if self
            .trust
            .grant()
            .is_some_and(|g| g.udp && g.exact_viewer() == Some(addr.ip()))
            && !ALWAYS_USE_RELAY.load(Ordering::SeqCst)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
            return None;
        }
        let g = {
            let state = self.lock();
            state
                .sessions
                .values()
                .find(|x| {
                    x.session.transport == Transport::WebRtc
                        && x.session.grant.target_ip == addr.ip()
                })?
                .session
                .grant
                .clone()
        };
        let _slot = self.checks.try_acquire().ok()?;
        self.trust
            .until(&g, |s| s.target_tcp.contains(&addr))
            .await?;
        Some(g.id.clone())
    }
    // Exactly the stock empty TestNatRequest and only a short, explicitly
    // approved measurement window. No peer or address is supplied in it.
    pub fn probe(&self, addr: SocketAddr, bytes: &[u8]) -> bool {
        if !self.enabled()
            || bytes != [0xa2, 1, 0]
            || addr.port() < 1024
            || ALWAYS_USE_RELAY.load(Ordering::SeqCst)
        {
            return false;
        }
        let addr = try_into_v4(addr);
        let Some(g) = self.trust.grant() else {
            return false;
        };
        if !g.udp || g.exact_viewer() != Some(addr.ip()) {
            return false;
        }
        let mut state = self.lock();
        if state.budget.1 >= 32 || state.probes.len() >= LIMIT {
            return false;
        }
        state.budget.1 += 1;
        state.probes.entry(addr).or_insert((Instant::now(), g.id));
        event("mapping_observed");
        true
    }
}

fn pair(g: &Grant) -> PeerPair {
    PeerPair {
        requester: g.viewer_id.clone(),
        recipient: g.target_id.clone(),
    }
}

fn v6(raw: &[u8], observed: SocketAddr, owned: &[SocketAddr]) -> Option<Bytes> {
    owned.iter().find_map(|addr| match addr {
        SocketAddr::V6(endpoint) => verified_ipv6_candidate(raw, observed, *endpoint)
            .ok()
            .map(|candidate| stock_ipv6_bytes(candidate).into()),
        _ => None,
    })
}

fn stock(version: &str) -> bool {
    matches!(version, "1.5.4" | "1.5.5")
}

// The 1.5.1 and 1.5.3 viewer paths use the same rendezvous schema, WebRTC
// implementation, offer construction, key exchange and DTLS binding as 1.5.4.
// This is NOT a responder, KCP, arbitrary 1.5.x or build-suffix allowlist.
fn rtc_viewer(version: &str) -> bool {
    matches!(version, "1.5.1" | "1.5.3")
}

pub(super) fn supports_relay_flag(version: &str) -> bool {
    stock(version) || rtc_viewer(version)
}

// Fixed labels only. Never log a substring, hash or length of a wire value.
fn release_class(version: &str) -> &'static str {
    match version {
        "1.5.5" => "v155",
        "1.5.4" => "v154",
        "1.5.3" => "v153",
        "1.5.1" => "v151",
        "" => "absent",
        "1.5.4+72" => "package154",
        _ if version.starts_with("1.5.4") => "other154",
        _ if version.starts_with("1.5.") => "other15",
        _ => "other",
    }
}

// A field being present says nothing about its validity. This is strictly
// a precondition check, before reading grants, parsing SDP or contacting IPC.
// No client-supplied text, lengths, identity or endpoints in the diagnostic.
#[derive(Debug, PartialEq)]
struct RequestGate {
    encrypted: bool,
    keyed: bool,
    policy: bool,
    supported: bool,
    rtc_only: bool,
    single_offer: bool,
    release: &'static str,
    desktop: bool,
    login: bool,
    rtc: bool,
    udp: bool,
    v6: bool,
}

impl RequestGate {
    fn new(ph: &PunchHoleRequest, encrypted: bool, keyed: bool, relay: bool) -> Self {
        let rtc = ph
            .unknown_fields()
            .iter()
            .any(|(n, _)| n == wire::REQUEST_OFFER);
        let rtc_only = rtc_viewer(&ph.version);
        let single_offer = rtc
            && ph.udp_port == 0
            && ph.upnp_port == 0
            && ph.socket_addr_v6.is_empty()
            && ph.unknown_fields().iter().count() == 1;
        Self {
            encrypted,
            keyed,
            policy: !relay && !ph.force_relay,
            supported: stock(&ph.version) || (rtc_only && single_offer),
            rtc_only,
            single_offer,
            release: release_class(&ph.version),
            desktop: ph.conn_type.enum_value().ok() == Some(ConnType::DEFAULT_CONN),
            login: !ph.token.is_empty(),
            rtc,
            udp: ph.udp_port > 0,
            v6: !ph.socket_addr_v6.is_empty(),
        }
    }

    fn eligible(&self) -> bool {
        self.encrypted && self.keyed && self.policy && self.supported && self.desktop && self.login
    }

    fn permits(&self, transport: Transport) -> bool {
        self.eligible() && (!self.rtc_only || transport == Transport::WebRtc)
    }

    fn record(&self) {
        if review(&ROUTE_BUDGET) {
            log::info!(
                "p2p_gate_v2 encrypted={} keyed={} policy={} supported={} desktop={} login={} rtc={} udp={} v6={} release={}",
                self.encrypted, self.keyed, self.policy, self.supported, self.desktop,
                self.login, self.rtc, self.udp, self.v6, self.release
            );
        }
    }
}

impl RendezvousServer {
    // The witness can lag behind the first datagram. Never stall the main
    // registration/NAT loop while waiting for it. No arbitrary UDP downlink.
    pub(super) fn receive_udp_answer(&self, addr: SocketAddr, reply: PunchHoleSent) {
        if !self.direct.enabled()
            || reply.socket_addr.len() > 18
            || reply.id.len() > 64
            || reply.relay_server.len() > 512
            || !reply.socket_addr_v6.is_empty()
            || reply.unknown_fields().iter().next().is_some()
        {
            return;
        }
        let source = try_into_v4(addr);
        let Some((_, s)) = self.direct.lock().by_route(&reply.socket_addr) else {
            return;
        };
        if s.transport != Transport::Udp
            || s.grant.target_ip != source.ip()
            || s.grant.target_id != reply.id
            || !stock(&reply.version)
        {
            return;
        }
        let Ok(slot) = self.direct.datagrams.clone().try_acquire_owned() else {
            return;
        };
        let server = self.clone();
        tokio::spawn(async move {
            let _slot = slot;
            server
                .verified_answer(source, Reply::Sent(&reply, true), false, None)
                .await;
        });
    }

    // Pin and sign the *same* key snapshot, even when a peer re-registers
    // while the independent witness is being queried.
    async fn signed_target(&self, session: &Session) -> Option<Bytes> {
        let g = &session.grant;
        let peer = self.pm.get_in_memory(&g.target_id).await?;
        let p = peer.read().await;
        if !g.pinned(&p.uuid, &p.pk)
            || try_into_v4(p.socket_addr) != session.registered
            || p.last_reg_time.elapsed().as_millis() >= REG_TIMEOUT as u128
            || !self
                .direct
                .lock()
                .registered
                .get(&session.registered)
                .is_some_and(|r| r.id == g.target_id && r.out.same_channel(&session.target))
        {
            return None;
        }
        let payload = hbb_common::message_proto::IdPk {
            id: g.target_id.clone(),
            pk: p.pk.clone(),
            ..Default::default()
        }
        .write_to_bytes()
        .ok()?;
        Some(sign::sign(&payload, self.inner.sk.as_ref()?).into())
    }

    async fn pinned_control(&self, g: &Grant, registered: SocketAddr, out: &Out) -> bool {
        if ALWAYS_USE_RELAY.load(Ordering::SeqCst) || out.is_closed() {
            return false;
        }
        let Some(peer) = self.pm.get_in_memory(&g.target_id).await else {
            return false;
        };
        let r = peer.read().await;
        try_into_v4(r.socket_addr) == registered
            && registered.ip() == g.target_ip
            && r.last_reg_time.elapsed().as_millis() < (REG_TIMEOUT as u128)
            && g.pinned(&r.uuid, &r.pk)
            && self
                .direct
                .lock()
                .registered
                .get(&registered)
                .is_some_and(|entry| entry.id == g.target_id && out.same_channel(&entry.out))
    }

    /// The outer handler verified the existing key/login policy and found
    /// an online target. A miss leaves the original instruction untouched.
    pub(super) async fn verified_offer(
        &self,
        addr: SocketAddr,
        registered: SocketAddr,
        ph: &PunchHoleRequest,
        base: &PunchHole,
        out: &Out,
        encrypted: bool,
        has_key: bool,
    ) -> Option<()> {
        let gate = RequestGate::new(
            ph,
            encrypted,
            has_key && self.inner.sk.is_some(),
            self.is_lan(addr) != self.is_lan(registered) || ALWAYS_USE_RELAY.load(Ordering::SeqCst),
        );
        gate.record();
        if !self.direct.enabled() || !gate.eligible() {
            return None;
        }
        let addr = try_into_v4(addr);
        let registered = try_into_v4(registered);
        let has_offer = gate.rtc;
        event(if has_offer {
            "request_rtc"
        } else if gate.udp {
            "request_udp"
        } else if gate.v6 {
            "request_v6"
        } else {
            "request_tcp"
        });
        if !has_offer && ph.udp_port == 0 && ph.socket_addr_v6.is_empty() {
            return None;
        }
        let Ok(_slot) = self.direct.checks.try_acquire() else {
            event("checks_busy");
            return None;
        };
        let requestable = gate.single_offer
            && gate.permits(Transport::WebRtc)
            && addr.is_ipv6()
            && registered.is_ipv6()
            && addr.ip() != registered.ip()
            && addr.port() >= 1024
            && AddrMangle::decode(&base.socket_addr) == addr
            && self.direct.lock().registered.get(&registered)
                .is_some_and(|r| r.id == ph.id && !r.out.is_closed());
        let Some((g, receipt)) = self.direct.trust.for_offer(requestable).await else {
            event("grant_unavailable");
            return None;
        };
        let channel_bound = g.channel_bound();
        if g.target_id != ph.id
            || g.target_ip != registered.ip()
            || g.exact_viewer().is_some_and(|ip| ip != addr.ip())
        {
            event("pair_mismatch");
            return None;
        }
        // `encrypted` is set only on the keyed native TCP stream (never
        // WebSocket). The route must be the kernel peer on this same stream,
        // not a candidate, a header or a previous request for this device.
        if channel_bound
            && (!gate.single_offer
                || !gate.permits(Transport::WebRtc)
                || !g.channel_peer(addr)
                || AddrMangle::decode(&base.socket_addr) != addr)
        {
            event("viewer_channel_denied");
            return None;
        }
        if gate.rtc_only && (!g.webrtc || g.udp || g.ipv6) {
            event("rtc_only_grant_required");
            return None;
        }
        let target = self
            .direct
            .lock()
            .registered
            .get(&registered)
            .map(|r| r.out.clone());
        let Some(target) = target else {
            event("target_unregistered");
            return None;
        };
        if !self.pinned_control(&g, registered, &target).await {
            event("target_pin_denied");
            event("identity_denied");
            return None;
        }
        if !self.direct.trust.logged_in(&g, &ph.token).await {
            event("viewer_identity_unavailable");
            event("identity_denied");
            return None;
        }
        let mut punch = base.clone();
        let mut fingerprint = String::new();
        let mut mapping = None;
        let transport = if has_offer && g.webrtc {
            // Combining a UDP port with an offer makes stock send the SDP
            // answer over UDP. Keep this attempt on encrypted signaling only.
            let Some(offer) = wire::description(ph, wire::REQUEST_OFFER, true) else {
                event("offer_rejected");
                return None;
            };
            fingerprint = offer.fingerprint;
            wire::put(&mut punch, wire::PUNCH_OFFER, offer.text.as_bytes());
            Transport::WebRtc
        } else if g.ipv6 && !ph.socket_addr_v6.is_empty() {
            let s = self
                .direct
                .trust
                .until(&g, |s| {
                    v6(&ph.socket_addr_v6, addr, &s.viewer_udp).is_some()
                })
                .await?;
            punch.socket_addr_v6 = v6(&ph.socket_addr_v6, addr, &s.viewer_udp)?;
            Transport::Ipv6
        } else if g.udp && ph.nat_type.enum_value().ok() == Some(NatType::ASYMMETRIC) {
            let endpoint = SocketAddr::new(addr.ip(), u16::try_from(ph.udp_port).ok()?);
            if endpoint.port() < 1024 {
                return None;
            }
            self.direct
                .trust
                .until(&g, |s| s.viewer_udp.contains(&endpoint))
                .await?;
            mapping = Some(endpoint);
            punch.udp_port = endpoint.port().into();
            Transport::Udp
        } else {
            return None;
        };
        let Some(evidence) = self.direct.trust.sockets(&g) else {
            event("proof_unavailable");
            return None;
        };
        if !evidence.target_tcp.contains(&registered)
            || !self.pinned_control(&g, registered, &target).await
        {
            event("control_unwitnessed");
            return None;
        }
        let proof = Verification {
            authenticated_pair: true,
            authorized_pair: true,
            endpoints_verified: match transport {
                Transport::WebRtc => !fingerprint.is_empty(),
                Transport::Ipv6 => v6(&punch.socket_addr_v6, addr, &evidence.viewer_udp).is_some(),
                Transport::Udp => mapping.is_some_and(|a| evidence.viewer_udp.contains(&a)),
            },
            mutually_supported: gate.permits(transport),
            encrypted_session_required: self.inner.sk.is_some(),
            forced_relay: ph.force_relay || ALWAYS_USE_RELAY.load(Ordering::SeqCst),
        };
        // Re-read after the asynchronous login and witness checks. A withdrawn
        // or replaced approval must not bind even if it was valid on arrival.
        if channel_bound && !self.direct.trust.active(&g) {
            event("grant_unavailable");
            return None;
        }
        let now = Instant::now();
        let id = AttemptId(*uuid::Uuid::new_v4().as_bytes());
        let mut state = self.direct.lock();
        if !state.available(addr, &fingerprint) || out.is_closed() {
            return None;
        }
        let permit = target.try_reserve().ok()?;
        // Only an authenticated, authorized and witnessed offer can claim a
        // channel. The state lock spans consumption and installing the exact
        // address + sender. Never rebind this grant, even on disconnect.
        if channel_bound && !state.spend_channel(&g.id, now) {
            event("viewer_channel_spent");
            return None;
        }
        if let Some(a) = mapping {
            let (seen, grant) = state.probes.remove(&a)?;
            if grant != g.id || seen.elapsed() >= MAPPING {
                return None;
            }
        }
        state
            .admission
            .begin(id, pair(&g), transport, proof, now)
            .ok()?;
        state
            .recent
            .insert(addr, (now + LIFETIME, fingerprint.clone()));
        let session = Session {
            id,
            grant: Arc::new(g),
            _receipt: receipt,
            viewer: out.clone(),
            target: target.clone(),
            registered,
            transport,
            fingerprint,
            route: punch.socket_addr.clone(),
            relay: punch.relay_server.clone(),
            deadline: now + LIFETIME,
        };
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole(punch);
        permit.send(msg);
        state.sessions.insert(
            addr,
            Exchange {
                session,
                complete: false,
                relay_only: false,
                delivered: HashSet::new(),
            },
        );
        drop(state);
        if channel_bound {
            event("viewer_channel_bound");
        }
        // If a second leg is missing or could not be witnessed, ask the
        // original registered target for a normal encrypted relay before
        // stock's first (3 s) retry. Never invent a mapping or NAT type.
        let mut fallback = base.clone();
        fallback.force_relay = true;
        let broker = self.direct.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1750)).await;
            let mut state = broker.lock();
            let Some(x) = state.sessions.get_mut(&addr) else {
                return;
            };
            if x.session.id != id || x.complete {
                return;
            }
            let mut msg = RendezvousMessage::new();
            msg.set_punch_hole(fallback);
            x.relay_only = true;
            x.session.fingerprint.clear();
            if x.session.target.try_send(msg).is_ok() {
                event("negotiation_expired");
            }
        });
        event(match transport {
            Transport::WebRtc => "offer_rtc",
            Transport::Ipv6 => "offer_v6",
            Transport::Udp => "offer_udp",
        });
        Some(())
    }

    pub(super) async fn verified_answer(
        &self,
        source: SocketAddr,
        response: Reply<'_>,
        encrypted: bool,
        witness: Option<&str>,
    ) -> bool {
        let Some((a, session)) = self.direct.lock().by_route(response.route()) else {
            return false;
        };
        let Some(_slot) = self.direct.checks.try_acquire().ok() else {
            return true;
        };
        let g = &session.grant;
        let source = try_into_v4(source);
        if source.ip() != g.target_ip || response.id() != g.target_id || !stock(response.version())
        {
            return true;
        }
        let relay_only = self
            .direct
            .lock()
            .sessions
            .get(&a)
            .is_some_and(|x| x.session.id == session.id && x.relay_only && !x.complete);
        if relay_only {
            if let Reply::Relay(r) = response {
                if uuid::Uuid::parse_str(&r.uuid).is_err() || !r.refuse_reason.is_empty() {
                    return true;
                }
                let Some(pk) = self.signed_target(&session).await else {
                    return true;
                };
                let mut rr = RelayResponse {
                    uuid: r.uuid.clone(),
                    version: r.version.clone(),
                    relay_server: session.relay.clone(),
                    ..Default::default()
                };
                rr.set_pk(pk);
                let mut msg = RendezvousMessage::new();
                msg.set_relay_response(rr);
                let mut state = self.direct.lock();
                if let Some(x) = state.sessions.get_mut(&a) {
                    if x.session.id == session.id && !x.complete && x.relay_only {
                        if session.viewer.try_send(msg).is_ok() {
                            x.complete = true;
                            event("fallback_relay");
                        }
                    }
                }
            }
            return true;
        }
        if !self
            .pinned_control(g, session.registered, &session.target)
            .await
        {
            return true;
        }
        let is_udp = matches!(response, Reply::Sent(_, true));
        if is_udp && session.transport != Transport::Udp {
            return true;
        }
        let mut answer = None;
        let mut ipv6 = Bytes::new();
        let mut udp = false;
        let is_relay = matches!(response, Reply::Relay(_));
        let sockets = match session.transport {
            Transport::WebRtc => {
                if !encrypted || witness != Some(g.id.as_str()) {
                    event("answer_unwitnessed");
                    return true;
                }
                answer = response
                    .description()
                    .filter(|a| a.fingerprint != session.fingerprint);
                if answer.is_none() {
                    event("answer_no_sdp");
                }
                self.direct.trust.sockets(g)
            }
            Transport::Udp if is_udp => {
                let s = self
                    .direct
                    .trust
                    .until(g, |s| s.target_udp.contains(&source))
                    .await;
                udp = s.is_some();
                s
            }
            Transport::Ipv6 if !response.raw_v6().is_empty() => {
                let s = self
                    .direct
                    .trust
                    .until(g, |s| {
                        v6(response.raw_v6(), source, &s.target_udp).is_some()
                    })
                    .await;
                ipv6 = s
                    .as_ref()
                    .and_then(|s| v6(response.raw_v6(), source, &s.target_udp))
                    .unwrap_or_default();
                s
            }
            Transport::Udp if !is_relay => return true,
            _ => self.direct.trust.sockets(g),
        };
        // A short-lived SDP answer channel is not a TCP punch. A missing or
        // rejected answer must not turn it into a new data destination.
        let direct_ready = match session.transport {
            Transport::WebRtc => answer.is_some(),
            Transport::Ipv6 => !ipv6.is_empty(),
            Transport::Udp => udp,
        };
        if (!direct_ready && !is_relay)
            || !sockets.is_some_and(|s| s.target_tcp.contains(&session.registered))
        {
            return true;
        }
        let has_v6 = !ipv6.is_empty();
        let mut msg = RendezvousMessage::new();
        let Some(pk) = self.signed_target(&session).await else {
            return true;
        };
        match response {
            Reply::Sent(r, _) => {
                let mut p = PunchHoleResponse {
                    socket_addr: AddrMangle::encode(source).into(),
                    pk,
                    relay_server: session.relay.clone(),
                    socket_addr_v6: ipv6,
                    is_udp: udp,
                    ..Default::default()
                };
                if let Ok(nat) = r.nat_type.enum_value() {
                    p.set_nat_type(nat);
                }
                if let Some(desc) = &answer {
                    wire::put(&mut p, wire::RESPONSE_ANSWER, desc.text.as_bytes());
                }
                msg.set_punch_hole_response(p);
            }
            Reply::Relay(r) => {
                if uuid::Uuid::parse_str(&r.uuid).is_err() || !r.refuse_reason.is_empty() {
                    return true;
                }
                let mut rr = RelayResponse {
                    uuid: r.uuid.clone(),
                    relay_server: session.relay.clone(),
                    version: r.version.clone(),
                    socket_addr_v6: ipv6,
                    ..Default::default()
                };
                rr.set_pk(pk);
                if let Some(desc) = &answer {
                    wire::put(&mut rr, wire::RESPONSE_ANSWER, desc.text.as_bytes());
                }
                msg.set_relay_response(rr);
            }
        }
        let proof = Verification {
            authenticated_pair: self
                .pinned_control(g, session.registered, &session.target)
                .await,
            authorized_pair: self.direct.trust.active(g),
            endpoints_verified: direct_ready || is_relay,
            mutually_supported: stock(response.version()),
            encrypted_session_required: self.inner.sk.is_some(),
            forced_relay: ALWAYS_USE_RELAY.load(Ordering::SeqCst),
        };
        let Ok(permit) = session.viewer.try_reserve() else {
            return true;
        };
        let mut state = self.direct.lock();
        if state
            .sessions
            .get(&a)
            .is_some_and(|x| !x.complete && !x.relay_only && x.session.id == session.id)
            && state
                .admission
                .consume(
                    session.id,
                    &pair(g),
                    session.transport,
                    proof,
                    Instant::now(),
                )
                .is_ok()
        {
            if let Some(entry) = state.sessions.get_mut(&a) {
                entry.complete = true;
                if answer.is_none() {
                    entry.session.fingerprint.clear();
                }
            }
            permit.send(msg);
            event(if udp {
                "ready_udp"
            } else if answer.is_some() {
                "ready_rtc"
            } else if has_v6 {
                "ready_v6"
            } else {
                "ready_relay"
            });
        }
        true
    }

    pub(super) async fn verified_ice(
        &self,
        source: SocketAddr,
        out: &Out,
        witness: Option<&str>,
        ice: wire::Ice,
    ) {
        let source = try_into_v4(source);
        let from_viewer = ice.route.is_empty();
        let found = {
            let state = self.direct.lock();
            if from_viewer {
                state
                    .sessions
                    .get(&source)
                    .map(|x| (source, x.session.clone()))
            } else {
                state.by_route(&ice.route)
            }
        };
        let Some((addr, s)) = found else {
            return;
        };
        let Some(_slot) = self.direct.checks.try_acquire().ok() else {
            return;
        };
        let g = &s.grant;
        if s.transport != Transport::WebRtc || ice.session != s.fingerprint {
            return;
        }
        let to = if from_viewer {
            if g.channel_bound() || ice.endpoint.ip() != source.ip()
                || !out.same_channel(&s.viewer) || ice.id != g.target_id {
                return;
            }
            &s.target
        } else {
            if source.ip() != g.target_ip || witness != Some(g.id.as_str()) {
                event("ice_target_channel_denied");
                return;
            }
            if !g.target_candidate(ice.endpoint, ice.host) {
                if ice.endpoint.is_ipv6() && ice.host {
                    event("ice_target_address_denied");
                }
                return;
            }
            &s.viewer
        };
        let checked = self
            .direct
            .trust
            .until(g, |p| {
                p.target_tcp.contains(&s.registered)
                    && if from_viewer {
                        p.viewer_udp.contains(&ice.endpoint)
                    } else {
                        p.target_tcp.contains(&source) && p.target_witness(g, ice.endpoint, ice.host)
                    }
            })
            .await;
        if checked.is_none()
            || !self.pinned_control(g, s.registered, &s.target).await
            || !self.direct.trust.active(g)
        {
            event("ice_unwitnessed");
            return;
        }
        let Ok(permit) = to.try_reserve() else {
            return;
        };
        let mut state = self.direct.lock();
        let Some(x) = state.sessions.get_mut(&addr) else {
            return;
        };
        if x.session.id != s.id
            || x.session.fingerprint != ice.session
            || x.delivered.len() >= 16
            || !x.delivered.insert((from_viewer, ice.endpoint))
        {
            return;
        }
        permit.send(ice.message());
        if !from_viewer && ice.endpoint.ip() != g.target_ip {
            event("ice_target_separate_v6");
        }
        event(if from_viewer {
            "ice_viewer"
        } else {
            "ice_target"
        });
    }
}

#[derive(Clone, Copy)]
pub(super) enum Reply<'a> {
    Sent(&'a PunchHoleSent, bool),
    Relay(&'a RelayResponse),
}
impl Reply<'_> {
    fn route(&self) -> &[u8] {
        match self {
            Self::Sent(r, _) => &r.socket_addr,
            Self::Relay(r) => &r.socket_addr,
        }
    }
    fn raw_v6(&self) -> &[u8] {
        match self {
            Self::Sent(r, _) => &r.socket_addr_v6,
            Self::Relay(r) => &r.socket_addr_v6,
        }
    }
    fn id(&self) -> &str {
        match self {
            Self::Sent(r, _) => &r.id,
            Self::Relay(r) => r.id(),
        }
    }
    fn version(&self) -> &str {
        match self {
            Self::Sent(r, _) => &r.version,
            Self::Relay(r) => &r.version,
        }
    }
    fn description(&self) -> Option<wire::Description> {
        match self {
            Self::Sent(r, _) => wire::description(*r, wire::SENT_ANSWER, false),
            Self::Relay(r) => wire::description(*r, wire::RESPONSE_ANSWER, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_preserves_every_precondition_independently_of_transports() {
        for bits in 0u16..1024 {
            let bit = |n: u32| bits & (1u16 << n) != 0;
            let mut ph = PunchHoleRequest::new();
            if bit(2) {
                ph.version = "1.5.4".into();
            }
            if !bit(3) {
                ph.conn_type = ConnType::FILE_TRANSFER.into();
            }
            if bit(4) {
                ph.token = "synthetic".into();
            }
            ph.force_relay = bit(5);
            if bit(7) {
                wire::put(&mut ph, wire::REQUEST_OFFER, b"not an SDP");
            }
            if bit(8) {
                ph.udp_port = 40001;
            }
            if bit(9) {
                ph.socket_addr_v6 = vec![1].into();
            }
            let gate = RequestGate::new(&ph, bit(0), bit(1), bit(6));
            assert_eq!(gate.eligible(), bits & 127 == 31);
            assert_eq!((gate.rtc, gate.udp, gate.v6), (bit(7), bit(8), bit(9)));
            assert!(wire::description(&ph, wire::REQUEST_OFFER, true).is_none());
        }
    }

    #[test]
    fn gate_never_admits_unknown_connection_type_or_version() {
        let mut ph = PunchHoleRequest::new();
        ph.token = "synthetic".into();
        ph.version = "1.5.5".into();
        assert!(RequestGate::new(&ph, true, true, false).eligible());
        ph.version = "1.5.5-custom".into();
        assert!(!RequestGate::new(&ph, true, true, false).eligible());
        ph.version = "1.5.4".into();
        ph.conn_type = hbb_common::protobuf::EnumOrUnknown::from_i32(999);
        assert!(!RequestGate::new(&ph, true, true, false).eligible());
    }

    #[test]
    fn reviewed_viewers_only_reach_webrtc_validation() {
        for version in ["1.5.1", "1.5.3"] {
            let mut ph = PunchHoleRequest::new();
            ph.token = "synthetic".into();
            ph.version = version.into();
            assert!(!stock(version)); // no changes for responders or UDP replies
            assert!(supports_relay_flag(version));
            let gate = |p: &PunchHoleRequest| RequestGate::new(p, true, true, false);
            assert!(!gate(&ph).eligible());
            wire::put(&mut ph, wire::REQUEST_OFFER, b"not an SDP");
            assert!(gate(&ph).permits(Transport::WebRtc));
            assert!(wire::description(&ph, wire::REQUEST_OFFER, true).is_none());
            for t in [Transport::Ipv6, Transport::Udp] {
                assert!(!gate(&ph).permits(t));
            }
            assert!(!RequestGate::new(&ph, false, true, false).eligible());
            assert!(!RequestGate::new(&ph, true, false, false).eligible());
            assert!(!RequestGate::new(&ph, true, true, true).eligible());
            ph.force_relay = true;
            assert!(!gate(&ph).eligible());
            ph.force_relay = false;
            ph.udp_port = -1;
            assert!(!gate(&ph).eligible());
            ph.udp_port = 0;
            ph.upnp_port = 40001;
            assert!(!gate(&ph).eligible());
            ph.upnp_port = 0;
            ph.socket_addr_v6 = vec![1].into();
            assert!(!gate(&ph).eligible());
            ph.socket_addr_v6 = Bytes::new();
            let mut repeated = ph.clone();
            wire::put(&mut repeated, wire::REQUEST_OFFER, b"second");
            assert!(!gate(&repeated).eligible());
            wire::put(&mut ph, 11, b"unrelated");
            assert!(!gate(&ph).eligible());
        }
    }

    #[test]
    fn release_diagnostic_is_closed_and_does_not_normalize_input() {
        let mut ph = PunchHoleRequest::new();
        ph.token = "synthetic".into();
        wire::put(&mut ph, wire::REQUEST_OFFER, b"offer field");
        for (v, class) in [
            ("", "absent"),
            ("1.5.4+72", "package154"),
            ("1.5.4\n", "other154"),
            ("1.5.4-custom", "other154"),
            ("1.5.2", "other15"),
            ("1.5.6", "other15"),
            ("1.5.3 ", "other15"),
            ("v1.5.4", "other"),
            ("unknown\np2p_gate_v2", "other"),
        ] {
            ph.version = v.into();
            let gate = RequestGate::new(&ph, true, true, false);
            assert_eq!(gate.release, class);
            assert!(!supports_relay_flag(v));
            assert!(!gate.eligible());
            assert!(!gate.permits(Transport::WebRtc));
        }
    }

    #[test]
    fn registration_delivery_is_bound_and_cleanup_is_owner_safe() {
        let b = Broker::new();
        let (first, rx) = mpsc::channel(1);
        let (second, mut live) = mpsc::channel(1);
        let ep = "192.0.2.1:41000".parse().unwrap();
        assert!(b.register(ep, "100001".into(), &first));
        assert!(b.register(ep, "100002".into(), &second));
        drop(rx);
        b.prune();
        let msg = RendezvousMessage::new();
        assert_eq!(b.notify(ep, "100001", &msg), Some(false));
        assert_eq!(b.notify(ep, "100002", &msg), Some(true));
        assert_eq!(b.notify(ep, "100002", &msg), Some(false));
        assert!(live.try_recv().is_ok());
        drop(live);
        assert!(b.notify(ep, "100002", &msg).is_none());
    }

    #[test]
    fn ipv6_requires_current_exact_socket_and_source() {
        let ep = "[2001:db8::1]:54321".parse().unwrap();
        let other = "[2001:db8::2]:54321".parse().unwrap();
        let raw = AddrMangle::encode(ep);
        assert!(v6(&raw, ep, &[ep]).is_some());
        assert!(v6(&raw, other, &[ep]).is_none());
        assert!(v6(&raw, ep, &[other]).is_none());
        assert!(v6(&raw, ep, &[SocketAddr::new(ep.ip(), 54320)]).is_none());
        assert!(v6(&raw, ep, &[]).is_none());
    }

    #[test]
    fn late_answer_window_survives_disconnect_and_rejects_same_offer() {
        let broker = Broker::new();
        let mut state = broker.lock();
        let first = "192.0.2.1:25001".parse().unwrap();
        let other = "192.0.2.1:25002".parse().unwrap();
        let until = Instant::now() + LIFETIME;
        state.recent.insert(first, (until, "original".into()));
        state.prune(until - Duration::from_millis(1));
        assert!(!state.available(first, "new"));
        assert!(!state.available(other, "original"));
        assert!(state.available(other, "new") && state.available(other, ""));
        state.prune(until);
        assert!(state.available(first, "original"));
    }

    #[test]
    fn channel_binding_outlives_the_exchange_and_has_a_hard_capacity() {
        let broker = Broker::new();
        let mut state = broker.lock();
        let now = Instant::now();
        assert!(state.spend_channel("first", now));
        state.prune(now + LIFETIME);
        assert!(!state.spend_channel("first", now + LIFETIME));
        for n in 1..LIMIT {
            assert!(state.spend_channel(&n.to_string(), now));
        }
        assert!(!state.spend_channel("overflow", now));
        state.prune(now + Duration::from_secs(300));
        assert!(state.spent.is_empty());
    }

    #[test]
    fn channel_binding_has_only_one_winner() {
        let broker = Arc::new(Broker::new());
        let start = Arc::new(std::sync::Barrier::new(8));
        let jobs: Vec<_> = (0..8)
            .map(|_| {
                let b = broker.clone();
                let s = start.clone();
                std::thread::spawn(move || {
                    s.wait();
                    b.lock().spend_channel("one-window", Instant::now())
                })
            })
            .collect();
        assert_eq!(
            jobs.into_iter().map(|j| j.join().unwrap()).filter(|won| *won).count(),
            1
        );
    }
}
