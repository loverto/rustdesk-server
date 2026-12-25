//! In-memory compatibility fixture only. This binary is built by Cargo's
//! integration test runner, not by hbbs/hbbr. The fixture uses documentation
//! addresses and synthetic identities, has no sockets or I/O, and installs
//! no transport/handler. Its "verified" result means validation passed, not
//! that a peer was authenticated or a direct connection took place.
#[path = "../src/p2p_admission.rs"]
mod admission;
#[path = "../src/p2p_ipv6.rs"]
mod ipv6;

use admission::{AdmissionStore, AttemptId, PeerPair, Transport, Verification};
use hbb_common::{
    protobuf::Message as _,
    rendezvous_proto::PunchHoleRequest,
    AddrMangle,
};
use std::{
    net::{SocketAddr, SocketAddrV6},
    time::{Duration, Instant},
};

#[derive(Debug, PartialEq, Eq)]
enum FixtureDecision {
    Validated,
    Relay,
}

struct SyntheticFixture {
    admission: AdmissionStore,
    pair: PeerPair,
    approved: SocketAddrV6,
    observed: SocketAddr,
    proof: Verification,
    now: Instant,
}

fn fixture() -> SyntheticFixture {
    SyntheticFixture {
        admission: AdmissionStore::new(1, Duration::from_secs(5)),
        pair: PeerPair {
            requester: "synthetic-requester".into(),
            recipient: "synthetic-recipient".into(),
        },
        // RFC 3849 documentation address; never contacted by this fixture.
        approved: "[2001:db8::2]:41000".parse().unwrap(),
        observed: "[2001:db8::2]:42000".parse().unwrap(),
        proof: Verification {
            authenticated_pair: true,
            authorized_pair: true,
            endpoints_verified: true,
            mutually_supported: true,
            encrypted_session_required: true,
            forced_relay: false,
        },
        now: Instant::now(),
    }
}

fn stock_request(f: &SyntheticFixture, force_relay: bool) -> PunchHoleRequest {
    PunchHoleRequest {
        id: f.pair.recipient.clone(),
        socket_addr_v6: AddrMangle::encode(SocketAddr::V6(f.approved)).into(),
        force_relay,
        ..Default::default()
    }
}

// Parse only the already-existing stock protobuf declaration. Identity,
// endpoint approval and policy evidence are supplied separately by this
// isolated test fixture, never inferred from the request's wire fields.
fn validate_fixture(
    f: &mut SyntheticFixture,
    session: AttemptId,
    encoded: &[u8],
) -> FixtureDecision {
    let Ok(request) = PunchHoleRequest::parse_from_bytes(encoded) else {
        return FixtureDecision::Relay;
    };
    if f.pair.recipient != request.id || request.force_relay {
        return FixtureDecision::Relay;
    }
    if ipv6::verified_ipv6_candidate(&request.socket_addr_v6, f.observed, f.approved).is_err() {
        return FixtureDecision::Relay;
    }
    // This consumes a fresh, previously admitted synthetic attempt exactly
    // once. No new destination or network operation is returned.
    match f.admission.consume(session, &f.pair, Transport::Ipv6, f.proof, f.now) {
        Ok(()) => FixtureDecision::Validated,
        Err(_) => FixtureDecision::Relay,
    }
}

fn prepare(f: &mut SyntheticFixture, session: AttemptId) {
    f.admission
        .begin(session, f.pair.clone(), Transport::Ipv6, f.proof, f.now)
        .unwrap();
}

#[test]
fn stock_ipv6_declaration_and_fixture_admission_are_one_use() {
    let mut f = fixture();
    let id = AttemptId([1; 16]);
    prepare(&mut f, id);
    let encoded = stock_request(&f, false).write_to_bytes().unwrap();
    assert_eq!(validate_fixture(&mut f, id, &encoded), FixtureDecision::Validated);
    assert_eq!(validate_fixture(&mut f, id, &encoded), FixtureDecision::Relay);
}

#[test]
fn no_preapproved_attempt_never_validates() {
    let mut f = fixture();
    let encoded = stock_request(&f, false).write_to_bytes().unwrap();
    assert_eq!(
        validate_fixture(&mut f, AttemptId([2; 16]), &encoded),
        FixtureDecision::Relay
    );
}

#[test]
fn wrong_recipient_and_unapproved_candidate_require_existing_relay() {
    let mut f = fixture();
    let id = AttemptId([3; 16]);
    prepare(&mut f, id);
    let mut request = stock_request(&f, false);
    request.id = "different-synthetic-recipient".into();
    assert_eq!(
        validate_fixture(&mut f, id, &request.write_to_bytes().unwrap()),
        FixtureDecision::Relay
    );
    // An endpoint declaration cannot authorize a different port, even on
    // the previously approved IP.
    let mut request = stock_request(&f, false);
    request.socket_addr_v6 = AddrMangle::encode("[2001:db8::2]:41001".parse().unwrap()).into();
    assert_eq!(
        validate_fixture(&mut f, id, &request.write_to_bytes().unwrap()),
        FixtureDecision::Relay
    );
}

#[test]
fn missing_legacy_field_and_malformed_wire_data_require_relay() {
    let mut f = fixture();
    let id = AttemptId([4; 16]);
    prepare(&mut f, id);
    let legacy = PunchHoleRequest {
        id: f.pair.recipient.clone(),
        ..Default::default()
    };
    assert_eq!(
        validate_fixture(&mut f, id, &legacy.write_to_bytes().unwrap()),
        FixtureDecision::Relay
    );
    assert_eq!(validate_fixture(&mut f, id, &[0xff]), FixtureDecision::Relay);
}

#[test]
fn forced_relay_and_revoked_policy_require_relay() {
    let mut f = fixture();
    let id = AttemptId([5; 16]);
    prepare(&mut f, id);
    let encoded = stock_request(&f, true).write_to_bytes().unwrap();
    assert_eq!(validate_fixture(&mut f, id, &encoded), FixtureDecision::Relay);
    let encoded = stock_request(&f, false).write_to_bytes().unwrap();
    f.proof.authorized_pair = false;
    assert_eq!(validate_fixture(&mut f, id, &encoded), FixtureDecision::Relay);
}

#[test]
fn expired_session_requires_existing_relay() {
    let mut f = fixture();
    let id = AttemptId([6; 16]);
    prepare(&mut f, id);
    let encoded = stock_request(&f, false).write_to_bytes().unwrap();
    f.now += Duration::from_secs(5);
    assert_eq!(validate_fixture(&mut f, id, &encoded), FixtureDecision::Relay);
}
