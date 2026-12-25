//! Offline acceptance contract for P2P candidates.
//! This module is deliberately not linked into hbbs/hbbr yet. It models the
//! fail-closed decisions required before any network signaling is enabled.
//! No connection, network access, or credential is used by these tests.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport { Tcp, Udp, Ipv6, WebRtc }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision { ExistingTcp, ExistingRelay, CandidateEligible }

#[derive(Clone, Copy, Debug)]
struct Evidence {
    transport: Transport,
    both_peers_support_transport: bool,
    both_peers_authenticated: bool,
    explicit_pair_authorized: bool,
    endpoints_verified: bool,
    request_matches_current_session: bool,
    request_fresh: bool,
    encrypted_session_required: bool,
    forced_relay: bool,
    existing_tcp_eligible: bool,
}

fn decision(e: Evidence) -> Decision {
    if e.forced_relay {
        return Decision::ExistingRelay;
    }
    if e.transport == Transport::Tcp {
        return if e.existing_tcp_eligible {
            Decision::ExistingTcp
        } else {
            Decision::ExistingRelay
        };
    }
    if e.both_peers_support_transport
        && e.both_peers_authenticated
        && e.explicit_pair_authorized
        && e.endpoints_verified
        && e.request_matches_current_session
        && e.request_fresh
        && e.encrypted_session_required
    {
        Decision::CandidateEligible
    } else {
        Decision::ExistingRelay
    }
}

fn confirmed(transport: Transport) -> Evidence {
    Evidence {
        transport,
        both_peers_support_transport: true,
        both_peers_authenticated: true,
        explicit_pair_authorized: true,
        endpoints_verified: true,
        request_matches_current_session: true,
        request_fresh: true,
        encrypted_session_required: true,
        forced_relay: false,
        existing_tcp_eligible: true,
    }
}

const NEW_TRANSPORTS: [Transport; 3] = [
    Transport::Udp, Transport::Ipv6, Transport::WebRtc,
];

#[test]
fn supported_verified_pairs_are_eligible_only_not_connected() {
    for transport in NEW_TRANSPORTS {
        assert_eq!(decision(confirmed(transport)), Decision::CandidateEligible);
    }
}

#[test]
fn missing_transport_support_falls_back() {
    for transport in NEW_TRANSPORTS {
        let mut e = confirmed(transport);
        e.both_peers_support_transport = false;
        assert_eq!(decision(e), Decision::ExistingRelay);
    }
}

#[test]
fn missing_authentication_falls_back() {
    for transport in NEW_TRANSPORTS {
        let mut e = confirmed(transport);
        e.both_peers_authenticated = false;
        assert_eq!(decision(e), Decision::ExistingRelay);
    }
}

#[test]
fn unapproved_pair_falls_back() {
    for transport in NEW_TRANSPORTS {
        let mut e = confirmed(transport);
        e.explicit_pair_authorized = false;
        assert_eq!(decision(e), Decision::ExistingRelay);
    }
}

#[test]
fn unverified_endpoint_falls_back() {
    for transport in NEW_TRANSPORTS {
        let mut e = confirmed(transport);
        e.endpoints_verified = false;
        assert_eq!(decision(e), Decision::ExistingRelay);
    }
}

#[test]
fn unrelated_session_falls_back() {
    for transport in NEW_TRANSPORTS {
        let mut e = confirmed(transport);
        e.request_matches_current_session = false;
        assert_eq!(decision(e), Decision::ExistingRelay);
    }
}

#[test]
fn stale_session_falls_back() {
    for transport in NEW_TRANSPORTS {
        let mut e = confirmed(transport);
        e.request_fresh = false;
        assert_eq!(decision(e), Decision::ExistingRelay);
    }
}

#[test]
fn unencrypted_candidate_falls_back() {
    for transport in NEW_TRANSPORTS {
        let mut e = confirmed(transport);
        e.encrypted_session_required = false;
        assert_eq!(decision(e), Decision::ExistingRelay);
    }
}

#[test]
fn explicit_relay_policy_wins_for_all_transports() {
    for transport in [Transport::Tcp, Transport::Udp, Transport::Ipv6, Transport::WebRtc] {
        let mut e = confirmed(transport);
        e.forced_relay = true;
        assert_eq!(decision(e), Decision::ExistingRelay);
    }
}

#[test]
fn legacy_tcp_result_unchanged() {
    let mut e = confirmed(Transport::Tcp);
    assert_eq!(decision(e), Decision::ExistingTcp);
    e.existing_tcp_eligible = false;
    assert_eq!(decision(e), Decision::ExistingRelay);
}

#[test]
fn exhaustively_verify_fail_closed_contract_for_new_transports() {
    for transport in NEW_TRANSPORTS {
        for flags in 0u16..256 {
            let bit = |n: u16| flags & (1 << n) != 0;
            let e = Evidence {
                transport,
                both_peers_support_transport: bit(0),
                both_peers_authenticated: bit(1),
                explicit_pair_authorized: bit(2),
                endpoints_verified: bit(3),
                request_matches_current_session: bit(4),
                request_fresh: bit(5),
                encrypted_session_required: bit(6),
                forced_relay: bit(7),
                existing_tcp_eligible: true,
            };
            let expected = if flags == 127 {
                Decision::CandidateEligible
            } else {
                Decision::ExistingRelay
            };
            assert_eq!(decision(e), expected, "{transport:?}, flags={flags}");
        }
    }
}
