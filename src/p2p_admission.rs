//! In-process admission state for a future independently implemented direct
//! transport. Not connected to the network handler in this review branch.
//!
//! Callers must obtain verified identity and endpoint evidence through a trusted
//! adapter; accepting flags directly from a wire message is not authentication.

use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Transport {
    Ipv6,
    Udp,
    WebRtc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerPair {
    pub(crate) requester: String,
    pub(crate) recipient: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct AttemptId(pub(crate) [u8; 16]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionError {
    InvalidPair,
    Unverified,
    RelayRequired,
    Capacity,
    Duplicate,
    Unknown,
    Expired,
    Mismatch,
    Consumed,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Verification {
    pub(crate) authenticated_pair: bool,
    pub(crate) authorized_pair: bool,
    pub(crate) endpoints_verified: bool,
    pub(crate) mutually_supported: bool,
    pub(crate) encrypted_session_required: bool,
    pub(crate) forced_relay: bool,
}

impl Verification {
    fn validate(self) -> Result<(), AdmissionError> {
        if self.forced_relay {
            return Err(AdmissionError::RelayRequired);
        }
        if !(self.authenticated_pair
            && self.authorized_pair
            && self.endpoints_verified
            && self.mutually_supported
            && self.encrypted_session_required)
        {
            return Err(AdmissionError::Unverified);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Attempt {
    pair: PeerPair,
    transport: Transport,
    deadline: Instant,
    consumed: bool,
}

/// Bounded, time-limited, one-use admission records, independent of socket
/// I/O. An admission is not itself a connection or cryptographic proof.
pub(crate) struct AdmissionStore {
    attempts: HashMap<AttemptId, Attempt>,
    capacity: usize,
    lifetime: Duration,
}

impl AdmissionStore {
    pub(crate) fn new(capacity: usize, lifetime: Duration) -> Self {
        Self { attempts: HashMap::new(), capacity, lifetime }
    }

    fn prune(&mut self, now: Instant) {
        self.attempts.retain(|_, a| a.deadline > now);
    }

    pub(crate) fn begin(
        &mut self,
        id: AttemptId,
        pair: PeerPair,
        transport: Transport,
        verification: Verification,
        now: Instant,
    ) -> Result<(), AdmissionError> {
        verification.validate()?;
        if pair.requester.is_empty() || pair.recipient.is_empty()
            || pair.requester == pair.recipient
        {
            return Err(AdmissionError::InvalidPair);
        }
        self.prune(now);
        if self.attempts.contains_key(&id) {
            return Err(AdmissionError::Duplicate);
        }
        if self.attempts.len() >= self.capacity || self.lifetime.is_zero() {
            return Err(AdmissionError::Capacity);
        }
        let deadline = now.checked_add(self.lifetime).ok_or(AdmissionError::Capacity)?;
        self.attempts.insert(id, Attempt { pair, transport, deadline, consumed: false });
        Ok(())
    }

    /// Permit exactly one current, matching attempt after the trusted adapter
    /// independently confirms the latest identity and policy evidence.
    pub(crate) fn consume(
        &mut self,
        id: AttemptId,
        pair: &PeerPair,
        transport: Transport,
        verification: Verification,
        now: Instant,
    ) -> Result<(), AdmissionError> {
        verification.validate()?;
        let attempt = self.attempts.get_mut(&id).ok_or(AdmissionError::Unknown)?;
        if now >= attempt.deadline {
            return Err(AdmissionError::Expired);
        }
        if &attempt.pair != pair || attempt.transport != transport {
            return Err(AdmissionError::Mismatch);
        }
        if attempt.consumed {
            return Err(AdmissionError::Consumed);
        }
        attempt.consumed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> PeerPair {
        PeerPair { requester: "synthetic-A".into(), recipient: "synthetic-B".into() }
    }
    fn proof() -> Verification {
        Verification { authenticated_pair: true, authorized_pair: true,
            endpoints_verified: true, mutually_supported: true,
            encrypted_session_required: true, forced_relay: false }
    }
    fn id(n: u8) -> AttemptId { AttemptId([n; 16]) }

    #[test]
    fn all_three_transports_are_one_use_only() {
        for transport in [Transport::Ipv6, Transport::Udp, Transport::WebRtc] {
            let now = Instant::now();
            let mut s = AdmissionStore::new(2, Duration::from_secs(5));
            s.begin(id(1), pair(), transport, proof(), now).unwrap();
            s.consume(id(1), &pair(), transport, proof(), now).unwrap();
            assert_eq!(s.consume(id(1), &pair(), transport, proof(), now),
                Err(AdmissionError::Consumed));
            assert_eq!(s.begin(id(1), pair(), transport, proof(), now),
                Err(AdmissionError::Duplicate));
        }
    }

    #[test]
    fn missing_identity_and_authorization_are_not_admitted() {
        let now = Instant::now();
        let mut s = AdmissionStore::new(2, Duration::from_secs(5));
        let mut v = proof();
        v.authenticated_pair = false;
        assert_eq!(s.begin(id(1), pair(), Transport::Ipv6, v, now),
            Err(AdmissionError::Unverified));
        let mut v = proof();
        v.authorized_pair = false;
        assert_eq!(s.begin(id(1), pair(), Transport::Ipv6, v, now),
            Err(AdmissionError::Unverified));
    }

    #[test]
    fn identity_transport_or_session_mismatch_denied() {
        let now = Instant::now();
        let mut s = AdmissionStore::new(2, Duration::from_secs(5));
        s.begin(id(1), pair(), Transport::Ipv6, proof(), now).unwrap();
        let mut other = pair();
        other.recipient = "synthetic-C".into();
        assert_eq!(s.consume(id(1), &other, Transport::Ipv6, proof(), now),
            Err(AdmissionError::Mismatch));
        assert_eq!(s.consume(id(1), &pair(), Transport::Udp, proof(), now),
            Err(AdmissionError::Mismatch));
        assert_eq!(s.consume(id(2), &pair(), Transport::Ipv6, proof(), now),
            Err(AdmissionError::Unknown));
        s.consume(id(1), &pair(), Transport::Ipv6, proof(), now).unwrap();
    }

    #[test]
    fn latest_policy_and_encryption_requirement_remain_mandatory() {
        let now = Instant::now();
        let mut s = AdmissionStore::new(2, Duration::from_secs(5));
        s.begin(id(1), pair(), Transport::WebRtc, proof(), now).unwrap();
        let mut v = proof();
        v.forced_relay = true;
        assert_eq!(s.consume(id(1), &pair(), Transport::WebRtc, v, now),
            Err(AdmissionError::RelayRequired));
        let mut v = proof();
        v.encrypted_session_required = false;
        assert_eq!(s.consume(id(1), &pair(), Transport::WebRtc, v, now),
            Err(AdmissionError::Unverified));
        let mut v = proof();
        v.endpoints_verified = false;
        assert_eq!(s.consume(id(1), &pair(), Transport::WebRtc, v, now),
            Err(AdmissionError::Unverified));
    }

    #[test]
    fn stale_attempts_expire_and_capacity_is_bounded() {
        let now = Instant::now();
        let mut s = AdmissionStore::new(1, Duration::from_secs(5));
        s.begin(id(1), pair(), Transport::Udp, proof(), now).unwrap();
        assert_eq!(s.begin(id(2), pair(), Transport::Udp, proof(), now),
            Err(AdmissionError::Capacity));
        let later = now + Duration::from_secs(5);
        assert_eq!(s.consume(id(1), &pair(), Transport::Udp, proof(), later),
            Err(AdmissionError::Expired));
        s.begin(id(2), pair(), Transport::Udp, proof(), later).unwrap();
        assert_eq!(s.consume(id(1), &pair(), Transport::Udp, proof(), later),
            Err(AdmissionError::Unknown));
    }

    #[test]
    fn self_pair_and_empty_pair_denied() {
        let now = Instant::now();
        let mut s = AdmissionStore::new(2, Duration::from_secs(5));
        for recipient in ["synthetic-A", ""] {
            let p = PeerPair { requester: "synthetic-A".into(), recipient: recipient.into() };
            assert_eq!(s.begin(id(1), p, Transport::Ipv6, proof(), now),
                Err(AdmissionError::InvalidPair));
        }
    }
}
