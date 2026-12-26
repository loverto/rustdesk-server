//! Independent validation of the public open-source client's IPv6 endpoint
//! declaration. This codec does not contact an endpoint or authorize a peer.
//! A trusted session adapter must provide both the observed endpoint and the
//! explicitly approved complete peer endpoint. The codec cannot establish that proof.

use hbb_common::AddrMangle;
use std::net::{SocketAddr, SocketAddrV6};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CandidateError {
    Malformed,
    WrongAddressFamily,
    AddressMismatch,
    PortMismatch,
    InvalidAddress,
    InvalidPort,
}

/// Interpret the existing public IPv6 wire declaration, but accept only the
/// address independently approved for this peer and observed in its signaling
/// connection. The independently approved port must match too. Invalid input is a reason to use the existing relay path.
pub(crate) fn verified_ipv6_candidate(
    raw: &[u8],
    observed: SocketAddr,
    approved: SocketAddrV6,
) -> Result<SocketAddrV6, CandidateError> {
    if raw.len() != 18 {
        return Err(CandidateError::Malformed);
    }
    let observed = match observed {
        SocketAddr::V6(addr) => addr,
        _ => return Err(CandidateError::WrongAddressFamily),
    };
    let candidate = match AddrMangle::decode(raw) {
        SocketAddr::V6(addr) => addr,
        _ => return Err(CandidateError::WrongAddressFamily),
    };
    let ip = *candidate.ip();
    if ip != *approved.ip() || ip != *observed.ip() {
        return Err(CandidateError::AddressMismatch);
    }
    if candidate.port() != approved.port() {
        return Err(CandidateError::PortMismatch);
    }
    // Unspecified, loopback, multicast, link-local and IPv4-compatible
    // addresses are inappropriate for this strict IPv6 candidate path.
    let octets = ip.octets();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()
        || (octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80)
        || ip.to_ipv4().is_some()
    {
        return Err(CandidateError::InvalidAddress);
    }
    if candidate.port() < 1024 {
        return Err(CandidateError::InvalidPort);
    }
    Ok(candidate)
}

/// Canonical representation of a candidate that has been accepted by the
/// strict codec above. This is compatible with the existing public schema.
pub(crate) fn stock_ipv6_bytes(candidate: SocketAddrV6) -> Vec<u8> {
    AddrMangle::encode(SocketAddr::V6(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(ip: &str, port: u16) -> SocketAddrV6 {
        SocketAddrV6::new(ip.parse().unwrap(), port, 0, 0)
    }

    #[test]
    fn stock_codec_round_trip_bound_to_approved_endpoint() {
        let candidate = addr("2001:db8::2", 41000);
        let signaling = addr("2001:db8::2", 42000);
        let raw = AddrMangle::encode(SocketAddr::V6(candidate));
        let parsed = verified_ipv6_candidate(&raw, SocketAddr::V6(signaling), candidate).unwrap();
        assert_eq!(parsed, candidate);
        assert_eq!(stock_ipv6_bytes(parsed), raw);
    }

    #[test]
    fn malformed_and_wrong_family_inputs_rejected() {
        let approved = addr("2001:db8::2", 41000);
        let observed = SocketAddr::V6(approved);
        for raw in [vec![], vec![0; 17], vec![0; 19], vec![0; 1024]] {
            assert_eq!(verified_ipv6_candidate(&raw, observed, approved), Err(CandidateError::Malformed));
        }
        let raw = stock_ipv6_bytes(approved);
        assert_eq!(verified_ipv6_candidate(&raw, "192.0.2.1:41000".parse().unwrap(), approved), Err(CandidateError::WrongAddressFamily));
    }

    #[test]
    fn nonmatching_peer_evidence_rejected() {
        let a = addr("2001:db8::2", 41000);
        let b = addr("2001:db8::3", 42000);
        let raw = stock_ipv6_bytes(a);
        assert_eq!(verified_ipv6_candidate(&raw, SocketAddr::V6(b), a), Err(CandidateError::AddressMismatch));
        assert_eq!(verified_ipv6_candidate(&raw, SocketAddr::V6(a), b), Err(CandidateError::AddressMismatch));
    }

    #[test]
    fn unapproved_port_on_the_approved_address_is_rejected() {
        let approved = addr("2001:db8::2", 41000);
        let wrong = addr("2001:db8::2", 41001);
        let raw = stock_ipv6_bytes(wrong);
        let observed = SocketAddr::V6(approved);
        assert_eq!(
            verified_ipv6_candidate(&raw, observed, approved),
            Err(CandidateError::PortMismatch)
        );
    }

    #[test]
    fn unsuitable_addresses_and_ports_rejected() {
        for ip in ["::", "::1", "ff02::1", "fe80::1"] {
            // Explicitly construct the public IPv6 format inside the
            // isolated unit test; no network operation takes place.
            let a = addr(ip, 41000);
            let mut raw = a.ip().octets().to_vec();
            raw.extend(a.port().to_le_bytes());
            assert_eq!(verified_ipv6_candidate(&raw, SocketAddr::V6(a), a), Err(CandidateError::InvalidAddress));
        }
        let a = addr("2001:db8::2", 80);
        let raw = stock_ipv6_bytes(a);
        assert_eq!(verified_ipv6_candidate(&raw, SocketAddr::V6(a), a), Err(CandidateError::InvalidPort));
    }
}
