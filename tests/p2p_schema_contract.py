"""Compare public protobuf declarations without creating any connection.

This is a baseline check, not a network or interoperability test. The CI job
supplies the two exact source checkouts from the open-source protocol repo.
"""
import re
import sys
from pathlib import Path


def messages(path):
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", Path(path).read_text(), flags=re.S)
    out = {}
    for match in re.finditer(r"\bmessage\s+(\w+)\s*\{", source):
        start = match.end()
        depth = 1
        end = start
        while depth and end < len(source):
            depth += (source[end] == "{") - (source[end] == "}")
            end += 1
        if depth:
            raise ValueError("Unbalanced protobuf message")
        body = source[start:end - 1]
        # Fields in nested enums have no type/name pair, while oneof fields
        # participate in the wire compatibility check.
        fields = {}
        for f in re.finditer(
            r"(?m)^\s*(?:(repeated|optional|required)\s+)?"
            r"([\w.]+)\s+(\w+)\s*=\s*(\d+)\s*(?:\[[^\]]*\])?\s*;",
            body,
        ):
            cardinality, type_name, name, number = f.groups()
            if name in fields:
                raise ValueError(f"Duplicate field {match[1]}.{name}")
            fields[name] = (cardinality or "singular", type_name, int(number))
        out[match[1]] = fields
    return out


def compare(server, client):
    relevant = (
        "PunchHoleRequest", "PunchHole", "PunchHoleSent", "PunchHoleResponse",
        "FetchLocalAddr", "LocalAddr", "RequestRelay", "RelayResponse",
        "RegisterPeer", "RegisterPk", "RendezvousMessage",
    )
    # Compatible evolution must retain name, wire type, cardinality, tag.
    checked = 0
    for name in relevant:
        assert name in server and name in client, name
        for field, value in server[name].items():
            assert client[name].get(field) == value, f"Wire mismatch: {name}.{field}"
            checked += 1
    # These are public declarations already present in both pinned editions,
    # not evidence that either server implements their behavior.
    ipv6_fields = [
        name for name in relevant
        if "socket_addr_v6" in server[name]
    ]
    assert len(ipv6_fields) == 7, ipv6_fields
    for name in ipv6_fields:
        assert server[name]["socket_addr_v6"] == client[name]["socket_addr_v6"]
    # Newer negotiation declarations must be identified separately from
    # unrelated additions (such as HTTP proxy message declarations).
    sdp = [
        (name, field)
        for name in relevant
        for field in client[name]
        if field.startswith("webrtc_sdp")
    ]
    assert len(sdp) == 5, sdp
    assert "IceCandidate" in client
    assert not any(field.startswith("webrtc_sdp") for name in relevant for field in server[name])
    assert "IceCandidate" not in server
    # The hbbs adapter reads only these additive fields via protobuf's
    # UnknownFields. The base submodule is intentionally not forked.
    extra = {
        "PunchHoleRequest": ("webrtc_sdp_offer",12),
        "PunchHole": ("webrtc_sdp_offer",10),
        "PunchHoleSent": ("webrtc_sdp_answer",8),
        "PunchHoleResponse": ("webrtc_sdp_answer",12),
        "RelayResponse": ("webrtc_sdp_answer",12),
    }
    for name, (key, tag) in extra.items():
        assert client[name][key] == ("singular", "string", tag)
    assert client["RendezvousMessage"]["ice_candidate"] == ("singular","IceCandidate",29)
    assert client["IceCandidate"] == {
        "id": ("singular", "string", 1), "socket_addr": ("singular", "bytes", 2),
        "session_key": ("singular", "string", 3), "candidate": ("singular", "string", 4),
    }
    print(f"Checked {checked} existing field declarations, "
          f"{len(ipv6_fields)} unchanged IPv6 declarations, "
          f"{len(sdp)} newer SDP declarations and ICE message.")
    print("Baseline schema comparison passed; no live direct session tested.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Supply exact server and client rendezvous.proto paths")
    compare(messages(sys.argv[1]), messages(sys.argv[2]))
