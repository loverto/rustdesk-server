# P2P compatibility review

Status: opt-in implementation in `src/p2p`, not enabled by default. See
[private signaling](private-signaling.md) for the runtime contract, witness
requirements and limitations. A passing desktop fixture is not a field test.

## Baseline

- Server fork: `05066ba6c36051bb5e6728d2352c7541c7b15255`.
- Existing server protocol submodule: `d6b14975ffd35ed63528617a53795c479a6eaf13`.
- Open-source client reference: RustDesk 1.5.5, protocol submodule
  `4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae`.
- Only public open-source code and documented interoperable behavior are in scope;
  proprietary server code, license workarounds and unrelated proxy features are
  excluded.

## Acceptance matrix

| Transport | Baseline | Required proof |
| --- | --- | --- |
| Existing TCP | Established signaling path | No regressions for legacy and current clients |
| IPv6 | Public schema includes IPv6 fields, operational handling incomplete | Authenticated, encrypted direct session on authorized devices; relay on failure |
| UDP | Existing registration/response path; request restriction remains intact | Authorized direct session, no change to existing request restrictions |
| WebRTC | Client reference has newer session negotiation schema | Authorized encrypted session; compatibility with permitted clients |
| Relay | Existing working behavior | Forced-relay policy preserved and failed direct negotiation falls back |

The new modes need verified peer identity, explicit authorization for the pair,
verified endpoints, bounded and fresh session state, and unchanged encryption.
A syntactically valid message is not evidence of authorization. Do not attach
network calls to the acceptance model until these conditions can be established
through actual authenticated protocol evidence. In particular, no arbitrary
destination forwarding is part of this change. Keep unrelated HTTP proxy
features and permission semantics out of the new compatibility path.

The standalone Rust contract exercises every combination of the acceptance gates
for all three new transport types and legacy TCP fallback. Its success is not
proof of a real P2P session. Run actual network and mobile interoperability tests
only in an isolated, explicitly authorized environment before considering a
production upgrade.

## Production acceptance

1. Build pinned ARM64 and AMD64 binaries and images, with existing regression tests.
2. Verify authenticated sessions and encrypted direct versus encrypted relay
   using owned test devices and server logs.
3. Check legacy client compatibility, specified relay policy, and safe degradation.
4. Verify resource usage against the current server under equivalent conditions.
5. Keep the production image, data, authentication, API, and rollback backup
   unchanged until the real session results are reviewed and deployment approved.
