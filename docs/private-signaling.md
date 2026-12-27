# Private direct signaling: RustDesk 1.5.4 / 1.5.5

This is an opt-in server adapter, not a client fork. There are no new public
listeners. Leave `P2P_TRUST_DIR` unset for legacy TCP/relay operation. The
standalone UDP review option remains loopback-only. Do **not** run lab account
fixtures, test observers or their disposable databases as production services.

## Trust boundary

The installed server key, the original registration checks, client pairing and
the target's own password/interactive authorization remain mandatory where
configured. The extra grant authorizes signaling only; it does not grant control.
The server never signs a replacement client fingerprint. The stock viewer
checks the signed device identity and, for WebRTC, its DTLS binding. A concurrent
hbbr pairing is not evidence that the winning data stream is relayed.

* `P2P_TRUST_DIR` is an absolute, canonical service-UID directory, mode 0700
  on a trusted local filesystem. Mount read-only in hbbs. `grant.json` and
  `sockets.json` are private, bounded, regular single-link files. Updates
  replace the old file atomically. The directory and its parents must be
  protected against replacement. Do not export this directory or log its data.
* A separate management service runs `NewLocalP2PIdentityServer` on
  `identity.sock` (0600, same UID). This is **not** a public API route.
  The original login token is passed only over this socket after an encrypted
  request. The resolver checks the current user, unique device binding and
  expiry. Pre-existing legacy opaque tokens cannot enable the new transports.
  Missing identity, missing approval or an unverified endpoint leaves only
  legacy options available, subject to the existing login policy.
* The target needs the stock encrypted **TCP** registration (native desktop
  `Disable UDP` enabled; not WebSocket) so that SDP and candidates are not sent
  over UDP. The stock outgoing transport switches are separate. Self-hosted
  clients commonly default to TCP only. A WebRTC offer does not imply TCP
  punching on that same connection. Keep the relay configured and reachable.
* A single approved pair is active per directory. No port or IP is accepted
  just because a user is logged in, the same IP was seen or an endpoint was
  declared in a message. The extra socket evidence must be from the actual
  enrolled process and delivered by a separately authenticated operator path.

## One short approval window

`tools/p2p/approve.py` runs on the Unix service host. First obtain the
recipient's explicit approval and independently check the enrolled device
identities. Prepare a service-owned mode 0600 profile **outside** the trust
directory with these fields and no secrets or network proposals:

| Field | Trusted source |
|---|---|
| `user_id`, `viewer_id`, `viewer_uuid` | active API account number, device ID string, exact API device UUID |
| `target_id` | approved RustDesk device ID string |
| `target_uuid_sha256`, `target_pk_sha256` | lowercase SHA-256 of the independently enrolled **raw** UUID and public key bytes from hbbs, not of their printable representation |
| `viewer_ip`, `target_ip` | approved distinct numeric addresses visible at hbbs, not host names |

Supply the target stream on stdin through a private pipe and optionally the
viewer stream on a **different** inherited pipe descriptor (`--viewer-fd`).
Start the receiver with the pair and modes expressly approved, e.g.:

```text
python3 -B tools/p2p/approve.py --dir /run/rd-proof --profile /private/pair.json \
    --recipient-approved --seconds 90 --approve webrtc
```

The first stdout line is the new approval ID. Use a pre-established,
authenticated, confidential administrative channel bound to the enrolled
recipient to give it this ID and carry its witness stdout to the receiver.
The ID is a freshness tag, **not** an authentication credential. This tool
does not establish that channel, execute remote commands or install an agent.
The operator and endpoints, including the enrolled process installation and
its dependencies, must be trusted. This is not hardware attestation.

Run the witness in the appropriate desktop service account with Python 3.9+
and `psutil` 6+; pin the trusted stock executable and the actual process
owning the registration. Do not copy a hash from an untrusted session:

```text
python3 -B tools/p2p/witness.py --role target --pid PID --exe ABSOLUTE_RUSTDESK_PATH \
    --sha256 ENROLLED_EXECUTABLE_SHA256 --grant APPROVAL_ID --local LOCAL_IP --hbbs SERVER_IP
```

If privileges are unavailable or the process, address or PID changes, stop.
Neither script opens a network service. The Unix receiver rejects stale,
future, wrong-role and repeated observations. Closing a pipe revokes the
published approval. Files remaining after abnormal termination must be
reviewed by the operator; a new invocation does not overwrite them. The
maximum grant is 300 s, samples must be at most 600 ms old, clocks must be
synchronized, and the answer connection witness must arrive within 240 ms.
These are setup limits, not a way to disconnect an established session.

## One mobile WebRTC request without a pre-recorded IP

For a roaming viewer, the receiver has an alternative, **explicit** policy:
`--approve webrtc --bind-authenticated-tcp6-once`. In this mode only,
omit `viewer_ip` from the private operator profile. Keep **all** the
device, account and target fields above. The operator must approve this
mode; it is not a fallback for a stale or rejected fixed pin. An empty,
missing or wildcard address in an ordinary grant never opts in.

The helper writes `viewer_ip: {"bind":"authenticated-tcp6-once-v1"}` in
the private grant; an older hbbs will reject it. Only the live, keyed,
encrypted native IPv6 TCP request is eligible, never a WebSocket header,
an HTTP proxy address, an audit entry, a previous `pr` row or an SDP/ICE
proposal. Source and target must be distinct unicast addresses of the
same scope (2000::/3 or an internal fd00::/8 pair). A TCP peer establishes
the return route, not the identity of its owner. Before a channel is
bound, hbbs independently checks the active private login for the exact
user, ID and UUID, the separate pair approval, pinned target key/UUID,
encrypted registration, current target process witness, relay policy and
the single data-channel offer. Normal target authorization still applies.

One valid offer consumes this permission under the broker lock. The
session uses the exact source address, port and TCP sender. There is no
rebinding after disconnect or after another network change. The broker
retains a bounded spent-ID set for 300 s and rejects channel grants
issued before it started. An approval is scoped to one hbbs process;
do not replicate or share this approval directory between instances.
Only a target witness is allowed. No viewer candidate is delivered; UDP
and independent IPv6 KCP still require the original, explicit IP pair and
both witnesses. Target candidate checks, expiry and automatic relay are
unchanged. Availability of a direct path is not guaranteed.

With bounded diagnostics, `viewer_channel_bound` identifies consumption,
not media success. `viewer_channel_denied` or `viewer_channel_spent`
leaves the normal relay path available. `pair_mismatch` still covers
wrong target ID, wrong target IP, or an explicit viewer-IP mismatch.

## Recipient-supervised, on-demand WebRTC

**Optional separate host address.** On a multi-address IPv6 interface, stock
WebRTC can select a different source than TCP to hbbs. A recipient may pin
exactly one additional `/64` interface member for host ICE only. Use
`ice_host.select_pin` at enrollment and `ice_host.sample` on every observation
of the same signed process. Never source this pin from a candidate. The OS
source query uses UDP `connect` without transmitting. The pin must still be
selected on that interface and each port must be bound to it explicitly on
an unconnected UDP socket. No wildcard projection. A prefix match alone is
not ownership evidence. Pass the canonical IP only over the authenticated
private channel to `serve(ice_ip=...)`; the sample extension is `ice`.

The broker requires `target_ice_ip` in a live one-shot request (at most
20 seconds) **and** that exact address and port in `target_ice_udp` in a
fresh sample. Both registration and candidate TCP must still be witnessed
on `target_ip`. This changes neither viewer/mapped ICE nor UDP/KCP. Without
the extension all previous address restrictions apply. `ice_target_separate_v6`
marks a forwarded second-address host candidate, not a working media path.
`ice_target_address_denied` and `ice_target_channel_denied` are bounded,
address-free diagnostics.

The control protocol requires matching versions on both sides. After an
acknowledged publication only, a delayed ACK (151–400 ms local minus remote)
can trigger one `T<grant>` time challenge on that same authenticated pipe.
The response names that grant and gives the publisher's **current** time;
the old timing reference is discarded. It is not a second ACK or a proof.
Require a new clock check in the original -120…150 ms range and a new sample
taken after the challenge. This shares the original 650 ms receive deadline
and never republishes sockets, changes the original grant, re-stamps an
observation, or adds to hbbs's 240 ms socket wait. A closed receipt returns
`N` and withdraws. The initial offer, a repeated late ACK and slow samples
have no recovery path within that exchange.

An optional local `before_second` hook checks readiness only in the first
gap, after ACK 1 and before taking sample 2. The first receipt starts offer
verification; immediately re-sampling the original registration often misses
both new TCP channels. Look for two new stock answer/trickle connections and
a new explicit host UDP bind. Each slice lasts at most 80 ms with a smaller
budget for clock skew. When the first slice sees no such sockets, one
`W<grant>` clock check can precede a second slice. `W` is accepted only
after exactly one publication and never nested with `T`. Neither request
extends the 650 ms receive deadline. A late first ACK skips readiness waits.

Recheck the control age at the end of each slice. Never forward a hint or
any socket row seen while waiting. Take a new sample after readiness or
timeout, timestamped before observation. A stale clock, a closed receipt,
or a missed sample never authorizes new data. The grant, authenticated
login, process, exact addresses, ports, and hbbs deadlines are unchanged.

`C` on the private sample pipe cancels a round that missed the control clock
or sampling bound, never authorizes it. Only after cleanup and `E` may the
same delegation consider a fresh request. No retry of a sample, extension
of the time limit, or recovery from loss of the pipe, invalid observations
or identity drift is implied.

The optional `tools/p2p/on_demand.py` adapter serves a **separately consented**
fixed pair over an authenticated duplex pipe. It has no default entry point,
auto-start or unattended renewal. Scope the foreground delegation to the
current login, enrolled viewer, recipient, process, registration and server
instance, with a hard end (at most 24 hours). Require a new review after
logout, replacement, restart or expiry. Merely deploying hbbs or observing a
previous connection is never consent. Stop the recipient process to withdraw
permission for new exchanges. Existing remote-control sessions remain governed
by the stock clients.

The Linux operator binds `request.sock` (0600, same service UID) inside the
private read-only hbbs mount. Production callers must check the expected hbbs
PID and recheck the approved identities and registration at each activation.
Idle state contains **no** grant, viewer pin or proof. When `grant.json` is
absent, a keyed encrypted single WebRTC offer between distinct IPv6 endpoints
and a registered recipient may wake the operator. A malformed or expired
manual grant never falls through. The only request bytes are `rd-webrtc-1\n`;
no user data or endpoint is supplied. A wake-up is not authentication.

After a fresh recipient observation the operator returns a new grant ID and
publishes a matching `request.json` for at most 20 seconds. The broker waits
at most 650 ms; a stale file without a matching live response is inert. The
normal API login, exact pair, SDP, target socket, one-use and ICE checks all
still apply. EOF ends the exchange and withdraws the temporary files.
Timeout, missing operator or a failed check preserves the stock legacy path.
Run `python3 -E -B tools/p2p/test_on_demand.py -v` on Linux for the private
IPC tests. No production process, device, account or network is required.

## Routing and limits

* For `webrtc`, a target-only observation can suffice: no viewer candidate
  is forwarded without a viewer witness. ICE can sometimes form a pair from
  the viewer's own checks to the verified target. This requires actual
  reachability; a host firewall, NAT, address change or relay race can still
  result in a relay. Do not infer success from SDP or an ICE log.
* `--approve ipv6` and `--approve udp` require both witnesses. For UDP the
  requester must also have sent the stock empty mapping probe within 3 s;
  only its actual endpoint receives the observed port. UDP `PunchHoleRequest`
  is unsupported. A verified responder datagram returns through the requester's
  TCP channel. IPv6 uses the exact observed and independently confirmed socket.
  These paths cannot infer an iOS binding or a translated external port from
  a desktop socket. Never substitute a proposed address for proof.
* A mixed request prefers WebRTC, then independent IPv6, then UDP. SDP
  must not accompany a UDP punch: the native responder would send its answer
  over UDP. The client's separate TCP attempt and hbbr fallback remain usable.
  The broker accepts single data-channel trickle descriptions only, and up to
  16 distinct witnessed ICE candidates per attempt. No TURN server, arbitrary
  proxy or destination rewriting service is added.
* For stock opt-in requests, relay policy uses `force_relay` without changing
  the NAT classification. A symmetric report still permits WebRTC or separate
  IPv6 if available. Missing second-leg proof triggers an extension-free
  relay instruction after 1.75 s; ordinary connection failure after an answer
  uses the stock retry/relay mechanism. Attempts and late-answer guards last
  15 s, capped at 128. With `P2P_ROUTE_REVIEW=Y`, `p2p_verified_v1` events are
  fixed names, bounded and time-limited, not identity-bearing session records.
   In trust mode `p2p_gate_v2` uses the same route budget before an extension
  is admitted. `encrypted` describes the signaling socket, `keyed` requires
  both server key checks, `policy` means direct is permitted, `supported`
  and `desktop` reflect version and connection type. `login`, `rtc`, `udp`
  and `v6` indicate **field presence only**, not successful login, validated
  addresses or a valid SDP. The fields belong to one request, not one user.
  A separate TCP-only round is normal. `grant_unavailable`, `pair_mismatch`,
`target_unregistered`, `target_pin_denied`, `viewer_identity_unavailable`
  and `proof_unavailable` distinguish later failures. Neither an ICE field
   nor a private identity response is evidence of direct data transport.
   The same line now carries `release`, a fixed category for the **parsed**
   version, not proof of a specific app, device or OS. `absent` includes the
   protobuf default. `v151`, `v153`, `v154`, `v155` are exact plain releases;
   `package154`, `other154`, `other15` and `other` are unsupported categories.
   An older `p2p_gate_v1` record cannot be mapped back to a version.

Only exact 1.5.4/1.5.5 remain eligible as responders or KCP clients. As
viewers, 1.5.1 and 1.5.3 additionally match the reviewed 1.5.4 WebRTC path
(common `fae47e0` vs `4aa4ed2`, identical rendezvous schema and WebRTC
source). These viewers require a single offer field, no UDP, UPnP, IPv6 or
other extensions and a WebRTC-only grant. The same encrypted signaling,
private login, approval, target registration, live witness and SDP/ICE
checks still apply. A concurrent ordinary TCP leg still follows the
unextended route. Do not infer the phone's native version from the store
version or treat a recognized release as authority to connect.

For a controller-only iOS login the optional management adapter may use a
separately confirmed, time-limited viewer binding instead of a managed target
record. It must verify the current login, account, device and absence of any
conflicting device. Do not invent a managed peer, change ownership or accept
a client-supplied endpoint. This does not remove the independent pair grant,
encrypted target registration, process witness or original control consent.

For that opt-in only, `P2P_IOS_VIEWER_DIR` in the API is a separate read-only
Linux mount (0700, service UID), **not** its socket directory or the grant
directory. On the trusted host `tools/p2p/ios_viewer.py` takes `--dir` for
the writable side, `--profile` for a private 0600 JSON file containing only
`user_id`, `viewer_id`, `viewer_uuid`, `--anchor` for an operator-verified
historical account login row, and `--login` for the newly confirmed login
row of that same device. Never pick rows by recency alone. It requires
`--viewer-confirmed`, a dedicated stdin pipe and `--seconds` (1–300).
EOF revokes the pin. The file contains a binding digest, not a credential.
Do not re-use a pin after a crash; inspect stale files before a new approval.
No `peers` row, new account or ownership transfer is needed. A normal fresh
opaque login is required if the client still holds a legacy credential.
This pin alone authorizes neither forwarding an offer nor remote control.

Run `python3 -B tools/p2p/test_approval.py -v` to test the local pipe, policy
and filtering without reading any real desktop or connecting to any host.
Live macOS, Windows and iPhone interoperability still requires separate field
acceptance with the original applications.
