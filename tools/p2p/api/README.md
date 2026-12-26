# Optional management API overlays

These are source patches for the **separate Go API**, not RustDesk client
patches. Start with the exact pilot API source archive (SHA-256
`6d21f2b74c0fcac2d7fc87f92e052e2fe125da283b6a01250ff04b475488b81c`).
It is the `01b5488` API with eight files from `8447714`, the private IPC
entry and pinned `go.sum`. Do not apply to an arbitrary master checkout.

1. Extract that source in a new directory. Apply `git apply --whitespace=error
   /absolute/path/01-ios.patch` there. This variant adds no audit migration.
2. Only for independent audit review, apply `02-audit.patch` **after** the
   first patch. It adds a receipt table on startup, changes audit responses
   to empty 200 on successful commit and protects pre-start connection rows.
   Restarting mid-connection can make late events fail with 503. Do not
   use this variant on a live database without separate approval, a current
   backup and an idle window. It does not repair old records.
3. From that directory build with the provided Dockerfile and a populated
   `rd-api125mods` BuildKit cache, using `--network=none --platform=linux/arm64
   --provenance=false --output=type=local,dest=/new/output`. The scratch
   output is a binary and test stream, not a service image.

The first patch requires explicit opt-in via `P2P_IOS_VIEWER_DIR` in addition
to the existing identity socket. See `docs/private-signaling.md` for mount,
identity and approval rules. No login or pin by itself grants remote control.
Do not copy test credentials, publish the socket, or use a writable pin mount.
