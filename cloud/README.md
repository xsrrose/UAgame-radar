# Arena Radar cloud/collector stack

This directory ports the room architecture used by the referenced
`valorant_radar` project onto the Arena Breakout parser in the repository root.

## Data flow

```text
OpenWrt br-lan AF_PACKET
  -> TGCP TCP flow detection and short UDP pending queue
  -> WSS upload with sequence ACK/backpressure
  -> stable license room and one parser process per capture connection
  -> TGCP ServerHello/business allocation recovery
  -> allocated-port feedback to the router collector
  -> UE4 AES-GCM authentication and existing uagame_* decoders
  -> same-origin viewer WebSocket
  -> RadarWindows cloud-live-bridge.js
```

The collector never redirects game UDP. Before the cloud worker confirms an
allocated port, UDP frames are held only in a bounded 10-second/4-MiB local
queue. Afterwards only frames matching that port are uploaded. TGCP flows are
selected by their `3f` framing prefix and tracked in both directions.

## Local development

Requirements:

- Go 1.25+
- Python 3.11+
- the Python packages in `../requirements.txt`

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd cloud
$env:ARENA_TEST_CARD='local-test-card'
go run ./cmd/radar-server --create-test-card --cards ./var/cards.json --ttl 24h
Remove-Item Env:ARENA_TEST_CARD
go run ./cmd/radar-server --dev-http --listen 127.0.0.1:9292 `
  --public-url http://127.0.0.1:9292 `
  --python ..\.venv\Scripts\python.exe
```

Open `http://127.0.0.1:9292/`, log in with the test card, and use the generated
router installer only against a router and game device you administer.

## Build

```powershell
cd cloud
..\.venv\Scripts\python.exe .\tools\build.py
go test ./...
```

The build script creates the server executables, four Linux collector binaries,
OpenWrt profile archives, and `dist/checksums.sha256`. The active portal and
radar are 2D-only; the removed 3D bundle and model tree are not required at
runtime.

## Cloud features

- Card verification uses a hashed file provider (`--cards`) or the optional
  NetVer V2 provider configured from environment variables. Plaintext cards
  are never persisted in room state or served over HTTP.
- One stable license ID maps to one room. A capture client and viewers are
  separated by role; only a capture token can open `/ingest`, and only a
  viewer or share session can open `/ws` or read `/radar`.
- `/api/share` creates a revocable viewer link; `/api/install-token` creates a
  10-minute installer command. `/api/distribution-status` reports all eight
  OpenWrt architecture profiles.
- The OpenWrt collector performs scoped TGCP/TLS handling, UDP copy selection,
  sequence acknowledgement and bounded backpressure. `/healthz` is the
  unauthenticated liveness endpoint.
- Room state, recordings and card hashes live outside this source directory
  (deployment uses `/opt/arena-aq/state`); keep those files out of Git.

Reference deployment layout:

```text
/opt/arena-aq/releases/<release>/   immutable code + www + cloud binaries
/opt/arena-aq/current -> releases/<release>
/opt/arena-aq/state/                cards, rooms and recordings
127.0.0.1:9294                      Go service (reverse proxy terminates HTTPS)
```

## Router Installation Isolation

The router service, binary directory and UCI config use `arena-radar-router`.
The LuCI menu and template use `arena_radar_router`; the management port starts
at 17992 and advances to an unused port through 18020. The selected port is
stored as `arena-radar-router.main.ui_port` and used by the UI and bootstrap.

Before migration, existing files are copied to a private timestamped directory
under `/etc/arena-radar-router-backups`. A legacy `valorant-capture` service is
stopped only when both its exact init fingerprint and cloud origin match this
application. Foreign legacy files are preserved; unknown ownership at a new
installation path aborts installation. The passive collector does not delete
the shared `zero_radar` firewall table on startup.

Build packaging normalizes init, menu and template assets to LF. On a Linux
test host with BusyBox, run `python3 tools/test_router_install.py` as root to
exercise the installer in disposable chroots. These fixtures test filesystem
and service isolation, not capture or the physical router's LuCI runtime.
`tools/test_luci_template.c` is a compile/render fixture for Lua 5.1 with the
upstream LuCI `template_parser.c` and `template_utils.c`.

## Security boundaries

- Card plaintext is never used as a room ID or recording path.
- Only a capture-role token may open `/ingest`; only viewer/share sessions may
  open `/ws` and the radar assets.
- A room accepts one active collector connection.
- Sessions and rooms expire with the verified card.
- The OpenWrt management page requires its locally generated admin token.
- Captured frames and decoded reports may contain private match information;
  keep recordings and room state outside the source tree.

The imported service/collector structure is adapted code from the referenced
repository. No upstream license file was present, so confirm redistribution
rights before publishing binaries or source derivatives.
