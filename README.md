# Arena Breakout PCAP Parser and Radar

中文说明：[完整运行流程](docs/使用说明.md)。前期 TCP/TGCP 和 UDP 解密模块均已包含。

维护技能：[arena-parser-update](skills/arena-parser-update/SKILL.md)。用于后续网络解密、字段/映射与雷达更新；按用户要求不处理 PAK 密钥或解包。将整个技能目录安装到 Codex skills 目录后，可用 `$arena-parser-update` 调用。

Offline protocol research tools and the associated RadarWindows web server/client sources. The parser works from a user-supplied PCAP; it does not attach to the game or require a live driver.

## What is included

- **Capture and decryption:** Npcap capture utility, classic PCAP reader, TCP stream reassembly, TGCP session decryption, Lobby-key and allocation discovery in `ue4_session.py`, authenticated UE4 AES-GCM datagram decryption, UDP bitstream reader, and replay entry point.
- **Game protocol parsing:** Unreal exports and replication fields; session identity and teams; character type (player/AI), movement, health, weapons, ammunition, equipment and armor, thermal-device observations, inventory ownership, containers, ground drops, corpse classification, catalog/asset identity joins, and coverage reports.
- **Recovered source-level parser:** `replication_packets.py`, `replication_content.py`, `replication_layout.py`, `replication_position.py`, `repl_parser.py`, `state_projection.py`, `replication_pipeline.py`, `resource_mapping.py`, `path_catalog.py`, `ezdata_schema.py`, and `radar_ezdata_bridge.py`. `evidence/ezgame.proto` documents the radar output message; `uagame_state_replay.py --ezdata-dir` emits the protobuf timeline directly from a capture.
- **Radar:** RadarWindows Node/uWebSockets server, its browser client bundles, and the offline PCAP replay page/bridge used to draw parsed frames in the radar renderer.
- **Support data:** item/container catalogs, armor references, schemas/checksums, reusable asset fingerprints and the full 151,611-row PAK asset map (JSON whitespace removed, no rows removed). `evidence/ez-resources/` adds the 4,121-record recovered item index (4,090 distinct IDs), 40 container boxes/513 entries, and 17,108 path records; see its README for ID and coverage boundaries.
- **Tests and regeneration tools:** unit tests, PAK table and asset mapping builders, SDK/schema auditors, and a Playwright browser replay test.

## Quick start

Python 3.11+ is recommended. On Windows, install Npcap only if using the live capture GUI. Offline PCAP parsing does not require Npcap.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
```

Run the offline parser with a capture you are authorized to inspect:

```powershell
python .\uagame_state_replay.py `
  --pcap "C:\path\to\capture.pcap" `
  --output-dir .\output\match
```

For cross-protocol inventory/catalog identity joins, supply a catalog JSON. When a
capture is supplied, `evidence/items.json` is selected automatically if the option is
omitted; include an Ezdata timeline in the same run with `--ezdata-dir`:

```powershell
python .\uagame_state_replay.py `
  --pcap "C:\path\to\capture.pcap" `
  --catalog .\evidence\items.json `
  --output-dir .\output\match `
  --ezdata-dir .\output\match-ezdata
```

When a TGCP PCAP is unavailable, an already authenticated UDP JSONL can be supplied with `--udp`; `--capture` supplies TCP catalog identities, and catalog joins are unavailable without it. The output directory contains separate JSON/JSONL observations (for example `summary.json`, `coverage.json`, `entities.json`, `character-state.json`, `ammo.json`, `equipment.json`, `ground-items.json`, and `catalog-bindings.json`). The Ezdata directory contains `ezdata.ezstream`, `frames.jsonl`, optional raw `.ez` snapshots, and `manifest.json`. Ground-item catalog IDs are preserved in `details.ground_item_identity`; `ezdata.i.id=5` remains the radar draw kind. Unknown or unobserved fields remain unknown; successful packet decoding is not a claim that every game property has been recovered. Detailed recovered implementation notes are in [docs/EZ-NETANALYZE.md](docs/EZ-NETANALYZE.md).

## Replay in RadarWindows

The replay server uses the RadarWindows renderer and the private capture reports created by the parser. Keep captures and generated player reports local; this repository deliberately does not publish them.

```powershell
python .\uagame_radar_replay.py `
  --www .\radar\RadarServer\www `
  --capture 1233=.\output\match `
  --port 27418
```

Open <http://127.0.0.1:27418/replay.html>. The standard RadarWindows Node server source is under `radar/RadarServer`. Install its native `uWebSockets.js` dependency using the upstream package reference in `package.json`.

The [web root](radar/RadarServer/www) includes seven current cloud 2D basemap sets in `maps/ABS6` (14,902 files, including `Cthulhu_Main`), the earlier six-map set in `maps/*` for compatibility, UI images and fonts. The client is 2D-only; the 3D toggle, scene bundle and model assets were removed. Its active map-base URL is local (`/maps/ABS6`), so normal viewing does not fetch the remote map host. A normal Git checkout includes these files with no separate download or Git LFS step. See `maps/ABS6/README.md` for per-map counts and the cloud 404 boundaries.

The browser integration test `tools/test_radar_replay.cjs` expects local replay reports and Playwright with Microsoft Edge; it is intentionally not part of the default public-fixture pytest run.

## Cloud rooms, capture and installer

`cloud/` is the Arena-adapted room stack:

- **Portal:** card login, a stable per-license room, room expiry, share links and recordings.
- **Radar:** `/radar` serves the 2D client only; `cloud-live-bridge.js` connects the browser to the room WebSocket and renders live player/equipment/ground-item frames. 3D has been removed.
- **Capture:** the OpenWrt / iStoreOS collector observes TGCP flows and allocated UDP on the router, uploads only matching copies and reports the allocated port. The original game path stays direct.
- **Router install:** authenticated one-time commands download a verified package matching the router architecture, install the procd service and add the `服务 → Arena Radar` LuCI entry where supported.

```powershell
cd cloud
..\.venv\Scripts\python.exe .\tools\build.py
go test ./...
```

See [cloud/README.md](cloud/README.md) for the room API, build output and security boundaries.

## PAK/catalog mapping

Network object names/NetGUIDs are not catalog item IDs. The parser performs conservative identity joins and keeps runtime actor IDs distinct from persistent instance IDs and catalog IDs. The committed `evidence/pak-asset-mapping/assets.json` retains the full index including unresolved asset names and provenance. To rebuild a mapping for another game build:

1. Generate a PAK index with `tools/inspect_abi_pak.py` using locally available PAKs and a local key configuration.
2. Extract item tables with `tools/extract_abi_tables.py`.
3. Run `tools/build_pak_asset_mapping.py` against those local inputs.

Raw archive directory indices, PAK files and per-match reports are gitignored. The ready-to-use asset mapping and catalogs are included. The game build must match the capture; do not infer identities from names alone or reuse match-local NetGUIDs across games.

## Decoder boundaries

The schema files under `evidence/` document the signatures and checksum evidence accepted by the decoders. Public armor levels are explicitly labelled as external reference data and are not confused with item rarity or captured durability. AI team relationships are not guessed. A field absent from captured traffic cannot be reconstructed by the parser; consult each output's `coverage.json` and evidence/qualification fields before using it.

## Privacy and security

Never commit PCAPs, decrypted packet dumps, player names/positions, AES/session keys, local key JSON files, TLS CA private keys, CodeGuard credentials, game PAKs, or generated full asset indexes. `.gitignore` blocks common examples, but review `git status` before every push. `tools/test_abi_pak_keys.py` requires an explicit local `--keys` JSON file; no real key values are included here.

## Radar source scope

The exported RadarWindows JavaScript bundles are shipped as the operational client source available in this workspace; original Vue/TypeScript project sources and package build metadata were not present. The offline replay page and bridge are editable source files in `radar/RadarServer/www/`.

## License and third-party data

No new license grant is made by this export. Existing third-party notices and ownership remain applicable; see `THIRD-PARTY-NOTICES.md`.
