# Protocol Pipeline

## End-to-end flow

```text
PCAP
  -> tgcp_kind2_decrypt.py       TCP reassembly and TGCP business frames
  -> ue4_session.py              Lobby 0x1002/0x4013, allocation, UDP GCM authentication
  -> udp_protocol.py             PCAP/PCAPNG, Lobby CBC, TLV and extended envelopes
  -> replication_pipeline.py     UE4 packet/Bunch, exports, RepLayout and state projection
  -> uagame_exports.py           Unreal object exports and NetGUID references
  -> uagame_* decoders            signature/checksum-gated component state
  -> resource_mapping.py          BaseItem/BaseContainer item and container IDs
  -> uagame_state_replay.py       ordered ownership, catalog joins and --ezdata-dir
  -> ezdata_schema.py             Ezdata protobuf encode/decode
  -> radar_ezdata_bridge.py       verified state report -> Ezdata.ez stream
  -> uagame_radar_replay.py       timestamped replay-frame projection
  -> RadarWindows www client     map actors, boxes, and ground items
```

## Decryption layer

- `tgcp_kind2_decrypt.py`: reads classic PCAP, reassembles TCP payloads by sequence number, parses TGCP framing, discovers the session cipher material from the captured handshake, and decrypts business messages. It does not require a supplied external session key when the handshake is present.
- `ue4_session.py`: discovers the Lobby `0x1002` key, decrypts `0x4013` frames, finds the DS allocation and 32-character `AesKeyStr`, derives the UDP transport key, and emits only GCM-authenticated records. `ue4_aesgcm_decrypt.py` remains as the manual candidate entry point.
- `uagame_udp_probe.py`: reads Unreal's low-bit-first bitstream, packet framing, replication exports, and checksum-gated fields.
- The sniffer GUI and CLI (`main.py`, `npcap_binding.py`, `packet_parser.py`) are a separate optional live-capture path. Offline analysis consumes PCAP directly.

## State decoders

| Module | Output / responsibility |
| --- | --- |
| `uagame_exports.py`, `uagame_content_probe.py`, `uagame_client_content.py` | NetGUID exports and server/client content blocks |
| `uagame_extended_state.py`, `uagame_observations.py` | Character, health, inventory/common state, identity, and coverage |
| `uagame_character_type.py`, `uagame_entity_classification.py` | Signature-validated player/AI classification and corpse evidence |
| `uagame_client_movement.py`, `uagame_distances.py` | Local movement, remote RepMovement, and time-correct distance observations |
| `uagame_ammo.py`, `uagame_weapon_rpc.py` | Ammo-container state and validated weapon/aim/fire/hit observations |
| `uagame_inventory_state.py`, `uagame_inventory_common.py`, `uagame_inventory_drop.py` | Ownership, item slots, durability/stacking, and drop transforms |
| `uagame_equipment.py`, `uagame_armor_table.py`, `uagame_armor_reference.py` | Armor slots/levels and thermal equipment/state, with explicit evidence sources |
| `uagame_corpse.py`, `uagame_ground_items.py` | Corpse boxes and ownerless ground-item observations |
| `uagame_catalog_binding.py`, `uagame_asset_registry.py`, `uagame_pak_mapping.py` | Persistent-instance identity joins and validated asset-to-item IDs |
| `uagame_radar_replay.py` | Ordered replay projection, lifecycle handling, ammo/equipment/ground/corpse view |
| `replication_packets.py`, `replication_content.py`, `replication_layout.py` | Authenticated packet tiling, content blocks, and checksum/signature-gated RepLayout decoding |
| `replication_position.py`, `repl_parser.py`, `state_projection.py` | Quantized motion, root streams, actor/item/container identity and lifecycle state |
| `resource_mapping.py`, `path_catalog.py` | Recovered item/container catalogs and static path/class ID resolution |
| `ezdata_schema.py`, `radar_ezdata_bridge.py` | Ezdata protobuf output and verified state-report projection |

The pipeline preserves provenance and does not turn missing values into false, rarity into armor level, a NetGUID into a catalog ID, or a stale actor into a current visible entity. Check `coverage.json` and source fields in each output.

## Replay API

`uagame_radar_replay.py` serves a loopback-only static page plus:

- `GET /api/replay/info`: capture list, time range, and event markers.
- `GET /api/replay/frame?capture=<name>&packet=<index>`: reconstructed frame at a packet.
- `GET /api/replay/frame?capture=<name>&seconds=<offset>`: reconstructed frame at a time offset.

Frame fields retain position in Unreal centimeters. Only the browser bridge converts vertical coordinates where required by the original renderer. Player gear, corpse categories, and ground items are derived from packet-indexed evidence with actor lifecycle bounds.
