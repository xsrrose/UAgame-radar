# Protocol Pipeline

## End-to-end flow

```text
PCAP
  -> tgcp_kind2_decrypt.py       TCP reassembly and TGCP business frames
  -> ue4_aesgcm_decrypt.py       authenticated UE4 UDP datagrams
  -> uagame_exports.py           Unreal object exports and NetGUID references
  -> uagame_* decoders            signature/checksum-gated component state
  -> uagame_state_replay.py       ordered ownership and catalog joins
  -> uagame_radar_replay.py       timestamped replay-frame projection
  -> RadarWindows www client     map actors, boxes, and ground items
```

## Decryption layer

- `tgcp_kind2_decrypt.py`: reads classic PCAP, reassembles TCP payloads by sequence number, parses TGCP framing, discovers the session cipher material from the captured handshake, and decrypts business messages. It does not require a supplied external session key when the handshake is present.
- `ue4_aesgcm_decrypt.py`: extracts the game session key/UDP port from the TGCP allocation message when available; derives the transport key, authenticates the AES-GCM datagrams, and emits only authenticated plaintext records.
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

The pipeline preserves provenance and does not turn missing values into false, rarity into armor level, a NetGUID into a catalog ID, or a stale actor into a current visible entity. Check `coverage.json` and source fields in each output.

## Replay API

`uagame_radar_replay.py` serves a loopback-only static page plus:

- `GET /api/replay/info`: capture list, time range, and event markers.
- `GET /api/replay/frame?capture=<name>&packet=<index>`: reconstructed frame at a packet.
- `GET /api/replay/frame?capture=<name>&seconds=<offset>`: reconstructed frame at a time offset.

Frame fields retain position in Unreal centimeters. Only the browser bridge converts vertical coordinates where required by the original renderer. Player gear, corpse categories, and ground items are derived from packet-indexed evidence with actor lifecycle bounds.
