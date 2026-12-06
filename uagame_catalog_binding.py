"""Join captured TGCP inventory identities to UDP ZoneInfo InstId observations.

This is an offline, same-session identity join, not an asset-name-table decoder.
Only observed inventory message paths and repeated, conflict-free pairs qualify.
"""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path

from tgcp_kind2_decrypt import (
    _protobuf_fields, business_payload, business_variants, decrypt_sessions,
)
from uagame_inventory_common import replay_component
from uagame_equipment import equipment_metadata
from uagame_runtime_ids import load_jsonl
from uagame_udp_probe import BitError, BitReader


ZONE_SIGNATURE = (17645, 0x29CAB4B9)
IDENTITY_PATHS = ((2, 1, 1), (5, 1), (1, 11, 10, 1),
                  (2, 11, 10, 1), (2, 17, 10, 1))
MESSAGE_PATHS = {
    "08100001": ((2, 1, 1),), "080000d3": ((5, 1),),
    "09100005": ((1, 11, 10, 1),), "08010401": ((2, 11, 10, 1),),
    "0910000a": ((2, 17, 10, 1),),
}


def decode_zone(data, bit_count, previous=None):
    reader = BitReader(data, bit_count)
    if reader.bit():
        raise BitError("ZoneInfo property checksums are unsupported")
    state = dict(previous or {})
    changes = []
    fields = {1: ("replicates", 1), 2: ("is_active", 1),
              3: ("inst_id", 64), 4: ("is_black_loot", 1),
              5: ("is_faction", 1), 6: ("is_single_office", 1),
              7: ("inv_faction_type", 32)}
    last = 0
    while True:
        handle = reader.packed_int("lsb")[0]
        if not handle:
            break
        if handle <= last or handle not in fields:
            raise BitError(f"unsupported or unordered ZoneInfo handle {handle}")
        last = handle
        name, width = fields[handle]
        start = reader.position
        value = reader.int32() if width == 32 else reader.bits(width)
        if width == 1:
            value = bool(value)
        state[name] = value
        changes.append({"handle": handle, "field": name, "value": value,
                        "payload_bit": start, "width": width})
    if reader.remaining():
        raise BitError("trailing bits after ZoneInfo terminator")
    return {"state": state, "changes": changes}


def messages_at(data, path):
    messages = [data]
    for number in path:
        following = []
        for message in messages:
            for field, wire, value in _protobuf_fields(message):
                if field == number and wire == 2:
                    following.append(value)
        messages = following
    return messages


def inventory_identities(payload, allowed_ids, paths=IDENTITY_PATHS):
    result = []
    for path in paths:
        try:
            messages = messages_at(payload, path)
        except ValueError:
            continue
        for message in messages:
            try:
                fields = list(_protobuf_fields(message))
            except ValueError:
                continue
            # The captured identity submessage is exactly item ID, InstId, count.
            if len(fields) != 3 or {(n, w) for n, w, _ in fields} != {(1, 0), (2, 0), (3, 0)}:
                continue
            values = {n: v for n, _, v in fields}
            if (values[1] not in allowed_ids or values[2] <= 0xFFFFFFFF
                    or not 0 < values[3] <= 0x7FFFFFFF):
                continue
            result.append({"item_id": values[1], "inst_id": values[2],
                           "observed_count": values[3], "protobuf_path": list(path)})
    return result


def bind_observations(identities, zone_events, catalog):
    by_instance = defaultdict(list)
    for identity in identities:
        by_instance[identity["inst_id"]].append(identity)
    bindings = []
    unresolved = []
    seen = set()
    for event in zone_events:
        inst = event["state"].get("inst_id")
        if not inst or (event["actor_guid"], inst) in seen:
            continue
        seen.add((event["actor_guid"], inst))
        observations = by_instance.get(inst, [])
        ids = {e["item_id"] for e in observations}
        sequences = {e["sequence"] for e in observations}
        common = {"actor_guid": event["actor_guid"], "inst_id": inst,
                  "udp_packet_index": event["packet_index"],
                  "component_object_guid": event["component_object_guid"]}
        if len(ids) != 1 or len(sequences) < 2:
            unresolved.append({**common, "reason": "conflicting_catalog_ids" if len(ids) > 1
                               else "no_repeated_tcp_identity", "observed_item_ids": sorted(ids)})
            continue
        item_id = next(iter(ids))
        rows = catalog.get(item_id, [])
        metadata = rows[0] if len(rows) == 1 else {}
        bindings.append({**common, "item_id": item_id,
                         "catalog_name": metadata.get("name"),
                         "catalog_english": metadata.get("english"),
                         "catalog_quality": metadata.get("quality"),
                         **equipment_metadata(item_id, metadata),
                         "tcp_evidence": observations,
                         "qualification": "exact persistent InstId join; catalog quality is not armor level"})
    return {"bindings": bindings, "unresolved_instances": unresolved}


def propagate_archetypes(report, exports, content):
    """Reuse exact exported archetypes within one capture, rejecting identity changes."""
    exports = sorted(exports, key=lambda row: row['packet_index'])
    cursor, signatures = 0, {}
    actor_keys, opens = defaultdict(set), defaultdict(int)
    for row in sorted(content, key=lambda row: row['packet_index']):
        while cursor < len(exports) and exports[cursor]['packet_index'] <= row['packet_index']:
            for entry in exports[cursor].get('entries', []):
                if entry.get('path_source'):
                    signatures[entry['guid']] = entry
            cursor += 1
        actor, archetype = row.get('actor_guid'), row.get('archetype_guid')
        if actor is None:
            continue
        opens[actor] += bool(row.get('open'))
        identity = signatures.get(archetype, {})
        if identity.get('path_source') and identity.get('checksum') is not None:
            actor_keys[actor].add((archetype, identity.get('outer'), identity['path_source'],
                                  identity.get('path'), identity.get('short_name_index'), identity['checksum'],
                                  identity.get('path_mode'), identity.get('suffix'), identity.get('lookup_guid')))
    stable = {actor: next(iter(keys)) for actor, keys in actor_keys.items()
              if len(keys) == 1 and opens[actor] <= 1}
    by_asset = defaultdict(list)
    instances = defaultdict(set)
    for event in report['zone_events']:
        if event['state'].get('inst_id'):
            instances[event['actor_guid']].add(event['state']['inst_id'])
    for binding in report['bindings']:
        actor = binding['actor_guid']
        binding.setdefault('identity_source', 'persistent_instance_tcp_join')
        if actor in stable and len(instances[actor]) <= 1:
            by_asset[stable[actor]].append(binding)
    bound = {item['actor_guid'] for item in report['bindings']}
    blocked = {item['actor_guid'] for item in report['unresolved_instances']
               if item['reason'] == 'conflicting_catalog_ids'}
    added = []
    for actor, key in stable.items():
        seeds = by_asset.get(key, [])
        if actor in bound or actor in blocked or len(instances[actor]) > 1 or not seeds:
            continue
        if len({item['item_id'] for item in seeds}) != 1:
            continue
        metadata = {name: value for name, value in seeds[0].items()
                    if name.startswith(('catalog_', 'armor_', 'thermal_')) or name == 'item_id'}
        added.append({**metadata, 'actor_guid': actor,
                      'inst_id': next(iter(instances[actor]), None),
                      'identity_source': 'same_session_exact_archetype',
                      'archetype_identity': list(key),
                      'source_actor_guids': sorted({item['actor_guid'] for item in seeds}),
                      'qualification': 'Offline exact same-session exported archetype; unique seed catalog ID; no cross-session GUID reuse.'})
    report['bindings'].extend(added)
    resolved = {item['actor_guid'] for item in report['bindings']}
    report['unresolved_instances'] = [item for item in report['unresolved_instances']
                                      if item['actor_guid'] not in resolved]
    report['archetype_binding_count'] = len(added)
    return report


def bind_hit_armor(report, extended, content, catalog):
    """Bind explicit death-hit IDs to the matching preceding equipped armor slot."""
    active = {}
    lifecycle = iter(extended.get('lifecycle', []))
    pending = next(lifecycle, None)
    opens = defaultdict(int)
    for row in content:
        if row.get('open'):
            opens[row.get('actor_guid')] += 1
    candidates = defaultdict(list)
    for index, event in enumerate(extended['events']):
        while pending and pending['event_order'] <= index:
            old = active.get(pending['actor_guid'])
            if old and (pending.get('object_guid') is None or
                        pending['object_guid'] == old['object_guid']):
                active.pop(pending['actor_guid'], None)
            pending = next(lifecycle, None)
        if event['schema'] == 'SGCharacterArmorManagerComponent':
            active[event['actor_guid']] = event
        if event['schema'] != 'SGCharacterDeathComponent':
            continue
        armor = active.get(event['actor_guid'])
        if not armor:
            continue
        for change in event['changes']:
            if change['field'] != 'DeathInfo.HitArmorId' or not change['value']:
                continue
            item_id = change['value']
            rows = catalog.get(item_id, [])
            if len(rows) != 1:
                continue
            row = rows[0]
            slot = {'\u5934\u76d4': 0, '\u9632\u5f39\u8863': 1}.get(row.get('category'))
            entries = armor['state'].get('ArmorList', [])
            if slot is None or slot >= len(entries):
                continue
            actor = entries[slot].get('value')
            if not actor or opens[actor] > 1:
                continue
            candidates[actor].append({'actor_guid': actor, 'inst_id': None, 'item_id': item_id,
                'catalog_name': row.get('name'), 'catalog_english': row.get('english'),
                'catalog_quality': row.get('quality'), **equipment_metadata(item_id, row),
                'identity_source': 'death_hit_id_and_equipped_armor_slot',
                'death_packet_index': event['packet_index'],
                'armor_list_packet_index': armor['packet_index'],
                'owner_actor_guid': event['actor_guid'], 'armor_slot_index': slot,
                'qualification': 'Explicit hit armor ID with catalog armor category and preceding matching ArmorList slot; single observed item lifetime.'})
    existing = {item['actor_guid'] for item in report['bindings']}
    for actor, rows in candidates.items():
        if actor not in existing and len({row['item_id'] for row in rows}) == 1:
            report['bindings'].append(rows[0])
    return report


def build_report(pcap, exports, content, catalog_path, extended=None):
    exports, content = list(exports), list(content)
    raw = catalog_path.read_bytes()
    document = json.loads(raw)
    rows = document if isinstance(document, list) else document.get("rows", document.get("items", []))
    catalog = defaultdict(list)
    for row in rows:
        catalog[int(row["id"])].append(row)
    protective_rows = [row for row in rows if row.get('category') in
                       ('\u5934\u76d4', '\u9632\u5f39\u8863', '\u9762\u7f69', '\u6709\u7532\u5f39\u6302')]
    armor_coverage = {
        'catalog_count': len(protective_rows),
        'mapped_count': sum(equipment_metadata(int(row['id']), row)['armor_level'] is not None
                            for row in protective_rows),
        'unmapped_ids': [int(row['id']) for row in protective_rows
                        if equipment_metadata(int(row['id']), row)['armor_level'] is None],
        'qualification': 'Catalog reference coverage only, not observed actor identity or captured-build verification.'}
    sessions = decrypt_sessions(pcap, 28062, None)
    if len(sessions) != 1:
        raise ValueError("catalog binding requires one TGCP session; split multi-session captures first")
    identities = []
    for item in sessions[0][4]:
        frame = item.frame
        if frame.direction != "s2c" or frame.command != 0x4013:
            continue
        for variant, data in business_variants(frame, item.plain):
            try:
                payload = business_payload(data)
            except ValueError:
                continue
            header_type = data[4:8].hex()
            for identity in inventory_identities(payload, catalog, MESSAGE_PATHS.get(header_type, ())):
                identities.append({**identity, "sequence": frame.sequence,
                                   "variant": variant,
                                   "business_header_type_hex": header_type})
    zone = replay_component(exports, content, signature=ZONE_SIGNATURE, decode=decode_zone)
    report = {"schema_version": 2,
            "source": str(pcap), "source_sha256": hashlib.sha256(pcap.read_bytes()).hexdigest(),
            "catalog_source": str(catalog_path), "catalog_sha256": hashlib.sha256(raw).hexdigest(),
            'armor_reference_coverage': armor_coverage,
            "policy": "same-session offline identity join; not chronological visibility or global short-name mapping; annotations unused",
            "tcp_identity_observations": len(identities), "zone_events": zone["events"],
            'zone_lifecycle': zone['lifecycle'],
            "errors": zone["errors"], **bind_observations(identities, zone["events"], catalog)}
    if extended:
        bind_hit_armor(report, extended, content, catalog)
    return propagate_archetypes(report, exports, content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("pcap", "exports", "content", "catalog", "output"):
        parser.add_argument("--" + argument, type=Path, required=True)
    args = parser.parse_args()
    report = build_report(args.pcap, load_jsonl(args.exports), load_jsonl(args.content), args.catalog)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"bindings": len(report["bindings"]), "zone_errors": len(report["errors"]),
                      "unresolved": len(report["unresolved_instances"])}))


if __name__ == "__main__":
    main()
