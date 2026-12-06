"""Evidence-scoped catalog joins using complete exported asset fingerprints.

Session NetGUIDs are never reused as asset identities. New captures must validate
independent direct catalog anchors before reusing indexed assets.
"""

from collections import defaultdict
import copy

from uagame_equipment import equipment_metadata


FINGERPRINT_FIELDS = ('outer', 'path_source', 'path', 'path_mode', 'short_name_index',
                      'suffix', 'lookup_guid', 'checksum')
SEED_SOURCES = {'persistent_instance_tcp_join', 'death_hit_id_and_equipped_armor_slot'}


def actor_fingerprints(exports, content, allow_reopens=False):
    signatures, keys, opens = {}, defaultdict(set), defaultdict(int)
    identified_opens = defaultdict(int)
    exports = iter(sorted(exports, key=lambda r: r['packet_index']))
    pending = next(exports, None)
    for row in sorted(content, key=lambda r: r['packet_index']):
        while pending and pending['packet_index'] <= row['packet_index']:
            for entry in pending.get('entries', []):
                if entry.get('path_source'):
                    signatures[entry['guid']] = entry
            pending = next(exports, None)
        actor = row.get('actor_guid')
        if actor is None:
            continue
        if row.get('open'):
            opens[actor] += 1
        entry = signatures.get(row.get('archetype_guid'))
        if entry and entry.get('checksum') is not None:
            keys[actor].add(tuple(entry.get(k) for k in FINGERPRINT_FIELDS))
            if row.get('open'):
                identified_opens[actor] += 1
    return {actor: next(iter(values)) for actor, values in keys.items()
            if len(values) == 1 and (opens[actor] == 1 or
                (allow_reopens and opens[actor] > 1 and identified_opens[actor] == opens[actor]))}


def build_registry(captures):
    candidates = defaultdict(list)
    allowed = []
    for report, exports, content in captures:
        source_hash = report['source_sha256']
        allowed.append(source_hash)
        fingerprints = actor_fingerprints(exports, content)
        for binding in report['bindings']:
            if binding.get('identity_source') not in SEED_SOURCES:
                continue
            key = fingerprints.get(binding['actor_guid'])
            if key is not None:
                candidates[key].append({'capture_sha256': source_hash,
                    'actor_guid': binding['actor_guid'], 'item_id': binding['item_id'],
                    'identity_source': binding['identity_source']})
    entries, conflicts = [], []
    for key, evidence in candidates.items():
        ids = sorted({e['item_id'] for e in evidence})
        row = {'fingerprint': dict(zip(FINGERPRINT_FIELDS, key)), 'evidence': evidence}
        if len(ids) != 1:
            conflicts.append({**row, 'item_ids': ids})
        else:
            entries.append({**row, 'item_id': ids[0]})
    return {'schema_version': 2, 'audited_capture_sha256': sorted(set(allowed)),
            'minimum_direct_anchors': 3,
            'entries': entries, 'conflicts': conflicts,
            'qualification': 'Complete exported fingerprint match; new captures require at least three '
                             'distinct direct catalog anchors with no known-asset conflicts. Anchor '
                             'compatibility is not proof that every asset index survived a build update.'}


def apply_registry(report, exports, content, registry, catalog):
    result = copy.deepcopy(report)
    result['asset_registry_added'] = 0
    fingerprints = actor_fingerprints(exports, content)
    index = defaultdict(list)
    for entry in registry['entries']:
        key = tuple(entry['fingerprint'].get(k) for k in FINGERPRINT_FIELDS)
        index[key].append(entry)
    blocked = {tuple(r['fingerprint'].get(k) for k in FINGERPRINT_FIELDS)
               for r in registry.get('conflicts', [])}
    anchors, contradictions = set(), []
    known_ids = {e['item_id'] for e in registry['entries']}
    for binding in report['bindings']:
        if binding.get('identity_source') not in SEED_SOURCES:
            continue
        key = fingerprints.get(binding['actor_guid'])
        if key is None:
            continue
        matches = {e['item_id'] for e in index.get(key, [])}
        item_id = binding['item_id']
        if key in blocked or (matches and matches != {item_id}) or (item_id in known_ids and matches != {item_id}):
            contradictions.append({'actor_guid': binding['actor_guid'], 'item_id': item_id,
                                   'registry_item_ids': sorted(matches)})
        elif matches == {item_id}:
            anchors.add(item_id)
    result['asset_registry_validation'] = {'direct_anchor_ids': sorted(anchors), 'conflicts': contradictions}
    if contradictions:
        result['asset_registry_status'] = 'asset_version_conflict'
        return result
    if (report['source_sha256'] not in registry.get('audited_capture_sha256', [])
            and len(anchors) < max(3, registry.get('minimum_direct_anchors', 3))):
        result['asset_registry_status'] = 'insufficient_direct_anchors'
        return result
    existing = {r['actor_guid'] for r in report['bindings']}
    blocked_actors = {r['actor_guid'] for r in report.get('unresolved_instances', [])
                      if r['reason'] == 'conflicting_catalog_ids'}
    instances = defaultdict(set)
    for row in report.get('zone_events', []):
        if row['state'].get('inst_id'):
            instances[row['actor_guid']].add(row['state']['inst_id'])
    for actor, key in fingerprints.items():
        if actor in existing or actor in blocked_actors or key in blocked or len(instances[actor]) > 1:
            continue
        matches = index.get(key, [])
        ids = {r['item_id'] for r in matches}
        if len(ids) != 1:
            continue
        item_id = next(iter(ids))
        metadata = catalog.get(item_id)
        if not metadata:
            continue
        result['bindings'].append({'actor_guid': actor,
            'inst_id': next(iter(instances[actor]), None), 'item_id': item_id,
            'catalog_name': metadata['name'], 'catalog_english': metadata.get('english'),
            'catalog_quality': metadata.get('quality'), **equipment_metadata(item_id, metadata),
            'identity_source': 'audited_capture_asset_fingerprint',
            'asset_fingerprint': dict(zip(FINGERPRINT_FIELDS, key)),
            'asset_evidence': [e for m in matches for e in m['evidence']],
            'qualification': registry['qualification']})
        result['asset_registry_added'] += 1
    result['asset_registry_status'] = 'applied'
    resolved = {r['actor_guid'] for r in result['bindings']}
    result['unresolved_instances'] = [r for r in result.get('unresolved_instances', [])
                                      if r['actor_guid'] not in resolved]
    return result
