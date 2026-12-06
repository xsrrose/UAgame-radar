"""Apply installed PAK identities only after independent capture anchors agree."""

from collections import defaultdict
import copy
import hashlib
import json
from pathlib import Path

from uagame_asset_registry import actor_fingerprints, FINGERPRINT_FIELDS, SEED_SOURCES
from uagame_equipment import equipment_metadata


DEFAULT_MAPPING = Path(__file__).parent / 'evidence/pak-asset-mapping/assets.json'


def load_mapping(path):
    document = json.loads(path.read_text(encoding='utf-8'))
    catalog_path = path.parent / document['catalog']
    catalog = json.loads(catalog_path.read_text(encoding='utf-8'))['rows']
    if len({r['id'] for r in catalog}) != len(catalog):
        raise ValueError('Duplicate PAK catalog IDs')
    if len({r['short_name_index'] for r in document['assets']}) != len(document['assets']):
        raise ValueError('Duplicate PAK short-name indices')
    document['source'] = str(path)
    document['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
    return document, {r['id']: r for r in catalog}


def apply_pak_mapping(report, exports, content, mapping, pak_catalog, catalog):
    result = copy.deepcopy(report)
    result['pak_mapping_added'] = 0
    exports, content = list(exports), list(content)
    fingerprints = actor_fingerprints(exports, content)
    instances = defaultdict(set)
    for row in report.get('zone_events', []):
        if row['state'].get('inst_id'):
            instances[row['actor_guid']].add(row['state']['inst_id'])
    for actor, fingerprint in actor_fingerprints(exports, content, allow_reopens=True).items():
        if len(instances[actor]) == 1:
            fingerprints.setdefault(actor, fingerprint)
    assets = {r['short_name_index']: r for r in mapping['assets']}
    matches = {}
    for actor, fingerprint in fingerprints.items():
        identity = dict(zip(FINGERPRINT_FIELDS, fingerprint))
        if identity['path_source'] != 'short_name_index' or identity['path_mode'] != 1:
            continue
        asset = assets.get(identity['short_name_index'])
        if asset:
            matches[actor] = asset
    anchors, conflicts = set(), []
    for binding in report['bindings']:
        if binding.get('identity_source') not in SEED_SOURCES:
            continue
        asset = matches.get(binding['actor_guid'])
        if not asset or asset.get('item_id') is None:
            continue
        if asset['item_id'] != binding['item_id']:
            conflicts.append({'actor_guid': binding['actor_guid'], 'observed_item_id': binding['item_id'],
                              'pak_item_id': asset['item_id']})
        else:
            anchors.add(binding['item_id'])
    result['pak_mapping_validation'] = {'direct_anchor_ids': sorted(anchors), 'conflicts': conflicts,
        'source': mapping.get('source'), 'sha256': mapping.get('sha256'),
        'short_name_sha256': mapping['short_name_sha256'],
        'qualification': 'At least three distinct direct capture identities must agree. This detects observed version conflicts; it does not prove full build equivalence.'}
    result['pak_mapping_status'] = ('asset_version_conflict' if conflicts else
                                    'insufficient_direct_anchors' if len(anchors) < 3 else 'applied')
    if result['pak_mapping_status'] != 'applied':
        return result
    result['pak_asset_names'] = [{'actor_guid': actor, 'short_name_index': a['short_name_index'],
                                 'asset_name': a['asset_name'], 'paths': a['paths'], 'item_id': a['item_id']}
                                for actor, a in matches.items()]
    existing = {r['actor_guid']: r for r in result['bindings']}
    blocked = {r['actor_guid'] for r in result.get('unresolved_instances', [])
               if r['reason'] == 'conflicting_catalog_ids'}
    for actor, asset in matches.items():
        item_id = asset.get('item_id')
        if type(item_id) is not int or item_id <= 0 or actor in blocked or len(instances[actor]) > 1:
            continue
        metadata = {**catalog.get(item_id, {}), **pak_catalog.get(item_id, {})}
        metadata.setdefault('name', asset['asset_name'])
        old = existing.get(actor)
        if old and old['item_id'] != item_id:
            continue
        value = {'actor_guid': actor, 'inst_id': next(iter(instances[actor]), None),
                 'item_id': item_id, 'catalog_name': metadata['name'],
                 'catalog_english': metadata.get('english'), 'catalog_quality': metadata.get('quality'),
                 'catalog_value': pak_catalog.get(item_id, {}).get('value'),
                 'catalog_value_source': pak_catalog.get(item_id, {}).get('source')
                                         if pak_catalog.get(item_id, {}).get('value') is not None else None,
                 **equipment_metadata(item_id, metadata),
                 'pak_asset_name': asset['asset_name'], 'pak_asset_paths': asset['paths'],
                 'pak_identity_source': asset['status'], 'pak_short_name_index': asset['short_name_index']}
        value['pak_catalog_details_available'] = item_id in pak_catalog
        if value.get('armor_level') is not None and metadata.get('armor_level') == value['armor_level']:
            value.update(armor_level_source='installed_pak_UAArmorDetailConfTable',
                         armor_level_evidence={'mapping_sha256': mapping.get('sha256')})
        if old:
            value.pop('inst_id')
            old.update(value)
        else:
            value['identity_source'] = 'validated_pak_blueprint_item_id'
            result['bindings'].append(value)
            result['pak_mapping_added'] += 1
    resolved = {r['actor_guid'] for r in result['bindings']}
    result['unresolved_instances'] = [r for r in result.get('unresolved_instances', []) if r['actor_guid'] not in resolved]
    return result
