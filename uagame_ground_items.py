"""Project observed ownerless drops into the supplied frontend's ground-item kind."""

from uagame_ownership import preceding_ownership


def source_observations(extended):
    events, lifecycle = [], []
    changes = iter((extended or {}).get('lifecycle', []))
    pending = next(changes, None)
    for index, event in enumerate((extended or {}).get('events', [])):
        while pending and pending['event_order'] <= index:
            lifecycle.append({**pending, 'component_object_guid': pending.get('object_guid'),
                              'event_order': len(events)})
            pending = next(changes, None)
        if event['schema'] == 'SGInventorySourceTypeComponent':
            events.append({**event, 'component_object_guid': event['object_guid']})
    while pending:
        lifecycle.append({**pending, 'component_object_guid': pending.get('object_guid'),
                          'event_order': len(events)})
        pending = next(changes, None)
    return {'events': events, 'lifecycle': lifecycle}


def build_report(drops, binding=None, inventory=None, extended=None, content=()):
    candidates = {}
    for entry in (binding or {}).get('bindings', []):
        candidates.setdefault(entry['actor_guid'], []).append(entry)
    identities = {actor: rows[0] for actor, rows in candidates.items()
                  if len({(row['inst_id'], row['item_id']) for row in rows}) == 1}
    events = []
    source = source_observations(extended)
    zone = {'events': (binding or {}).get('zone_events', []),
            'lifecycle': (binding or {}).get('zone_lifecycle', [])}
    zones = list(preceding_ownership(drops['events'], zone))
    content = iter(sorted(content, key=lambda row: row['packet_index']))
    pending = next(content, None)
    assets = {}
    for (drop, origin), (_, instance) in zip(preceding_ownership(drops['events'], source), zones):
        while pending and pending['packet_index'] <= drop['packet_index']:
            actor = pending.get('actor_guid')
            if pending.get('status', 'parsed') != 'parsed':
                assets.pop(actor, None)
            elif pending.get('archetype_guid') is not None:
                assets[actor] = {key: pending.get(key) for key in
                    ('archetype_guid', 'archetype_short_name_index', 'archetype_path', 'packet_index')}
            pending = next(content, None)
        if drop['ground_state'] != 'ownerless_drop_observed':
            continue
        actor = drop['actor_guid']
        item = identities.get(actor, {})
        x, y, z = drop['state']['drop_location']
        catalog_id = item.get('item_id')
        quality = item.get('catalog_quality')
        events.append({'packet_index': drop['packet_index'], 'actor_guid': actor,
                       'catalog_id': catalog_id,
                       'network_asset': dict(assets[actor]) if actor in assets else None,
                       'persistent_instance_id': instance['state'].get('inst_id') if instance else None,
                       'instance_packet_index': instance['packet_index'] if instance else None,
                       'origin': {'state': origin['state'], 'packet_index': origin['packet_index'],
                                  'field_packets': origin.get('field_packets', {})} if origin else None,
                       'identity_source': item.get('identity_source'),
                       'identity_status': 'catalog_id_resolved' if catalog_id is not None else 'asset_catalog_mapping_missing',
                       'item': {'id': 5, 'x': x, 'y': y, 'z': z,
                                'n': item.get('catalog_name') or str(catalog_id if catalog_id is not None else actor),
                                'l': quality, 'v': item.get('catalog_value'), 'd': None},
                       'value_source': item.get('catalog_value_source'),
                       'name_source': 'catalog' if item.get('catalog_name') else
                                      'catalog_id' if catalog_id is not None else 'session_actor_id',
                       'frontend_filter_metadata_complete': quality is not None,
                       'ownership_packet_index': drop.get('ownership_packet_index')})
    actors = {event['actor_guid'] for event in events}
    identified = {event['actor_guid'] for event in events if event['catalog_id'] is not None}
    history = []
    for grid in (inventory or {}).get('events', []):
        if grid['actor_guid'] not in actors:
            continue
        state = grid['state']
        owner, parent = state.get('owner_actor'), state.get('parent_actor')
        status = ('owned_inventory' if owner not in (None, 0) else
                  'contained_inventory' if parent not in (None, 0) else
                  'ownerless_inventory' if owner == 0 and parent == 0 else 'unresolved')
        history.append({'packet_index': grid['packet_index'], 'actor_guid': grid['actor_guid'],
                        'status': status, 'owner_actor_guid': owner, 'parent_actor_guid': parent,
                        'parent_type': state.get('parent_type'), 'slot': grid.get('slot'),
                        'qualification': 'Ownerless grid alone does not prove a ground location.'})
    return {'schema_version': 3, 'events': events,
            'removals': [{'actor_guid': row['actor_guid'], 'packet_index': row['packet_index'],
                          'reason': row['ground_state']}
                         for row in drops['events'] if row['ground_state'] != 'ownerless_drop_observed'],
            'ownership_history': history,
            'lifecycle': {'inventory': (inventory or {}).get('lifecycle', []),
                          'source': source['lifecycle'], 'drop': drops.get('lifecycle', [])},
            'identity_coverage': {'observed_actors': len(actors), 'identified_actors': len(identified),
                                  'unresolved_actor_guids': sorted(actors - identified)},
            'qualification': 'Frontend item.id=5 selects ground loot; actor_guid is the separate session instance ID and catalog_id is optional. Events are historical drop positions; replay removes them on ownership changes, drop invalidation and lifecycle boundaries. A channel close means no longer observed, not proof of pickup. Value is static PAK catalog value, not a live market quote. Unknown quality/value remains null; this is not a complete protobuf sender.'}
