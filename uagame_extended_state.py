"""Replay signature-gated actor, container and dynamic attribute fields."""

import json
from pathlib import Path

from uagame_replay_fields import decode_fields


ACTORS = {(115604, 0xC8443508): 'SGPlayerState',
          (115607, 0xC8265DEA): 'UATeamInfo',
          (115597, 0xB72C3311): 'UACharacter',
          (113266, 0x10E31882): 'CAAICharacter'}
COMPONENTS = {(17653, 0xA4283A81): 'SGInventoryContainerInteractPerformanceComponent',
              (17660, 0x90FF4FB5): 'SGInventorySourceTypeComponent',
              (111801, 0x418C8E52): 'SGCharacterDeathComponent',
              (111802, 0x25E6379A): 'SGCharacterArmorManagerComponent',
              (108310, 0xA48D9BDB): 'SGWeaponFiringComponent',
              (108314, 0x65194613): 'SGWeaponZoomComponent',
              (111799, 0x79432466): 'SGCharacterDBNOComponent',
              (115323, 0x79432466): 'SGCharacterDBNOComponent',
              (111811, 0x6F864A2C): 'SGCharacterMovementDBNOComponent',
              (98449, 0x84317628): 'SGCharacterWeaponManagerComponent',
              (111807, 0x84317628): 'SGCharacterWeaponManagerComponent',
              (116172, 0xA4283A81): 'SGInventoryContainerInteractPerformanceComponent',
              (17655, 0x56E79F52): 'SGInventoryContainerSearchingComponent',
              (111810, 0xB5ACA90B): 'SGCharacterTeamComponent',
              (115381, 0xB5ACA90B): 'SGCharacterTeamComponent',
              (111808, 0xA97A56B3): 'SGCharacterLeanWallComponent',
              (115313, 0xA97A56B3): 'SGCharacterLeanWallComponent',
              (111792, 0xE3246999): 'SGCharacterMovementProneComponent',
              (17651, 0x4FEA5B77): 'SGInventoryCommonDataComponent',
              (111779, 0x48765633): 'SGWeaponContainerComponent',
              (115374, 0xAF2E2F0E): 'SGPlayerStateHealthComponent'}
DYNAMIC = {(113013, 0x5850C888): 'SGCharacterHealthAttributeSet',
           (114567, 0x5850C888): 'SGCharacterHealthAttributeSet',
           (112863, 0xBB1E596B): 'SGCharacterEnduranceAttributeSet'}


def load_schemas():
    root = Path(__file__).parent / 'evidence'
    schemas = json.loads((root / 'remaining-replay-schemas.json').read_text(encoding='utf-8'))
    schemas.update(json.loads((root / 'dbno-replay-schemas.json').read_text(encoding='utf-8')))
    schemas.update(json.loads((root / 'death-equipment-replay-schemas.json').read_text(encoding='utf-8')))
    schemas.update(json.loads((root / 'inventory-source-replay-schemas.json').read_text(encoding='utf-8')))
    return schemas


def build_report(exports, content, schemas=None):
    schemas = load_schemas() if schemas is None else schemas
    exports = sorted(exports, key=lambda r: r['packet_index'])
    cursor = 0
    identities, dynamic, states, provenance = {}, {}, {}, {}
    events, errors, lifecycle = [], [], []
    def invalidate(actor, packet, reason, obj=None, schema=None):
        lifecycle.append({'packet_index': packet, 'actor_guid': actor,
                          'object_guid': obj, 'schema': schema, 'reason': reason,
                          'event_order': len(events)})

    def reset_actor(actor):
        for key in list(states):
            if key[0] == actor:
                states.pop(key, None)
                provenance.pop(key, None)
        for obj in list(dynamic):
            if dynamic[obj][0] == actor:
                dynamic.pop(obj, None)
    for row in sorted(content, key=lambda r: r['packet_index']):
        while cursor < len(exports) and exports[cursor]['packet_index'] <= row['packet_index']:
            for entry in exports[cursor].get('entries', []):
                if not entry.get('path_source'):
                    continue
                obj = entry['guid']
                identity = (entry.get('outer'), entry.get('short_name_index'), entry.get('checksum'))
                if identities.get(obj) != identity:
                    for key in list(states):
                        if key[1] == obj:
                            invalidate(key[0], exports[cursor]['packet_index'], 'object_rebound', obj, key[2])
                            states.pop(key, None)
                            provenance.pop(key, None)
                identities[obj] = identity
            cursor += 1
        actor = row.get('actor_guid')
        if actor is None:
            continue
        if row.get('open') or row.get('status', 'parsed') != 'parsed':
            invalidate(actor, row['packet_index'], 'open' if row.get('open') else 'content_error')
            reset_actor(actor)
        if row.get('status', 'parsed') != 'parsed':
            continue
        for block in row.get('blocks', []):
            obj = actor if block.get('is_actor') else block.get('object_guid')
            if block.get('deleted'):
                invalidate(actor, row['packet_index'], 'object_deleted', obj)
                dynamic.pop(obj, None)
                for key in list(states):
                    if key[:2] == (actor, obj):
                        states.pop(key, None)
                        provenance.pop(key, None)
                continue
            if block.get('is_actor'):
                identity = identities.get(row.get('archetype_guid'), (None, None, None))
                schema = ACTORS.get(identity[1:])
            elif block.get('class_guid'):
                identity = identities.get(block['class_guid'], (None, None, None))
                schema = DYNAMIC.get(identity[1:])
                previous_binding = dynamic.get(obj)
                if previous_binding and previous_binding != (actor, schema):
                    invalidate(previous_binding[0], row['packet_index'], 'dynamic_class_changed', obj)
                    for old_key in list(states):
                        if old_key[1] == obj:
                            states.pop(old_key, None)
                            provenance.pop(old_key, None)
                    dynamic.pop(obj, None)
                if schema:
                    dynamic[obj] = (actor, schema)
            else:
                identity = identities.get(obj, (None, None, None))
                schema = COMPONENTS.get(identity[1:]) if identity[0] == actor else None
                if not schema and dynamic.get(obj, (None,))[0] == actor:
                    schema = dynamic[obj][1]
            if not schema or not block.get('payload_bits'):
                continue
            if not block.get('has_rep_layout') and schema != 'SGWeaponFiringComponent':
                continue
            key = (actor, obj, schema)
            source = {'packet_index': row['packet_index'], 'actor_guid': actor,
                      'object_guid': obj, 'schema': schema,
                      'logical_payload_start_bit': block.get('payload_start_bit'),
                      'sources': row.get('sources', [])}
            try:
                limit = {'UATeamInfo': 40}.get(schema)
                fields = schemas[schema][:limit] if limit else schemas[schema]
                firing = schema == 'SGWeaponFiringComponent'
                if block.get('has_rep_layout'):
                    decoded = decode_fields(bytes.fromhex(block['payload_hex']), block['payload_bits'],
                                            fields, states.get(key), prefix=limit is not None, rpc_tail=firing)
                else:
                    decoded = {'state': dict(states.get(key, {})), 'changes': [],
                               'rpc_tail_start_bit': 0, 'rpc_tail_bits': block['payload_bits'],
                               'rpc_tail_hex': block['payload_hex']}
                if firing and decoded.get('rpc_tail_bits'):
                    from uagame_weapon_rpc import decode_server_fields
                    decoded['rpc_events'] = decode_server_fields(bytes.fromhex(decoded.pop('rpc_tail_hex')),
                                                                decoded['rpc_tail_bits'])
            except ValueError as exc:
                invalidate(actor, row['packet_index'], 'decode_error', obj, schema)
                states.pop(key, None)
                provenance.pop(key, None)
                errors.append({**source, 'error': str(exc)})
                continue
            states[key] = decoded['state']
            fields = provenance.setdefault(key, {})
            fields.update({c['field']: row['packet_index'] for c in decoded['changes']})
            events.append({**source, **decoded, 'field_packets': dict(fields)})
        if row.get('close'):
            invalidate(actor, row['packet_index'], 'close')
            reset_actor(actor)
    return {'schema_version': 2, 'events': events, 'errors': errors, 'lifecycle': lifecycle,
            'qualification': 'Explicit replicated values only; absent defaults remain unknown. Health attribute raw values are not UI hit points. Schemas are gated to captured build signatures.'}


def identity_report(events, lifecycle=()):
    actors, players, teams, team_info = {}, {}, {}, {}
    links = []
    active_links = {}
    invalidations = iter(lifecycle)
    pending = next(invalidations, None)
    def clear(record):
        actor, obj = record['actor_guid'], record.get('object_guid')
        for cache in (actors, players, teams, team_info):
            cached = cache.get(actor)
            if cached and (obj is None or cached.get('object_guid') == obj):
                cache.pop(actor, None)
        for pawn, link in list(active_links.items()):
            if actor in (pawn, link['player_state_guid'], link['team_actor_guid']):
                active_links.pop(pawn)

    for index, event in enumerate(events):
        while pending is not None and pending['event_order'] <= index:
            clear(pending)
            pending = next(invalidations, None)
        actor, state = event['actor_guid'], event['state']
        schema = event['schema']
        if schema in ('UACharacter', 'CAAICharacter'):
            actors[actor] = event
        elif schema == 'SGPlayerState':
            players[actor] = event
        elif schema == 'SGCharacterTeamComponent':
            teams[actor] = event
        elif schema == 'UATeamInfo':
            team_info[actor] = event
        validated = set()
        for pawn, char_event in actors.items():
            char = char_event['state']
            ps = players.get(char.get('PlayerState'))
            if not ps or ps['state'].get('SGCharacter') != pawn:
                continue
            ps_state = ps['state']
            if char.get('gid') is None or char['gid'] != ps_state.get('gid'):
                continue
            validated.add(pawn)
            team = teams.get(ps['actor_guid']) or teams.get(pawn)
            info = team_info.get(team['state'].get('Team')) if team else None
            members = info['state'].get('InBattleTeamMemberPlayerStates', []) if info else []
            link = {'actor_guid': pawn, 'player_state_guid': ps['actor_guid'],
                    'gid': char['gid'], 'name': ps_state.get('PlayerNamePrivate'),
                    'team_index': ps_state.get('TeamIndex'),
                    'team_actor_guid': team['state'].get('Team') if team else None,
                    'team_membership_verified': bool(info and any(m.get('value') == ps['actor_guid'] for m in members)
                                                     and info['state'].get('TeamIndex') == ps_state.get('TeamIndex')),
                    'is_local': char_event['schema'] == 'UACharacter' and char.get('Owner') == char.get('Controller') and char.get('Controller') not in (None, 0),
                    'evidence_packets': {'character': char_event['packet_index'],
                                         'player_state': ps['packet_index'],
                                         'team': team['packet_index'] if team else None,
                                         'team_info': info['packet_index'] if info else None}}
            comparable = {k: v for k, v in link.items() if k != 'evidence_packets'}
            previous = active_links.get(pawn)
            if previous is None or comparable != {k: v for k, v in previous.items() if k not in ('evidence_packets', 'packet_index')}:
                active_links[pawn] = {**link, 'packet_index': event['packet_index']}
                links.append(active_links[pawn])
        active_links = {pawn: link for pawn, link in active_links.items() if pawn in validated}
    while pending is not None:
        clear(pending)
        pending = next(invalidations, None)
    return {'links': links, 'active_links': list(active_links.values()),
            'qualification': 'Historical links require reciprocal Pawn/PlayerState references and equal uint64 GID; active_links exclude invalidated observations. Local flag additionally requires captured local archetype and matching owner/controller.'}
