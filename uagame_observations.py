"""Project verified offline fields without inventing unobserved defaults."""

from collections import Counter
import json

from uagame_character_type import classify_character_type, unpack_view_info
from uagame_ownership import preceding_ownership


BODY_PARTS = ('Head', 'Chest', 'Stomach', 'LeftArm', 'RightArm', 'LeftLeg', 'RightLeg')


CONTRACT_FIELDS = {
    'player': [
        ('1..3', 'x/y/z', 'partial', 'Remote RepMovement cm verified; local autonomous movement unresolved.'),
        ('4', 'e', 'partial', 'Body yaw and packed view yaw decoded separately; consumer choice must be explicit.'),
        ('5', 'n', 'verified_observations', 'PlayerNamePrivate and AIName decoded.'),
        ('6', 'st', 'partial', 'Movement mode/crouch decoded; frontend st=2 means downed, not movement mode 2.'),
        ('7', 'h', 'partial', 'Seven-part sum available; consumer expects ratio, missing maxima prevent general normalization.'),
        ('8', 't', 'verified_observations', 'Team actor reference; TeamIndex is a separate value, do not conflate.'),
        ('9', 'd', 'unresolved', 'Requires synchronized local and target position, plus consumer distance units.'),
        ('10', 'w', 'partial', 'M870/SCAR-L catalog joins verified; equipped slot does not prove currently held weapon.'),
        ('11', 'aim', 'unresolved', 'View yaw and lean do not establish aiming.'),
        ('12', 'ae', 'unresolved', 'Consumer meaning and replicated source unverified.'),
        ('13', 'al', 'unresolved', 'Bullet ID decoded; catalog quality is not verified penetration level.'),
        ('14', 'an', 'verified_observations', 'Sparse ammunition quantities decoded; selected weapon association required.'),
        ('15', 'am', 'unresolved', 'MaxStackCount is an asset configuration field, not observed replicated capacity.'),
        ('16', 'kill', 'supported_unobserved', 'KillEnemyCount/PlayerKillNum schemas supported, no explicit capture update.'),
        ('17', 'ai', 'verified_observations', 'CachedCharacterType enum; unknown stays null.'),
        ('18', 'bs', 'supported_unobserved', 'Boss enum mapping implemented; no boss enum sample in these two captures.'),
        ('19..20', 'hl/bl', 'partial', 'Exact equipment identity joins public protection-level references for all 94 catalog armor items. equipment.json retains source/version qualification; per-actor identity may still be absent.'),
        ('21..22', 'hh/bh', 'partial', 'Raw durability decoded; consumer scale must be verified.'),
        ('23..24', 'mhh/mbh', 'partial', 'Maximum durability only when explicitly observed; no default fill.'),
        ('25', 'c', 'unresolved', 'Consumer team color value; not another Team ID.'),
        ('26', 't7', 'partial', 'T7 exact ID/name and attachment observations supported; explicit headwear activation emitted separately. Missing observations are unknown.'),
        ('27', 'tm', 'partial', 'PZ3 exact ID/name and attachment chains supported; scope activation remains unobserved. Not team membership.'),
        ('28', 'id', 'verified_observations', 'Session actor NetGUID, never catalog ID.')],
    'con': [
        ('1..3', 'x/y/z', 'partial', 'Spawn location observed; moving containers require current transform.'),
        ('4', 'n', 'unresolved', 'General container asset/name mapping missing.'),
        ('5', 'd', 'unresolved', 'Requires local trajectory and matching timestamps.'),
        ('6', 'o', 'partial', 'Explicit open/closed animation state decoded; transition remains unknown.'),
        ('7', 't', 'partial', 'Container component identity available; corpse subtype excluded.'),
        ('8', 'id', 'verified_observations', 'Session actor NetGUID.'),
        ('9', 'ci', 'partial', 'Parent/grid membership observations; not a complete contents list.'),
        ('ci.1', 'l', 'partial', 'Catalog quality only for exact identity joins.'),
        ('ci.2', 'n', 'partial', 'Catalog name only for exact identity joins.'),
        ('ci.3', 'v', 'unresolved', 'Catalog value is a reference; no confirmed current in-match value.')],
    'item': [
        ('1..3', 'x/y/z', 'partial', 'Explicit dropped transform available; general ground-state classification incomplete.'),
        ('4', 'l', 'partial', 'Catalog quality for bound IDs; actor 6242 remains unknown.'),
        ('5', 'n', 'partial', 'Catalog name for bound IDs; IDs alone are retained when unresolved.'),
        ('6', 'v', 'unresolved', 'No verified current in-match valuation.'),
        ('7', 'd', 'unresolved', 'Requires synchronized local trajectory.'),
        ('8', 'id', 'verified_observations', 'Frontend kind discriminator: 5 for ground loot. Session actor_guid and catalog_id are separate fields in ground-items.json.')],
}


def health_observation(event):
    state = event['state']
    parts = {part: {'current': state.get(part + 'Endurance'),
                    'maximum': state.get(part + 'EnduranceMax')}
             for part in BODY_PARTS}
    complete = all(p['current'] is not None for p in parts.values())
    maximum_complete = all(p['maximum'] is not None for p in parts.values())
    current = sum(p['current'] for p in parts.values()) if complete else None
    maximum = sum(p['maximum'] for p in parts.values()) if maximum_complete else None
    valid_ratio = (complete and maximum_complete and maximum > 0
                   and all(0 <= p['current'] <= p['maximum'] for p in parts.values()))
    return {'actor_guid': event['actor_guid'], 'packet_index': event['packet_index'],
            'object_guid': event['object_guid'], 'parts': parts,
            'complete_baseline': complete,
            'body_part_sum': current,
            'body_part_maximum_sum': maximum,
            'body_part_ratio': current / maximum if valid_ratio else None,
            'ratio_qualification': 'Sum of explicitly observed current values divided by explicitly observed maxima; incomplete, zero or inconsistent maxima produce null.',
            'field_packets': event['field_packets']}


def unique_weapon_fires(observations, lifecycle):
    groups, active, generations = [], {}, {}
    cursor = 0
    lifecycle = sorted(lifecycle, key=lambda event: event['event_order'])
    metadata = {'packet_index', 'actor_guid', 'object_guid', 'field_packets',
                'transport', 'qualification', 'extended_event_index'}
    for event in observations:
        while cursor < len(lifecycle) and lifecycle[cursor]['event_order'] <= event['extended_event_index']:
            entry = lifecycle[cursor]
            for key in list(active):
                if key[0] == entry['actor_guid'] and (entry.get('object_guid') is None or key[1] == entry['object_guid']):
                    active.pop(key)
                    generations[key] = generations.get(key, 0) + 1
            cursor += 1
        key = (event['actor_guid'], event['object_guid'])
        identity = (event['fire_id'], event['rep_id'])
        records = active.setdefault(key, {})
        value = {name: value for name, value in event.items() if name not in metadata}
        fingerprint = json.dumps(value, sort_keys=True)
        group = records.get(identity)
        if group is None:
            group = {'actor_guid': key[0], 'object_guid': key[1],
                     'lifetime_index': generations.get(key, 0),
                     'fire_id': identity[0], 'rep_id': identity[1],
                     'first_observed_packet': event['packet_index'],
                     'last_observed_packet': event['packet_index'],
                     'observation_count': 0, 'sources': [], 'variants': [],
                     'conflicting_payloads': False}
            records[identity] = (group, set())
            groups.append(group)
        else:
            group = group[0]
        fingerprints = records[identity][1]
        if fingerprint not in fingerprints:
            fingerprints.add(fingerprint)
            group['variants'].append(value)
        group['conflicting_payloads'] = len(fingerprints) > 1
        group['last_observed_packet'] = event['packet_index']
        group['observation_count'] += 1
        group['sources'].append({'packet_index': event['packet_index'], 'transport': event['transport']})
        group['event_kind'] = ('conflicting' if group['conflicting_payloads'] else
                               'fire_end' if value['fire_end'] else 'shot')
        group['shot_remaining_ammo'] = value['remaining_ammo'] if group['event_kind'] == 'shot' else None
    return groups


def build_report(extended, inventory, binding=None):
    health, character, containers, markers, weapon_fires, weapon_selection = [], [], [], [], [], []
    catalog = {b['actor_guid']: b for b in (binding or {}).get('bindings', [])}
    aiming, posture = [], []
    for index, (event, owner) in enumerate(preceding_ownership(extended['events'], inventory)):
        schema, state = event['schema'], event['state']
        common = {k: event[k] for k in ('packet_index', 'actor_guid', 'object_guid', 'field_packets')}
        if schema == 'SGCharacterEnduranceAttributeSet':
            health.append(health_observation(event))
        elif schema == 'SGCharacterHealthAttributeSet':
            markers.append({**common, 'raw_health_attribute': state.get('Health'),
                            'zero_health_observed': state.get('Health') == 0 if 'Health' in state else None})
        elif schema in ('UACharacter', 'CAAICharacter', 'SGPlayerState'):
            view = unpack_view_info(state['PlayerViewInfo']) if 'PlayerViewInfo' in state else {}
            character.append({**common, 'schema': schema,
                'name': state.get('PlayerNamePrivate', state.get('AIName')),
                'gid': state.get('gid'), 'ai_config_id': state.get('AIID'),
                'character_type_value': state.get('CachedCharacterType'),
                **classify_character_type(state.get('CachedCharacterType')),
                'player_state_guid': state.get('PlayerState'),
                'pawn_guid': state.get('SGCharacter'),
                'kill_enemy_count': state.get('KillEnemyCount'),
                'player_kill_count': state.get('PlayerKDAInfo.PlayerKillNum'),
                'total_ammo_cost': state.get('TotalAmmoCost'), **view})
        elif schema == 'SGInventoryContainerInteractPerformanceComponent':
            observations = [(state[name], event['field_packets'][name])
                            for name in ('RotateAnimState', 'TranslateAnimState') if name in state]
            latest = max((packet for _, packet in observations), default=None)
            statuses = {value for value, packet in observations if packet == latest}
            opened = True if statuses == {2} else False if statuses == {0} else None
            containers.append({**common, 'opened': opened,
                'open_state_packet': latest,
                'rotate_state': state.get('RotateAnimState'),
                'translate_state': state.get('TranslateAnimState'),
                'rotate_progress': state.get('RotateAnimProgress'),
                'translate_progress': state.get('TranslateProgress'),
                'interact_character': state.get('InteractCharacter'),
                'is_by_search': state.get('IsBySearch')})
        elif schema == 'SGWeaponFiringComponent':
            for change in event['changes']:
                if change['field'] != 'FireRepInfos3P':
                    continue
                for entry in change['value']:
                    if 'value' in entry:
                        weapon_fires.append({**common, 'extended_event_index': index,
                            'transport': 'replicated_array', **entry['value'],
                            'qualification': 'Array snapshot may retain older entries; fire_id/rep_id are required for deduplication.'})
            for rpc in event.get('rpc_events', []):
                if rpc['fire'] is not None:
                    weapon_fires.append({**common, 'extended_event_index': index,
                        'transport': 'multicast_rpc', **rpc['fire'],
                        'qualification': 'May duplicate a replicated-array fire; end records do not describe ammunition count.'})
        elif schema == 'SGCharacterWeaponManagerComponent':
            target = state.get('ReplicatedSwitchWeaponIntent.DestWeap')
            holding = state.get('RepHoldingInventory')
            item = catalog.get(holding if holding is not None else target, {})
            weapon_selection.append({**common, 'empty_hand_actor_guid': state.get('EmptyHand'),
                'switch_target_actor_guid': target,
                'server_confirmed': state.get('ReplicatedSwitchWeaponIntent.bConfirmedByServer'),
                'prediction_key': state.get('ReplicatedSwitchWeaponIntent.PredKey'),
                'finish_timestamp': state.get('ReplicatedSwitchWeaponIntent.FinishTimeStamp'),
                'hand_state': state.get('ReplicatedHandState'),
                'hand_state_name': {0: 'PuttingDown', 1: 'Down', 2: 'TakingUp', 3: 'Up',
                    4: 'RifleToTactical', 5: 'Tactical', 6: 'TacticalToRifle', 7: 'TacticalLeftHandUp',
                    8: 'TacticalPutDown', 9: 'TacticalTakeUp', 10: 'TacticalToPistol',
                    11: 'TacticalPistolUp', 12: 'ESGHandState_MAX'}.get(state.get('ReplicatedHandState')),
                'holding_inventory_actor_guid': holding,
                'catalog_id': item.get('item_id'), 'catalog_name': item.get('catalog_name'),
                'catalog_identity_scope': 'same-capture identity join',
                'qualification': 'Server-confirmed switch target and explicitly observed hand state; missing local hand state is not filled from defaults.'})
        elif schema == 'SGWeaponZoomComponent' and any(c['field'] == 'ZoomingType' for c in event['changes']):
            zoom = state['ZoomingType']
            aiming.append({**common, 'weapon_actor_guid': event['actor_guid'],
                'owner_actor_guid': owner['state'].get('owner_actor') if owner else None,
                'ownership_packet_index': owner['packet_index'] if owner else None,
                'zoom_type': zoom, 'zoom_type_name': {0: 'None', 1: 'WeaponZooming', 2: 'ShoulderZooming'}.get(zoom),
                'aim_down_sights': zoom == 1 if zoom in (0, 1, 2) else None,
                'shoulder_aiming': zoom == 2 if zoom in (0, 1, 2) else None,
                'qualification': 'Explicit replicated weapon zoom update; ownership is the latest preceding inventory observation within its lifetime. Missing defaults and later validity are not inferred.'})
        elif schema in ('SGCharacterDBNOComponent', 'SGCharacterMovementDBNOComponent',
                         'SGCharacterMovementProneComponent'):
            field, name = {'SGCharacterDBNOComponent': ('bIsDBNO', 'down_but_not_out'),
                           'SGCharacterMovementDBNOComponent': ('bIsDBNOMove', 'dbno_movement'),
                           'SGCharacterMovementProneComponent': ('bIsProne', 'prone')}[schema]
            if any(change['field'] == field for change in event['changes']):
                posture.append({**common, 'schema': schema, name: state[field],
                                'qualification': 'Explicit component state; movement and prone flags are not substituted for DBNO. Missing defaults remain unknown.'})
    membership = []
    for event in inventory['events']:
        state, actor = event['state'], event['actor_guid']
        item = catalog.get(actor, {})
        membership.append({'packet_index': event['packet_index'], 'actor_guid': actor,
            'owner_actor_guid': state.get('owner_actor'), 'parent_actor_guid': state.get('parent_actor'),
            'parent_type': state.get('parent_type'), 'slot': event.get('slot'),
            'catalog_id': item.get('item_id'), 'catalog_name': item.get('catalog_name'),
            'catalog_quality': item.get('catalog_quality'),
            'catalog_identity_scope': 'same-capture identity join, not chronological catalog discovery',
            'container_index': state.get('container_index'),
            'grid_row': state.get('grid_row'), 'grid_column': state.get('grid_column')})
    return {'schema_version': 1, 'health_events': health, 'health_marker_events': markers,
            'character_events': character, 'container_open_events': containers,
            'inventory_membership_events': membership,
            'weapon_fire_observations': weapon_fires,
            'weapon_fire_events': unique_weapon_fires(weapon_fires, extended.get('lifecycle', [])),
            'weapon_selection_events': weapon_selection,
            'aiming_events': aiming,
            'posture_events': posture,
            'qualification': 'Historical observations, not a live visibility list. Health sum requires seven parts and is not an alive/dead assertion. Parent references do not prove complete container contents. Null means unobserved; lifecycle invalidations are in extended-state.json.'}


def coverage_report(extended, entities, observations, binding=None, movement=None, weapon_rpc=None,
                    equipment=None, helmet_switch=None):
    observed = {}
    for event in extended['events']:
        fields = observed.setdefault(event['schema'], Counter())
        fields.update(change['field'] for change in event['changes'])
    gaps = [
        ('local_movement', 'unresolved', 'Client movement RPC serializer and field binding are not verified.'),
        ('aim', 'unresolved', 'Lean and view rotation do not establish aiming state.'),
        ('full_posture', 'partial', 'Movement mode and crouch decoded; signature-bound prone, DBNO and DBNO movement supported but no nonempty capture samples. Complete UI st mapping remains unknown.'),
        ('kill', 'supported_unobserved', 'PlayerState kill fields supported; no explicit update observed in these captures.'),
        ('magazine_capacity', 'unresolved', 'Observed count and magazine name do not establish maximum capacity.'),
        ('health_ratio', 'partial', 'Seven-part ratio emitted only with complete, positive and consistent observed maxima; maxima are not established for every actor.'),
        ('team_info_tail', 'partial', 'Handles 1..40 supported; nested structure at handle 41 remains opaque.'),
        ('container_contents', 'partial', 'Parent/grid observations available; completeness and unseen contents cannot be established.'),
        ('general_catalog_mapping', 'partial', 'Exact InstId joins, death-hit armor IDs with equipped-slot references, and conflict-free same-session archetype reuse; no global asset short-name mapping.'),
        ('player_con_item_contract', 'partial', 'Semantic validation and missing-value representation still required for full consumer contract.'),
        ('remaining_player_flags', 'unresolved', 'ae and ammunition level require sources; c is consumer color, t7/tm are thermal markers, not team membership. Wire mapping remains unverified.'),
        ('armor_protection_level', 'partial', 'All 94 protective items in the supplied catalog have exact-ID/name public reference levels, separate from quality. Explicit armor table overrides supported. Wire identity remains required per actor; public references do not establish captured-build configuration.'),
        ('thermal_equipment', 'partial', 'Exact T7/PZ3 identities and lifetime-checked attachment chains supported. Explicit enabled-headwear enum updates project to equipment thermal_state_events; tag-array-dependent states remain conditional. Missing devices or enum updates do not prove absence.'),
        ('corpse_owner_subtype', 'supported_unobserved', 'Required again: corpse component bound; nonempty dead-character-type sample absent in these captures.'),
    ]
    contract = {kind: [{'number': number, 'name': name, 'status': status, 'evidence_or_limit': detail}
                                      for number, name, status, detail in fields]
                                for kind, fields in CONTRACT_FIELDS.items()}
    if movement and movement['events'] and not movement['errors']:
        gaps = [gap for gap in gaps if gap[0] != 'local_movement']
        contract['player'][0].update(status='verified_observations', evidence_or_limit=
            'Remote RepMovement and local ServerMovePacked cm decoded. Local positions are client-reported; lifetimes and observation age must be retained.')
        for kind, name in (('player', 'd'), ('item', 'd')):
            field = next(field for field in contract[kind] if field['name'] == name)
            field.update(status='partial', evidence_or_limit=
                'distances.json computes meters using preceding local moves, with capture age when PCAP is supplied. No simulation synchronization or consumer integer conversion assumed.')
    if weapon_rpc and any(e.get('fires') or 'aiming' in e for e in weapon_rpc['events']) and not weapon_rpc['errors']:
        detail = 'Client shot-time bADS decoded in weapon-rpc.json. Continuous and remote aim still require observations; shot-time values are not carried forward.'
        gaps = [(name, 'partial', detail) if name == 'aim' else (name, status, reason)
                for name, status, reason in gaps]
        next(field for field in contract['player'] if field['name'] == 'aim').update(
            status='partial', evidence_or_limit=detail)
    if observations.get('aiming_events'):
        detail = 'Signature-bound SGWeaponZoomComponent.ZoomingType updates decoded: None, WeaponZooming, ShoulderZooming; client shot-time bADS is separate. Unsent defaults remain null.'
        gaps = [gap for gap in gaps if gap[0] != 'aim']
        next(field for field in contract['player'] if field['name'] == 'aim').update(
            status='verified_observations', evidence_or_limit=detail)
    if observations.get('weapon_selection_events'):
        next(field for field in contract['player'] if field['name'] == 'w').update(
            evidence_or_limit='Server-confirmed switch target, explicit hand state and catalog identity joins decoded; local hand state defaults remain unknown. Weapon firing provides shot-time use evidence.')
    corpses = entities.get('probable_corpse_box_family', {}).get('actors', [])
    classified_corpses = sum(c.get('box_owner_type') in ('ai_corpse', 'player_corpse') for c in corpses)
    if corpses:
        gaps = [(name, 'verified_observations' if classified_corpses == len(corpses) else 'partial',
                 f'{classified_corpses}/{len(corpses)} captured boxes classified by explicit type or '
                 'Actor.Owner linked to preceding death and character type. Player branch has synthetic tests; '
                 'these captures contain AI corpses only.') if name == 'corpse_owner_subtype'
                else (name, status, reason) for name, status, reason in gaps]
    return {'schema_version': 1, 'all_fields_complete': False,
            'contract_fields': contract,
            'excluded': [],
            'requested_scope': {
                'required': ['coordinates', 'name', 'current_health', 'held_weapon', 'remaining_ammo',
                             'ai_player_type', 'corpse_owner_subtype', 'ground_items', 'team',
                             'thermal_equipment', 'helmet_protection_level', 'body_armor_protection_level'],
                'optional': ['containers', 'character_posture', 'item_value'],
                'required_complete': False,
                'qualification': 'Full protocol gaps below are separate from the narrowed user requirements.'},
            'gaps': [{'feature': feature, 'status': status, 'reason': reason} for feature, status, reason in gaps],
            'observed_fields': {schema: dict(fields) for schema, fields in observed.items()},
            'opaque_tails': [{k: event.get(k) for k in ('packet_index', 'actor_guid', 'schema', 'next_rep_handle', 'opaque_tail_bits')}
                             for event in extended['events'] if event.get('opaque_tail_bits')],
            'counts': {'schema_errors': len(extended['errors']) + len(entities['errors']) + len((movement or {}).get('errors', [])) + len((weapon_rpc or {}).get('errors', [])) + len((helmet_switch or {}).get('errors', [])),
                       'classified_corpse_boxes': classified_corpses,
                       'observed_corpse_boxes': len(corpses),
                       'identified_armor_slots': sum(e.get('catalog_id') is not None for e in (equipment or {}).get('armor_list_events', [])),
                       'thermal_state_observations': len((equipment or {}).get('thermal_state_events', [])),
                       'armor_level_observations': sum(e.get('armor_level') is not None for e in (equipment or {}).get('events', [])),
                       'local_movement_observations': len((movement or {}).get('events', [])),
                       'complete_body_part_observations': sum(e['complete_baseline'] for e in observations['health_events']),
                       'container_open_observations': sum(e['opened'] is True for e in observations['container_open_events']),
                       'catalog_bindings': len((binding or {}).get('bindings', [])),
                       'unresolved_catalog_instances': len((binding or {}).get('unresolved_instances', []))}}
