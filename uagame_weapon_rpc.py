"""Signature-gated weapon RPC observations, with explicit parameter boundaries."""

from collections import Counter
from dataclasses import asdict
import json
import math
from pathlib import Path
import struct

from uagame_client_movement import read_rpc_fields
from uagame_exports import read_object
from uagame_udp_probe import BitReader, BitError, read_fname


def raw_vector(reader):
    values = list(struct.unpack('<fff', reader.take(96)))
    if not all(math.isfinite(value) for value in values):
        raise BitError('nonfinite fire vector')
    return values


def decode_fire_infos(data, bits):
    reader = BitReader(data, bits)
    present = bool(reader.bit())
    count = reader.bits(16) if present else 0
    fires = []
    if count > reader.remaining() // 400:
        raise BitError('fire array exceeds payload')
    for _ in range(count):
        fire_id = reader.bits(64)
        timestamp = struct.unpack('<f', reader.take(32))[0]
        if not math.isfinite(timestamp):
            raise BitError('nonfinite fire timestamp')
        fire = {'fire_id': fire_id, 'timestamp': timestamp,
                'launch_location_cm': raw_vector(reader), 'shot_location_cm': raw_vector(reader)}
        paths = reader.bits(16)
        if paths * 96 > reader.remaining():
            raise BitError('bullet path array exceeds payload')
        fire['bullet_directions'] = [raw_vector(reader) for _ in range(paths)]
        fire.update(fire_mode=reader.bits(8), attacker_location_cm=raw_vector(reader),
                    control_rotation_packed=reader.bits(32), fov=reader.bits(8),
                    fire_interval_shot_num=reader.bits(8))
        for name in ('ready_for_next_fire', 'weapon_collapsed', 'ads', 'bump_release_fire'):
            fire[name] = bool(reader.bit())
        fire['projectile_class_guid'] = read_object(reader, [], exporting=False)
        fires.append(fire)
    anti = {'parameter_present': bool(reader.bit())}
    if anti['parameter_present']:
        anti['over_length'] = bool(reader.bit())
        length = reader.bits(16)
        anti['data_hex'] = reader.take(length * 8).hex()
        anti['got_data'] = bool(reader.bit())
    if reader.remaining():
        raise BitError(f'{reader.remaining()} trailing fire RPC bits')
    return {'fires': fires, 'fire_parameter_present': present, 'anti_data': anti}


def decode_end(data, bits):
    reader = BitReader(data, bits)
    present = bool(reader.bit())
    fire_id = reader.bits(64) if present else 0
    if reader.remaining():
        raise BitError('trailing fire end bits')
    return {'fire_id': fire_id, 'parameter_present': present}


def decode_aim(data, bits):
    reader = BitReader(data, bits)
    aiming = bool(reader.bit())
    if reader.remaining():
        raise BitError('trailing shoot aiming bits')
    return {'aiming': aiming}


def decode_hits(data, bits):
    from uagame_replay_fields import read_value
    reader = BitReader(data, bits)
    present = bool(reader.bit())
    count = reader.bits(16) if present else 0
    if count > reader.remaining() // 500:
        raise BitError('hit array exceeds payload')
    hits = []
    def floating():
        return read_value(reader, {'kind': 'FloatProperty'})
    def obj():
        entries = []
        guid = read_object(reader, entries, exporting=False)
        return {'wire_guid': guid, 'guid': guid if guid != 1 else None,
                'inline_exports': [asdict(entry) for entry in entries if entry.path_source]}
    for _ in range(count):
        hit = {'timestamp': floating(), 'fire_id': reader.bits(64), 'shot_index': reader.bits(8),
               'shot_direction': raw_vector(reader), 'hit_actor_reference': obj(), 'component_reference': obj(),
               'hit_actor_location_cm': raw_vector(reader), 'hit_mesh_location_cm': raw_vector(reader),
               'hit_mesh_rotation_packed': reader.bits(32), 'fire_end_location_cm': raw_vector(reader),
               'impact_normal': raw_vector(reader), 'impulse': floating(), 'physical_material_reference': obj(),
               'hit_group': reader.bits(5), 'head_hit_subgroup': reader.bits(4),
               'bone_name': read_fname(reader, 'lsb'), 'weapon_zoom_type': reader.bits(2),
               'hit_movable_armor_reference': obj(), 'hit_flags': reader.bits(8)}
        if hit['hit_group'] > 22 or hit['head_hit_subgroup'] > 8:
            raise BitError('invalid hit group enum')
        for name in ('taker_crouched', 'taker_prone', 'taker_dbno', 'taker_leaning'):
            hit[name] = bool(reader.bit())
        hit['move_received_time_delta'] = floating()
        hits.append(hit)
    if reader.remaining():
        raise BitError(f'{reader.remaining()} trailing hit RPC bits')
    return {'hits': hits, 'parameter_present': present}


def decode_server_fields(data, bits):
    from uagame_replay_fields import read_value
    table = json.loads((Path(__file__).parent / 'evidence/weapon-firing-rpc-schema.json').read_text())
    result = []
    for field in read_rpc_fields(data, bits, table):
        if field['name'] != 'ClientSendFireInfos3PFast':
            raise BitError(f'unsupported server weapon RPC {field["name"]}')
        reader = BitReader(bytes.fromhex(field['payload_hex']), field['payload_bits'])
        present = bool(reader.bit())
        fire = read_value(reader, {'kind': 'fire_info_3p'}) if present else None
        if reader.remaining():
            raise BitError('trailing third-person fire RPC bits')
        result.append({'rpc': field, 'fire': fire, 'parameter_present': present})
    return result


def build_report(exports, client_content):
    table = json.loads((Path(__file__).parent / 'evidence/weapon-firing-rpc-schema.json').read_text())
    exports = sorted(exports, key=lambda row: row['packet_index'])
    cursor, identities = 0, {}
    events, errors, opaque = [], [], []
    counts = Counter()
    decoders = {'ServerSendFireInfos': decode_fire_infos, 'ServerSendFireEndInfo': decode_end,
                'ServerSetShootAiming': decode_aim, 'ServerSendHitInfos': decode_hits}
    for row in sorted(client_content, key=lambda row: row['packet_index']):
        while cursor < len(exports) and exports[cursor]['packet_index'] <= row['packet_index']:
            for entry in exports[cursor].get('entries', []):
                if entry.get('path_source'):
                    identities[entry['guid']] = (entry.get('outer'), entry.get('short_name_index'), entry.get('checksum'))
            cursor += 1
        if row.get('status') != 'parsed' or not row.get('actor_guid'):
            continue
        for block in row.get('blocks', []):
            if (block.get('is_actor') or block.get('has_rep_layout') or not block.get('payload_bits')
                    or identities.get(block.get('object_guid')) != (row['actor_guid'], 108310, 0xA48D9BDB)):
                continue
            source = {key: row.get(key) for key in ('packet_index', 'actor_guid', 'channel', 'channel_open_packet_index', 'sources')}
            source.update(object_guid=block['object_guid'], logical_payload_start_bit=block['payload_start_bit'])
            try:
                fields = read_rpc_fields(bytes.fromhex(block['payload_hex']), block['payload_bits'], table)
                staged, raw = [], []
                for field in fields:
                    decoder = decoders.get(field['name'])
                    base = {**source, 'rpc_name': field['name'], 'rpc_index': field['index'],
                            'rpc_payload_start_bit': field['payload_start_bit']}
                    if decoder:
                        staged.append({**base, **decoder(bytes.fromhex(field['payload_hex']), field['payload_bits'])})
                    else:
                        raw.append({**base, 'payload_bits': field['payload_bits'], 'payload_hex': field['payload_hex']})
                events.extend(staged)
                opaque.extend(raw)
                counts.update(field['name'] for field in fields)
            except ValueError as exc:
                errors.append({**source, 'error': str(exc)})
    return {'schema_version': 1, 'events': events, 'errors': errors, 'rpc_counts': dict(counts),
            'opaque_rpc_events': opaque,
            'qualification': 'SGWeaponFiringComponent checksum 0xA48D9BDB reproduced from SDK nested types, RepSkip exclusion and exact TSubclassOf trailing space. Native cache properties-before-RPC order at 0xC794A8. Fire bADS is client-reported at shot time, not continuous or remote aiming. SDK SGFireRepInfo fields exclude RepSkip; AntiData consumed but not interpreted.'}
