"""Decode signature-gated client movement RPCs and native move containers."""

import math
import struct
import json
from pathlib import Path
from collections import Counter

from uagame_character_type import packed_vector
from uagame_exports import read_object
from uagame_udp_probe import BitReader, BitError, read_fname


def read_move(reader, move_type):
    start = reader.position
    result = {'move_type': move_type, 'start_bit': start}
    # Custom extension 0x59F24F4 precedes the base 0x7B65414 serializer.
    result['extension_object_guid'] = read_object(reader, [], exporting=False) if reader.bit() else 0
    result['extension_vector_58'] = [v / 10 for v in packed_vector(reader, 24)]
    result['extension_vector_70'] = [v / 10 for v in packed_vector(reader, 24)]
    result['extension_vector_64'] = packed_vector(reader, 20)
    timestamp = struct.unpack('<f', reader.bits(32).to_bytes(4, 'little'))[0]
    if not math.isfinite(timestamp) or timestamp < 0:
        raise BitError('invalid client move timestamp')
    result['timestamp'] = timestamp
    result['acceleration_cm_s2'] = [v / 10 for v in packed_vector(reader, 24)]
    result['location_cm'] = [v / 100 for v in packed_vector(reader, 30)]
    result['control_rotation_degrees'] = [reader.bits(16) * 360 / 65536 if reader.bit() else 0.0 for _ in range(3)]
    result['compressed_flags_raw'] = reader.bits(16) if reader.bit() else 0
    if move_type == 'new':
        result['movement_base_guid'] = read_object(reader, [], exporting=False) if reader.bit() else 0
        result['movement_base_bone'] = read_fname(reader, 'lsb') if reader.bit() else None
        result['movement_mode_raw'] = reader.bits(8) if reader.bit() else 1
        result['extra_flags_raw'] = reader.bits(16) if reader.bit() else 0
    result['end_bit'] = reader.position
    return result


def decode_container(data, bits):
    reader = BitReader(data, bits)
    moves = [read_move(reader, 'new')]
    pending = bool(reader.bit())
    hybrid = bool(reader.bit()) if pending else None
    if pending:
        moves.append(read_move(reader, 'pending'))
    if reader.bit():
        moves.append(read_move(reader, 'old'))
    disable_combining = bool(reader.bit())
    if reader.remaining():
        raise BitError(f'{reader.remaining()} trailing movement container bits')
    return {'moves': moves, 'hybrid_root_motion': hybrid,
            'disable_combining': disable_combining}


def read_rpc_fields(data, bits, table):
    reader = BitReader(data, bits)
    result = []
    while reader.remaining():
        start = reader.position
        field = reader.serialize_int(table['field_bound'])
        if field >= len(table['fields']) or table['fields'][field]['kind'] != 'rpc':
            raise BitError('invalid RPC field index')
        payload_bits = reader.packed_int('lsb')[0]
        payload_start = reader.position
        payload = reader.take(payload_bits)
        result.append({**table['fields'][field], 'start_bit': start,
                       'payload_start_bit': payload_start, 'payload_bits': payload_bits,
                       'payload_hex': payload.hex()})
    return result


def decode_packed_parameter(data, bits):
    reader = BitReader(data, bits)
    if not reader.bit():
        raise BitError('packed move parameter absent')
    move_bits = reader.packed_int('lsb')[0]
    if move_bits != reader.remaining():
        raise BitError('packed move parameter length mismatch')
    start = reader.position
    decoded = decode_container(reader.take(move_bits), move_bits)
    return {**decoded, 'container_start_bit': start}


def load_rpc_table():
    return json.loads((Path(__file__).parent / 'evidence' / 'local-character-rpc-schema.json').read_text(encoding='utf-8'))


def decode_stop_location(data, bits):
    reader = BitReader(data, bits)
    present = reader.bit()
    position = list(struct.unpack('<fff', reader.take(96))) if present else [0.0, 0.0, 0.0]
    if reader.remaining() or not all(math.isfinite(value) for value in position):
        raise BitError('invalid predicted stop location payload')
    return {'predicted_stop_location_cm': position, 'parameter_present': bool(present)}


def build_report(exports, client_content, table=None):
    table = load_rpc_table() if table is None else table
    exports = sorted(exports, key=lambda r: r['packet_index'])
    cursor, signatures = 0, {}
    events, errors, other = [], [], []
    dispatch = Counter()
    for row in sorted(client_content, key=lambda r: r['packet_index']):
        while cursor < len(exports) and exports[cursor]['packet_index'] <= row['packet_index']:
            for entry in exports[cursor].get('entries', []):
                if entry.get('path_source'):
                    signatures[entry['guid']] = (entry.get('short_name_index'), entry.get('checksum'))
            cursor += 1
        if signatures.get(row.get('archetype_guid')) != (115597, 0xB72C3311):
            continue
        if row.get('status') != 'parsed' or not row.get('actor_guid'):
            continue
        for block in row.get('blocks', []):
            if not block['is_actor'] or block['has_rep_layout'] or not block['payload_bits']:
                continue
            source = {k: row.get(k) for k in ('packet_index', 'actor_guid', 'channel', 'channel_open_packet_index', 'sources')}
            source['logical_payload_start_bit'] = block['payload_start_bit']
            try:
                fields = read_rpc_fields(bytes.fromhex(block['payload_hex']), block['payload_bits'], table)
                staged, staged_other = [], []
                for field in fields:
                    if field['name'] == 'ServerMovePacked':
                        decoded = decode_packed_parameter(bytes.fromhex(field['payload_hex']), field['payload_bits'])
                        staged.append({**source, **decoded, 'rpc_index': field['index'],
                                       'rpc_payload_start_bit': field['payload_start_bit']})
                    else:
                        decoded = (decode_stop_location(bytes.fromhex(field['payload_hex']), field['payload_bits'])
                                   if field['name'] == 'ServerPredictStopLocation' else {})
                        staged_other.append({**source, 'rpc': field, **decoded})
                events.extend(staged)
                dispatch.update(field['name'] for field in fields)
                other.extend(staged_other)
            except ValueError as exc:
                errors.append({**source, 'error': str(exc)})
    return {'schema_version': 1, 'events': events, 'errors': errors,
            'rpc_counts': dict(dispatch), 'other_rpc_events': other,
            'qualification': 'Captured UACharacter signature only. Native cache construction 0xC794A8 orders properties before RPCs per class. ServerMovePacked uses inherited SDK field 39 with bound94, native packed-parameter serializer 0x7B5B360, custom move serializer 0x59F24F4, base 0x7B65414 and container 0x7B658D8. Coordinates are client-reported cm, not server-authoritative positions; extensions and flags remain raw.'}
