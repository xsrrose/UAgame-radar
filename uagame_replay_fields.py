"""Bounded schema-driven primitive RepLayout decoding for offline validation."""

import copy
import math
import struct

from uagame_character_type import packed_vector, read_movement
from uagame_exports import read_object, read_string
from uagame_udp_probe import BitError, BitReader, read_fname


def read_value(reader, spec, previous=None):
    kind = spec['kind']
    widths = {'ByteProperty': 8, 'UInt16Property': 16, 'UInt32Property': 32,
              'UInt64Property': 64}
    if kind in widths:
        return reader.bits(widths[kind])
    if kind in ('IntProperty', 'Int8Property', 'Int16Property', 'Int64Property'):
        width = {'IntProperty': 32, 'Int8Property': 8, 'Int16Property': 16, 'Int64Property': 64}[kind]
        value = reader.bits(width)
        return value - (1 << width) if value & (1 << (width - 1)) else value
    if kind == 'BoolProperty':
        return bool(reader.bit())
    if kind == 'enum':
        value = reader.bits(spec['bits'])
        if str(value) not in spec['values'] and value not in spec['values']:
            raise BitError(f'invalid enum {spec["enum"]}: {value}')
        return value
    if kind in ('FloatProperty', 'DoubleProperty'):
        width = 32 if kind == 'FloatProperty' else 64
        value = struct.unpack('<f' if width == 32 else '<d', reader.bits(width).to_bytes(width // 8, 'little'))[0]
        if not math.isfinite(value):
            raise BitError('non-finite replicated float')
        return value
    if kind == 'ObjectProperty':
        return read_object(reader, [], exporting=False)
    if kind == 'StrProperty':
        return read_string(reader)
    if kind == 'unique_net_id':
        flags = reader.bits(8)
        if flags & 2:
            return {'flags': flags, 'empty': True}
        type_hash = flags >> 3
        type_name = read_string(reader) if type_hash == 31 else None
        if flags & 1:
            length = reader.bits(8)
            value = reader.take(length * 8).hex()
        else:
            value = read_string(reader)
        return {'flags': flags, 'type_hash': type_hash, 'type_name': type_name,
                'encoded': bool(flags & 1), 'value': value}
    if kind == 'NameProperty':
        return read_fname(reader, 'lsb')
    if kind == 'gameplay_tag_index':
        first, total = spec['first_bits'], spec['total_bits']
        if not 0 <= first <= total <= 16 or total == 0:
            raise BitError('invalid gameplay tag bit configuration')
        # Native 0x4F32DA4: low segment, continuation bit, optional high segment.
        if first == 0 or first == total:
            return reader.bits(total)
        value = reader.bits(first)
        return value | (reader.bits(total - first) << first) if reader.bit() else value
    if kind in ('vector', 'vector_quantize', 'vector10', 'vector100'):
        maximum, scale = {'vector': (24, 1), 'vector_quantize': (20, 1),
                          'vector10': (24, 10), 'vector100': (30, 100)}[kind]
        return [v / scale for v in packed_vector(reader, maximum)]
    if kind == 'rotator':
        return [reader.bits(16) * 360 / 65536 if reader.bit() else 0.0 for _ in range(3)]
    if kind == 'vector2d':
        return [read_value(reader, {'kind': 'FloatProperty'}) for _ in range(2)]
    if kind == 'vector_raw':
        return [read_value(reader, {'kind': 'FloatProperty'}) for _ in range(3)]
    if kind == 'movement':
        return read_movement(reader)
    if kind == 'lean_aim_info':
        return {'lean_aim_type': reader.bits(8), 'rep_version_index': reader.bits(32)}
    if kind == 'fire_info_3p':
        # Native 0xC2EDE4, shots 0xC2F004: unlike reflected SGFireRepInfo.
        def vector():
            return [read_value(reader, {'kind': 'FloatProperty'}) for _ in range(3)]
        value = {'fire_id': read_value(reader, {'kind': 'Int64Property'}),
                 'launch_location_cm': vector(), 'shot_location_cm': vector()}
        length = reader.int32()
        if length < 0 or length > reader.remaining() // 96:
            raise BitError('invalid native bullet path count')
        value['bullet_directions'] = [vector() for _ in range(length)]
        value['ammo_class_guid'] = read_object(reader, [], exporting=False)
        value['ready_for_next_fire'] = bool(reader.bit())
        value['fire_end'] = bool(reader.bit())
        value['shooting_mode'] = reader.bits(8)
        value['fire_interval_shot_num'] = reader.bits(8)
        value['projectile_class_guid'] = read_object(reader, [], exporting=False)
        value['fire_mode'] = reader.bits(8)
        value['remaining_ammo'] = reader.bits(8)
        value['rep_id'] = reader.int32()
        return value
    if kind == 'array':
        length = reader.bits(16)
        if length > 4096:
            raise BitError('replicated array exceeds supported bound')
        fields = spec['fields']
        entries = [copy.deepcopy(previous[i]) if previous and i < len(previous) else {}
                   for i in range(length)]
        last = 0
        while True:
            handle = reader.packed_int('lsb')[0]
            if not handle:
                break
            if handle <= last or handle > length * len(fields):
                raise BitError(f'invalid array handle {handle}')
            last = handle
            index, field = divmod(handle - 1, len(fields))
            item = fields[field]
            entries[index][item['name']] = read_value(reader, item, entries[index].get(item['name']))
        return entries
    raise BitError(f'unsupported serializer {kind}')


def decode_fields(data, bit_count, fields, previous=None, *, prefix=False, rpc_tail=False):
    reader = BitReader(data, bit_count)
    if reader.bit():
        raise BitError('property checksums unsupported')
    state = copy.deepcopy(previous or {})
    changes = []
    last = 0
    while True:
        handle = reader.packed_int('lsb')[0]
        if not handle:
            if reader.remaining():
                if rpc_tail:
                    bits = reader.remaining()
                    start = reader.position
                    return {'state': state, 'changes': changes, 'rpc_tail_start_bit': start,
                            'rpc_tail_bits': bits, 'rpc_tail_hex': reader.take(bits).hex()}
                raise BitError(f'{reader.remaining()} trailing RepLayout bits')
            return {'state': state, 'changes': changes}
        if prefix and handle > len(fields) and handle > last:
            return {'state': state, 'changes': changes, 'next_rep_handle': handle,
                    'opaque_tail_bits': reader.remaining()}
        if handle <= last or handle > len(fields):
            raise BitError(f'unsupported or unordered handle {handle}, after {last}')
        last = handle
        spec = fields[handle - 1]
        start = reader.position
        try:
            value = read_value(reader, spec, state.get(spec['name']))
        except ValueError as exc:
            raise BitError(f'{spec["name"]} (handle {handle}, bit {start}): {exc}') from exc
        state[spec['name']] = value
        changes.append({'handle': handle, 'field': spec['name'], 'value': value,
                        'payload_bit': start, 'width': reader.position - start})
