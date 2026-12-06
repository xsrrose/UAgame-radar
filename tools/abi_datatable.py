"""Read tagged UE4 data tables from ABI v37 packages using CUE4Parse constants."""

import json
import re
import struct
from pathlib import Path

from inspect_abi_pak import Reader


def package_header(data):
    if data[:4] == bytes.fromhex('c1832a9e'):
        return data
    versions = {
        0x03000337: ('_tableC', '_sbox37', '4323076719ABACEFFE3CB3A871571240'),
        0x03000338: ('_tableC', '_sbox38', '3C1708D5BD80D8156237DD59151C28A8'),
        0x03000339: ('_tableD', '_sbox39', 'DF2EBD77DEABDC56C229D6D9A499A8AC'),
        0x0300033A: ('_tableE', '_sbox3A', 'E50D9F970B1B48F245959C350105EFC3'),
    }
    magic = struct.unpack_from('<I', data)[0]
    if magic not in versions:
        raise ValueError(f'Unsupported ABI package summary {magic:#x}')
    source = (Path(__file__).parent / 'vendor/CUE4Parse/SM4.cs').read_text(encoding='utf-8')
    def constant(name):
        text = re.search(r'\b' + name + r'\s*=\s*\[(.*?)\];', source, re.S).group(1)
        return bytes(int(x, 16) for x in re.findall(r'0x([0-9a-fA-F]+)', text))
    table_name, sbox_name, key_hex = versions[magic]
    table, sbox = constant(table_name), constant(sbox_name)
    key = bytes(table[b & 63] for b in bytes.fromhex(key_hex))
    def rol(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xffffffff
    def sub(x):
        return int.from_bytes(bytes(sbox[b] for b in x.to_bytes(4, 'big')), 'big')
    words = [x ^ y for x, y in zip(struct.unpack('>4I', key), (0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc))]
    for i in range(32):
        ck = int.from_bytes(bytes(((4 * i + j) * 7) & 255 for j in range(4)), 'big')
        x = sub(words[-3] ^ words[-2] ^ words[-1] ^ ck)
        words.append(words[-4] ^ x ^ rol(x, 13) ^ rol(x, 23))
    keys = words[4:][::-1]
    length = struct.unpack_from('<H', data, 6)[0]
    plain = bytearray(bytes.fromhex('c1832a9ef9ffffff'))
    for pos in range(8, 8 + length, 16):
        words = list(struct.unpack('>4I', data[pos:pos + 16]))
        for key in keys:
            x = sub(words[-3] ^ words[-2] ^ words[-1] ^ key)
            words.append(words[-4] ^ x ^ rol(x, 2) ^ rol(x, 10) ^ rol(x, 18) ^ rol(x, 24))
        plain.extend(struct.pack('>4I', *words[-4:][::-1]))
    return bytes(plain) + data[8 + length:]


def names_from_package(data):
    reader = Reader(package_header(data))
    reader.read(8)
    ue3, ue4, licensee = reader.number(), reader.number(), reader.number()
    versions = reader.number()
    reader.read(versions * 20)
    total_header = reader.number()
    folder = reader.string()
    flags, count, offset = reader.number('I'), reader.number(), reader.number()
    reader.read(8)
    export_count, export_offset, import_count, import_offset = (reader.number() for _ in range(4))
    reader.pos = offset
    names = []
    for _ in range(count):
        names.append(reader.string())
        reader.read(4)
    return names, dict(ue4=ue4, flags=flags, count=count, offset=offset, total_header=total_header,
                       export_count=export_count, export_offset=export_offset,
                       import_count=import_count, import_offset=import_offset)


class TaggedReader(Reader):
    def __init__(self, data, names):
        super().__init__(data)
        self.names = names

    def name(self):
        index, number = self.number(), self.number()
        if not 0 <= index < len(self.names) or number < 0:
            raise ValueError(f'Invalid FName at {self.pos - 8}: {index}/{number}')
        return self.names[index] + (f'_{number - 1}' if number else '')

    def properties(self, only=None):
        result = {}
        while True:
            name = self.name()
            if name == 'None':
                return result
            kind, size, index = self.name(), self.number(), self.number()
            extra = None
            if kind == 'StructProperty':
                extra = self.name()
                self.read(16)
            elif kind == 'BoolProperty':
                extra = bool(self.number('B'))
            elif kind in ('ByteProperty', 'EnumProperty', 'ArrayProperty', 'SetProperty'):
                extra = self.name()
            elif kind == 'MapProperty':
                extra = (self.name(), self.name())
            if self.number('B'):
                self.read(16)
            payload = TaggedReader(self.read(size), self.names)
            if only is not None and name not in only:
                continue
            if kind in ('IntProperty', 'ObjectProperty'):
                value = payload.number()
            elif kind == 'UInt32Property':
                value = payload.number('I')
            elif kind == 'UInt64Property':
                value = payload.number('Q')
            elif kind == 'FloatProperty':
                value = payload.number('f')
            elif kind == 'BoolProperty':
                value = extra
            elif kind == 'NameProperty':
                value = payload.name()
            elif kind == 'StrProperty':
                value = payload.string() if size > 4 else ''
            elif kind == 'TextProperty':
                flags, history = payload.number('I'), payload.number('b')
                if history == 0:
                    namespace, key, value = payload.string(), payload.string(), payload.string()
                else:
                    value = {'history': history, 'raw': payload.data.hex()}
            elif kind == 'StructProperty' and extra not in ('DateTime', 'Vector', 'Rotator', 'Color', 'LinearColor'):
                value = payload.properties()
            elif kind in ('SoftObjectProperty', 'SoftClassProperty'):
                value = {'asset_path': payload.name(), 'subpath': payload.string() if len(payload.data) > 12 else ''}
            else:
                value = {'type': kind, 'inner': extra, 'raw': payload.data.hex()}
            if name in result:
                raise ValueError(f'Duplicate property {name}')
            result[name] = value


def read_table(path):
    names, metadata = names_from_package(path.read_bytes())
    reader = TaggedReader(path.with_suffix('.uexp').read_bytes(), names)
    properties = reader.properties()
    guid_flag = reader.number()
    if guid_flag:
        reader.read(16)
    count = reader.number()
    if not 0 <= count < 1000000:
        raise ValueError(f'Invalid row count {count}')
    rows = {}
    for _ in range(count):
        name = reader.name()
        if name in rows:
            raise ValueError(f'Duplicate row {name}')
        rows[name] = reader.properties()
    remaining = reader.read(len(reader.data) - reader.pos)
    if remaining not in (b'', bytes.fromhex('c1832a9e')):
        raise ValueError(f'Unexpected table trailer: {remaining[:32].hex()} ({len(remaining)} bytes)')
    return {'package': metadata, 'properties': properties, 'Rows': rows}


def blueprint_identity(asset, body, stem):
    names, meta = names_from_package(asset)
    header = package_header(asset)
    imports = []
    for index in range(meta['import_count']):
        start = meta['import_offset'] + index * 28
        class_package, _, class_name, _, outer, name, number = struct.unpack_from('<7i', header, start)
        if not all(0 <= i < len(names) for i in (class_package, class_name, name)):
            raise ValueError('Invalid import names')
        imports.append({'name': names[name], 'outer': outer})
    def import_path(index):
        chain, seen = [], set()
        while index < 0:
            if index in seen or not 0 <= -index - 1 < len(imports):
                raise ValueError('Invalid import chain')
            seen.add(index)
            entry = imports[-index - 1]
            chain.append(entry['name'])
            index = entry['outer']
        return '.'.join(reversed(chain))
    exports = []
    for index in range(meta['export_count']):
        start = meta['export_offset'] + index * 104
        class_index, parent, template, outer, name, number, flags, size, offset = struct.unpack_from('<iiiiiiIqq', header, start)
        if not 0 <= name < len(names):
            raise ValueError('Invalid export name; unsupported export layout')
        exports.append({'name': names[name], 'class_index': class_index, 'super': parent,
                        'template': template, 'size': size, 'offset': offset - meta['total_header']})
    cdo = [e for e in exports if e['name'] == f'Default__{stem}_C']
    if len(cdo) != 1:
        return {'status': 'no_class_default_object'}
    e = cdo[0]
    if not 0 <= e['offset'] <= e['offset'] + e['size'] <= len(body):
        raise ValueError('CDO outside export data')
    properties = TaggedReader(body[e['offset']:e['offset'] + e['size']], names).properties(only={'ItemID'})
    item_id = properties.get('ItemID')
    if type(item_id) is not int or not 0 < item_id <= 0xffffffff:
        item_id = None
    generated = [x for x in exports if x['name'] == f'{stem}_C']
    parent = import_path(generated[0]['super']) if len(generated) == 1 and generated[0]['super'] < 0 else None
    return {'status': 'direct_item_id' if item_id is not None else 'no_direct_item_id',
            'item_id': item_id, 'cdo_offset': e['offset'],
            'cdo_size': e['size'], 'parent_class': parent}


if __name__ == '__main__':
    import sys
    path = Path(sys.argv[1])
    result = read_table(path)
    output = path.with_suffix('.json')
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({'output': str(output), 'rows': len(result['Rows']), 'sample': next(iter(result['Rows'].values()), {})}, ensure_ascii=True)[:5000])
