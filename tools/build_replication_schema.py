"""Generate reviewable RepLayout candidates from this SDK and usmap."""

import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_remaining_schemas import sdk_classes
from uagame_usmap_probe import read_usmap

NATIVE = {'Vector': 'vector', 'Vector2D': 'vector2d', 'Vector_NetQuantize': 'vector_quantize',
          'Vector_NetQuantize10': 'vector10', 'Vector_NetQuantize100': 'vector100',
          'Rotator': 'rotator', 'RepMovement': 'movement',
          'UniqueNetIdRepl': 'unique_net_id', 'SoftObjectPath': 'soft_object_path',
          'RootMotionSourceGroup': 'root_motion_source_group',
          'SGFireRepInfo3P': 'fire_info_3p',
          'ReplicationVaultInfo': 'vault_info', 'LeanAimTypeRepInfo': 'lean_aim_info'}


def generate(sdk, usmap, names):
    parsed = read_usmap(usmap.read_bytes())
    structs, enums = parsed['structs'], parsed['enums']
    classes = sdk_classes(sdk)
    skipped = {}
    for path in sdk.glob('*_structs.hpp'):
        text = path.read_text(encoding='utf-8')
        for match in re.finditer(r'^struct (?:(?:alignas|SDK_ALIGN)\([^)]*\) )?F(\w+)[^\n]*\n\{(.*?)^};', text, re.M | re.S):
            names_to_skip = set()
            for line in match[2].splitlines():
                if re.search(r'\bRepSkip\b', line):
                    field = re.search(r'(\w+)\s*(?::\s*\d+)?$', line.split(';')[0].strip())
                    if field:
                        names_to_skip.add(field[1])
            skipped[match[1]] = names_to_skip
    def fields(name, replicated):
        result = []
        parent = structs[name]['super']
        if parent and parent in structs:
            result.extend(fields(parent, replicated))
        for prop in sorted(structs[name]['properties'], key=lambda p: p['index']):
            if prop['name'] in skipped.get(name, ()):
                continue
            if replicated and prop['name'] not in classes.get(name, {}):
                continue
            result.extend(expand(prop['name'], prop['property_type']))
        return result
    def expand(name, kind):
        typ = kind['type']
        if typ == 'StructProperty':
            struct_name = kind['struct']
            if struct_name in NATIVE:
                return [{'name': name, 'kind': NATIVE[struct_name]}]
            return [{**f, 'name': name + '.' + f['name']} for f in fields(struct_name, False)]
        if typ == 'ArrayProperty':
            return [{'name': name, 'kind': 'array', 'fields': expand('value', kind['inner'])}]
        if typ == 'EnumProperty':
            values = enums[kind['enum']]
            maximum = max(values)
            width = 2 if kind['enum'] == 'ENetRole' else max(1, maximum.bit_length())
            return [{'name': name, 'kind': 'enum', 'bits': width,
                     'enum': kind['enum'], 'values': values}]
        return [{'name': name, 'kind': typ}]
    result = {name: [{'handle': i + 1, **f} for i, f in enumerate(fields(name, True))]
              for name in names}
    # This struct's captured serializer writes three IEEE floats, not packed vectors.
    for field in result.get('SGCharacterDeathComponent', []):
        if field['name'] in ('DeathInfo.DeathLocation', 'DeathInfo.Momentum'):
            field['kind'] = 'vector_raw'
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--usmap', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('names', nargs='+')
    args = parser.parse_args()
    result = generate(args.sdk, args.usmap, args.names)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    for name, fields in result.items():
        print(name, len(fields))
