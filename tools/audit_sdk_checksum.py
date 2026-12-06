"""Audit nested network property types using SDK declarations and usmap."""

import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_remaining_schemas import sdk_classes
from uagame_net_checksum import cpp_type, str_crc32
from uagame_usmap_probe import read_usmap


def audit(sdk, usmap, name):
    structs = read_usmap(usmap.read_bytes())['structs']
    classes = sdk_classes(sdk)
    declarations, skipped, offsets = {}, {}, {}
    for file in sdk.glob('*_structs.hpp'):
        for match in re.finditer(r'^struct (?:(?:alignas|SDK_ALIGN)\([^)]*\) )?F(\w+)[^\n]*\n\{(.*?)^};',
                                 file.read_text(encoding='utf-8'), re.M | re.S):
            fields, omit = {}, set()
            for line in match[2].splitlines():
                declaration = line.split(';')[0].strip()
                field = re.search(r'(\w+)\s*(?::\s*\d+)?$', declaration)
                if field and ';' in line and re.search(r'// 0x[0-9A-Fa-f]+\(', line):
                    fields[field[1]] = declaration[:field.start()].strip()
                    offset = re.search(r'// 0x([0-9A-Fa-f]+)', line)
                    if offset:
                        offsets[(match[1], field[1])] = int(offset[1], 16)
                    if 'RepSkip' in line:
                        omit.add(field[1])
            declarations[match[1]] = fields
            skipped[match[1]] = omit

    def run(skip_fields):
        trace = []
        def prop(p, owner, value, declaration=None):
            kind = p['property_type']
            typ = kind['type']
            declaration = declaration or declarations.get(owner, classes.get(owner, {})).get(p['name'])
            cpp = re.sub(r'\b(?:class|struct)\s+', '', declaration) if declaration else cpp_type(kind)
            if cpp.startswith('TSubclassOf<'):
                cpp += ' '
            if typ in ('ArrayProperty', 'StructProperty', 'MapProperty', 'SetProperty'):
                cpp = cpp_type(kind)
            trace.append({'owner': owner, 'field': p['name'], 'cpp_type': cpp})
            for text in (p['name'].lower(), cpp.lower(), str(p.get('array_dim', 1))):
                value = str_crc32(text, value)
            if typ == 'ArrayProperty':
                inner = {'name': p['name'], 'array_dim': 1, 'property_type': kind['inner']}
                inner_cpp = declaration[declaration.index('<') + 1:declaration.rindex('>')] if declaration else None
                return prop(inner, owner, value, inner_cpp)
            if typ == 'StructProperty':
                child = kind['struct']
                value = str_crc32(child.lower(), value)
                for f in sorted(structs[child]['properties'], key=lambda p: (
                        offsets.get((child, p['name']), p['index']), p['name'].casefold())):
                    if skip_fields and f['name'] in skipped.get(child, ()):
                        continue
                    value = prop(f, child, value)
            return value
        def cls(current):
            if current not in structs or current not in classes:
                return 0
            value = cls(structs[current]['super'])
            for p in sorted(structs[current]['properties'], key=lambda p: p['index']):
                if p['name'] in classes[current]:
                    value = prop(p, current, value)
            return value
        value = cls(name)
        return {'skip_rep_skip': skip_fields, 'checksum': f'0x{value:08X}', 'trace': trace}
    return {'class': name, 'candidates': [run(False), run(True)]}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('sdk', 'usmap', 'output'):
        parser.add_argument('--' + arg, type=Path, required=True)
    parser.add_argument('name')
    args = parser.parse_args()
    result = audit(args.sdk, args.usmap, args.name)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print([(r['skip_rep_skip'], r['checksum']) for r in result['candidates']])
