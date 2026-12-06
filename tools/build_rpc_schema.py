"""Build inherited NetField tables: properties first, then sorted RPCs."""

import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_remaining_schemas import sdk_classes
from uagame_usmap_probe import read_usmap


def generate(sdk, usmap, name):
    classes = sdk_classes(sdk)
    structs = read_usmap(usmap.read_bytes())['structs']
    functions = {}
    for file in sdk.glob('*_functions.cpp'):
        for cls, field, flags in re.findall(
                r'// Function \w+\.(\w+)\.(\w+)\n// \(([^\n]*)\)', file.read_text(encoding='utf-8')):
            if 'Net' in flags.split(', '):
                functions.setdefault(cls, set()).add(field)
    chain = []
    current = name
    while current:
        chain.append(current)
        current = structs[current]['super'] if current in structs else None
    fields = []
    for cls in reversed(chain):
        rpc_names = functions.get(cls, set())
        properties = classes.get(cls, {})
        # Native 0xC794A8 appends ClassReps before NetFields for each class.
        for kind, names in (('property', properties), ('rpc', sorted(rpc_names, key=str.casefold))):
            for field in names:
                fields.append({'index': len(fields), 'class': cls, 'name': field, 'kind': kind})
    return {'class': name, 'field_bound': len(fields) + 1, 'fields': fields,
            'qualification': 'Native 0xC794A8: inherited class cache, then owned ClassReps, then owned NetFields (RPCs). Property order follows SDK declaration; RPCs case-insensitive name order. Build-specific SDK; verify dispatch and payload separately.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('sdk', 'usmap', 'output'):
        parser.add_argument('--' + arg, type=Path, required=True)
    parser.add_argument('name')
    args = parser.parse_args()
    result = generate(args.sdk, args.usmap, args.name)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'class': result['class'], 'field_bound': result['field_bound']}))
