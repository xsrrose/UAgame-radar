"""Audit candidate reflected replication schemas against captured exports."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from uagame_net_checksum import property_checksum
from uagame_runtime_ids import load_jsonl
from uagame_usmap_probe import read_usmap


def sdk_classes(sdk):
    result = {}
    for path in sdk.glob('*_classes.hpp'):
        text = path.read_text(encoding='utf-8')
        for match in re.finditer(r'^class (?:(?:alignas|SDK_ALIGN)\([^)]*\) )?([AU]\w+)[^\n]*\n\{(.*?)^};', text, re.M | re.S):
            fields = {}
            for line in match[2].splitlines():
                if not re.search(r'\bNet,', line):
                    continue
                declaration = line.split(';')[0].strip()
                field = re.search(r'(\w+)\s*(?::\s*\d+)?$', declaration)
                if field:
                    fields[field[1]] = declaration[:field.start()].strip().removeprefix('class ').removeprefix('struct ')
            result[match[1][1:]] = fields
    return result


def audit(sdk, usmap, roots):
    structs = read_usmap(usmap.read_bytes())['structs']
    classes = sdk_classes(sdk)
    cache = {}
    def checksum(name):
        if name in cache:
            return cache[name]
        if name not in structs or name not in classes:
            return 0
        value = checksum(structs[name]['super'])
        for prop in sorted(structs[name]['properties'], key=lambda p: p['index']):
            if prop['name'] not in classes[name]:
                continue
            kind = prop['property_type']['type']
            cpp = classes[name][prop['name']]
            overrides = {kind: cpp} if kind not in ('StructProperty', 'ArrayProperty', 'MapProperty', 'SetProperty') else {}
            if kind == 'ArrayProperty' and prop['property_type']['inner']['type'] == 'ObjectProperty':
                inner = re.search(r'<\s*(?:class )?(.+?)\s*>', cpp)
                overrides['ObjectProperty'] = inner[1]
            value = property_checksum(prop, structs, value, type_overrides=overrides)
        cache[name] = value
        return value
    wanted = [name for name in classes if re.search(r'^SG.*(HealthAttributeSet|TeamComponent|SearchingComponent|InteractPerformanceComponent|CharacterStateComponent|TakeCoverComponent|PlayerState|Character|WeaponStateComponent|WeaponManagerComponent|WeaponAttachComponent|ContainerBaseComponent|MovementProneComponent|LeanWallComponent|EnduranceComponent|PlayerStateHealthComponent|3PRelevancyComponent)$', name)]
    capture_data = {}
    for root in roots:
        signatures = {e['guid']: e for r in load_jsonl(root / 'exports.jsonl')
                      for e in r.get('entries', []) if e.get('path_source')}
        capture_data[root] = (signatures, list(load_jsonl(root / 'content.jsonl')))
    candidates = []
    for name in wanted:
        try:
            value = checksum(name)
        except (KeyError, TypeError) as exc:
            candidates.append({'class': name, 'error': str(exc)})
            continue
        captures = {}
        for root in roots:
            signatures, content = capture_data[root]
            matched = {g: e for g, e in signatures.items() if e.get('checksum') == value}
            counts = Counter()
            for row in content:
                for block in row.get('blocks', []):
                    guid = row.get('archetype_guid') if block.get('is_actor') else block.get('object_guid')
                    if guid in matched:
                        counts['blocks'] += 1
                        counts['nonempty'] += bool(block.get('payload_bits'))
                        counts['rep_layout'] += bool(block.get('payload_bits') and block.get('has_rep_layout'))
            captures[root.name] = {'signatures': sorted({(e.get('short_name_index'), e.get('path')) for e in matched.values()}, key=str), **counts}
        candidates.append({'class': name, 'checksum': f'0x{value:08X}', 'fields': classes[name], 'captures': captures})
    return candidates


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--usmap', type=Path, required=True)
    parser.add_argument('--roots', type=Path, nargs='+', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = audit(args.sdk, args.usmap, args.roots)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    for row in report:
        print(json.dumps({k: v for k, v in row.items() if k != 'fields'}, ensure_ascii=False))
