"""Build a bounded registry from existing capture evidence, without replaying packets."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from uagame_asset_registry import build_registry, apply_registry
from uagame_runtime_ids import load_jsonl
from uagame_observations import build_report as observations_report
from uagame_observations import coverage_report
from uagame_equipment import build_report as equipment_report
from uagame_pak_mapping import DEFAULT_MAPPING, load_mapping, apply_pak_mapping
from uagame_ground_items import build_report as ground_items_report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directories', type=Path, nargs='+')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    data = []
    for directory in args.directories:
        load = lambda name: json.loads((directory / (name + '.json')).read_text(encoding='utf-8'))
        report = load('catalog-bindings')
        report['bindings'] = [r for r in report['bindings']
                              if r.get('identity_source') not in ('audited_capture_asset_fingerprint', 'validated_pak_blueprint_item_id')]
        exports, content = list(load_jsonl(directory / 'exports.jsonl')), list(load_jsonl(directory / 'content.jsonl'))
        data.append((directory, report, exports, content))
    registry = build_registry([(r, e, c) for _, r, e, c in data])
    args.output.write_text(json.dumps(registry, ensure_ascii=False, indent=2), encoding='utf-8')
    results = []
    for directory, report, exports, content in data:
        load = lambda name: json.loads((directory / (name + '.json')).read_text(encoding='utf-8'))
        catalog = json.loads(Path(report['catalog_source']).read_text(encoding='utf-8'))
        catalog = catalog if isinstance(catalog, list) else catalog.get('rows', catalog.get('items', []))
        catalog = {int(r['id']): r for r in catalog}
        resolved = apply_registry(report, exports, content, registry, catalog)
        if DEFAULT_MAPPING.exists():
            mapping, pak_catalog = load_mapping(DEFAULT_MAPPING)
            resolved = apply_pak_mapping(resolved, exports, content, mapping, pak_catalog, catalog)
        inventory, extended = load('inventory'), load('extended-state')
        outputs = {'catalog-bindings': resolved,
                   'observations': observations_report(extended, inventory, resolved),
                   'equipment': equipment_report(inventory, resolved, load('helmet-switch'), extended, catalog)}
        outputs['ground-items'] = ground_items_report(load('drops'), resolved, inventory, extended, content)
        outputs['coverage'] = coverage_report(extended, load('entities'), outputs['observations'],
            resolved, load('local-movement'), load('weapon-rpc'), outputs['equipment'], load('helmet-switch'))
        summary = load('summary')
        summary['catalog_bindings'] = len(resolved['bindings'])
        summary['asset_registry_added'] = resolved['asset_registry_added']
        summary['pak_mapping_added'] = resolved.get('pak_mapping_added', 0)
        summary['pak_mapping_status'] = resolved.get('pak_mapping_status')
        summary['unresolved'] = outputs['coverage']['gaps']
        outputs['summary'] = summary
        for name, value in outputs.items():
            (directory / (name + '.json')).write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
        results.append({'capture': directory.name, 'added': resolved['asset_registry_added'],
                        'total': len(resolved['bindings'])})
    print(json.dumps({'registry': len(registry['entries']), 'conflicts': len(registry['conflicts']),
                      'captures': results}))


if __name__ == '__main__':
    main()
