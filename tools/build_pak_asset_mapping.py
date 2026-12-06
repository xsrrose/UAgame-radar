"""Build a complete short-name/path index and direct blueprint ItemID bindings."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import time

from abi_datatable import blueprint_identity, read_table, names_from_package
from inspect_abi_pak import extract_raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pak_dir', type=Path)
    parser.add_argument('--output', type=Path, default=Path('evidence/pak-asset-mapping'))
    parser.add_argument('--refresh', action='store_true')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    names_path = Path('evidence/abi-pak-index/pakchunk7-WindowsNoEditor/ShortNameIndexMap.ini')
    names = {int(a): b for line in names_path.read_text(encoding='utf-8-sig').splitlines()
             if line.startswith('+Entry=') for a, b in [line[7:].split(':', 1)]}
    files = json.loads(Path('evidence/abi-pak-index/files.json').read_text(encoding='utf-8'))
    by_path = defaultdict(list)
    by_name = defaultdict(list)
    for row in files:
        by_path[row['path']].append(row)
        if row['path'].endswith('.uasset'):
            by_name[Path(row['path']).stem].append(row)
    common_path = Path('evidence/abi-item-tables/pakchunk0-WindowsNoEditor.pak/UACommonItemTable.uasset')
    armor_path = Path('evidence/abi-item-tables/pakchunk6-WindowsNoEditor.pak/UAArmorDetailConfTable.uasset')
    common = read_table(common_path)['Rows']
    armor = read_table(armor_path)['Rows']
    armor_by_id = {row['armor_id']: row for row in armor.values()}
    catalog = {}
    for row in common.values():
        item_id = row['ItemID']
        if item_id in catalog:
            raise ValueError(f'Duplicate catalog ItemID {item_id}')
        catalog[item_id] = {'id': item_id, 'name': row['Name'], 'short_name': row['ShortName'],
                            'quality': row['rarity'], 'rarity_color': row['RarityColor'],
                            'value': row['standard_price'], 'sell_price': row['sell_price'],
                            'armor_level': armor_by_id.get(item_id, {}).get('armor_level'),
                            'source': 'installed_pak_UACommonItemTable'}
    (args.output / 'catalog.json').write_text(json.dumps({'rows': list(catalog.values())}, ensure_ascii=False, indent=2), encoding='utf-8')
    (args.output / 'armor.json').write_text(json.dumps({'Rows': armor}, ensure_ascii=False, indent=2), encoding='utf-8')
    candidates = sorted({row['path']: row for name in names.values()
                         for row in by_name.get(name, [])}.values(), key=lambda r: (r['pak'], r['offset']))
    scanned = {}
    cache_path = args.output / 'blueprints.jsonl'
    cache_meta = args.output / 'cache-source.json'
    source_stamp = {'index_sha256': hashlib.sha256(Path('evidence/abi-pak-index/files.json').read_bytes()).hexdigest(),
                    'short_name_sha256': hashlib.sha256(names_path.read_bytes()).hexdigest()}
    if cache_meta.exists() and not args.refresh:
        if json.loads(cache_meta.read_text(encoding='utf-8')) != source_stamp:
            raise ValueError('Asset source changed; rebuild with --refresh')
    cache_meta.write_text(json.dumps(source_stamp, indent=2), encoding='utf-8')
    if cache_path.exists() and not args.refresh:
        for line in cache_path.read_text(encoding='utf-8').splitlines():
            row = json.loads(line)
            if type(row.get('item_id')) is not int:
                row['item_id'] = None
                if row['status'] == 'direct_item_id':
                    row['status'] = 'no_direct_item_id'
            scanned[row['path']] = row
    start = time.monotonic()
    with cache_path.open('w' if args.refresh else 'a', encoding='utf-8') as log:
        for index, row in enumerate(candidates):
            if row['path'] in scanned and scanned[row['path']]['status'] != 'parse_error':
                continue
            result = {'path': row['path'], 'pak': row['pak']}
            try:
                body_rows = by_path[row['path'][:-7] + '.uexp']
                if len(by_path[row['path']]) != 1 or len(body_rows) != 1:
                    raise ValueError('Ambiguous or missing package pair')
                asset = extract_raw(args.pak_dir / row['pak'], row)
                package_names, _ = names_from_package(asset)
                if f'Default__{Path(row["path"]).stem}_C' in package_names:
                    body = extract_raw(args.pak_dir / body_rows[0]['pak'], body_rows[0])
                    result.update(blueprint_identity(asset, body, Path(row['path']).stem))
                    result['uexp_sha256'] = hashlib.sha256(body).hexdigest()
                else:
                    result['status'] = 'no_class_default_object'
                result['uasset_sha256'] = hashlib.sha256(asset).hexdigest()
            except Exception as exc:
                result.update(status='parse_error', error=str(exc))
            scanned[row['path']] = result
            log.write(json.dumps(result, ensure_ascii=False) + '\n')
            log.flush()
            if index % 5000 == 0:
                print(json.dumps({'scanned': index + 1, 'total': len(candidates), 'seconds': round(time.monotonic() - start)}), flush=True)
    by_class = {r['path'].replace('../../../UAGame/Content/', '/Game/')[:-7] + '.' + Path(r['path']).stem + '_C': r
                for r in scanned.values() if r['path'].startswith('../../../UAGame/Content/')}
    def inherited(row, seen):
        if row.get('item_id') is not None:
            return row.get('item_id'), []
        parent = row.get('parent_class')
        if parent not in by_class or parent in seen:
            return None, []
        item_id, chain = inherited(by_class[parent], seen | {parent})
        return item_id, [parent] + chain
    for row in scanned.values():
        if row['status'] == 'no_direct_item_id':
            item_id, chain = inherited(row, set())
            if type(item_id) is int and 0 < item_id <= 0xffffffff:
                row.update(status='inherited_item_id', item_id=item_id, inheritance_chain=chain)
    assets, states = [], Counter()
    for short_index, name in names.items():
        paths = by_name.get(name, [])
        identities = [scanned[r['path']] for r in paths if r['path'] in scanned]
        item_ids = {r['item_id'] for r in identities if type(r.get('item_id')) is int and 0 < r['item_id'] <= 0xffffffff}
        item_id = next(iter(item_ids)) if len(item_ids) == 1 and all(r.get('item_id') in item_ids for r in identities) else None
        state = ('inherited_item_id' if any(r['status'] == 'inherited_item_id' for r in identities) else 'direct_item_id') if item_id else 'ambiguous_item_id' if len(item_ids) > 1 else 'asset_name_only'
        states[state] += 1
        assets.append({'short_name_index': short_index, 'asset_name': name,
                       'paths': [r['path'] for r in paths], 'status': state, 'item_id': item_id,
                       'catalog_details_available': item_id in catalog,
                       'evidence': identities})
    document = {'schema_version': 1, 'short_name_sha256': hashlib.sha256(names_path.read_bytes()).hexdigest(),
                'catalog': 'catalog.json', 'assets': assets,
                'summary': {'names': len(names), 'catalog_items': len(catalog), 'armor_rows': len(armor),
                            'blueprint_candidates': len(candidates), 'blueprint_status': dict(Counter(r['status'] for r in scanned.values())),
                            'mapping_status': dict(states)}}
    (args.output / 'assets.json').write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(document['summary']), flush=True)


if __name__ == '__main__':
    main()
