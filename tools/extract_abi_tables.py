"""Extract selected item configuration assets without changing source archives."""

import argparse
import hashlib
import json
from pathlib import Path

from inspect_abi_pak import extract_raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pak_dir', type=Path)
    parser.add_argument('--index', type=Path, default=Path('evidence/abi-pak-index/files.json'))
    parser.add_argument('--output', type=Path, default=Path('evidence/abi-item-tables'))
    args = parser.parse_args()
    names = {'UACommonItemTable', 'UAWeaponDetailTable', 'UAArmorDetailConfTable',
             'UADataPathTable', 'UADataPathHDTable', 'UADataPathHDCompositeTable',
             'UAContainerTable', 'UAItemFactoryConfTable', 'UABulletDetailConfTable'}
    names.update({'UALootResourceConfTable', 'UAResourceListConfTable', 'BP_Weapon_M870_Uam'})
    rows = json.loads(args.index.read_text(encoding='utf-8'))
    result = []
    for row in rows:
        if Path(row['path']).stem not in names:
            continue
        data = extract_raw(args.pak_dir / row['pak'], row)
        dest = args.output / row['pak'] / Path(row['path']).name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        result.append({'path': row['path'], 'pak': row['pak'], 'output': str(dest),
                       'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                       'prefix': data[:32].hex()})
    (args.output / 'manifest.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
