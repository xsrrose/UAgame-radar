import json
from pathlib import Path
import sys
import unittest

TOOLS = Path(__file__).parent / 'tools'
sys.path.insert(0, str(TOOLS))
from abi_datatable import blueprint_identity, read_table


class ExtractedPakTests(unittest.TestCase):
    root = Path('evidence/abi-item-tables')

    @unittest.skipUnless((root / 'pakchunk5-WindowsNoEditor.pak/BP_Weapon_M870_Uam.uasset').exists(),
                         'local extracted PAK fixtures are not distributed')
    def test_blueprint_item_id_is_from_default_object(self):
        p = self.root / 'pakchunk5-WindowsNoEditor.pak/BP_Weapon_M870_Uam.uasset'
        row = blueprint_identity(p.read_bytes(), p.with_suffix('.uexp').read_bytes(), p.stem)
        self.assertEqual(row['item_id'], 101060001)
        self.assertEqual(row['status'], 'direct_item_id')
        self.assertGreater(row['cdo_size'], 0)

    @unittest.skipUnless((root / 'pakchunk6-WindowsNoEditor.pak/UAArmorDetailConfTable.uasset').exists(),
                         'local extracted PAK fixtures are not distributed')
    def test_explicit_armor_levels_not_quality(self):
        table = read_table(self.root / 'pakchunk6-WindowsNoEditor.pak/UAArmorDetailConfTable.uasset')['Rows']
        self.assertEqual(len(table), 185)
        levels = {row['armor_id']: row['armor_level'] for row in table.values()}
        self.assertEqual(levels[301040009], 3)
        self.assertEqual(levels[301060008], 3)

    def test_committed_asset_map_loads_and_preserves_all_rows(self):
        from uagame_pak_mapping import load_mapping
        document = json.loads((Path('evidence/pak-asset-mapping/assets.json')).read_text(encoding='utf-8'))
        loaded, catalog = load_mapping(Path('evidence/pak-asset-mapping/assets.json'))
        self.assertEqual(len(document['assets']), 151611)
        self.assertEqual(len(catalog), 16752)
        self.assertEqual(loaded['assets'], document['assets'])


if __name__ == '__main__':
    unittest.main()
