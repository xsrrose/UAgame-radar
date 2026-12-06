import hashlib
from pathlib import Path
import unittest

from uagame_armor_reference import armor_metadata, reference
from uagame_equipment import equipment_metadata
from uagame_armor_table import apply_table
from tools.build_armor_reference import SourceHTML


class ArmorReferenceTests(unittest.TestCase):
    def test_source_tables_parse_nested_markup_and_json_without_fuzzy_matching(self):
        parser = SourceHTML()
        parser.feed('<table><tr><td><img src="x"></td><td><p>Exact Name</p></td><td>3</td></tr></table>'
                    '<script id="arData" type="application/json">{"armor":[]}</script>')
        self.assertEqual(parser.rows, [['', 'ExactName', '3']])
        self.assertEqual(parser.scripts['arData'], '{"armor":[]}')

    def test_all_94_rows_have_exact_identity_and_traceable_source(self):
        data, rows = reference()
        self.assertEqual(len(rows), 94)
        self.assertEqual(sorted(data['counts'].values()), [12, 13, 30, 39])
        for source in data['sources'].values():
            raw = (Path(__file__).parent / source['snapshot']).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), source['sha256'])
        for item_id, row in rows.items():
            with self.subTest(item_id=item_id):
                result = equipment_metadata(item_id, {'english': row['english'], 'quality': 99})
                self.assertEqual(result['armor_level'], row['armor_level'])
                self.assertEqual(result['armor_level_source'], 'public_equipment_reference')
                self.assertEqual(armor_metadata(item_id, {'english': 'wrong'}), {})
        for item_id, expected in ((301040009, 3), (301060008, 3), (301050011, 6),
                                  (301060030, 1), (301060031, 2), (301010211, 6)):
            self.assertEqual(rows[item_id]['armor_level'], expected)

    def test_explicit_catalog_or_native_table_takes_priority(self):
        self.assertEqual(equipment_metadata(301040009, {'english': 'f70helmet', 'armor_level': 4})['armor_level'], 4)
        binding = {'bindings': [{'item_id': 301040009, **armor_metadata(301040009, {'english': 'f70helmet'})}]}
        table = {'levels': {301040009: 4}, 'source': 'test', 'sha256': 'test',
                 'schema': 'UAArmorDetailConfTable', 'qualification': 'test'}
        self.assertEqual(apply_table(binding, table)['bindings'][0]['armor_level'], 4)
        self.assertEqual(binding['bindings'][0]['armor_level'], 3)
