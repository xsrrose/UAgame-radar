import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from uagame_armor_table import load_table, apply_table


class ArmorTableTests(unittest.TestCase):
    def load(self, rows):
        with TemporaryDirectory() as root:
            path = Path(root) / 'armor.json'
            path.write_text(json.dumps(rows), encoding='utf8')
            return load_table(path)

    def test_native_row_columns_and_exact_id_join(self):
        table = self.load({'Rows': {'example': {'armor_id': 123, 'armor_level': 3}}})
        binding = {'bindings': [{'item_id': 123, 'armor_level': None}, {'item_id': 124, 'armor_level': None}]}
        result = apply_table(binding, table)
        self.assertEqual(result['bindings'][0]['armor_level'], 3)
        self.assertIsNone(result['bindings'][1]['armor_level'])
        self.assertIsNone(binding['bindings'][0]['armor_level'])
        self.assertEqual(len(result['bindings'][0]['armor_level_evidence']['sha256']), 64)

    def test_rejects_quality_only_invalid_values_and_conflicts(self):
        for rows in ([{'armor_id': 123, 'quality': 3}],
                     [{'armor_id': 123, 'armor_level': True}],
                     [{'armor_id': 123, 'armor_level': 7}],
                     [{'armor_id': 123, 'armor_level': 3}, {'armor_id': 123, 'armor_level': 4}]):
            with self.assertRaises(ValueError):
                self.load(rows)
        table = self.load([{'armor_id': 123, 'armor_level': 3}])
        with self.assertRaises(ValueError):
            apply_table({'bindings': [{'item_id': 123, 'armor_level': 4}]}, table)
