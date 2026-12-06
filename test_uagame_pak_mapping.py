import copy
import unittest

from uagame_pak_mapping import apply_pak_mapping


class PakMappingTests(unittest.TestCase):
    def setUp(self):
        self.exports = [{'packet_index': 1, 'entries': [
            {'guid': 100 + i, 'outer': 1, 'path_source': 'short_name_index',
             'path_mode': 1, 'short_name_index': 10 + i, 'checksum': i}
            for i in range(4)]}]
        self.content = [{'packet_index': 1, 'actor_guid': 20 + i,
                         'archetype_guid': 100 + i, 'open': True} for i in range(4)]
        self.report = {'bindings': [{'actor_guid': 20 + i, 'item_id': 1000 + i,
                        'identity_source': 'persistent_instance_tcp_join'} for i in range(3)],
                       'unresolved_instances': [], 'zone_events': []}
        self.mapping = {'short_name_sha256': 'test', 'assets': [
            {'short_name_index': 10 + i, 'item_id': 1000 + i, 'asset_name': 'Asset' + str(i),
             'paths': ['path' + str(i)], 'status': 'direct_item_id'} for i in range(4)]}
        self.catalog = {1000 + i: {'name': 'Name' + str(i), 'armor_level': 3,
                        'value': 100 + i, 'source': 'installed_pak_UACommonItemTable'} for i in range(4)}

    def apply(self):
        return apply_pak_mapping(self.report, self.exports, self.content,
                                 self.mapping, self.catalog, {})

    def test_adds_remote_asset_and_uses_explicit_protection(self):
        original = copy.deepcopy(self.report)
        result = self.apply()
        self.assertEqual(result['pak_mapping_added'], 1)
        item = result['bindings'][-1]
        self.assertEqual((item['actor_guid'], item['item_id'], item['armor_level']), (23, 1003, 3))
        self.assertEqual(item['armor_level_source'], 'installed_pak_UAArmorDetailConfTable')
        self.assertEqual(item['catalog_value'], 103)
        self.assertEqual(item['catalog_value_source'], 'installed_pak_UACommonItemTable')
        self.assertEqual(self.report, original)

    def test_missing_pak_value_does_not_fall_back_to_unverified_catalog(self):
        del self.catalog[1003]['value']
        result = apply_pak_mapping(self.report, self.exports, self.content, self.mapping,
                                  self.catalog, {1003: {'value': 99999}})
        self.assertIsNone(result['bindings'][-1]['catalog_value'])
        self.assertIsNone(result['bindings'][-1]['catalog_value_source'])

    def test_conflicts_and_insufficient_anchors_block_all_additions(self):
        self.report['bindings'][0]['item_id'] = 999
        self.assertEqual(self.apply()['pak_mapping_status'], 'asset_version_conflict')
        self.report['bindings'] = self.report['bindings'][1:]
        self.assertEqual(self.apply()['pak_mapping_status'], 'insufficient_direct_anchors')

    def test_lifetime_and_instance_conflicts_are_not_mapped(self):
        self.content.append({**self.content[-1], 'packet_index': 2})
        self.assertEqual(self.apply()['pak_mapping_added'], 0)
        self.content.pop()
        self.report['zone_events'] = [{'actor_guid': 23, 'state': {'inst_id': i}} for i in (1, 2)]
        self.assertEqual(self.apply()['pak_mapping_added'], 0)

    def test_name_without_item_id_is_not_guessed(self):
        self.mapping['assets'][-1]['item_id'] = None
        result = self.apply()
        self.assertEqual(result['pak_mapping_added'], 0)
        self.assertEqual(result['pak_asset_names'][-1]['asset_name'], 'Asset3')

    def test_reopened_same_asset_requires_one_persistent_identity(self):
        self.content.append({**self.content[-1], 'packet_index': 2})
        self.report['zone_events'] = [{'actor_guid': 23, 'state': {'inst_id': 100000000000}}]
        self.assertEqual(self.apply()['pak_mapping_added'], 1)
        self.content[-1]['archetype_guid'] = 101
        self.assertEqual(self.apply()['pak_mapping_added'], 0)

    def test_generator_inputs_are_retained(self):
        result = apply_pak_mapping(self.report, iter(self.exports), iter(self.content),
                                  self.mapping, self.catalog, {})
        self.assertEqual(result['pak_mapping_added'], 1)


if __name__ == '__main__':
    unittest.main()
