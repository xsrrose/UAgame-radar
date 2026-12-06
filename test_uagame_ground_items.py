import unittest

from uagame_ground_items import build_report
from uagame_extended_state import load_schemas
from uagame_replay_fields import decode_fields


class GroundItemTests(unittest.TestCase):
    def test_actual_source_payload_is_loot_point_not_item_id(self):
        fields = load_schemas()['SGInventorySourceTypeComponent']
        state = decode_fields(bytes.fromhex('1082c2441c8803da070000040200000000'),
                              134, fields)['state']
        self.assertEqual(state['FromLootPointID'], 8040)
        self.assertEqual(state['FromLootPoint'], 269321)
        self.assertEqual(state['SpawnSourceType'], 1)
        self.assertNotIn('ItemId', state)
        delta = decode_fields(bytes.fromhex('0c0200'), 19, fields, state)['state']
        self.assertEqual(delta['SourceType'], 1)
        self.assertEqual(delta['FromLootPointID'], 8040)
        with self.assertRaises(ValueError):
            decode_fields(bytes.fromhex('0c0200'), 18, fields)

    def test_historical_source_instance_and_inventory_chain(self):
        drop = {'actor_guid': 10, 'packet_index': 4, 'ground_state': 'ownerless_drop_observed',
                'state': {'drop_location': [1, 2, 3]}}
        source = {'packet_index': 3, 'actor_guid': 10, 'object_guid': 11,
                  'schema': 'SGInventorySourceTypeComponent',
                  'state': {'FromLootPointID': 8040, 'SourceType': 1},
                  'field_packets': {'FromLootPointID': 3, 'SourceType': 3}}
        binding = {'bindings': [], 'zone_events': [{'actor_guid': 10, 'packet_index': 3,
            'component_object_guid': 12, 'state': {'inst_id': 12345678901234567}}]}
        inventory = {'events': [
            {'actor_guid': 10, 'packet_index': 1, 'state': {'parent_actor': 20}},
            {'actor_guid': 10, 'packet_index': 2, 'state': {'owner_actor': 30, 'parent_actor': 40}},
            {'actor_guid': 10, 'packet_index': 4, 'state': {'owner_actor': 0, 'parent_actor': 0}}]}
        result = build_report({'events': [drop]}, binding, inventory, {'events': [source]})
        event = result['events'][0]
        self.assertEqual(event['persistent_instance_id'], 12345678901234567)
        self.assertEqual(event['origin']['state']['FromLootPointID'], 8040)
        self.assertIsNone(event['catalog_id'])
        self.assertEqual([e['status'] for e in result['ownership_history']],
                         ['contained_inventory', 'owned_inventory', 'ownerless_inventory'])
        self.assertEqual(result['identity_coverage']['unresolved_actor_guids'], [10])

    def test_future_and_invalidated_metadata_are_not_used(self):
        drop = {'actor_guid': 10, 'packet_index': 4, 'ground_state': 'ownerless_drop_observed',
                'state': {'drop_location': [1, 2, 3]}}
        source = {'actor_guid': 10, 'packet_index': 5, 'object_guid': 11,
                  'schema': 'SGInventorySourceTypeComponent', 'state': {'FromLootPointID': 8040}}
        self.assertIsNone(build_report({'events': [drop]}, extended={'events': [source]})
                          ['events'][0]['origin'])
        source['packet_index'] = 3
        extended = {'events': [source], 'lifecycle': [{'actor_guid': 10, 'packet_index': 4,
            'object_guid': 11, 'event_order': 1, 'reason': 'object_deleted'}]}
        binding = {'zone_events': [{'actor_guid': 10, 'packet_index': 3,
            'component_object_guid': 12, 'state': {'inst_id': 123}}],
            'zone_lifecycle': [{'actor_guid': 10, 'packet_index': 4, 'event_order': 1}]}
        event = build_report({'events': [drop]}, binding, extended=extended)['events'][0]
        self.assertIsNone(event['origin'])
        self.assertIsNone(event['persistent_instance_id'])

    def test_instance_id_does_not_replace_frontend_kind(self):
        drop = {'actor_guid': 6242, 'packet_index': 13777,
                'ground_state': 'ownerless_drop_observed',
                'state': {'drop_location': [1, 2, 3]}, 'ownership_packet_index': 13777}
        event = build_report({'events': [drop]})['events'][0]
        self.assertEqual(event['item']['id'], 5)
        self.assertEqual(event['actor_guid'], 6242)
        self.assertEqual(event['item']['n'], '6242')
        self.assertIsNone(event['catalog_id'])
        self.assertIsNone(event['item']['l'])
        self.assertFalse(event['frontend_filter_metadata_complete'])
        drop['ground_state'] = 'unresolved'
        self.assertEqual(build_report({'events': [drop]})['events'], [])

    def test_known_catalog_identity_and_conflicts(self):
        drop = {'actor_guid': 10, 'packet_index': 1, 'ground_state': 'ownerless_drop_observed',
                'state': {'drop_location': [1, 2, 3]}}
        item = {'actor_guid': 10, 'inst_id': 100, 'item_id': 123, 'catalog_name': 'known', 'catalog_quality': 4,
                'catalog_value': 13701, 'catalog_value_source': 'installed_pak_UACommonItemTable'}
        report = build_report({'events': [drop]}, {'bindings': [item]})['events'][0]
        self.assertEqual(report['item']['n'], 'known')
        self.assertEqual(report['item']['l'], 4)
        self.assertEqual(report['catalog_id'], 123)
        self.assertEqual(report['item']['v'], 13701)
        self.assertEqual(report['value_source'], 'installed_pak_UACommonItemTable')
        report = build_report({'events': [drop]}, {'bindings': [item, {**item, 'inst_id': 101}]})['events'][0]
        self.assertIsNone(report['catalog_id'])
        self.assertIsNone(report['item']['v'])

    def test_non_ground_deltas_are_retained_as_removals(self):
        row = {'actor_guid': 10, 'packet_index': 2, 'ground_state': 'unresolved', 'state': {}}
        report = build_report({'events': [row], 'lifecycle': [{'actor_guid': 10,
                              'packet_index': 3, 'reason': 'close'}]})
        self.assertEqual(report['events'], [])
        self.assertEqual(report['removals'], [{'actor_guid': 10, 'packet_index': 2,
                                             'reason': 'unresolved'}])
        self.assertEqual(report['lifecycle']['drop'][0]['reason'], 'close')
