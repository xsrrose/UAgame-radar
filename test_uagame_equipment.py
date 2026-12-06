import unittest

from uagame_equipment import build_report, equipment_metadata


class EquipmentTests(unittest.TestCase):
    def test_quality_is_not_protection_and_explicit_level_is_validated(self):
        self.assertIsNone(equipment_metadata(301040009, {'quality': 3})['armor_level'])
        for value in (True, '3', 0, 7, 3.0):
            self.assertIsNone(equipment_metadata(1, {'armor_level': value})['armor_level'])
        self.assertEqual(equipment_metadata(1, {'ArmorLevel': 3})['armor_level'], 3)

    def test_exact_thermal_identity_excludes_materials_and_mismatches(self):
        self.assertEqual(equipment_metadata(301120001, {})['thermal_device_type'], 'headwear')
        self.assertEqual(equipment_metadata(201030208, {})['thermal_device_type'], 'scope')
        self.assertEqual(equipment_metadata(301120002, {})['thermal_device_name'], '单边热成像仪')
        self.assertEqual(equipment_metadata(201030501, {})['thermal_device_type'], 'scope')
        self.assertEqual(equipment_metadata(201030502, {})['thermal_device_type'], 'scope')
        self.assertEqual(equipment_metadata(201030503, {})['thermal_device_type'], 'scope')
        self.assertEqual(equipment_metadata(201030504, {})['thermal_device_type'], 'scope')
        self.assertIsNone(equipment_metadata(408120013, {'english': 'thermalmodule'})['thermal_device_type'])
        self.assertIsNone(equipment_metadata(701020021, {})['thermal_device_type'])

    def test_thermal_attachment_requires_preceding_lifetime_valid_parent(self):
        parent = {'actor_guid': 10, 'packet_index': 1, 'component_object_guid': 12,
                  'slot': 'helmet', 'state': {'owner_actor': 20}}
        child = {'actor_guid': 11, 'packet_index': 2, 'slot': None,
                 'state': {'owner_actor': 20, 'parent_actor': 10, 'parent_type': 1}}
        binding = {'bindings': [{'actor_guid': 11, 'inst_id': 100, 'item_id': 301120001,
                                 'thermal_device_type': 'headwear'}]}
        inventory = {'events': [parent, child]}
        result = build_report(inventory, binding)['events'][-1]
        self.assertEqual(result['thermal_attachment']['parent_actor_guid'], 10)
        self.assertIsNone(result['thermal_active'])
        inventory['lifecycle'] = [{'actor_guid': 10, 'packet_index': 2, 'event_order': 1}]
        self.assertIsNone(build_report(inventory, binding)['events'][-1]['thermal_attachment'])
        inventory.pop('lifecycle')
        parent['packet_index'] = 3
        self.assertIsNone(build_report(inventory, binding)['events'][0]['thermal_attachment'])

    def test_pak_thermal_headwear_identity_does_not_claim_power_state(self):
        inventory = {'events': [
            {'actor_guid': 10, 'packet_index': 1, 'slot': 'helmet',
             'state': {'owner_actor': 20}},
            {'actor_guid': 10, 'packet_index': 2, 'slot': 'helmet',
             'state': {'owner_actor': 0}},
        ]}
        binding = {'bindings': [{'actor_guid': 10, 'inst_id': 100, 'item_id': 301120001,
                                 'catalog_name': 'T7热成像仪'}]}
        report = build_report(inventory, binding)
        self.assertEqual(report['events'][0]['thermal_device_name'], 'T7热成像仪')
        self.assertTrue(report['events'][0]['thermal_attachment']['direct_equipped'])
        self.assertIsNone(report['events'][0]['thermal_active'])
        self.assertFalse(report['events'][1]['thermal_carried_observed'])

    def test_ambiguous_actor_identity_is_not_joined(self):
        inventory = {'events': [{'actor_guid': 10, 'packet_index': 1, 'slot': 'helmet',
                                'state': {'owner_actor': 20}}]}
        binding = {'bindings': [{'actor_guid': 10, 'inst_id': inst, 'item_id': 301040009,
                                 'armor_level': 3} for inst in (100, 101)]}
        event = build_report(inventory, binding)['events'][0]
        self.assertIsNone(event['catalog_id'])
        self.assertIsNone(event['armor_level'])

    def test_multilevel_scope_chain_parent_detach_cycle_and_foreign_owner(self):
        weapon = {'actor_guid': 10, 'packet_index': 1, 'slot': 'primary',
                  'state': {'owner_actor': 20}}
        mount = {'actor_guid': 11, 'packet_index': 2, 'slot': None,
                 'state': {'owner_actor': 20, 'parent_type': 1, 'parent_actor': 10}}
        scope = {'actor_guid': 12, 'packet_index': 3, 'slot': None,
                 'state': {'owner_actor': 20, 'parent_type': 1, 'parent_actor': 11}}
        binding = {'bindings': [{'actor_guid': 12, 'inst_id': 100, 'item_id': 201030208,
                                 'thermal_device_type': 'scope'}]}
        inventory = {'events': [weapon, mount, scope]}
        result = build_report(inventory, binding)
        path = result['events'][-1]['thermal_attachment']
        self.assertEqual([p['actor_guid'] for p in path['chain']], [11, 10])
        inventory['events'].append({**weapon, 'packet_index': 4, 'slot': 'no_owner',
                                    'state': {'owner_actor': 0}})
        self.assertIsNone(build_report(inventory, binding)['thermal_attachment_events'][-1]['thermal_attachment'])
        inventory['events'].pop()
        mount['state']['parent_actor'] = 12
        self.assertIsNone(build_report(inventory, binding)['events'][-1]['thermal_attachment'])
        mount['state'].update(parent_actor=10, owner_actor=99)
        self.assertIsNone(build_report(inventory, binding)['events'][-1]['thermal_attachment'])

    def test_switch_projection_is_packet_local_and_requires_worn_helmet(self):
        grid = {'actor_guid': 10, 'packet_index': 1, 'slot': 'helmet',
                'component_object_guid': 11, 'state': {'owner_actor': 20}}
        switch = {'actor_guid': 10, 'packet_index': 2, 'component_object_guid': 12,
                  'thermal_headwear_active': True, 'headwear_type': 1}
        inventory = {'events': [grid]}
        events = build_report(inventory, None, {'events': [switch]})['thermal_state_events']
        self.assertIs(events[0]['owner_thermal_headwear_active'], True)
        grid['slot'] = 'pocket'
        self.assertIsNone(build_report(inventory, None, {'events': [switch]})['thermal_state_events'][0]['owner_thermal_headwear_active'])
        inventory['lifecycle'] = [{'actor_guid': 10, 'packet_index': 2, 'event_order': 1}]
        event = build_report(inventory, None, {'events': [switch]})['thermal_state_events'][0]
        self.assertIsNone(event['owner_actor_guid'])
        switch['thermal_headwear_active'] = None
        switch['conditional_thermal_headwear_active'] = True
        self.assertEqual(build_report(inventory, None, {'events': [switch]})['thermal_state_events'], [])
