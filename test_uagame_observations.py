import unittest

from uagame_observations import BODY_PARTS, build_report, health_observation, coverage_report, unique_weapon_fires


class ObservationTests(unittest.TestCase):
    def test_holding_identity_does_not_use_switch_target_catalog(self):
        event = {'schema': 'SGCharacterWeaponManagerComponent', 'actor_guid': 1,
                 'object_guid': 2, 'packet_index': 3, 'field_packets': {},
                 'state': {'RepHoldingInventory': 10, 'ReplicatedSwitchWeaponIntent.DestWeap': 11}}
        binding = {'bindings': [{'actor_guid': 10, 'item_id': 100, 'catalog_name': 'held'},
                                {'actor_guid': 11, 'item_id': 200, 'catalog_name': 'target'}]}
        row = build_report({'events': [event]}, {'events': []}, binding)['weapon_selection_events'][0]
        self.assertEqual(row['catalog_id'], 100)
        self.assertEqual(row['catalog_name'], 'held')

    def test_posture_flags_remain_distinct_and_missing_is_not_false(self):
        def event(schema, field, value):
            return {'schema': schema, 'actor_guid': 1, 'object_guid': 2,
                    'packet_index': 3, 'field_packets': {}, 'state': {field: value},
                    'changes': [{'field': field, 'value': value}]}
        events = [event('SGCharacterDBNOComponent', 'bIsDBNO', True),
                  event('SGCharacterMovementDBNOComponent', 'bIsDBNOMove', False),
                  event('SGCharacterMovementProneComponent', 'bIsProne', True),
                  event('SGCharacterDBNOComponent', 'bHasDBNOGrenade', False)]
        rows = build_report({'events': events}, {'events': []})['posture_events']
        self.assertEqual(len(rows), 3)
        self.assertTrue(rows[0]['down_but_not_out'])
        self.assertNotIn('down_but_not_out', rows[1])
        self.assertFalse(rows[1]['dbno_movement'])
        self.assertTrue(rows[2]['prone'])

    def test_fire_dedup_conflicts_lifetimes_and_end_records(self):
        shot = {'actor_guid': 10, 'object_guid': 11, 'packet_index': 1,
                'extended_event_index': 0, 'transport': 'replicated_array',
                'fire_id': 2, 'rep_id': 3, 'fire_end': False, 'remaining_ammo': 6}
        duplicate = {**shot, 'transport': 'multicast_rpc'}
        end = {**shot, 'packet_index': 2, 'extended_event_index': 1,
               'fire_id': 3, 'rep_id': 4, 'fire_end': True, 'remaining_ammo': 0}
        conflict = {**shot, 'packet_index': 3, 'extended_event_index': 2, 'remaining_ammo': 5}
        reopened = {**shot, 'packet_index': 4, 'extended_event_index': 3}
        lifecycle = [{'actor_guid': 10, 'object_guid': None, 'event_order': 3}]
        groups = unique_weapon_fires([shot, duplicate, end, conflict, reopened], lifecycle)
        self.assertEqual(len(groups), 3)
        self.assertEqual(groups[0]['observation_count'], 3)
        self.assertTrue(groups[0]['conflicting_payloads'])
        self.assertIsNone(groups[0]['shot_remaining_ammo'])
        self.assertEqual(groups[1]['event_kind'], 'fire_end')
        self.assertIsNone(groups[1]['shot_remaining_ammo'])
        self.assertEqual(groups[2]['event_kind'], 'shot')
        self.assertEqual(groups[2]['shot_remaining_ammo'], 6)
        self.assertEqual(groups[2]['lifetime_index'], 1)

    def test_zoom_modes_and_preceding_ownership(self):
        events = [{'schema': 'SGWeaponZoomComponent', 'actor_guid': 10,
                   'object_guid': 11, 'packet_index': packet, 'field_packets': {},
                   'state': {'ZoomingType': mode},
                   'changes': [{'field': 'ZoomingType', 'value': mode}]}
                  for packet, mode in enumerate((0, 1, 2, 3), 1)]
        inventory = {'events': [{'actor_guid': 10, 'packet_index': 2,
                                'component_object_guid': 12,
                                'state': {'owner_actor': 20}}],
                     'lifecycle': [{'actor_guid': 10, 'packet_index': 3,
                                    'component_object_guid': 12, 'event_order': 1}]}
        result = build_report({'events': events}, inventory)['aiming_events']
        self.assertEqual([e['aim_down_sights'] for e in result], [False, True, False, None])
        self.assertEqual([e['shoulder_aiming'] for e in result], [False, False, True, None])
        self.assertEqual([e['owner_actor_guid'] for e in result], [None, 20, None, None])

    def test_weapon_rpc_errors_are_counted(self):
        result = coverage_report({'events': [], 'errors': []}, {'errors': []},
                                 {'health_events': [], 'container_open_events': []},
                                 weapon_rpc={'events': [], 'errors': [{}]})
        self.assertEqual(result['counts']['schema_errors'], 1)
        result = coverage_report({'events': [], 'errors': []}, {'errors': []},
                                 {'health_events': [], 'container_open_events': []},
                                 helmet_switch={'errors': [{}]})
        self.assertEqual(result['counts']['schema_errors'], 1)

    def test_local_movement_gap_requires_observations_without_errors(self):
        def report(movement):
            return coverage_report({'events': [], 'errors': []}, {'errors': []},
                                   {'health_events': [], 'container_open_events': []}, movement=movement)
        for movement in (None, {'events': [], 'errors': []}, {'events': [{}], 'errors': [{}]}):
            self.assertIn('local_movement', [g['feature'] for g in report(movement)['gaps']])
        result = report({'events': [{}], 'errors': []})
        self.assertNotIn('local_movement', [g['feature'] for g in result['gaps']])
        self.assertFalse(result['all_fields_complete'])

    def test_partial_health_does_not_invent_total_or_maximum(self):
        event = {'actor_guid': 1, 'object_guid': 2, 'packet_index': 3,
                 'field_packets': {}, 'state': {'HeadEndurance': 40}}
        self.assertIsNone(health_observation(event)['body_part_sum'])
        event['state'] = {part + 'Endurance': value for part, value in
                          zip(BODY_PARTS, (40, 85, 70, 60, 60, 65, 65))}
        self.assertEqual(health_observation(event)['body_part_sum'], 445)
        self.assertIsNone(health_observation(event)['body_part_maximum_sum'])
        self.assertIsNone(health_observation(event)['body_part_ratio'])
        event['state'].update({part + 'EnduranceMax': event['state'][part + 'Endurance']
                               for part in BODY_PARTS})
        self.assertEqual(health_observation(event)['body_part_ratio'], 1)
        event['state']['HeadEndurance'] = 20
        self.assertAlmostEqual(health_observation(event)['body_part_ratio'], 425 / 445)
        event['state']['HeadEnduranceMax'] = 10
        self.assertIsNone(health_observation(event)['body_part_ratio'])
        event['state'] = {key: 0 for key in event['state']}
        self.assertIsNone(health_observation(event)['body_part_ratio'])

    def test_container_transition_and_conflicting_axes_remain_unknown(self):
        event = {'schema': 'SGInventoryContainerInteractPerformanceComponent',
                 'actor_guid': 1, 'object_guid': 2, 'packet_index': 3,
                 'state': {'RotateAnimState': 2, 'TranslateAnimState': 0},
                 'field_packets': {'RotateAnimState': 3, 'TranslateAnimState': 3}}
        def opened():
            return build_report({'events': [event]}, {'events': []})['container_open_events'][0]['opened']
        self.assertIsNone(opened())
        event['field_packets']['TranslateAnimState'] = 2
        self.assertTrue(opened())
        event['state']['RotateAnimState'] = 1
        self.assertIsNone(opened())
