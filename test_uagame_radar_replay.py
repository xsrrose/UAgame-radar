import unittest
from pathlib import Path

from uagame_radar_replay import Replay


class RadarReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not Path('evidence/1233-replay/summary.json').exists():
            raise unittest.SkipTest('private PCAP-derived replay reports are not distributed')
        cls.replay = Replay('evidence/1233-replay')

    def local(self, packet):
        return next(a for a in self.replay.frame(packet)['players'] if a['local'])

    def test_ammo_selection_and_unknowns(self):
        initial = self.local(3662)
        self.assertNotIn('ammo', initial)
        self.assertEqual(initial['carried_weapons'][0]['ammo'], 7)
        self.assertEqual(len(initial['carried_weapons']), 1)
        selected = self.local(6356)
        self.assertEqual((selected['weapon_id'], selected['ammo']), (101060001, 7))
        self.assertTrue(selected['weapon'].startswith('M870'))
        self.assertEqual(self.local(12910)['ammo'], 6)
        self.assertNotIn('hp_ratio', selected)
        self.assertNotIn('thermal', selected)
        self.assertEqual(selected['team_index'], 1)
        self.assertNotIn('team', selected)

    def test_equipment_and_remote_catalog(self):
        local = self.local(13881)
        self.assertEqual(local['helmet']['armor_level'], 3)
        self.assertEqual(local['body_armor']['armor_level'], 3)
        self.assertEqual(local['helmet']['armor_level_source'], 'installed_pak_UAArmorDetailConfTable')
        remote = next(a for a in self.replay.frame(13881)['players'] if a['id'] == 11918)
        self.assertEqual(remote['carried_weapons'][0]['catalog_id'], 101060001)
        self.assertIsNone(remote['teammate'])
        self.assertTrue(remote['ai'])
        self.assertEqual(remote['weapon_id'], 101060001)
        self.assertIsInstance(remote['ammo'], int)

    def test_unarmored_carriers_are_not_projected_as_armor(self):
        players = self.replay.frame(13881)['players']
        expected = {494: (301010103, 'BH步兵胸挂'), 11918: (301010102, 'ALS携行弹挂')}
        for actor, (item_id, name) in expected.items():
            with self.subTest(actor=actor):
                player = next(a for a in players if a['id'] == actor)
                self.assertNotIn('helmet', player)
                self.assertNotIn('body_armor', player)
                gear = next(item for item in player['carried_equipment'] if item['catalog_id'] == item_id)
                self.assertEqual(gear['name'], name)
                self.assertEqual(gear['equipment_type'], '无甲弹挂')

    def test_team_actor_guid_is_not_exposed_as_a_team_number(self):
        frame = self.replay.frame(13881)
        actor = next(a for a in frame['players'] if a['id'] == 6694)
        self.assertEqual(actor['team_actor_guid'], 6788)
        self.assertNotIn('team_index', actor)
        self.assertNotIn('team', actor)
        self.assertIsNone(actor['teammate'])

    def test_thermal_device_and_active_state_are_separate(self):
        players = self.replay.frame(13881)['players']
        self.assertEqual(self.local(13881)['thermal_devices'], [])
        self.assertNotIn('thermal', self.local(13881))
        thermal = next((a for a in players if a['thermal_devices']), None)
        self.assertIsNone(thermal)

    def test_thermal_device_state_is_exposed_only_from_observed_events(self):
        r = Replay.__new__(Replay)
        r.start, r.end, r.origin, r.local_id = 1, 4, 0, 10
        r.times = {i: i for i in range(1, 5)}
        r.events = [
            (1, 0, 'spawn', {'actor_guid': 10, 'location': [0, 0, 0]}),
            (2, 0, 'thermal_device', {'actor_guid': 20, 'owner_actor_guid': 10,
                'catalog_id': 301120001, 'thermal_device_type': 'headwear',
                'thermal_device_name': 'T7热成像仪', 'thermal_carried_observed': True,
                'thermal_attachment': {'parent_slot': 'helmet'}}),
            (3, 0, 'thermal', {'owner_actor_guid': 10, 'owner_thermal_headwear_active': True}),
        ]
        item = r.frame(2)['players'][0]
        self.assertEqual(item['thermal_devices'][0]['catalog_id'], 301120001)
        self.assertNotIn('thermal', item)
        active = r.frame(3)['players'][0]
        self.assertIs(active['thermal'], True)
        self.assertEqual(active['thermal_devices'][0]['thermal_device_name'], 'T7热成像仪')

    def test_armor_manager_list_fills_ai_armor_not_present_in_inventory_events(self):
        r = Replay.__new__(Replay)
        r.start, r.end, r.origin, r.local_id = 1, 2, 0, 10
        r.times = {1: 1, 2: 2}
        r.events = [
            (1, 0, 'spawn', {'actor_guid': 10, 'location': [0, 0, 0]}),
            (1, 0, 'character', {'actor_guid': 10, 'is_ai': True}),
            (1, 0, 'armor_list', {'owner_actor_guid': 10, 'slot': 'helmet',
                'inventory_actor_guid': 20, 'catalog_id': 301040003,
                'catalog_name': 'PAS2型头盔', 'armor_level': 3,
                'armor_level_source': 'installed_pak_UAArmorDetailConfTable'}),
            (1, 0, 'armor_list', {'owner_actor_guid': 10, 'slot': 'body_armor',
                'inventory_actor_guid': 21, 'catalog_id': 301060008,
                'catalog_name': 'KN制式防弹衣', 'armor_level': 3,
                'armor_level_source': 'installed_pak_UAArmorDetailConfTable'}),
        ]
        player = r.frame(1)['players'][0]
        self.assertEqual(player['helmet']['catalog_name'], 'PAS2型头盔')
        self.assertEqual(player['body_armor']['armor_level'], 3)

    def test_all_visible_ai_ammunition_is_joined_in_both_captures(self):
        for directory, packet in [('1233-replay', 13881), ('anqv123-replay', 15432)]:
            replay = Replay('evidence/' + directory)
            ai = [a for a in replay.frame(packet)['players'] if a.get('ai')]
            self.assertGreater(len(ai), 20)
            for a in ai:
                with self.subTest(capture=directory, actor=a['id']):
                    self.assertIn('weapon_actor', a)
                    self.assertIsInstance(a['ammo'], int)
                    self.assertTrue(a['bullets'])
                    self.assertIsInstance(a['bullets'][0]['id'], int)
                    self.assertIsInstance(a['weapon_id'], int)
                    for slot in ('helmet', 'body_armor'):
                        armor = a.get(slot, {})
                        if armor.get('inventory_actor_guid'):
                            self.assertIsInstance(armor['catalog_id'], int)
                            self.assertIsInstance(armor['armor_level'], int)

    def test_forward_reference_is_not_invalidated_by_first_open(self):
        r = Replay.__new__(Replay)
        r.start, r.end, r.origin, r.local_id = 1, 7, 0, 10
        r.times = {i: i for i in range(1, 8)}
        r.catalog = {}
        r.events = [
            (1, -1, 'lifecycle', {'actor_guid': 10, 'reason': 'open'}),
            (1, 0, 'spawn', {'actor_guid': 10, 'location': [0, 0, 0]}),
            (2, 0, 'selection', {'actor_guid': 10, 'server_confirmed': True,
                                 'switch_target_actor_guid': 20}),
            (3, -1, 'lifecycle', {'actor_guid': 20, 'reason': 'open'}),
            (4, 0, 'ammo', {'parent_actor': 20, 'owner_actor': 10, 'total_rounds': 5}),
            (5, 0, 'shot_ammo', {'actor_guid': 20, 'owner_actor': 10, 'shot_remaining_ammo': 0}),
            (6, -1, 'lifecycle', {'actor_guid': 20, 'reason': 'close'}),
            (7, -1, 'lifecycle', {'actor_guid': 20, 'reason': 'open'}),
        ]
        self.assertEqual(r.frame(4)['players'][0]['ammo'], 5)
        self.assertEqual(r.frame(5)['players'][0]['ammo'], 0)
        self.assertNotIn('weapon_actor', r.frame(6)['players'][0])
        self.assertNotIn('weapon_actor', r.frame(7)['players'][0])

    def test_raw_armor_durability_not_converted_to_protection(self):
        ai = next(a for a in self.replay.frame(13881)['players'] if a['id'] == 310)
        self.assertEqual(ai['helmet']['raw_durability'], 280)
        self.assertEqual(ai['helmet']['armor_level'], 3)
        self.assertEqual(ai['helmet']['armor_level_source'], 'installed_pak_UAArmorDetailConfTable')

    def test_audited_asset_registry_reaches_display_fields(self):
        modern = self.replay.frame(13881)['players']
        old_helmet = next(a for a in modern if a['id'] == 6694)['helmet']
        self.assertEqual(old_helmet['catalog_id'], 301040021)
        old = Replay('evidence/anqv123-replay').frame(15432)['players']
        m870 = next(a for a in old if a.get('weapon_actor') == 6292)
        self.assertEqual(m870['weapon_id'], 101060001)
        self.assertTrue(m870['weapon'].startswith('M870'))

    def test_death_and_seek_do_not_leave_ghosts(self):
        self.assertIn(11920, [a['id'] for a in self.replay.frame(13667)['players']])
        self.assertNotIn(11920, [a['id'] for a in self.replay.frame(13668)['players']])
        self.assertEqual(self.replay.frame(13880)['corpses'], [])
        box = self.replay.frame(13881)['corpses'][0]
        self.assertEqual((box['id'], box['type'], box['owner']), (20564, 'ai_corpse', 11920))
        self.assertEqual(self.replay.frame(3662)['corpses'], [])
        self.assertEqual(len(self.replay.frame(3662)['players']), 1)

    def test_ground_catalog_projection_and_visibility_boundaries(self):
        self.assertEqual(self.replay.frame(13776)['ground_items'], [])
        item = self.replay.frame(13777)['ground_items'][0]
        self.assertEqual((item['actor_guid'], item['catalog_id']), (6242, 408050027))
        self.assertEqual((item['item']['id'], item['item']['l'], item['item']['v']), (5, 4, 13701))
        self.assertEqual(item['item']['n'], '\u7f13\u964d\u5668')
        self.assertIsInstance(item['item']['d'], int)
        item['item']['v'] = -1
        self.assertEqual(self.replay.frame(13778)['ground_items'][0]['item']['v'], 13701)
        self.assertEqual(self.replay.frame(13797)['ground_items'], [])
        self.assertEqual(len(self.replay.frame(14526)['ground_items']), 1)
        self.assertEqual(self.replay.frame(14544)['ground_items'], [])
        self.assertEqual(len(self.replay.frame(13777)['ground_items']), 1)
        self.assertEqual(self.replay.frame(13776)['ground_items'], [])

    def test_ground_pickup_removal_and_seek(self):
        r = Replay.__new__(Replay)
        r.start, r.end, r.origin, r.local_id = 1, 5, 0, 10
        r.times = {i: i for i in range(1, 6)}
        drop = {'actor_guid': 20, 'item': {'id': 5, 'x': 100, 'y': 0, 'z': 0}}
        r.events = [
            (1, 0, 'spawn', {'actor_guid': 10, 'location': [0, 0, 0]}),
            (2, 1, 'ground', drop),
            (3, 0, 'ground_remove', {'actor_guid': 20}),
            (4, 1, 'ground', drop),
            (5, -1, 'lifecycle', {'actor_guid': 20, 'reason': 'close'}),
        ]
        self.assertEqual(r.frame(2)['ground_items'][0]['item']['d'], 1)
        self.assertEqual(r.frame(3)['ground_items'], [])
        self.assertEqual(len(r.frame(4)['ground_items']), 1)
        self.assertEqual(r.frame(5)['ground_items'], [])
        self.assertEqual(len(r.frame(2)['ground_items']), 1)

    def test_synthetic_close_reopen_does_not_restore_old_fields(self):
        r = Replay.__new__(Replay)
        r.start, r.end, r.origin, r.local_id = 1, 5, 0, 10
        r.times = {i: i for i in range(1, 6)}
        r.events = [
            (1, -1, 'lifecycle', {'actor_guid': 10, 'reason': 'open'}),
            (1, 0, 'spawn', {'actor_guid': 10, 'location': [1, 2, 3]}),
            (2, 0, 'health', {'actor_guid': 10, 'body_part_sum': 100}),
            (3, -1, 'lifecycle', {'actor_guid': 10, 'reason': 'close'}),
            (4, -1, 'lifecycle', {'actor_guid': 10, 'reason': 'open'}),
            (5, 0, 'spawn', {'actor_guid': 10, 'location': [4, 5, 6]}),
        ]
        self.assertEqual(r.frame(3)['players'], [])
        self.assertEqual(r.frame(4)['players'], [])
        self.assertNotIn('hp', r.frame(5)['players'][0])


if __name__ == '__main__':
    unittest.main()
