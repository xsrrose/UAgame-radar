import unittest

from test_uagame_actor_probe import BitWriter
import test_uagame_entity_classification as entity_helpers
from uagame_entity_classification import build_report
from uagame_extended_state import load_schemas
from uagame_replay_fields import decode_fields
from uagame_catalog_binding import propagate_archetypes, bind_hit_armor
from uagame_equipment import build_report as equipment_report


DEATH_HEX = ('0c2aa4be83093104000000385875921ac1eb9b18d54e16144178ab412226438022600c7'
             'bb010af49531105fb4306790490b7411091c7c0f80800000000124d00000000')


def block(handles, actor=False, obj=None):
    writer = BitWriter()
    writer.value(0, 1)
    for handle, value, width in handles:
        writer.packed(handle)
        if width is None:
            writer.packed(value)
        else:
            writer.value(value, width)
    writer.packed(0)
    return {'is_actor': actor, 'object_guid': obj, 'has_rep_layout': True,
            'payload_bits': len(writer.bits), 'payload_hex': writer.bytes().hex()}


class DeathEquipmentTests(unittest.TestCase):
    def test_actual_death_packet_and_truncation(self):
        fields = load_schemas()['SGCharacterDeathComponent']
        state = decode_fields(bytes.fromhex(DEATH_HEX), 535, fields)['state']
        self.assertTrue(state['DeathInfo.bIsDead'])
        self.assertEqual(state['DeathInfo.HitArmorId'], 301040015)
        self.assertAlmostEqual(state['DeathInfo.DeathLocation'][0], 21070.66796875)
        self.assertEqual(state['DeathInfo.HitArmorDurability'], 154)
        with self.assertRaises(ValueError):
            decode_fields(bytes.fromhex(DEATH_HEX), 534, fields)

    def fixture(self, character_type=3):
        export = entity_helpers.EntityClassificationTests.type_export()
        export['entries'].extend([
            {'guid': 21, 'outer': 10, 'path_source': 'short_name_index',
             'short_name_index': 111801, 'checksum': 0x418C8E52},
            {'guid': 31, 'outer': 30, 'path_source': 'short_name_index',
             'short_name_index': 116581, 'checksum': 0xFB9F3724}])
        first = entity_helpers.EntityClassificationTests.type_row(value=character_type, open=True)
        death = entity_helpers.EntityClassificationTests.type_row(packet=3, blocks=[block([(3, 1, 1)], obj=21)])
        corpse = {'packet_index': 4, 'actor_guid': 30, 'open': True,
                  'archetype_short_name_index': 116586,
                  'blocks': [block([(13, 10, None)], actor=True),
                             {'object_guid': 31, 'payload_bits': 0}]}
        return export, [first, death, corpse]

    def test_ai_pmc_and_player_scav_classification(self):
        for value, expected in ((3, 'ai_corpse'), (1, 'player_corpse'),
                                (2, 'player_corpse'), (5, 'ai_corpse')):
            export, rows = self.fixture(value)
            result = build_report([export], rows)
            self.assertEqual(result['errors'], [])
            corpse = result['probable_corpse_box_family']['actors'][0]
            self.assertEqual(corpse['box_owner_type'], expected)
            self.assertEqual(corpse['owner_link']['death_packet_index'], 3)

    def test_future_death_reopen_error_and_rebound_cannot_supply_evidence(self):
        for mode in ('future', 'reopen', 'error', 'rebound', 'alive'):
            export, rows = self.fixture()
            exports = [export]
            if mode == 'future':
                rows[1]['packet_index'] = 5
            elif mode == 'reopen':
                rows[1]['open'] = True
            elif mode == 'error':
                rows.insert(2, entity_helpers.EntityClassificationTests.type_row(packet=3, status='error'))
            elif mode == 'rebound':
                exports.append({'packet_index': 4, 'entries': [{
                    **export['entries'][1], 'outer': 99}]})
            else:
                rows[1]['blocks'] = [block([(3, 0, 1)], obj=21)]
            corpse = build_report(exports, rows)['probable_corpse_box_family']['actors'][0]
            self.assertEqual(corpse['box_owner_type'], 'unresolved_dead_character_type', mode)

    def test_conflicting_explicit_type_is_not_silently_overwritten(self):
        export, rows = self.fixture()
        rows[-1]['blocks'][1] = block([(3, 1, 4)], obj=31)
        corpse = build_report([export], rows)['probable_corpse_box_family']['actors'][0]
        self.assertEqual(corpse['type_status'], 'conflicting_explicit_and_owner_type')
        self.assertEqual(corpse['box_owner_type'], 'unresolved_dead_character_type')

    def test_archetype_reuse_conflicts_reopens_and_future_exports(self):
        exports = [{'packet_index': 1, 'entries': [
            {'guid': guid, 'outer': 100, 'path_source': 'short_name_index',
             'short_name_index': 123, 'checksum': 456} for guid in (999, 888)]}]
        content = [{'packet_index': 2, 'actor_guid': actor, 'archetype_guid': archetype,
                    'open': True} for actor, archetype in ((10, 999), (20, 999), (30, 888))]
        def report():
            return {'bindings': [{'actor_guid': 10, 'inst_id': 50, 'item_id': 101}],
                    'zone_events': [], 'unresolved_instances': []}
        result = propagate_archetypes(report(), exports, content)
        self.assertEqual([r['actor_guid'] for r in result['bindings']], [10, 20])
        self.assertEqual(result['bindings'][1]['identity_source'], 'same_session_exact_archetype')
        self.assertEqual(propagate_archetypes(report(), exports,
            content + [{**content[1], 'packet_index': 3}])['archetype_binding_count'], 0)
        conflicting = report()
        conflicting['bindings'].append({'actor_guid': 20, 'inst_id': 60, 'item_id': 102})
        self.assertEqual(propagate_archetypes(conflicting, exports, content + [
            {**content[1], 'actor_guid': 40}])['archetype_binding_count'], 0)
        self.assertEqual(propagate_archetypes(report(), [{**exports[0], 'packet_index': 5}],
                                              content)['archetype_binding_count'], 0)

    def test_hit_id_is_historical_and_requires_valid_equipped_slot(self):
        armor = {'packet_index': 1, 'actor_guid': 10, 'object_guid': 11,
                 'schema': 'SGCharacterArmorManagerComponent',
                 'state': {'ArmorList': [{'value': 20}]}, 'changes': []}
        death = {'packet_index': 2, 'actor_guid': 10, 'object_guid': 12,
                 'schema': 'SGCharacterDeathComponent',
                 'state': {'DeathInfo.HitArmorId': 301040015},
                 'changes': [{'field': 'DeathInfo.HitArmorId', 'value': 301040015}]}
        catalog = {301040015: [{'name': 'Security', 'english': 'securityhelmet',
                              'category': '\u5934\u76d4'}]}
        extended = {'events': [armor, death]}
        result = bind_hit_armor({'bindings': []}, extended, [], catalog)
        self.assertEqual(result['bindings'][0]['actor_guid'], 20)
        extended['lifecycle'] = [{'event_order': 1, 'actor_guid': 10}]
        self.assertEqual(bind_hit_armor({'bindings': []}, extended, [], catalog)['bindings'], [])
        events = equipment_report({'events': []}, None, extended=extended,
                                  catalog={301040015: catalog[301040015][0]})
        self.assertEqual(events['hit_armor_events'][0]['catalog_id'], 301040015)
        self.assertIsNone(events['armor_list_events'][0]['catalog_id'])


if __name__ == '__main__':
    unittest.main()
