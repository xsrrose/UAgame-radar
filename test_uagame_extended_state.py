import struct
import unittest

from test_uagame_actor_probe import BitWriter
from uagame_extended_state import build_report, identity_report, load_schemas
from uagame_replay_fields import decode_fields
from uagame_udp_probe import BitError


class ExtendedStateTests(unittest.TestCase):
    def test_dbno_component_binding_and_explicit_boolean(self):
        for short, checksum, handle, field in ((111799, 0x79432466, 5, 'bIsDBNO'),
                                               (115323, 0x79432466, 5, 'bIsDBNO'),
                                               (111811, 0x6F864A2C, 3, 'bIsDBNOMove')):
            with self.subTest(short=short):
                writer = BitWriter()
                writer.value(0, 1)
                writer.packed(handle)
                writer.value(1, 1)
                writer.packed(0)
                exports = [{'packet_index': 1, 'entries': [{'guid': 20, 'outer': 10,
                            'path_source': 'short_name_index', 'short_name_index': short,
                            'checksum': checksum}]}]
                rows = [{'packet_index': 2, 'actor_guid': 10, 'blocks': [{
                    'object_guid': 20, 'has_rep_layout': True,
                    'payload_hex': writer.bytes().hex(), 'payload_bits': len(writer.bits)}]}]
                report = build_report(exports, rows)
                self.assertEqual(report['errors'], [])
                self.assertTrue(report['events'][0]['state'][field])
                exports[0]['entries'][0]['outer'] = 99
                self.assertEqual(build_report(exports, rows)['events'], [])

    def test_captured_container_open(self):
        fields = load_schemas()['SGInventoryContainerInteractPerformanceComponent']
        result = decode_fields(bytes.fromhex('0c224010f0259a7b14221100201001020000'), 140, fields)
        self.assertEqual(result['state']['RotateAnimState'], 1)
        self.assertEqual(result['state']['InteractCharacter'], 2056)
        self.assertEqual(result['state']['InteractingCharacters'], [{'value': 2056}])
        with self.assertRaises(BitError):
            decode_fields(bytes.fromhex('0c224010f0259a7b14221100201001020000'), 139, fields)

    def test_dynamic_attribute_binding_and_future_export(self):
        exports = [{'packet_index': 1, 'entries': [{'guid': 99, 'path_source': 'short_name_index',
                    'short_name_index': 113013, 'checksum': 0x5850C888}]}]
        rows = [{'packet_index': 2, 'actor_guid': 10, 'blocks': [{
            'object_guid': 20, 'class_guid': 99, 'has_rep_layout': True,
            'payload_hex': '0440787d990000', 'payload_bits': 49}]}]
        report = build_report(exports, rows)
        self.assertEqual(report['errors'], [])
        self.assertEqual(report['events'][0]['state']['Health'], 100000000)
        exports[0]['packet_index'] = 3
        self.assertEqual(build_report(exports, rows)['events'], [])

    def test_captured_full_ammunition_component(self):
        from test_uagame_ammo import INITIAL, UPDATE
        fields = load_schemas()['SGWeaponContainerComponent']
        self.assertEqual(len(fields[7]['fields']), 5)
        self.assertNotIn('value.LootLimitPoolID', [f['name'] for f in fields[7]['fields']])
        first = decode_fields(bytes.fromhex(INITIAL), 406, fields)
        second = decode_fields(bytes.fromhex(UPDATE), 164, fields, first['state'])
        self.assertEqual(first['state']['ContainDataListForRep'][0]['value.StackCount'], 7)
        self.assertEqual(second['state']['ContainDataListForRep'][0]['value.StackCount'], 6)
        self.assertNotIn('opaque_tail_bits', first)
        self.assertIn('BulletSourceInfos', first['state'])

    def test_captured_seven_part_endurance(self):
        fields = load_schemas()['SGCharacterEnduranceAttributeSet']
        result = decode_fields(bytes.fromhex(
            '04000040840c0000548514000018851c0000e084240000e0842c0000048534000004850000'), 289, fields)
        self.assertEqual(sum(result['state'].values()), 445)
        self.assertEqual(len(result['state']), 7)
        self.assertNotIn('HeadEnduranceMax', result['state'])

    def test_dynamic_class_change_does_not_reuse_old_binding(self):
        exports = [{'packet_index': 1, 'entries': [{'guid': 99, 'path_source': 'short_name_index',
                    'short_name_index': 113013, 'checksum': 0x5850C888}]}]
        block = {'object_guid': 20, 'class_guid': 99, 'has_rep_layout': True,
                 'payload_hex': '0440787d990000', 'payload_bits': 49}
        rows = [{'packet_index': 2, 'actor_guid': 10, 'blocks': [block]},
                {'packet_index': 3, 'actor_guid': 10, 'blocks': [{**block, 'class_guid': 100}]},
                {'packet_index': 4, 'actor_guid': 10, 'blocks': [{**block, 'class_guid': None}]}]
        self.assertEqual(len(build_report(exports, rows)['events']), 1)

    def test_nested_array_sparse_update_is_atomic(self):
        fields = [{'name': 'items', 'kind': 'array', 'fields': [
            {'name': 'value', 'kind': 'UInt32Property'}]}]
        previous = {'items': [{'value': 9}, {'value': 10}]}
        w = BitWriter()
        w.value(0, 1)
        w.packed(1)
        w.value(2, 16)
        w.packed(2)
        w.value(12, 32)
        w.packed(0)
        w.packed(0)
        result = decode_fields(w.bytes(), len(w.bits), fields, previous)
        self.assertEqual(result['state']['items'], [{'value': 9}, {'value': 12}])
        with self.assertRaises(BitError):
            decode_fields(w.bytes(), len(w.bits) - 1, fields, previous)
        self.assertEqual(previous['items'][1]['value'], 10)

    def test_identity_requires_reciprocal_refs_gid_and_membership(self):
        def event(schema, actor, state):
            return {'schema': schema, 'actor_guid': actor, 'state': state, 'packet_index': 1}
        events = [event('UACharacter', 10, {'PlayerState': 4, 'gid': 123, 'Owner': 2, 'Controller': 2}),
                  event('SGPlayerState', 4, {'SGCharacter': 10, 'gid': 123, 'TeamIndex': 1}),
                  event('SGCharacterTeamComponent', 4, {'Team': 30}),
                  event('UATeamInfo', 30, {'TeamIndex': 1, 'InBattleTeamMemberPlayerStates': [{'value': 4}]})]
        links = identity_report(events)['links']
        self.assertTrue(links[-1]['team_membership_verified'])
        self.assertTrue(links[-1]['is_local'])
        closed = [{'packet_index': 2, 'actor_guid': 4, 'object_guid': None,
                   'event_order': len(events), 'reason': 'close'}]
        self.assertEqual(identity_report(events, closed)['active_links'], [])
        bad = event('SGPlayerState', 4, {'SGCharacter': 10, 'gid': 124})
        self.assertEqual(identity_report(events + [bad])['active_links'], [])
        events[1]['state']['gid'] = 124
        self.assertEqual(identity_report(events)['links'], [])

    def test_nonfinite_float_rejected(self):
        w = BitWriter()
        w.value(0, 1)
        w.packed(1)
        w.value(int.from_bytes(struct.pack('<f', float('nan')), 'little'), 32)
        w.packed(0)
        with self.assertRaises(BitError):
            decode_fields(w.bytes(), len(w.bits), [{'name': 'health', 'kind': 'FloatProperty'}])
