import json
from pathlib import Path
import unittest

from uagame_weapon_rpc import build_report, decode_fire_infos
from uagame_weapon_rpc import decode_server_fields, decode_hits
from uagame_extended_state import load_schemas
from uagame_replay_fields import decode_fields
from uagame_udp_probe import BitError


FIRE = ('03000400000000000000fc13a6848cb6dd8ca937408d44dc8589203ddf8cf723408d04e1858910007073fd7e998d737bc728527a77f8fd7ef919657b9ddb2079896ffc7e47aac87b375a377ab1d7fc7e8720b07b19b0177a7da2fc7eb10ecb7ba95b7d79f117fe7e49505a7b6f821479f143fe7ee99b507bc14cae767499fc7e1b7bd27bbbc30c79011e2adc8ccd8a408d68477d892efed107970002200080')


class WeaponRpcTests(unittest.TestCase):
    @unittest.skipUnless((Path(__file__).parent / 'evidence/weapon-hit-fixture.json').exists(),
                         'private packet fixture is not distributed')
    def test_captured_pellet_hits_preserve_inline_object_identity(self):
        fixture = json.loads((Path(__file__).parent / 'evidence/weapon-hit-fixture.json').read_text())
        raw, bits = bytes.fromhex(fixture['payload_hex']), fixture['payload_bits']
        hits = decode_hits(raw, bits)['hits']
        self.assertEqual([hit['shot_index'] for hit in hits], [0, 1])
        self.assertTrue(all(hit['fire_id'] == 2 for hit in hits))
        self.assertEqual(hits[0]['hit_actor_reference']['wire_guid'], 1)
        self.assertIsNone(hits[0]['hit_actor_reference']['guid'])
        self.assertTrue(hits[0]['hit_actor_reference']['inline_exports'])
        self.assertEqual(hits[0]['hit_group'], 0)
        with self.assertRaises(BitError):
            decode_hits(raw, bits - 1)

    def test_mixed_properties_then_multicast_consumes_tail(self):
        raw = bytes.fromhex('1008000c06286bee000000008c54638df6660b8c2cea0e8a8c54638df6660b8c2cea0e8a0200000004c4767ef1cc5c7e26ee6e783eeb400a00000040180000004020a0acb90300000000000000000000000000000000000000000000000000000000000000003020000000800000000000601e1b1ca0acb90300000030528d35da9b2d30b2a83b2832528d35da9b2d30b2a83b280a0000001010dbf9c53373f999b8bbe1f9ac03290000000061000000609e1324a0acb903000000000000000000000000000000000000000000000000000000000000000030200000008000000000')
        fields = load_schemas()['SGWeaponFiringComponent']
        with self.assertRaises(BitError):
            decode_fields(raw, 1805, fields)
        decoded = decode_fields(raw, 1805, fields, rpc_tail=True)
        self.assertEqual(decoded['rpc_tail_bits'], 896)
        entries = decoded['state']['FireRepInfos3P']
        self.assertEqual(entries[:2], [{}, {}])
        self.assertEqual(entries[2]['value']['remaining_ammo'], 8)
        self.assertTrue(entries[3]['value']['fire_end'])
        rpcs = decode_server_fields(bytes.fromhex(decoded['rpc_tail_hex']), decoded['rpc_tail_bits'])
        self.assertEqual([r['fire']['fire_id'] for r in rpcs], [2000000003, 2000000004])
        self.assertEqual(rpcs[0]['fire'], entries[2]['value'])

    def test_captured_m870_shot_consumes_complete_message(self):
        result = decode_fire_infos(bytes.fromhex(FIRE), 1272)
        fire, = result['fires']
        self.assertEqual(fire['fire_id'], 2)
        self.assertEqual(len(fire['bullet_directions']), 8)
        self.assertFalse(fire['ads'])
        self.assertEqual(fire['fov'], 75)
        self.assertAlmostEqual(fire['attacker_location_cm'][0], -15237.2646484375)
        self.assertEqual(result['anti_data'], {'parameter_present': True, 'over_length': False,
                                             'data_hex': '', 'got_data': True})

    def test_truncated_or_trailing_fire_bits_fail(self):
        for bits in (1271, 1273):
            with self.assertRaises(BitError):
                decode_fire_infos(bytes.fromhex(FIRE) + b'\x00', bits)

    def test_native_cache_uses_properties_then_functions(self):
        table = json.loads((Path(__file__).parent / 'evidence/weapon-firing-rpc-schema.json').read_text())
        self.assertEqual(table['fields'][25]['name'], 'ServerSendFireInfos')
        self.assertEqual(table['fields'][26]['name'], 'ServerSendHitInfos')
        self.assertEqual(table['fields'][29]['name'], 'ServerSetShootAiming')

    def test_component_signature_requires_preceding_export_and_matching_outer(self):
        from test_uagame_content_probe import BitWriter
        writer = BitWriter()
        writer.value(25, 5)
        writer.packed(1272)
        writer.payload(bytes.fromhex(FIRE), 1272)
        row = {'packet_index': 10, 'actor_guid': 20, 'status': 'parsed', 'blocks': [
            {'is_actor': False, 'has_rep_layout': False, 'object_guid': 22,
             'payload_bits': len(writer.bits), 'payload_hex': writer.bytes().hex(), 'payload_start_bit': 0}]}
        export = {'packet_index': 11, 'entries': [{'guid': 22, 'outer': 20, 'path_source': 'test',
                  'short_name_index': 108310, 'checksum': 0xA48D9BDB}]}
        self.assertEqual(build_report([export], [row])['events'], [])
        export['packet_index'] = 9
        self.assertEqual(len(build_report([export], [row])['events']), 1)
        export['entries'][0]['outer'] = 30
        self.assertEqual(build_report([export], [row])['events'], [])
