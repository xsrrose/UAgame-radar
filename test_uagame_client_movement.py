import unittest

from test_uagame_content_probe import BitWriter
from uagame_actor_probe import Reassembler
from uagame_client_content import invalidate_channel
from uagame_client_movement import (
    build_report, decode_container, decode_packed_parameter, decode_stop_location, load_rpc_table, read_rpc_fields,
)
from uagame_udp_probe import BitError, BitReader


SINGLE = 'e7acc048014005aa251a026b2222f20095caf40e0c93bf5c8268e83f0400'
PENDING = 'e789c102034005aa251a02a32222f60095caf40e0c93bf5c8268e83f0410a002d5120d81059a997a804a657a0786c95f2e4134f41f00'


class ClientMovementTests(unittest.TestCase):
    def setUp(self):
        self.table = load_rpc_table()

    def decode(self, raw, bits):
        field, = read_rpc_fields(bytes.fromhex(raw), bits, self.table)
        self.assertEqual(field['name'], 'ServerMovePacked')
        return decode_packed_parameter(bytes.fromhex(field['payload_hex']), field['payload_bits'])

    def test_captured_single_matches_independent_server_spawn(self):
        result = self.decode(SINGLE, 239)
        self.assertEqual(len(result['moves']), 1)
        move = result['moves'][0]
        self.assertEqual(move['location_cm'], [-18521.1, 20692.6, 1334.9])
        self.assertAlmostEqual(move['timestamp'], .0166666992)
        self.assertEqual(move['extension_vector_64'], [9, 6, 64])

    def test_pending_sample_retains_redundancy_and_timestamps(self):
        result = self.decode(PENDING, 425)
        self.assertEqual([m['move_type'] for m in result['moves']], ['new', 'pending'])
        self.assertGreater(result['moves'][0]['timestamp'], result['moves'][1]['timestamp'])
        self.assertFalse(result['hybrid_root_motion'])

    def test_rpc_index_is_not_fixed_six_bits(self):
        writer = BitWriter()
        writer.payload(bytes.fromhex(SINGLE), 239)
        writer.value(88, 7)
        writer.packed(1)
        writer.value(1, 1)
        fields = read_rpc_fields(writer.bytes(), len(writer.bits), self.table)
        self.assertEqual([f['name'] for f in fields], ['ServerMovePacked', 'ServerPredictStopLocation'])
        self.assertEqual(fields[1]['payload_hex'], '01')

    def test_predicted_stop_is_vector_not_smoke_flag(self):
        decoded = decode_stop_location(bytes.fromhex('2ffcfd8c0ddd478d10797b8900'), 97)
        self.assertEqual(len(decoded['predicted_stop_location_cm']), 3)
        self.assertLess(decoded['predicted_stop_location_cm'][0], -10000)
        with self.assertRaises(BitError):
            decode_stop_location(bytes.fromhex('2ffcfd8c0ddd478d10797b8900'), 96)

    def test_truncation_and_extra_container_bits_rejected(self):
        field, = read_rpc_fields(bytes.fromhex(SINGLE), 239, self.table)
        raw, bits = bytes.fromhex(field['payload_hex']), field['payload_bits']
        with self.assertRaises(BitError):
            decode_packed_parameter(raw, bits - 1)
        reader = BitReader(raw, bits)
        reader.bit()
        size = reader.packed_int('lsb')[0]
        container = reader.take(size)
        for length in (size - 1, size + 1):
            with self.assertRaises(BitError):
                decode_container(container + b'\x00', length)

    def test_signatures_are_temporal_and_fail_closed(self):
        row = {'packet_index': 10, 'archetype_guid': 99, 'actor_guid': 20,
               'status': 'parsed', 'blocks': [{'is_actor': True, 'has_rep_layout': False,
               'payload_bits': 239, 'payload_hex': SINGLE, 'payload_start_bit': 12}]}
        export = {'packet_index': 11, 'entries': [{'guid': 99, 'path_source': 'test',
                  'short_name_index': 115597, 'checksum': 0xB72C3311}]}
        self.assertEqual(build_report([export], [row])['events'], [])
        export['packet_index'] = 9
        self.assertEqual(len(build_report([export], [row])['events']), 1)
        export['entries'][0]['checksum'] = 0
        self.assertEqual(build_report([export], [row])['events'], [])

    def test_channel_lifetime_invalidates_only_matching_client_chain(self):
        assembler = Reassembler()
        assembler.pending = {('c2s', 3): {}, ('s2c', 3): {}, ('c2s', 4): {}}
        invalidate_channel(assembler, 3)
        self.assertEqual(set(assembler.pending), {('s2c', 3), ('c2s', 4)})
        self.assertEqual(assembler.stats['channel_lifetime_invalidated_chain'], 1)


if __name__ == '__main__':
    unittest.main()
