import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from uagame_client_content import replay


class ClientContentTests(unittest.TestCase):
    def test_preceding_channel_lifetime_binding_and_error_invalidation(self):
        server = [{'packet_index': 5, 'channel': 3, 'open': True, 'status': 'parsed', 'actor_guid': 20},
                  {'packet_index': 7, 'channel': 3, 'close': True, 'status': 'parsed'},
                  {'packet_index': 9, 'channel': 3, 'open': True, 'status': 'parsed', 'actor_guid': 30},
                  {'packet_index': 11, 'channel': 3, 'status': 'error'}]
        bunch = SimpleNamespace(payload_hex='0200', payload_bits=10, payload_start_bit=0,
                                channel=3, has_exports=False, partial=False,
                                open=False, close=False, has_must_map=False)
        packets = [SimpleNamespace(packet_index=p, packet_sequence=p, direction='c2s',
                                   tiled=True, bunches=[bunch], body_start_bit=0)
                   for p in (4, 5, 6, 8, 10, 12)]
        with TemporaryDirectory() as directory:
            output = Path(directory) / 'client.jsonl'
            with patch('uagame_client_content.load_jsonl', return_value=server), \
                    patch('uagame_client_content.load_rows', return_value=packets), \
                    patch('uagame_client_content.probe_packet', side_effect=lambda value: value):
                stats = replay(Path('unused'), Path('unused'), output)
            rows = [json.loads(line) for line in output.read_text().splitlines()]
        self.assertEqual([row.get('actor_guid') for row in rows], [None, None, 20, None, 30, None])
        self.assertEqual(rows[4]['channel_open_packet_index'], 9)
        self.assertEqual(stats['errors'], [])
