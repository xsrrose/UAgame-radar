import unittest

from uagame_distances import build_report


class DistanceTests(unittest.TestCase):
    def report(self, lifecycle=None, times=None, extra_moves=()):
        move = {'packet_index': 10, 'actor_guid': 1, 'channel_open_packet_index': 2,
                'moves': [{'move_type': 'new', 'timestamp': 1, 'location_cm': [0, 0, 0]},
                          {'move_type': 'pending', 'timestamp': .9, 'location_cm': [10000, 0, 0]}]}
        targets = [{'packet_index': p, 'actor_guid': 2, 'state': {'location_cm': [300, 400, 0]},
                    'field_packets': {'location_cm': p}} for p in (9, 11, 13)]
        lifecycle = lifecycle if lifecycle is not None else [
            {'packet_index': 2, 'actor_guid': 1, 'reason': 'open'}]
        return build_report({'events': [move, *extra_moves]}, targets, {'events': []},
                            lifecycle, times)['events']

    def test_no_future_position_and_centimeters_converted_to_meters(self):
        events = self.report(times={10: 4, 11: 4.02, 13: 4.1})
        self.assertEqual([e['distance_m'] for e in events], [None, 5, 5])
        self.assertAlmostEqual(events[1]['capture_age_seconds'], .02)

    def test_close_or_reopen_discards_previous_lifetime(self):
        for reason in ('close', 'open', 'content_error'):
            events = self.report(lifecycle=[{'packet_index': 2, 'actor_guid': 1, 'reason': 'open'},
                                           {'packet_index': 12, 'actor_guid': 1, 'reason': reason}])
            self.assertEqual([e['distance_m'] for e in events], [None, 5, None])

    def test_regressing_client_timestamp_does_not_replace_newer_move(self):
        old = {'packet_index': 12, 'actor_guid': 1, 'channel_open_packet_index': 2,
               'moves': [{'move_type': 'new', 'timestamp': .5, 'location_cm': [10000, 0, 0]}]}
        self.assertEqual(self.report(extra_moves=[old])[-1]['distance_m'], 5)

    def test_nonmonotonic_capture_times_do_not_produce_distance(self):
        self.assertEqual(self.report(times={10: 5, 11: 4})[1]['status'], 'nonmonotonic_capture_time')

    def test_missing_lifetime_does_not_bind_local_actor(self):
        self.assertTrue(all(e['distance_m'] is None for e in self.report(lifecycle=[])))
