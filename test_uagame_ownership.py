import unittest

from uagame_ownership import preceding_ownership


class OwnershipTests(unittest.TestCase):
    def test_same_packet_reset_precedes_new_observation_and_close_follows_it(self):
        grid = {'actor_guid': 10, 'component_object_guid': 11, 'packet_index': 2,
                'state': {'owner_actor': 20}}
        inventory = {'events': [grid], 'lifecycle': [
            {'actor_guid': 10, 'packet_index': 2, 'event_order': 0}]}
        events = [{'actor_guid': 10, 'packet_index': packet} for packet in (1, 2, 3)]
        self.assertEqual([owner for _, owner in preceding_ownership(events, inventory)],
                         [None, grid, grid])
        inventory['lifecycle'].append({'actor_guid': 10, 'packet_index': 2, 'event_order': 1})
        self.assertEqual([owner for _, owner in preceding_ownership(events, inventory)],
                         [None, None, None])

    def test_unrelated_component_deletion_does_not_invalidate_ownership(self):
        grid = {'actor_guid': 10, 'component_object_guid': 11, 'packet_index': 1}
        inventory = {'events': [grid], 'lifecycle': [
            {'actor_guid': 10, 'component_object_guid': 12, 'packet_index': 2, 'event_order': 1}]}
        self.assertEqual(list(preceding_ownership([{'actor_guid': 10, 'packet_index': 3}], inventory))[0][1], grid)
