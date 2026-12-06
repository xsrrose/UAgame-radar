import unittest

from uagame_state_replay import join_ammo_ownership


class StateReplayTests(unittest.TestCase):
    def test_join_never_uses_future_ownership(self):
        ammo = [{"packet_index": p, "actor_guid": 4} for p in (9, 10, 11, 12)]
        grid = [{"packet_index": 10, "actor_guid": 4,
                 "state": {"owner_actor": 20, "parent_actor": 30}},
                {"packet_index": 12, "actor_guid": 4,
                 "state": {"owner_actor": 0, "parent_actor": 0}}]
        events = join_ammo_ownership(ammo, grid)
        self.assertEqual([e["owner_actor"] for e in events], [None, 20, 20, 0])
