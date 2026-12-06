import unittest

from uagame_net_checksum import class_checksum, str_crc32


class NetChecksumTests(unittest.TestCase):
    def test_actor_component_bitfield_base(self):
        structs = {"ActorComponent": {"properties": [
            {"index": 0, "name": "bReplicates", "property_type": {"type": "BoolProperty"}},
            {"index": 1, "name": "bIsActive", "property_type": {"type": "BoolProperty"}},
        ]}}
        self.assertEqual(class_checksum("ActorComponent", structs,
                         type_overrides={"BoolProperty": "uint8"}), 0xCAAAEE3E)
        self.assertNotEqual(class_checksum("ActorComponent", structs), 0xCAAAEE3E)

    def test_tchar_crc_calibration(self):
        checksum = 0x8F22B636
        for value in ("team", "asgteaminfo*", "1"):
            checksum = str_crc32(value, checksum)
        self.assertEqual(checksum, 0x72DCC0E5)

    def test_known_team_component_class_checksum(self):
        structs = {
            "SGPlayerStateTeamComponent": {
                "properties": [{
                    "index": 0,
                    "array_dim": 1,
                    "name": "Team",
                    "property_type": {"type": "ObjectProperty"},
                }]
            }
        }
        self.assertEqual(
            class_checksum(
                "SGPlayerStateTeamComponent",
                structs,
                0x8F22B636,
                type_overrides={"ObjectProperty": "ASGTeamInfo*"},
            ),
            0x72DCC0E5,
        )


if __name__ == "__main__":
    unittest.main()
