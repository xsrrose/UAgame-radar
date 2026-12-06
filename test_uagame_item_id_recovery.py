import unittest

from uagame_item_id_recovery import (
    GROUND_ITEM_COMPONENT_CHECKSUM,
    catalog_ids,
    read_little_endian_bits,
    recover_ground_item_ids,
)


PAYLOAD = "34020004b0dacd2f0000000008020000000c40a000000000f00f00000000001200"


def export_rows(*object_guids):
    return [{
        "entries": [{
            "guid": guid,
            "path_source": "short_name_index",
            "short_name_index": 118136,
            "checksum": 0x1CA83229,
        } for guid in object_guids]
    }]


def content_row(actor_guid, object_guid, payload=PAYLOAD):
    return {
        "packet_index": actor_guid,
        "actor_guid": actor_guid,
        "archetype_guid": 270195,
        "archetype_short_name_index": 118195,
        "location": [1.0, 2.0, 3.0],
        "blocks": [{
            "object_guid": object_guid,
            "first_rep_handle": 13,
            "payload_bits": 261,
            "payload_hex": payload,
        }],
    }


def inventory_content_row(actor_guid, object_guid, item_id=202050008):
    payload = bytearray(50)
    for index in range(32):
        if (item_id >> index) & 1:
            bit = 33 + index
            payload[bit // 8] |= 1 << (bit % 8)
    return {
        "packet_index": actor_guid,
        "actor_guid": actor_guid,
        "archetype_guid": 270257,
        "archetype_short_name_index": 121739,
        "location": [1.0, 2.0, 3.0],
        "blocks": [{
            "object_guid": object_guid,
            "first_rep_handle": 3,
            "payload_bits": 397,
            "payload_hex": payload.hex(),
        }],
    }


class ItemIdRecoveryTests(unittest.TestCase):
    def test_component_checksum_decimal_and_hex_agree(self):
        self.assertEqual(GROUND_ITEM_COMPONENT_CHECKSUM, 480784937)

    def test_reads_unaligned_little_endian_uint32(self):
        self.assertEqual(read_little_endian_bits(PAYLOAD, 33, 32), 401010008)
        self.assertEqual(read_little_endian_bits(PAYLOAD, 32, 32), 802020016)

    def test_requires_repeated_structural_match(self):
        report = recover_ground_item_ids(
            export_rows(10, 20),
            [content_row(1, 10), content_row(2, 20)],
            {401010008},
        )
        self.assertEqual(report["confirmed_count"], 2)
        self.assertEqual(report["confirmed"][0]["repeated_actor_count"], 2)

        singleton = recover_ground_item_ids(
            export_rows(10), [content_row(1, 10)], {401010008}
        )
        self.assertEqual(singleton["confirmed"], [])

    def test_rejects_non_catalog_value_and_wrong_signature(self):
        no_catalog_match = recover_ground_item_ids(
            export_rows(10, 20),
            [content_row(1, 10), content_row(2, 20)],
            {101010018},
        )
        self.assertEqual(no_catalog_match["confirmed_count"], 0)

        wrong_exports = export_rows(10, 20)
        wrong_exports[0]["entries"][0]["checksum"] = 1
        wrong_exports[0]["entries"][1]["checksum"] = 1
        wrong_signature = recover_ground_item_ids(
            wrong_exports,
            [content_row(1, 10), content_row(2, 20)],
            {401010008},
        )
        self.assertEqual(wrong_signature["confirmed_count"], 0)

    def test_accepts_supported_catalog_shapes(self):
        self.assertEqual(catalog_ids([{"id": 1}, {"id": "2"}]), {1, 2})
        self.assertEqual(catalog_ids({"items": [{"id": 3}]}), {3})
        self.assertEqual(catalog_ids({"version": "x", "rows": [{"id": "4"}]}), {4})

    def test_confirms_repeated_surface_inventory_id_without_drop_claim(self):
        exports = [{
            "entries": [{
                "guid": guid,
                "path_source": "short_name_index",
                "short_name_index": 111779,
                "checksum": 0x48765633,
            } for guid in (10, 20)]
        }]
        report = recover_ground_item_ids(
            exports,
            [inventory_content_row(1, 10), inventory_content_row(2, 20)],
            {202050008},
        )
        self.assertEqual(report["confirmed_count"], 0)
        self.assertEqual(report["surface_inventory_id_count"], 2)
        self.assertEqual(report["surface_inventory_rule"]["validated_distinct_actors"], 2)
        self.assertEqual(
            report["surface_inventory_ids"][0]["confidence"],
            "legacy_bullet_id_prefix_requires_array_decode",
        )


if __name__ == "__main__":
    unittest.main()
