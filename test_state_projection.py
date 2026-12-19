from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ezdata_schema import decode_ez, encode_ez
from replication_layout import FieldValue
from resource_mapping import decode_default_packs, ResourceMapper
from state_projection import (
    StateEvent,
    StateProjection,
    resolve_container_anchors,
    resolve_item_anchors,
)


WORKSPACE = Path(__file__).resolve().parent
RESOURCE_DIR = WORKSPACE / "evidence" / "ez-resources"
ITEM_PATH = (
    "/Game/InBattle/Blueprints/Inventory/Items/LootItems/"
    "408150018/408150018"
)
CHARACTER_PATH = (
    "/Game/InBattle/Blueprints/AI/AICharacter/BP_UamAICharacter"
)
CONTAINER_PATH = (
    "/Game/InBattle/Blueprints/Loot/InventoryStore/Inventory/"
    "012SafeBox/Inventory_012SafeBox"
)


class StateProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory()
        decoded = decode_default_packs(RESOURCE_DIR, cls.temp_dir.name)
        cls.mapper = ResourceMapper.from_decoded(decoded)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp_dir.cleanup()

    def test_item_anchors_resolve_and_conflicts_are_rejected(self) -> None:
        resolved = resolve_item_anchors(
            self.mapper,
            {"catalog_id": 408150018, "asset_path": ITEM_PATH},
        )
        self.assertEqual(resolved.status, "matched")
        self.assertEqual(resolved.catalog_id, 408150018)

        conflict = resolve_item_anchors(
            self.mapper,
            {"catalog_id": 101010002, "asset_path": ITEM_PATH},
        )
        self.assertEqual(conflict.status, "conflict")
        self.assertIsNone(conflict.catalog_id)

    def test_container_anchors_keep_box_and_radar_ids_distinct(self) -> None:
        resolved = resolve_container_anchors(
            self.mapper,
            {"box_id": 36},
        )
        self.assertEqual(resolved.status, "matched")
        self.assertEqual(resolved.catalog_id, 25)
        self.assertEqual(resolved.record["boxId"], 36)
        self.assertEqual(resolved.record["radarBoxId"], 25)
        ambiguous = resolve_container_anchors(self.mapper, {"radar_box_id": 25})
        self.assertEqual(ambiguous.status, "ambiguous")

    def test_net_id_equal_to_catalog_id_is_not_used_as_mapping(self) -> None:
        projection = StateProjection(self.mapper)
        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=101010001,
                object_path=ITEM_PATH,
                position=(1000.0, 2000.0, 300.0),
            )
        )
        result = projection.build_ezdata("Lake_Main")
        self.assertEqual(result.ezdata["i"], [])
        self.assertEqual(len(result.unmapped_items), 1)

        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=101010001,
                object_path=ITEM_PATH,
                anchors={"asset_path": ITEM_PATH},
                position=(1000.0, 2000.0, 300.0),
            )
        )
        mapped = projection.build_ezdata("Lake_Main")
        self.assertEqual(mapped.ezdata["i"][0]["id"], 408150018)

    def test_projection_builds_ezdata_without_claiming_unobserved_teams(self) -> None:
        projection = StateProjection(self.mapper)
        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=1,
                object_path=CHARACTER_PATH,
                class_path=CHARACTER_PATH,
                position=(1000.0, 2000.0, 250.0),
                timestamp_ms=100,
            )
        )
        projection.apply(
            StateEvent(
                kind="movement",
                entity_id=1,
                position=(1200.0, 2300.0, 250.0),
                rotation=(0.0, 90.0, 0.0),
                timestamp_ms=200,
            )
        )
        projection.apply(
            StateEvent(
                kind="character_status",
                entity_id=1,
                field="name",
                value="AI-1",
            )
        )
        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=2,
                object_path=CHARACTER_PATH,
                class_path=CHARACTER_PATH,
                position=(1000.0, 2000.0, 250.0),
            )
        )
        result = projection.build_ezdata("Lake_Main", local_entity_id=1)
        self.assertEqual(result.ezdata["loc"]["n"], "AI-1")
        self.assertEqual(result.ezdata["loc"]["x"], 12.0)
        self.assertEqual(result.ezdata["loc"]["y"], 23.0)
        self.assertEqual(result.ezdata["loc"]["e"], 0.0)
        self.assertEqual(result.ezdata["em"][0]["x"], 10.0)
        self.assertEqual(decode_ez(encode_ez(result.ezdata))["m"], "Lake_Main")

    def test_container_children_need_individual_item_anchors(self) -> None:
        projection = StateProjection(self.mapper)
        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=10,
                object_path=CONTAINER_PATH,
                anchors={"asset_path": CONTAINER_PATH},
                position=(1000.0, 2000.0, 0.0),
            )
        )
        projection.apply(
            StateEvent(
                kind="inventory_child",
                entity_id=10,
                child_id=20,
                slot=3,
            )
        )
        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=20,
                object_path=ITEM_PATH,
                anchors={"asset_path": ITEM_PATH},
            )
        )
        result = projection.build_ezdata("Lake_Main")
        expected_name = self.mapper.resolve_item(ITEM_PATH).result["name"]
        self.assertEqual(result.ezdata["c"][0]["ci"][0]["n"], expected_name)

        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=21,
                object_path=ITEM_PATH,
                position=(1.0, 2.0, 3.0),
            )
        )
        self.assertTrue(
            any(item["entityId"] == 21 for item in projection.build_ezdata("Lake_Main").unmapped_items)
        )

    def test_schema_inventory_array_and_observed_parent_reach_container(self) -> None:
        projection = StateProjection(self.mapper)
        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=10,
                object_path=CONTAINER_PATH,
                anchors={"asset_path": CONTAINER_PATH},
                position=(1000.0, 2000.0, 0.0),
            )
        )
        projection.apply_layout_field(
            FieldValue(
                handle=9,
                name="InventoryItems",
                kind="array",
                value=[
                    {
                        "object_guid": 20,
                        "slot": 3,
                        "asset_path": ITEM_PATH,
                    }
                ],
                start_bit=0,
                end_bit=16,
                semantic="inventory_children",
            ),
            entity_id=10,
            class_path=CONTAINER_PATH,
        )
        projection.apply_layout_field(
            FieldValue(
                handle=10,
                name="bOwned",
                kind="BoolProperty",
                value=False,
                start_bit=0,
                end_bit=1,
                semantic="owned",
            ),
            entity_id=10,
            class_path=CONTAINER_PATH,
        )
        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=21,
                parent_id=10,
                object_path=ITEM_PATH,
                anchors={"asset_path": ITEM_PATH},
            )
        )
        projection.apply(
            StateEvent(
                kind="property_observed",
                entity_id=21,
                field="slot",
                value=4,
            )
        )
        result = projection.build_ezdata("Lake_Main")
        children = result.ezdata["c"][0]["ci"]
        self.assertEqual({item["l"] for item in children}, {3, 4})
        self.assertEqual(len(children), 2)
        self.assertIs(result.ezdata["c"][0]["o"], False)

    def test_remove_is_a_lifecycle_tombstone(self) -> None:
        projection = StateProjection(self.mapper)
        projection.apply(
            StateEvent(
                kind="spawn",
                entity_id=5,
                object_path=ITEM_PATH,
                anchors={"asset_path": ITEM_PATH},
                position=(1.0, 2.0, 3.0),
            )
        )
        projection.apply(StateEvent(kind="remove", entity_id=5, timestamp_ms=999))
        result = projection.build_ezdata("Lake_Main")
        self.assertEqual(result.ezdata["i"], [])
        self.assertEqual(projection.removed_entities, 1)

    def test_invalid_position_is_rejected(self) -> None:
        projection = StateProjection(self.mapper)
        with self.assertRaises(Exception):
            projection.apply(
                StateEvent(
                    kind="movement",
                    entity_id=1,
                    position=(float("nan"), 0.0, 0.0),
                )
            )


if __name__ == "__main__":
    unittest.main()
