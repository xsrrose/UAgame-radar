#!/usr/bin/env python3
"""Project decoded replication events into actors, loot and Ezdata entities.

NetGUIDs, actor IDs, catalog item IDs and container box IDs are separate
identities.  The state layer keeps them separate and maps a catalog entry only
from explicit, independently verified anchors.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import asdict, dataclass, field as dataclass_field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

from ezdata_schema import (
    EzdataError,
    RadarTransformConfig,
    encode_ez,
    world_to_radar,
)
from repl_parser import MovementValue, RepRecord
from replication_layout import FieldValue
from resource_mapping import ResourceMapper


class StateError(ValueError):
    pass


class EntityKind(str, Enum):
    CHARACTER = "character"
    ITEM = "item"
    CONTAINER = "container"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AnchorResolution:
    kind: str
    status: str
    catalog_id: int | None
    record: dict[str, Any] | None
    anchors: dict[str, dict[str, Any]]
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _ascii_lower(value: str) -> str:
    return value.casefold()


def _item_identity(item: dict[str, Any]) -> tuple[Any, ...]:
    return (
        int(item.get("itemId", 0)),
        item.get("nameEn", ""),
        item.get("name", ""),
        tuple(item.get("packages", [])),
        tuple(item.get("classNames", [])),
    )


def _container_identity(box: dict[str, Any]) -> tuple[Any, ...]:
    return (
        int(box.get("boxId", 0)),
        int(box.get("radarBoxId", 0)),
        box.get("containerSlug", ""),
        box.get("nameEn", ""),
        box.get("name", ""),
    )


def _resolution_payload(resolution: Any) -> dict[str, Any]:
    return {
        "status": resolution.status,
        "result": resolution.result,
        "matches": [
            {"kind": match.kind, "matched_by": match.matched_by, "value": match.value}
            for match in resolution.matches
        ],
    }


def resolve_item_anchors(
    mapper: ResourceMapper, anchors: dict[str, Any]
) -> AnchorResolution:
    """Resolve item anchors and reject ambiguity or cross-anchor conflict."""
    evaluated: dict[str, dict[str, Any]] = {}
    matched: dict[tuple[Any, ...], dict[str, Any]] = {}
    ambiguous: list[str] = []
    allowed = {
        "catalog_id",
        "item_id",
        "asset_path",
        "package",
        "class_name",
        "slug",
    }
    for anchor_kind, value in anchors.items():
        if anchor_kind not in allowed or value is None or value == "":
            continue
        if anchor_kind in ("catalog_id", "item_id"):
            try:
                query: str | int = int(value)
            except (TypeError, ValueError):
                evaluated[anchor_kind] = {"status": "invalid", "value": value}
                continue
        else:
            query = str(value)
        resolution = mapper.resolve_item(query)
        evaluated[anchor_kind] = {
            "value": query,
            **_resolution_payload(resolution),
        }
        if resolution.status == "ambiguous":
            ambiguous.append(anchor_kind)
        elif resolution.status == "matched" and resolution.result is not None:
            matched.setdefault(_item_identity(resolution.result), resolution.result)

    if ambiguous:
        return AnchorResolution(
            "item",
            "ambiguous",
            None,
            None,
            evaluated,
            f"ambiguous anchors: {', '.join(sorted(ambiguous))}",
        )
    if len(matched) > 1:
        return AnchorResolution(
            "item",
            "conflict",
            None,
            None,
            evaluated,
            f"anchors identify {len(matched)} distinct item rows",
        )
    if len(matched) == 1:
        record = next(iter(matched.values()))
        return AnchorResolution(
            "item",
            "matched",
            int(record.get("itemId", 0)),
            record,
            evaluated,
        )
    return AnchorResolution("item", "unknown", None, None, evaluated)


def _container_query(mapper: ResourceMapper, anchor_kind: str, value: Any) -> Any:
    if anchor_kind == "box_id":
        return ("box", int(value))
    if anchor_kind == "radar_box_id":
        return ("radar", int(value))
    if anchor_kind in ("asset_path", "package"):
        return ("any", str(value))
    if anchor_kind in ("class_name", "slug"):
        return ("any", str(value))
    raise KeyError(anchor_kind)


def resolve_container_anchors(
    mapper: ResourceMapper, anchors: dict[str, Any]
) -> AnchorResolution:
    """Resolve container anchors and reject ambiguity or cross-anchor conflict."""
    evaluated: dict[str, dict[str, Any]] = {}
    matched: dict[tuple[Any, ...], dict[str, Any]] = {}
    ambiguous: list[str] = []
    allowed = {
        "box_id",
        "radar_box_id",
        "asset_path",
        "package",
        "class_name",
        "slug",
    }
    for anchor_kind, value in anchors.items():
        if anchor_kind not in allowed or value is None or value == "":
            continue
        try:
            mode, query = _container_query(mapper, anchor_kind, value)
        except (KeyError, TypeError, ValueError):
            evaluated[anchor_kind] = {"status": "invalid", "value": value}
            continue
        if mode == "box":
            matches = mapper.lookup_box_id(query)
            resolution = _manual_container_resolution(mapper, str(query), matches)
        elif mode == "radar":
            matches = mapper.lookup_radar_box_id(query)
            resolution = _manual_container_resolution(mapper, str(query), matches)
        else:
            resolution = mapper.resolve_container(query)
        evaluated[anchor_kind] = {
            "value": query,
            **_resolution_payload(resolution),
        }
        if resolution.status == "ambiguous":
            ambiguous.append(anchor_kind)
        elif resolution.status == "matched" and resolution.result is not None:
            matched.setdefault(_container_identity(resolution.result), resolution.result)

    if ambiguous:
        return AnchorResolution(
            "container",
            "ambiguous",
            None,
            None,
            evaluated,
            f"ambiguous anchors: {', '.join(sorted(ambiguous))}",
        )
    if len(matched) > 1:
        return AnchorResolution(
            "container",
            "conflict",
            None,
            None,
            evaluated,
            f"anchors identify {len(matched)} distinct container rows",
        )
    if len(matched) == 1:
        record = next(iter(matched.values()))
        return AnchorResolution(
            "container",
            "matched",
            int(record.get("radarBoxId", 0)),
            record,
            evaluated,
        )
    return AnchorResolution("container", "unknown", None, None, evaluated)


def _manual_container_resolution(
    mapper: ResourceMapper, query: str, matches: list[dict[str, Any]]
) -> Any:
    # Reuse the public Resolution/Match dataclasses without changing
    # ResourceMapper's precedence rules.
    from resource_mapping import Match, Resolution

    unique = {_container_identity(match): match for match in matches}
    candidates = list(unique.values())
    if not candidates:
        return Resolution("missing", query, None, ())
    public_matches = tuple(
        Match("container", candidate, "explicit_id") for candidate in candidates
    )
    if len(candidates) == 1:
        return Resolution("matched", query, candidates[0], public_matches)
    return Resolution("ambiguous", query, None, public_matches)


def classify_entity_paths(
    object_path: str | None, class_path: str | None
) -> EntityKind:
    text = " ".join(part for part in (object_path, class_path) if part)
    if not text:
        return EntityKind.UNKNOWN
    low = _ascii_lower(text)
    if any(
        token in low
        for token in (
            "bp_deathbox",
            "bp_rewardbox",
            "corpsecontainer",
            "/inventory/container/",
            "/inventory/chest",
            "weaponcase",
            "inventorystore",
            "/container/",
        )
    ):
        return EntityKind.CONTAINER
    if any(
        token in low
        for token in (
            "/inventory/items/",
            "/lootitems/",
            "/inventory/armor/",
            "/inventory/attachment/",
            "/inventory/consumable/",
            "/weapons/weaponbase/",
            "bp_weapon_",
            "bp_package_",
        )
    ):
        return EntityKind.ITEM
    if any(
        token in low
        for token in (
            "aicharacter",
            "uamcharacter",
            "/character",
            "playercontroller",
            "playerstate",
            "sgpc",
        )
    ):
        return EntityKind.CHARACTER
    return EntityKind.UNKNOWN


def is_ai_path(path: str | None) -> bool:
    low = _ascii_lower(path or "")
    return any(
        token in low
        for token in (
            "/ai/aicharacter/zombie/",
            "bp_uamai",
            "aizombie",
            "aiscav",
            "ainpc",
        )
    )


@dataclass
class Entity:
    entity_id: int
    kind: EntityKind = EntityKind.UNKNOWN
    object_path: str | None = None
    class_path: str | None = None
    parent_id: int | None = None
    owner_id: int | None = None
    position: tuple[float, float, float] | None = None
    rotation: tuple[float, float, float] | None = None
    heading: float | None = None
    name: str | None = None
    team: int | None = None
    ai: bool | None = None
    dead: bool | None = None
    health: float | None = None
    max_health: float | None = None
    weapon_instance_id: int | None = None
    item_resolution: AnchorResolution | None = None
    container_resolution: AnchorResolution | None = None
    children: list[dict[str, Any]] = dataclass_field(default_factory=list)
    metadata: dict[str, Any] = dataclass_field(default_factory=dict)
    alive: bool = True
    removed_at_ms: int | None = None
    revision: int = 0

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["kind"] = self.kind.value
        return result


@dataclass(frozen=True)
class StateEvent:
    kind: str
    entity_id: int | None = None
    parent_id: int | None = None
    owner_id: int | None = None
    object_path: str | None = None
    class_path: str | None = None
    position: tuple[float, float, float] | None = None
    rotation: tuple[float, float, float] | None = None
    heading: float | None = None
    field: str | None = None
    value: Any = None
    anchors: dict[str, Any] = dataclass_field(default_factory=dict)
    slot: int | None = None
    child_id: int | None = None
    timestamp_ms: int | None = None
    source: dict[str, Any] = dataclass_field(default_factory=dict)

    @classmethod
    def from_dict(cls, document: dict[str, Any]) -> "StateEvent":
        if not isinstance(document, dict):
            raise StateError("event must be a JSON object")
        known = {item.name for item in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        unknown = sorted(set(document) - known)
        if unknown:
            raise StateError(f"unknown event fields: {', '.join(unknown)}")
        return cls(**document)


@dataclass(frozen=True)
class ProjectionResult:
    ezdata: dict[str, Any]
    unmapped_items: tuple[dict[str, Any], ...]
    unmapped_containers: tuple[dict[str, Any], ...]
    unclassified_characters: tuple[dict[str, Any], ...]
    unknown_entities: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ezdata": self.ezdata,
            "unmappedItems": list(self.unmapped_items),
            "unmappedContainers": list(self.unmapped_containers),
            "unclassifiedCharacters": list(self.unclassified_characters),
            "unknownEntities": list(self.unknown_entities),
        }


class StateProjection:
    def __init__(self, mapper: ResourceMapper | None = None) -> None:
        self.mapper = mapper
        self.entities: dict[int, Entity] = {}
        self.revision = 0
        self.unknown_properties = 0
        self.removed_entities = 0

    def _entity(self, entity_id: int) -> Entity:
        if entity_id < 0 or entity_id > 0xFFFFFFFFFFFFFFFF:
            raise StateError(f"invalid entity ID: {entity_id}")
        entity = self.entities.get(entity_id)
        if entity is None:
            entity = Entity(entity_id=entity_id)
            self.entities[entity_id] = entity
        return entity

    def _merge_identity(
        self, entity: Entity, event: StateEvent
    ) -> None:
        if event.object_path:
            entity.object_path = event.object_path
        if event.class_path:
            entity.class_path = event.class_path
        inferred = classify_entity_paths(entity.object_path, entity.class_path)
        if inferred is not EntityKind.UNKNOWN:
            if entity.kind not in (EntityKind.UNKNOWN, inferred):
                raise StateError(
                    f"entity {entity.entity_id} kind changed from "
                    f"{entity.kind.value} to {inferred.value}"
                )
            entity.kind = inferred
        if is_ai_path(entity.class_path) or is_ai_path(entity.object_path):
            entity.ai = True

    def _refresh_mapping(self, entity: Entity, anchors: dict[str, Any]) -> None:
        if self.mapper is None or not anchors:
            return
        if entity.kind is EntityKind.ITEM:
            entity.item_resolution = resolve_item_anchors(self.mapper, anchors)
        elif entity.kind is EntityKind.CONTAINER:
            entity.container_resolution = resolve_container_anchors(self.mapper, anchors)

    def apply(self, event: StateEvent) -> None:
        self.revision += 1
        if event.kind == "raw":
            self.unknown_properties += 1
            return
        if event.kind == "remove":
            if event.entity_id is None:
                raise StateError("remove requires entity_id")
            entity = self._entity(event.entity_id)
            entity.alive = False
            entity.removed_at_ms = event.timestamp_ms
            entity.revision = self.revision
            self.removed_entities += 1
            return
        if event.entity_id is None:
            raise StateError(f"{event.kind} requires entity_id")
        entity = self._entity(event.entity_id)
        entity.revision = self.revision
        if event.parent_id is not None:
            entity.parent_id = event.parent_id
        if event.owner_id is not None:
            entity.owner_id = event.owner_id
        self._merge_identity(entity, event)

        if event.kind in ("spawn", "observe", "property_observed"):
            if event.position is not None:
                if len(event.position) != 3 or not all(
                    math.isfinite(float(value)) for value in event.position
                ):
                    raise StateError(
                        "entity position must contain three finite values"
                    )
                entity.position = tuple(
                    float(value) for value in event.position
                )  # type: ignore[assignment]
            if event.rotation is not None:
                entity.rotation = tuple(
                    float(value) for value in event.rotation
                )  # type: ignore[assignment]
            if event.heading is not None:
                entity.heading = float(event.heading)
            elif event.rotation is not None:
                entity.heading = float(event.rotation[1])
            self._refresh_mapping(entity, event.anchors)
            if event.field:
                entity.metadata[event.field] = event.value
            return
        if event.kind == "movement":
            if event.position is None:
                raise StateError("movement event requires position")
            if len(event.position) != 3 or not all(
                math.isfinite(float(value)) for value in event.position
            ):
                raise StateError("movement position must contain three finite values")
            entity.position = tuple(float(value) for value in event.position)  # type: ignore[assignment]
            entity.rotation = (
                tuple(float(value) for value in event.rotation)
                if event.rotation is not None
                else entity.rotation
            )
            if event.heading is not None:
                entity.heading = float(event.heading)
            elif event.rotation is not None:
                entity.heading = float(event.rotation[1])
            return
        if event.kind == "character_status":
            if event.field == "dead":
                entity.dead = bool(event.value)
            elif event.field == "health":
                entity.health = float(event.value)
            elif event.field == "max_health":
                entity.max_health = float(event.value)
            elif event.field == "team":
                entity.team = int(event.value)
            elif event.field == "name":
                entity.name = str(event.value)
            elif event.field == "ai":
                entity.ai = bool(event.value)
            elif event.field is not None:
                entity.metadata[event.field] = event.value
            return
        if event.kind == "inventory_child":
            if event.owner_id is not None:
                entity.owner_id = event.owner_id
            if event.child_id is not None:
                entity.metadata.setdefault("children", []).append(
                    {
                        "slot": event.slot,
                        "child_id": event.child_id,
                        "anchors": dict(event.anchors),
                    }
                )
            return
        if event.kind == "equipped":
            if event.child_id is not None:
                entity.weapon_instance_id = event.child_id
            return
        raise StateError(f"unsupported state event kind: {event.kind}")

    def apply_rep_record(
        self,
        record: RepRecord,
        *,
        actor_id: int | None,
        class_path: str | None = None,
        timestamp_ms: int | None = None,
    ) -> None:
        source = {
            "bitOffset": record.bit_offset,
            "bitsConsumed": record.bits_consumed,
            "recordIndex": record.index,
            "semanticKind": record.semantic_kind,
        }
        if record.movement is not None:
            movement: MovementValue = record.movement
            if actor_id is not None and movement.valid_for_application:
                self.apply(
                    StateEvent(
                        kind="movement",
                        entity_id=actor_id,
                        class_path=class_path,
                        position=movement.position,
                        rotation=movement.rotation,
                        heading=movement.heading,
                        timestamp_ms=timestamp_ms,
                        source=source,
                    )
                )
            else:
                self.apply(StateEvent(kind="raw", timestamp_ms=timestamp_ms, source=source))
            return
        if actor_id is None:
            self.apply(StateEvent(kind="raw", timestamp_ms=timestamp_ms, source=source))
            return
        anchors: dict[str, Any] = {}
        if record.path_a_text and "/" in record.path_a_text:
            anchors["asset_path"] = record.path_a_text
        self.apply(
            StateEvent(
                kind="property_observed",
                entity_id=actor_id,
                class_path=class_path,
                field=record.semantic_kind,
                value={
                    "path_a": record.path_a_text,
                    "path_b": record.path_b_text,
                    "value_bit_length": record.value_bit_length,
                },
                anchors=anchors,
                timestamp_ms=timestamp_ms,
                source=source,
            )
        )

    @staticmethod
    def _field_vector(value: Any) -> tuple[float, float, float] | None:
        if isinstance(value, dict):
            for key in ("position", "location_cm", "location", "value"):
                if key in value:
                    value = value[key]
                    break
            else:
                return None
        if not isinstance(value, (list, tuple)) or len(value) != 3:
            return None
        try:
            result = tuple(float(item) for item in value)
        except (TypeError, ValueError):
            return None
        return result if all(math.isfinite(item) for item in result) else None  # type: ignore[return-value]

    @staticmethod
    def _field_object_id(value: Any) -> int | None:
        if isinstance(value, dict):
            value = value.get("guid")
        try:
            number = int(value)
        except (TypeError, ValueError):
            return None
        return number if 0 <= number <= 0xFFFFFFFFFFFFFFFF else None

    def apply_layout_field(
        self,
        field: FieldValue,
        *,
        entity_id: int,
        actor_id: int | None = None,
        class_path: str | None = None,
        timestamp_ms: int | None = None,
        source: dict[str, Any] | None = None,
    ) -> None:
        """Apply one explicitly schema-mapped RepLayout field.

        Fields without a declared semantic remain metadata observations.  The
        decoder never infers coordinates, status or catalog identities from
        the field's numeric type or handle alone.
        """
        semantic = field.semantic or ""
        provenance = {
            "handle": field.handle,
            "field": field.name,
            "kind": field.kind,
            "semantic": semantic or None,
            **(source or {}),
        }
        if semantic == "movement":
            if not isinstance(field.value, dict):
                raise StateError(f"movement field {field.name} is not an object")
            position = self._field_vector(field.value)
            rotation_value = (
                field.value.get("rotation_degrees")
                if field.value.get("rotation_degrees") is not None
                else field.value.get("rotation")
            )
            rotation = self._field_vector(rotation_value)
            heading_raw = field.value.get("heading")
            if heading_raw is None and isinstance(
                field.value.get("rotation_degrees"), (list, tuple)
            ):
                heading_raw = field.value["rotation_degrees"][1]
            if field.value.get("valid_for_application") is False:
                self.apply(StateEvent(kind="raw", timestamp_ms=timestamp_ms, source=provenance))
                return
            if position is None:
                raise StateError(f"movement field {field.name} has no position")
            self.apply(
                StateEvent(
                    kind="movement",
                    entity_id=entity_id,
                    class_path=class_path,
                    position=position,
                    rotation=rotation,
                    heading=float(heading_raw) if heading_raw is not None else None,
                    timestamp_ms=timestamp_ms,
                    source=provenance,
                )
            )
            return
        if semantic == "position":
            position = self._field_vector(field.value)
            if position is None:
                raise StateError(f"position field {field.name} is invalid")
            self.apply(
                StateEvent(
                    kind="observe",
                    entity_id=entity_id,
                    class_path=class_path,
                    position=position,
                    timestamp_ms=timestamp_ms,
                    source=provenance,
                )
            )
            return
        if semantic == "rotation":
            rotation = self._field_vector(field.value)
            if rotation is None:
                raise StateError(f"rotation field {field.name} is invalid")
            self.apply(
                StateEvent(
                    kind="observe",
                    entity_id=entity_id,
                    class_path=class_path,
                    rotation=rotation,
                    heading=rotation[1],
                    timestamp_ms=timestamp_ms,
                    source=provenance,
                )
            )
            return
        if semantic == "heading":
            value = float(field.value)
            if not math.isfinite(value):
                raise StateError(f"heading field {field.name} is not finite")
            self.apply(
                StateEvent(
                    kind="observe",
                    entity_id=entity_id,
                    class_path=class_path,
                    heading=value,
                    timestamp_ms=timestamp_ms,
                    source=provenance,
                )
            )
            return
        if semantic in ("dead", "health", "max_health", "team", "name", "ai"):
            self.apply(
                StateEvent(
                    kind="character_status",
                    entity_id=entity_id,
                    class_path=class_path,
                    field=semantic,
                    value=field.value,
                    timestamp_ms=timestamp_ms,
                    source=provenance,
                )
            )
            return
        if semantic == "owned":
            self.apply(
                StateEvent(
                    kind="property_observed",
                    entity_id=entity_id,
                    class_path=class_path,
                    field="owned",
                    value=bool(field.value),
                    timestamp_ms=timestamp_ms,
                    source=provenance,
                )
            )
            return
        if semantic in ("category", "value", "light_level", "type"):
            self.apply(
                StateEvent(
                    kind="property_observed",
                    entity_id=entity_id,
                    class_path=class_path,
                    field=semantic,
                    value=int(field.value),
                    timestamp_ms=timestamp_ms,
                    source=provenance,
                )
            )
            return
        anchor_fields = {
            "item_id": "item_id",
            "catalog_id": "catalog_id",
            "asset_path": "asset_path",
            "package": "package",
            "class_name": "class_name",
            "slug": "slug",
            "box_id": "box_id",
            "radar_box_id": "radar_box_id",
        }
        if semantic == "inventory_children":
            if not isinstance(field.value, list):
                raise StateError(f"field {field.name} is not an inventory array")
            child_id_field = str(
                field.options.get("child_id_field", "object_guid")
            )
            slot_field = str(field.options.get("slot_field", "slot"))
            explicit_anchors = field.options.get("anchors", {})
            if not isinstance(explicit_anchors, dict):
                raise StateError(f"field {field.name} has invalid anchor map")
            unresolved: list[dict[str, Any]] = []
            for index, entry in enumerate(field.value):
                if not isinstance(entry, dict):
                    unresolved.append(
                        {"index": index, "entry": entry, "reason": "not_object"}
                    )
                    continue
                anchors: dict[str, Any] = {
                    target: entry[source]
                    for target, source in explicit_anchors.items()
                    if target in anchor_fields
                    and isinstance(source, str)
                    and entry.get(source) is not None
                }
                for anchor_kind in anchor_fields:
                    if (
                        anchor_kind not in anchors
                        and entry.get(anchor_kind) is not None
                    ):
                        anchors[anchor_kind] = entry[anchor_kind]
                child_raw = entry.get(child_id_field)
                try:
                    child_id = int(child_raw)
                except (TypeError, ValueError):
                    unresolved.append(
                        {
                            "index": index,
                            "entry": entry,
                            "anchors": anchors,
                            "reason": "child_id_not_observed",
                        }
                    )
                    continue
                if child_id < 0 or child_id > 0xFFFFFFFFFFFFFFFF:
                    raise StateError(
                        f"inventory child {index} has invalid entity ID"
                    )
                slot = entry.get(slot_field)
                slot_number = int(slot) if slot is not None else None
                asset_path = anchors.get("asset_path")
                self.apply(
                    StateEvent(
                        kind="spawn",
                        entity_id=child_id,
                        parent_id=entity_id,
                        owner_id=entity_id,
                        object_path=str(asset_path) if asset_path else None,
                        anchors=anchors,
                        timestamp_ms=timestamp_ms,
                        source=provenance,
                    )
                )
                if slot_number is not None:
                    self.apply(
                        StateEvent(
                            kind="property_observed",
                            entity_id=child_id,
                            field="slot",
                            value=slot_number,
                            timestamp_ms=timestamp_ms,
                            source=provenance,
                        )
                    )
                self.apply(
                    StateEvent(
                        kind="inventory_child",
                        entity_id=entity_id,
                        owner_id=entity_id,
                        child_id=child_id,
                        slot=slot_number,
                        anchors=anchors,
                        timestamp_ms=timestamp_ms,
                        source=provenance,
                    )
                )
            if unresolved:
                self._entity(entity_id).metadata.setdefault(
                    "unresolvedInventoryChildren", []
                ).extend(unresolved)
            return
        if semantic in anchor_fields:
            self.apply(
                StateEvent(
                    kind="property_observed",
                    entity_id=entity_id,
                    class_path=class_path,
                    field=semantic,
                    value=field.value,
                    anchors={anchor_fields[semantic]: field.value},
                    timestamp_ms=timestamp_ms,
                    source=provenance,
                )
            )
            return
        if semantic == "owner":
            owner = self._field_object_id(field.value)
            if owner is not None:
                self.apply(
                    StateEvent(
                        kind="observe",
                        entity_id=entity_id,
                        class_path=class_path,
                        owner_id=owner,
                        timestamp_ms=timestamp_ms,
                        source=provenance,
                    )
                )
            return
        if semantic == "parent":
            parent = self._field_object_id(field.value)
            if parent is not None:
                self.apply(
                    StateEvent(
                        kind="observe",
                        entity_id=entity_id,
                        class_path=class_path,
                        parent_id=parent,
                        timestamp_ms=timestamp_ms,
                        source=provenance,
                    )
                )
            return
        if semantic == "equipped":
            child = self._field_object_id(field.value)
            if child is not None:
                self.apply(
                    StateEvent(
                        kind="equipped",
                        entity_id=entity_id,
                        class_path=class_path,
                        child_id=child,
                        timestamp_ms=timestamp_ms,
                        source=provenance,
                    )
                )
            return
        if semantic == "remove":
            if bool(field.value):
                self.apply(
                    StateEvent(
                        kind="remove",
                        entity_id=entity_id,
                        timestamp_ms=timestamp_ms,
                        source=provenance,
                    )
                )
            return
        self.apply(
            StateEvent(
                kind="property_observed",
                entity_id=entity_id,
                class_path=class_path,
                field=field.name,
                value={
                    "value": field.value,
                    "handle": field.handle,
                    "kind": field.kind,
                },
                timestamp_ms=timestamp_ms,
                source=provenance,
            )
        )

    def _radar_xyz(
        self,
        map_name: str,
        position: tuple[float, float, float],
        heading: float,
        transform: RadarTransformConfig,
    ) -> tuple[float, float, float, float]:
        return world_to_radar(map_name, position, heading, transform)

    def build_ezdata(
        self,
        map_name: str,
        *,
        local_entity_id: int | None = None,
        transform: RadarTransformConfig = RadarTransformConfig(),
    ) -> ProjectionResult:
        local_team = (
            self.entities[local_entity_id].team
            if local_entity_id is not None and local_entity_id in self.entities
            else None
        )
        ez: dict[str, Any] = {
            "s": self.revision,
            "m": map_name,
            "loc": {},
            "f": [],
            "em": [],
            "c": [],
            "i": [],
        }
        unmapped_items: list[dict[str, Any]] = []
        unmapped_containers: list[dict[str, Any]] = []
        unclassified: list[dict[str, Any]] = []
        unknown_entities: list[dict[str, Any]] = []

        for entity in sorted(self.entities.values(), key=lambda item: item.entity_id):
            if not entity.alive:
                continue
            if entity.kind is EntityKind.UNKNOWN:
                unknown_entities.append(entity.to_dict())
                continue
            if entity.position is None:
                if entity.kind is EntityKind.ITEM:
                    unmapped_items.append(
                        {"entityId": entity.entity_id, "reason": "position_not_observed"}
                    )
                elif entity.kind is EntityKind.CONTAINER:
                    unmapped_containers.append(
                        {"entityId": entity.entity_id, "reason": "position_not_observed"}
                    )
                continue
            heading = (
                entity.heading
                if entity.heading is not None
                else entity.rotation[1]
                if entity.rotation is not None
                else 0.0
            )
            x, y, z, radar_heading = self._radar_xyz(
                map_name, entity.position, heading, transform
            )
            if entity.kind is EntityKind.CHARACTER:
                payload: dict[str, Any] = {"x": x, "y": y, "z": z, "e": radar_heading}
                if entity.name is not None:
                    payload["n"] = entity.name
                if entity.team is not None:
                    payload["st"] = entity.team
                if entity.health is not None:
                    payload["h"] = entity.health
                if entity.dead is not None:
                    entity.metadata["dead"] = entity.dead
                if entity.ai is not None:
                    payload["ai"] = entity.ai
                if entity.entity_id <= 0xFFFFFFFF:
                    payload["id"] = entity.entity_id
                if local_entity_id is not None and entity.entity_id == local_entity_id:
                    ez["loc"] = payload
                elif entity.team is not None and local_team is not None:
                    (ez["f"] if entity.team == local_team else ez["em"]).append(payload)
                elif entity.ai is True:
                    ez["em"].append(payload)
                else:
                    unclassified.append(entity.to_dict())
                continue

            if entity.kind is EntityKind.ITEM:
                resolution = entity.item_resolution
                if resolution is None or resolution.status != "matched" or resolution.record is None:
                    unmapped_items.append(
                        {
                            "entityId": entity.entity_id,
                            "resolution": resolution.to_dict() if resolution else None,
                        }
                    )
                    continue
                record = resolution.record
                item_payload: dict[str, Any] = {
                    "x": x,
                    "y": y,
                    "z": z,
                    "n": str(record.get("name") or record.get("nameEn") or ""),
                    "id": int(record.get("itemId", 0)),
                }
                for event_key, proto_key in (
                    ("light_level", "l"),
                    ("value", "v"),
                    ("category", "d"),
                ):
                    if event_key in entity.metadata:
                        item_payload[proto_key] = int(entity.metadata[event_key])
                ez["i"].append(item_payload)
                continue

            if entity.kind is EntityKind.CONTAINER:
                resolution = entity.container_resolution
                if resolution is None or resolution.status != "matched" or resolution.record is None:
                    unmapped_containers.append(
                        {
                            "entityId": entity.entity_id,
                            "resolution": resolution.to_dict() if resolution else None,
                        }
                    )
                    continue
                record = resolution.record
                container_payload: dict[str, Any] = {
                    "x": x,
                    "y": y,
                    "z": z,
                    "n": str(record.get("name") or record.get("nameEn") or ""),
                    "id": int(record.get("radarBoxId", 0)),
                }
                if "owned" in entity.metadata:
                    container_payload["o"] = bool(entity.metadata["owned"])
                if "category" in entity.metadata:
                    container_payload["d"] = int(entity.metadata["category"])
                if "type" in entity.metadata:
                    container_payload["t"] = int(entity.metadata["type"])
                children: list[dict[str, Any]] = []
                pending_children = list(entity.metadata.get("children", []))
                listed_children = {
                    int(item["child_id"])
                    for item in pending_children
                    if isinstance(item, dict) and "child_id" in item
                }
                for child_entity in self.entities.values():
                    if (
                        child_entity.alive
                        and child_entity.parent_id == entity.entity_id
                        and child_entity.entity_id not in listed_children
                    ):
                        pending_children.append(
                            {
                                "slot": child_entity.metadata.get("slot"),
                                "child_id": child_entity.entity_id,
                                "anchors": {},
                            }
                        )
                        listed_children.add(child_entity.entity_id)
                for child in pending_children:
                    child_id = int(child["child_id"])
                    child_entity = self.entities.get(child_id)
                    child_resolution = (
                        child_entity.item_resolution
                        if child_entity is not None
                        else None
                    )
                    if (
                        child_resolution is None
                        or child_resolution.status != "matched"
                        or child_resolution.record is None
                    ):
                        unmapped_items.append(
                            {
                                "entityId": child_id,
                                "containerId": entity.entity_id,
                                "slot": child.get("slot"),
                                "resolution": (
                                    child_resolution.to_dict()
                                    if child_resolution
                                    else None
                                ),
                            }
                        )
                        continue
                    child_record = child_resolution.record
                    child_payload: dict[str, Any] = {
                        "n": str(
                            child_record.get("name")
                            or child_record.get("nameEn")
                            or ""
                        )
                    }
                    if "value" in child_entity.metadata:
                        child_payload["v"] = int(child_entity.metadata["value"])
                    if child.get("slot") is not None:
                        child_payload["l"] = int(child["slot"])
                    children.append(child_payload)
                if children:
                    container_payload["ci"] = children
                ez["c"].append(container_payload)

        return ProjectionResult(
            ezdata=ez,
            unmapped_items=tuple(unmapped_items),
            unmapped_containers=tuple(unmapped_containers),
            unclassified_characters=tuple(unclassified),
            unknown_entities=tuple(unknown_entities),
        )

    def snapshot(self) -> dict[str, Any]:
        return {
            "revision": self.revision,
            "removedEntities": self.removed_entities,
            "unknownProperties": self.unknown_properties,
            "entities": [
                entity.to_dict()
                for entity in sorted(
                    self.entities.values(), key=lambda item: item.entity_id
                )
            ],
        }


def _load_mapper(resource_dir: str | Path | None) -> ResourceMapper | None:
    if resource_dir is None:
        return None
    return ResourceMapper.from_directory(resource_dir)


def _print_json(value: Any) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    json.dump(value, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", help="JSONL file of StateEvent objects")
    parser.add_argument("--resource-dir")
    parser.add_argument("--map", dest="map_name", required=True)
    parser.add_argument("--local-id", type=int)
    parser.add_argument("--snapshot-output")
    parser.add_argument("--ezdata-output")
    parser.add_argument("--result-output")
    args = parser.parse_args(argv)
    try:
        projection = StateProjection(_load_mapper(args.resource_dir))
        with Path(args.events).open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    event = StateEvent.from_dict(json.loads(line))
                    projection.apply(event)
                except (StateError, ValueError, TypeError, json.JSONDecodeError) as exc:
                    raise StateError(f"line {line_number}: {exc}") from exc
        result = projection.build_ezdata(
            args.map_name,
            local_entity_id=args.local_id,
        )
        if args.snapshot_output:
            Path(args.snapshot_output).write_text(
                json.dumps(projection.snapshot(), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        if args.ezdata_output:
            Path(args.ezdata_output).write_bytes(encode_ez(result.ezdata))
        if args.result_output:
            Path(args.result_output).write_text(
                json.dumps(result.to_dict(), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        _print_json(result.to_dict())
        return 0
    except (OSError, EzdataError, ValueError, TypeError, StateError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
