#!/usr/bin/env python3
"""End-to-end authenticated payload -> actors/items/containers -> Ezdata.

The pipeline is deliberately conservative: packet framing, exports, partial
chains, object spawns, movement and catalog anchors are decoded.  RepLayout
fields without a matching schema remain exact raw content blocks and are
reported as unresolved instead of being guessed.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ezdata_schema import encode_ez
from path_catalog import PathCatalog
from replication_content import (
    ContentBlock,
    LogicalBunch,
    ObjectReference,
    ReplicationSession,
    SpawnPrefix,
    consume_must_map,
    read_content_blocks,
    read_spawn_prefix,
)
from replication_packets import (
    PacketBitReader,
    PacketBitstreamError,
    ReplicationBunch,
    ReplicationPacket,
    decode_packet,
)
from replication_layout import (
    DecodedLayout,
    LayoutError,
    LayoutSchemaRegistry,
    decode_rep_layout,
)
from repl_parser import PathResolver, RepRecord, parse_root_stream
from resource_mapping import ResourceMapper
from state_projection import (
    EntityKind,
    ProjectionResult,
    StateError,
    StateEvent,
    StateProjection,
    classify_entity_paths,
)


@dataclass
class ChannelBinding:
    actor_guid: int
    archetype_guid: int | None
    archetype_path: str | None
    archetype_reference: ObjectReference | None


@dataclass
class PipelineDiagnostics:
    packets: int = 0
    logical_bunches: int = 0
    spawns: int = 0
    spawns_with_transform: int = 0
    content_blocks: int = 0
    rep_layout_blocks: int = 0
    decoded_rep_layout_blocks: int = 0
    layout_fields: int = 0
    tagged_records: int = 0
    movement_records: int = 0
    raw_rep_layout_blocks: int = 0
    errors: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "packets": self.packets,
            "logicalBunches": self.logical_bunches,
            "spawns": self.spawns,
            "spawnsWithTransform": self.spawns_with_transform,
            "contentBlocks": self.content_blocks,
            "repLayoutBlocks": self.rep_layout_blocks,
            "decodedRepLayoutBlocks": self.decoded_rep_layout_blocks,
            "layoutFields": self.layout_fields,
            "taggedRecords": self.tagged_records,
            "movementRecords": self.movement_records,
            "rawRepLayoutBlocks": self.raw_rep_layout_blocks,
            "errors": self.errors,
        }


def resolve_object_path(
    guid: int | None,
    objects: dict[int, ObjectReference],
    catalog: PathCatalog | None,
    *,
    depth: int = 0,
) -> str | None:
    if guid is None or depth > 16:
        return None
    reference = objects.get(guid)
    if reference is None:
        return None
    if reference.path:
        return reference.path
    if reference.lookup_guid:
        return resolve_object_path(
            reference.lookup_guid, objects, catalog, depth=depth + 1
        )
    if reference.outer:
        return resolve_object_path(
            reference.outer, objects, catalog, depth=depth + 1
        )
    if catalog is not None:
        if reference.short_name_index is not None:
            found = catalog.lookup(reference.short_name_index)
            if found is not None and found["table"] != "stable_path":
                return str(found["value"])
        if reference.checksum is not None:
            # A checksum alone is not an identity anchor.  It is retained on
            # the ObjectReference, never searched loosely.
            return None
    return None


class ReplicationPipeline:
    def __init__(
        self,
        *,
        mapper: ResourceMapper | None = None,
        catalog: PathCatalog | None = None,
        schemas: LayoutSchemaRegistry | None = None,
    ) -> None:
        self.mapper = mapper
        self.catalog = catalog
        self.schemas = schemas
        self.state = StateProjection(mapper)
        self.session = ReplicationSession()
        self.channels: dict[tuple[str, int], ChannelBinding] = {}
        self.path_resolver = PathResolver(catalog)
        self.layout_state: dict[tuple[int, int, str], dict[str, Any]] = {}
        self.object_classes: dict[int, tuple[ObjectReference | None, str | None]] = {}
        self.diagnostics = PipelineDiagnostics()

    def _anchors_for(self, path: str | None) -> dict[str, str]:
        return {"asset_path": path} if path else {}

    def _spawn_and_transform(
        self,
        *,
        actor_id: int,
        archetype_guid: int | None,
        path: str | None,
        location: tuple[float, float, float] | None,
        rotation: tuple[float, float, float] | None,
        timestamp_ms: int | None,
    ) -> None:
        self.state.apply(
            StateEvent(
                kind="spawn",
                entity_id=actor_id,
                object_path=path,
                class_path=path,
                anchors=self._anchors_for(path),
                timestamp_ms=timestamp_ms,
                source={"archetypeGuid": archetype_guid},
            )
        )
        if location is not None:
            # Unreal FRotator is pitch, yaw, roll.  StateProjection stores a
            # separate heading so the source tuple stays unmodified.
            heading = rotation[1] if rotation is not None else None
            self.state.apply(
                StateEvent(
                    kind="movement",
                    entity_id=actor_id,
                    position=location,
                    rotation=rotation,
                    heading=heading,
                    timestamp_ms=timestamp_ms,
                    source={"source": "spawnPrefix"},
                )
            )
            self.diagnostics.spawns_with_transform += 1
        self.diagnostics.spawns += 1

    def _ingest_content(
        self,
        *,
        actor_id: int,
        binding: ChannelBinding,
        reader: PacketBitReader,
        timestamp_ms: int | None,
        channel: int,
    ) -> None:
        if reader.remaining == 0:
            return
        try:
            blocks = read_content_blocks(reader, direction=self.session.direction)
        except PacketBitstreamError as exc:
            self.diagnostics.errors.append(
                {
                    "stage": "content",
                    "channel": channel,
                    "error": str(exc),
                    "bit": reader.position,
                }
            )
            return
        for block_index, block in enumerate(blocks):
            self.diagnostics.content_blocks += 1
            block_dict = block.to_dict()
            if block.deleted:
                if block.object_guid not in (None, 0, actor_id):
                    self.state.apply(
                        StateEvent(
                            kind="remove",
                            entity_id=int(block.object_guid),
                            timestamp_ms=timestamp_ms,
                            source={"source": "contentDeletedBlock"},
                        )
                    )
                continue
            entity_id = actor_id
            identity_ref = binding.archetype_reference
            class_path = binding.archetype_path
            if not block.is_actor and block.object_guid:
                entity_id = int(block.object_guid)
                known_ref, known_path = self.object_classes.get(
                    entity_id, (None, None)
                )
                identity_ref = known_ref
                class_path = known_path
                if block.class_reference is not None:
                    identity_ref = block.class_reference
                    class_path = resolve_object_path(
                        block.class_guid, self.session.objects, self.catalog
                    )
                elif block.class_guid is not None:
                    identity_ref = self.session.objects.get(block.class_guid)
                    class_path = resolve_object_path(
                        block.class_guid, self.session.objects, self.catalog
                    )
                elif block.object_reference is not None:
                    identity_ref = block.object_reference
                    class_path = resolve_object_path(
                        int(block.object_guid), self.session.objects, self.catalog
                    )
                self.object_classes[entity_id] = (identity_ref, class_path)
                self.state.apply(
                    StateEvent(
                        kind="spawn",
                        entity_id=entity_id,
                        parent_id=actor_id,
                        object_path=class_path,
                        class_path=class_path,
                        anchors=self._anchors_for(class_path),
                        timestamp_ms=timestamp_ms,
                        source={"source": "contentSubobject"},
                    )
                )
            if block.has_rep_layout:
                self.diagnostics.rep_layout_blocks += 1
                schema = (
                    self.schemas.resolve(identity_ref, class_path)
                    if self.schemas is not None
                    else None
                )
                decoded: DecodedLayout | None = None
                state_key = (
                    actor_id,
                    entity_id,
                    schema.class_name if schema is not None else "",
                )
                if schema is not None:
                    try:
                        decoded = decode_rep_layout(
                            block.payload,
                            block.payload_bits,
                            schema,
                            previous=self.layout_state.get(state_key, {}),
                        )
                    except LayoutError as exc:
                        self.diagnostics.errors.append(
                            {
                                "stage": "repLayout",
                                "channel": channel,
                                "blockIndex": block_index,
                                "className": schema.class_name,
                                "payloadBit": block.payload_start_bit,
                                "error": str(exc),
                            }
                        )
                    else:
                        try:
                            for field_value in decoded.fields:
                                target_id = (
                                    entity_id
                                    if field_value.target == "self"
                                    else actor_id
                                )
                                target_path = (
                                    class_path
                                    if field_value.target == "self"
                                    else binding.archetype_path
                                )
                                self.state.apply_layout_field(
                                    field_value,
                                    entity_id=target_id,
                                    actor_id=actor_id,
                                    class_path=target_path,
                                    timestamp_ms=timestamp_ms,
                                    source={
                                        "channel": channel,
                                        "blockIndex": block_index,
                                        "payloadBit": block.payload_start_bit,
                                        "className": schema.class_name,
                                    },
                                )
                        except StateError as exc:
                            self.diagnostics.errors.append(
                                {
                                    "stage": "layoutState",
                                    "channel": channel,
                                    "blockIndex": block_index,
                                    "className": schema.class_name,
                                    "error": str(exc),
                                }
                            )
                        else:
                            next_state = dict(
                                self.layout_state.get(state_key, {})
                            )
                            next_state.update(
                                {
                                    item.name: item.value
                                    for item in decoded.fields
                                }
                            )
                            self.layout_state[state_key] = next_state
                            self.diagnostics.decoded_rep_layout_blocks += 1
                            self.diagnostics.layout_fields += len(decoded.fields)
                if decoded is None:
                    self.diagnostics.raw_rep_layout_blocks += 1
                    entity = self.state._entity(entity_id)
                    entity.metadata.setdefault("contentBlocks", []).append(
                        block_dict
                    )

    def _ingest_logical(
        self,
        logical: LogicalBunch,
        *,
        timestamp_ms: int | None,
    ) -> None:
        self.diagnostics.logical_bunches += 1
        direction = self.session.direction
        key = (direction, logical.channel)
        reader = PacketBitReader(logical.value, logical.bits)
        try:
            if logical.must_map:
                consume_must_map(reader)
            if logical.open:
                spawn = read_spawn_prefix(reader)
                archetype_path = resolve_object_path(
                    spawn.archetype_guid, self.session.objects, self.catalog
                )
                binding = ChannelBinding(
                    actor_guid=spawn.actor_guid,
                    archetype_guid=spawn.archetype_guid,
                    archetype_path=archetype_path,
                    archetype_reference=(
                        self.session.objects.get(spawn.archetype_guid)
                        if spawn.archetype_guid is not None
                        else None
                    ),
                )
                self.channels[key] = binding
                self._spawn_and_transform(
                    actor_id=spawn.actor_guid,
                    archetype_guid=spawn.archetype_guid,
                    path=archetype_path,
                    location=spawn.location,
                    rotation=spawn.rotation,
                    timestamp_ms=timestamp_ms,
                )
                self._ingest_content(
                    actor_id=spawn.actor_guid,
                    binding=binding,
                    reader=reader,
                    timestamp_ms=timestamp_ms,
                    channel=logical.channel,
                )
            else:
                binding = self.channels.get(key)
                if binding is not None:
                    # The content block itself may contain class references;
                    # the old binding only supplies actor and archetype IDs.
                    self._ingest_content(
                        actor_id=binding.actor_guid,
                        binding=binding,
                        reader=reader,
                        timestamp_ms=timestamp_ms,
                        channel=logical.channel,
                    )
                elif reader.remaining:
                    self.diagnostics.errors.append(
                        {
                            "stage": "content",
                            "channel": logical.channel,
                            "error": "content bunch has no open-channel binding",
                            "bit": 0,
                        }
                    )
        except (PacketBitstreamError, StateError) as exc:
            self.diagnostics.errors.append(
                {
                    "stage": "logical",
                    "channel": logical.channel,
                    "error": str(exc),
                    "bit": reader.position,
                }
            )
        if logical.close:
            self.channels.pop(key, None)

    def ingest_packet(
        self,
        packet: ReplicationPacket,
        *,
        direction: str = "s2c",
        timestamp_ms: int | None = None,
    ) -> None:
        if direction not in ("s2c", "c2s"):
            raise ValueError("direction must be s2c or c2s")
        self.session.direction = direction
        self.diagnostics.packets += 1
        logical_bunches = self.session.ingest_packet(packet)
        for logical in logical_bunches:
            self._ingest_logical(logical, timestamp_ms=timestamp_ms)

    def ingest_decrypted_payload(
        self,
        data: bytes,
        *,
        bit_length: int | None = None,
        direction: str = "s2c",
        timestamp_ms: int | None = None,
    ) -> None:
        packet = decode_packet(
            data,
            bit_length=bit_length,
            direction=direction,
        )
        if not packet.tiled:
            raise PacketBitstreamError("packet framing did not tile exactly")
        self.ingest_packet(packet, direction=direction, timestamp_ms=timestamp_ms)

    def ingest_records(
        self,
        records: list[RepRecord],
        *,
        actor_id: int | None,
        class_path: str | None,
        timestamp_ms: int | None = None,
    ) -> None:
        for record in records:
            self.state.apply_rep_record(
                record,
                actor_id=actor_id,
                class_path=class_path,
                timestamp_ms=timestamp_ms,
            )

    def ingest_tagged_stream(
        self,
        data: bytes,
        *,
        actor_id: int,
        class_path: str | None,
        bit_length: int | None = None,
        timestamp_ms: int | None = None,
    ) -> list[RepRecord]:
        """Decode the bounded 0x140146da0 tagged stream into actor state."""
        records = parse_root_stream(
            data,
            bit_length=bit_length,
            resolver=self.path_resolver,
            class_path=class_path,
        )
        self.diagnostics.tagged_records += len(records)
        self.diagnostics.movement_records += sum(
            record.movement is not None for record in records
        )
        self.ingest_records(
            records,
            actor_id=actor_id,
            class_path=class_path,
            timestamp_ms=timestamp_ms,
        )
        return records

    def build_ezdata(
        self,
        map_name: str,
        *,
        local_entity_id: int | None = None,
    ) -> ProjectionResult:
        return self.state.build_ezdata(
            map_name,
            local_entity_id=local_entity_id,
        )

    def summary(
        self,
        map_name: str,
        *,
        local_entity_id: int | None = None,
    ) -> dict[str, Any]:
        result = self.build_ezdata(map_name, local_entity_id=local_entity_id)
        return {
            "diagnostics": self.diagnostics.to_dict(),
            "reassembly": dict(self.session.reassembler.stats),
            "projection": result.to_dict(),
            "state": self.state.snapshot(),
        }


def _load_mapper(directory: str | None) -> ResourceMapper | None:
    return ResourceMapper.from_directory(directory) if directory else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?")
    parser.add_argument("--hex")
    parser.add_argument("--bit-length", type=int)
    parser.add_argument("--direction", choices=("s2c", "c2s"), default="s2c")
    parser.add_argument("--map", dest="map_name", required=True)
    parser.add_argument("--local-id", type=int)
    parser.add_argument("--resource-dir")
    parser.add_argument("--catalog")
    parser.add_argument("--schemas")
    parser.add_argument(
        "--payload-kind",
        choices=("packet", "tagged-root"),
        default="packet",
    )
    parser.add_argument("--actor-id", type=int)
    parser.add_argument("--class-path")
    parser.add_argument("--snapshot-output")
    parser.add_argument("--ezdata-output")
    args = parser.parse_args(argv)
    try:
        if (args.input is None) == (args.hex is None):
            raise ValueError("provide exactly one of INPUT or --hex")
        data = (
            bytes.fromhex(args.hex)
            if args.hex is not None
            else Path(args.input).read_bytes()
        )
        pipeline = ReplicationPipeline(
            mapper=_load_mapper(args.resource_dir),
            catalog=PathCatalog.load(args.catalog) if args.catalog else None,
            schemas=(
                LayoutSchemaRegistry.load(args.schemas) if args.schemas else None
            ),
        )
        if args.payload_kind == "tagged-root":
            if args.actor_id is None:
                raise ValueError("--actor-id is required for tagged-root")
            pipeline.ingest_tagged_stream(
                data,
                actor_id=args.actor_id,
                class_path=args.class_path,
                bit_length=args.bit_length,
            )
        else:
            pipeline.ingest_decrypted_payload(
                data,
                bit_length=args.bit_length,
                direction=args.direction,
            )
        summary = pipeline.summary(args.map_name, local_entity_id=args.local_id)
        if args.snapshot_output:
            Path(args.snapshot_output).write_text(
                json.dumps(summary, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        if args.ezdata_output:
            Path(args.ezdata_output).write_bytes(
                encode_ez(summary["projection"]["ezdata"])
            )
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        json.dump(summary, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0
    except (OSError, ValueError, PacketBitstreamError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
