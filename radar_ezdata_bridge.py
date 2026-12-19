#!/usr/bin/env python3
"""Project complete state-replay reports into verified Ezdata radar frames.

The upstream state replay supplies decoded actor state, equipment, inventory
and ground-item identities.  This bridge only performs the established
world-to-radar transform and Ezdata field projection; it never invents fields
whose wire meaning is still unverified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterable

from ezdata_schema import (
    EzdataError,
    RadarTransformConfig,
    decode_ez,
    encode_ez,
    world_to_radar,
)


SCHEMA_NAME = "Ezdata.ez"
T7_HEADWEAR_ID = 301120001
UNPROJECTED_PLAYER_FIELDS = {
    "st": "complete UI posture/downed mapping is not verified",
    "ae": "replicated source and consumer meaning are unresolved",
    "al": "catalog quality is not a verified penetration level",
    "am": "maximum magazine capacity is not observed as replicated state",
    "kill": "no explicit PlayerState kill-field update in this capture",
    "c": "consumer team color mapping is unresolved",
    "aim": "projected only when an explicit aiming observation exists",
}


@dataclass(frozen=True)
class ProjectedFrame:
    packet: int
    seconds: float
    ezdata: dict[str, Any]
    details: dict[str, Any]
    diagnostics: dict[str, int]


def _upstream_module():
    here = Path(__file__).resolve().parent
    for upstream in (here, here.parent / "upstream_ref"):
        if (upstream / "uagame_radar_replay.py").exists():
            if str(upstream) not in sys.path:
                sys.path.insert(0, str(upstream))
            break
    import uagame_radar_replay  # type: ignore

    return uagame_radar_replay


def _finite_float(value: Any) -> float | None:
    if type(value) is bool or not isinstance(value, (int, float)):
        return None
    result = float(value)
    return result if math.isfinite(result) else None


def _uint32(value: Any) -> int | None:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        return None
    return value


def _nonnegative_int(value: Any) -> int | None:
    if type(value) is not int or value < 0:
        return None
    return value


def _put_float(target: dict[str, Any], key: str, value: Any) -> None:
    parsed = _finite_float(value)
    if parsed is not None:
        target[key] = parsed


def _put_uint32(target: dict[str, Any], key: str, value: Any) -> None:
    parsed = _uint32(value)
    if parsed is not None:
        target[key] = parsed


def _put_bool(target: dict[str, Any], key: str, value: Any) -> None:
    if type(value) is bool:
        target[key] = value


def _put_text(target: dict[str, Any], key: str, value: Any) -> None:
    if isinstance(value, str) and value:
        target[key] = value


def _synthetic_read_times(udp_source: Path):
    def read_times(_path: Path) -> list[SimpleNamespace]:
        times: dict[int, float] = {}
        with udp_source.open("r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                row = json.loads(line)
                packet = _uint32(row.get("packet_index"))
                if packet is not None:
                    times[packet] = float(packet)
        if not times:
            raise ValueError("UDP JSONL has no packet_index values")
        return [
            SimpleNamespace(index=packet, timestamp=timestamp)
            for packet, timestamp in sorted(times.items())
        ]

    return read_times


def load_replay(
    report_dir: Path,
    timing_capture: Path | None = None,
) -> tuple[Any, str]:
    """Load the upstream replay, including UDP-only reports with synthetic time."""
    module = _upstream_module()
    summary = json.loads((report_dir / "summary.json").read_text(encoding="utf-8"))
    source = Path(summary["source"])
    if timing_capture is not None:
        capture = timing_capture.resolve()
        if not capture.exists():
            raise ValueError(f"timing capture does not exist: {capture}")
        original = module.read_pcap
        module.read_pcap = lambda _path: original(capture)
        try:
            replay = module.Replay(report_dir)
        finally:
            module.read_pcap = original
        return replay, "pcap_timestamps"
    if source.suffix.lower() in (".pcap", ".pcapng"):
        return module.Replay(report_dir), "pcap_timestamps"
    udp_source = source if source.is_absolute() else Path.cwd() / source
    if not udp_source.exists():
        alt = report_dir / source
        if alt.exists():
            udp_source = alt
    if not udp_source.exists():
        raise ValueError(f"replay source does not exist: {source}")
    original = module.read_pcap
    module.read_pcap = _synthetic_read_times(udp_source)
    try:
        replay = module.Replay(report_dir)
    finally:
        module.read_pcap = original
    return replay, "synthetic_packet_index"


def _project_player(
    player: dict[str, Any],
    map_name: str,
    transform: RadarTransformConfig,
) -> tuple[dict[str, Any] | None, str | None]:
    position = player.get("position")
    if not isinstance(position, list) or len(position) != 3:
        return None, "missing_position"
    world = tuple(_finite_float(value) for value in position)
    if any(value is None for value in world):
        return None, "nonfinite_position"
    heading = _finite_float(player.get("yaw"))
    x, y, z, direction = world_to_radar(
        map_name,
        world,  # type: ignore[arg-type]
        0.0 if heading is None else heading,
        transform,
    )
    payload: dict[str, Any] = {"x": x, "y": y, "z": z, "e": direction}
    _put_text(payload, "n", player.get("name"))
    _put_float(payload, "h", player.get("hp_ratio"))
    _put_uint32(payload, "t", player.get("team_actor_guid"))
    _put_uint32(payload, "d", player.get("distance"))
    _put_text(payload, "w", player.get("weapon"))
    _put_bool(payload, "aim", player.get("aim"))
    _put_uint32(payload, "an", player.get("ammo"))
    _put_bool(payload, "ai", player.get("ai"))
    _put_bool(payload, "bs", player.get("boss"))
    _put_uint32(payload, "id", player.get("id"))

    for source_key, level_key, current_key, maximum_key in (
        ("helmet", "hl", "hh", "mhh"),
        ("body_armor", "bl", "bh", "mbh"),
    ):
        armor = player.get(source_key)
        if not isinstance(armor, dict):
            continue
        _put_uint32(payload, level_key, armor.get("armor_level"))
        _put_float(payload, current_key, armor.get("raw_durability"))
        _put_float(payload, maximum_key, armor.get("raw_durability_max"))

    devices = player.get("thermal_devices")
    if isinstance(devices, list):
        attached = [
            item for item in devices
            if isinstance(item, dict) and isinstance(item.get("thermal_attachment"), dict)
        ]
        if any(item.get("catalog_id") == T7_HEADWEAR_ID for item in attached):
            payload["t7"] = True
        if any(item.get("thermal_device_type") == "scope" for item in attached):
            payload["tm"] = True
    return payload, None


def _project_ground_item(
    row: dict[str, Any],
    map_name: str,
    transform: RadarTransformConfig,
) -> tuple[dict[str, Any] | None, dict[str, Any], str | None]:
    item = row.get("item")
    metadata = {
        "actor_guid": row.get("actor_guid"),
        "catalog_id": row.get("catalog_id"),
        "persistent_instance_id": row.get("persistent_instance_id"),
        "identity_status": row.get("identity_status"),
        "identity_source": row.get("identity_source"),
        "name_source": row.get("name_source"),
        "value_source": row.get("value_source"),
    }
    if not isinstance(item, dict):
        return None, metadata, "missing_item"
    world = tuple(_finite_float(item.get(key)) for key in ("x", "y", "z"))
    if any(value is None for value in world):
        return None, metadata, "nonfinite_item_position"
    x, y, z, _ = world_to_radar(
        map_name,
        world,  # type: ignore[arg-type]
        0.0,
        transform,
    )
    payload: dict[str, Any] = {"x": x, "y": y, "z": z}
    _put_text(payload, "n", item.get("n"))
    _put_uint32(payload, "l", item.get("l"))
    _put_uint32(payload, "v", item.get("v"))
    _put_uint32(payload, "d", item.get("d"))
    _put_uint32(payload, "id", item.get("id"))
    metadata["draw_kind"] = item.get("id")
    return payload, metadata, None


def project_frame(
    replay: Any,
    packet: int,
    *,
    transform: RadarTransformConfig = RadarTransformConfig(),
) -> ProjectedFrame:
    frame = replay.frame(packet)
    map_name = str(frame.get("map") or "")
    ezdata: dict[str, Any] = {
        "s": _uint32(frame.get("packet")) or 0,
        "m": map_name,
        "f": [],
        "em": [],
        "i": [],
    }
    diagnostics = {
        "players": 0,
        "locals": 0,
        "friendly": 0,
        "enemy": 0,
        "unclassified": 0,
        "invalid_player_position": 0,
        "ground_items": 0,
        "invalid_ground_item_position": 0,
        "corpses": len(frame.get("corpses") or []),
        "unprojected_containers": len(frame.get("containers") or []),
        "duplicate_local_players": 0,
    }
    details: dict[str, Any] = {
        "ground_item_identity": [],
        "corpses": frame.get("corpses") or [],
        "unclassified_players": [],
        "unprojected_containers": frame.get("containers") or [],
    }
    local_seen = False
    for player in frame.get("players") or []:
        diagnostics["players"] += 1
        payload, error = _project_player(player, map_name, transform)
        if payload is None:
            diagnostics["invalid_player_position"] += 1
            details["unclassified_players"].append({
                "actor_guid": player.get("id"),
                "reason": error,
            })
            continue
        if player.get("local") is True:
            diagnostics["locals"] += 1
            if not local_seen:
                ezdata["loc"] = payload
                local_seen = True
            else:
                diagnostics["duplicate_local_players"] += 1
            continue
        if player.get("ai") is True:
            ezdata["em"].append(payload)
            diagnostics["enemy"] += 1
        elif player.get("teammate") is True:
            ezdata["f"].append(payload)
            diagnostics["friendly"] += 1
        elif player.get("teammate") is False:
            ezdata["em"].append(payload)
            diagnostics["enemy"] += 1
        else:
            diagnostics["unclassified"] += 1
            details["unclassified_players"].append({
                "actor_guid": player.get("id"),
                "ai": player.get("ai"),
                "teammate": player.get("teammate"),
                "team_actor_guid": player.get("team_actor_guid"),
                "reason": "team_assignment_unknown",
            })

    for row in frame.get("ground_items") or []:
        diagnostics["ground_items"] += 1
        payload, metadata, error = _project_ground_item(row, map_name, transform)
        if payload is None:
            diagnostics["invalid_ground_item_position"] += 1
            metadata["reason"] = error
            details["ground_item_identity"].append(metadata)
            continue
        ezdata["i"].append(payload)
        details["ground_item_identity"].append(metadata)
    return ProjectedFrame(
        packet=int(frame.get("packet", packet)),
        seconds=float(frame.get("seconds", 0.0)),
        ezdata=ezdata,
        details=details,
        diagnostics=diagnostics,
    )


def select_packets(replay: Any, explicit: Iterable[int] = ()) -> list[int]:
    values = sorted({int(value) for value in explicit})
    if values:
        outside = [value for value in values if not replay.start <= value <= replay.end]
        if outside:
            raise ValueError(f"packet outside replay range: {outside[0]}")
        return values
    event_packets = {
        int(event[0]) for event in replay.events
        if replay.start <= event[0] <= replay.end
    }
    event_packets.update((int(replay.start), int(replay.end)))
    return sorted(event_packets)


def _encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("varint must be nonnegative")
    output = bytearray()
    while value >= 0x80:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def write_frames(
    replay: Any,
    packets: list[int],
    output_dir: Path,
    *,
    timing_source: str,
    raw_packets: set[int] | None = None,
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_packets = raw_packets or set()
    stream_path = output_dir / "ezdata.ezstream"
    frames_path = output_dir / "frames.jsonl"
    stream_hash = hashlib.sha256()
    frames_hash = hashlib.sha256()
    totals: dict[str, int] = {}
    maps: set[str] = set()
    first_packet = last_packet = None
    selected_set = set(packets)
    raw_set = raw_packets | (selected_set if len(selected_set) == 1 else set())
    raw_hashes: dict[str, str] = {}

    with stream_path.open("wb") as stream, frames_path.open(
        "wb"
    ) as frames:
        for packet in packets:
            projected = project_frame(replay, packet)
            raw = encode_ez(projected.ezdata)
            decoded = decode_ez(raw)
            if encode_ez(decoded) != raw:
                raise EzdataError(f"Ezdata round-trip mismatch at packet {packet}")
            record = _encode_varint(len(raw)) + raw
            stream.write(record)
            stream_hash.update(record)
            row = {
                "packet": projected.packet,
                "seconds": projected.seconds,
                "ezdata": decoded,
                "details": projected.details,
                "diagnostics": projected.diagnostics,
            }
            encoded = (
                json.dumps(row, ensure_ascii=False, separators=(",", ":"))
                + "\n"
            ).encode("utf-8")
            frames.write(encoded)
            frames_hash.update(encoded)
            for key, value in projected.diagnostics.items():
                totals[key] = totals.get(key, 0) + value
            maps.add(projected.ezdata["m"])
            first_packet = projected.packet if first_packet is None else first_packet
            last_packet = projected.packet
            if packet in raw_set:
                raw_dir = output_dir / "snapshots"
                raw_dir.mkdir(exist_ok=True)
                raw_file = raw_dir / f"ezdata-{packet}.ez"
                raw_file.write_bytes(raw)
                raw_hashes[str(packet)] = hashlib.sha256(raw).hexdigest()
        if len(selected_set) == 1:
            packet = next(iter(selected_set))
            (output_dir / "ezdata.ez").write_bytes(
                (output_dir / "snapshots" / f"ezdata-{packet}.ez").read_bytes()
            )
            raw_hashes["ezdata.ez"] = raw_hashes[str(packet)]

    return {
        "schema": SCHEMA_NAME,
        "frameCount": len(packets),
        "eventPacketCount": len({
            int(event[0]) for event in replay.events
            if replay.start <= event[0] <= replay.end
        }),
        "allEventPacketCount": len({int(event[0]) for event in replay.events}),
        "firstPacket": first_packet,
        "lastPacket": last_packet,
        "maps": sorted(maps),
        "timingSource": timing_source,
        "encoding": {
            "ezstream": "unsigned varint byte length followed by Ezdata.ez protobuf",
            "jsonl": "ezdata is the exact object encoded into the protobuf",
        },
        "artifacts": {
            "ezstream": "ezdata.ezstream",
            "ezstreamSha256": stream_hash.hexdigest(),
            "frames": "frames.jsonl",
            "framesSha256": frames_hash.hexdigest(),
            "rawHashes": raw_hashes,
        },
        "totals": totals,
        "projection": {
            "field_origin": {
                "x/y/z/e": "world_to_radar(position_cm, yaw_degrees)",
                "n": "verified actor name",
                "h": "verified body_part_ratio only; raw body_part_sum stays in reports",
                "t": "team_actor_guid, never team_index",
                "d": "observed distance in metres",
                "w": "verified current weapon catalog name",
                "aim": "explicit aiming observation",
                "an": "observed remaining ammunition",
                "ai": "verified character classification",
                "bs": "verified boss classification",
                "hl/bl": "verified helmet/body armor protection level",
                "hh/bh": "raw armor durability",
                "mhh/mbh": "explicitly observed armor durability maximum",
                "t7/tm": "explicitly attached T7 headwear / thermal scope",
                "id": "session actor NetGUID",
            },
            "ground_item": {
                "i.id": "draw kind (5 for ground loot), never catalog_id",
                "catalog_id": "retained in frames.jsonl details.ground_item_identity",
                "actor_guid": "retained in frames.jsonl details.ground_item_identity",
            },
            "not_projected": UNPROJECTED_PLAYER_FIELDS,
            "containers": "kept in details.unprojected_containers until fields have verified identities",
            "corpses": "kept in details.corpses; not mislabeled as map containers",
        },
        "qualification": (
            "Frame fields are explicit observations. Missing values remain missing. "
            "Synthetic timing uses packet indices as seconds for seek ordering, not capture time. "
            "JSONL carries the exact decoded protobuf message; proto3 omits empty repeated fields "
            "and quantizes floats to float32."
            if timing_source == "synthetic_packet_index"
            else "Frame fields are explicit observations. Missing values remain missing. "
            "JSONL carries the exact decoded protobuf message; proto3 omits empty repeated fields "
            "and quantizes floats to float32."
        ),
    }


def build_timeline(
    report_dir: Path,
    output_dir: Path,
    *,
    timing_capture: Path | None = None,
    packets: Iterable[int] = (),
    raw_packets: Iterable[int] = (),
) -> dict[str, Any]:
    """Project an existing verified state report into an Ezdata protobuf stream."""
    report_dir = report_dir.resolve()
    output_dir = output_dir.resolve()
    if report_dir == output_dir:
        raise ValueError("--output-dir must differ from --report-dir")
    explicit_packets = [int(value) for value in packets]
    raw_values = [int(value) for value in raw_packets]
    replay, timing_source = load_replay(report_dir, timing_capture)
    if explicit_packets:
        selected = select_packets(replay, [*explicit_packets, *raw_values])
    else:
        selected = select_packets(replay)
        if raw_values:
            raw_selection = select_packets(replay, raw_values)
            selected = sorted(set(selected) | set(raw_selection))
    manifest = write_frames(
        replay,
        selected,
        output_dir,
        timing_source=timing_source,
        raw_packets=set(raw_values),
    )
    summary = json.loads((report_dir / "summary.json").read_text(encoding="utf-8"))
    manifest.update({
        "sourceReport": str(report_dir),
        "source": summary.get("source"),
        "sourceSha256": summary.get("source_sha256"),
        "capture": summary.get("tcp_catalog_capture"),
        "catalogBindings": summary.get("catalog_bindings"),
    })
    if timing_capture is not None:
        manifest["timingCapture"] = str(timing_capture.resolve())
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--timing-capture",
        type=Path,
        help="original PCAP used for frame timestamps when the report source is UDP JSONL",
    )
    parser.add_argument(
        "--packet",
        type=int,
        action="append",
        default=[],
        help="packet index to project; repeatable; default is every event packet",
    )
    parser.add_argument(
        "--raw-packet",
        type=int,
        action="append",
        default=[],
        help="also write snapshots/ezdata-PACKET.ez",
    )
    args = parser.parse_args(argv)
    try:
        manifest = build_timeline(
            args.report_dir,
            args.output_dir,
            timing_capture=args.timing_capture,
            packets=args.packet,
            raw_packets=args.raw_packet,
        )
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        json.dump(manifest, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0
    except (OSError, ValueError, EzdataError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
