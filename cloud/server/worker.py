"""Per-room streaming adapter for the Arena PCAP parser.

The OpenWrt collector sends selected Ethernet frames.  This worker tolerantly
reassembles TGCP just far enough to recover the allocated UDP port/key, then
feeds authenticated UDP plaintext into the repository's existing decoders.
"""
from __future__ import annotations

import argparse
import base64
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import time


def parse_time(value: object) -> float:
    if not isinstance(value, str):
        return time.time()
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return time.time()


def contiguous(segments: list[tuple[int, bytes]]) -> bytes:
    if not segments:
        return b""
    rows = sorted(segments)
    output = bytearray()
    next_sequence = rows[0][0]
    for sequence, payload in rows:
        if sequence > next_sequence:
            break
        overlap = max(0, next_sequence - sequence)
        if overlap < len(payload):
            output.extend(payload[overlap:])
            next_sequence = sequence + len(payload)
    return bytes(output)


class ArenaRoom:
    def __init__(self, root: Path, catalog_path: Path, tgcp_port: int | None):
        self.root = root.resolve()
        sys.path.insert(0, str(self.root))

        from packet_parser import DLT_EN10MB, parse_packet
        from tgcp_kind2_decrypt import (
            TGCP_BUSINESS,
            TGCP_CLIENT_HELLO,
            TGCP_FIXED_HEADER,
            TGCP_PREFIX,
            TGCP_SERVER_HELLO,
            TgcpFrame,
            aes_key_material_candidate,
            decrypt_body,
            server_hello_key,
        )
        from ue4_aesgcm_decrypt import decrypt_datagram, derive_key

        self.DLT_EN10MB = DLT_EN10MB
        self.parse_packet = parse_packet
        self.TGCP_BUSINESS = TGCP_BUSINESS
        self.TGCP_CLIENT_HELLO = TGCP_CLIENT_HELLO
        self.TGCP_FIXED_HEADER = TGCP_FIXED_HEADER
        self.TGCP_PREFIX = TGCP_PREFIX
        self.TGCP_SERVER_HELLO = TGCP_SERVER_HELLO
        self.TgcpFrame = TgcpFrame
        self.aes_key_material_candidate = aes_key_material_candidate
        self.decrypt_body = decrypt_body
        self.server_hello_key = server_hello_key
        self.decrypt_datagram = decrypt_datagram
        self.derive_key = derive_key

        self.tgcp_port = tgcp_port
        self.flows: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = defaultdict(list)
        self.flow_bytes: dict[tuple[str, int, str, int], int] = defaultdict(int)
        self.sessions: dict[tuple[tuple[str, int], tuple[str, int]], dict] = {}
        self.packet_index = 0
        self.packet_times: dict[int, float] = {}
        self.udp_rows: list[dict] = []
        self.material = None
        self.transport_key = None
        self.dirty = False
        self.last_build = 0.0
        self.last_snapshot = self.empty("WAITING_MATCH")
        self.temp = tempfile.TemporaryDirectory(prefix="arena-room-")
        self.work = Path(self.temp.name)
        self.catalog_path = catalog_path.resolve()
        document = json.loads(self.catalog_path.read_text(encoding="utf-8")) if self.catalog_path.is_file() else []
        self.catalog = document if isinstance(document, list) else document.get("rows", document.get("items", []))

    def empty(self, status: str, error: str | None = None) -> dict:
        result = {
            "status": status,
            "coords": "world_cm",
            "map": "Farmland_715_Main",
            "players": [],
            "corpses": [],
            "containers": [],
            "ground_items": [],
            "_capture_udp_port": self.material.port if self.material else 0,
        }
        if error:
            result["parser_error"] = error[:240]
        return result

    @staticmethod
    def session_key(packet) -> tuple[tuple[str, int], tuple[str, int]]:
        endpoints = sorted(((packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)))
        return endpoints[0], endpoints[1]

    def complete_frames(self, data: bytes, direction: str):
        frames = []
        offset = 0
        while len(data) - offset >= self.TGCP_FIXED_HEADER:
            if data[offset:offset + 2] != self.TGCP_PREFIX:
                break
            command = struct.unpack_from(">H", data, offset + 6)[0]
            sequence = struct.unpack_from(">I", data, offset + 9)[0]
            header_length, body_length = struct.unpack_from(">II", data, offset + 13)
            total = header_length + body_length
            if not self.TGCP_FIXED_HEADER <= header_length <= 65536 or total > 16 * 1024 * 1024:
                break
            if offset + total > len(data):
                break
            header = data[offset:offset + header_length]
            body = data[offset + header_length:offset + total]
            frames.append(self.TgcpFrame(direction, command, sequence, header, body))
            offset += total
        return frames

    def tcp(self, packet) -> None:
        if self.tgcp_port and self.tgcp_port not in (packet.src_port, packet.dst_port):
            return
        flow = (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)
        if self.flow_bytes[flow] >= 8 * 1024 * 1024:
            return
        self.flows[flow].append((packet.tcp_seq, packet.payload))
        self.flow_bytes[flow] += len(packet.payload)
        session_id = self.session_key(packet)
        state = self.sessions.setdefault(session_id, {"server_flow": None, "key": None, "seen": set()})

        for candidate in (flow, (flow[2], flow[3], flow[0], flow[1])):
            data = contiguous(self.flows.get(candidate, []))
            if len(data) < self.TGCP_FIXED_HEADER or not data.startswith(self.TGCP_PREFIX):
                continue
            probe = self.complete_frames(data, "unknown")
            if not probe:
                continue
            first = probe[0].command
            if first == self.TGCP_SERVER_HELLO:
                state["server_flow"] = candidate
            direction = "s2c" if candidate == state["server_flow"] else "c2s"
            frames = self.complete_frames(data, direction)
            if direction == "s2c" and frames and frames[0].command == self.TGCP_SERVER_HELLO and state["key"] is None:
                try:
                    state["key"] = self.server_hello_key(frames[0])
                except ValueError:
                    continue
            if state["key"] is None:
                continue
            for frame in frames:
                marker = (direction, frame.command, frame.sequence, len(frame.header), len(frame.body))
                if marker in state["seen"] or not frame.body:
                    continue
                state["seen"].add(marker)
                try:
                    plain = self.decrypt_body(state["key"], frame.body)
                except ValueError:
                    continue
                material = self.aes_key_material_candidate(frame, plain)
                if material is None:
                    continue
                if self.material is None or (material.port, material.aes_key_str) != (self.material.port, self.material.aes_key_str):
                    self.material = material
                    self.transport_key = self.derive_key(material.aes_key_str)
                    self.udp_rows.clear()
                    self.packet_times.clear()
                    self.dirty = True

    def udp(self, packet) -> None:
        if self.material is None or self.transport_key is None or self.material.port not in (packet.src_port, packet.dst_port):
            return
        direction = "c2s" if packet.dst_port == self.material.port else "s2c"
        item = self.decrypt_datagram(packet.payload, self.transport_key, direction, packet.index)
        if item is None:
            return
        self.udp_rows.append({
            "packet_index": item.packet_index,
            "direction": item.direction,
            "handler_bit_offset": item.handler_bit_offset,
            "prefix_hex": item.prefix.hex(),
            "iv_hex": item.iv.hex(),
            "plaintext_bits": item.plaintext_bits,
            "plaintext_hex": item.plaintext.hex(),
        })
        self.packet_times[item.packet_index] = packet.timestamp
        self.dirty = True

    def frame(self, event: dict) -> None:
        try:
            raw = base64.b64decode(event["frame_base64"], validate=True)
        except (KeyError, ValueError):
            return
        if not raw or len(raw) > 65535:
            return
        self.packet_index += 1
        packet = self.parse_packet(raw, parse_time(event.get("logged_at")), len(raw), self.DLT_EN10MB, self.packet_index)
        if packet is None or not packet.payload:
            return
        if packet.protocol == "TCP":
            self.tcp(packet)
        elif packet.protocol == "UDP":
            self.udp(packet)

    def build(self) -> dict:
        if not self.udp_rows:
            return self.empty("WAITING_UDP" if self.material else "WAITING_MATCH")

        from uagame_ammo import build_report as ammo_report
        from uagame_client_content import replay as replay_client_content
        from uagame_client_movement import build_report as movement_report
        from uagame_content_probe import replay as replay_content
        from uagame_entity_classification import build_report as entity_report
        from uagame_equipment import build_report as equipment_report
        from uagame_exports import replay as replay_exports
        from uagame_extended_state import build_report as extended_report, identity_report
        from uagame_ground_items import build_report as ground_items_report
        from uagame_helmet_switch import build_report as helmet_switch_report
        from uagame_inventory_common import build_report as common_report
        from uagame_inventory_drop import build_report as drop_report
        from uagame_inventory_state import build_report as inventory_report
        from uagame_observations import build_report as observations_report
        from uagame_radar_replay import Replay
        from uagame_runtime_ids import load_jsonl
        from uagame_state_replay import join_ammo_ownership

        build = self.work / "build"
        shutil.rmtree(build, ignore_errors=True)
        build.mkdir()
        udp = build / "udp.jsonl"
        udp.write_text("".join(json.dumps(row, separators=(",", ":")) + "\n" for row in self.udp_rows), encoding="utf-8")
        exports = build / "exports.jsonl"
        content = build / "content.jsonl"
        client = build / "client-content.jsonl"
        replay_exports(udp, exports)
        replay_content(udp, content)
        replay_client_content(udp, content, client)
        # load_jsonl yields a generator; every builder consumes its own pass.
        movement = movement_report(load_jsonl(exports), load_jsonl(client))
        ammo = ammo_report(load_jsonl(exports), load_jsonl(content))
        inventory = inventory_report(load_jsonl(exports), load_jsonl(content))
        helmet = helmet_switch_report(load_jsonl(exports), load_jsonl(content), inventory)
        common = common_report(load_jsonl(exports), load_jsonl(content))
        drops = drop_report(load_jsonl(exports), load_jsonl(content), inventory["events"], inventory["lifecycle"])
        extended = extended_report(load_jsonl(exports), load_jsonl(content))
        identity = identity_report(extended["events"], extended["lifecycle"])
        local_teams = {row["team_actor_guid"] for row in identity["links"] if row["is_local"] and row["team_membership_verified"]}
        entities = entity_report(load_jsonl(exports), load_jsonl(content), local_team_actor_guid=next(iter(local_teams)) if len(local_teams) == 1 else None)
        ammo["events"] = join_ammo_ownership(ammo["events"], inventory["events"], inventory["lifecycle"])
        observations = observations_report(extended, inventory, None)
        equipment = equipment_report(inventory, None, helmet, extended, {int(row["id"]): row for row in self.catalog})
        ground = ground_items_report(drops, None, inventory, extended, load_jsonl(content))
        binding = {"bindings": [], "catalog_source": None}
        documents = {
            "summary": {"source": "live-room"},
            "identity": identity,
            "entities": entities,
            "local-movement": movement,
            "character-state": {"events": entities["character_state_events"], "qualification": entities["character_state_qualification"]},
            "observations": observations,
            "extended-state": extended,
            "ammo": ammo,
            "equipment": equipment,
            "catalog-bindings": binding,
            "inventory": inventory,
            "inventory-common": common,
            "ground-items": ground,
        }
        replay = Replay(documents=documents, times=self.packet_times, catalog=self.catalog)
        result = replay.frame(max(self.packet_times))
        result.update(status="LIVE", coords="world_cm", _capture_udp_port=self.material.port)
        return result

    def consume(self, message: dict) -> dict:
        if message.get("tick"):
            return self.refresh()
        for event in message.get("events", []):
            if isinstance(event, dict) and event.get("event") == "pcap_frame":
                self.frame(event)
        return self.refresh()

    def refresh(self) -> dict:
        now = time.monotonic()
        if self.dirty and now - self.last_build >= 1.5:
            try:
                self.last_snapshot = self.build()
                self.dirty = False
                self.last_build = now
            except Exception as error:
                status = "WAITING_VALID_DATA" if self.material else "WAITING_MATCH"
                self.last_snapshot = self.empty(status, f"{type(error).__name__}: {error}")
        self.last_snapshot["_capture_udp_port"] = self.material.port if self.material else 0
        return self.last_snapshot


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--tgcp-port", type=int, default=0, help="0 accepts any TGCP TCP port")
    args = parser.parse_args()
    room = ArenaRoom(args.root, args.catalog, args.tgcp_port or None)
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print('{"ready":true}', flush=True)
    for line in sys.stdin:
        if len(line) > 1048577:
            break
        try:
            message = json.loads(line)
            result = room.consume(message)
        except (json.JSONDecodeError, TypeError, ValueError, KeyError) as error:
            result = room.empty("WAITING_VALID_DATA", str(error))
        print(json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
