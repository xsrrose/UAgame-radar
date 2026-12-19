"""Offline replay entry point for verified ammo and inventory state schemas."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from uagame_ammo import build_report as ammo_report
from uagame_content_probe import replay as replay_content
from uagame_client_content import replay as replay_client_content
from uagame_client_movement import build_report as movement_report
from uagame_distances import build_report as distance_report
from uagame_weapon_rpc import build_report as weapon_rpc_report
from tgcp_kind2_decrypt import read_pcap
from uagame_exports import replay as replay_exports
from uagame_inventory_state import build_report as inventory_report
from uagame_inventory_common import build_report as common_report
from uagame_inventory_drop import build_report as drop_report
from uagame_catalog_binding import build_report as catalog_report
from uagame_asset_registry import apply_registry
from uagame_pak_mapping import DEFAULT_MAPPING, load_mapping, apply_pak_mapping
from uagame_entity_classification import build_report as entity_report
from uagame_extended_state import build_report as extended_report, identity_report
from uagame_observations import build_report as observations_report, coverage_report
from uagame_equipment import build_report as equipment_report
from uagame_ground_items import build_report as ground_items_report
from uagame_helmet_switch import build_report as helmet_switch_report
from uagame_armor_table import load_table as load_armor_table, apply_table as apply_armor_table
from uagame_ownership import preceding_ownership
from uagame_runtime_ids import load_jsonl
from uagame_udp_probe import probe_packet
from radar_ezdata_bridge import build_timeline as build_ezdata_timeline


def join_ammo_ownership(ammo_events, grid_events, lifecycle=()):
    result = []
    for event, grid in preceding_ownership(ammo_events, {'events': grid_events, 'lifecycle': lifecycle}):
        result.append({**event,
                       "owner_actor": grid["state"].get("owner_actor") if grid else None,
                       "parent_actor": grid["state"].get("parent_actor") if grid else None,
                       "ownership_packet_index": grid["packet_index"] if grid else None,
                       "ownership_qualification": "latest preceding decoded grid observation within its lifetime; not a current visibility guarantee"})
    return result


def write_ezdata_artifacts(
    report_dir,
    ezdata_dir,
    *,
    timing_capture=None,
    raw_packets=(),
    binding=None,
):
    """Emit the Ezdata protobuf timeline after all state reports are written."""
    if binding is None:
        (report_dir / "catalog-bindings.json").write_text(
            json.dumps(
                {
                    "bindings": [],
                    "errors": [],
                    "catalog_source": None,
                    "policy": "no catalog or original capture supplied",
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return build_ezdata_timeline(
        report_dir,
        ezdata_dir,
        timing_capture=timing_capture,
        raw_packets=raw_packets,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pcap", type=Path)
    source.add_argument("--udp", type=Path, help="existing authenticated JSONL")
    parser.add_argument(
        "--capture",
        type=Path,
        help="original capture supplying TCP catalog identities with --udp",
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--player-name")
    parser.add_argument("--local-team", type=int, help="override local Team actor NetGUID; otherwise use unique verified session identity")
    parser.add_argument("--catalog", type=Path, help="optional item catalog; requires --pcap or --udp with --capture")
    parser.add_argument('--armor-table', type=Path, help='optional explicit UAArmorDetailConfTable JSON; requires --catalog')
    parser.add_argument('--asset-registry', type=Path, help='reusable asset fingerprint registry; defaults to evidence/audited-asset-registry.json with --catalog')
    parser.add_argument('--pak-mapping', type=Path, help='installed PAK asset mapping; auto-detected with --catalog')
    parser.add_argument(
        "--ezdata-dir",
        type=Path,
        help="project the completed state report into Ezdata protobuf frames in this directory",
    )
    parser.add_argument(
        "--ezdata-raw-packet",
        type=int,
        action="append",
        default=[],
        help="also write snapshots/ezdata-PACKET.ez for this packet; repeatable",
    )
    args = parser.parse_args()
    if args.capture and not args.udp:
        parser.error("--capture requires --udp")
    catalog_capture = args.pcap or args.capture
    default_catalog = Path(__file__).resolve().parent / "evidence" / "items.json"
    if args.catalog is None and catalog_capture and default_catalog.exists():
        args.catalog = default_catalog
    if args.catalog and not catalog_capture:
        parser.error("--catalog requires --pcap or --udp with --capture")
    if args.armor_table and not args.catalog:
        parser.error('--armor-table requires --catalog for exact identity joins')
    if args.asset_registry and not args.catalog:
        parser.error('--asset-registry requires --catalog')
    if args.pak_mapping and not args.catalog:
        parser.error('--pak-mapping requires --catalog')
    if args.catalog and args.pak_mapping is None and DEFAULT_MAPPING.exists():
        args.pak_mapping = DEFAULT_MAPPING
    if args.catalog and args.asset_registry is None:
        default_registry = Path(__file__).parent / 'evidence/audited-asset-registry.json'
        if default_registry.exists():
            args.asset_registry = default_registry
    armor_table = load_armor_table(args.armor_table) if args.armor_table else None
    out = args.output_dir
    if args.ezdata_dir and args.ezdata_dir.resolve() == out.resolve():
        parser.error("--ezdata-dir must differ from --output-dir")
    out.mkdir(parents=True, exist_ok=True)
    udp = args.udp
    if args.pcap:
        udp = out / "udp.jsonl"
        subprocess.run(
            [
                sys.executable,
                str(Path(__file__).with_name("ue4_session.py")),
                str(args.pcap),
                "--output-jsonl",
                str(udp),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    exports = out / "exports.jsonl"
    content = out / "content.jsonl"
    client_content = out / "client-content.jsonl"
    if udp.resolve() in (exports.resolve(), content.resolve(), client_content.resolve()):
        parser.error("input must not overlap replay output files")
    export_stats = replay_exports(udp, exports)
    content_stats = replay_content(udp, content, args.player_name)
    client_stats = replay_client_content(udp, content, client_content)
    movement = movement_report(load_jsonl(exports), load_jsonl(client_content))
    weapon_rpc = weapon_rpc_report(load_jsonl(exports), load_jsonl(client_content))
    ammo = ammo_report(load_jsonl(exports), load_jsonl(content))
    inventory = inventory_report(load_jsonl(exports), load_jsonl(content))
    helmet_switch = helmet_switch_report(load_jsonl(exports), load_jsonl(content), inventory)
    common = common_report(load_jsonl(exports), load_jsonl(content))
    drops = drop_report(load_jsonl(exports), load_jsonl(content), inventory["events"], inventory['lifecycle'])
    extended = extended_report(load_jsonl(exports), load_jsonl(content))
    binding = (catalog_report(catalog_capture, load_jsonl(exports), load_jsonl(content), args.catalog, extended)
               if args.catalog else None)
    if args.asset_registry:
        registry = json.loads(args.asset_registry.read_text(encoding='utf-8'))
        doc = json.loads(args.catalog.read_text(encoding='utf-8'))
        rows = doc if isinstance(doc, list) else doc.get('rows', doc.get('items', []))
        binding = apply_registry(binding, load_jsonl(exports), load_jsonl(content), registry,
                                 {int(row['id']): row for row in rows})
    if args.pak_mapping:
        mapping, pak_catalog = load_mapping(args.pak_mapping)
        doc = json.loads(args.catalog.read_text(encoding='utf-8'))
        rows = doc if isinstance(doc, list) else doc.get('rows', doc.get('items', []))
        binding = apply_pak_mapping(binding, load_jsonl(exports), load_jsonl(content), mapping,
                                    pak_catalog, {int(row['id']): row for row in rows})
    if armor_table:
        binding = apply_armor_table(binding, armor_table)
    identity = identity_report(extended['events'], extended['lifecycle'])
    local_links = [link for link in identity['links']
                   if link['is_local'] and link['team_membership_verified']]
    local_teams = {link['team_actor_guid'] for link in local_links}
    local_team = args.local_team if args.local_team is not None else (
        next(iter(local_teams)) if len(local_teams) == 1 else None)
    entities = entity_report(load_jsonl(exports), load_jsonl(content),
                             local_team_actor_guid=local_team)
    ammo["events"] = join_ammo_ownership(ammo["events"], inventory["events"], inventory['lifecycle'])
    weapon_rpc['events'] = join_ammo_ownership(weapon_rpc['events'], inventory['events'], inventory['lifecycle'])
    observations = observations_report(extended, inventory, binding)
    catalog_rows = {}
    if args.catalog:
        catalog_doc = json.loads(args.catalog.read_text(encoding='utf-8'))
        catalog_rows = {int(row['id']): row for row in (catalog_doc if isinstance(catalog_doc, list)
                       else catalog_doc.get('rows', catalog_doc.get('items', [])))}
    equipment = equipment_report(inventory, binding, helmet_switch, extended, catalog_rows)
    ground_items = ground_items_report(drops, binding, inventory, extended, load_jsonl(content))
    packet_times = {packet.index: packet.timestamp for packet in read_pcap(args.pcap)} if args.pcap else {}
    distances = distance_report(movement, entities['character_state_events'], drops,
                                extended['lifecycle'], packet_times)
    coverage = coverage_report(extended, entities, observations, binding, movement, weapon_rpc,
                               equipment, helmet_switch)
    framing = {"authenticated_datagrams": 0, "tiled_datagrams": 0, "errors": []}
    for row in load_jsonl(udp):
        frame = probe_packet(row)
        framing["authenticated_datagrams"] += 1
        framing["tiled_datagrams"] += int(frame.tiled)
        if not frame.tiled:
            framing["errors"].append({"packet_index": row["packet_index"], "error": frame.error})
    summary = {
        "source": str(args.pcap or udp),
        "source_sha256": hashlib.sha256((args.pcap or udp).read_bytes()).hexdigest(),
        "framing": framing, "exports": export_stats, "content": content_stats,
        "client_content": client_stats,
        "local_movement_events": len(movement['events']),
        "local_movement_errors": movement['errors'],
        "weapon_rpc_events": len(weapon_rpc['events']), "weapon_rpc_errors": weapon_rpc['errors'],
        "distance_observations": sum(e['distance_m'] is not None for e in distances['events']),
        "ammo_events": len(ammo["events"]), "ammo_errors": ammo["errors"],
        "inventory_events": len(inventory["events"]), "inventory_errors": inventory["errors"],
        "helmet_switch_events": len(helmet_switch['events']), "helmet_switch_errors": helmet_switch['errors'],
        'thermal_state_observations': len(equipment['thermal_state_events']),
        'thermal_attachment_observations': len(equipment['thermal_attachment_events']),
        'armor_reference_coverage': binding.get('armor_reference_coverage') if binding else None,
        "common_inventory_events": len(common["events"]), "common_inventory_errors": common["errors"],
        "drop_events": len(drops["events"]), "drop_errors": drops["errors"],
        "catalog_bindings": len(binding["bindings"]) if binding else None,
        "asset_registry_added": binding.get('asset_registry_added', 0) if binding else 0,
        "pak_mapping_added": binding.get('pak_mapping_added', 0) if binding else 0,
        "pak_mapping_status": binding.get('pak_mapping_status') if binding else None,
        "catalog_binding_errors": binding["errors"] if binding else None,
        "character_classification": {key: entities["remote_character_family"][key]
                                     for key in ("count", "verified_ai_count", "verified_player_count", "unknown_type_count")},
        "entity_errors": entities["errors"],
        "character_state_events": len(entities["character_state_events"]),
        "extended_state_events": len(extended['events']),
        "extended_state_errors": extended['errors'],
        "local_identity": local_links[-1] if local_links else None,
        "ammunition_changes": [e for e in ammo["events"] if e["round_delta"]],
        "detach_events": [e for e in inventory["events"] if e["detached_from_character"]],
        "all_fields_complete": coverage['all_fields_complete'],
        "unresolved": coverage['gaps'],
        "excluded": coverage['excluded'],
        "policy": "annotations are not used to fill missing wire values",
    }
    if args.capture:
        summary["tcp_catalog_capture"] = str(args.capture)
        summary["tcp_catalog_capture_sha256"] = hashlib.sha256(args.capture.read_bytes()).hexdigest()
    for name, document in (("ammo.json", ammo), ("inventory.json", inventory),
                           ("inventory-common.json", common),
                           ("drops.json", drops),
                           ("local-movement.json", movement),
                           ("distances.json", distances),
                           ("weapon-rpc.json", weapon_rpc),
                           ("equipment.json", equipment),
                           ("ground-items.json", ground_items),
                           ("helmet-switch.json", helmet_switch),
                           ("extended-state.json", extended), ("identity.json", identity),
                           ("observations.json", observations), ("coverage.json", coverage),
                           ("character-state.json", {"events": entities["character_state_events"],
                                                     "qualification": entities["character_state_qualification"]}),
                           ("entities.json", entities), ("summary.json", summary)):
        (out / name).write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if binding is not None:
        (out / "catalog-bindings.json").write_text(
            json.dumps(binding, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    ezdata_manifest = None
    if args.ezdata_dir:
        ezdata_manifest = write_ezdata_artifacts(
            out,
            args.ezdata_dir,
            timing_capture=catalog_capture,
            raw_packets=args.ezdata_raw_packet,
            binding=binding,
        )
        summary["ezdata_timeline"] = {
            "output": str(args.ezdata_dir),
            "frameCount": ezdata_manifest["frameCount"],
            "timingSource": ezdata_manifest["timingSource"],
            "ezstreamSha256": ezdata_manifest["artifacts"]["ezstreamSha256"],
        }
        (out / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    print(json.dumps({"output": str(out), "framing": framing,
                      "content": content_stats, "ammo_events": len(ammo["events"]),
                      "client_content": client_stats,
                      "local_movement_events": len(movement['events']),
                      "inventory_events": len(inventory["events"]),
                      "common_inventory_events": len(common["events"]),
                      "drop_events": len(drops["events"]),
                      "catalog_bindings": len(binding["bindings"]) if binding else None,
                      "ezdata_frames": ezdata_manifest["frameCount"] if ezdata_manifest else None,
                      "schema_errors": sum(len(report["errors"]) for report in
                                           (ammo, inventory, common, drops, entities, extended, movement, weapon_rpc, helmet_switch))
                                       + len(client_stats['errors'])
                                       + (len(binding["errors"]) if binding else 0)}))


if __name__ == "__main__":
    main()
