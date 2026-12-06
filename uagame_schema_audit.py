"""Reproduce captured component checksums from the supplied SDK/usmap build."""

import argparse
import hashlib
import json
from pathlib import Path

from uagame_net_checksum import class_checksum
from uagame_usmap_probe import read_usmap


SCHEMAS = {
    "SGInventoryZoneInfoComponent": (
        0x29CAB4B9, {"InstId", "IsBlackLoot", "IsFaction", "IsSingleOffice", "InvFactionType"}, {}),
    "SGInventoryDropComponent": (
        0x3058E8D7, {"FallbackTransform", "DropTransformInfo"}, {}),
    "SGInventoryCommonDataComponent": (
        0x4FEA5B77, {"MaxTotalCount", "TotalCount", "Durability", "DurabilityMax", "FSBreakList",
                     "ActivitySignIDs", "InventoryTags", "InventoryLockInfo", "MerchantSellerList",
                     "bCannotResellToMerchant", "bMerchantMysteryBoxItem", "MerchantMysteryBoxID"},
        {"ObjectProperty": "APlayerController*"}),
    "SGInventoryTypeComponent_CorpseContainer": (
        0xFB9F3724, {"DeadCharacterType", "DeadCharacterGID", "DeadCharacterTeamID",
                     "KillerCharacterGID", "KillerCharacterType", "CachedDeadCharacterInfo",
                     "IsDropReplaced", "UnLockInfo"}, {}),
    "SGCharacterTeamComponent": (
        0xB5ACA90B, {"Team"}, {"ObjectProperty": "ASGTeamInfo*"}),
}


def audit(usmap):
    raw = usmap.read_bytes()
    structs = read_usmap(raw)["structs"]
    # SDK: ActorComponent's two replicated bools are uint8 bitfields, not native bools.
    base = class_checksum("ActorComponent", structs,
                          included_properties={"bReplicates", "bIsActive"},
                          type_overrides={"BoolProperty": "uint8"})
    checks = []
    for name, (expected, fields, overrides) in SCHEMAS.items():
        actual = class_checksum(name, structs, base, included_properties=fields,
                                type_overrides=overrides)
        checks.append({"class": name, "expected": f"0x{expected:08X}",
                       "actual": f"0x{actual:08X}", "matches": expected == actual,
                       "replicated_properties": [p["name"] for p in structs[name]["properties"]
                                                 if p["name"] in fields],
                       "type_overrides": overrides})
    return {"usmap": str(usmap), "usmap_sha256": hashlib.sha256(raw).hexdigest(),
            "actor_component_checksum": f"0x{base:08X}",
            "base_matches": base == 0xCAAAEE3E,
            "qualification": "SDK selected Net fields; this build's ordered schemas; not a universal class resolver",
            "checks": checks}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--usmap", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = audit(args.usmap)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["base_matches"] and all(c["matches"] for c in report["checks"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
