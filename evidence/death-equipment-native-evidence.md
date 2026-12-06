# Corpse Owner and Equipment Evidence

Scope: offline native snapshot `uagame-20332`; RVAs relative to 0x140000000.
No live process reads are required by the replay.

## Corpse Owner

- `SGCharacterDeathComponent` constructor 0x15790EC installs vtable 0x8308570.
- Vtable +0x4F8: SpawnDeathBox 0x5974370; +0x530: box creation 0x5974FE4.
- 0x5975738..0x5975749: fetch the component's character through interface +0x118,
  then store it at spawn-parameter offset +0x10.
- 0x59757CD..0x59757DB passes these parameters into 0x5CBC080.
- 0x5CBC080 forwards the parameter block to 0x5C76714.
- Non-pool path 0x5C76C9D..0x5C76CAB passes parameters into 0x13BE9B0,
  a thunk to UWorld spawning at 0xFF0138.
- 0xFF10C4 loads parameter +0x10 as R8; 0xFF10ED calls 0xFEF944.
- 0xFEF9B3 saves R8; 0xFEF9EC..0xFEF9F2 passes it to actor vtable +0x4E0.
- Independently, SDK Actor.SetOwner exec at 0x4F661A8 invokes the same +0x4E0
  slot at 0x4F6622F with NewOwner. This establishes the parameter's meaning.
- SpawnDeathBox also copies character CachedCharacterType at +0x16D9 into
  corpse DeadCharacterType via 0x5974A35..0x5974A3F / setter 0x5B91CC4.

Replay uses explicit corpse type when present; otherwise it requires the
corpse Actor.Owner plus an earlier explicit death and character type, with
component binding and actor-channel checks. Spatial proximity is never a
classification source. Conflicting type evidence remains unresolved.

Captured links:

| Capture | Box | Victim | Type Packet | Death Packet | Box Packet | Type |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1233 | 20564 | 11920 | 11101 | 13668 | 13881 | AI_SCAV |
| anqv123 | 28182 | 12292 | 9687 | 12230 | 12420 | AI_SCAV |
| anqv123 | 28270 | 514 | 10059 | 13828 | 14032 | AI_SCAV |
| anqv123 | 28298 | 12404 | 9880 | 15220 | 15432 | AI_SCAV |

PMC and player SCAV branches have synthetic tests, not captured corpse samples.

## Death and Armor Schemas

SDK checksum audit: SGCharacterDeathComponent 0x418C8E52 / short 111801;
SGCharacterArmorManagerComponent 0x25E6379A / short 111802.
`death-equipment-replay-schemas.json` is generated from the SDK and usmap.
DeathLocation and Momentum are three raw floats in these captured payloads;
the override is scoped to DeathInfo, not all Vector fields.
All four death payloads and 55 armor-manager observations decode without tail
bits or errors. ArmorList indexes use SDK EArmorSlot (helmet 0, vest 1).

- 1233 packet 13668: victim11920 HitArmorId301040015; preceding ArmorList
  helmet13552. Four other actors share this exact exported archetype.
- anqv123 packet12230: victim12292 HitArmorId301040021; preceding ArmorList
  helmet12366. Two other actors share this exact exported archetype.
- HitArmorDurability is retained raw, not assumed to be UI durability.
- Identity reuse is offline and within one capture, requires an unchanged
  exported archetype and one catalog ID, rejects reopened target actors and
  conflicting identities. A checksum alone cannot identify an item.

## Remaining Ground Identity

1233 actor6242: archetype269523, short117302, checksum1080249767,
persistent InstId16918362047119374. SourceType component checksum0x90FF4FB5
decodes SpawnSourceType=LootPoint, FromLootPoint269321, FromLootPointID8040,
FromLootPointType8; later SourceType=Discard. These are source identifiers,
not catalog item IDs. The persistent ID's protobuf varint is absent from all
decoded TCP business variants in this capture. No matching catalog seed for
this archetype was found. Its catalog ID and quality remain unknown.
