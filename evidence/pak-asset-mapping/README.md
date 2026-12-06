# Installed PAK Asset Mapping

Generated from the installed ABI PAKs and their decrypted ShortNameIndexMap.ini.
No user gameplay annotations were used as asset identities.

## Coverage

- 151,611 unique short-name indices retained in assets.json.
- 126,947 matching .uasset packages inspected; zero final parse errors.
- 3,790 short-name indices have explicit or inherited ItemID bindings.
- 3,705 direct bindings and 85 parent-class bindings; 3,704 unique item IDs.
- 16,752 native UACommonItemTable rows in catalog.json.
- 185 native UAArmorDetailConfTable rows in armor.json. These include 36 rows
  with armor_level=0; they are not presented as protection levels 1 through 6.
- 54 mapped asset names have ItemIDs absent from the native common-item table.
  Their identity is retained; missing metadata is not invented.
- 32,288 short names lack an exact matching .uasset basename. Their names remain
  available, but this does not establish a package path or item identity.

An asset name is not necessarily an inventory item. Materials, animations,
characters, UI assets and class bases need not have an ItemID. Name-only records
are not evidence that every possible inherited or runtime identity is resolved.

## Capture Integration

uagame_state_replay.py automatically discovers this mapping when --catalog is
used, or accepts --pak-mapping explicitly. Independent direct capture identities
must provide at least three distinct matching ItemIDs with no observed conflict.
This is a compatibility check, not proof of complete build equivalence.

All 24 existing independently established asset identities match the PAK mapping.
The 1233 capture gained 339 bindings, reaching 367 total. The older capture gained
369 bindings, reaching 424 total. Both persistent-instance unresolved lists are
empty. This does not mean every packet or every actor property is decoded.

Repeated channel opens may share an identity only when all opens resolve to the
same complete fingerprint and a unique persistent instance ID is observed.
Actor 6242 resolves to short index 117302, BP_408050027, ItemID 408050027,
with native rarity=4. The item's decoded native name is retained in catalog.json.

## Reproduction

Run tools/build_pak_asset_mapping.py with the installed PAK directory. Use
--refresh after replacing the file index or name table. Source hashes guard
cached scan reuse. blueprints.jsonl is an append-only scan log; later entries
supersede earlier attempts for the same path. assets.json contains final results.

Run tools/build_asset_registry.py against the replay evidence directories to
regenerate observations, equipment, ground items and coverage from saved packet
decodes. A new capture can use uagame_state_replay.py directly.

The source package reader follows CUE4Parse commit
099b91b3b673d59f83026abeb1a4a10746513d3b for ABI package-summary decryption,
PAK entries and tagged properties. It does not decode every UE property type;
unused values are preserved as raw typed payloads. ItemID bindings come from
the named class-default export, not a byte-pattern search.

Validation: 40 tests and 87 subtests passed, including all 24 independent anchors,
native table parsing, lifecycle conflicts, and both capture display projections.
At the tested frames, 30/30 and 33/33 visible AI have weapon IDs and ammo values;
nonempty helmet/body armor references have catalog IDs and protection levels.

## Ground Item Replay

PAK catalog value now follows the validated binding into ground-items.json.
Actor 6242 / ItemID 408050027 (缓降器) has rarity=4 and catalog value=13701.
Replay loads ground events and projects them into the existing renderer's iList;
item.id remains the renderer's kind 5, with catalog_id and actor_guid separate.
Coordinates remain centimeters in the API; only renderer altitude is converted
to meters. Distance is computed from the observed local-player position.

Ownership/containment, invalidated drop state and lifecycle boundaries remove
ground markers. Closing a channel is loss of visibility evidence, not proof of
pickup. In capture 1233 the item is visible at packet 13777, removed at 13797,
observed again at 14526 and removed at 14544. Reverse seeking restores the
appropriate observation without duplicate markers. The older capture has no
verified ownerless-drop event; catalog identities alone do not prove ground loot.

Validation after integration: 203 tests and 196 subtests passed. Browser checks
confirm the ground feature, purple label, catalog ID, value, altitude conversion,
seek/removal behavior and desktop/mobile layouts, with no page or asset errors.
Screenshots: evidence/radar-replay-ground.png and
evidence/radar-replay-ground-mobile.png (relative to the workspace root).
