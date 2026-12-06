# Parser Fields and Evidence

This is a decoder inventory, not a promise that every field is present in every match. Each value is emitted only when its wire evidence/schema and ownership are sufficiently validated.

| Requested data | Parser projection | Evidence/limitation |
| --- | --- | --- |
| Coordinates / heading | `character-state.json`, `local-movement.json`, replay `players[].position/yaw` | Remote replicated coordinates and local client moves are separate observations; coordinates are centimeters. |
| Player name | `identity.json`, replay `players[].name` | Requires a validated name/PlayerState relationship. |
| Health | `extended-state.json`, `observations.json`, replay `hp` | Body-part total may be known without a valid maximum; the upper bound/ratio remains absent unless all parts and maxima agree. |
| Weapon / remaining ammunition | `observations.json`, `ammo.json`, replay `weapon`, `ammo` | Switch target and held inventory weapon are distinguished. Container baseline/delta and shot events have ordering and ownership guards. |
| Bullet type | `ammo.json`, replay `bullets[]` | Requires decoded bullet ItemID and a matching catalog row. |
| AI vs human | `character-state.json`/`entities.json`, replay `ai` | Based on signature-validated character type; unknown enum values remain null. |
| Team / teammate | `identity.json`, replay `team_index`, `teammate` | Requires a verified Team actor link; AI is intentionally not assigned a guessed team number. |
| Helmet / armor | `equipment.json`, replay `helmet` / `body_armor` | Slot reference and item identity must be observed. Armor level provenance distinguishes native config, explicit catalog field, and qualified public reference. |
| Thermal device | `equipment.json`, replay `thermal_devices`, `thermal` | Carried, attached and enabled are distinct observations. No event is not equivalent to a verified disabled state. |
| Corpse box | `entities.json`, replay `corpses[]` | AI/player category requires direct type or validated owner/death/character-type evidence; ambiguous boxes remain unknown. |
| Ground item | `ground-items.json`, replay `ground_items[]` | Requires drop/ownerless evidence; catalog ID is separate from actor GUID and renderer item kind. |
| Containers | `extended-state.json`, replay `containers` | Depends on the container component being exported and a valid slot/container schema. Empty output may mean unobserved, not empty. |
| Character state | `character-state.json`, `observations.json` | Posture/downed/aim state is emitted only from validated component/RPC evidence; sparse updates are lifecycle-bounded. |

The decoder emits packet indices, bit offsets, schema signatures, checksums, and coverage/error reports where available. This allows an analyst to distinguish “not decoded”, “not observed”, “explicitly empty/false”, and “identity unresolved”. Do not replace those states with a visual guess in a production overlay.
