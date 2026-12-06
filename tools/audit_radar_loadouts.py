"""Reproducible actor-by-actor loadout coverage and unresolved asset identities."""

import json
from pathlib import Path
import statistics
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from uagame_radar_replay import Replay


def audit(directory, packet):
    replay = Replay(directory)
    assets = {}
    with (directory / 'content.jsonl').open(encoding='utf-8') as source:
        for line in source:
            row = json.loads(line)
            if row['packet_index'] > packet:
                break
            if row.get('open'):
                assets[row.get('actor_guid')] = {k: row.get(k) for k in
                    ('archetype_guid', 'archetype_short_name_index', 'archetype_path')}
    frame = replay.frame(packet)
    actors = [a for a in frame['players'] if a.get('ai')]
    for a in actors:
        a['weapon_asset'] = assets.get(a.get('weapon_actor'))
        for slot in ('helmet', 'body_armor'):
            if a.get(slot):
                a[slot]['asset'] = assets.get(a[slot]['inventory_actor_guid'])
    counts = {'ai': len(actors), 'weapon_reference': sum(bool(a.get('weapon_actor')) for a in actors),
              'weapon_catalog': sum(bool(a.get('weapon_id')) for a in actors),
              'ammo': sum(a.get('ammo') is not None for a in actors),
              'bullet_catalog': sum(bool(a.get('bullets')) for a in actors)}
    for slot in ('helmet', 'body_armor'):
        counts[slot] = {key: sum(bool(a.get(slot)) and a[slot].get(field) is not None for a in actors)
                       for key, field in [('reference', 'inventory_actor_guid'), ('catalog', 'catalog_id'),
                                          ('level', 'armor_level'), ('durability', 'raw_durability')]}
    samples = []
    for p in range(packet, min(packet + 100, replay.end)):
        start = time.perf_counter()
        replay.frame(p)
        samples.append((time.perf_counter() - start) * 1000)
    return {'capture': replay.info()['source'], 'packet': packet, 'counts': counts, 'actors': actors,
            'frame_ms_median': statistics.median(samples), 'frame_ms_max': max(samples),
            'complete': False,
            'remaining': 'Network short-name to catalog identity absent for unbound weapon/armor assets. '
                         'Durability and caliber are not unique model identities. No annotation filling.'}


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    result = [audit(root / 'evidence' / name, packet) for name, packet in
              [('1233-replay', 13881), ('anqv123-replay', 15432)]]
    (root / 'evidence/ai-loadout-audit.json').write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps([{k: v for k, v in r.items() if k != 'actors'} for r in result], ensure_ascii=False))
