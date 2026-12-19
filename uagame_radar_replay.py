"""Loopback-only offline evidence replay using the exported RadarWindows renderer."""

import argparse
import bisect
import copy
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from tgcp_kind2_decrypt import read_pcap
from uagame_ownership import preceding_ownership


class Replay:
    def __init__(self, directory=None, *, documents=None, times=None, catalog=None):
        self.directory = Path(directory) if directory is not None else None
        names = ('summary', 'identity', 'entities', 'local-movement', 'character-state',
                 'observations', 'extended-state', 'ammo', 'equipment', 'catalog-bindings',
                 'inventory', 'inventory-common', 'ground-items')
        self.data = (documents if documents is not None else
                     {name: json.loads((self.directory / (name + '.json')).read_text(encoding='utf-8'))
                      for name in names})
        self.times = (dict(times) if times is not None else
                      {p.index: p.timestamp for p in read_pcap(Path(self.data['summary']['source']))})
        self.local_id = next(r['actor_guid'] for r in self.data['identity']['links'] if r['is_local'])
        self.events = []
        self.lifetimes = {}
        for r in self.data['extended-state']['lifecycle']:
            if r.get('object_guid') is None:
                self.lifetimes.setdefault(r['actor_guid'], []).append(r)
        self.bindings = {r['actor_guid']: r for r in self.data['catalog-bindings']['bindings']}
        if catalog is None:
            catalog_path = self.data['catalog-bindings'].get('catalog_source')
            catalog = json.loads(Path(catalog_path).read_text(encoding='utf-8')) if catalog_path else []
        catalog = catalog if isinstance(catalog, list) else catalog.get('rows', catalog.get('items', []))
        self.catalog = {int(r['id']): r for r in catalog}
        for r in self.data['entities']['remote_character_family']['characters']:
            self.add(r['spawn_packet_index'], 'spawn', r)
            if r.get('team_decode_packet_index'):
                self.add(r['team_decode_packet_index'], 'team', r)
        for r in self.data['entities']['probable_corpse_box_family']['actors']:
            self.add(r['spawn_packet_index'], 'corpse', r)
        for r in self.data['identity']['links']:
            self.add(r['packet_index'], 'identity', r)
        for r in self.data['character-state']['events']:
            self.add(r['packet_index'], 'position', r)
        for r in self.data['local-movement']['events']:
            for m in r['moves']:
                if m['move_type'] == 'new':
                    self.add(r['packet_index'], 'local_position', {**r, 'move': m})
        obs = self.data['observations']
        for key, kind in [('health_events', 'health'), ('character_events', 'character'),
                          ('weapon_selection_events', 'selection'), ('aiming_events', 'aim'),
                          ('posture_events', 'posture'), ('inventory_membership_events', 'inventory')]:
            for r in obs[key]:
                self.add(r['packet_index'], kind, r)
        for r in self.data['ammo']['events']:
            if r.get('complete_baseline') and r.get('parent_actor'):
                self.add(r['packet_index'], 'ammo', r)
        fires = [{**r, 'packet_index': r['first_observed_packet']} for r in obs['weapon_fire_events']
                 if r.get('event_kind') == 'shot' and r.get('shot_remaining_ammo') is not None]
        for r, owner in preceding_ownership(fires, self.data['inventory']):
            if owner and owner['state'].get('owner_actor'):
                self.add(r['packet_index'], 'shot_ammo', {
                    **r, 'owner_actor': owner['state']['owner_actor']})
        for r in self.data['inventory-common']['events']:
            self.add(r['packet_index'], 'durability', r)
        for r in self.data['inventory']['events']:
            self.add(r['packet_index'], 'gear', r)
        for r in self.data['equipment']['armor_list_events']:
            if r.get('slot_observed'):
                self.add(r['packet_index'], 'armor', r)
        for r in self.data['equipment']['events']:
            if r.get('equipped_armor_observed'):
                self.add(r['packet_index'], 'armor', r)
        for r in self.data['equipment']['armor_list_events']:
            if r.get('slot_observed') and r.get('inventory_actor_guid'):
                self.add(r['packet_index'], 'armor_list', r)
        for r in self.data['equipment']['thermal_state_events']:
            self.add(r['packet_index'], 'thermal', r)
        for r in self.data['equipment']['thermal_attachment_events']:
            self.add(r['packet_index'], 'thermal_device', r)
        for r in self.data['extended-state']['events']:
            if r['schema'] == 'SGCharacterDeathComponent' and r['state'].get('DeathInfo.bIsDead'):
                self.add(r['packet_index'], 'death', r)
        ground = self.data['ground-items']
        ground_actors = {r['actor_guid'] for r in ground['events']}
        for r in ground['events']:
            self.add(r['packet_index'], 'ground', r, 1)
        for r in ground.get('removals', []):
            self.add(r['packet_index'], 'ground_remove', r)
        for r in ground.get('ownership_history', []):
            if r['status'] != 'ownerless_inventory':
                self.add(r['packet_index'], 'ground_remove', r)
        for key in ('inventory', 'drop'):
            for r in ground.get('lifecycle', {}).get(key, []):
                if r['actor_guid'] in ground_actors:
                    self.add(r['packet_index'], 'ground_remove', r, -1)
        # Lifecycle boundaries run before observations from the same packet.
        for actor, rows in self.lifetimes.items():
            for r in rows:
                self.add(r['packet_index'], 'lifecycle', r, -1)
        self.events.sort(key=lambda e: (e[0], e[1]))
        self.event_packets = [e[0] for e in self.events]
        self._lock = threading.Lock()
        meaningful = [e[0] for e in self.events if e[2] in ('spawn', 'position', 'local_position', 'corpse')]
        self.start, self.end = min(meaningful), max(self.times)
        self.origin = self.times[self.start]
        self.markers = []
        for r in self.data['ammo']['events']:
            if r.get('owner_actor') == self.local_id and r.get('total_rounds') is not None:
                self.markers.append({'packet': r['packet_index'], 'label': f"弹药 {r['total_rounds']} 发"})
        for r in self.data['entities']['probable_corpse_box_family']['actors']:
            self.markers.append({'packet': r['spawn_packet_index'], 'label': '死亡盒出现'})
        seen_ground = set()
        for r in ground['events']:
            if r['actor_guid'] not in seen_ground:
                self.markers.append({'packet': r['packet_index'], 'label': '地面物资出现'})
                seen_ground.add(r['actor_guid'])
        self.packet_numbers = sorted(self.times)
        self.packet_seconds = [self.times[p] - self.origin for p in self.packet_numbers]

    def add(self, packet, kind, row, priority=0):
        self.events.append((packet, priority, kind, row))

    def info(self):
        return {'source': Path(self.data['summary']['source']).name,
                'start': self.start, 'end': self.end, 'duration': self.times[self.end] - self.origin,
                'markers': self.markers, 'local_id': self.local_id,
                'policy': '离线抓包回放；位置为最近一次观测。目录身份为同局关联，防护等级来自公开型号参考。未知值以 ? 显示。'}

    def packet_at(self, seconds):
        index = bisect.bisect_right(self.packet_seconds, seconds) - 1
        return self.packet_numbers[max(0, index)]

    def frame(self, packet):
        if hasattr(self, '_lock'):
            with self._lock:
                return self._frame(packet)
        return self._frame(packet)

    def _frame(self, packet):
        packet = max(self.start, min(self.end, packet))
        cache = getattr(self, '_checkpoint', None)
        if cache and cache[0] <= packet:
            actors, corpses, ammunition, lifecycle, inventory, durability, invalidated, ground, thermal_devices, gear = cache[2]
            cursor = cache[1]
        else:
            actors, corpses, ammunition, lifecycle, inventory, durability, invalidated = {}, {}, {}, {}, {}, {}, {}
            ground = {}
            thermal_devices = {}
            gear = {}
            cursor = 0

        def reference_valid(target, observed):
            boundary = lifecycle.get(target)
            return (not boundary or boundary[1] != 'close') and invalidated.get(target, -1) <= observed

        def actor(guid):
            return actors.setdefault(guid, {'id': guid, 'fields': {}})

        def assign(row, values, when):
            for key, value in values.items():
                if value is not None:
                    row[key] = value
                    row['fields'][key] = when

        end = bisect.bisect_right(getattr(self, 'event_packets', [e[0] for e in self.events]), packet)
        for when, _, kind, r in self.events[cursor:end]:
            guid = r.get('actor_guid')
            if kind == 'lifecycle':
                if r['reason'] != 'open' or guid in lifecycle:
                    invalidated[guid] = when
                lifecycle[guid] = (when, r['reason'])
                actors.pop(guid, None)
                corpses.pop(guid, None)
                ammunition.pop(guid, None)
                inventory.pop(guid, None)
                durability.pop(guid, None)
                gear.pop(guid, None)
                ground.pop(guid, None)
                for device in [key for key, value in thermal_devices.items()
                               if value.get('owner_actor_guid') == guid or key == guid]:
                    thermal_devices.pop(device, None)
                continue
            if kind == 'spawn':
                assign(actor(guid), {'position': r.get('location')}, when)
            elif kind == 'team':
                assign(actor(guid), {'team_actor_guid': r.get('team_actor_guid')}, when)
            elif kind == 'identity':
                assign(actor(guid), {'name': r['name'],
                                     'team_actor_guid': r['team_actor_guid'] if r['team_membership_verified'] else None,
                                     'team_index': r['team_index'] if r['team_membership_verified'] else None}, when)
            elif kind == 'position':
                s = r['state']
                assign(actor(guid), {'position': s.get('location_cm'), 'yaw': s.get('yaw_degrees')}, when)
            elif kind == 'local_position':
                m = r['move']
                assign(actor(guid), {'position': m.get('location_cm'),
                                     'yaw': m.get('control_rotation_degrees', [None, None])[1]}, when)
            elif kind == 'character':
                assign(actor(guid), {'name': r.get('name'), 'ai': r.get('is_ai'),
                                     'boss': r.get('is_boss'), 'type': r.get('character_type')}, when)
            elif kind == 'health':
                assign(actor(guid), {'hp': r.get('body_part_sum'), 'hp_ratio': r.get('body_part_ratio')}, when)
            elif kind == 'selection':
                target = r.get('holding_inventory_actor_guid')
                scope = 'holding'
                if target is None and r.get('server_confirmed'):
                    target, scope = r.get('switch_target_actor_guid'), 'confirmed_switch_target'
                if target is not None:
                    a = actor(guid)
                    # A new selection must not retain the preceding weapon's catalog identity.
                    for key in ('weapon', 'weapon_id'):
                        a.pop(key, None)
                    assign(a, {'weapon_actor': target, 'weapon': r.get('catalog_name'),
                               'weapon_id': r.get('catalog_id'), 'weapon_scope': scope}, when)
            elif kind == 'ammo':
                ammunition[r['parent_actor']] = {'count': r.get('total_rounds'), 'packet': when,
                    'owner': r.get('owner_actor'), 'source': 'container', 'entries': r.get('entries', [])}
            elif kind == 'shot_ammo':
                old = ammunition.get(guid, {})
                # In the M870 shot packet the fire record is 7 while the container
                # delta is 6. A same-packet authoritative container takes priority.
                if old.get('packet') != when or old.get('source') != 'container':
                    ammunition[guid] = {**old, 'count': r['shot_remaining_ammo'], 'packet': when,
                        'owner': r['owner_actor'], 'source': 'shot'}
            elif kind == 'durability':
                durability[guid] = {'packet': when, **r['state']}
            elif kind == 'inventory':
                inventory[guid] = r
            elif kind == 'gear':
                gear[guid] = r
            elif kind == 'armor':
                a = actor(r['owner_actor_guid'])
                slot = r['slot']
                a[slot] = {k: r.get(k) for k in ('inventory_actor_guid', 'catalog_id', 'catalog_name',
                                                'armor_level', 'armor_level_source')}
                a['fields'][slot] = when
            elif kind == 'armor_list':
                a = actor(r['owner_actor_guid'])
                slot = r['slot']
                if slot in ('helmet', 'body_armor'):
                    a[slot] = {'inventory_actor_guid': r['inventory_actor_guid'],
                               'catalog_id': r.get('catalog_id'),
                               'catalog_name': r.get('catalog_name'),
                               'armor_level': r.get('armor_level'),
                               'armor_level_source': r.get('armor_level_source')}
                    a['fields'][slot] = when
            elif kind == 'aim' and r.get('owner_actor_guid'):
                assign(actor(r['owner_actor_guid']), {'aim': r.get('aim_down_sights')}, when)
            elif kind == 'posture':
                assign(actor(guid), {'down': r.get('down_but_not_out'), 'prone': r.get('prone')}, when)
            elif kind == 'thermal':
                if r.get('owner_actor_guid'):
                    assign(actor(r['owner_actor_guid']), {'thermal': r.get('owner_thermal_headwear_active')}, when)
            elif kind == 'thermal_device':
                thermal_devices[guid] = {key: r.get(key) for key in (
                    'actor_guid', 'owner_actor_guid', 'catalog_id', 'thermal_device_type',
                    'thermal_device_name', 'thermal_carried_observed', 'thermal_attachment', 'slot')}
            elif kind == 'death':
                assign(actor(guid), {'dead': True}, when)
            elif kind == 'corpse':
                corpses[guid] = {'id': guid, 'position': r['location'], 'type': r['box_owner_type'],
                                 'packet': when, 'owner': (r.get('owner_link') or {}).get('actor_guid'),
                                 'evidence': r['type_status']}
            elif kind == 'ground':
                ground[guid] = r
            elif kind == 'ground_remove':
                ground.pop(guid, None)

        self._checkpoint = (packet, end, (actors, corpses, ammunition, lifecycle,
                                        inventory, durability, invalidated, ground, thermal_devices, gear))
        actors = copy.deepcopy(actors)
        local = actors.get(self.local_id, {})
        weapons_by_owner = {}
        for item_id, item in inventory.items():
            if item.get('slot') in ('primary', 'secondary', 'pistol') and not item.get('parent_actor_guid'):
                weapons_by_owner.setdefault(item.get('owner_actor_guid'), []).append((item_id, item))
        rows = []
        for guid, a in actors.items():
            if 'position' not in a or a.get('dead'):
                continue
            boundary = lifecycle.get(guid)
            if boundary and boundary[1] == 'close':
                continue
            a['local'] = guid == self.local_id
            a['teammate'] = (None if a.get('ai') is True else
                (a.get('team_actor_guid') == local.get('team_actor_guid')) if (
                    a.get('team_actor_guid') is not None and local.get('team_actor_guid') is not None) else None)
            a['distance'] = round(math.dist(a['position'], local['position']) / 100) if local.get('position') else None
            a['position_age'] = round(self.times[packet] - self.times[a['fields']['position']], 2)
            weapon = a.get('weapon_actor')
            if weapon:
                valid = reference_valid(weapon, a['fields']['weapon_actor'])
                if not valid:
                    for key in ('weapon', 'weapon_id', 'weapon_actor', 'weapon_scope'):
                        a.pop(key, None)
                elif weapon in ammunition:
                    entry = ammunition[weapon]
                    if entry['owner'] == guid and reference_valid(guid, entry['packet']):
                        assign(a, {'ammo': entry['count'], 'ammo_source': entry['source']}, entry['packet'])
                        a['bullets'] = self.bullets(entry.get('entries', []))
            a['weapon_identity_status'] = ('identified' if a.get('weapon_id') else
                                           'asset_mapping_missing' if a.get('weapon_actor') else 'unobserved')
            carried_equipment = []
            for item_guid, gear_record in gear.items():
                if gear_record.get('state', {}).get('owner_actor') != guid or gear_record.get('slot') in ('primary', 'secondary', 'pistol'):
                    continue
                if not reference_valid(item_guid, gear_record['packet_index']):
                    continue
                binding = self.bindings.get(item_guid, {})
                item_id = binding.get('item_id')
                if item_id is None or item_id // 10_000 not in (30101, 30102, 30104, 30106, 30112):
                    continue
                catalog_item = self.catalog.get(item_id, {})
                presented_gear = {'actor': item_guid, 'catalog_id': item_id,
                        'name': catalog_item.get('name') or binding.get('catalog_name'), 'slot': gear_record.get('slot'),
                        'packet': gear_record['packet_index']}
                if item_id in (301010102, 301010103):
                    presented_gear['equipment_type'] = '无甲弹挂'
                else:
                    presented_gear['equipment_type'] = {
                        30101: '胸挂', 30102: '背包', 30104: '头盔',
                        30106: '防弹衣', 30112: '热成像设备'}[item_id // 10_000]
                carried_equipment.append(presented_gear)
            a['carried_equipment'] = sorted(carried_equipment, key=lambda item: (item['catalog_id'], item['actor']))
            for slot in ('helmet', 'body_armor'):
                if slot in a:
                    item_guid = a[slot]['inventory_actor_guid']
                    if not reference_valid(item_guid, a['fields'][slot]):
                        del a[slot]
                    elif item_guid in durability:
                        value = durability[item_guid]
                        a[slot].update(raw_durability=value.get('durability'),
                                       raw_durability_max=value.get('durability_max'))
            rows.append(a)
            carried = []
            for item_id, item in weapons_by_owner.get(guid, []):
                if not reference_valid(guid, item['packet_index']):
                    continue
                item_info = {'actor': item_id, 'slot': item['slot'], 'catalog_id': item.get('catalog_id'),
                             'name': item.get('catalog_name'), 'packet': item['packet_index']}
                if item_id in ammunition and ammunition[item_id]['owner'] == guid:
                    item_info['ammo'] = ammunition[item_id]['count']
                    item_info['bullets'] = self.bullets(ammunition[item_id].get('entries', []))
                carried.append(item_info)
            a['carried_weapons'] = carried
        rows.sort(key=lambda a: (not a['local'], a.get('distance') or 0, a['id']))
        visible_thermal_devices = {}
        for key, value in thermal_devices.items():
            owner = value.get('owner_actor_guid')
            if owner is not None and value.get('thermal_carried_observed'):
                visible_thermal_devices.setdefault(owner, []).append(copy.deepcopy(value))
        for row in rows:
            row['thermal_devices'] = sorted(visible_thermal_devices.get(row['id'], []),
                                             key=lambda value: value['actor_guid'])
        ground_rows = copy.deepcopy(list(ground.values()))
        for row in ground_rows:
            item = row['item']
            item['d'] = round(math.dist([item['x'], item['y'], item['z']], local['position']) / 100) if local.get('position') else None
        return {'packet': packet, 'seconds': round(self.times[packet] - self.origin, 3),
                'map': 'Farmland_715_Main', 'players': rows, 'corpses': list(corpses.values()),
                'containers': [], 'ground_items': ground_rows, 'local_id': self.local_id}

    def bullets(self, entries):
        return [{'id': r.get('bullet_item_id'), 'name': self.catalog.get(r.get('bullet_item_id'), {}).get('name')}
                for r in entries if r.get('bullet_item_id') is not None]


class Handler(SimpleHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == '/api/replay/info':
            return self.respond({'captures': {k: v.info() for k, v in self.server.replays.items()}})
        if url.path == '/api/replay/frame':
            key = query.get('capture', ['1233'])[0]
            if key not in self.server.replays:
                return self.send_error(404)
            replay = self.server.replays[key]
            try:
                packet = (int(query['packet'][0]) if 'packet' in query else
                          replay.packet_at(float(query.get('seconds', ['0'])[0])))
            except (ValueError, OverflowError):
                return self.send_error(400)
            return self.respond(replay.frame(packet))
        if url.path == '/' and query.get('replay') == ['1']:
            html = (Path(self.directory) / 'index.html').read_text(encoding='utf-8')
            html = html.replace('<head>', '<head><script src="/replay-bridge.js"></script>', 1)
            return self.respond(html.encode('utf-8'), 'text/html; charset=utf-8')
        return super().do_GET()

    def respond(self, value, content_type='application/json; charset=utf-8'):
        payload = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False, allow_nan=False).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--www', type=Path, required=True)
    parser.add_argument('--port', type=int, default=27418)
    parser.add_argument('--evidence', type=Path, default=Path(__file__).parent / 'evidence')
    parser.add_argument('--capture', action='append', metavar='NAME=DIRECTORY',
                        help='repeatable replay report directory; use name 1233 for the default UI')
    args = parser.parse_args()
    captures = {}
    for value in args.capture or []:
        name, separator, directory = value.partition('=')
        if not separator or not name or not directory or name in captures:
            parser.error('--capture requires a unique NAME=DIRECTORY')
        captures[name] = Path(directory)
    if not captures:
        captures = {key: args.evidence / directory for key, directory in
                    [('1233', '1233-replay'), ('scar', 'anqv123-replay')]}
    replays = {key: Replay(directory) for key, directory in captures.items()}
    server = ThreadingHTTPServer(('127.0.0.1', args.port), partial(Handler, directory=str(args.www)))
    server.replays = replays
    print(f'Offline replay: http://127.0.0.1:{args.port}/replay.html', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
