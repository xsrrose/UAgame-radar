"""Project identified equipment without treating rarity as protection or activation."""

from uagame_ownership import preceding_ownership
from uagame_armor_reference import armor_metadata


# IDs are exact native PAK common-item identities, not name-token guesses.
THERMAL_DEVICES = {
    301120001: ('headwear', 'T7热成像仪'),
    301120002: ('headwear', '单边热成像仪'),
    201030208: ('scope', 'PZ 3 热成像瞄具'),
    201030501: ('scope', '1倍/4倍热成像瞄具'),
    201030502: ('scope', '2倍可调节热成像瞄具'),
    201030503: ('scope', '5倍/20倍热成像瞄具'),
    201030504: ('scope', 'NIT-A热成像瞄具'),
}


def equipment_metadata(item_id, row):
    level = row.get('armor_level', row.get('ArmorLevel'))
    if type(level) is not int or not 1 <= level <= 6:
        level = None
    expected = THERMAL_DEVICES.get(item_id)
    thermal = expected[0] if expected else None
    result = {'armor_level': level,
            'armor_level_source': 'explicit_catalog_protection_field' if level is not None else None,
            'thermal_device_type': thermal,
            'thermal_device_name': expected[1] if expected else None,
            'thermal_identity_source': 'installed_pak_UACommonItemTable_ItemID' if thermal else None}
    if level is None:
        result.update(armor_metadata(item_id, row))
    return result


def thermal_attachment(grid, inventory, device_type):
    owner = grid['state'].get('owner_actor')
    if owner in (None, 0):
        return None
    if device_type == 'headwear' and grid.get('slot') == 'helmet':
        return {'parent_actor_guid': grid['actor_guid'], 'parent_slot': 'helmet',
                'parent_ownership_packet': grid['packet_index'], 'chain': [],
                'direct_equipped': True}
    allowed = ('helmet',) if device_type == 'headwear' else ('primary', 'secondary', 'pistol')
    current, visited, chain = grid, {grid['actor_guid']}, []
    for _ in range(16):
        state = current['state']
        parent_actor = state.get('parent_actor')
        if state.get('parent_type') != 1 or parent_actor in (None, 0) or parent_actor in visited:
            return None
        visited.add(parent_actor)
        query = {'actor_guid': parent_actor, 'packet_index': grid['packet_index']}
        _, parent = next(preceding_ownership([query], inventory))
        if not parent or parent['state'].get('owner_actor') != owner:
            return None
        chain.append({'actor_guid': parent_actor, 'slot': parent.get('slot'),
                      'ownership_packet_index': parent['packet_index']})
        if parent.get('slot') in allowed:
            return {'parent_actor_guid': parent_actor, 'parent_slot': parent['slot'],
                    'parent_ownership_packet': parent['packet_index'], 'chain': chain}
        current = parent
    return None


def build_report(inventory, binding, helmet_switch=None, extended=None, catalog=None):
    # An actor rebound to multiple persistent identities cannot use a capture-wide join.
    candidates = {}
    for item in (binding or {}).get('bindings', []):
        candidates.setdefault(item['actor_guid'], []).append(item)
    identities = {actor: rows[0] for actor, rows in candidates.items()
                  if len({(row['inst_id'], row['item_id']) for row in rows}) == 1}
    events = []
    for grid in inventory['events']:
        item = identities.get(grid['actor_guid'], {})
        state = grid['state']
        slot = grid.get('slot')
        thermal = item.get('thermal_device_type')
        thermal_name = item.get('thermal_device_name')
        if thermal is None:
            thermal_info = THERMAL_DEVICES.get(item.get('item_id'))
            if thermal_info:
                thermal, thermal_name = thermal_info
        if slot not in ('helmet', 'body_armor') and item.get('armor_level') is None and not thermal:
            continue
        owner = state.get('owner_actor')
        equipped = (owner not in (None, 0) and slot in ('helmet', 'body_armor', 'chest_rig', 'face_cover')
                    and (slot != 'chest_rig' or item.get('armor_level') is not None))
        attachment = thermal_attachment(grid, inventory, thermal) if thermal else None
        events.append({'packet_index': grid['packet_index'], 'inventory_actor_guid': grid['actor_guid'],
                       'owner_actor_guid': owner, 'slot': slot, 'catalog_id': item.get('item_id'),
                       'catalog_name': item.get('catalog_name'), 'equipped_armor_observed': equipped,
                       'armor_level': item.get('armor_level'),
                       'armor_level_source': item.get('armor_level_source'),
                       'armor_level_evidence': item.get('armor_level_evidence'),
                       'thermal_device_type': thermal,
                       'thermal_device_name': thermal_name,
                       'thermal_carried_observed': owner not in (None, 0) if thermal else None,
                       'thermal_attachment': attachment, 'thermal_active': None,
                       'identity_scope': 'same-capture identity join; not chronological discovery'})
    switch_events = []
    for switch, grid in preceding_ownership((helmet_switch or {}).get('events', []), inventory):
        active = switch.get('thermal_headwear_active')
        if type(active) is not bool:
            continue
        owner = grid['state'].get('owner_actor') if grid else None
        worn = owner not in (None, 0) and grid.get('slot') == 'helmet'
        item = identities.get(switch['actor_guid'], {})
        switch_events.append({
            'packet_index': switch['packet_index'], 'inventory_actor_guid': switch['actor_guid'],
            'component_object_guid': switch['component_object_guid'],
            'owner_actor_guid': owner, 'owner_thermal_headwear_active': active if worn else None,
            'thermal_active': active, 'headwear_type': switch['headwear_type'],
            'catalog_id': item.get('item_id'),
            'ownership_packet_index': grid['packet_index'] if grid else None,
            'source': 'SGInventoryHelmetSwitchComponent.CurrentEnabledHeadwearType',
        })
    # Re-evaluate device paths on parent changes too, including detach and destruction.
    attachment_events = []
    packets = sorted({e['packet_index'] for e in inventory['events']}
                     | {e['packet_index'] for e in inventory.get('lifecycle', [])})
    for actor, item in identities.items():
        thermal = item.get('thermal_device_type')
        if not thermal:
            continue
        previous = None
        queries = [{'actor_guid': actor, 'packet_index': packet} for packet in packets]
        for query, grid in preceding_ownership(queries, inventory):
            owner = grid['state'].get('owner_actor') if grid else None
            path = thermal_attachment({**grid, 'packet_index': query['packet_index']}, inventory, thermal) if grid else None
            value = {'owner_actor_guid': owner, 'thermal_attachment': path,
                     'thermal_carried_observed': owner not in (None, 0) if grid else None,
                     'thermal_device_name': thermal_name, 'slot': grid.get('slot') if grid else None}
            if value == previous:
                continue
            previous = value
            attachment_events.append({**query, **value, 'catalog_id': item['item_id'],
                                      'thermal_device_type': thermal,
                                      'thermal_device_name': thermal_name,
                                      'slot': grid.get('slot') if grid else None})
    attachment_events.sort(key=lambda event: (event['packet_index'], event['actor_guid']))
    armor_lists, hit_armor = [], []
    slots = ('helmet', 'body_armor', 'backpack', 'headset', 'face_cover',
             'eyewear', 'face_shield', 'thigh_armor')
    for event in (extended or {}).get('events', []):
        state = event['state']
        if event['schema'] == 'SGCharacterArmorManagerComponent':
            for index, entry in enumerate(state.get('ArmorList', [])):
                actor = entry.get('value')
                item = identities.get(actor, {})
                armor_lists.append({'packet_index': event['packet_index'],
                    'owner_actor_guid': event['actor_guid'], 'inventory_actor_guid': actor,
                    'slot': slots[index] if index < len(slots) else None,
                    'slot_index': index, 'catalog_id': item.get('item_id'),
                    'catalog_name': item.get('catalog_name'),
                    'armor_level': item.get('armor_level'),
                    'armor_level_source': item.get('armor_level_source'),
                    'identity_source': item.get('identity_source'),
                    'slot_observed': 'value' in entry,
                    'source': 'SGCharacterArmorManagerComponent.ArmorList'})
        elif event['schema'] == 'SGCharacterDeathComponent':
            for change in event['changes']:
                if change['field'] != 'DeathInfo.HitArmorId' or not change['value']:
                    continue
                item_id = change['value']
                metadata = (catalog or {}).get(item_id, {})
                hit_armor.append({'packet_index': event['packet_index'],
                    'owner_actor_guid': event['actor_guid'], 'catalog_id': item_id,
                    'catalog_name': metadata.get('name'),
                    **equipment_metadata(item_id, metadata),
                    'hit_group': state.get('DeathInfo.HitGroup'),
                    'raw_hit_armor_durability': state.get('DeathInfo.HitArmorDurability'),
                    'source': 'SGCharacterDeathComponent.DeathInfo.HitArmorId',
                    'qualification': 'Armor struck during this death event; not current equipped state.'})
    return {'schema_version': 2, 'events': events, 'thermal_state_events': switch_events,
            'armor_list_events': armor_lists, 'hit_armor_events': hit_armor,
            'thermal_attachment_events': attachment_events,
            'lifecycle': {'inventory': inventory.get('lifecycle', []),
                          'helmet_switch': (helmet_switch or {}).get('lifecycle', [])},
            'qualification': 'Historical equipment observations. Protection source distinguishes explicit configuration from version-qualified public references; quality is never armor level. Thermal state events are explicit observations at their packet, not carried forward. Owner activation requires a preceding worn helmet. Attachment chains are bounded and lifetime checked. Missing items do not prove absence.'}
