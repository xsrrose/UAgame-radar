"""Historical distances using preceding, lifetime-valid local observations."""

import math


def build_report(movement, character_events, drops, lifecycle, packet_times=None):
    packet_times = packet_times or {}
    timeline = []
    for event in lifecycle:
        if event.get('object_guid') is None:
            # Exclude the whole close/error packet when intra-packet ordering is unknown.
            timeline.append((event['packet_index'], 0, 'lifecycle', event))
    for event in movement['events']:
        timeline.append((event['packet_index'], 1, 'local', event))
    for event in character_events:
        if event.get('field_packets', {}).get('location_cm') == event['packet_index']:
            timeline.append((event['packet_index'], 2, 'character', event))
    for event in drops['events']:
        if any(c['field'] == 'drop_location' for c in event['changes']):
            timeline.append((event['packet_index'], 2, 'drop', event))
    local, lifetimes, rejected = {}, {}, {}
    events = []
    for packet, _, kind, event in sorted(timeline, key=lambda entry: entry[:2]):
        actor = event['actor_guid']
        if kind == 'lifecycle':
            local.pop(actor, None)
            lifetimes[actor] = packet if event['reason'] == 'open' else None
            if event['reason'] != 'open':
                rejected[actor] = packet
            continue
        if kind == 'local':
            if (lifetimes.get(actor) is None
                    or lifetimes.get(actor) != event.get('channel_open_packet_index')
                    or rejected.get(actor) == packet):
                continue
            move = next((m for m in event['moves'] if m['move_type'] == 'new'), None)
            if move is None:
                continue
            previous = local.get(actor)
            if previous and move['timestamp'] < previous['move']['timestamp']:
                continue
            local[actor] = {'event': event, 'move': move}
            continue
        candidates = [value for key, value in local.items() if key != actor]
        position = event['state']['location_cm' if kind == 'character' else 'drop_location']
        source = {'packet_index': packet, 'actor_guid': actor, 'target_kind': kind,
                  'target_location_cm': position, 'distance_m': None,
                  'local_actor_guid': None, 'local_packet_index': None,
                  'capture_age_seconds': None}
        if len(candidates) != 1:
            source['status'] = 'missing_or_ambiguous_local_observation'
        elif rejected.get(actor) == packet:
            source['status'] = 'target_lifecycle_invalidated'
        else:
            previous = candidates[0]
            row, move = previous['event'], previous['move']
            age = (packet_times[packet] - packet_times[row['packet_index']]
                   if packet in packet_times and row['packet_index'] in packet_times else None)
            source.update(local_actor_guid=row['actor_guid'], local_packet_index=row['packet_index'],
                          local_channel_open_packet_index=row['channel_open_packet_index'],
                          local_location_cm=move['location_cm'],
                          local_move_timestamp=move['timestamp'], capture_age_seconds=age)
            if age is not None and age < 0:
                source['status'] = 'nonmonotonic_capture_time'
            else:
                source.update(distance_m=math.dist(position, move['location_cm']) / 100,
                              status='preceding_position_distance')
        events.append(source)
    return {'schema_version': 1, 'events': events,
            'qualification': 'Euclidean meters from target updates to latest preceding client-reported new move. No future, pending or old move used. Capture age is receive-time separation, not simulation synchronization; no visibility or server-authority guarantee. Consumer integer d mapping remains separate.'}
