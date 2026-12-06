"""Associate observations with preceding inventory ownership in the same lifetime."""


def preceding_ownership(events, inventory):
    timeline = [(event['packet_index'], index * 2 + 1, False, event)
                for index, event in enumerate(inventory['events'])]
    timeline.extend((event['packet_index'], event['event_order'] * 2, True, event)
                    for event in inventory.get('lifecycle', []))
    timeline.sort(key=lambda entry: entry[:2])
    cursor, owners = 0, {}
    for event in sorted(events, key=lambda entry: entry['packet_index']):
        while cursor < len(timeline) and timeline[cursor][0] <= event['packet_index']:
            _, _, invalidated, entry = timeline[cursor]
            actor = entry['actor_guid']
            if invalidated:
                obj = entry.get('component_object_guid')
                old = owners.get(actor)
                if obj is None or old and old.get('component_object_guid') == obj:
                    owners.pop(actor, None)
            else:
                owners[actor] = entry
            cursor += 1
        yield event, owners.get(event['actor_guid'])
