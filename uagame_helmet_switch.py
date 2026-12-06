"""Bounded candidate decoding when the captured GameplayTag configuration is absent."""

import copy
import json
from pathlib import Path

from uagame_inventory_common import replay_component
from uagame_ownership import preceding_ownership
from uagame_replay_fields import decode_fields
from uagame_udp_probe import BitError


SIGNATURE = (115888, 0x4AEA9E18)


def decode_switch(data, bits, previous=None):
    schema = json.loads((Path(__file__).parent / 'evidence/helmet-switch-replay-schemas.json').read_text())['SGInventoryHelmetSwitchComponent']
    candidates = []
    for total in range(1, 17):
        # first=total and first=0 use identical raw serialization.
        for first in range(total):
            fields = copy.deepcopy(schema)
            fields[2]['fields'][0] = {'name': 'value.TacticTagIndex', 'kind': 'gameplay_tag_index',
                                      'first_bits': first, 'total_bits': total}
            try:
                decoded = decode_fields(data, bits, fields)
            except ValueError:
                continue
            candidates.append({'first_bits': first, 'total_bits': total, 'decoded': decoded})
    if not candidates:
        raise BitError('no valid fast GameplayTag candidate; other tag modes/configurations remain unsupported')
    # Never carry a guessed tag baseline forward through a sparse array update.
    state = copy.deepcopy(candidates[0]['decoded']['state'])
    for name in list(state):
        if name == 'TacticalInvStateInfos':
            if any(len(c['decoded']['state'].get(name, [])) != len(state[name]) for c in candidates):
                state.pop(name)
                continue
            for index, entry in enumerate(state[name]):
                for field in list(entry):
                    if any(len(c['decoded']['state'].get(name, [])) <= index or
                           c['decoded']['state'][name][index].get(field) != entry[field] for c in candidates):
                        entry.pop(field)
        elif any(c['decoded']['state'].get(name) != state[name] for c in candidates):
            state.pop(name)
    mode = state.get('CurrentEnabledHeadwearType')
    direct = all('TacticalInvStateInfos' not in c['decoded']['state'] for c in candidates)
    active = mode == 1 if mode in (0, 1, 2) else None
    return {'state': state, 'changes': [], 'candidate_count': len(candidates),
            'tag_config_candidates': [{'first_bits': c['first_bits'], 'total_bits': c['total_bits']}
                                      for c in candidates],
            'headwear_type': mode,
            'thermal_headwear_active': active if direct else None,
            'conditional_thermal_headwear_active': active if not direct else None,
            'status': 'explicit_type_without_tag_array' if direct and mode is not None
                      else 'conditional_fast_tag_consensus'}


def build_report(exports, content, inventory):
    report = replay_component(exports, content, signature=SIGNATURE, decode=decode_switch)
    for event, owner in preceding_ownership(report['events'], inventory):
        event['owner_actor_guid'] = owner['state'].get('owner_actor') if owner else None
        event['ownership_packet_index'] = owner['packet_index'] if owner else None
    report['qualification'] = ('Signature-bound helmet switch. Candidate consensus assumes native fast GameplayTag mode; '
                               'tag width/configuration and tag names remain unknown. No sparse baseline carry-forward. '
                               'Missing enabled-headwear type is not false, and tactical booleans do not prove thermal absence.')
    return report
