"""Read explicit armor_id/armor_level rows from UAArmorDetailConfTable exports."""

import hashlib
import json


def load_table(path):
    raw = path.read_bytes()
    document = json.loads(raw)
    rows = document if isinstance(document, list) else document.get('Rows', document.get('rows'))
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        raise ValueError('armor table requires a row list or Rows mapping')
    result = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f'armor row {index} is not an object')
        item_id, level = row.get('armor_id'), row.get('armor_level')
        if type(item_id) is not int or not 0 < item_id <= 0xFFFFFFFF:
            raise ValueError(f'armor row {index} has invalid armor_id')
        if type(level) is not int or not 1 <= level <= 6:
            raise ValueError(f'armor row {index} has invalid armor_level')
        if item_id in result and result[item_id] != level:
            raise ValueError(f'conflicting armor levels for {item_id}')
        result[item_id] = level
    return {'levels': result, 'source': str(path), 'sha256': hashlib.sha256(raw).hexdigest(),
            'schema': 'UAArmorDetailConfTable.armor_id/armor_level',
            'qualification': 'Explicit supplied table; version compatibility is not established by the parser.'}


def apply_table(binding, table):
    import copy
    result = copy.deepcopy(binding)
    for entry in result['bindings']:
        level = table['levels'].get(entry['item_id'])
        if level is None:
            continue
        if (entry.get('armor_level') not in (None, level)
                and entry.get('armor_level_source') != 'public_equipment_reference'):
            raise ValueError(f'catalog/table protection conflict for {entry["item_id"]}')
        entry.update(armor_level=level, armor_level_source='UAArmorDetailConfTable',
                     armor_level_evidence={key: table[key] for key in ('source', 'sha256', 'schema', 'qualification')})
    result['armor_table'] = {key: value for key, value in table.items() if key != 'levels'}
    return result
