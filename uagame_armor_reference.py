"""Version-qualified public armor specifications, separate from wire observations."""

from functools import lru_cache
import json
from pathlib import Path


@lru_cache(maxsize=1)
def reference():
    path = Path(__file__).parent / 'evidence/armor-reference.json'
    data = json.loads(path.read_bytes())
    rows = {}
    for row in data['rows']:
        if (type(row['item_id']) is not int or row['item_id'] in rows
                or type(row['armor_level']) is not int or not 1 <= row['armor_level'] <= 6
                or row['source_key'] not in data['sources']):
            raise ValueError('invalid or duplicate armor reference row')
        rows[row['item_id']] = row
    return data, rows


def armor_metadata(item_id, catalog_row):
    data, rows = reference()
    row = rows.get(item_id)
    if not row or row['english'] != catalog_row.get('english'):
        return {}
    return {'armor_level': row['armor_level'],
            'armor_level_source': 'public_equipment_reference',
            'armor_level_evidence': {**data['sources'][row['source_key']],
                                     'source_name': row['source_name'],
                                     'qualification': data['qualification'],
                                     'conflicts_or_corrections': row['conflicts_or_corrections']}}
