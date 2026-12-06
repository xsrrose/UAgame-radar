"""Build an audited exact-ID armor reference from saved public ABI tables."""

import argparse
from collections import Counter
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / 'evidence'
BASE = 'https://gl.ali213.net/html/2025-4/'
SOURCES = {
    'helmets': (BASE + '1651575.html', 'armor-reference-ali213-helmets.html'),
    'body': (BASE + '1651575_4.html', 'armor-reference-ali213-body.html'),
    'masks': (BASE + '1651575_2.html', 'armor-reference-ali213-masks.html'),
    'rigs': (BASE + '1651575_5.html', 'armor-reference-ali213-rigs.html'),
    'qrts': ('https://qrts.ru/en/games/arena-breakout-infinite/armor/', 'armor-reference-qrts.html'),
    'rxckstar': ('https://rxckstar.net/armor-lab/', 'armor-reference-rxckstar.html'),
}
CATEGORIES = {'头盔': 'helmets', '防弹衣': 'body', '面罩': 'masks', '有甲弹挂': 'rigs'}
# Explicit spelling aliases, never fuzzy matching or rarity-derived levels.
ALIASES = {301040001: '安保防爆头盔', 301040008: 'DOD9型防爆头盔'}
QRTS_EXCEPTIONS = {
    301060030: 'retro-sapper-bulletproof-chest-armor',
    301060031: 'retro-infantry-bulletproof-vest',
    301060022: 'defender-m4-heavy-armor-officer-skin',
}


class SourceHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows, self.scripts = [], {}
        self.row = self.cell = self.script = None

    def handle_starttag(self, tag, attrs):
        if tag == 'tr':
            self.row = []
        elif tag in ('td', 'th') and self.row is not None:
            self.cell = []
        elif tag == 'script':
            self.script = dict(attrs).get('id')
            if self.script:
                self.scripts[self.script] = ''

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)
        if self.script:
            self.scripts[self.script] += data

    def handle_endtag(self, tag):
        if tag in ('td', 'th') and self.cell is not None:
            self.row.append(''.join(''.join(self.cell).split()))
            self.cell = None
        elif tag == 'tr' and self.row is not None:
            self.rows.append(self.row)
            self.row = None
        elif tag == 'script':
            self.script = None


def build(catalog_path):
    sources, tables, texts, parsers = {}, {}, {}, {}
    for key, (url, filename) in SOURCES.items():
        raw = (EVIDENCE / filename).read_bytes()
        text = raw.decode('utf-8')
        parser = SourceHTML()
        parser.feed(text)
        parsers[key], texts[key] = parser, text
        sources[key] = {'url': url, 'snapshot': 'evidence/' + filename,
                        'sha256': hashlib.sha256(raw).hexdigest()}
        if key in CATEGORIES.values():
            table = {}
            for row in parser.rows:
                if len(row) > 2 and row[2] in tuple('123456'):
                    table.setdefault(row[1], []).append(int(row[2]))
            tables[key] = table
    qrts = {row['slug']: row for row in json.loads(parsers['qrts'].scripts['arData'])['armor']}
    document = json.loads(catalog_path.read_bytes())
    rows = document if isinstance(document, list) else document['rows']
    result, unresolved = [], []
    for row in rows:
        category = CATEGORIES.get(row['category'])
        if not category:
            continue
        item_id = int(row['id'])
        name = ''.join(ALIASES.get(item_id, row['name']).split())
        values = tables[category].get(name, [])
        conflicts = []
        if item_id in QRTS_EXCEPTIONS:
            source_row = qrts[QRTS_EXCEPTIONS[item_id]]
            level, source, source_name = source_row['class'], 'qrts', source_row['name']
            conflicts.append({'source': category, 'reason': 'duplicate or incorrect name in source table; exact alternate model selected'})
        elif item_id == 301050011:
            match = re.search(r"G\('mask','SH65 Military Mask B',([1-6]),", texts['rxckstar'])
            if not match:
                raise ValueError('SH65 B corroboration missing')
            level, source, source_name = int(match[1]), 'rxckstar', 'SH65 Military Mask B'
            conflicts.append({'source': category, 'reported_levels': values,
                              'reason': 'older guide lists 5; ABI Tracker-derived 2026-09 equipment entry lists 6'})
        elif len(set(values)) == 1:
            level, source, source_name = values[0], category, name
        else:
            unresolved.append({'id': item_id, 'name': row['name'], 'values': values})
            continue
        result.append({'item_id': item_id, 'english': row['english'], 'name': row['name'],
                       'category': row['category'], 'armor_level': level,
                       'source_key': source, 'source_name': source_name,
                       'conflicts_or_corrections': conflicts})
    if unresolved or len({row['item_id'] for row in result}) != len(result):
        raise ValueError(f'unresolved or duplicate catalog armor: {unresolved}')
    return {'schema_version': 1, 'retrieved_date': '2026-12-06',
            'source_type': 'public_equipment_reference',
            'qualification': 'Public Arena Breakout Infinite model specifications joined to supplied catalog IDs and exact English names. Not recovered game configuration or wire armor levels; captured-build compatibility is not established.',
            'catalog_sha256': hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
            'sources': sources, 'counts': dict(Counter(row['category'] for row in result)),
            'rows': sorted(result, key=lambda row: row['item_id'])}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=EVIDENCE / 'armor-reference.json')
    args = parser.parse_args()
    report = build(args.catalog)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'count': len(report['rows']), 'categories': report['counts']}, ensure_ascii=False))
