"""Offline client actor-channel framing with preceding server channel bindings."""

import argparse
from collections import Counter
import json
from pathlib import Path

from uagame_actor_probe import Reassembler
from uagame_content_probe import _consume_must_map, read_content_blocks
from uagame_exports import read_exports
from uagame_runtime_ids import load_jsonl
from uagame_udp_probe import BitReader, BitError, load_rows, probe_packet


def invalidate_channel(assembler, channel):
    if assembler.pending.pop(('c2s', channel), None) is not None:
        assembler.stats['channel_lifetime_invalidated_chain'] += 1


def replay(udp, server_content, output):
    server = sorted(load_jsonl(server_content), key=lambda row: row['packet_index'])
    cursor, bindings = 0, {}
    assembler = Reassembler()
    counts, errors = Counter(), []
    with output.open('w', encoding='utf-8') as handle:
        for raw in load_rows(udp):
            packet = probe_packet(raw)
            if packet.direction != 'c2s':
                continue
            while cursor < len(server) and server[cursor]['packet_index'] < packet.packet_index:
                row = server[cursor]
                channel = row['channel']
                failed = row.get('status', 'parsed') != 'parsed'
                if row.get('open') or row.get('close') or failed:
                    invalidate_channel(assembler, channel)
                if failed:
                    bindings.pop(channel, None)
                if row.get('open'):
                    bindings.pop(channel, None)
                    if row.get('status') == 'parsed' and row.get('actor_guid'):
                        bindings[channel] = {k: row.get(k) for k in (
                            'actor_guid', 'archetype_guid', 'archetype_short_name_index')}
                        bindings[channel]['channel_open_packet_index'] = row['packet_index']
                if row.get('close') or failed:
                    bindings.pop(channel, None)
                cursor += 1
            if not packet.tiled:
                assembler.invalidate('c2s')
                errors.append({'packet_index': packet.packet_index, 'error': 'invalid packet framing'})
                continue
            staged = []
            try:
                for bunch in packet.bunches:
                    reader = BitReader(bytes.fromhex(bunch.payload_hex), bunch.payload_bits)
                    if bunch.has_exports:
                        read_exports(reader)
                    staged.append(reader.position)
            except BitError as exc:
                assembler.invalidate('c2s')
                errors.append({'packet_index': packet.packet_index, 'error': str(exc)})
                continue
            for number, (bunch, export_bits) in enumerate(zip(packet.bunches, staged)):
                logical = assembler.feed(packet, number, bunch, export_bits)
                if logical is None or bunch.channel == 0:
                    continue
                result = {'packet_index': packet.packet_index, 'direction': 'c2s',
                          'channel': bunch.channel, 'open': bool(logical['open']),
                          'close': bool(logical['close']), 'sources': logical['sources'],
                          'logical_bits': logical['bits'], **bindings.get(bunch.channel, {})}
                data = logical['value'].to_bytes((logical['bits'] + 7) // 8, 'little')
                reader = BitReader(data, logical['bits'])
                try:
                    if logical['open']:
                        raise BitError('client-created channel is not supported')
                    if logical['must']:
                        result['must_map'] = _consume_must_map(reader)
                    result['blocks'] = read_content_blocks(reader, direction='c2s')
                    result['status'] = 'parsed'
                    counts['logical_bunches'] += 1
                    counts['content_blocks'] += len(result['blocks'])
                    counts['unbound_bunches'] += 'actor_guid' not in result
                except BitError as exc:
                    result.update(status='error', error=str(exc), error_bit=reader.position,
                                  logical_payload_hex=data.hex())
                    errors.append({k: result[k] for k in ('packet_index', 'channel', 'error', 'error_bit')})
                handle.write(json.dumps(result, ensure_ascii=False) + '\n')
                if logical['close']:
                    bindings.pop(bunch.channel, None)
    return {'counts': dict(counts), 'errors': errors, 'reassembly': dict(assembler.stats),
            'incomplete_chains': len(assembler.pending),
            'qualification': 'Client framing only; RPC field IDs and parameter serializers require separate verification.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('udp', 'server-content', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(replay(args.udp, args.server_content, args.output), ensure_ascii=False))
