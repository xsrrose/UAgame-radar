"""ABI-specific encrypted PAK index helpers; no key material is stored here."""

import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


TABLE_A = bytes.fromhex(
    "101112131415161718191a1b1c1d1e1f202122232425262718191a1b1c1d1e1f"
    "101112131415161748494a4b4c4d4e4f202132435465161748496a4b4c4d4e4f"
)
MASK = (1 << 64) - 1


def rol(value, shift):
    return ((value << shift) | (value >> (64 - shift))) & MASK


def footer(path):
    path = Path(path)
    size = path.stat().st_size
    with path.open("rb") as stream:
        stream.seek(max(0, size - 512))
        tail = stream.read()
    pos = tail.rfind(struct.pack("<I", 0x53647586))
    if pos < 20 or pos + 41 > len(tail):
        raise ValueError("ABI footer not found")
    version = struct.unpack_from("<i", tail, pos - 4)[0]
    encrypted = tail[pos + 4]
    digest = bytearray(tail[pos + 5:pos + 25])
    key = 0xC360A0B3AC0A1368
    for index in range(20):
        digest[index] ^= (key >> ((index & 7) * 8)) & 255
        key = rol(key, 7)
    raw_offset, raw_length = struct.unpack_from("<QQ", tail, pos + 25)
    offset = rol(raw_offset ^ 0xD72CAC4E59907DA0, 41) ^ 0xD3A512
    length = rol(raw_length ^ 0xD72CAC4E59907DA0, 41) ^ 0xB640093C
    footer_start = size - len(tail) + pos - 20
    if version != 11 or encrypted not in (0, 1):
        raise ValueError("Unsupported ABI footer version/flag")
    if not (0 < length <= 256 * 1024 * 1024 and offset + length <= footer_start):
        raise ValueError("Decoded index bounds invalid")
    return dict(version=version, encrypted=bool(encrypted), offset=offset,
                length=length, sha1=bytes(digest).hex(), footer_start=footer_start)


def decrypt(data, key_hex):
    key = bytes(TABLE_A[value & 63] for value in bytes.fromhex(key_hex)[:16])
    decoder = Cipher(algorithms.SM4(key), modes.ECB()).decryptor()
    return decoder.update(data) + decoder.finalize()
