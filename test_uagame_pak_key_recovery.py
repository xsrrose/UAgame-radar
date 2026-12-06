import json
from pathlib import Path
import uuid

import uagame_pak_key_recovery as recovery


class FakeSection:
    name = ".data"
    address = 0x140003000
    size = 0x2000
    characteristics = 0xC0000040
    readable = True
    executable = False


class FakeDiagnostics:
    BuildNumber = 22631
    Pml4Ready = 1
    InvlpgReady = 1
    SystemCr3 = 2


class FakeReader:
    def __init__(self, _root, card):
        assert card == "test-card"
        self.closed = False

    def diagnostics(self, target):
        target._obj.BuildNumber = FakeDiagnostics.BuildNumber
        target._obj.Pml4Ready = FakeDiagnostics.Pml4Ready
        target._obj.InvlpgReady = FakeDiagnostics.InvlpgReady
        target._obj.SystemCr3 = FakeDiagnostics.SystemCr3
        return True

    def get_main_module(self, pid):
        assert pid == 11208
        return 0x140000000

    def read(self, pid, address, size):
        assert pid == 11208
        assert address == 0x140000000
        header = bytearray(size)
        header[:2] = b"MZ"
        header[0x3C:0x40] = (0x80).to_bytes(4, "little")
        header[0x88:0x8C] = (123456).to_bytes(4, "little")
        return bytes(header)

    def close(self):
        self.closed = True


def test_probe_writes_read_only_evidence(monkeypatch):
    monkeypatch.setenv("CODEGUARD_CARD", "test-card")
    monkeypatch.setattr(recovery, "CodeGuardReader", FakeReader)
    monkeypatch.setattr(
        recovery, "parse_remote_pe", lambda reader, pid, base: (0x5000, [FakeSection()])
    )
    output = Path.cwd() / f".test-pak-probe-{uuid.uuid4().hex}.json"
    try:
        result = recovery.probe(11208, output)

        assert result["access"] == "read-only"
        assert result["mz"] is True
        assert result["image_base"] == "0x140000000"
        assert result["sections"][0]["name"] == ".data"
        assert json.loads(output.read_text(encoding="utf-8"))["pid"] == 11208
    finally:
        output.unlink(missing_ok=True)
