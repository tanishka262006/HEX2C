"""Focused Phase 2 tests for binary conversion and AVR disassembly."""

from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hex2c import converter
from hex2c.converter import ConversionError, convert_hex_to_bin_and_asm, hex_to_bin
from hex2c.hex_parser import parse_hex_bytes, parse_hex_text


def _make_record(addr: int, rec_type: int, data: bytes) -> str:
    header = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rec_type]) + data
    checksum = (-sum(header)) & 0xFF
    return ":" + (header + bytes([checksum])).hex().upper()


def test_hex_to_bin_preserves_addresses_and_gaps():
    rec1 = _make_record(0x0000, 0x00, bytes.fromhex("0000"))
    rec2 = _make_record(0x0008, 0x00, bytes.fromhex("0895"))
    parsed = parse_hex_text(f"{rec1}\n{rec2}\n:00000001FF")

    bin_res = hex_to_bin(parsed)

    assert bin_res.base_address == 0x0000
    assert len(bin_res.binary_data) == 10
    assert bin_res.binary_data[0:2] == b"\x00\x00"
    assert bin_res.binary_data[2:8] == b"\xff" * 6
    assert bin_res.binary_data[8:10] == b"\x08\x95"
    assert len(bin_res.flash_segments) == 2


def test_hex_to_bin_excludes_eeprom_section_with_warning():
    flash_rec = _make_record(0x0000, 0x00, bytes.fromhex("0000"))
    ext_eeprom = _make_record(0x0000, 0x04, bytes.fromhex("0081"))
    eeprom_rec = _make_record(0x0000, 0x00, bytes.fromhex("ABCD"))
    parsed = parse_hex_text(f"{flash_rec}\n{ext_eeprom}\n{eeprom_rec}\n:00000001FF")

    bin_res = hex_to_bin(parsed)
    assert len(bin_res.binary_data) == 2
    assert any("non-flash" in w for w in bin_res.warnings)

    only_eeprom = parse_hex_text(f"{ext_eeprom}\n{eeprom_rec}\n:00000001FF")
    with pytest.raises(ConversionError, match="no flash memory"):
        hex_to_bin(only_eeprom)


def test_disassemble_sample_blink_pb5():
    sample_path = Path(__file__).resolve().parents[1] / "samples" / "blink_pb5.hex"
    parsed = parse_hex_bytes(sample_path.read_bytes(), filename=sample_path.name)

    res = convert_hex_to_bin_and_asm(parsed, prefer_external=False)

    assert res.backend == "builtin-avr"
    assert res.unsupported_count == 0
    mnemonics = [ins.mnemonic for ins in res.instructions]
    assert mnemonics == ["ldi", "out", "ldi", "in", "eor", "out", "ldi", "dec", "brne", "rjmp"]
    assert res.instructions[0].operands == "r16, 0x20"
    assert res.instructions[8].comment == "0xe"
    assert res.instructions[9].comment == "0x6"


def test_disassemble_32bit_and_io_instructions():
    # sbi 0x05, 5 (9A2D) | call 0x0100 (940E 0080) | lds r16, 0x00C6 (9000 00C6) | ret (9508)
    words = [0x9A2D, 0x940E, 0x0080, 0x9100, 0x00C6, 0x9508]
    raw = b"".join(w.to_bytes(2, "little") for w in words)
    rec = _make_record(0x0000, 0x00, raw)
    parsed = parse_hex_text(f"{rec}\n:00000001FF")

    res = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    assert res.unsupported_count == 0
    assert [(i.mnemonic, i.operands) for i in res.instructions] == [
        ("sbi", "0x05, 5"),
        ("call", "0x100"),
        ("lds", "r16, 0x00c6"),
        ("ret", ""),
    ]


def test_unsupported_opcode_and_odd_byte_handled_gracefully():
    # 0xFFFF is unprogrammed flash / invalid opcode, plus odd trailing byte 0xAA
    rec = _make_record(0x0000, 0x00, bytes.fromhex("FFFFAA"))
    parsed = parse_hex_text(f"{rec}\n:00000001FF")

    res = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    assert res.unsupported_count == 2
    assert res.instructions[0].mnemonic == ".word"
    assert res.instructions[0].supported is False
    assert res.instructions[1].mnemonic == ".byte"
    assert res.instructions[1].supported is False
    assert any("unsupported" in w.lower() for w in res.warnings)


def test_objdump_integration_and_failure_fallback(monkeypatch):
    rec = _make_record(0x0000, 0x00, bytes.fromhex("00E20895"))
    parsed = parse_hex_text(f"{rec}\n:00000001FF")

    monkeypatch.setattr(converter, "find_avr_objdump", lambda: "C:/fake/avr-objdump.exe")

    def fake_run_ok(cmd, **kwargs):
        assert kwargs.get("shell") is False
        assert "-m" in cmd and "avr:5" in cmd
        stdout = (
            "   0:\t00 e2       \tldi\tr16, 0x20\t; 32\n"
            "   2:\t08 95       \tret\n"
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run_ok)
    ok_res = convert_hex_to_bin_and_asm(parsed, prefer_external=True)
    assert ok_res.backend == "avr-objdump"
    assert [i.mnemonic for i in ok_res.instructions] == ["ldi", "ret"]

    def fake_run_fail(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="objdump crashed")

    monkeypatch.setattr(subprocess, "run", fake_run_fail)
    fb_res = convert_hex_to_bin_and_asm(parsed, prefer_external=True)
    assert fb_res.backend == "builtin-avr"
    assert any("fell back" in w for w in fb_res.warnings)


def test_muls_fmul_and_high_unrecognized_warning():
    # muls r17, r18 (0x0212) | fmul r16, r17 (0x0309) | 4x unsupported 0x00B1
    words = [0x0212, 0x0309, 0x00B1, 0x00B1, 0x00B1, 0x00B1]
    raw = b"".join(w.to_bytes(2, "little") for w in words)
    rec = _make_record(0x0000, 0x00, raw)
    parsed = parse_hex_text(f"{rec}\n:00000001FF")

    res = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    assert res.instructions[0].mnemonic == "muls"
    assert res.instructions[0].operands == "r17, r18"
    assert res.instructions[1].mnemonic == "fmul"
    assert res.unsupported_count == 4
    assert any("different microcontroller architecture" in w for w in res.warnings)

