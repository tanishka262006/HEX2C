"""Focused Phase 1 tests for Intel HEX validation and parsing."""

from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hex2c.config import MAX_HEX_FILE_BYTES, get_mcu_profile
from hex2c.hex_parser import HexValidationError, parse_hex_bytes, parse_hex_text


VALID_BLINK_HEX = "\n".join(
    [
        ":1000000000E204B910E205B1012705B92FEF2A959E",
        ":04001000F1F7F9CF1C",
        ":00000001FF",
    ]
)


def _compute_record(byte_count: int, addr: int, rec_type: int, data: bytes) -> str:
    header = bytes([byte_count, (addr >> 8) & 0xFF, addr & 0xFF, rec_type]) + data
    checksum = (-sum(header)) & 0xFF
    return ":" + (header + bytes([checksum])).hex().upper()


def test_valid_hex_parsing_and_segments():
    rec1 = _compute_record(
        16,
        0x0000,
        0x00,
        bytes.fromhex("00E204B910E205B1012705B92FEF2A95"),
    )
    rec2 = _compute_record(4, 0x0010, 0x00, bytes.fromhex("F1F7F9CF"))
    hex_text = "\n".join([rec1, rec2, ":00000001FF"])

    result = parse_hex_text(hex_text, mcu_id="atmega328p", filename="blink.hex")

    assert result.total_bytes == 20
    assert result.min_address == 0x0000
    assert result.max_address == 0x0013
    assert len(result.segments) == 1
    assert result.segments[0].start == 0x0000
    assert result.segments[0].end == 0x0014
    assert result.record_counts["data"] == 2
    assert result.record_counts["eof"] == 1
    assert result.warnings == []


def test_extended_address_records_supported():
    ext_lin = _compute_record(2, 0x0000, 0x04, bytes.fromhex("0000"))
    data_rec = _compute_record(4, 0x0100, 0x00, bytes.fromhex("00000000"))
    start_rec = _compute_record(4, 0x0000, 0x05, bytes.fromhex("00000100"))
    hex_text = "\n".join([ext_lin, data_rec, start_rec, ":00000001FF"])

    result = parse_hex_text(hex_text, mcu_id="atmega328p")
    assert result.min_address == 0x0100
    assert result.entry_point == 0x0100
    assert result.record_counts["ext_lin_addr"] == 1
    assert result.record_counts["start_lin_addr"] == 1


def test_checksum_mismatch_rejected():
    bad_hex = "\n".join(
        [
            ":0400000000E204B900",
            ":00000001FF",
        ]
    )
    with pytest.raises(HexValidationError, match="checksum mismatch"):
        parse_hex_text(bad_hex)


def test_missing_eof_rejected():
    rec = _compute_record(4, 0x0000, 0x00, bytes.fromhex("00E204B9"))
    with pytest.raises(HexValidationError, match="Missing End-Of-File"):
        parse_hex_text(rec)


def test_records_after_eof_rejected():
    rec = _compute_record(4, 0x0000, 0x00, bytes.fromhex("00E204B9"))
    with pytest.raises(HexValidationError, match="unexpected record after End-Of-File"):
        parse_hex_text(f"{rec}\n:00000001FF\n{rec}")


def test_invalid_extension_and_binary_bytes_rejected():
    with pytest.raises(HexValidationError, match="Unsupported file extension"):
        parse_hex_bytes(b":00000001FF", filename="firmware.bin")

    with pytest.raises(HexValidationError, match="null bytes"):
        parse_hex_bytes(b"\x00\x01\x02", filename="firmware.hex")


def test_oversized_file_rejected():
    oversized = b":00000001FF" + (b" " * (MAX_HEX_FILE_BYTES + 1))
    with pytest.raises(HexValidationError, match="exceeds"):
        parse_hex_bytes(oversized, filename="big.hex")


def test_unsupported_mcu_rejected():
    with pytest.raises(ValueError, match="not supported"):
        get_mcu_profile("stm32f103")


def test_flash_bounds_warning():
    ext_lin = _compute_record(2, 0x0000, 0x04, bytes.fromhex("0001"))
    data_rec = _compute_record(2, 0x0000, 0x00, bytes.fromhex("0000"))
    result = parse_hex_text("\n".join([ext_lin, data_rec, ":00000001FF"]))
    assert any("exceeds" in w for w in result.warnings)


def test_sample_file_parses_cleanly():
    sample_path = Path(__file__).resolve().parents[1] / "samples" / "blink_pb5.hex"
    result = parse_hex_bytes(sample_path.read_bytes(), filename=sample_path.name)
    assert result.total_bytes == 20
    assert result.warnings == []

