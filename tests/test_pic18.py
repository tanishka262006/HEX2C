"""Focused tests for PIC18 disassembly, C reconstruction, and web API."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import app
from hex2c.converter import convert_hex_to_bin_and_asm
from hex2c.hex_parser import parse_hex_bytes, parse_hex_text
from hex2c.reconstructor import reconstruct_c_code


def _make_record(addr: int, rec_type: int, data: bytes) -> str:
    header = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rec_type]) + data
    checksum = (-sum(header)) & 0xFF
    return ":" + (header + bytes([checksum])).hex().upper()


def test_pic18_sample_disassembly_and_c_reconstruction():
    sample_path = Path(__file__).resolve().parents[1] / "samples" / "pic18_blink.hex"
    parsed = parse_hex_bytes(sample_path.read_bytes(), mcu_id="pic18f4550", filename=sample_path.name)
    disasm = convert_hex_to_bin_and_asm(parsed, prefer_external=True)

    assert disasm.backend == "builtin-pic18"
    assert disasm.unsupported_count == 0
    assert [i.mnemonic for i in disasm.instructions] == [
        "clrf",
        "btg",
        "movlw",
        "movwf",
        "decf",
        "bnz",
        "bra",
    ]

    rec = reconstruct_c_code(disasm)
    assert "TRISB = 0;" in rec.c_code
    assert "LATB ^= (1U << 0);" in rec.c_code
    assert "ram_0x010 = 0xFF;" in rec.c_code
    assert {p.name for p in rec.peripherals} == {"TRISB", "LATB"}


def test_pic18_32bit_and_config_bits_exclusion():
    # goto 0x0020 (0xEF10 0xF000) | btfss TXSTA(0xAC), 1, 0 (0xA2AC) | bra .-2 (0xD7FE) | return (0x0012)
    flash_words = [0xEF10, 0xF000, 0xA2AC, 0xD7FE, 0x0012]
    flash_rec = _make_record(0x0000, 0x00, b"".join(w.to_bytes(2, "little") for w in flash_words))
    ext_cfg = _make_record(0x0000, 0x04, bytes.fromhex("0030"))
    cfg_rec = _make_record(0x0000, 0x00, bytes.fromhex("0000"))

    parsed = parse_hex_text(f"{flash_rec}\n{ext_cfg}\n{cfg_rec}\n:00000001FF", mcu_id="pic18f4550")
    disasm = convert_hex_to_bin_and_asm(parsed)

    assert any("0x200000" in w for w in disasm.warnings)
    assert disasm.instructions[0].mnemonic == "goto"
    assert disasm.instructions[0].operands == "0x20"

    rec = reconstruct_c_code(disasm)
    assert "while (!(TXSTA & (1U << 1)))" in rec.c_code
    assert any(p.name == "TXSTA" and p.category == "UART" for p in rec.peripherals)


def test_pic18_web_conversion_endpoint():
    client = app.test_client()
    resp = client.post(
        "/api/convert",
        json={"sample_name": "pic18_blink.hex", "mcu_id": "pic18f4550"},
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["summary"]["disassembly"]["backend"] == "builtin-pic18"
    assert "TRISB = 0;" in body["c_code"]
    assert "LATB" in body["c_code"]

