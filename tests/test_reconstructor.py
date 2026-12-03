"""Focused Phase 3 tests for AVR static analysis and C reconstruction."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hex2c.converter import convert_hex_to_bin_and_asm
from hex2c.hex_parser import parse_hex_bytes, parse_hex_text
from hex2c.reconstructor import reconstruct_c_code


def _make_record(addr: int, rec_type: int, data: bytes) -> str:
    header = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rec_type]) + data
    checksum = (-sum(header)) & 0xFF
    return ":" + (header + bytes([checksum])).hex().upper()


def test_reconstruct_blink_pb5():
    sample_path = Path(__file__).resolve().parents[1] / "samples" / "blink_pb5.hex"
    parsed = parse_hex_bytes(sample_path.read_bytes(), filename=sample_path.name)
    disasm = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    rec = reconstruct_c_code(disasm)

    assert rec.is_verified is False
    assert "HEURISTIC RECONSTRUCTION" in rec.c_code
    assert "DDRB = 0x20;" in rec.c_code
    assert "PORTB =" in rec.c_code
    assert "while (1)" in rec.c_code
    assert "r18--;" in rec.c_code
    assert "} while (r18 != 0);" in rec.c_code
    assert rec.loops_detected >= 2

    periph_names = {p.name: p.category for p in rec.peripherals}
    assert periph_names["DDRB"] == "GPIO"
    assert periph_names["PORTB"] == "GPIO"


def test_reconstruct_uart_tx_functions_and_peripherals():
    sample_path = Path(__file__).resolve().parents[1] / "samples" / "uart_tx.hex"
    parsed = parse_hex_bytes(sample_path.read_bytes(), filename=sample_path.name)
    disasm = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    rec = reconstruct_c_code(disasm)

    func_names = [f.name for f in rec.functions]
    assert "main" in func_names
    assert "func_0018" in func_names
    assert "func_0018();" in rec.c_code
    assert "r16++;" in rec.c_code
    assert "r16 != 0x5B" in rec.c_code

    periph_names = {p.name: p.category for p in rec.peripherals}
    assert periph_names["UBRR0L"] == "UART"
    assert periph_names["UCSR0B"] == "UART"
    assert periph_names["UCSR0A"] == "UART"
    assert periph_names["UDR0"] == "UART"


def test_reconstruct_timer_polling_and_forward_if():
    # sbis 0x15, 0 (TIFR0) | rjmp .-4 (wait) | ldi r16, 1 | cpi r16, 2 | breq .+2 | inc r16 | ret
    # sbis 0x15, 0 = 0x9BA8 | rjmp -2 = 0xCFFE | ldi r16, 1 = 0xE001 | cpi r16, 2 = 0x3002
    # breq +1 = 0xF009 | inc r16 = 0x9503 | ret = 0x9508
    words = [0x9BA8, 0xCFFE, 0xE001, 0x3002, 0xF009, 0x9503, 0x9508]
    raw = b"".join(w.to_bytes(2, "little") for w in words)
    rec_hex = _make_record(0x0000, 0x00, raw)
    parsed = parse_hex_text(f"{rec_hex}\n:00000001FF")
    disasm = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    rec = reconstruct_c_code(disasm)

    assert "while (!(TIFR0 & (1U << 0)))" in rec.c_code
    assert "if (!(r16 == 0x02))" in rec.c_code
    assert any(p.name == "TIFR0" and p.category == "Timer" for p in rec.peripherals)


def test_uncertain_markers_for_unsupported_and_indirect():
    # 0xFFFF (unsupported) | icall (0x9509) | ld r16, X (0x910C) | ret (0x9508)
    words = [0xFFFF, 0x9509, 0x910C, 0x9508]
    raw = b"".join(w.to_bytes(2, "little") for w in words)
    rec_hex = _make_record(0x0000, 0x00, raw)
    parsed = parse_hex_text(f"{rec_hex}\n:00000001FF")
    disasm = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    rec = reconstruct_c_code(disasm)

    assert "[UNCERTAIN]" in rec.c_code
    assert len(rec.uncertain_items) >= 3
    assert any("unsupported" in item.lower() for item in rec.uncertain_items)
    assert any("indirect" in item.lower() for item in rec.uncertain_items)


def test_carry_and_multiply_lifting():
    # sbc r25, r26 (0x0B9A) | adc r25, r26 (0x1F9A) | muls r17, r18 (0x0212) | ret (0x9508)
    words = [0x0B9A, 0x1F9A, 0x0212, 0x9508]
    raw = b"".join(w.to_bytes(2, "little") for w in words)
    rec_hex = _make_record(0x0000, 0x00, raw)
    parsed = parse_hex_text(f"{rec_hex}\n:00000001FF")
    disasm = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    rec = reconstruct_c_code(disasm)

    assert "uint8_t carry = 0;" in rec.c_code
    assert "r25 -= (r26 + carry);" in rec.c_code
    assert "r25 += r26 + carry;" in rec.c_code
    assert "r0 = (uint8_t)(r17 * r18);" in rec.c_code

