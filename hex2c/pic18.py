"""Microchip PIC18 disassembly and rule-based C reconstruction module."""

from __future__ import annotations

import re

from hex2c.config import McuProfile
from hex2c.converter import Instruction
from hex2c.hex_parser import HexSegment
from hex2c.reconstructor import (
    PeripheralAccess,
    ReconstructedFunction,
    ReconstructionResult,
)

# PIC18 Access Bank SFRs (8-bit offset 0x80..0xFF, full 12-bit 0xF80..0xFFF)
PIC18_SFRS: dict[int, tuple[str, str]] = {
    0x80: ("PORTA", "GPIO"),
    0x81: ("PORTB", "GPIO"),
    0x82: ("PORTC", "GPIO"),
    0x83: ("PORTD", "GPIO"),
    0x84: ("PORTE", "GPIO"),
    0x89: ("LATA", "GPIO"),
    0x8A: ("LATB", "GPIO"),
    0x8B: ("LATC", "GPIO"),
    0x8C: ("LATD", "GPIO"),
    0x8D: ("LATE", "GPIO"),
    0x92: ("TRISA", "GPIO"),
    0x93: ("TRISB", "GPIO"),
    0x94: ("TRISC", "GPIO"),
    0x95: ("TRISD", "GPIO"),
    0x96: ("TRISE", "GPIO"),
    0x9D: ("PIE1", "Interrupt"),
    0x9E: ("PIR1", "Interrupt"),
    0x9F: ("IPR1", "Interrupt"),
    0xAB: ("RCSTA", "UART"),
    0xAC: ("TXSTA", "UART"),
    0xAD: ("TXREG", "UART"),
    0xAE: ("RCREG", "UART"),
    0xAF: ("SPBRG", "UART"),
    0xC0: ("ADCON2", "ADC"),
    0xC1: ("ADCON1", "ADC"),
    0xC2: ("ADCON0", "ADC"),
    0xC3: ("ADRESL", "ADC"),
    0xC4: ("ADRESH", "ADC"),
    0xCA: ("T2CON", "Timer"),
    0xCB: ("PR2", "Timer"),
    0xCC: ("TMR2", "Timer"),
    0xCD: ("T1CON", "Timer"),
    0xCE: ("TMR1L", "Timer"),
    0xCF: ("TMR1H", "Timer"),
    0xD3: ("OSCCON", "System"),
    0xD5: ("T0CON", "Timer"),
    0xD6: ("TMR0L", "Timer"),
    0xD7: ("TMR0H", "Timer"),
    0xD8: ("STATUS", "System"),
    0xE0: ("BSR", "System"),
    0xE8: ("WREG", "System"),
    0xF0: ("INTCON3", "Interrupt"),
    0xF1: ("INTCON2", "Interrupt"),
    0xF2: ("INTCON", "Interrupt"),
}

_COND_BRANCHES = {
    "bz": "==",
    "bnz": "!=",
    "bc": "carry_set",
    "bnc": "carry_clear",
    "bov": "overflow_set",
    "bnov": "overflow_clear",
    "bn": "<0",
    "bnn": ">=0",
}

_HEX_RE = re.compile(r"0x([0-9a-fA-F]+)")


def _sign_extend(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val ^ sign) - sign


def _decode_pic18_word(data: bytes, offset: int, pc: int) -> tuple[int, Instruction]:
    """Decode one 16-bit or 32-bit PIC18 instruction at data[offset:]."""
    if offset + 1 >= len(data):
        b = data[offset : offset + 1]
        return 1, Instruction(pc, b, ".byte", f"0x{b[0]:02x}", "odd trailing byte", False)

    w = int.from_bytes(data[offset : offset + 2], "little")

    def inst(mnem: str, ops: str = "", cmt: str = "", sup: bool = True, size: int = 2) -> tuple[int, Instruction]:
        return size, Instruction(pc, data[offset : offset + size], mnem, ops, cmt, sup)

    fixed = {
        0x0000: ("nop", ""),
        0x0003: ("sleep", ""),
        0x0004: ("clrwdt", ""),
        0x0005: ("push", ""),
        0x0006: ("pop", ""),
        0x0007: ("daw", ""),
        0x0008: ("tblrd*", ""),
        0x0009: ("tblrd*+", ""),
        0x000A: ("tblrd*-", ""),
        0x000B: ("tblrd+*", ""),
        0x000C: ("tblwt*", ""),
        0x000D: ("tblwt*+", ""),
        0x000E: ("tblwt*-", ""),
        0x000F: ("tblwt+*", ""),
        0x0010: ("retfie", "0"),
        0x0011: ("retfie", "1"),
        0x0012: ("return", "0"),
        0x0013: ("return", "1"),
        0x00FF: ("reset", ""),
    }
    if w in fixed:
        return inst(*fixed[w])

    # 32-bit instructions (second word 0xFxxx)
    if offset + 3 < len(data):
        w2 = int.from_bytes(data[offset + 2 : offset + 4], "little")
        if (w2 & 0xF000) == 0xF000:
            if (w & 0xFE00) == 0xEC00:
                target = (((w2 & 0xFFF) << 8) | (w & 0xFF)) * 2
                s = (w >> 8) & 1
                return inst("call", f"0x{target:x}, {s}", f"0x{target:x}", size=4)
            if (w & 0xFF00) == 0xEF00:
                target = (((w2 & 0xFFF) << 8) | (w & 0xFF)) * 2
                return inst("goto", f"0x{target:x}", f"0x{target:x}", size=4)
            if (w & 0xF000) == 0xC000:
                return inst("movff", f"0x{w & 0xFFF:03x}, 0x{w2 & 0xFFF:03x}", size=4)
            if (w & 0xFFC0) == 0xEE00 and (w2 & 0xFF00) == 0xF000:
                fn = (w >> 4) & 0x3
                k12 = ((w & 0xF) << 8) | (w2 & 0xFF)
                return inst("lfsr", f"{fn}, 0x{k12:03x}", size=4)

    if (w & 0xFFF0) == 0x0100:
        return inst("movlb", f"0x{w & 0xF:x}")

    lit_map = {
        0x0800: "sublw",
        0x0900: "iorlw",
        0x0A00: "xorlw",
        0x0B00: "andlw",
        0x0C00: "retlw",
        0x0D00: "mullw",
        0x0E00: "movlw",
        0x0F00: "addlw",
    }
    if (w & 0xFF00) in lit_map:
        return inst(lit_map[w & 0xFF00], f"0x{w & 0xFF:02x}")

    if (w & 0xFE00) == 0x0200:
        return inst("mulwf", f"0x{w & 0xFF:02x}, {(w >> 8) & 1}")

    # Relative BRA / RCALL
    if (w & 0xF000) == 0xD000:
        rel = _sign_extend(w & 0x7FF, 11) * 2
        target = (pc + 2 + rel) & 0xFFFFF
        mnem = "rcall" if (w & 0x0800) else "bra"
        return inst(mnem, f"0x{target:x}", f"0x{target:x}")

    # Conditional branches
    cond_map = {
        0xE000: "bz",
        0xE100: "bnz",
        0xE200: "bc",
        0xE300: "bnc",
        0xE400: "bov",
        0xE500: "bnov",
        0xE600: "bn",
        0xE700: "bnn",
    }
    if (w & 0xFF00) in cond_map:
        rel = _sign_extend(w & 0xFF, 8) * 2
        target = (pc + 2 + rel) & 0xFFFFF
        return inst(cond_map[w & 0xFF00], f"0x{target:x}", f"0x{target:x}")

    # Bit-oriented file operations
    bit_map = {0x7000: "btg", 0x8000: "bsf", 0x9000: "bcf", 0xA000: "btfss", 0xB000: "btfsc"}
    if (w & 0xF000) in bit_map:
        f = w & 0xFF
        b = (w >> 9) & 0x7
        a = (w >> 8) & 1
        return inst(bit_map[w & 0xF000], f"0x{f:02x}, {b}, {a}")

    # File-only (f, a)
    fa_map = {
        0x6000: "cpfslt",
        0x6200: "cpfseq",
        0x6400: "cpfsgt",
        0x6600: "tstfsz",
        0x6800: "setf",
        0x6A00: "clrf",
        0x6C00: "negf",
        0x6E00: "movwf",
    }
    if (w & 0xFE00) in fa_map:
        return inst(fa_map[w & 0xFE00], f"0x{w & 0xFF:02x}, {(w >> 8) & 1}")

    # Byte-oriented (f, d, a)
    fda_map = {
        0x0400: "decf",
        0x1000: "iorwf",
        0x1400: "andwf",
        0x1800: "xorwf",
        0x1C00: "comf",
        0x2000: "addwfc",
        0x2400: "addwf",
        0x2800: "incf",
        0x2C00: "decfsz",
        0x3000: "rrcf",
        0x3400: "rlcf",
        0x3800: "swapf",
        0x3C00: "incfsz",
        0x4000: "rrncf",
        0x4400: "rlncf",
        0x4800: "infsnz",
        0x4C00: "dcfsnz",
        0x5000: "movf",
        0x5400: "subfwb",
        0x5800: "subwf",
        0x5C00: "subwfb",
    }
    if (w & 0xFC00) in fda_map:
        return inst(
            fda_map[w & 0xFC00],
            f"0x{w & 0xFF:02x}, {(w >> 9) & 1}, {(w >> 8) & 1}",
        )

    return inst("dw", f"0x{w:04x}", "unsupported/data word", sup=False)


def disassemble_pic18_builtin(
    binary_data: bytes,
    base_address: int,
    segments: list[HexSegment],
) -> list[Instruction]:
    """Disassemble PIC18 flash segments."""
    instructions: list[Instruction] = []
    for seg in segments:
        seg_bytes = binary_data[seg.start - base_address : seg.end - base_address]
        offset = 0
        while offset < len(seg_bytes):
            size, insn = _decode_pic18_word(seg_bytes, offset, seg.start + offset)
            instructions.append(insn)
            offset += size
    return instructions


def _resolve_pic18_target(insn: Instruction) -> int | None:
    text = insn.comment or insn.operands
    m = _HEX_RE.search(text)
    return int(m.group(1), 16) if m else None


def _resolve_pic18_reg(
    file_addr: int,
    access: int,
    bsr: int,
    peripherals: dict[str, PeripheralAccess],
    op_kind: str,
) -> str:
    # Access bank: 0x80..0xFF maps to SFRs 0xF80..0xFFF; 12-bit movff >= 0xF80 also maps to SFRs
    sfr_off: int | None = None
    if file_addr >= 0xF80:
        sfr_off = file_addr & 0xFF
    elif access == 0 and file_addr >= 0x80:
        sfr_off = file_addr
    elif access == 1 and bsr == 0xF and file_addr >= 0x80:
        sfr_off = file_addr

    if sfr_off is not None and sfr_off in PIC18_SFRS:
        name, category = PIC18_SFRS[sfr_off]
        if name not in peripherals:
            peripherals[name] = PeripheralAccess(
                name=name, category=category, address=f"SFR 0xF{sfr_off:02X}"
            )
        if op_kind not in peripherals[name].operations:
            peripherals[name].operations.append(op_kind)
        return name

    full_addr = file_addr if file_addr > 0xFF else ((bsr << 8) | file_addr if access else file_addr)
    return f"ram_0x{full_addr:03X}"


def reconstruct_pic18_c(
    instructions: list[Instruction],
    mcu: McuProfile,
    backend: str,
    unsupported_count: int,
) -> ReconstructionResult:
    """Reconstruct readable C code from PIC18 disassembly."""
    if not instructions:
        return ReconstructionResult(
            mcu=mcu,
            c_code="/* No PIC18 instructions available. */\n",
            functions=[],
            peripherals=[],
            loops_detected=0,
            branches_detected=0,
            total_instructions=0,
            lifted_instructions=0,
            uncertain_items=["Empty instruction stream."],
            limitations=["Empty instruction stream."],
        )

    addr_to_idx = {ins.address: idx for idx, ins in enumerate(instructions)}
    func_names: dict[int, str] = {instructions[0].address: "main"}
    first = instructions[0]
    if first.mnemonic in ("goto", "bra"):
        t = _resolve_pic18_target(first)
        if t is not None and t in addr_to_idx and t != first.address:
            func_names[first.address] = "reset_vector"
            func_names[t] = "main"
    if 0x0008 in addr_to_idx and 0x0008 not in func_names:
        func_names[0x0008] = "isr_high"
    if 0x0018 in addr_to_idx and 0x0018 not in func_names:
        func_names[0x0018] = "isr_low"

    for ins in instructions:
        if ins.mnemonic in ("call", "rcall"):
            t = _resolve_pic18_target(ins)
            if t is not None and t in addr_to_idx and t not in func_names:
                func_names[t] = f"func_{t:04x}"

    sorted_starts = sorted(func_names.keys())
    peripherals: dict[str, PeripheralAccess] = {}
    func_blocks: list[str] = []
    func_metas: list[ReconstructedFunction] = []
    all_uncertain: list[str] = []
    total_loops = 0
    total_branches = 0
    total_lifted = 0

    for pos, start_addr in enumerate(sorted_starts):
        s_idx = addr_to_idx[start_addr]
        e_idx = addr_to_idx[sorted_starts[pos + 1]] if pos + 1 < len(sorted_starts) else len(instructions)
        slice_ins = instructions[s_idx:e_idx]
        if not slice_ins:
            continue

        fname = func_names[start_addr]
        local_addr_idx = {ins.address: i for i, ins in enumerate(slice_ins)}
        wreg_expr: str = "WREG"
        wreg_const: int | None = None
        bsr = 0
        last_expr: str | None = None
        uncertain_here: list[str] = []
        body: list[str] = []

        def lift_one(ins: Instruction) -> str:
            nonlocal wreg_expr, wreg_const, bsr, last_expr, total_lifted
            m = ins.mnemonic
            ops = [p.strip() for p in ins.operands.split(",")] if ins.operands else []
            if not ins.supported or m == "dw":
                uncertain_here.append(f"0x{ins.address:04X}: unsupported word ({ins.operands})")
                return f"/* [UNCERTAIN] unsupported word @ 0x{ins.address:04x}: {ins.mnemonic} {ins.operands} */"

            total_lifted += 1
            if m == "nop":
                return "__asm__ volatile(\"nop\");"
            if m == "clrwdt":
                return "ClrWdt();"
            if m == "sleep":
                return "Sleep();"
            if m == "reset":
                return "Reset();"
            if m == "return":
                return "return;"
            if m == "retfie":
                return "return; /* RETFIE */"
            if m == "retlw" and ops:
                return f"return {ops[0]};"
            if m == "movlb" and ops:
                bsr = int(ops[0], 0) & 0xF
                return f"BSR = 0x{bsr:X};"
            if m == "movlw" and ops:
                wreg_const = int(ops[0], 0)
                wreg_expr = f"0x{wreg_const:02X}"
                return f"WREG = {wreg_expr};"
            if m in ("addlw", "sublw", "andlw", "iorlw", "xorlw", "mullw") and ops:
                op_sym = {
                    "addlw": "+", "sublw": "-", "andlw": "&",
                    "iorlw": "|", "xorlw": "^", "mullw": "*",
                }[m]
                wreg_const = None
                wreg_expr = "WREG"
                last_expr = "WREG"
                if m == "sublw":
                    return f"WREG = {ops[0]} - WREG;"
                if m == "mullw":
                    return f"PRODL = (uint8_t)(WREG * {ops[0]});"
                return f"WREG {op_sym}= {ops[0]};"
            if m == "movwf" and len(ops) == 2:
                f_addr, a = int(ops[0], 0), int(ops[1], 0)
                sym = _resolve_pic18_reg(f_addr, a, bsr, peripherals, "write")
                rhs = f"0x{wreg_const:02X}" if wreg_const is not None else "WREG"
                return f"{sym} = {rhs};"
            if m in ("clrf", "setf", "negf") and len(ops) == 2:
                f_addr, a = int(ops[0], 0), int(ops[1], 0)
                sym = _resolve_pic18_reg(f_addr, a, bsr, peripherals, "write")
                last_expr = sym
                if m == "clrf":
                    return f"{sym} = 0;"
                if m == "setf":
                    return f"{sym} = 0xFF;"
                return f"{sym} = -({sym});"
            if m == "movff" and len(ops) == 2:
                src = _resolve_pic18_reg(int(ops[0], 0), 0, bsr, peripherals, "read")
                dst = _resolve_pic18_reg(int(ops[1], 0), 0, bsr, peripherals, "write")
                return f"{dst} = {src};"
            if m in ("bsf", "bcf", "btg") and len(ops) == 3:
                f_addr, b, a = int(ops[0], 0), int(ops[1], 0), int(ops[2], 0)
                sym = _resolve_pic18_reg(f_addr, a, bsr, peripherals, "read-modify-write")
                if m == "bsf":
                    return f"{sym} |= (1U << {b});"
                if m == "bcf":
                    return f"{sym} &= ~(1U << {b});"
                return f"{sym} ^= (1U << {b});"
            if m in ("movf", "incf", "decf", "comf", "addwf", "subwf", "andwf", "iorwf", "xorwf") and len(ops) == 3:
                f_addr, d, a = int(ops[0], 0), int(ops[1], 0), int(ops[2], 0)
                sym = _resolve_pic18_reg(f_addr, a, bsr, peripherals, "read-modify-write" if d == 1 else "read")
                target = sym if d == 1 else "WREG"
                last_expr = target
                if d == 0:
                    wreg_const = None
                if m == "movf":
                    return f"{target} = {sym};"
                if m == "incf":
                    return f"{target} = {sym} + 1;"
                if m == "decf":
                    return f"{target} = {sym} - 1;"
                if m == "comf":
                    return f"{target} = ~{sym};"
                op_sym = {"addwf": "+", "subwf": "-", "andwf": "&", "iorwf": "|", "xorwf": "^"}[m]
                if m == "subwf":
                    return f"{target} = {sym} - WREG;"
                return f"{target} = {sym} {op_sym} WREG;"
            if m in ("call", "rcall"):
                t = _resolve_pic18_target(ins)
                wreg_const = None
                if t is not None and t in func_names:
                    return f"{func_names[t]}();"
                uncertain_here.append(f"0x{ins.address:04X}: call to unmapped 0x{t:04X}" if t is not None else f"0x{ins.address:04X}: call")
                return f"/* [UNCERTAIN] {m} {ins.operands} */"
            if m in ("goto", "bra"):
                t = _resolve_pic18_target(ins)
                if t is not None and t in func_names:
                    return f"{func_names[t]}(); return; /* tail jump */"
                uncertain_here.append(f"0x{ins.address:04X}: jump to {ins.operands}")
                return f"goto label_{t:04x}; /* [UNCERTAIN] jump */" if t is not None else f"/* [UNCERTAIN] {m} {ins.operands} */"
            uncertain_here.append(f"0x{ins.address:04X}: unhandled PIC18 opcode ({m} {ins.operands})")
            return f"/* [UNCERTAIN] {m} {ins.operands} */"

        i = 0
        while i < len(slice_ins):
            ins = slice_ins[i]
            m = ins.mnemonic
            # Skip-based polling idiom (btfss/btfsc + bra/goto back)
            if m in ("btfss", "btfsc") and i + 1 < len(slice_ins):
                ops = [p.strip() for p in ins.operands.split(",")]
                nxt = slice_ins[i + 1]
                if len(ops) == 3 and nxt.mnemonic in ("bra", "goto") and _resolve_pic18_target(nxt) == ins.address:
                    f_addr, b, a = int(ops[0], 0), int(ops[1], 0), int(ops[2], 0)
                    sym = _resolve_pic18_reg(f_addr, a, bsr, peripherals, "read")
                    cond = f"!({sym} & (1U << {b}))" if m == "btfss" else f"({sym} & (1U << {b}))"
                    total_loops += 1
                    total_branches += 1
                    total_lifted += 2
                    body.append(f"    while ({cond}) {{ /* busy-wait */ }}")
                    i += 2
                    continue
            # Unconditional backward bra/goto -> while(1)
            if m in ("bra", "goto"):
                t = _resolve_pic18_target(ins)
                if t is not None and t in local_addr_idx and local_addr_idx[t] <= i and t == slice_ins[0].address and len(body) > 0:
                    total_loops += 1
                    total_lifted += 1
                    indented = ["    " + line for line in body]
                    body = ["    while (1) {", *indented, "    }"]
                    i += 1
                    continue
            if m in _COND_BRANCHES:
                t = _resolve_pic18_target(ins)
                total_branches += 1
                total_lifted += 1
                cond_op = _COND_BRANCHES[m]
                if cond_op in ("==", "!=") and last_expr:
                    cond_txt = f"({last_expr} {cond_op} 0)"
                else:
                    uncertain_here.append(f"0x{ins.address:04X}: branch condition for {m}")
                    cond_txt = f"/* [UNCERTAIN] STATUS.{cond_op} */ flag_{cond_op}"
                if t is not None and t in local_addr_idx and local_addr_idx[t] <= i:
                    total_loops += 1
                body.append(f"    if {cond_txt} {{ goto label_{t:04x}; }}" if t is not None else f"    if {cond_txt} {{ /* branch */ }}")
                i += 1
                continue
            body.append(f"    {lift_one(ins)}")
            i += 1

        ret_type = "int" if fname == "main" else "void"
        lines = [
            f"/* Reconstructed PIC18 from 0x{slice_ins[0].address:04X}..0x{slice_ins[-1].address:04X} [HEURISTIC] */",
            f"{ret_type} {fname}(void) {{",
            "    uint8_t WREG = 0, BSR = 0;",
            *body,
        ]
        if fname == "main" and (not body or not body[-1].strip().startswith("return")):
            lines.append("    return 0;")
        lines.append("}")
        func_blocks.append("\n".join(lines))
        all_uncertain.extend(uncertain_here)
        func_metas.append(
            ReconstructedFunction(
                name=fname,
                start_address=slice_ins[0].address,
                end_address=slice_ins[-1].address + len(slice_ins[-1].raw_bytes),
                instruction_count=len(slice_ins),
                is_isr_or_entry=fname in ("main", "reset_vector", "isr_high", "isr_low"),
                uncertain_count=len(uncertain_here),
            )
        )

    top_lines = [
        "/*",
        f" * HEX2C Heuristic C Reconstruction ({mcu.display_name})",
        f" * Disassembly backend: {backend}",
        " * Status: HEURISTIC RECONSTRUCTION - functional equivalence is NOT verified.",
        " */",
        "#include <stdint.h>",
        "#include <xc.h>",
        "",
    ]
    periph_list = sorted(peripherals.values(), key=lambda x: (x.category, x.name))
    if periph_list:
        top_lines.append("/* Detected PIC18 Peripheral SFRs */")
        for p in periph_list:
            top_lines.append(f"/* {p.category}: {p.name} ({p.address}) - {', '.join(p.operations)} */")
        top_lines.append("")

    full_c = "\n".join(top_lines) + "\n" + "\n\n".join(func_blocks) + "\n"
    limitations = [
        "PIC18 rule-based lifting uses heuristic WREG/BSR tracking; verify SFR banks and indirect FSR accesses manually.",
        "Without XC8/MPASM recompilation or hardware simulation, functional equivalence is unverified.",
    ]
    if unsupported_count:
        limitations.append(f"{unsupported_count} unrecognized/data word(s) could not be lifted to C.")

    return ReconstructionResult(
        mcu=mcu,
        c_code=full_c,
        functions=func_metas,
        peripherals=periph_list,
        loops_detected=total_loops,
        branches_detected=total_branches,
        total_instructions=len(instructions),
        lifted_instructions=total_lifted,
        uncertain_items=all_uncertain,
        limitations=limitations,
    )

