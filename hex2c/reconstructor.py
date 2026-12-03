"""Rule-based AVR static analysis and C source code reconstruction."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from hex2c.config import McuProfile
from hex2c.converter import DisassemblyResult, Instruction

# ATmega328P I/O-space registers (0x00..0x3F used by IN/OUT/SBI/CBI/SBIC/SBIS)
ATMEGA328P_IO_REGS: dict[int, tuple[str, str]] = {
    0x03: ("PINB", "GPIO"),
    0x04: ("DDRB", "GPIO"),
    0x05: ("PORTB", "GPIO"),
    0x06: ("PINC", "GPIO"),
    0x07: ("DDRC", "GPIO"),
    0x08: ("PORTC", "GPIO"),
    0x09: ("PIND", "GPIO"),
    0x0A: ("DDRD", "GPIO"),
    0x0B: ("PORTD", "GPIO"),
    0x15: ("TIFR0", "Timer"),
    0x16: ("TIFR1", "Timer"),
    0x17: ("TIFR2", "Timer"),
    0x1E: ("GPIOR0", "System"),
    0x1F: ("EECR", "EEPROM"),
    0x20: ("EEDR", "EEPROM"),
    0x21: ("EEARL", "EEPROM"),
    0x22: ("EEARH", "EEPROM"),
    0x24: ("TCCR0A", "Timer"),
    0x25: ("TCCR0B", "Timer"),
    0x26: ("TCNT0", "Timer"),
    0x27: ("OCR0A", "Timer"),
    0x28: ("OCR0B", "Timer"),
    0x2C: ("SPCR", "SPI"),
    0x2D: ("SPSR", "SPI"),
    0x2E: ("SPDR", "SPI"),
    0x3D: ("SPL", "System"),
    0x3E: ("SPH", "System"),
    0x3F: ("SREG", "System"),
}

# ATmega328P data-space extended peripheral registers (0x60..0xFF used by LDS/STS)
ATMEGA328P_MEM_REGS: dict[int, tuple[str, str]] = {
    **{io_addr + 0x20: info for io_addr, info in ATMEGA328P_IO_REGS.items()},
    0x60: ("WDTCSR", "System"),
    0x6E: ("TIMSK0", "Timer"),
    0x6F: ("TIMSK1", "Timer"),
    0x70: ("TIMSK2", "Timer"),
    0x78: ("ADCL", "ADC"),
    0x79: ("ADCH", "ADC"),
    0x7A: ("ADCSRA", "ADC"),
    0x7B: ("ADCSRB", "ADC"),
    0x7C: ("ADMUX", "ADC"),
    0x80: ("TCCR1A", "Timer"),
    0x81: ("TCCR1B", "Timer"),
    0x82: ("TCCR1C", "Timer"),
    0x84: ("TCNT1L", "Timer"),
    0x85: ("TCNT1H", "Timer"),
    0x88: ("OCR1AL", "Timer"),
    0x89: ("OCR1AH", "Timer"),
    0x8A: ("OCR1BL", "Timer"),
    0x8B: ("OCR1BH", "Timer"),
    0xB0: ("TCCR2A", "Timer"),
    0xB1: ("TCCR2B", "Timer"),
    0xB2: ("TCNT2", "Timer"),
    0xB3: ("OCR2A", "Timer"),
    0xB4: ("OCR2B", "Timer"),
    0xB8: ("TWBR", "TWI"),
    0xB9: ("TWSR", "TWI"),
    0xBA: ("TWAR", "TWI"),
    0xBB: ("TWDR", "TWI"),
    0xBC: ("TWCR", "TWI"),
    0xC0: ("UCSR0A", "UART"),
    0xC1: ("UCSR0B", "UART"),
    0xC2: ("UCSR0C", "UART"),
    0xC4: ("UBRR0L", "UART"),
    0xC5: ("UBRR0H", "UART"),
    0xC6: ("UDR0", "UART"),
}

_BRANCH_CONDITIONS = {
    "breq": ("==", "zero"),
    "brne": ("!=", "nonzero"),
    "brcs": ("<", "carry_set"),
    "brlo": ("<", "carry_set"),
    "brcc": (">=", "carry_clear"),
    "brsh": (">=", "carry_clear"),
    "brlt": ("<s", "signed_lt"),
    "brge": (">=s", "signed_ge"),
    "brmi": ("<0", "negative"),
    "brpl": (">=0", "nonnegative"),
}

_HEX_TARGET_RE = re.compile(r"0x([0-9a-fA-F]+)")
_REL_TARGET_RE = re.compile(r"^\.([+-]\d+)$")


@dataclass
class PeripheralAccess:
    """Detected peripheral register interaction."""

    name: str
    category: str
    address: str
    operations: list[str] = field(default_factory=list)


@dataclass
class ReconstructedFunction:
    """Recovered function metadata and C body."""

    name: str
    start_address: int
    end_address: int
    instruction_count: int
    is_isr_or_entry: bool = False
    uncertain_count: int = 0


@dataclass
class ReconstructionResult:
    """Complete Phase 3 C reconstruction output and analysis summary."""

    mcu: McuProfile
    c_code: str
    functions: list[ReconstructedFunction]
    peripherals: list[PeripheralAccess]
    loops_detected: int
    branches_detected: int
    total_instructions: int
    lifted_instructions: int
    uncertain_items: list[str]
    limitations: list[str]
    is_verified: bool = False
    verification_status: str = "Heuristic static reconstruction (not verified)"

    def summary_dict(self) -> dict[str, object]:
        return {
            "function_count": len(self.functions),
            "functions": [
                {
                    "name": f.name,
                    "start": f"0x{f.start_address:04X}",
                    "end": f"0x{f.end_address:04X}",
                    "instructions": f.instruction_count,
                    "uncertain_count": f.uncertain_count,
                }
                for f in self.functions
            ],
            "peripherals": [
                {
                    "name": p.name,
                    "category": p.category,
                    "address": p.address,
                    "operations": p.operations,
                }
                for p in self.peripherals
            ],
            "loops_detected": self.loops_detected,
            "branches_detected": self.branches_detected,
            "total_instructions": self.total_instructions,
            "lifted_instructions": self.lifted_instructions,
            "uncertain_count": len(self.uncertain_items),
            "uncertain_items": list(self.uncertain_items),
            "limitations": list(self.limitations),
            "is_verified": self.is_verified,
            "verification_status": self.verification_status,
        }


def _parse_int(token: str) -> int | None:
    t = token.strip()
    try:
        return int(t, 0)
    except ValueError:
        return None


def _split_operands(operands: str) -> list[str]:
    if not operands:
        return []
    return [part.strip() for part in operands.split(",")]


def _resolve_target(insn: Instruction) -> int | None:
    """Resolve branch/jump/call target byte address from comment or operands."""
    if insn.comment:
        m = _HEX_TARGET_RE.search(insn.comment)
        if m:
            return int(m.group(1), 16)
    ops = insn.operands.strip()
    if ops.startswith("0x"):
        val = _parse_int(ops)
        if val is not None:
            return val
    m_rel = _REL_TARGET_RE.match(ops)
    if m_rel:
        return insn.address + len(insn.raw_bytes) + int(m_rel.group(1))
    return None


def _resolve_io_reg(
    io_addr: int,
    peripherals: dict[str, PeripheralAccess],
    op_kind: str,
) -> str:
    if io_addr in ATMEGA328P_IO_REGS:
        name, category = ATMEGA328P_IO_REGS[io_addr]
        key = name
        if key not in peripherals:
            peripherals[key] = PeripheralAccess(
                name=name, category=category, address=f"I/O 0x{io_addr:02X}"
            )
        if op_kind not in peripherals[key].operations:
            peripherals[key].operations.append(op_kind)
        return name
    return f"IO_REG(0x{io_addr:02X})"


def _resolve_mem_reg(
    mem_addr: int,
    peripherals: dict[str, PeripheralAccess],
    op_kind: str,
) -> str:
    if mem_addr in ATMEGA328P_MEM_REGS:
        name, category = ATMEGA328P_MEM_REGS[mem_addr]
        if name not in peripherals:
            peripherals[name] = PeripheralAccess(
                name=name, category=category, address=f"MEM 0x{mem_addr:04X}"
            )
        if op_kind not in peripherals[name].operations:
            peripherals[name].operations.append(op_kind)
        return name
    return f"(*(volatile uint8_t *)0x{mem_addr:04X})"


def _format_condition(
    mnemonic: str,
    last_cmp: tuple[str, str] | None,
    last_flag_expr: str | None,
) -> tuple[str, bool]:
    """Build C boolean expression for a conditional branch; returns (expr, is_uncertain)."""
    op, fallback = _BRANCH_CONDITIONS.get(mnemonic, ("!=", "flag"))
    if last_cmp is not None:
        lhs, rhs = last_cmp
        if op in ("<s", ">=s"):
            cmp_op = op[0] if len(op) == 2 else op[:2]
            return f"((int8_t){lhs} {cmp_op} (int8_t){rhs})", False
        if op in ("==", "!=", "<", ">="):
            return f"({lhs} {op} {rhs})", False
    if last_flag_expr is not None:
        if op == "==":
            return f"({last_flag_expr} == 0)", False
        if op == "!=":
            return f"({last_flag_expr} != 0)", False
        if op == "<0":
            return f"((int8_t){last_flag_expr} < 0)", False
        if op == ">=0":
            return f"((int8_t){last_flag_expr} >= 0)", False
    return f"/* [UNCERTAIN] SREG.{fallback} */ flag_{fallback}", True


def _detect_functions(
    instructions: list[Instruction],
) -> tuple[dict[int, str], list[tuple[str, int, int, bool]]]:
    """Identify entry points and subroutine boundaries from call targets and ret instructions."""
    if not instructions:
        return {}, []

    addr_set = {ins.address for ins in instructions}
    func_names: dict[int, str] = {}
    entry_addr = instructions[0].address
    func_names[entry_addr] = "main"

    # If reset vector jumps straight to startup/main, name that target too
    first = instructions[0]
    if first.mnemonic in ("jmp", "rjmp"):
        target = _resolve_target(first)
        if target is not None and target in addr_set and target != entry_addr:
            func_names[entry_addr] = "reset_vector"
            func_names[target] = "main"

    for ins in instructions:
        if ins.mnemonic in ("rcall", "call"):
            target = _resolve_target(ins)
            if target is not None and target in addr_set and target not in func_names:
                func_names[target] = f"func_{target:04x}"

    sorted_starts = sorted(func_names.keys())
    addr_to_idx = {ins.address: idx for idx, ins in enumerate(instructions)}
    ranges: list[tuple[str, int, int, bool]] = []
    for pos, start_addr in enumerate(sorted_starts):
        start_idx = addr_to_idx[start_addr]
        end_idx = (
            addr_to_idx[sorted_starts[pos + 1]]
            if pos + 1 < len(sorted_starts)
            else len(instructions)
        )
        name = func_names[start_addr]
        ranges.append((name, start_idx, end_idx, name in ("main", "reset_vector")))
    return func_names, ranges


class _FunctionLifter:
    """Reconstructs structured C statements for one AVR function slice."""

    def __init__(
        self,
        name: str,
        insns: list[Instruction],
        func_names: dict[int, str],
        peripherals: dict[str, PeripheralAccess],
    ) -> None:
        self.name = name
        self.insns = insns
        self.func_names = func_names
        self.peripherals = peripherals
        self.addr_to_idx = {ins.address: idx for idx, ins in enumerate(insns)}
        self.regs_used: set[str] = set()
        self.reg_expr: dict[str, str] = {}
        self.reg_const: dict[str, int] = {}
        self.last_cmp: tuple[str, str] | None = None
        self.last_flag_expr: str | None = None
        self.loops = 0
        self.branches = 0
        self.lifted = 0
        self.uses_carry = False
        self.uncertain: list[str] = []

    def _note_uncertain(self, addr: int, reason: str) -> None:
        self.uncertain.append(f"0x{addr:04X}: {reason}")

    def _invalidate_state(self) -> None:
        self.reg_expr.clear()
        self.reg_const.clear()
        self.last_cmp = None
        self.last_flag_expr = None

    def _reg_val(self, reg: str) -> str:
        if reg in self.reg_const:
            return f"0x{self.reg_const[reg]:02X}"
        return self.reg_expr.get(reg, reg)

    def _use_reg(self, reg: str) -> str:
        if reg.startswith("r") and reg[1:].isdigit():
            self.regs_used.add(reg)
        return reg

    def _lift_range(self, start: int, end: int, indent: str, lines: list[str]) -> None:
        """Recursively lift instructions [start, end) recognizing loops and branches."""
        idx = start
        while idx < end:
            ins = self.insns[idx]
            mnem = ins.mnemonic.lower()
            ops = _split_operands(ins.operands)

            # Pattern A: Backward conditional branch -> do { ... } while (cond);
            if mnem in _BRANCH_CONDITIONS:
                target = _resolve_target(ins)
                if target is not None and target in self.addr_to_idx:
                    t_idx = self.addr_to_idx[target]
                    if start <= t_idx <= idx:
                        # Emit loop only when we didn't already wrap from t_idx; handle inline if backward
                        cond, is_unc = _format_condition(mnem, self.last_cmp, self.last_flag_expr)
                        if is_unc:
                            self._note_uncertain(ins.address, f"branch condition for {mnem}")
                        self.branches += 1
                        self.loops += 1
                        self.lifted += 1
                        lines.append(
                            f"{indent}if {cond} {{ goto label_{target:04x}; }} /* loop back-edge */"
                        )
                        idx += 1
                        continue

            # Pattern B: Bit skip (sbis/sbic) followed by backward rjmp -> polling while loop
            if mnem in ("sbis", "sbic") and idx + 1 < end and len(ops) == 2:
                next_ins = self.insns[idx + 1]
                io_addr = _parse_int(ops[0])
                bit = _parse_int(ops[1])
                if io_addr is not None and bit is not None:
                    reg_name = _resolve_io_reg(io_addr, self.peripherals, "read")
                    next_target = _resolve_target(next_ins)
                    if (
                        next_ins.mnemonic.lower() in ("rjmp", "jmp")
                        and next_target == ins.address
                    ):
                        self.loops += 1
                        self.branches += 1
                        self.lifted += 2
                        cond_expr = (
                            f"!({reg_name} & (1U << {bit}))"
                            if mnem == "sbis"
                            else f"({reg_name} & (1U << {bit}))"
                        )
                        lines.append(f"{indent}while ({cond_expr}) {{ /* busy-wait */ }}")
                        idx += 2
                        self._invalidate_state()
                        continue
                    # General skip-next-instruction
                    self.branches += 1
                    self.lifted += 1
                    cond_expr = (
                        f"!({reg_name} & (1U << {bit}))"
                        if mnem == "sbis"
                        else f"({reg_name} & (1U << {bit}))"
                    )
                    lines.append(f"{indent}if ({cond_expr}) {{")
                    self._lift_range(idx + 1, idx + 2, indent + "    ", lines)
                    lines.append(f"{indent}}}")
                    idx += 2
                    continue

            # Check if current index is the start of a do-while or while(1) loop
            loop_end = self._find_backedge_end(idx, end)
            if loop_end is not None:
                back_ins = self.insns[loop_end]
                back_mnem = back_ins.mnemonic.lower()
                self._invalidate_state()
                if back_mnem in ("rjmp", "jmp"):
                    self.loops += 1
                    self.lifted += 1
                    lines.append(f"{indent}while (1) {{ /* loop 0x{ins.address:04x}..0x{back_ins.address:04x} */")
                    self._lift_range(idx, loop_end, indent + "    ", lines)
                    lines.append(f"{indent}}}")
                    idx = loop_end + 1
                    self._invalidate_state()
                    continue
                if back_mnem in _BRANCH_CONDITIONS:
                    self.loops += 1
                    self.branches += 1
                    self.lifted += 1
                    lines.append(f"{indent}do {{")
                    self._lift_range(idx, loop_end, indent + "    ", lines)
                    cond, is_unc = _format_condition(back_mnem, self.last_cmp, self.last_flag_expr)
                    if is_unc:
                        self._note_uncertain(back_ins.address, f"loop condition for {back_mnem}")
                    lines.append(f"{indent}}} while {cond};")
                    idx = loop_end + 1
                    self._invalidate_state()
                    continue

            # Pattern C: Forward conditional branch -> structured if (...) when well-nested
            if mnem in _BRANCH_CONDITIONS:
                target = _resolve_target(ins)
                self.branches += 1
                self.lifted += 1
                cond, is_unc = _format_condition(mnem, self.last_cmp, self.last_flag_expr)
                if is_unc:
                    self._note_uncertain(ins.address, f"branch condition for {mnem}")
                if target is not None and target in self.addr_to_idx:
                    t_idx = self.addr_to_idx[target]
                    if idx < t_idx <= end and self._is_clean_if_region(idx + 1, t_idx):
                        # Invert condition for skip-over block
                        lines.append(f"{indent}if (!{cond}) {{")
                        self._lift_range(idx + 1, t_idx, indent + "    ", lines)
                        lines.append(f"{indent}}}")
                        idx = t_idx
                        self._invalidate_state()
                        continue
                target_lbl = f"label_{target:04x}" if target is not None else "unknown_target"
                self._note_uncertain(ins.address, f"unstructured branch to {target_lbl}")
                lines.append(
                    f"{indent}if {cond} {{ goto {target_lbl}; }} /* [UNCERTAIN] unstructured branch */"
                )
                idx += 1
                continue

            lines.append(f"{indent}{self._lift_single(ins)}")
            idx += 1

    def _find_backedge_end(self, start_idx: int, limit_idx: int) -> int | None:
        """Return index of the outermost loop back-edge targeting insns[start_idx].address."""
        target_addr = self.insns[start_idx].address
        best: int | None = None
        for probe in range(start_idx, limit_idx):
            ins = self.insns[probe]
            if ins.mnemonic.lower() in ("rjmp", "jmp", *_BRANCH_CONDITIONS):
                if _resolve_target(ins) == target_addr:
                    best = probe
        return best

    def _is_clean_if_region(self, region_start: int, region_end: int) -> bool:
        """Verify no instruction inside [region_start, region_end) jumps outside or backward past start."""
        for k in range(region_start, region_end):
            ins = self.insns[k]
            if ins.mnemonic.lower() in ("rjmp", "jmp", *_BRANCH_CONDITIONS):
                t = _resolve_target(ins)
                if t is None or t not in self.addr_to_idx:
                    return False
                t_idx = self.addr_to_idx[t]
                if t_idx < region_start or t_idx > region_end:
                    return False
        return True

    def _lift_single(self, ins: Instruction) -> str:
        """Translate a single non-branching AVR instruction into a C statement."""
        mnem = ins.mnemonic.lower()
        ops = _split_operands(ins.operands)

        if not ins.supported or mnem in (".word", ".short", ".byte"):
            self._note_uncertain(ins.address, f"unsupported opcode ({ins.mnemonic} {ins.operands})")
            return f"/* [UNCERTAIN] unsupported instruction @ 0x{ins.address:04x}: {ins.mnemonic} {ins.operands} */"

        self.lifted += 1

        if mnem == "nop":
            return "__asm__ volatile(\"nop\");"
        if mnem == "ret":
            return "return;"
        if mnem == "reti":
            return "return; /* RETI (interrupt return) */"
        if mnem == "sei":
            return "sei(); /* enable global interrupts */"
        if mnem == "cli":
            return "cli(); /* disable global interrupts */"
        if mnem == "sleep":
            return "sleep_cpu();"
        if mnem == "wdr":
            return "wdt_reset();"

        if mnem == "ldi" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            val = _parse_int(ops[1])
            if val is not None:
                self.reg_const[rd] = val
                self.reg_expr[rd] = f"0x{val:02X}"
                return f"{rd} = 0x{val:02X};"
            return f"{rd} = {ops[1]};"

        if mnem == "in" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            io_addr = _parse_int(ops[1])
            if io_addr is not None:
                reg_name = _resolve_io_reg(io_addr, self.peripherals, "read")
                self.reg_const.pop(rd, None)
                self.reg_expr[rd] = reg_name
                return f"{rd} = {reg_name};"

        if mnem == "out" and len(ops) == 2:
            io_addr = _parse_int(ops[0])
            rr = self._use_reg(ops[1])
            if io_addr is not None:
                reg_name = _resolve_io_reg(io_addr, self.peripherals, "write")
                rhs = self._reg_val(rr)
                if rhs != rr:
                    return f"{reg_name} = {rhs}; /* via {rr} */"
                return f"{reg_name} = {rr};"

        if mnem in ("sbi", "cbi") and len(ops) == 2:
            io_addr = _parse_int(ops[0])
            bit = _parse_int(ops[1])
            if io_addr is not None and bit is not None:
                reg_name = _resolve_io_reg(io_addr, self.peripherals, "read-modify-write")
                if mnem == "sbi":
                    return f"{reg_name} |= (1U << {bit});"
                return f"{reg_name} &= ~(1U << {bit});"

        if mnem == "lds" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            mem_addr = _parse_int(ops[1])
            if mem_addr is not None:
                sym = _resolve_mem_reg(mem_addr, self.peripherals, "read")
                self.reg_const.pop(rd, None)
                self.reg_expr[rd] = sym
                return f"{rd} = {sym};"

        if mnem == "sts" and len(ops) == 2:
            mem_addr = _parse_int(ops[0])
            rr = self._use_reg(ops[1])
            if mem_addr is not None:
                sym = _resolve_mem_reg(mem_addr, self.peripherals, "write")
                rhs = self._reg_val(rr)
                if rhs != rr:
                    return f"{sym} = {rhs}; /* via {rr} */"
                return f"{sym} = {rr};"

        # Two-register ALU / move / compare
        alu_ops = {
            "add": "+=",
            "sub": "-=",
            "and": "&=",
            "or": "|=",
            "eor": "^=",
        }
        if mnem in alu_ops and len(ops) == 2:
            rd = self._use_reg(ops[0])
            rr = self._use_reg(ops[1])
            if mnem == "eor" and rd == rr:
                self.reg_const[rd] = 0
                self.reg_expr[rd] = "0"
                self.last_flag_expr = rd
                self.last_cmp = None
                return f"{rd} = 0;"
            rhs_val = self._reg_val(rr)
            lhs_expr = self.reg_expr.get(rd, rd)
            op_sym = alu_ops[mnem]
            self.reg_const.pop(rd, None)
            self.reg_expr[rd] = f"({lhs_expr} {op_sym[0]} {rhs_val})"
            self.last_flag_expr = rd
            self.last_cmp = None
            return f"{rd} {op_sym} {rhs_val};"

        imm_ops = {"subi": "-=", "andi": "&=", "ori": "|="}
        if mnem in imm_ops and len(ops) == 2:
            rd = self._use_reg(ops[0])
            imm = _parse_int(ops[1])
            imm_str = f"0x{imm:02X}" if imm is not None else ops[1]
            self.reg_const.pop(rd, None)
            self.reg_expr.pop(rd, None)
            self.last_flag_expr = rd
            self.last_cmp = None
            return f"{rd} {imm_ops[mnem]} {imm_str};"

        if mnem == "mov" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            rr = self._use_reg(ops[1])
            if rr in self.reg_const:
                self.reg_const[rd] = self.reg_const[rr]
            else:
                self.reg_const.pop(rd, None)
            self.reg_expr[rd] = self.reg_expr.get(rr, rr)
            return f"{rd} = {rr};"

        if mnem == "movw" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            rr = self._use_reg(ops[1])
            return f"{rd} = {rr}; /* 16-bit register pair copy */"

        if mnem in ("inc", "dec") and len(ops) == 1:
            rd = self._use_reg(ops[0])
            self.reg_const.pop(rd, None)
            self.reg_expr.pop(rd, None)
            self.last_flag_expr = rd
            self.last_cmp = None
            return f"{rd}++;" if mnem == "inc" else f"{rd}--;"

        unary_ops = {"com": "~", "neg": "-", "lsr": ">> 1", "asr": ">> 1"}
        if mnem in unary_ops and len(ops) == 1:
            rd = self._use_reg(ops[0])
            self.reg_const.pop(rd, None)
            self.reg_expr.pop(rd, None)
            self.last_flag_expr = rd
            self.last_cmp = None
            if mnem in ("com", "neg"):
                return f"{rd} = {unary_ops[mnem]}{rd};"
            if mnem == "asr":
                return f"{rd} = (uint8_t)((int8_t){rd} >> 1);"
            return f"{rd} >>= 1;"

        if mnem in ("cp", "cpc") and len(ops) == 2:
            rd = self._use_reg(ops[0])
            rr = self._use_reg(ops[1])
            self.last_cmp = (rd, self._reg_val(rr))
            self.last_flag_expr = None
            note = " /* [UNCERTAIN] multi-byte compare */" if mnem == "cpc" else ""
            if mnem == "cpc":
                self._note_uncertain(ins.address, "multi-byte carry compare (cpc)")
            return f"/* compare {rd} vs {self._reg_val(rr)} */{note}"

        if mnem == "cpi" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            imm = _parse_int(ops[1])
            imm_str = f"0x{imm:02X}" if imm is not None else ops[1]
            self.last_cmp = (rd, imm_str)
            self.last_flag_expr = None
            return f"/* compare {rd} vs {imm_str} */"

        if mnem in ("rcall", "call"):
            target = _resolve_target(ins)
            self._invalidate_state()
            if target is not None and target in self.func_names:
                return f"{self.func_names[target]}();"
            self._note_uncertain(ins.address, f"call to unmapped address ({ins.operands})")
            return f"/* [UNCERTAIN] call 0x{target:04x} */;" if target is not None else f"/* [UNCERTAIN] {mnem} {ins.operands} */"

        if mnem in ("rjmp", "jmp"):
            target = _resolve_target(ins)
            if target is not None and target in self.func_names:
                return f"{self.func_names[target]}(); return; /* tail jump */"
            self._note_uncertain(ins.address, f"unconditional jump ({mnem} {ins.operands})")
            lbl = f"label_{target:04x}" if target is not None else "unknown"
            return f"goto {lbl}; /* [UNCERTAIN] jump */"

        if mnem in ("icall", "ijmp"):
            self._note_uncertain(ins.address, f"indirect control transfer ({mnem})")
            return f"/* [UNCERTAIN] indirect {mnem} via Z (r31:r30) */"

        if mnem in ("push", "pop") and len(ops) == 1:
            r = self._use_reg(ops[0])
            self._note_uncertain(ins.address, f"stack frame operation ({mnem} {r})")
            return f"/* stack {mnem} {r} */"

        if mnem == "adc" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            rr = self._use_reg(ops[1])
            self.reg_const.pop(rd, None)
            self.reg_expr.pop(rd, None)
            self.last_flag_expr = rd
            self.uses_carry = True
            self._note_uncertain(ins.address, f"carry-dependent add ({mnem} {ins.operands})")
            return f"{rd} += {self._reg_val(rr)} + carry; /* [UNCERTAIN] SREG.C */"

        if mnem == "sbc" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            rr = self._use_reg(ops[1])
            self.reg_const.pop(rd, None)
            self.reg_expr.pop(rd, None)
            self.last_flag_expr = rd
            self.uses_carry = True
            self._note_uncertain(ins.address, f"borrow-dependent sub ({mnem} {ins.operands})")
            return f"{rd} -= ({self._reg_val(rr)} + carry); /* [UNCERTAIN] SREG.C */"

        if mnem == "sbci" and len(ops) == 2:
            rd = self._use_reg(ops[0])
            imm = _parse_int(ops[1])
            imm_str = f"0x{imm:02X}" if imm is not None else ops[1]
            self.reg_const.pop(rd, None)
            self.reg_expr.pop(rd, None)
            self.last_flag_expr = rd
            self.uses_carry = True
            self._note_uncertain(ins.address, f"borrow-dependent subi ({mnem} {ins.operands})")
            return f"{rd} -= ({imm_str} + carry); /* [UNCERTAIN] SREG.C */"

        if mnem in ("adiw", "sbiw") and len(ops) == 2:
            rd = self._use_reg(ops[0])
            imm = _parse_int(ops[1])
            imm_str = f"0x{imm:02X}" if imm is not None else ops[1]
            op_sym = "+=" if mnem == "adiw" else "-="
            self._note_uncertain(ins.address, f"16-bit pair arithmetic ({mnem} {ins.operands})")
            return f"{rd} {op_sym} {imm_str}; /* [UNCERTAIN] 16-bit pair with next reg */"

        if mnem in ("mul", "muls", "mulsu", "fmul", "fmuls", "fmulsu") and len(ops) == 2:
            rd = self._use_reg(ops[0])
            rr = self._use_reg(ops[1])
            self._use_reg("r0")
            self._use_reg("r1")
            self._note_uncertain(ins.address, f"hardware multiply ({mnem} {ins.operands})")
            return f"r0 = (uint8_t)({rd} * {rr}); /* [UNCERTAIN] {mnem} high byte in r1 */"

        if mnem in ("ld", "st", "ldd", "std", "lpm"):
            for op in ops:
                self._use_reg(op)
            self._note_uncertain(ins.address, f"indirect memory access ({mnem} {ins.operands})")
            return f"/* [UNCERTAIN] memory access: {mnem} {ins.operands} */"

        self._note_uncertain(ins.address, f"unhandled mnemonic ({mnem} {ins.operands})")
        return f"/* [UNCERTAIN] {mnem} {ins.operands} */"

    def reconstruct(self) -> tuple[str, ReconstructedFunction]:
        body_lines: list[str] = []
        self._lift_range(0, len(self.insns), "    ", body_lines)

        reg_decls = sorted(
            self.regs_used,
            key=lambda r: int(r[1:]) if r[1:].isdigit() else 99,
        )
        header_lines = [f"/* Reconstructed from 0x{self.insns[0].address:04X}..0x{self.insns[-1].address:04X} [HEURISTIC] */"]
        ret_type = "int" if self.name == "main" else "void"
        header_lines.append(f"{ret_type} {self.name}(void) {{")
        if reg_decls:
            header_lines.append(f"    uint8_t {', '.join(f'{r} = 0' for r in reg_decls)};")
        if self.uses_carry:
            header_lines.append("    uint8_t carry = 0; /* [UNCERTAIN] SREG.C proxy */")
        if self.name == "main" and (not body_lines or not body_lines[-1].strip().startswith("return")):
            body_lines.append("    return 0;")
        header_lines.extend(body_lines)
        header_lines.append("}")

        meta = ReconstructedFunction(
            name=self.name,
            start_address=self.insns[0].address,
            end_address=self.insns[-1].address + len(self.insns[-1].raw_bytes),
            instruction_count=len(self.insns),
            is_isr_or_entry=self.name in ("main", "reset_vector"),
            uncertain_count=len(self.uncertain),
        )
        return "\n".join(header_lines), meta


def reconstruct_c_code(disasm: DisassemblyResult) -> ReconstructionResult:
    """Reconstruct readable C source code from target disassembly via static analysis."""
    if disasm.mcu.arch == "pic18":
        from hex2c.pic18 import reconstruct_pic18_c

        return reconstruct_pic18_c(
            instructions=disasm.instructions,
            mcu=disasm.mcu,
            backend=disasm.backend,
            unsupported_count=disasm.unsupported_count,
        )
    if not disasm.instructions:
        return ReconstructionResult(
            mcu=disasm.mcu,
            c_code="/* No instructions available for C reconstruction. */\n",
            functions=[],
            peripherals=[],
            loops_detected=0,
            branches_detected=0,
            total_instructions=0,
            lifted_instructions=0,
            uncertain_items=["Disassembly contains zero instructions."],
            limitations=["Empty instruction stream."],
        )

    func_names, func_ranges = _detect_functions(disasm.instructions)
    peripherals: dict[str, PeripheralAccess] = {}
    func_blocks: list[str] = []
    func_metas: list[ReconstructedFunction] = []
    all_uncertain: list[str] = []
    total_loops = 0
    total_branches = 0
    total_lifted = 0

    for name, start_idx, end_idx, _ in func_ranges:
        slice_insns = disasm.instructions[start_idx:end_idx]
        if not slice_insns:
            continue
        lifter = _FunctionLifter(name, slice_insns, func_names, peripherals)
        code_block, meta = lifter.reconstruct()
        func_blocks.append(code_block)
        func_metas.append(meta)
        all_uncertain.extend(lifter.uncertain)
        total_loops += lifter.loops
        total_branches += lifter.branches
        total_lifted += lifter.lifted

    # Build top-level C header with detected peripheral macros & forward declarations
    top_lines = [
        "/*",
        f" * HEX2C Heuristic C Reconstruction ({disasm.mcu.display_name})",
        f" * Disassembly backend: {disasm.backend}",
        " * Status: HEURISTIC RECONSTRUCTION - functional equivalence is NOT verified.",
        " */",
        "#include <stdint.h>",
        "#include <avr/io.h>",
        "#include <avr/interrupt.h>",
        "",
    ]

    if peripherals:
        top_lines.append("/* Detected Peripheral Registers */")
        for p in sorted(peripherals.values(), key=lambda x: (x.category, x.name)):
            top_lines.append(
                f"/* {p.category}: {p.name} ({p.address}) - {', '.join(p.operations)} */"
            )
        top_lines.append("")

    protos = [
        f"{'int' if m.name == 'main' else 'void'} {m.name}(void);"
        for m in func_metas
        if m.name != "main"
    ]
    if protos:
        top_lines.extend(protos)
        top_lines.append("")

    full_c = "\n".join(top_lines) + "\n" + "\n\n".join(func_blocks) + "\n"

    limitations = [
        "Rule-based lifting performs heuristic control-flow and register recovery; variable names and types are synthetic (r0..r31).",
        "Without Ghidra decompilation or AVR toolchain recompilation/simulation, functional equivalence is unverified.",
    ]
    if disasm.unsupported_count:
        limitations.append(
            f"{disasm.unsupported_count} unsupported/unrecognized opcode(s) could not be lifted to C."
        )
    if all_uncertain:
        limitations.append(
            f"{len(all_uncertain)} instruction(s) marked [UNCERTAIN] due to indirect access, carry ops, stack ops, or unstructured flow."
        )

    return ReconstructionResult(
        mcu=disasm.mcu,
        c_code=full_c,
        functions=func_metas,
        peripherals=sorted(peripherals.values(), key=lambda x: (x.category, x.name)),
        loops_detected=total_loops,
        branches_detected=total_branches,
        total_instructions=len(disasm.instructions),
        lifted_instructions=total_lifted,
        uncertain_items=all_uncertain,
        limitations=limitations,
    )
