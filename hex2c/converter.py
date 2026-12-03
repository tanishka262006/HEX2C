"""Binary conversion and control-flow-aware disassembly module."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from hex2c.config import McuProfile
from hex2c.hex_parser import HexParseResult, HexSegment

AVR_EEPROM_BASE = 0x810000

_BRBS_MNEMONICS = ("brcs", "breq", "brmi", "brvs", "brlt", "brhs", "brts", "brie")
_BRBC_MNEMONICS = ("brcc", "brne", "brpl", "brvc", "brge", "brhc", "brtc", "brid")
_BSET_MNEMONICS = ("sec", "sez", "sen", "sev", "ses", "seh", "set", "sei")
_BCLR_MNEMONICS = ("clc", "clz", "cln", "clv", "cls", "clh", "clt", "cli")

_AVR_COND_BRANCHES = set(_BRBS_MNEMONICS) | set(_BRBC_MNEMONICS)
_AVR_SKIP_INSNS = {"sbis", "sbic", "sbrc", "sbrs", "cpse"}
_AVR_STOP_INSNS = {"rjmp", "jmp", "ret", "reti", "ijmp"}

_OBJDUMP_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)(.+?)\s*$"
)
_HEX_ADDR_RE = re.compile(r"0x([0-9a-fA-F]+)")
_REL_ADDR_RE = re.compile(r"^\.([+-]\d+)$")


class ConversionError(RuntimeError):
    """Raised when binary conversion or disassembly cannot proceed."""


@dataclass
class Instruction:
    """Single disassembled instruction or raw data word."""

    address: int
    raw_bytes: bytes
    mnemonic: str
    operands: str = ""
    comment: str = ""
    supported: bool = True

    def format_line(self) -> str:
        hex_bytes = " ".join(f"{b:02x}" for b in self.raw_bytes)
        op_part = f"{self.mnemonic}\t{self.operands}".rstrip() if self.operands else self.mnemonic
        cmt_part = f"\t; {self.comment}" if self.comment else ""
        return f"{self.address:04x}:\t{hex_bytes:<11s}\t{op_part}{cmt_part}"


@dataclass
class MemoryRegion:
    """Classified contiguous flash region."""

    start: int
    end: int
    kind: str
    data: bytes = b""
    source_pc: int | None = None
    pointer_reg: str | None = None

    @property
    def size(self) -> int:
        return self.end - self.start

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "start": f"0x{self.start:04X}",
            "end": f"0x{self.end:04X}",
            "size": self.size,
            "kind": self.kind,
        }
        if self.source_pc is not None:
            out["source_pc"] = f"0x{self.source_pc:04X}"
        if self.pointer_reg:
            out["pointer_reg"] = self.pointer_reg
        return out


@dataclass
class BinaryConversionResult:
    """Address-preserving binary image extracted from Intel HEX."""

    binary_data: bytes
    base_address: int
    flash_segments: list[HexSegment]
    warnings: list[str] = field(default_factory=list)


@dataclass
class DisassemblyResult:
    """Complete Phase 2 output: binary image, structured instructions, memory map, and ASM text."""

    mcu: McuProfile
    binary_data: bytes
    base_address: int
    segments: list[HexSegment]
    instructions: list[Instruction]
    asm_text: str
    backend: str
    unsupported_count: int
    warnings: list[str] = field(default_factory=list)
    code_regions: list[MemoryRegion] = field(default_factory=list)
    referenced_data: list[MemoryRegion] = field(default_factory=list)
    unknown_regions: list[MemoryRegion] = field(default_factory=list)

    def summary_dict(self) -> dict[str, object]:
        return {
            "backend": self.backend,
            "binary_size": len(self.binary_data),
            "base_address": f"0x{self.base_address:04X}",
            "instruction_count": len(self.instructions),
            "unsupported_count": self.unsupported_count,
            "code_regions": [r.to_dict() for r in self.code_regions],
            "referenced_data": [r.to_dict() for r in self.referenced_data],
            "unknown_regions": [r.to_dict() for r in self.unknown_regions],
            "warnings": list(self.warnings),
        }


def find_avr_objdump() -> str | None:
    """Locate avr-objdump via HEX2C_AVR_OBJDUMP env var or PATH."""
    env_path = os.environ.get("HEX2C_AVR_OBJDUMP", "").strip()
    if env_path and Path(env_path).is_file():
        return env_path
    return shutil.which("avr-objdump")


def hex_to_bin(parse_result: HexParseResult) -> BinaryConversionResult:
    """Convert parsed Intel HEX to a flash binary image preserving memory addresses."""
    mcu = parse_result.mcu
    warnings = list(parse_result.warnings)

    non_flash_base = 0x200000 if mcu.arch == "pic18" else AVR_EEPROM_BASE
    flash_segments = [seg for seg in parse_result.segments if seg.start < non_flash_base]
    non_flash = [seg for seg in parse_result.segments if seg.start >= non_flash_base]
    if non_flash:
        warnings.append(
            f"Excluded {len(non_flash)} non-flash section(s) at >= 0x{non_flash_base:06X}."
        )
    if not flash_segments:
        raise ConversionError("HEX file contains no flash memory segments to convert.")

    min_flash = min(seg.start for seg in flash_segments)
    max_flash_end = max(min(seg.end, non_flash_base) for seg in flash_segments)

    base_address = 0 if min_flash < mcu.flash_size else min_flash
    if max_flash_end - base_address > max(mcu.flash_size * 4, 262144):
        raise ConversionError(
            f"Flash address span (0x{base_address:X}..0x{max_flash_end:X}) is too large for {mcu.display_name}."
        )

    ih = parse_result.intel_hex
    ih.padding = 0xFF
    binary_data = ih.tobinstr(start=base_address, end=max_flash_end - 1)

    normalized_segments = [
        HexSegment(start=seg.start, end=min(seg.end, non_flash_base))
        for seg in flash_segments
    ]
    return BinaryConversionResult(
        binary_data=binary_data,
        base_address=base_address,
        flash_segments=normalized_segments,
        warnings=warnings,
    )


def _sign_extend(value: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return (value ^ sign_bit) - sign_bit


def _decode_d5_r5(w: int) -> tuple[int, int]:
    d = (w >> 4) & 0x1F
    r = ((w >> 5) & 0x10) | (w & 0x0F)
    return d, r


def _decode_d4_k8(w: int) -> tuple[int, int]:
    d = 16 + ((w >> 4) & 0x0F)
    k = ((w >> 4) & 0xF0) | (w & 0x0F)
    return d, k


def _decode_io_r5(w: int) -> tuple[int, int]:
    r = (w >> 4) & 0x1F
    a = ((w >> 5) & 0x30) | (w & 0x0F)
    return r, a


def _decode_avr_word(
    data: bytes, offset: int, pc: int
) -> tuple[int, Instruction]:
    """Decode one 16-bit or 32-bit AVR instruction at data[offset:]."""
    if offset + 1 >= len(data):
        b = data[offset : offset + 1]
        return 1, Instruction(
            address=pc,
            raw_bytes=b,
            mnemonic=".byte",
            operands=f"0x{b[0]:02x}",
            comment="odd trailing byte",
            supported=False,
        )

    raw2 = data[offset : offset + 2]
    w = int.from_bytes(raw2, "little")

    def inst(mnem: str, ops: str = "", cmt: str = "", sup: bool = True, size: int = 2) -> tuple[int, Instruction]:
        return size, Instruction(
            address=pc,
            raw_bytes=data[offset : offset + size],
            mnemonic=mnem,
            operands=ops,
            comment=cmt,
            supported=sup,
        )

    fixed = {
        0x0000: ("nop", ""),
        0x9409: ("ijmp", ""),
        0x9508: ("ret", ""),
        0x9509: ("icall", ""),
        0x9518: ("reti", ""),
        0x9588: ("sleep", ""),
        0x95A8: ("wdr", ""),
        0x95C8: ("lpm", ""),
    }
    if w in fixed:
        return inst(*fixed[w])

    if (w & 0xFF8F) == 0x9408:
        return inst(_BSET_MNEMONICS[(w >> 4) & 0x7])
    if (w & 0xFF8F) == 0x9488:
        return inst(_BCLR_MNEMONICS[(w >> 4) & 0x7])

    # 32-bit instructions (JMP, CALL, LDS, STS)
    if (w & 0xFE0E) in (0x940C, 0x940E) and offset + 3 < len(data):
        w2 = int.from_bytes(data[offset + 2 : offset + 4], "little")
        word_addr = ((w & 0x01F0) << 13) | ((w & 0x0001) << 16) | w2
        byte_addr = word_addr * 2
        mnem = "jmp" if (w & 0x0002) == 0 else "call"
        return inst(mnem, f"0x{byte_addr:x}", size=4)

    if (w & 0xFE0F) == 0x9000 and offset + 3 < len(data):
        d = (w >> 4) & 0x1F
        w2 = int.from_bytes(data[offset + 2 : offset + 4], "little")
        return inst("lds", f"r{d}, 0x{w2:04x}", size=4)

    if (w & 0xFE0F) == 0x9200 and offset + 3 < len(data):
        r = (w >> 4) & 0x1F
        w2 = int.from_bytes(data[offset + 2 : offset + 4], "little")
        return inst("sts", f"0x{w2:04x}, r{r}", size=4)

    top4 = w >> 12

    if top4 in (0x3, 0x4, 0x5, 0x6, 0x7, 0xE):
        mnem_map = {0x3: "cpi", 0x4: "sbci", 0x5: "subi", 0x6: "ori", 0x7: "andi", 0xE: "ldi"}
        d, k = _decode_d4_k8(w)
        return inst(mnem_map[top4], f"r{d}, 0x{k:02x}", f"{k}")

    if top4 in (0xC, 0xD):
        rel = _sign_extend(w & 0x0FFF, 12) * 2
        target = (pc + 2 + rel) & 0xFFFFF
        mnem = "rjmp" if top4 == 0xC else "rcall"
        return inst(mnem, f".{rel:+d}", f"0x{target:x}")

    if (w & 0xF800) == 0xB000:
        d, a = _decode_io_r5(w)
        return inst("in", f"r{d}, 0x{a:02x}", f"{a}")
    if (w & 0xF800) == 0xB800:
        r, a = _decode_io_r5(w)
        return inst("out", f"0x{a:02x}, r{r}", f"{a}")

    if (w & 0xFF00) == 0x0100:
        d = ((w >> 4) & 0xF) * 2
        r = (w & 0xF) * 2
        return inst("movw", f"r{d}, r{r}")

    if (w & 0xFF00) == 0x0200:
        d = 16 + ((w >> 4) & 0xF)
        r = 16 + (w & 0xF)
        return inst("muls", f"r{d}, r{r}")
    if (w & 0xFF00) == 0x0300:
        d = 16 + ((w >> 4) & 0x7)
        r = 16 + (w & 0x7)
        mul_mnem = {0x0300: "mulsu", 0x0308: "fmul", 0x0380: "fmuls", 0x0388: "fmulsu"}[
            w & 0xFF88
        ]
        return inst(mul_mnem, f"r{d}, r{r}")

    alu_map = {
        0x0400: "cpc",
        0x0800: "sbc",
        0x0C00: "add",
        0x1000: "cpse",
        0x1400: "cp",
        0x1800: "sub",
        0x1C00: "adc",
        0x2000: "and",
        0x2400: "eor",
        0x2800: "or",
        0x2C00: "mov",
        0x9C00: "mul",
    }
    if (w & 0xFC00) in alu_map:
        d, r = _decode_d5_r5(w)
        return inst(alu_map[w & 0xFC00], f"r{d}, r{r}")

    if (w & 0xFC00) == 0xF000:
        rel = _sign_extend((w >> 3) & 0x7F, 7) * 2
        s = w & 0x7
        target = (pc + 2 + rel) & 0xFFFFF
        return inst(_BRBS_MNEMONICS[s], f".{rel:+d}", f"0x{target:x}")
    if (w & 0xFC00) == 0xF400:
        rel = _sign_extend((w >> 3) & 0x7F, 7) * 2
        s = w & 0x7
        target = (pc + 2 + rel) & 0xFFFFF
        return inst(_BRBC_MNEMONICS[s], f".{rel:+d}", f"0x{target:x}")

    bit_io_map = {0x9800: "cbi", 0x9900: "sbic", 0x9A00: "sbi", 0x9B00: "sbis"}
    if (w & 0xFF00) in bit_io_map:
        a = (w >> 3) & 0x1F
        b = w & 0x7
        return inst(bit_io_map[w & 0xFF00], f"0x{a:02x}, {b}", f"{a}")

    if (w & 0xFE00) == 0x9600:
        d = 24 + 2 * ((w >> 4) & 0x3)
        k = ((w >> 2) & 0x30) | (w & 0xF)
        mnem = "adiw" if (w & 0x0100) == 0 else "sbiw"
        return inst(mnem, f"r{d}, 0x{k:02x}", f"{k}")

    if (w & 0xFE0F) == 0x920F:
        return inst("push", f"r{(w >> 4) & 0x1F}")
    if (w & 0xFE0F) == 0x900F:
        return inst("pop", f"r{(w >> 4) & 0x1F}")

    unary_map = {
        0x0: "com",
        0x1: "neg",
        0x2: "swap",
        0x3: "inc",
        0x5: "asr",
        0x6: "lsr",
        0x7: "ror",
        0xA: "dec",
    }
    if (w & 0xFE00) == 0x9400 and (w & 0xF) in unary_map:
        d = (w >> 4) & 0x1F
        return inst(unary_map[w & 0xF], f"r{d}")

    indirect_ld = {
        0x9001: "Z+",
        0x9002: "-Z",
        0x9009: "Y+",
        0x900A: "-Y",
        0x900C: "X",
        0x900D: "X+",
        0x900E: "-X",
    }
    if (w & 0xFE0F) in indirect_ld:
        d = (w >> 4) & 0x1F
        return inst("ld", f"r{d}, {indirect_ld[w & 0xFE0F]}")
    if (w & 0xFE0F) == 0x9004:
        return inst("lpm", f"r{(w >> 4) & 0x1F}, Z")
    if (w & 0xFE0F) == 0x9005:
        return inst("lpm", f"r{(w >> 4) & 0x1F}, Z+")

    indirect_st = {k + 0x0200: v for k, v in indirect_ld.items()}
    if (w & 0xFE0F) in indirect_st:
        r = (w >> 4) & 0x1F
        return inst("st", f"{indirect_st[w & 0xFE0F]}, r{r}")

    if (w & 0xD000) == 0x8000:
        q = ((w >> 8) & 0x20) | ((w >> 7) & 0x18) | (w & 0x7)
        reg = (w >> 4) & 0x1F
        ptr = "Y" if (w & 0x0008) else "Z"
        is_store = bool(w & 0x0200)
        if q == 0:
            return inst("st" if is_store else "ld", f"{ptr}, r{reg}" if is_store else f"r{reg}, {ptr}")
        return inst(
            "std" if is_store else "ldd",
            f"{ptr}+{q}, r{reg}" if is_store else f"r{reg}, {ptr}+{q}",
        )

    if (w & 0xFC08) == 0xFC00:
        mnem = "sbrs" if (w & 0x0200) else "sbrc"
        return inst(mnem, f"r{(w >> 4) & 0x1F}, {w & 0x7}")
    if (w & 0xFC08) == 0xF800:
        mnem = "bst" if (w & 0x0200) else "bld"
        return inst(mnem, f"r{(w >> 4) & 0x1F}, {w & 0x7}")

    return inst(".word", f"0x{w:04x}", "unsupported/unrecognized opcode", sup=False)


def _resolve_avr_target(insn: Instruction) -> int | None:
    if insn.comment:
        m = _HEX_ADDR_RE.search(insn.comment)
        if m:
            return int(m.group(1), 16)
    ops = insn.operands.strip()
    if ops.startswith("0x"):
        try:
            return int(ops, 0)
        except ValueError:
            return None
    m_rel = _REL_ADDR_RE.match(ops)
    if m_rel:
        return insn.address + len(insn.raw_bytes) + int(m_rel.group(1))
    return None


def _build_populated_bytes(
    binary_data: bytes, base_address: int, segments: list[HexSegment]
) -> dict[int, int]:
    populated: dict[int, int] = {}
    for seg in segments:
        for addr in range(seg.start, seg.end):
            off = addr - base_address
            if 0 <= off < len(binary_data):
                populated[addr] = binary_data[off]
    return populated


def _decode_at_addr(
    addr: int,
    seg_lookup: dict[int, tuple[bytes, int]],
    predecoded: dict[int, Instruction] | None = None,
) -> Instruction | None:
    if predecoded is not None:
        return predecoded.get(addr)
    seg_info = seg_lookup.get(addr)
    if seg_info is None:
        return None
    seg_bytes, seg_start = seg_info
    _, insn = _decode_avr_word(seg_bytes, addr - seg_start, addr)
    return insn


def _group_contiguous_regions(
    addrs: list[int], populated: dict[int, int], kind: str
) -> list[MemoryRegion]:
    if not addrs:
        return []
    regions: list[MemoryRegion] = []
    start = addrs[0]
    prev = addrs[0]
    buf = bytearray([populated[start]])
    for addr in addrs[1:]:
        if addr == prev + 1:
            buf.append(populated[addr])
            prev = addr
        else:
            regions.append(MemoryRegion(start=start, end=prev + 1, kind=kind, data=bytes(buf)))
            start = prev = addr
            buf = bytearray([populated[addr]])
    regions.append(MemoryRegion(start=start, end=prev + 1, kind=kind, data=bytes(buf)))
    return regions


def _update_reg_state(insn: Instruction, regs: dict[str, int], last_z: int | None) -> int | None:
    """Update lightweight constant state for r30/r31 Z-pointer discovery during CFG traversal."""
    mnem = insn.mnemonic.lower()
    ops = [p.strip() for p in insn.operands.split(",")] if insn.operands else []
    if mnem == "ldi" and len(ops) == 2:
        try:
            regs[ops[0]] = int(ops[1], 0) & 0xFF
        except ValueError:
            regs.pop(ops[0], None)
    elif mnem == "mov" and len(ops) == 2:
        if ops[1] in regs:
            regs[ops[0]] = regs[ops[1]]
        else:
            regs.pop(ops[0], None)
    elif mnem == "eor" and len(ops) == 2 and ops[0] == ops[1]:
        regs[ops[0]] = 0
    elif mnem in ("rcall", "call"):
        pass
    elif ops and ops[0].startswith("r"):
        regs.pop(ops[0], None)

    if "r30" in regs and "r31" in regs:
        return ((regs["r31"] & 0xFF) << 8) | (regs["r30"] & 0xFF)
    return last_z


def _traverse_avr_cfg(
    binary_data: bytes,
    base_address: int,
    segments: list[HexSegment],
    entry_point: int | None = None,
    predecoded: dict[int, Instruction] | None = None,
) -> tuple[list[Instruction], list[MemoryRegion], list[MemoryRegion], list[MemoryRegion]]:
    """Recursive control-flow traversal separating code, Z-referenced data, and unknown regions."""
    if not segments:
        return [], [], [], []

    populated = _build_populated_bytes(binary_data, base_address, segments)
    seg_lookup: dict[int, tuple[bytes, int]] = {}
    for seg in segments:
        seg_bytes = binary_data[seg.start - base_address : seg.end - base_address]
        for addr in range(seg.start, seg.end):
            seg_lookup[addr] = (seg_bytes, seg.start)

    seeds: list[int] = []
    start_addr = entry_point if (entry_point is not None and entry_point in populated) else segments[0].start
    seeds.append(start_addr)

    # Seed AVR interrupt vector table entries only if 0x0000 starts a vector table of jmp/rjmp
    first_insn = _decode_at_addr(start_addr, seg_lookup, predecoded)
    if start_addr == 0 and first_insn and first_insn.mnemonic.lower() in ("jmp", "rjmp"):
        stride = len(first_insn.raw_bytes)
        for vec_addr in range(stride, min(0x0068, segments[0].end), stride):
            vec_insn = _decode_at_addr(vec_addr, seg_lookup, predecoded)
            if not vec_insn or vec_insn.mnemonic.lower() not in ("jmp", "rjmp"):
                break
            seeds.append(vec_addr)

    decoded: dict[int, Instruction] = {}
    z_refs: dict[int, int] = {}  # data_addr -> source_pc
    queued_at_state: set[int] = set()
    worklist: deque[tuple[int, dict[str, int], int | None]] = deque()
    for s in seeds:
        worklist.append((s, {}, None))
        queued_at_state.add(s)

    while worklist:
        pc, regs, last_z = worklist.popleft()
        if pc in decoded or pc not in populated:
            continue

        insn = _decode_at_addr(pc, seg_lookup, predecoded)
        if insn is None:
            continue
        decoded[pc] = insn
        size = len(insn.raw_bytes)
        mnem = insn.mnemonic.lower()

        if mnem == "lpm" and last_z is not None and last_z in populated and last_z not in z_refs:
            z_refs[last_z] = pc

        next_regs = dict(regs)
        next_z = _update_reg_state(insn, next_regs, last_z)

        # Record Z-pointer literal pairs pointing to unreached flash even before lpm
        if next_z is not None and next_z != last_z and next_z in populated and next_z not in decoded:
            if mnem in ("ldi", "mov", "eor") and "r3" in insn.operands:
                z_refs.setdefault(next_z, pc)

        def enqueue(addr: int | None, st: dict[str, int], z_val: int | None) -> None:
            if addr is not None and addr in populated and addr not in decoded and addr not in queued_at_state:
                queued_at_state.add(addr)
                worklist.append((addr, st, z_val))

        if mnem in ("rjmp", "jmp"):
            enqueue(_resolve_avr_target(insn), dict(next_regs), next_z)
            continue  # Stop fall-through after unconditional jump

        if mnem in ("ret", "reti", "ijmp"):
            continue  # Stop fall-through after return / indirect jump

        if mnem in _AVR_COND_BRANCHES or mnem in ("rcall", "call"):
            enqueue(_resolve_avr_target(insn), dict(next_regs), next_z)
            enqueue(pc + size, dict(next_regs), next_z)
            continue

        if mnem in _AVR_SKIP_INSNS:
            next_pc = pc + size
            next_insn = _decode_at_addr(next_pc, seg_lookup, predecoded)
            enqueue(next_pc, dict(next_regs), next_z)
            if next_insn is not None:
                enqueue(next_pc + len(next_insn.raw_bytes), dict(next_regs), next_z)
            continue

        enqueue(pc + size, next_regs, next_z)

    instructions = [decoded[addr] for addr in sorted(decoded.keys())]
    code_addrs: set[int] = set()
    for insn in instructions:
        for b_off in range(len(insn.raw_bytes)):
            code_addrs.add(insn.address + b_off)

    # Prune false Z-references that actually landed inside reachable code
    valid_z_refs = {addr: pc for addr, pc in z_refs.items() if addr not in code_addrs}

    data_addrs: set[int] = set()
    referenced_data: list[MemoryRegion] = []
    sorted_ref_addrs = sorted(valid_z_refs.keys())
    for idx, d_start in enumerate(sorted_ref_addrs):
        next_ref = sorted_ref_addrs[idx + 1] if idx + 1 < len(sorted_ref_addrs) else None
        buf = bytearray()
        cur = d_start
        while cur in populated and cur not in code_addrs and (next_ref is None or cur < next_ref):
            buf.append(populated[cur])
            data_addrs.add(cur)
            cur += 1
        if buf:
            referenced_data.append(
                MemoryRegion(
                    start=d_start,
                    end=d_start + len(buf),
                    kind="referenced_data",
                    data=bytes(buf),
                    source_pc=valid_z_refs[d_start],
                    pointer_reg="Z (r31:r30)",
                )
            )

    code_regions = _group_contiguous_regions(sorted(code_addrs), populated, "code")
    unknown_addrs = sorted(set(populated.keys()) - code_addrs - data_addrs)
    unknown_regions = _group_contiguous_regions(unknown_addrs, populated, "unknown")

    return instructions, code_regions, referenced_data, unknown_regions


def disassemble_avr_builtin(
    binary_data: bytes,
    base_address: int,
    segments: list[HexSegment],
    entry_point: int | None = None,
) -> tuple[list[Instruction], list[MemoryRegion], list[MemoryRegion], list[MemoryRegion]]:
    """Disassemble AVR flash segments via recursive control-flow traversal."""
    return _traverse_avr_cfg(binary_data, base_address, segments, entry_point=entry_point)


def _parse_objdump_output(stdout: str) -> list[Instruction]:
    """Parse avr-objdump disassembly lines into Instruction objects."""
    instructions: list[Instruction] = []
    for line in stdout.splitlines():
        match = _OBJDUMP_LINE_RE.match(line)
        if not match:
            continue
        addr = int(match.group(1), 16)
        raw_bytes = bytes.fromhex(match.group(2).replace(" ", ""))
        rest = match.group(3)

        comment = ""
        if ";" in rest:
            code_part, comment_part = rest.split(";", 1)
            comment = comment_part.strip()
        else:
            code_part = rest

        tokens = code_part.strip().split(None, 1)
        if not tokens:
            continue
        mnemonic = tokens[0]
        operands = tokens[1].strip() if len(tokens) > 1 else ""
        supported = not (
            mnemonic in (".word", ".short", ".byte") or "????" in comment or "unknown" in rest.lower()
        )
        instructions.append(
            Instruction(
                address=addr,
                raw_bytes=raw_bytes,
                mnemonic=mnemonic,
                operands=operands,
                comment=comment,
                supported=supported,
            )
        )
    return instructions


def _disassemble_with_objdump(
    objdump_path: str,
    mcu: McuProfile,
    binary_data: bytes,
    base_address: int,
    segments: list[HexSegment],
) -> list[Instruction]:
    """Safely invoke avr-objdump on each populated flash segment without a shell."""
    instructions: list[Instruction] = []
    with tempfile.TemporaryDirectory(prefix="hex2c_") as tmpdir:
        for idx, seg in enumerate(segments):
            seg_path = Path(tmpdir) / f"seg_{idx}.bin"
            seg_bytes = binary_data[seg.start - base_address : seg.end - base_address]
            seg_path.write_bytes(seg_bytes)

            cmd = [
                objdump_path,
                "-D",
                "-b",
                "binary",
                "-m",
                mcu.objdump_arch,
                f"--adjust-vma=0x{seg.start:x}",
                str(seg_path),
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15,
                shell=False,
                check=False,
            )
            if proc.returncode != 0:
                stderr = (proc.stderr or "").strip() or f"exit code {proc.returncode}"
                raise ConversionError(f"avr-objdump failed: {stderr}")
            instructions.extend(_parse_objdump_output(proc.stdout))
    return instructions


def _format_data_lines(regions: list[MemoryRegion], title: str) -> list[str]:
    if not regions:
        return []
    lines = ["", f"; === {title} ==="]
    for reg in regions:
        meta = f" (via {reg.pointer_reg} @ 0x{reg.source_pc:04X})" if reg.source_pc is not None else ""
        lines.append(f"; Region 0x{reg.start:04X}..0x{reg.end - 1:04X} ({reg.size} bytes){meta}")
        for off in range(0, len(reg.data), 16):
            chunk = reg.data[off : off + 16]
            hex_vals = ", ".join(f"0x{b:02x}" for b in chunk)
            ascii_txt = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
            lines.append(f"{reg.start + off:04x}:\t.db {hex_vals}\t; {ascii_txt}")
    return lines


def format_disassembly_text(
    instructions: list[Instruction],
    mcu: McuProfile,
    backend: str,
    referenced_data: list[MemoryRegion] | None = None,
    unknown_regions: list[MemoryRegion] | None = None,
) -> str:
    """Render structured disassembly instructions and separated data/unknown sections."""
    header = [
        f"; Target: {mcu.display_name} ({mcu.objdump_arch})",
        f"; Disassembler backend: {backend}",
        "",
        "; === REACHABLE CODE ===",
    ]
    body = [insn.format_line() for insn in instructions]
    body.extend(_format_data_lines(referenced_data or [], "REFERENCED PROGMEM DATA"))
    body.extend(_format_data_lines(unknown_regions or [], "UNKNOWN / UNREFERENCED REGIONS"))
    return "\n".join(header + body)


def convert_hex_to_bin_and_asm(
    parse_result: HexParseResult,
    prefer_external: bool = True,
) -> DisassemblyResult:
    """Convert validated Intel HEX into address-preserving binary and target assembly."""
    bin_result = hex_to_bin(parse_result)
    warnings = list(bin_result.warnings)
    code_regions: list[MemoryRegion] = []
    referenced_data: list[MemoryRegion] = []
    unknown_regions: list[MemoryRegion] = []

    if parse_result.mcu.arch == "pic18":
        from hex2c.pic18 import disassemble_pic18_builtin

        instructions = disassemble_pic18_builtin(
            binary_data=bin_result.binary_data,
            base_address=bin_result.base_address,
            segments=bin_result.flash_segments,
        )
        backend = "builtin-pic18"
        code_regions = [
            MemoryRegion(start=seg.start, end=seg.end, kind="code")
            for seg in bin_result.flash_segments
        ]
    else:
        objdump_path = find_avr_objdump() if prefer_external else None
        raw_objdump: list[Instruction] | None = None
        if objdump_path:
            try:
                raw_objdump = _disassemble_with_objdump(
                    objdump_path=objdump_path,
                    mcu=parse_result.mcu,
                    binary_data=bin_result.binary_data,
                    base_address=bin_result.base_address,
                    segments=bin_result.flash_segments,
                )
                backend = "avr-objdump"
            except (OSError, subprocess.SubprocessError, ConversionError) as exc:
                warnings.append(
                    f"avr-objdump execution failed ({exc}); fell back to built-in AVR disassembler."
                )
                backend = "builtin-avr"
        else:
            if prefer_external:
                warnings.append(
                    "avr-objdump not found on PATH; used built-in AVR disassembler fallback."
                )
            backend = "builtin-avr"

        if raw_objdump is not None:
            predecoded = {ins.address: ins for ins in raw_objdump}
            instructions, code_regions, referenced_data, unknown_regions = _traverse_avr_cfg(
                binary_data=bin_result.binary_data,
                base_address=bin_result.base_address,
                segments=bin_result.flash_segments,
                entry_point=parse_result.entry_point,
                predecoded=predecoded,
            )
        else:
            instructions, code_regions, referenced_data, unknown_regions = disassemble_avr_builtin(
                binary_data=bin_result.binary_data,
                base_address=bin_result.base_address,
                segments=bin_result.flash_segments,
                entry_point=parse_result.entry_point,
            )

    unsupported_count = sum(1 for insn in instructions if not insn.supported)
    if unsupported_count:
        warnings.append(
            f"Detected {unsupported_count} unsupported or unrecognized instruction(s)/data word(s)."
        )
        if instructions and unsupported_count >= 4 and (unsupported_count / len(instructions)) > 0.2:
            warnings.append(
                f"High ratio of unrecognized {parse_result.mcu.arch.upper()} opcodes: the HEX file may contain "
                "data tables or target a different microcontroller architecture."
            )

    asm_text = format_disassembly_text(
        instructions,
        parse_result.mcu,
        backend,
        referenced_data=referenced_data,
        unknown_regions=unknown_regions,
    )

    return DisassemblyResult(
        mcu=parse_result.mcu,
        binary_data=bin_result.binary_data,
        base_address=bin_result.base_address,
        segments=bin_result.flash_segments,
        instructions=instructions,
        asm_text=asm_text,
        backend=backend,
        unsupported_count=unsupported_count,
        warnings=warnings,
        code_regions=code_regions,
        referenced_data=referenced_data,
        unknown_regions=unknown_regions,
    )
