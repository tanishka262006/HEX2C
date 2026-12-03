"""Intel HEX validation and parsing module."""

from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass, field
from pathlib import Path

from intelhex import IntelHex, IntelHexError

from hex2c.config import ALLOWED_HEX_EXTENSIONS, MAX_HEX_FILE_BYTES, McuProfile, get_mcu_profile

RECORD_TYPES = {
    0x00: "data",
    0x01: "eof",
    0x02: "ext_seg_addr",
    0x03: "start_seg_addr",
    0x04: "ext_lin_addr",
    0x05: "start_lin_addr",
}


class HexValidationError(ValueError):
    """Raised when an Intel HEX file fails structural, checksum, or safety checks."""


@dataclass
class HexSegment:
    """Contiguous populated memory region [start, end)."""

    start: int
    end: int

    @property
    def size(self) -> int:
        return self.end - self.start

    def to_dict(self) -> dict[str, int | str]:
        return {
            "start": self.start,
            "end": self.end,
            "start_hex": f"0x{self.start:04X}",
            "end_hex": f"0x{self.end:04X}",
            "size": self.size,
        }


@dataclass
class HexParseResult:
    """Validated Intel HEX metadata and parsed IntelHex object."""

    mcu: McuProfile
    raw_hex: str
    intel_hex: IntelHex
    segments: list[HexSegment]
    total_bytes: int
    min_address: int
    max_address: int
    entry_point: int | None
    record_counts: dict[str, int]
    sha256: str
    warnings: list[str] = field(default_factory=list)

    def summary_dict(self) -> dict[str, object]:
        """Return JSON-serializable summary metadata."""
        return {
            "mcu_id": self.mcu.mcu_id,
            "mcu_name": self.mcu.display_name,
            "total_bytes": self.total_bytes,
            "min_address": f"0x{self.min_address:04X}",
            "max_address": f"0x{self.max_address:04X}",
            "entry_point": f"0x{self.entry_point:04X}" if self.entry_point is not None else None,
            "segments": [seg.to_dict() for seg in self.segments],
            "record_counts": dict(self.record_counts),
            "sha256": self.sha256,
            "warnings": list(self.warnings),
        }


def validate_filename(filename: str | None) -> None:
    """Validate uploaded filename extension when a filename is supplied."""
    if not filename:
        return
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_HEX_EXTENSIONS:
        raise HexValidationError(
            f"Unsupported file extension '{ext or '(none)'}'. Expected .hex or .ihex."
        )


def _validate_records(text: str) -> tuple[dict[str, int], list[str]]:
    """Verify every Intel HEX record line, byte count, record type, and checksum."""
    counts = {name: 0 for name in RECORD_TYPES.values()}
    warnings: list[str] = []
    saw_eof = False

    lines = text.splitlines()
    non_empty_lines = [(idx + 1, line.strip()) for idx, line in enumerate(lines) if line.strip()]
    if not non_empty_lines:
        raise HexValidationError("Intel HEX input is empty.")

    for line_no, line in non_empty_lines:
        if saw_eof:
            raise HexValidationError(
                f"Line {line_no}: unexpected record after End-Of-File (:00000001FF) record."
            )
        if not line.startswith(":"):
            raise HexValidationError(f"Line {line_no}: Intel HEX record must start with ':'.")

        payload = line[1:]
        if len(payload) < 10 or len(payload) % 2 != 0:
            raise HexValidationError(
                f"Line {line_no}: invalid record length ({len(line)} chars)."
            )

        try:
            raw = bytes.fromhex(payload)
        except ValueError as exc:
            raise HexValidationError(f"Line {line_no}: non-hexadecimal character in record.") from exc

        byte_count = raw[0]
        record_type = raw[3]
        expected_raw_len = 5 + byte_count
        if len(raw) != expected_raw_len:
            raise HexValidationError(
                f"Line {line_no}: byte count field ({byte_count}) does not match "
                f"actual data length ({len(raw) - 5})."
            )

        if record_type not in RECORD_TYPES:
            raise HexValidationError(
                f"Line {line_no}: unsupported Intel HEX record type 0x{record_type:02X}."
            )

        checksum_sum = sum(raw) & 0xFF
        if checksum_sum != 0:
            expected_cs = (-(sum(raw[:-1])) & 0xFF)
            raise HexValidationError(
                f"Line {line_no}: checksum mismatch (got 0x{raw[-1]:02X}, expected 0x{expected_cs:02X})."
            )

        rec_name = RECORD_TYPES[record_type]
        counts[rec_name] += 1
        if record_type == 0x01:
            if byte_count != 0:
                raise HexValidationError(f"Line {line_no}: EOF record must have 0 data bytes.")
            saw_eof = True

    if not saw_eof:
        raise HexValidationError("Missing End-Of-File (:00000001FF) record.")
    if counts["data"] == 0:
        raise HexValidationError("Intel HEX file contains no data records.")
    if len(non_empty_lines) != len(lines):
        warnings.append("Ignored blank line(s) in Intel HEX input.")

    return counts, warnings


def parse_hex_bytes(
    data: bytes,
    mcu_id: str = "atmega328p",
    filename: str | None = None,
) -> HexParseResult:
    """Validate and parse raw Intel HEX bytes for the given MCU."""
    validate_filename(filename)
    mcu = get_mcu_profile(mcu_id)

    if not data:
        raise HexValidationError("Uploaded file is empty.")
    if len(data) > MAX_HEX_FILE_BYTES:
        raise HexValidationError(
            f"File size ({len(data)} bytes) exceeds {MAX_HEX_FILE_BYTES} byte limit."
        )
    if b"\x00" in data:
        raise HexValidationError("Binary null bytes detected; expected ASCII Intel HEX text.")

    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise HexValidationError("Intel HEX file must contain valid ASCII text.") from exc

    return parse_hex_text(text, mcu_id=mcu.mcu_id, filename=filename)


def parse_hex_text(
    text: str,
    mcu_id: str = "atmega328p",
    filename: str | None = None,
) -> HexParseResult:
    """Validate and parse Intel HEX text for the given MCU."""
    validate_filename(filename)
    mcu = get_mcu_profile(mcu_id)

    if len(text.encode("utf-8", errors="replace")) > MAX_HEX_FILE_BYTES:
        raise HexValidationError(f"Input exceeds {MAX_HEX_FILE_BYTES} byte limit.")

    counts, warnings = _validate_records(text)

    ih = IntelHex()
    try:
        ih.loadhex(io.StringIO(text))
    except IntelHexError as exc:
        raise HexValidationError(f"IntelHex parser rejected input: {exc}") from exc

    addresses = ih.addresses()
    if not addresses:
        raise HexValidationError("Parsed Intel HEX contains no addressable bytes.")

    raw_segments = ih.segments()
    segments = [HexSegment(start=start, end=end) for start, end in raw_segments]
    min_addr = ih.minaddr()
    max_addr = ih.maxaddr()

    entry_point: int | None = None
    if ih.start_addr:
        if "EIP" in ih.start_addr:
            entry_point = ih.start_addr["EIP"]
        elif "CS" in ih.start_addr and "IP" in ih.start_addr:
            entry_point = (ih.start_addr["CS"] << 4) + ih.start_addr["IP"]

    if max_addr >= mcu.flash_size:
        warnings.append(
            f"Address 0x{max_addr:04X} exceeds {mcu.display_name} flash size "
            f"(0x{mcu.flash_size - 1:04X}); may contain EEPROM/fuse/non-flash data or target mismatch."
        )

    if mcu.word_size_bytes == 2 and any(seg.size % 2 != 0 for seg in segments):
        warnings.append(
            "Odd-sized segment detected on 16-bit instruction word architecture (AVR); "
            "trailing byte may be padding or constant data."
        )

    sha256 = hashlib.sha256(text.replace("\r\n", "\n").encode("ascii")).hexdigest()

    return HexParseResult(
        mcu=mcu,
        raw_hex=text,
        intel_hex=ih,
        segments=segments,
        total_bytes=len(addresses),
        min_address=min_addr,
        max_address=max_addr,
        entry_point=entry_point,
        record_counts=counts,
        sha256=sha256,
        warnings=warnings,
    )

