"""Static data analysis: single-byte XOR string recovery and flag detection."""

from __future__ import annotations

from dataclasses import dataclass, field
import re

from hex2c.converter import MemoryRegion

_FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,20}\{[A-Za-z0-9_!@#$%^&*+=:./?-]{3,64}\}")
_GOOD_TEXT_CHARS = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_{}-:.,/!?+=()[]@ "
)


@dataclass
class RecoveredString:
    """Recovered plaintext or single-byte XOR-decoded string with supporting evidence."""

    text: str
    address: int
    length: int
    xor_key: int
    region_type: str
    is_flag_candidate: bool
    confidence: str
    score: float
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "text": self.text,
            "address": f"0x{self.address:04X}",
            "length": self.length,
            "xor_key": f"0x{self.xor_key:02X}",
            "region_type": self.region_type,
            "is_flag_candidate": self.is_flag_candidate,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
        }


@dataclass
class StaticAnalysisResult:
    """Summary of recovered strings, flag candidates, and observed XOR keys."""

    recovered_strings: list[RecoveredString] = field(default_factory=list)
    flag_candidates: list[RecoveredString] = field(default_factory=list)
    observed_xor_keys: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "recovered_strings": [s.to_dict() for s in self.recovered_strings],
            "flag_candidates": [f.to_dict() for f in self.flag_candidates],
            "observed_xor_keys": dict(self.observed_xor_keys),
        }


def _is_printable_byte(b: int) -> bool:
    return 0x20 <= b <= 0x7E


def _extract_printable_runs(decoded: bytes, base_addr: int) -> list[tuple[int, str, bool]]:
    """Extract (start_addr, text, null_terminated) printable ASCII runs."""
    runs: list[tuple[int, str, bool]] = []
    start: int | None = None
    buf = bytearray()

    for idx, b in enumerate(decoded):
        if _is_printable_byte(b):
            if start is None:
                start = base_addr + idx
            buf.append(b)
        else:
            if start is not None and buf:
                runs.append((start, buf.decode("ascii"), b == 0x00))
            start = None
            buf.clear()

    if start is not None and buf:
        runs.append((start, buf.decode("ascii"), False))
    return runs


def analyze_firmware_data(
    referenced_data: list[MemoryRegion],
    unknown_regions: list[MemoryRegion],
    observed_xor_keys: dict[int, list[int]] | None = None,
) -> StaticAnalysisResult:
    """Recover plaintext and single-byte XOR strings dynamically from non-code regions."""
    xor_keys_map = observed_xor_keys or {}
    candidates: list[RecoveredString] = []
    seen_keys: set[tuple[int, int, str]] = set()

    regions = [*referenced_data, *unknown_regions]
    for region in regions:
        if not region.data:
            continue

        # Sweep plaintext (0x00) and all single-byte XOR keys (0x01..0xFF)
        for key in range(0x00, 0x100):
            decoded = region.data if key == 0 else bytes(b ^ key for b in region.data)
            for run_addr, text, null_term in _extract_printable_runs(decoded, region.start):
                min_len = 4 if key in xor_keys_map else (5 if key == 0 else 6)
                if len(text) < min_len:
                    continue

                good_ratio = sum(1 for ch in text if ch in _GOOD_TEXT_CHARS) / len(text)
                alnum_count = sum(1 for ch in text if ch.isalnum())
                is_flag = bool(_FLAG_RE.search(text))

                if not is_flag:
                    if alnum_count < 3:
                        continue
                    if key != 0 and key not in xor_keys_map and (len(text) < 8 or good_ratio < 0.85):
                        continue
                    if good_ratio < 0.72:
                        continue

                score = len(text) * good_ratio
                evidence: list[str] = []
                if region.kind == "referenced_data" and region.source_pc is not None:
                    score += 12.0
                    evidence.append(
                        f"Referenced via {region.pointer_reg or 'Z'} at PC 0x{region.source_pc:04X}"
                    )
                else:
                    evidence.append("Found in unreferenced flash region")

                if key == 0:
                    evidence.append("Plaintext ASCII (no XOR key)")
                elif key in xor_keys_map:
                    score += 25.0
                    pcs = ", ".join(f"0x{pc:04X}" for pc in xor_keys_map[key])
                    evidence.append(f"XOR key 0x{key:02X} observed in EOR instruction at PC {pcs}")
                else:
                    evidence.append(f"Recovered via single-byte XOR brute force (key 0x{key:02X})")

                if null_term:
                    score += 4.0
                    evidence.append("Null-terminated string")
                if is_flag:
                    score += 40.0
                    evidence.append("Matches flag pattern prefix{...}")

                dedup_id = (run_addr, key, text)
                if dedup_id in seen_keys:
                    continue
                seen_keys.add(dedup_id)

                confidence = "high" if (is_flag or key in xor_keys_map or (key == 0 and len(text) >= 6)) else "medium"
                candidates.append(
                    RecoveredString(
                        text=text,
                        address=run_addr,
                        length=len(text),
                        xor_key=key,
                        region_type=region.kind,
                        is_flag_candidate=is_flag,
                        confidence=confidence,
                        score=score,
                        evidence=evidence,
                    )
                )

    candidates.sort(key=lambda c: (c.is_flag_candidate, c.score, c.length), reverse=True)
    # Cap noisy brute-force hits while keeping all flag candidates and observed-key hits
    filtered: list[RecoveredString] = []
    for item in candidates:
        if item.is_flag_candidate or item.confidence == "high" or len(filtered) < 12:
            filtered.append(item)

    flags = [item for item in filtered if item.is_flag_candidate]
    formatted_keys = {
        f"0x{k:02X}": [f"0x{pc:04X}" for pc in pcs]
        for k, pcs in sorted(xor_keys_map.items())
    }
    return StaticAnalysisResult(
        recovered_strings=filtered,
        flag_candidates=flags,
        observed_xor_keys=formatted_keys,
    )

