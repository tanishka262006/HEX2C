"""Optional Ghidra headless decompilation and avr-gcc verification module."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from hex2c.config import McuProfile
from hex2c.reconstructor import ReconstructionResult

_GHIDRA_POST_SCRIPT = """# Ghidra headless post-script to decompile all detected functions
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

program = currentProgram
ifc = DecompInterface()
ifc.openProgram(program)
fm = program.getFunctionManager()
monitor = ConsoleTaskMonitor()
out_lines = []
for func in fm.getFunctions(True):
    res = ifc.decompileFunction(func, 30, monitor)
    if res and res.decompileCompleted():
        out_lines.append(res.getDecompiledFunction().getC())
print("===HEX2C_GHIDRA_BEGIN===")
print("\\n".join(out_lines))
print("===HEX2C_GHIDRA_END===")
"""


@dataclass
class GhidraResult:
    """Result from optional Ghidra headless decompilation."""

    available: bool
    used: bool
    decompiled_c: str | None = None
    message: str = ""


@dataclass
class VerificationResult:
    """Result from optional recompilation and consistency verification."""

    avr_gcc_available: bool
    compiled: bool
    exact_binary_match: bool
    is_verified: bool
    status: str
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "avr_gcc_available": self.avr_gcc_available,
            "compiled": self.compiled,
            "exact_binary_match": self.exact_binary_match,
            "is_verified": self.is_verified,
            "status": self.status,
            "details": list(self.details),
        }


def _find_tool(env_var: str, candidates: list[str]) -> str | None:
    env_val = os.environ.get(env_var, "").strip()
    if env_val and Path(env_val).is_file():
        return env_val
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    return None


def find_ghidra_headless() -> str | None:
    """Locate Ghidra analyzeHeadless binary if installed."""
    direct = _find_tool("HEX2C_GHIDRA_HEADLESS", ["analyzeHeadless", "analyzeHeadless.bat"])
    if direct:
        return direct
    ghidra_dir = os.environ.get("GHIDRA_INSTALL_DIR", "").strip()
    if ghidra_dir:
        for script_name in ("analyzeHeadless.bat", "analyzeHeadless"):
            candidate = Path(ghidra_dir) / "support" / script_name
            if candidate.is_file():
                return str(candidate)
    return None


def find_avr_gcc() -> str | None:
    """Locate avr-gcc if installed."""
    return _find_tool("HEX2C_AVR_GCC", ["avr-gcc"])


def find_avr_objcopy() -> str | None:
    """Locate avr-objcopy if installed."""
    return _find_tool("HEX2C_AVR_OBJCOPY", ["avr-objcopy"])


def get_toolchain_capabilities() -> dict[str, bool]:
    """Report which optional native reverse-engineering/build tools are available."""
    from hex2c.converter import find_avr_objdump

    return {
        "avr_objdump": find_avr_objdump() is not None,
        "avr_gcc": find_avr_gcc() is not None,
        "avr_objcopy": find_avr_objcopy() is not None,
        "ghidra_headless": find_ghidra_headless() is not None,
    }


def _extract_ghidra_c(stdout: str) -> str | None:
    begin_marker = "===HEX2C_GHIDRA_BEGIN==="
    end_marker = "===HEX2C_GHIDRA_END==="
    if begin_marker not in stdout or end_marker not in stdout:
        return None
    body = stdout.split(begin_marker, 1)[1].split(end_marker, 1)[0].strip()
    return body or None


def decompile_with_ghidra(
    binary_data: bytes,
    mcu: McuProfile,
    timeout_seconds: int = 90,
) -> GhidraResult:
    """Run Ghidra headless analyzer safely if installed."""
    headless = find_ghidra_headless()
    if not headless:
        return GhidraResult(
            available=False,
            used=False,
            decompiled_c=None,
            message="Ghidra headless analyzer not installed; using rule-based C reconstruction only.",
        )

    processor = (
        "AVR:LE:16:default"
        if mcu.arch == "avr"
        else ("PIC-18:LE:16:default" if mcu.arch == "pic18" else mcu.arch)
    )
    with tempfile.TemporaryDirectory(prefix="hex2c_ghidra_") as tmpdir:
        tmp_path = Path(tmpdir)
        bin_path = tmp_path / "firmware.bin"
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        script_dir = tmp_path / "scripts"
        script_dir.mkdir()
        script_path = script_dir / "DecompileAll.py"

        bin_path.write_bytes(binary_data)
        script_path.write_text(_GHIDRA_POST_SCRIPT, encoding="utf-8")

        cmd = [
            headless,
            str(proj_dir),
            "hex2c_proj",
            "-import",
            str(bin_path),
            "-processor",
            processor,
            "-scriptPath",
            str(script_dir),
            "-postScript",
            "DecompileAll.py",
            "-deleteProject",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return GhidraResult(
                available=True,
                used=False,
                decompiled_c=None,
                message=f"Ghidra execution failed ({exc}); fell back to rule-based C.",
            )

        if proc.returncode != 0:
            return GhidraResult(
                available=True,
                used=False,
                decompiled_c=None,
                message=f"Ghidra exited with code {proc.returncode}; fell back to rule-based C.",
            )

        c_out = _extract_ghidra_c(proc.stdout)
        if not c_out:
            return GhidraResult(
                available=True,
                used=False,
                decompiled_c=None,
                message="Ghidra completed without decompiled function output.",
            )

        return GhidraResult(
            available=True,
            used=True,
            decompiled_c=c_out,
            message="Ghidra headless decompilation succeeded.",
        )


def _static_consistency_checks(rec: ReconstructionResult) -> list[str]:
    """Perform honest static sanity checks on reconstructed C (does NOT prove equivalence)."""
    notes: list[str] = []
    open_braces = rec.c_code.count("{")
    close_braces = rec.c_code.count("}")
    if open_braces == close_braces and open_braces > 0:
        notes.append(f"Static check: balanced C braces ({open_braces} block(s)).")
    else:
        notes.append(
            f"Static check warning: unbalanced braces (open={open_braces}, close={close_braces})."
        )
    if rec.uncertain_items:
        notes.append(
            f"Static check: {len(rec.uncertain_items)} uncertain instruction(s) remain unverified."
        )
    return notes


def verify_reconstructed_c(
    rec: ReconstructionResult,
    original_binary: bytes,
    mcu: McuProfile,
    timeout_seconds: int = 30,
) -> VerificationResult:
    """Optionally recompile reconstructed C via avr-gcc and compare against original binary."""
    details = _static_consistency_checks(rec)
    if mcu.arch != "avr":
        details.append(f"Automated recompilation verification is only configured for AVR (target is {mcu.arch.upper()}).")
        return VerificationResult(
            avr_gcc_available=False,
            compiled=False,
            exact_binary_match=False,
            is_verified=False,
            status=f"Heuristic {mcu.arch.upper()} reconstruction (not verified — compiler unavailable)",
            details=details,
        )
    avr_gcc = find_avr_gcc()
    avr_objcopy = find_avr_objcopy()

    if not avr_gcc:
        details.append("avr-gcc not installed; recompilation verification skipped.")
        return VerificationResult(
            avr_gcc_available=False,
            compiled=False,
            exact_binary_match=False,
            is_verified=False,
            status="Heuristic static reconstruction (not verified — avr-gcc unavailable)",
            details=details,
        )

    with tempfile.TemporaryDirectory(prefix="hex2c_verify_") as tmpdir:
        tmp_path = Path(tmpdir)
        c_path = tmp_path / "reconstructed.c"
        elf_path = tmp_path / "reconstructed.elf"
        bin_path = tmp_path / "reconstructed.bin"
        c_path.write_text(rec.c_code, encoding="utf-8")

        compile_cmd = [
            avr_gcc,
            f"-mmcu={mcu.gcc_mmcu}",
            "-Os",
            "-Wall",
            "-o",
            str(elf_path),
            str(c_path),
        ]
        try:
            proc = subprocess.run(
                compile_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            details.append(f"avr-gcc invocation failed: {exc}")
            return VerificationResult(
                avr_gcc_available=True,
                compiled=False,
                exact_binary_match=False,
                is_verified=False,
                status="Verification failed (avr-gcc error)",
                details=details,
            )

        if proc.returncode != 0:
            err_snippet = (proc.stderr or "").strip().splitlines()[:3]
            details.append("avr-gcc compilation failed: " + " | ".join(err_snippet))
            return VerificationResult(
                avr_gcc_available=True,
                compiled=False,
                exact_binary_match=False,
                is_verified=False,
                status="Heuristic reconstruction (recompilation failed)",
                details=details,
            )

        details.append("Recompiled cleanly with avr-gcc.")
        if not avr_objcopy:
            details.append("avr-objcopy unavailable; binary byte comparison skipped.")
            return VerificationResult(
                avr_gcc_available=True,
                compiled=True,
                exact_binary_match=False,
                is_verified=False,
                status="Compiles with avr-gcc (binary comparison skipped; equivalence unverified)",
                details=details,
            )

        objcopy_cmd = [
            avr_objcopy,
            "-O",
            "binary",
            str(elf_path),
            str(bin_path),
        ]
        try:
            obj_proc = subprocess.run(
                objcopy_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            details.append(f"avr-objcopy failed: {exc}")
            return VerificationResult(
                avr_gcc_available=True,
                compiled=True,
                exact_binary_match=False,
                is_verified=False,
                status="Compiles with avr-gcc (binary extraction failed)",
                details=details,
            )

        if obj_proc.returncode != 0 or not bin_path.is_file():
            details.append("avr-objcopy did not produce a binary output.")
            return VerificationResult(
                avr_gcc_available=True,
                compiled=True,
                exact_binary_match=False,
                is_verified=False,
                status="Compiles with avr-gcc (binary extraction failed)",
                details=details,
            )

        recompiled_bytes = bin_path.read_bytes()
        if recompiled_bytes == original_binary:
            details.append(f"Exact binary match ({len(recompiled_bytes)} bytes).")
            return VerificationResult(
                avr_gcc_available=True,
                compiled=True,
                exact_binary_match=True,
                is_verified=True,
                status="Verified: recompiled binary matches original bytes",
                details=details,
            )

        details.append(
            f"Binary size comparison: original={len(original_binary)} B, "
            f"recompiled={len(recompiled_bytes)} B (differs as expected for heuristic recovery)."
        )
        return VerificationResult(
            avr_gcc_available=True,
            compiled=True,
            exact_binary_match=False,
            is_verified=False,
            status="Compiles with avr-gcc (binary differs; functional equivalence unverified)",
            details=details,
        )

