"""Focused Phase 5 tests for optional Ghidra integration and verification."""

from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import app
from hex2c import ghidra_bridge
from hex2c.config import get_mcu_profile
from hex2c.converter import convert_hex_to_bin_and_asm
from hex2c.hex_parser import parse_hex_bytes
from hex2c.reconstructor import reconstruct_c_code


def _sample_pipeline():
    sample_path = Path(__file__).resolve().parents[1] / "samples" / "blink_pb5.hex"
    parsed = parse_hex_bytes(sample_path.read_bytes(), filename=sample_path.name)
    disasm = convert_hex_to_bin_and_asm(parsed, prefer_external=False)
    rec = reconstruct_c_code(disasm)
    return parsed, disasm, rec


def test_missing_ghidra_and_avr_gcc_graceful(monkeypatch):
    monkeypatch.setattr(ghidra_bridge, "find_ghidra_headless", lambda: None)
    monkeypatch.setattr(ghidra_bridge, "find_avr_gcc", lambda: None)
    monkeypatch.setattr(ghidra_bridge, "find_avr_objcopy", lambda: None)

    _, disasm, rec = _sample_pipeline()
    gh_res = ghidra_bridge.decompile_with_ghidra(disasm.binary_data, disasm.mcu)
    assert gh_res.available is False
    assert gh_res.used is False
    assert gh_res.decompiled_c is None
    assert "not installed" in gh_res.message.lower()

    ver_res = ghidra_bridge.verify_reconstructed_c(rec, disasm.binary_data, disasm.mcu)
    assert ver_res.avr_gcc_available is False
    assert ver_res.compiled is False
    assert ver_res.is_verified is False
    assert "not verified" in ver_res.status.lower()


def test_mocked_ghidra_success_and_failure(monkeypatch):
    mcu = get_mcu_profile("atmega328p")
    monkeypatch.setattr(ghidra_bridge, "find_ghidra_headless", lambda: "C:/ghidra/analyzeHeadless.bat")

    def fake_ok(cmd, **kwargs):
        assert kwargs.get("shell") is False
        assert "-processor" in cmd and "AVR:LE:16:default" in cmd
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="INFO...\n===HEX2C_GHIDRA_BEGIN===\nvoid FUN_0000(void) { return; }\n===HEX2C_GHIDRA_END===\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_ok)
    ok_res = ghidra_bridge.decompile_with_ghidra(b"\x00\x00", mcu)
    assert ok_res.available is True
    assert ok_res.used is True
    assert "FUN_0000" in (ok_res.decompiled_c or "")

    def fake_fail(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom")

    monkeypatch.setattr(subprocess, "run", fake_fail)
    fail_res = ghidra_bridge.decompile_with_ghidra(b"\x00\x00", mcu)
    assert fail_res.available is True
    assert fail_res.used is False
    assert fail_res.decompiled_c is None


def test_mocked_avr_gcc_verification_modes(monkeypatch):
    _, disasm, rec = _sample_pipeline()
    monkeypatch.setattr(ghidra_bridge, "find_avr_gcc", lambda: "C:/avr/avr-gcc.exe")
    monkeypatch.setattr(ghidra_bridge, "find_avr_objcopy", lambda: "C:/avr/avr-objcopy.exe")

    # 1. Compile failure
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="error: DDRB undeclared"),
    )
    fail_ver = ghidra_bridge.verify_reconstructed_c(rec, disasm.binary_data, disasm.mcu)
    assert fail_ver.compiled is False
    assert fail_ver.is_verified is False

    # 2. Compile succeeds, bytes differ
    def run_differ(cmd, **kw):
        if "avr-objcopy" in cmd[0]:
            Path(cmd[-1]).write_bytes(b"\x01\x02")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", run_differ)
    diff_ver = ghidra_bridge.verify_reconstructed_c(rec, disasm.binary_data, disasm.mcu)
    assert diff_ver.compiled is True
    assert diff_ver.exact_binary_match is False
    assert diff_ver.is_verified is False

    # 3. Compile succeeds, exact binary match
    def run_exact(cmd, **kw):
        if "avr-objcopy" in cmd[0]:
            Path(cmd[-1]).write_bytes(disasm.binary_data)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", run_exact)
    exact_ver = ghidra_bridge.verify_reconstructed_c(rec, disasm.binary_data, disasm.mcu)
    assert exact_ver.compiled is True
    assert exact_ver.exact_binary_match is True
    assert exact_ver.is_verified is True


def test_web_capabilities_and_verification_payload():
    client = app.test_client()
    cap_resp = client.get("/api/capabilities")
    assert cap_resp.status_code == 200
    caps = cap_resp.get_json()["capabilities"]
    assert set(caps.keys()) == {"avr_objdump", "avr_gcc", "avr_objcopy", "ghidra_headless"}

    conv_resp = client.post(
        "/api/convert",
        json={"sample_name": "blink_pb5.hex", "mcu_id": "atmega328p", "use_ghidra": True},
    )
    assert conv_resp.status_code == 200
    body = conv_resp.get_json()
    assert "verification" in body["summary"]
    assert body["summary"]["verification"]["avr_gcc_available"] in (True, False)
    assert "ghidra_status" in body

