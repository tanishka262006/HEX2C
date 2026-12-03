"""Flask web application for HEX2C."""

from __future__ import annotations

from collections import OrderedDict
import io
import os
from pathlib import Path
import re
import uuid

from flask import Flask, Response, jsonify, render_template, request, send_file

from hex2c.config import MAX_HEX_FILE_BYTES, MCU_PROFILES
from hex2c.converter import ConversionError, convert_hex_to_bin_and_asm
from hex2c.ghidra_bridge import (
    decompile_with_ghidra,
    get_toolchain_capabilities,
    verify_reconstructed_c,
)
from hex2c.hex_parser import HexValidationError, parse_hex_bytes, parse_hex_text
from hex2c.reconstructor import reconstruct_c_code

BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR / "samples"
MAX_CACHED_JOBS = 20

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = MAX_HEX_FILE_BYTES + 65536

_JOB_CACHE: OrderedDict[str, dict[str, object]] = OrderedDict()


def _store_job(base_name: str, bin_data: bytes, asm_text: str, c_code: str) -> str:
    job_id = uuid.uuid4().hex[:12]
    safe_stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(base_name).stem or "firmware")
    _JOB_CACHE[job_id] = {
        "stem": safe_stem,
        "bin": bin_data,
        "asm": asm_text,
        "c": c_code,
    }
    while len(_JOB_CACHE) > MAX_CACHED_JOBS:
        _JOB_CACHE.popitem(last=False)
    return job_id


def _list_samples() -> list[dict[str, str]]:
    if not SAMPLES_DIR.is_dir():
        return []
    samples = []
    for hex_path in sorted(SAMPLES_DIR.glob("*.hex")):
        c_path = hex_path.with_suffix(".c")
        samples.append(
            {
                "name": hex_path.name,
                "has_reference_c": c_path.is_file(),
            }
        )
    return samples


@app.get("/")
def index() -> str:
    return render_template(
        "index.html",
        mcus=list(MCU_PROFILES.values()),
        samples=_list_samples(),
        capabilities=get_toolchain_capabilities(),
    )


@app.get("/api/capabilities")
def api_capabilities() -> Response:
    return jsonify({"capabilities": get_toolchain_capabilities()})


@app.get("/api/mcus")
def api_mcus() -> Response:
    return jsonify(
        {
            "mcus": [
                {
                    "mcu_id": m.mcu_id,
                    "display_name": m.display_name,
                    "arch": m.arch,
                    "flash_size": m.flash_size,
                    "sram_size": m.sram_size,
                    "supported": m.supported,
                    "notes": m.notes,
                }
                for m in MCU_PROFILES.values()
            ]
        }
    )


@app.get("/api/samples")
def api_samples() -> Response:
    return jsonify({"samples": _list_samples()})


@app.post("/api/convert")
def api_convert() -> tuple[Response, int] | Response:
    mcu_id = "atmega328p"
    filename = "firmware.hex"
    sample_c: str | None = None
    use_ghidra = False
    run_verify = True

    try:
        if request.content_type and "multipart/form-data" in request.content_type:
            mcu_id = request.form.get("mcu_id", "atmega328p")
            use_ghidra = request.form.get("use_ghidra", "").lower() in ("1", "true", "yes")
            run_verify = request.form.get("verify", "true").lower() not in ("0", "false", "no")
            uploaded = request.files.get("file")
            if uploaded is None or not uploaded.filename:
                return jsonify({"error": "No .hex file uploaded."}), 400
            filename = uploaded.filename
            parsed = parse_hex_bytes(uploaded.read(), mcu_id=mcu_id, filename=filename)
        else:
            payload = request.get_json(silent=True) or {}
            mcu_id = str(payload.get("mcu_id", "atmega328p"))
            use_ghidra = bool(payload.get("use_ghidra", False))
            run_verify = bool(payload.get("verify", True))
            sample_name = payload.get("sample_name")
            if sample_name:
                safe_name = Path(str(sample_name)).name
                sample_path = (SAMPLES_DIR / safe_name).resolve()
                if not sample_path.is_file() or sample_path.parent != SAMPLES_DIR.resolve():
                    return jsonify({"error": f"Sample '{safe_name}' not found."}), 404
                filename = safe_name
                c_ref = sample_path.with_suffix(".c")
                if c_ref.is_file():
                    sample_c = c_ref.read_text(encoding="utf-8")
                parsed = parse_hex_bytes(sample_path.read_bytes(), mcu_id=mcu_id, filename=filename)
            else:
                hex_text = payload.get("hex_text")
                if not isinstance(hex_text, str) or not hex_text.strip():
                    return jsonify({"error": "Provide a .hex file, sample_name, or hex_text."}), 400
                filename = str(payload.get("filename") or "pasted.hex")
                parsed = parse_hex_text(hex_text, mcu_id=mcu_id, filename=filename)

        disasm = convert_hex_to_bin_and_asm(parsed, prefer_external=True)
        reconstructed = reconstruct_c_code(disasm)

        ghidra_res = (
            decompile_with_ghidra(disasm.binary_data, parsed.mcu)
            if use_ghidra
            else None
        )
        verify_res = (
            verify_reconstructed_c(reconstructed, disasm.binary_data, parsed.mcu)
            if run_verify
            else None
        )
        if verify_res is not None:
            reconstructed.is_verified = verify_res.is_verified
            reconstructed.verification_status = verify_res.status
    except (HexValidationError, ConversionError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400

    job_id = _store_job(
        base_name=filename,
        bin_data=disasm.binary_data,
        asm_text=disasm.asm_text,
        c_code=reconstructed.c_code,
    )

    combined_warnings = list(dict.fromkeys([*parsed.warnings, *disasm.warnings]))
    if ghidra_res and not ghidra_res.used and ghidra_res.message:
        combined_warnings.append(ghidra_res.message)

    return jsonify(
        {
            "job_id": job_id,
            "filename": filename,
            "hex_text": parsed.raw_hex,
            "asm_text": disasm.asm_text,
            "c_code": reconstructed.c_code,
            "ghidra_c": ghidra_res.decompiled_c if ghidra_res else None,
            "ghidra_status": ghidra_res.message if ghidra_res else None,
            "sample_original_c": sample_c,
            "warnings": combined_warnings,
            "summary": {
                "hex": parsed.summary_dict(),
                "disassembly": disasm.summary_dict(),
                "reconstruction": reconstructed.summary_dict(),
                "verification": verify_res.to_dict() if verify_res else None,
            },
        }
    )


@app.get("/api/download/<job_id>/<kind>")
def api_download(job_id: str, kind: str) -> Response | tuple[Response, int]:
    if kind not in ("bin", "asm", "c"):
        return jsonify({"error": "Invalid download type."}), 400
    job = _JOB_CACHE.get(job_id)
    if job is None:
        return jsonify({"error": "Conversion session expired or not found."}), 404

    stem = str(job["stem"])
    if kind == "bin":
        data = bytes(job["bin"])  # type: ignore[arg-type]
        return send_file(
            io.BytesIO(data),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=f"{stem}.bin",
        )

    text = str(job[kind])
    return send_file(
        io.BytesIO(text.encode("utf-8")),
        mimetype="text/plain; charset=utf-8",
        as_attachment=True,
        download_name=f"{stem}.{kind}",
    )


@app.errorhandler(413)
def payload_too_large(_err: object) -> tuple[Response, int]:
    return jsonify({"error": f"Uploaded file exceeds {MAX_HEX_FILE_BYTES} byte limit."}), 413


if __name__ == "__main__":
    host = os.environ.get("HEX2C_HOST", "127.0.0.1")
    port = int(os.environ.get("HEX2C_PORT", "5000"))
    app.run(host=host, port=port, debug=False)

