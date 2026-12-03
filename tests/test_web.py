"""Focused Phase 4 integration tests for Flask web routes and downloads."""

import io
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import app


def test_index_and_metadata_endpoints():
    client = app.test_client()

    resp = client.get("/")
    assert resp.status_code == 200
    assert b"HEX2C" in resp.data
    assert b"atmega328p" in resp.data

    mcus_resp = client.get("/api/mcus")
    assert mcus_resp.status_code == 200
    mcus = mcus_resp.get_json()["mcus"]
    assert any(m["mcu_id"] == "atmega328p" and m["supported"] is True for m in mcus)

    samples_resp = client.get("/api/samples")
    assert samples_resp.status_code == 200
    names = [s["name"] for s in samples_resp.get_json()["samples"]]
    assert "blink_pb5.hex" in names
    assert "uart_tx.hex" in names


def test_convert_upload_and_download_outputs():
    client = app.test_client()
    sample_bytes = (Path(__file__).resolve().parents[1] / "samples" / "blink_pb5.hex").read_bytes()

    resp = client.post(
        "/api/convert",
        data={"mcu_id": "atmega328p", "file": (io.BytesIO(sample_bytes), "blink_pb5.hex")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    body = resp.get_json()
    job_id = body["job_id"]
    assert "DDRB = 0x20;" in body["c_code"]
    assert "ldi" in body["asm_text"]
    assert ":10000000" in body["hex_text"]
    assert body["summary"]["reconstruction"]["is_verified"] is False

    for kind, expected_bytes in [("bin", b"\x00\xe2"), ("asm", b"ldi"), ("c", b"DDRB")]:
        dl = client.get(f"/api/download/{job_id}/{kind}")
        assert dl.status_code == 200
        assert "attachment" in dl.headers.get("Content-Disposition", "")
        assert expected_bytes in dl.data

    assert client.get(f"/api/download/{job_id}/exe").status_code == 400
    assert client.get("/api/download/missing_id/c").status_code == 404


def test_convert_sample_and_error_handling():
    client = app.test_client()

    sample_resp = client.post(
        "/api/convert",
        json={"sample_name": "uart_tx.hex", "mcu_id": "atmega328p"},
    )
    assert sample_resp.status_code == 200
    data = sample_resp.get_json()
    assert "UDR0" in data["c_code"]
    assert "uart_putc" in (data["sample_original_c"] or "")

    # Path traversal blocked
    trav_resp = client.post("/api/convert", json={"sample_name": "../app.py"})
    assert trav_resp.status_code == 404

    # Bad checksum rejected cleanly
    bad_resp = client.post(
        "/api/convert",
        json={"hex_text": ":0400000000E204B900\n:00000001FF", "mcu_id": "atmega328p"},
    )
    assert bad_resp.status_code == 400
    assert "checksum" in bad_resp.get_json()["error"].lower()

    # Unsupported MCU rejected cleanly
    mcu_resp = client.post(
        "/api/convert",
        json={"sample_name": "blink_pb5.hex", "mcu_id": "stm32f103"},
    )
    assert mcu_resp.status_code == 400

