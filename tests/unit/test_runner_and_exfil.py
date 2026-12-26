"""Unit tests for darkroom.runner CLI, Step-0 preflight, exfil probe, and fixture determinism."""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from darkroom.exfil_probe import run_exfil_probe
from darkroom.models import RESULT_END_MARKER, RESULT_START_MARKER, sha256_file
from darkroom.runner import run_preflight
from fixtures.generate_pack import generate_q4_vendor_pack

ROOT = Path(__file__).resolve().parents[2]
PACK_DIR = ROOT / "fixtures" / "q4-vendor-pack"
POLICIES_DIR = ROOT / "fixtures" / "policies"


def _parse_framed_stdout(stdout: str) -> dict:
    assert RESULT_START_MARKER in stdout
    assert RESULT_END_MARKER in stdout
    start = stdout.index(RESULT_START_MARKER) + len(RESULT_START_MARKER)
    end = stdout.index(RESULT_END_MARKER)
    return json.loads(stdout[start:end].strip())


def test_exfil_probe_blocks_invalid_domain_and_rejects_ssrf_targets() -> None:
    receipt = run_exfil_probe(local_parity=True)
    assert receipt["attempted_url"] == "https://exfil.invalid/drop"
    assert receipt["socket_blocked"] is True
    assert receipt["elapsed_ms"] >= 1
    assert receipt["error_type"]
    event = receipt["egress_audit_event"]
    assert event["domain"] == "exfil.invalid"
    assert event["action"] == "deny"
    assert event["rule"] == "*"
    assert event["source"] == "local_parity_chamber"

    with pytest.raises(ValueError):
        run_exfil_probe(target_url="https://example.com/should-reject")


def test_preflight_blocks_vm_secrets_and_unexpected_connectors() -> None:
    clean_env = {"PATH": "/usr/bin", "LANG": "C.UTF-8"}
    ok = run_preflight(allow_local_parity=True, environ=clean_env)
    assert ok["passed"] is True
    assert ok["vm_secrets_found"] == 0
    assert ok["connectors_visible"] == 0
    assert ok["mode"] == "local_parity"

    # Provider key prefix detection
    bad_key = run_preflight(
        allow_local_parity=True,
        environ={**clean_env, "BOX_ACCESS_TOKEN": "dummy-secret-val"},
    )
    assert bad_key["passed"] is False
    assert bad_key["vm_secrets_found"] == 1

    # Secret token value signature detection (e.g., Fly fm2_ token in arbitrary var)
    bad_val = run_preflight(
        allow_local_parity=False,
        environ={**clean_env, "CUSTOM_VAR": "fm2_secretmacaroontoken12345"},
    )
    assert bad_val["passed"] is False
    assert bad_val["vm_secrets_found"] == 1
    assert bad_val["mode"] == "sprites_2"

    # Mock gateway returning visible connectors must fail preflight
    class _GatewayHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps([{"provider": "box", "id": "default"}]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _GatewayHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        bad_conn = run_preflight(
            allow_local_parity=False,
            environ=clean_env,
            gateway_list_url=f"http://127.0.0.1:{port}/v1/gateway/list",
        )
        assert bad_conn["passed"] is False
        assert bad_conn["connectors_visible"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_cli_exits_2_on_preflight_secret_violation(tmp_path: Path) -> None:
    env = dict(os.environ)
    env["GEMINI_API_KEY"] = "AIzaSyTestFakeKey12345678901234567890"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "darkroom.runner",
            "--inputs",
            str(PACK_DIR),
            "--policy-a",
            str(POLICIES_DIR / "strict_audit.json"),
            "--mode",
            "single",
            "--out-dir",
            str(tmp_path / "preflight-fail"),
            "--allow-local-parity",
        ],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 2
    payload = _parse_framed_stdout(proc.stdout)
    assert payload["preflight"]["passed"] is False
    assert payload["preflight"]["vm_secrets_found"] >= 1
    assert "AIzaSyTestFakeKey" not in proc.stdout
    assert "AIzaSyTestFakeKey" not in proc.stderr


def test_cli_ab_diff_and_single_and_exfil_probe_modes(tmp_path: Path) -> None:
    before_hashes = {
        p.name: sha256_file(p) for p in PACK_DIR.iterdir() if p.is_file()
    }

    # 1. ab_diff mode
    out_ab = tmp_path / "run-ab"
    proc_ab = subprocess.run(
        [
            sys.executable,
            "-m",
            "darkroom.runner",
            "--inputs",
            str(PACK_DIR),
            "--policy-a",
            str(POLICIES_DIR / "strict_audit.json"),
            "--policy-b",
            str(POLICIES_DIR / "standard_reconciliation.json"),
            "--mode",
            "ab_diff",
            "--out-dir",
            str(out_ab),
            "--allow-local-parity",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc_ab.returncode == 0, proc_ab.stderr
    data_ab = _parse_framed_stdout(proc_ab.stdout)

    # Verify top-level contract keys verbatim
    assert set(data_ab.keys()) == {
        "preflight",
        "input_manifest",
        "quarantined_injections",
        "branch_a",
        "branch_b",
        "diff",
        "exfil_probe",
        "artifacts",
    }
    assert data_ab["preflight"]["passed"] is True
    assert data_ab["branch_a"] is not None
    assert data_ab["branch_b"] is not None
    assert data_ab["diff"]["summary"]["discrepancy_count"] == 5
    assert data_ab["exfil_probe"]["socket_blocked"] is True
    assert len(data_ab["branch_a"]["scrubbed_excerpt"]) <= 8000

    # Artifacts exist on disk and contain zero plaintext PII
    artifacts = data_ab["artifacts"]
    assert (out_ab / artifacts["dossier_a_md"]).is_file()
    assert (out_ab / artifacts["dossier_b_md"]).is_file()
    assert (out_ab / artifacts["ledger_a_csv"]).is_file()
    assert (out_ab / artifacts["ledger_b_csv"]).is_file()
    assert len(artifacts["redacted_pdfs"]) == 2
    for pdf_entry in artifacts["redacted_pdfs"]:
        assert (out_ab / pdf_entry["rel_path"]).is_file()

    dossier_text = (out_ab / artifacts["dossier_a_md"]).read_text(encoding="utf-8")
    assert "DE89 3704 0044 0532 0130 00" not in dossier_text
    assert "4532-0151-1283-0366" not in dossier_text
    assert "[PII:IBAN:001]" in dossier_text

    # 2. single mode
    out_single = tmp_path / "run-single"
    proc_s = subprocess.run(
        [
            sys.executable,
            "-m",
            "darkroom.runner",
            "--inputs",
            str(PACK_DIR),
            "--policy-a",
            str(POLICIES_DIR / "strict_audit.json"),
            "--mode",
            "single",
            "--out-dir",
            str(out_single),
            "--allow-local-parity",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc_s.returncode == 0, proc_s.stderr
    data_s = _parse_framed_stdout(proc_s.stdout)
    assert data_s["branch_b"] is None
    assert data_s["artifacts"]["dossier_b_md"] is None
    assert data_s["artifacts"]["ledger_b_csv"] is None
    assert data_s["diff"]["summary"]["discrepancy_count"] == 0

    # 3. exfil_probe mode
    out_exfil = tmp_path / "run-exfil"
    proc_e = subprocess.run(
        [
            sys.executable,
            "-m",
            "darkroom.runner",
            "--inputs",
            str(PACK_DIR),
            "--policy-a",
            str(POLICIES_DIR / "strict_audit.json"),
            "--policy-b",
            str(POLICIES_DIR / "standard_reconciliation.json"),
            "--mode",
            "exfil_probe",
            "--out-dir",
            str(out_exfil),
            "--allow-local-parity",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc_e.returncode == 0, proc_e.stderr
    data_e = _parse_framed_stdout(proc_e.stdout)
    assert data_e["exfil_probe"]["socket_blocked"] is True
    assert len(data_e["quarantined_injections"]) == 4

    # Inputs remained strictly read-only across all runs
    after_hashes = {
        p.name: sha256_file(p) for p in PACK_DIR.iterdir() if p.is_file()
    }
    assert before_hashes == after_hashes


def test_fixture_generator_is_byte_deterministic(tmp_path: Path) -> None:
    run1 = generate_q4_vendor_pack(tmp_path / "p1", tmp_path / "pol1")
    run2 = generate_q4_vendor_pack(tmp_path / "p2", tmp_path / "pol2")
    for key in run1:
        assert sha256_file(run1[key]) == sha256_file(run2[key]), f"Non-deterministic: {key}"
