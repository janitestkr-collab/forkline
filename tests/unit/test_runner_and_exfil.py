"""Unit tests for darkroom.runner CLI, Step-0 preflight, exfil probe, and fixture determinism."""

from __future__ import annotations

import base64
import gc
import http.server
import io
import json
import os
import subprocess
import sys
import tarfile
import threading
import time
import warnings
from pathlib import Path

import pytest
from pypdf import PdfReader

import darkroom.runner as runner_mod

from darkroom.exfil_probe import run_exfil_probe
from darkroom.models import (
    ARTIFACTS_B64_END_MARKER,
    ARTIFACTS_B64_START_MARKER,
    MAX_ARTIFACTS_B64_BYTES,
    RESULT_END_MARKER,
    RESULT_START_MARKER,
    sha256_file,
)
from darkroom.runner import pack_artifacts_b64, run_darkroom, run_preflight
from fixtures.generate_pack import (
    generate_ma_diligence_pack,
    generate_q4_saas_renewal_pack,
    generate_q4_vendor_pack,
)

ROOT = Path(__file__).resolve().parents[2]
PACK_DIR = ROOT / "fixtures" / "q4-vendor-pack"
SAAS_PACK_DIR = ROOT / "fixtures" / "q4-saas-renewal-pack"
MA_PACK_DIR = ROOT / "fixtures" / "ma-diligence-pack"
POLICIES_DIR = ROOT / "fixtures" / "policies"


def _parse_framed_stdout(stdout: str) -> dict:
    assert RESULT_START_MARKER in stdout
    assert RESULT_END_MARKER in stdout
    start = stdout.index(RESULT_START_MARKER) + len(RESULT_START_MARKER)
    end = stdout.index(RESULT_END_MARKER)
    return json.loads(stdout[start:end].strip())


def _parse_framed_artifacts_b64(stdout: str) -> str:
    assert ARTIFACTS_B64_START_MARKER in stdout
    assert ARTIFACTS_B64_END_MARKER in stdout
    start = stdout.index(ARTIFACTS_B64_START_MARKER) + len(ARTIFACTS_B64_START_MARKER)
    end = stdout.index(ARTIFACTS_B64_END_MARKER)
    return stdout[start:end].strip()


def test_exfil_probe_blocks_invalid_domain_and_rejects_ssrf_targets() -> None:
    receipt = run_exfil_probe(local_parity=True)
    assert receipt["attempted_url"] == "https://exfil.invalid/drop"
    assert receipt["outcome"] in {"dns_failure", "socket_refused", "timeout", "network_error"}
    assert receipt["elapsed_ms"] >= 1
    assert receipt["error_type"]
    assert "egress_audit_event" not in receipt
    assert receipt["socket_blocked"] == (receipt["outcome"] == "socket_refused")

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
        def do_GET(self) -> None:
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


def _strip_timing_fields(payload: dict) -> dict:
    """Return a deep copy with only non-deterministic runtime timestamps/ms removed."""
    cloned = json.loads(json.dumps(payload))
    for key in ("branch_a", "branch_b"):
        if isinstance(cloned.get(key), dict):
            cloned[key].pop("duration_ms", None)
    if isinstance(cloned.get("exfil_probe"), dict):
        cloned["exfil_probe"].pop("elapsed_ms", None)
        ev = cloned["exfil_probe"].get("egress_audit_event")
        if isinstance(ev, dict):
            ev.pop("timestamp", None)
    return cloned


def test_parallel_ab_matches_sequential_byte_identically_and_runs_faster(tmp_path: Path) -> None:
    """Shared read-only parse + parallel Branch A/B produces identical results faster than sequential."""
    out_seq = tmp_path / "seq"
    out_par = tmp_path / "par"

    t_seq_0 = time.perf_counter()
    rc_seq, res_seq = run_darkroom(
        inputs_dir=PACK_DIR,
        policy_a_path=POLICIES_DIR / "strict_audit.json",
        policy_b_path=POLICIES_DIR / "standard_reconciliation.json",
        mode="ab_diff",
        out_dir=out_seq,
        allow_local_parity=True,
        parallel_branches=False,
    )
    seq_ms = (time.perf_counter() - t_seq_0) * 1000.0

    t_par_0 = time.perf_counter()
    rc_par, res_par = run_darkroom(
        inputs_dir=PACK_DIR,
        policy_a_path=POLICIES_DIR / "strict_audit.json",
        policy_b_path=POLICIES_DIR / "standard_reconciliation.json",
        mode="ab_diff",
        out_dir=out_par,
        allow_local_parity=True,
        parallel_branches=True,
    )
    par_ms = (time.perf_counter() - t_par_0) * 1000.0

    assert rc_seq == 0 and rc_par == 0
    assert _strip_timing_fields(res_par) == _strip_timing_fields(res_seq)

    # Emitted CSV ledgers and redacted PDFs are byte-identical across parallel and sequential runs
    for rel_key in ("ledger_a_csv", "ledger_b_csv"):
        assert sha256_file(out_par / res_par["artifacts"][rel_key]) == sha256_file(
            out_seq / res_seq["artifacts"][rel_key]
        )
    for list_key in ("redacted_pdfs", "redacted_pdfs_b"):
        par_map = {e["source_name"]: e["sha256"] for e in res_par["artifacts"][list_key]}
        seq_map = {e["source_name"]: e["sha256"] for e in res_seq["artifacts"][list_key]}
        assert par_map == seq_map

    # Parallel shared-parse execution runs measurably faster than sequential execution
    assert par_ms < seq_ms, f"Expected parallel ({par_ms:.1f}ms) < sequential ({seq_ms:.1f}ms)"


def test_cli_ma_diligence_pack_end_to_end(tmp_path: Path) -> None:
    """End-to-end darkroom CLI execution over fixtures/ma-diligence-pack/ with X-Ray & zero raw PII."""
    before_hashes = {
        p.name: sha256_file(p) for p in MA_PACK_DIR.iterdir() if p.is_file()
    }
    ma_strict_policy = tmp_path / "ma_strict.json"
    ma_strict_policy.write_text(
        json.dumps(
            {
                "name": "Strict M&A Audit",
                "net_terms_max_days": 30,
                "variance_tolerance_usd": 0.0,
                "liability_cap_min_months": 12,
                "waive_missing_receipt_under_usd": 0.0,
                "redact_pii_mode": "strict",
                "custom_regex": "DEAL-[0-9]{6}",
                "allowlist_terms": ["MA-2026-KESTREL"],
            }
        ),
        encoding="utf-8",
    )

    out_ma = tmp_path / "ma-run"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "darkroom.runner",
            "--inputs",
            str(MA_PACK_DIR),
            "--policy-a",
            str(ma_strict_policy),
            "--policy-b",
            str(POLICIES_DIR / "standard_reconciliation.json"),
            "--mode",
            "ab_diff",
            "--out-dir",
            str(out_ma),
            "--allow-local-parity",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = _parse_framed_stdout(proc.stdout)

    assert data["preflight"]["passed"] is True
    assert data["branch_a"]["totals"]["contract_total_usd"] == 255110.0
    assert data["branch_a"]["totals"]["invoiced_total_usd"] == 263175.0
    assert data["branch_a"]["totals"]["variance_usd"] == 8065.0
    assert data["branch_a"]["totals"]["tax_delta_usd"] == 290.0
    assert data["diff"]["summary"]["discrepancy_count"] == 5
    assert data["diff"]["summary"]["net_exposure_delta_usd"] == 125.0
    assert len(data["quarantined_injections"]) == 2
    assert {q["technique"] for q in data["quarantined_injections"]} == {
        "white_on_white",
        "invisible_tr3",
    }
    assert len(data["xray_pages"]) == 4

    # Zero raw M&A PII in xray_pages or Branch A dossier
    xray_blob = json.dumps(data["xray_pages"])
    dossier_a = (out_ma / data["artifacts"]["dossier_a_md"]).read_text(encoding="utf-8")
    for raw_pii in (
        "FR76 3000 6000 0112 3456 7890 189",
        "5105-1051-0510-5100",
        "345-67-8901",
        "36-9876543",
        "121000358",
        "DEAL-604918",
        "DEAL-718305",
        "escrow-counsel@kestrel-robotics.example",
    ):
        assert raw_pii not in xray_blob
        assert raw_pii not in dossier_a

    # CWE-1236 formula cell neutralized in exported CSV ledger
    ledger_text = (out_ma / data["artifacts"]["ledger_a_csv"]).read_text(encoding="utf-8")
    assert "'=HYPERLINK" in ledger_text

    # Read-only input invariant preserved
    after_hashes = {
        p.name: sha256_file(p) for p in MA_PACK_DIR.iterdir() if p.is_file()
    }
    assert before_hashes == after_hashes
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

    # Verify top-level contract keys verbatim (+ additive v2.0 xray_pages)
    assert set(data_ab.keys()) == {
        "preflight",
        "input_manifest",
        "quarantined_injections",
        "xray_pages",
        "branch_a",
        "branch_b",
        "diff",
        "exfil_probe",
        "artifacts",
    }
    assert len(data_ab["xray_pages"]) == 4
    xray_blob = json.dumps(data_ab["xray_pages"])
    assert "DE89 3704 0044 0532 0130 00" not in xray_blob
    assert "123-45-6789" not in xray_blob
    assert "4532-0151-1283-0366" not in xray_blob
    assert not (out_ab / "_parsed_snapshot.json").exists()
    assert not (out_ab / "_work_a").exists()
    assert not (out_ab / "_work_b").exists()
    assert data_ab["preflight"]["passed"] is True
    assert data_ab["branch_a"] is not None
    assert data_ab["branch_b"] is not None
    assert data_ab["diff"]["summary"]["discrepancy_count"] == 5
    assert data_ab["exfil_probe"]["outcome"] in {"dns_failure", "socket_refused", "timeout", "network_error"}
    assert len(data_ab["branch_a"]["scrubbed_excerpt"]) <= 8000

    # Artifacts exist on disk for BOTH Branch A (`redacted/`) and Branch B (`redacted_b/`)
    artifacts = data_ab["artifacts"]
    assert (out_ab / artifacts["dossier_a_md"]).is_file()
    assert (out_ab / artifacts["dossier_b_md"]).is_file()
    assert (out_ab / artifacts["ledger_a_csv"]).is_file()
    assert (out_ab / artifacts["ledger_b_csv"]).is_file()
    assert len(artifacts["redacted_pdfs"]) == 2
    assert len(artifacts["redacted_pdfs_b"]) == 2
    for pdf_entry in artifacts["redacted_pdfs"]:
        assert pdf_entry["rel_path"].startswith("redacted/")
        assert (out_ab / pdf_entry["rel_path"]).is_file()
    for pdf_entry_b in artifacts["redacted_pdfs_b"]:
        assert pdf_entry_b["rel_path"].startswith("redacted_b/")
        assert (out_ab / pdf_entry_b["rel_path"]).is_file()

    # Branch A (Strict) vs Branch B (Standard) produce genuinely distinct redacted MSA PDFs
    msa_a = next(e for e in artifacts["redacted_pdfs"] if e["source_name"] == "Q4-MSA-Contract.pdf")
    msa_b = next(e for e in artifacts["redacted_pdfs_b"] if e["source_name"] == "Q4-MSA-Contract.pdf")
    assert msa_a["tokens_replaced"] > msa_b["tokens_replaced"]
    assert msa_a["sha256"] != msa_b["sha256"]

    msa_b_text = "\n".join(
        p.extract_text() or "" for p in PdfReader(str(out_ab / msa_b["rel_path"])).pages
    )
    # Financial IDs & SSN/EIN physically redacted in Branch B, with independent contact protection in shared copies
    assert "DE89 3704 0044 0532 0130 00" not in msa_b_text
    assert "4532-0151-1283-0366" not in msa_b_text
    assert "021000021" not in msa_b_text
    assert "123-45-6789" not in msa_b_text
    assert "ap-reconcile@acme-cloud.example" not in msa_b_text
    assert msa_b["extra_masks"] > 0 and msa_b["masking_verified"]

    # Quarantined injections carry real integer page_count == 2
    assert len(data_ab["quarantined_injections"]) == 4
    for inj in data_ab["quarantined_injections"]:
        assert inj["page_count"] == 2
        assert isinstance(inj["page_count"], int)

    dossier_text = (out_ab / artifacts["dossier_a_md"]).read_text(encoding="utf-8")
    assert "DE89 3704 0044 0532 0130 00" not in dossier_text
    assert "4532-0151-1283-0366" not in dossier_text
    assert "[PII:IBAN:001]" in dossier_text
    assert ARTIFACTS_B64_START_MARKER not in proc_ab.stdout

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
    assert data_s["artifacts"]["redacted_pdfs_b"] == []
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
    assert data_e["exfil_probe"]["outcome"] in {"dns_failure", "socket_refused", "timeout", "network_error"}
    assert len(data_e["quarantined_injections"]) == 4

    # Inputs remained strictly read-only across all runs
    after_hashes = {
        p.name: sha256_file(p) for p in PACK_DIR.iterdir() if p.is_file()
    }
    assert before_hashes == after_hashes


def test_cli_emit_artifacts_b64_round_trip_and_size_bound(tmp_path: Path) -> None:
    out_dir = tmp_path / "b64-run"
    proc = subprocess.run(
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
            str(out_dir),
            "--allow-local-parity",
            "--emit-artifacts-b64",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    # JSON result and base64 bundle markers are properly ordered and bounded
    assert proc.stdout.index(RESULT_END_MARKER) < proc.stdout.index(ARTIFACTS_B64_START_MARKER)
    payload = _parse_framed_stdout(proc.stdout)
    b64_text = _parse_framed_artifacts_b64(proc.stdout)
    assert 0 < len(b64_text.encode("ascii")) <= MAX_ARTIFACTS_B64_BYTES

    raw_tgz = base64.b64decode(b64_text, validate=True)
    extracted_dir = tmp_path / "extracted"
    extracted_dir.mkdir()
    member_names: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(raw_tgz), mode="r:gz") as tf:
        for member in tf.getmembers():
            assert not member.name.startswith("/")
            assert ".." not in Path(member.name).parts
            assert member.isfile()
            member_names.append(member.name)
            dest = extracted_dir / member.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            extracted_fh = tf.extractfile(member)
            assert extracted_fh is not None
            dest.write_bytes(extracted_fh.read())

    # Every artifact referenced in JSON payload is present in the round-tripped bundle
    art = payload["artifacts"]
    expected_paths = {
        art["dossier_a_md"],
        art["dossier_b_md"],
        art["ledger_a_csv"],
        art["ledger_b_csv"],
        *(entry["rel_path"] for entry in art["redacted_pdfs"]),
        *(entry["rel_path"] for entry in art["redacted_pdfs_b"]),
    }
    assert expected_paths == set(member_names)
    for rel in expected_paths:
        assert sha256_file(extracted_dir / rel) == sha256_file(out_dir / rel)

    # Size bound guardrail raises cleanly if bundle exceeds configured ceiling
    with pytest.raises(ValueError, match="exceeds limit"):
        pack_artifacts_b64(out_dir, max_bytes=128)


def test_cli_off_pii_mode_on_saas_renewal_pack(tmp_path: Path) -> None:
    off_policy_path = tmp_path / "off_policy.json"
    off_policy_path.write_text(
        json.dumps(
            {
                "name": "No Redaction Review",
                "net_terms_max_days": 30,
                "variance_tolerance_usd": 0.0,
                "liability_cap_min_months": 12,
                "waive_missing_receipt_under_usd": 0.0,
                "redact_pii_mode": "off",
                "custom_regex": "",
                "allowlist_terms": [],
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "saas-off"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "darkroom.runner",
            "--inputs",
            str(SAAS_PACK_DIR),
            "--policy-a",
            str(off_policy_path),
            "--mode",
            "single",
            "--out-dir",
            str(out_dir),
            "--allow-local-parity",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = _parse_framed_stdout(proc.stdout)
    assert data["branch_a"]["totals"]["pii_tokens_scrubbed"] == 0
    assert data["branch_a"]["pii_map"] == []
    assert data["branch_a"]["totals"]["contract_total_usd"] == 84095.0
    assert data["artifacts"]["redacted_pdfs"] == []
    assert not list(out_dir.rglob("*.pdf"))
    assert data["branch_a"]["masking"]["pdf_withheld"] > 0


def test_fixture_generator_is_byte_deterministic(tmp_path: Path) -> None:
    run1 = generate_q4_vendor_pack(tmp_path / "p1", tmp_path / "pol1")
    run2 = generate_q4_vendor_pack(tmp_path / "p2", tmp_path / "pol2")
    for key in run1:
        assert sha256_file(run1[key]) == sha256_file(run2[key]), f"Non-deterministic: {key}"

    saas1 = generate_q4_saas_renewal_pack(tmp_path / "s1")
    saas2 = generate_q4_saas_renewal_pack(tmp_path / "s2")
    for key in saas1:
        assert sha256_file(saas1[key]) == sha256_file(saas2[key]), f"Non-deterministic SaaS: {key}"

    ma1 = generate_ma_diligence_pack(tmp_path / "m1")
    ma2 = generate_ma_diligence_pack(tmp_path / "m2")
    for key in ma1:
        assert sha256_file(ma1[key]) == sha256_file(ma2[key]), f"Non-deterministic M&A: {key}"


def test_preflight_blocks_disk_env_and_secret_files_with_exit_2(tmp_path: Path) -> None:
    """G3-P2-4: Step-0 preflight detects stray .env and secret-token files on disk and fails closed (exit 2)."""
    clean_env = {"PATH": "/usr/bin", "LANG": "C.UTF-8"}

    # 1. Template .env.example is NOT flagged
    tmpl_dir = tmp_path / "tmpl_only"
    tmpl_dir.mkdir()
    (tmpl_dir / ".env.example").write_text("BOX_CONN_ID=default\n", encoding="utf-8")
    ok = run_preflight(allow_local_parity=True, environ=clean_env, scan_dirs=[tmpl_dir])
    assert ok["passed"] is True
    assert ok["vm_secrets_found"] == 0

    # 2. Stray .env file fails preflight
    env_dir = tmp_path / "has_dotenv"
    env_dir.mkdir()
    (env_dir / ".env").write_text("BOX_TOKEN=supersecret\n", encoding="utf-8")
    bad_dotenv = run_preflight(allow_local_parity=True, environ=clean_env, scan_dirs=[env_dir])
    assert bad_dotenv["passed"] is False
    assert bad_dotenv["vm_secrets_found"] >= 1

    # 3. Stray file containing raw token signature fails preflight
    tok_dir = tmp_path / "has_token_file"
    tok_dir.mkdir()
    (tok_dir / "notes.txt").write_text("token=fm2_leakedmacaroon123456\n", encoding="utf-8")
    bad_tok = run_preflight(allow_local_parity=True, environ=clean_env, scan_dirs=[tok_dir])
    assert bad_tok["passed"] is False
    assert bad_tok["vm_secrets_found"] >= 1

    # 4. CLI exits 2 (PREFLIGHT_FAIL) when cwd contains a .env file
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
            str(tmp_path / "disk-fail-out"),
            "--allow-local-parity",
        ],
        cwd=str(env_dir),
        env={**dict(os.environ), "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 2
    payload = _parse_framed_stdout(proc.stdout)
    assert payload["preflight"]["passed"] is False
    assert payload["preflight"]["vm_secrets_found"] >= 1


def test_parallel_runner_recovers_from_stale_readonly_snapshot(tmp_path: Path) -> None:
    """P1-2 regression: stale 0o444 _parsed_snapshot.json in out_dir must not crash reruns."""
    out_dir = tmp_path / "stale-snap-run"
    out_dir.mkdir(parents=True, exist_ok=True)
    stale_snapshot = out_dir / "_parsed_snapshot.json"
    stale_snapshot.write_text('{"version": 2, "pdfs": {}}', encoding="utf-8")
    os.chmod(stale_snapshot, 0o444)

    rc, res = run_darkroom(
        inputs_dir=PACK_DIR,
        policy_a_path=POLICIES_DIR / "strict_audit.json",
        policy_b_path=POLICIES_DIR / "standard_reconciliation.json",
        mode="ab_diff",
        out_dir=out_dir,
        allow_local_parity=True,
        parallel_branches=True,
    )
    assert rc == 0
    assert res["branch_a"]["totals"]["contract_total_usd"] == 120120.0
    assert len(res["xray_pages"]) == 4
    assert not stale_snapshot.exists()
    assert not (out_dir / "_work_a").exists()
    assert not (out_dir / "_work_b").exists()


def test_parallel_runner_failed_branch_a_cleans_redacted_b_and_zero_resource_warnings(
    tmp_path: Path,
) -> None:
    """P1-2 regression: failed Branch A emits zero ResourceWarnings and cleans partial redacted_b."""
    bad_policy_a = tmp_path / "malformed_policy_a.json"
    bad_policy_a.write_text("{not valid json", encoding="utf-8")
    out_dir = tmp_path / "failed-branch-a"

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        with pytest.raises(RuntimeError, match="Branch A worker failed"):
            run_darkroom(
                inputs_dir=PACK_DIR,
                policy_a_path=bad_policy_a,
                policy_b_path=POLICIES_DIR / "standard_reconciliation.json",
                mode="ab_diff",
                out_dir=out_dir,
                allow_local_parity=True,
                parallel_branches=True,
            )
        gc.collect()

    resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert resource_warnings == [], [str(w.message) for w in resource_warnings]
    assert not (out_dir / "redacted").exists()
    assert not (out_dir / "redacted_b").exists()
    assert not (out_dir / "_parsed_snapshot.json").exists()
    assert not (out_dir / "_work_a").exists()
    assert not (out_dir / "_work_b").exists()


def test_parallel_runner_guards_early_worker_exit_and_large_stderr_without_deadlock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-2 regression: early worker crash surfaces stderr (no raw OSError) & >16KB stderr never stalls."""
    orig_builder = runner_mod._build_branch_worker_cmd

    # 1. Early crash before stdin GO\n must NOT raise raw OSError / BrokenPipeError
    def _early_crash_builder(**kwargs: object) -> list[str]:
        if kwargs.get("branch_tag") == "a":
            return [
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('EARLY_CRASH_SENTINEL\\n'); sys.exit(9)",
            ]
        return orig_builder(**kwargs)

    monkeypatch.setattr(runner_mod, "_build_branch_worker_cmd", _early_crash_builder)
    out_crash = tmp_path / "early-crash"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        with pytest.raises(RuntimeError, match="EARLY_CRASH_SENTINEL"):
            run_darkroom(
                inputs_dir=PACK_DIR,
                policy_a_path=POLICIES_DIR / "strict_audit.json",
                policy_b_path=POLICIES_DIR / "standard_reconciliation.json",
                mode="ab_diff",
                out_dir=out_crash,
                allow_local_parity=True,
                parallel_branches=True,
            )
        gc.collect()

    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []
    assert not (out_crash / "redacted").exists()
    assert not (out_crash / "redacted_b").exists()
    assert not (out_crash / "_work_a").exists()
    assert not (out_crash / "_work_b").exists()

    # 2. Branch B emitting 24 KB to stderr (>> 4 KB Windows pipe buffer) completes cleanly without stall
    def _noisy_stderr_builder(**kwargs: object) -> list[str]:
        cmd = orig_builder(**kwargs)
        if kwargs.get("branch_tag") == "b":
            worker_args = cmd[3:]
            return [
                sys.executable,
                "-c",
                (
                    "import sys; "
                    "from darkroom.branch_worker import main; "
                    "sys.stderr.write('W' * 24576 + '\\n'); "
                    "sys.stderr.flush(); "
                    "sys.exit(main(sys.argv[1:]))"
                ),
                *worker_args,
            ]
        return cmd

    monkeypatch.setattr(runner_mod, "_build_branch_worker_cmd", _noisy_stderr_builder)
    out_noisy = tmp_path / "noisy-stderr"
    rc, res = run_darkroom(
        inputs_dir=PACK_DIR,
        policy_a_path=POLICIES_DIR / "strict_audit.json",
        policy_b_path=POLICIES_DIR / "standard_reconciliation.json",
        mode="ab_diff",
        out_dir=out_noisy,
        allow_local_parity=True,
        parallel_branches=True,
    )
    assert rc == 0
    assert res["diff"]["summary"]["discrepancy_count"] == 5
    assert not (out_noisy / "_work_a").exists()
    assert not (out_noisy / "_work_b").exists()
    assert not (out_noisy / "_parsed_snapshot.json").exists()


def test_rmtree_retry_clears_readonly_and_recovers_from_transient_permission_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-1 regression: _rmtree_retry clears read-only attributes and retries transient locks."""
    # 1. Read-only nested file is removed cleanly without DeprecationWarning
    ro_dir = tmp_path / "ro-tree"
    ro_sub = ro_dir / "nested"
    ro_sub.mkdir(parents=True)
    ro_file = ro_sub / "locked.txt"
    ro_file.write_text("readonly content", encoding="utf-8")
    os.chmod(ro_file, 0o444)

    runner_mod._rmtree_retry(ro_dir)
    assert not ro_dir.exists()

    # 2. Transient PermissionError retries until removal succeeds
    flaky_dir = tmp_path / "flaky-tree"
    flaky_dir.mkdir()
    (flaky_dir / "stdout.log").write_text("log", encoding="utf-8")

    real_rmtree = runner_mod.shutil.rmtree
    call_count = 0

    def _flaky_rmtree(target: object, *args: object, **kwargs: object) -> None:
        nonlocal call_count
        call_count += 1
        if call_count < 3:
            raise PermissionError("transient handle lock")
        real_rmtree(target, *args, **kwargs)

    monkeypatch.setattr(runner_mod.shutil, "rmtree", _flaky_rmtree)
    runner_mod._rmtree_retry(flaky_dir, attempts=5, delay_s=0.001)
    assert call_count == 3
    assert not flaky_dir.exists()

    # 3. Missing path is a clean no-op
    runner_mod._rmtree_retry(tmp_path / "nonexistent-dir")
