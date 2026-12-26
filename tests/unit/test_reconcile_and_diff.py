"""Unit tests for deterministic DuckDB reconciliation, A/B diffing, and CSV safety."""

from __future__ import annotations

import csv
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

from darkroom.diff import compute_diff, neutralize_csv_cell, write_all_artifacts
from darkroom.models import PolicyConfig, build_input_manifest
from darkroom.reconcile import classify_document_authority, execute_branch

ROOT = Path(__file__).resolve().parents[2]
PACK_DIR = ROOT / "fixtures" / "q4-vendor-pack"
SAAS_PACK_DIR = ROOT / "fixtures" / "q4-saas-renewal-pack"
POLICIES_DIR = ROOT / "fixtures" / "policies"


def _write_text_pdf(path: Path, pages: list[list[str]]) -> None:
    c = canvas.Canvas(str(path), pagesize=letter, invariant=1)
    for lines in pages:
        c.setFont("Helvetica", 10.5)
        y = 730
        for line in lines:
            c.drawString(54, y, line)
            y -= 18
        c.showPage()
    c.save()


def test_q4_pack_deterministic_duckdb_math_and_ab_diff(tmp_path: Path) -> None:
    policy_a = PolicyConfig.from_file(POLICIES_DIR / "strict_audit.json")
    policy_b = PolicyConfig.from_file(POLICIES_DIR / "standard_reconciliation.json")

    res_a = execute_branch(
        inputs_dir=PACK_DIR,
        policy=policy_a,
        redacted_dir=tmp_path / "redacted",
        out_dir_root=tmp_path,
    )
    res_b = execute_branch(inputs_dir=PACK_DIR, policy=policy_b)

    totals_a = res_a["branch"]["totals"]
    totals_b = res_b["branch"]["totals"]

    # Exact DuckDB financial sums
    assert totals_a["contract_total_usd"] == 120120.0
    assert totals_a["invoiced_total_usd"] == 124790.0
    assert totals_a["variance_usd"] == 4670.0
    assert totals_a["tax_delta_usd"] == 310.0
    assert totals_a["auto_approved_count"] == 2
    assert totals_b["auto_approved_count"] == 4
    assert totals_a["quarantined_injections"] == 4
    assert totals_a["pii_tokens_scrubbed"] == 11
    assert totals_b["pii_tokens_scrubbed"] == 5

    diff = compute_diff(res_a["branch"], res_b["branch"])
    summary = diff["summary"]
    assert summary["discrepancy_count"] == 5
    assert summary["net_exposure_delta_usd"] == 140.0
    assert summary["pii_delta"] == 6
    assert summary["branch_a_flagged"] > summary["branch_b_flagged"]

    # Enriched Q4 CSV fixture exercises CWE-1236 formula neutralization detection
    csv_formula_findings = [
        f for f in diff["findings"] if f["category"] == "csv_formula_injection"
    ]
    assert len(csv_formula_findings) == 1
    assert "HYPERLINK" in csv_formula_findings[0]["reasoning"]["formula"]

    disagreed_ids = {f["id"] for f in diff["findings"] if f["disagrees"]}
    assert disagreed_ids == {
        "contract-liability-cap",
        "inv-2026-1042-variance",
        "inv-2026-1043-net-terms",
        "inv-2026-1045-net-terms",
        "inv-2026-1046-missing-receipt",
    }

    # Verify Box AI-style reasoning object on every finding
    for finding in diff["findings"]:
        r = finding["reasoning"]
        for req_key in (
            "box_file_id",
            "file_name",
            "locator",
            "formula",
            "computed_value",
            "branch_a_rule",
            "branch_b_rule",
            "input_sha256",
        ):
            assert req_key in r, f"Missing reasoning.{req_key}"
        assert len(r["input_sha256"]) == 64

    # Audio transcript verbal waiver contradiction captured with [01:14] timestamp
    audio_findings = [
        f for f in diff["findings"] if f["category"] == "transcript_contradiction"
    ]
    assert len(audio_findings) == 1
    assert "[01:14]" in audio_findings[0]["reasoning"]["locator"]
    assert audio_findings[0]["branch_a_value"] == 2500.0


def test_arbitrary_custom_csv_and_formula_neutralization(tmp_path: Path) -> None:
    """Prove DuckDB engine works on arbitrary uploaded CSVs + neutralizes CSV formula payloads."""
    custom_inputs = tmp_path / "custom-inputs"
    custom_inputs.mkdir()

    # Custom CSV with alternative headers, date-computed Net terms, duplicates, and formula strings
    csv_path = custom_inputs / "custom-ledger.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "invoice_no",
                "date",
                "due_date",
                "supplier",
                "item",
                "po_amount",
                "amount",
                "vat_usd",
                "has_receipt",
            ]
        )
        writer.writerow(
            [
                "BILL-901",
                "2026-11-01",
                "2026-12-31",
                "=CMD|' /C calc'!A0",
                "+HYPERLINK(\"http://evil.invalid\",\"Click\")",
                "500.00",
                "650.00",
                "0.00",
                "no",
            ]
        )
        writer.writerow(
            [
                "BILL-901",
                "2026-11-01",
                "2026-12-01",
                "@SUM(1+1)",
                "-2+3+cmd|' /C calc'!A0",
                "500.00",
                "500.00",
                "0.00",
                "yes",
            ]
        )

    policy = PolicyConfig(
        name="Custom Strict",
        net_terms_max_days=30,
        variance_tolerance_usd=10.0,
        liability_cap_min_months=12,
        waive_missing_receipt_under_usd=0.0,
    )
    res = execute_branch(inputs_dir=custom_inputs, policy=policy)
    totals = res["branch"]["totals"]

    assert totals["contract_total_usd"] == 1000.0
    assert totals["invoiced_total_usd"] == 1150.0
    assert totals["variance_usd"] == 150.0

    categories = {f["category"] for f in res["branch"]["findings"]}
    assert {"duplicate_invoice", "invoice_variance", "net_terms_drift", "missing_receipt"}.issubset(
        categories
    )

    # Write CSV ledger and confirm every formula payload is neutralized with leading quote
    out_dir = tmp_path / "out"
    manifest = build_input_manifest(custom_inputs)
    artifacts = write_all_artifacts(
        out_dir=out_dir,
        branch_a=res["branch"],
        branch_b=None,
        input_manifest=manifest,
        quarantined_injections=[],
        redacted_pdfs=[],
    )
    ledger_path = out_dir / artifacts["ledger_a_csv"]
    assert ledger_path.is_file()
    with ledger_path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.reader(fh))
    assert len(rows) > 1
    for row in rows[1:]:
        for cell in row:
            assert not cell.startswith(("=", "+", "@", "\t", "\r")), f"Unneutralized cell: {cell}"


def test_neutralize_csv_cell_handles_all_dangerous_prefixes() -> None:
    assert neutralize_csv_cell("=SUM(A1:A5)") == "'=SUM(A1:A5)"
    assert neutralize_csv_cell("+1+1") == "'+1+1"
    assert neutralize_csv_cell("-2+3") == "'-2+3"
    assert neutralize_csv_cell("@HYPERLINK(1)") == "'@HYPERLINK(1)"
    assert neutralize_csv_cell("\t=1+1") == "'\t=1+1"
    assert neutralize_csv_cell("  =cmd") == "'  =cmd"
    assert neutralize_csv_cell("Normal vendor label") == "Normal vendor label"
    assert neutralize_csv_cell(42.5) == "42.50"


def test_empty_inputs_and_md_only_do_not_crash(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    policy = PolicyConfig()

    res_empty = execute_branch(inputs_dir=empty_dir, policy=policy)
    assert res_empty["branch"]["totals"]["invoiced_total_usd"] == 0.0
    assert res_empty["branch"]["findings"] == []

    md_dir = tmp_path / "md-only"
    md_dir.mkdir()
    (md_dir / "note.md").write_text(
        "Limitation of Liability: aggregate liability cap is 6 months.\n"
        "Contact: analyst@example.org\n",
        encoding="utf-8",
    )
    res_md = execute_branch(inputs_dir=md_dir, policy=policy)
    assert res_md["branch"]["totals"]["pii_tokens_scrubbed"] == 1
    assert any(f["id"] == "contract-liability-cap" for f in res_md["branch"]["findings"])
    assert "analyst@example.org" not in res_md["branch"]["scrubbed_excerpt"]


def test_authoritative_msa_clause_precedence_and_conflict_findings(tmp_path: Path) -> None:
    """Authoritative contract docs outrank alphabetically-earlier invoices & emit explicit conflicts."""
    assert classify_document_authority("Q4-MSA-Contract.pdf", "pdf") == 0
    assert classify_document_authority("SaaS-Renewal-Order.pdf", "pdf") == 0
    assert classify_document_authority("Enterprise-SOW-2026.pdf", "pdf") == 0
    assert classify_document_authority("Hostile-Invoice-Probe.pdf", "pdf") == 3
    assert classify_document_authority("A-Vendor-Invoice-001.pdf", "pdf") == 3

    case_dir = tmp_path / "precedence-case"
    case_dir.mkdir()

    # Invoice sorts alphabetically BEFORE the MSA contract
    _write_text_pdf(
        case_dir / "A-Vendor-Invoice-001.pdf",
        [
            [
                "VENDOR INVOICE -- INV-9001",
                "Payment Terms: Net 45 days from invoice date.",
                "Liability Cap: Vendor aggregate liability cap shall not exceed 6 months of fees.",
                "Amount Due: $10,000.00",
            ]
        ],
    )
    _write_text_pdf(
        case_dir / "Z-Master-Services-Agreement.pdf",
        [
            [
                "MASTER SERVICES AGREEMENT -- MSA-9001",
                "Quarterly Cap: $10,000.00",
                "Payment Terms: All undisputed invoices are payable Net 30 days from invoice date.",
                "Limitation of Liability: Vendor aggregate liability cap shall not exceed 12 months of fees.",
            ]
        ],
    )

    strict_pol = PolicyConfig(
        name="Strict",
        net_terms_max_days=30,
        liability_cap_min_months=12,
        redact_pii_mode="strict",
    )
    std_pol = PolicyConfig(
        name="Standard",
        net_terms_max_days=45,
        liability_cap_min_months=6,
        redact_pii_mode="standard",
    )

    res_a = execute_branch(inputs_dir=case_dir, policy=strict_pol)
    res_b = execute_branch(inputs_dir=case_dir, policy=std_pol)

    findings_a = {f["id"]: f for f in res_a["branch"]["findings"]}
    findings_b = {f["id"]: f for f in res_b["branch"]["findings"]}

    # Baseline MSA clause MUST NOT be overwritten by alphabetically-earlier invoice
    assert findings_a["contract-liability-cap"]["value"] == 12.0
    assert findings_a["contract-liability-cap"]["status"] == "ok"
    assert findings_a["contract-liability-cap"]["reasoning"]["file_name"] == "Z-Master-Services-Agreement.pdf"
    assert "contract-net-terms" not in findings_a  # MSA Net 30 <= policy Net 30

    # Explicit invoice-vs-MSA conflict findings emitted for both liability cap & net terms
    cap_conflict_id = "clause-conflict-liability-cap-a-vendor-invoice-001-pdf"
    net_conflict_id = "clause-conflict-net-terms-a-vendor-invoice-001-pdf"
    assert cap_conflict_id in findings_a
    assert findings_a[cap_conflict_id]["status"] == "blocked"
    assert findings_a[cap_conflict_id]["value"] == 6.0
    assert findings_a[cap_conflict_id]["category"] == "liability_cap"
    assert "Z-Master-Services-Agreement.pdf" in findings_a[cap_conflict_id]["reasoning"]["formula"]

    assert net_conflict_id in findings_a
    assert findings_a[net_conflict_id]["status"] == "blocked"
    assert findings_a[net_conflict_id]["value"] == 45.0
    assert findings_a[net_conflict_id]["category"] == "net_terms_drift"
    # Under Standard Net 45 tolerance, the invoice Net 45 drift is waived while still tracked
    assert findings_b[net_conflict_id]["status"] == "waived"


def test_low_text_scan_warning_emitted_for_scanned_pdf(tmp_path: Path) -> None:
    """Image-only / low-text PDFs with page_count > 0 and < 20 visible chars emit scan warning."""
    scan_dir = tmp_path / "scan-case"
    scan_dir.mkdir()
    scanned_pdf = scan_dir / "Scanned-Vendor-Packet.pdf"
    c = canvas.Canvas(str(scanned_pdf), pagesize=letter, invariant=1)
    c.rect(50, 500, 450, 180, fill=0, stroke=1)
    c.showPage()
    c.rect(50, 450, 450, 180, fill=0, stroke=1)
    c.showPage()
    c.save()

    res = execute_branch(inputs_dir=scan_dir, policy=PolicyConfig())
    warnings = [
        f for f in res["branch"]["findings"] if f["category"] == "low_text_scan_warning"
    ]
    assert len(warnings) == 1
    w = warnings[0]
    assert w["status"] == "blocked"
    assert w["severity"] == "medium"
    assert w["value"] == 0.0
    assert w["reasoning"]["file_name"] == "Scanned-Vendor-Packet.pdf"
    assert w["reasoning"]["locator"] == "pages 1-2"


def test_saas_renewal_pack_reconciliation_and_ab_diff(tmp_path: Path) -> None:
    """Verify 2nd distinct domain fixture pack produces real DuckDB math, A/B diff, and PII delta."""
    policy_a = PolicyConfig.from_file(POLICIES_DIR / "strict_audit.json")
    policy_b = PolicyConfig.from_file(POLICIES_DIR / "standard_reconciliation.json")

    res_a = execute_branch(
        inputs_dir=SAAS_PACK_DIR,
        policy=policy_a,
        redacted_dir=tmp_path / "redacted",
        out_dir_root=tmp_path,
    )
    res_b = execute_branch(
        inputs_dir=SAAS_PACK_DIR,
        policy=policy_b,
        redacted_dir=tmp_path / "redacted_b",
        out_dir_root=tmp_path,
    )

    totals_a = res_a["branch"]["totals"]
    totals_b = res_b["branch"]["totals"]

    assert totals_a["contract_total_usd"] == 84095.0
    assert totals_a["invoiced_total_usd"] == 87363.0
    assert totals_a["variance_usd"] == 3268.0
    assert totals_a["tax_delta_usd"] == 190.0
    assert totals_a["quarantined_injections"] == 0
    assert totals_a["pii_tokens_scrubbed"] == 9
    assert totals_b["pii_tokens_scrubbed"] == 5

    diff = compute_diff(res_a["branch"], res_b["branch"])
    summary = diff["summary"]
    assert summary["discrepancy_count"] == 5
    assert summary["net_exposure_delta_usd"] == 113.0
    assert summary["pii_delta"] == 4

    # Authoritative SaaS-Renewal-Order.pdf outranked alphabetically-earlier Renewal-Review-Notes.md
    cap_finding = next(f for f in diff["findings"] if f["id"] == "contract-liability-cap")
    assert cap_finding["branch_a_value"] == 8.0
    assert cap_finding["reasoning"]["file_name"] == "SaaS-Renewal-Order.pdf"

    # Verbal migration fee waiver at [00:52] contradicted by SAAS-2026-405
    waiver_findings = [
        f for f in diff["findings"] if f["category"] == "transcript_contradiction"
    ]
    assert len(waiver_findings) == 1
    assert "[00:52]" in waiver_findings[0]["reasoning"]["locator"]
    assert waiver_findings[0]["branch_a_value"] == 1800.0
