"""Deterministic Branch A vs Branch B comparator and artifact writers (.md / .csv)."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def neutralize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection payloads (=, +, -, @, tab, CR)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return f"{value:.2f}"
    text = str(value)
    if not text:
        return ""
    if text[0] in FORMULA_PREFIXES or text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _branch_blocked_exposure(branch: dict[str, Any] | None) -> float:
    if not branch:
        return 0.0
    total = 0.0
    for f in branch.get("findings", []):
        if f.get("status") == "blocked" and f.get("counts_toward_exposure", True):
            total += float(f.get("exposure_usd", 0.0))
    return round(total, 2)


def _format_verdict(branch: dict[str, Any] | None) -> str:
    if branch is None:
        return "N/A (Single Branch Mode)"
    totals = branch["totals"]
    flagged = int(totals["flagged_count"])
    exposure = _branch_blocked_exposure(branch)
    quarantined = int(totals["quarantined_injections"])
    if flagged == 0:
        return "APPROVE — 0 policy breaches"
    if exposure > 0 or quarantined > 0:
        return f"BLOCK — {flagged} flagged (${exposure:,.2f} exposure)"
    return f"REVIEW — {flagged} flagged (${exposure:,.2f} exposure)"


def _metric_status(key: str, val: float) -> str:
    if key in ("contract_total_usd", "invoiced_total_usd", "auto_approved_count"):
        return "ok"
    if key == "pii_tokens_scrubbed":
        return "ok"
    if key == "quarantined_injections":
        return "flag" if val > 0 else "ok"
    if key in ("variance_usd", "tax_delta_usd", "blocked_exposure_usd"):
        if abs(val) >= 500.0:
            return "flag"
        if abs(val) > 0.0:
            return "warn"
        return "ok"
    if key == "flagged_count":
        if val >= 3:
            return "flag"
        if val > 0:
            return "warn"
        return "ok"
    return "ok"


def _review_items(a: dict, b: dict, findings: list[dict], delta: float) -> list[dict]:
    """Join by public source coordinate, never by a masked label or supplier."""
    left, right = ({(line["file"], line["row"]): line for line in branch["review_lines"]}
                   for branch in (a, b))
    indexes = {f["id"]: i for i, f in enumerate(findings)}
    items = []
    for coord in left.keys() | right.keys():
        la, lb = left.get(coord, {}), right.get(coord, {})
        reasons = sorted({indexes[r] for line in (la, lb) for r in line.get("reasons", ())})
        ca, cb = la.get("cents", 0), lb.get("cents", 0)
        if ca == cb and not any(findings[i]["disagrees"] for i in reasons):
            continue
        base = la or lb
        items.append({"file": coord[0], "row": coord[1], "invoice": base["invoice"],
                      "supplier": base["supplier"], "a": ca, "b": cb, "reasons": reasons})
    items.sort(key=lambda r: (-abs(r["a"] - r["b"]), r["file"], r["row"]))
    if sum(row["a"] - row["b"] for row in items) != round(delta * 100):
        raise ValueError("Review total does not reconcile with exposure")
    return items


def compute_diff(
    branch_a: dict[str, Any],
    branch_b: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compute deterministic A/B diff matching contracts/schema.md verbatim."""
    totals_a = branch_a["totals"]
    totals_b = branch_b["totals"] if branch_b is not None else None

    exposure_a = _branch_blocked_exposure(branch_a)
    exposure_b = _branch_blocked_exposure(branch_b) if branch_b is not None else 0.0

    map_a = {f["id"]: f for f in branch_a.get("findings", [])}
    map_b = {f["id"]: f for f in (branch_b.get("findings", []) if branch_b is not None else [])}

    all_ids = sorted(set(map_a.keys()) | set(map_b.keys()))
    diff_findings: list[dict[str, Any]] = []

    for fid in all_ids:
        fa = map_a.get(fid)
        fb = map_b.get(fid)
        base = fa or fb
        assert base is not None

        status_a = fa["status"] if fa is not None else "ok"
        val_a = float(fa["value"]) if fa is not None else 0.0

        if branch_b is None:
            status_b = "ok"
            val_b = 0.0
            delta = 0.0
            disagrees = False
            rule_b = "N/A (single mode)"
        else:
            status_b = fb["status"] if fb is not None else "ok"
            val_b = float(fb["value"]) if fb is not None else 0.0
            # Value delta captures dollar exposure shift when one branch blocks and the other waives
            exp_a = float(fa.get("exposure_usd", 0.0)) if (fa and status_a == "blocked") else 0.0
            exp_b = float(fb.get("exposure_usd", 0.0)) if (fb and status_b == "blocked") else 0.0
            delta = round(exp_a - exp_b, 2) if (exp_a != exp_b) else round(val_a - val_b, 2)
            disagrees = (status_a != status_b) or (abs(val_a - val_b) > 1e-6)
            rule_b = fb["rule_applied"] if fb is not None else "Policy permitted"

        rule_a = fa["rule_applied"] if fa is not None else "Policy permitted"

        # Choose stricter severity across A and B
        sev_a = fa["severity"] if fa is not None else "info"
        sev_b = fb["severity"] if fb is not None else "info"
        severity = sev_a if SEVERITY_RANK[sev_a] <= SEVERITY_RANK[sev_b] else sev_b

        reasoning = dict(base["reasoning"])
        reasoning["branch_a_rule"] = rule_a
        reasoning["branch_b_rule"] = rule_b

        diff_findings.append(
            {
                "id": fid,
                "category": base["category"],
                "label": base["label"],
                "branch_a_status": status_a,
                "branch_b_status": status_b,
                "branch_a_value": round(val_a, 2),
                "branch_b_value": round(val_b, 2),
                "delta": round(delta, 2),
                "severity": severity,
                "disagrees": disagrees,
                "reasoning": reasoning,
            }
        )

    diff_findings.sort(
        key=lambda item: (
            0 if item["disagrees"] else 1,
            SEVERITY_RANK.get(item["severity"], 9),
            item["id"],
        )
    )

    discrepancy_count = sum(1 for f in diff_findings if f["disagrees"])
    net_exposure_delta = round(exposure_a - exposure_b, 2) if branch_b is not None else 0.0
    pii_delta = (
        int(totals_a["pii_tokens_scrubbed"]) - int(totals_b["pii_tokens_scrubbed"])
        if totals_b is not None
        else 0
    )

    metric_specs = [
        ("contract_total_usd", "Contract Total (USD)", float(totals_a["contract_total_usd"]), float(totals_b["contract_total_usd"]) if totals_b else 0.0),
        ("invoiced_total_usd", "Invoiced Total (USD)", float(totals_a["invoiced_total_usd"]), float(totals_b["invoiced_total_usd"]) if totals_b else 0.0),
        ("variance_usd", "Invoice Variance (USD)", float(totals_a["variance_usd"]), float(totals_b["variance_usd"]) if totals_b else 0.0),
        ("tax_delta_usd", "Tax Delta (USD)", float(totals_a["tax_delta_usd"]), float(totals_b["tax_delta_usd"]) if totals_b else 0.0),
        ("blocked_exposure_usd", "Blocked Exposure (USD)", exposure_a, exposure_b),
        ("flagged_count", "Flagged Breaches", int(totals_a["flagged_count"]), int(totals_b["flagged_count"]) if totals_b else 0),
        ("auto_approved_count", "Auto-Approved Lines", int(totals_a["auto_approved_count"]), int(totals_b["auto_approved_count"]) if totals_b else 0),
        ("pii_tokens_scrubbed", "PII Tokens Scrubbed", int(totals_a["pii_tokens_scrubbed"]), int(totals_b["pii_tokens_scrubbed"]) if totals_b else 0),
        ("quarantined_injections", "Quarantined PDF Injections", int(totals_a["quarantined_injections"]), int(totals_b["quarantined_injections"]) if totals_b else 0),
    ]

    metrics: list[dict[str, Any]] = []
    for key, label, val_a, val_b in metric_specs:
        delta_val = round(val_a - val_b, 2) if totals_b is not None else 0.0
        if isinstance(val_a, int) and isinstance(val_b, int):
            delta_out: int | float = int(round(delta_val))
        else:
            delta_out = delta_val
        metrics.append(
            {
                "key": key,
                "label": label,
                "branch_a": val_a,
                "branch_b": val_b if totals_b is not None else None,
                "delta": delta_out,
                "status_a": _metric_status(key, float(val_a)),
                "status_b": _metric_status(key, float(val_b)) if totals_b is not None else "ok",
            }
        )

    return {
        "summary": {
            "discrepancy_count": discrepancy_count,
            "net_exposure_delta_usd": net_exposure_delta,
            "branch_a_flagged": int(totals_a["flagged_count"]),
            "branch_b_flagged": int(totals_b["flagged_count"]) if totals_b is not None else 0,
            "pii_delta": pii_delta,
            "verdict_a": _format_verdict(branch_a),
            "verdict_b": _format_verdict(branch_b),
        },
        "metrics": metrics,
        "findings": diff_findings,
        "review": (_review_items(branch_a, branch_b, diff_findings, net_exposure_delta)
                   if branch_b and "review_lines" in branch_a and "review_lines" in branch_b else None),
    }


def write_dossier_markdown(
    branch: dict[str, Any],
    branch_label: str,
    input_manifest: list[dict[str, Any]],
    quarantined_injections: list[dict[str, Any]],
    out_path: Path,
) -> None:
    """Write human-readable Markdown audit dossier with ZERO plaintext PII."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    totals = branch["totals"]
    exposure = _branch_blocked_exposure(branch)
    verdict = _format_verdict(branch)

    lines = [
        f"# Forkline Audit Dossier — Branch {branch_label} ({branch['policy_name']})",
        "",
        f"**Verdict**: {verdict}",
        f"**Blocked Exposure**: ${exposure:,.2f}",
        f"**Duration**: {branch['duration_ms']} ms",
        "",
        "## Deterministic Totals",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Contract Total (USD) | ${totals['contract_total_usd']:,.2f} |",
        f"| Invoiced Total (USD) | ${totals['invoiced_total_usd']:,.2f} |",
        f"| Net Variance (USD) | ${totals['variance_usd']:,.2f} |",
        f"| Tax Delta (USD) | ${totals['tax_delta_usd']:,.2f} |",
        f"| Flagged Findings | {totals['flagged_count']} |",
        f"| Auto-Approved Lines | {totals['auto_approved_count']} |",
        f"| PII Tokens Scrubbed | {totals['pii_tokens_scrubbed']} |",
        f"| Quarantined Injections | {totals['quarantined_injections']} |",
        "",
        "## Findings & Reasoning Receipts",
        "",
        "| ID | Category | Status | Severity | Value | Locator | Formula |",
        "| --- | --- | --- | --- | ---: | --- | --- |",
    ]
    for f in branch.get("findings", []):
        r = f["reasoning"]
        lines.append(
            f"| `{f['id']}` | {f['category']} | **{f['status']}** | {f['severity']} "
            f"| {f['value']:.2f} | {r['file_name']} ({r['locator']}) | `{r['formula']}` |"
        )

    lines.extend(["", "## Quarantined Hidden PDF Injections", ""])
    if quarantined_injections:
        lines.extend([
            "| ID | File | Page | Object | Technique | Bytes Stripped | Reached LLM |",
            "| --- | --- | ---: | --- | --- | ---: | ---: |",
        ])
        for inj in quarantined_injections:
            page_disp = (
                f"{inj['page']}/{inj['page_count']}"
                if inj.get("page_count")
                else str(inj["page"])
            )
            lines.append(
                f"| `{inj['id']}` | {inj['file_name']} | {page_disp} | `{inj['pdf_object_id']}` "
                f"| {inj['technique']} | {inj['bytes_stripped']} | {inj['reached_llm_bytes']} |"
            )
    else:
        lines.append("No hidden PDF prompt injections detected.")

    mask = branch.get("masking") or {}
    lines.extend(["", "## Masking scope", "",
                  f"Policy: {mask.get('policy', 'unknown')}. Additional output masks: {mask.get('extra_masks', 0)}.",
                  f"PDFs verified: {mask.get('pdf_verified', 0)}. Withheld: {mask.get('pdf_withheld', 0)}.",
                  "Shared text masks detected identifiers and contacts. Review for missed data.", ""])
    if branch.get("pii_map"):
        lines.extend([
            "| Token | Type | File | Locator | SHA-256 (prefix) |",
            "| --- | --- | --- | --- | --- |",
        ])
        for p in branch["pii_map"]:
            lines.append(
                f"| `{p['token']}` | {p['pii_type']} | {p['file_name']} "
                f"| {p['locator']} | `{p['sha256'][:16]}` |"
            )
    else:
        lines.append("No policy tokens recorded.")

    lines.extend(["", "## Input Manifest", ""])
    lines.extend(["| File | Kind | Bytes | SHA-256 |", "| --- | --- | ---: | --- |"])
    for item in input_manifest:
        lines.append(
            f"| {item['name']} | {item['kind']} | {item['bytes']} | `{item['sha256']}` |"
        )
    lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")


def write_ledger_csv(
    branch: dict[str, Any],
    out_path: Path,
) -> None:
    """Write formula-neutralized reconciliation ledger CSV."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "finding_id",
        "category",
        "label",
        "status",
        "severity",
        "computed_value",
        "exposure_usd",
        "rule_applied",
        "file_name",
        "locator",
        "formula",
        "input_sha256",
    ]
    with out_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(fieldnames)
        for f in branch.get("findings", []):
            r = f["reasoning"]
            row = [
                neutralize_csv_cell(f["id"]),
                neutralize_csv_cell(f["category"]),
                neutralize_csv_cell(f["label"]),
                neutralize_csv_cell(f["status"]),
                neutralize_csv_cell(f["severity"]),
                neutralize_csv_cell(float(r["computed_value"])),
                neutralize_csv_cell(float(f.get("exposure_usd", 0.0))),
                neutralize_csv_cell(f["rule_applied"]),
                neutralize_csv_cell(r["file_name"]),
                neutralize_csv_cell(r["locator"]),
                neutralize_csv_cell(r["formula"]),
                neutralize_csv_cell(r["input_sha256"]),
            ]
            writer.writerow(row)


def write_all_artifacts(
    out_dir: Path,
    branch_a: dict[str, Any],
    branch_b: dict[str, Any] | None,
    input_manifest: list[dict[str, Any]],
    quarantined_injections: list[dict[str, Any]],
    redacted_pdfs: list[dict[str, Any]],
    redacted_pdfs_b: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Emit all dossiers and formula-neutralized CSV ledgers and return artifacts manifest."""
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    dossier_a_path = artifacts_dir / "Forkline-Dossier-A.md"
    ledger_a_path = artifacts_dir / "Reconciliation-Ledger-A.csv"
    write_dossier_markdown(branch_a, "A", input_manifest, quarantined_injections, dossier_a_path)
    write_ledger_csv(branch_a, ledger_a_path)

    dossier_b_rel: str | None = None
    ledger_b_rel: str | None = None
    if branch_b is not None:
        dossier_b_path = artifacts_dir / "Forkline-Dossier-B.md"
        ledger_b_path = artifacts_dir / "Reconciliation-Ledger-B.csv"
        write_dossier_markdown(
            branch_b, "B", input_manifest, quarantined_injections, dossier_b_path
        )
        write_ledger_csv(branch_b, ledger_b_path)
        dossier_b_rel = "artifacts/Forkline-Dossier-B.md"
        ledger_b_rel = "artifacts/Reconciliation-Ledger-B.csv"

    return {
        "redacted_pdfs": redacted_pdfs,
        "redacted_pdfs_b": list(redacted_pdfs_b) if redacted_pdfs_b is not None else [],
        "dossier_a_md": "artifacts/Forkline-Dossier-A.md",
        "dossier_b_md": dossier_b_rel,
        "ledger_a_csv": "artifacts/Reconciliation-Ledger-A.csv",
        "ledger_b_csv": ledger_b_rel,
    }
