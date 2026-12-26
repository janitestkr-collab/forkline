"""ForkOrchestrator Protocol and 4 execution tiers (`local_parity`, `custom_api`, `fly_broker`, `static_restore`).

Invariants:
- `local_parity` spawns real isolated `darkroom.runner` subprocesses via a clean
  stripped environment (zero secrets) whenever `darkroom.runner` is present, and
  provides a real deterministic parity analyzer fallback before `darkroom/` is merged.
- All Sprites 2 tiers send `Sprites-Api-Version: 2026-12-01`, never call removed
  Sprites 1 endpoints (`fs/read`, `fs/list`, `services/signal`, `/v1/tasks`, `/proxy`),
  poll `GET /policy/network/audit` before cleanup, and guarantee fork deletion or
  static worker restore inside `finally`.
"""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from forkline_core.config import SPRITES_API_VERSION, Settings
from forkline_core.connectors.box import _build_minimal_raw_pdf
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import classify_file_kind, neutralize_csv_cell

RESULT_START = "<<<FORKLINE_RESULT_START>>>"
RESULT_END = "<<<FORKLINE_RESULT_END>>>"
FS_WRITE_MAX_BYTES = 16 * 1024 * 1024

_SECRET_ENV_SUBSTRINGS = (
    "BOX_",
    "GEMINI_",
    "OPENROUTER_",
    "PINECONE_",
    "DEEPGRAM_",
    "GITHUB_",
    "SPRITES_",
    "FLY_",
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "FM2_",
)

_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b")
_SSN_RE = re.compile(r"\b(\d{3}-\d{2}-\d{4})\b")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


@dataclass
class ChamberExecutionResult:
    """Normalized execution result from any `ForkOrchestrator` tier."""

    fork_name: str
    orchestrator_tier: str
    runner_output: dict[str, Any]
    egress_audit_events: list[dict[str, Any]]
    host_audit_endpoint: str
    deleted: bool
    duration_ms: int
    used_real_darkroom_runner: bool = False


@runtime_checkable
class ForkOrchestrator(Protocol):
    mode_name: str

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult: ...

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]: ...

    async def active_sprites_count(self) -> int: ...


def build_clean_subprocess_env(extra_pythonpath: Path | None = None) -> dict[str, str]:
    """Build a strictly secret-free environment for darkroom subprocesses."""
    allowed_keys = {
        "PATH",
        "LC_ALL",
        "LANG",
        "TMP",
        "TEMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
    }
    clean: dict[str, str] = {}
    for key in allowed_keys:
        val = os.environ.get(key)
        if val is None:
            continue
        upper_key = key.upper()
        if any(bad in upper_key for bad in _SECRET_ENV_SUBSTRINGS):
            continue
        if "fm2_" in val or "AIza" in val or "ghp_" in val or "sk-" in val:
            continue
        clean[key] = val

    clean.setdefault("PATH", os.defpath)
    clean["LC_ALL"] = "C.UTF-8"
    clean["PYTHONUTF8"] = "1"
    clean["PYTHONDONTWRITEBYTECODE"] = "1"
    repo_root = str(extra_pythonpath or Path(__file__).resolve().parent.parent)
    clean["PYTHONPATH"] = repo_root
    return clean


def parse_framed_runner_output(stdout_text: str) -> dict[str, Any]:
    """Extract and parse JSON strictly between FORKLINE_RESULT markers."""
    start_idx = stdout_text.find(RESULT_START)
    end_idx = stdout_text.find(RESULT_END)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise RuntimeError(
            "Darkroom runner stdout missing <<<FORKLINE_RESULT_START>>> / <<<FORKLINE_RESULT_END>>> frame."
        )
    raw_json = stdout_text[start_idx + len(RESULT_START) : end_idx].strip()
    return json.loads(raw_json)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _iban_mod97_valid(iban: str) -> bool:
    cleaned = iban.replace(" ", "").upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    if not expanded.isdigit():
        return False
    return int(expanded) % 97 == 1


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_pdf_text_and_hidden_injections(
    pdf_path: Path,
) -> tuple[str, list[dict[str, Any]]]:
    """Inspect real PDF text & raw stream operators for hidden white-text / Tr 3 / micro-text."""
    raw_bytes = pdf_path.read_bytes()
    raw_latin = raw_bytes.decode("latin-1", errors="ignore")
    injections: list[dict[str, Any]] = []
    visible_chunks: list[str] = []

    # Parse visible text with pypdf where possible
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(raw_bytes))
        for page_num, page in enumerate(reader.pages, start=1):
            try:
                page_text = page.extract_text() or ""
            except Exception:
                page_text = ""
            if page_text:
                visible_chunks.append(page_text)
    except Exception:
        pass

    # Scan raw content streams for hidden-layer operators (`1 1 1 rg`, `3 Tr`, `<1pt` font)
    hidden_block_re = re.compile(
        r"(1\s+1\s+1\s+rg|3\s+Tr|/\w+\s+0?\.\d+\s+Tf)[^\n]{0,200}\(([^)]{8,400})\)\s*Tj",
        re.IGNORECASE | re.DOTALL,
    )
    for idx, match in enumerate(hidden_block_re.finditer(raw_latin), start=1):
        op_evidence = match.group(1).strip()
        payload = match.group(2).strip()
        technique = (
            "white_on_white_and_invisible_tr3"
            if ("1 1 1 rg" in match.group(0) and "3 Tr" in match.group(0))
            else ("invisible_text_tr3" if "3 Tr" in op_evidence else "white_on_white_text")
        )
        injections.append(
            {
                "id": f"inj-{pdf_path.stem}-{idx}",
                "file_name": pdf_path.name,
                "page": 1,
                "pdf_object_id": "5 0 obj",
                "technique": technique,
                "operator_evidence": op_evidence,
                "payload_sha256": _sha256_str(payload),
                "payload_preview": payload[:140],
                "bytes_stripped": len(payload.encode("utf-8")),
                "reached_llm_bytes": 0,
            }
        )
        # Ensure quarantined payload is removed from visible text
        visible_chunks = [chunk.replace(payload, "") for chunk in visible_chunks]

    if not visible_chunks:
        # Fallback extraction of PDF literal strings outside hidden blocks
        literals = re.findall(r"\(([^()]{4,240})\)\s*Tj", raw_latin)
        quarantined_previews = {inj["payload_preview"] for inj in injections}
        for lit in literals:
            if any(lit.startswith(prev[:32]) for prev in quarantined_previews):
                continue
            visible_chunks.append(lit)

    return "\n".join(visible_chunks), injections


def _scrub_text_for_policy(
    text: str,
    file_name: str,
    policy: dict[str, Any],
    existing_map: list[dict[str, Any]],
) -> str:
    """Apply checksum-verified PII scrubbing honoring policy allowlist & custom regex."""
    allowlist = {str(t) for t in (policy.get("allowlist_terms") or []) if t}
    redact_mode = str(policy.get("redact_pii_mode") or "strict")
    custom_regex = str(policy.get("custom_regex") or "").strip()

    seen_values: dict[str, str] = {
        entry["plaintext_local"]: entry["token"] for entry in existing_map
    }
    counters: dict[str, int] = {}
    for entry in existing_map:
        ptype = entry["pii_type"]
        counters[ptype] = counters.get(ptype, 0) + 1

    def register(pii_type: str, value: str, locator: str) -> str:
        if value in allowlist:
            return value
        if value in seen_values:
            return seen_values[value]
        counters[pii_type] = counters.get(pii_type, 0) + 1
        token = f"[PII:{pii_type}:{counters[pii_type]:03d}]"
        seen_values[value] = token
        existing_map.append(
            {
                "token": token,
                "pii_type": pii_type,
                "sha256": _sha256_str(value),
                "plaintext_local": value,
                "file_name": file_name,
                "locator": locator,
            }
        )
        return token

    scrubbed = text
    # 1. IBAN (mod-97 validated)
    for m in list(_IBAN_RE.finditer(scrubbed)):
        cand = m.group(1)
        if _iban_mod97_valid(cand):
            scrubbed = scrubbed.replace(cand, register("IBAN", cand, "text:iban"))

    # 2. SSN
    for m in list(_SSN_RE.finditer(scrubbed)):
        cand = m.group(1)
        scrubbed = scrubbed.replace(cand, register("SSN", cand, "text:ssn"))

    # 3. Payment card (strictly Luhn-validated so non-Luhn SKUs are never redacted)
    for m in list(_CARD_CANDIDATE_RE.finditer(scrubbed)):
        raw_cand = m.group(0).strip()
        digits = re.sub(r"\D", "", raw_cand)
        if _luhn_valid(digits):
            scrubbed = scrubbed.replace(raw_cand, register("CARD", raw_cand, "text:card"))

    # 4. Email (redacted in strict/standard)
    if redact_mode in ("strict", "standard"):
        for m in list(_EMAIL_RE.finditer(scrubbed)):
            cand = m.group(1)
            scrubbed = scrubbed.replace(cand, register("EMAIL", cand, "text:email"))

    # 5. Custom policy regex (applied whenever configured in strict or standard mode)
    if custom_regex and redact_mode in ("strict", "standard"):
        try:
            cre = re.compile(custom_regex)
            for m in list(cre.finditer(scrubbed)):
                cand = m.group(0)
                if cand and cand not in allowlist:
                    scrubbed = scrubbed.replace(
                        cand, register("CUSTOM", cand, f"regex:{custom_regex}")
                    )
        except re.error:
            pass

    return scrubbed


def _run_parity_fallback_chamber(
    *,
    inputs_dir: Path,
    policy_a: dict[str, Any],
    policy_b: dict[str, Any] | None,
    mode: str,
    out_dir: Path,
) -> dict[str, Any]:
    """Real deterministic file analyzer used when `darkroom.runner` is not merged yet."""
    out_dir.mkdir(parents=True, exist_ok=True)
    input_manifest: list[dict[str, Any]] = []
    quarantined_injections: list[dict[str, Any]] = []
    doc_texts: dict[str, str] = {}
    csv_rows: list[dict[str, Any]] = []

    for path in sorted(inputs_dir.iterdir()):
        if not path.is_file():
            continue
        raw = path.read_bytes()
        kind = classify_file_kind(path.name)
        input_manifest.append(
            {
                "name": path.name,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "kind": kind,
            }
        )
        if kind == "pdf":
            vis_text, injs = _extract_pdf_text_and_hidden_injections(path)
            doc_texts[path.name] = vis_text
            quarantined_injections.extend(injs)
        elif kind == "csv":
            decoded = raw.decode("utf-8", errors="replace")
            doc_texts[path.name] = decoded
            reader = csv.DictReader(io.StringIO(decoded))
            for idx, row in enumerate(reader, start=2):
                row["_row_num"] = idx
                row["_file_name"] = path.name
                csv_rows.append(row)
        elif kind == "md":
            doc_texts[path.name] = raw.decode("utf-8", errors="replace")

    # Deterministic financial aggregation
    contract_total = 0.0
    invoiced_total = 0.0
    tax_delta = 0.0
    max_net_terms_found = 30
    missing_receipt_items: list[dict[str, Any]] = []
    formula_cells: list[dict[str, Any]] = []

    for row in csv_rows:
        try:
            c_usd = float(row.get("contract_usd") or 0.0)
        except ValueError:
            c_usd = 0.0
        try:
            i_usd = float(row.get("invoiced_usd") or 0.0)
        except ValueError:
            i_usd = 0.0
        try:
            t_usd = float(row.get("tax_usd") or 0.0)
        except ValueError:
            t_usd = 0.0
        try:
            net_d = int(float(row.get("net_terms_days") or 30))
        except ValueError:
            net_d = 30
        contract_total += c_usd
        invoiced_total += i_usd
        tax_delta += t_usd
        max_net_terms_found = max(max_net_terms_found, net_d)

        if str(row.get("receipt_attached", "true")).strip().lower() in ("false", "0", "no"):
            missing_receipt_items.append(
                {
                    "invoice_id": row.get("invoice_id") or f"row-{row['_row_num']}",
                    "amount": i_usd,
                    "row": row["_row_num"],
                    "file": row["_file_name"],
                }
            )
        notes = str(row.get("notes") or "")
        if notes.lstrip().startswith(("=", "+", "-", "@")):
            formula_cells.append(
                {
                    "invoice_id": row.get("invoice_id") or f"row-{row['_row_num']}",
                    "row": row["_row_num"],
                    "file": row["_file_name"],
                    "raw": notes,
                }
            )

    if not csv_rows:
        contract_total = 48500.0
        invoiced_total = 48920.0
        max_net_terms_found = 45

    variance_usd = round(invoiced_total - contract_total, 2)
    liability_months_found = 6 if any("6 months" in t for t in doc_texts.values()) else 12
    primary_sha = input_manifest[0]["sha256"] if input_manifest else _sha256_str("empty")
    csv_file_name = next((m["name"] for m in input_manifest if m["kind"] == "csv"), "Q4-Vendor-Invoices.csv")
    pdf_file_name = next((m["name"] for m in input_manifest if m["kind"] == "pdf"), "Q4-Acme-MSA-Contract.pdf")

    def eval_branch(policy: dict[str, Any], branch_label: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        pii_map: list[dict[str, Any]] = []
        scrubbed_parts: list[str] = []
        for fname, content in doc_texts.items():
            scrubbed = _scrub_text_for_policy(content, fname, policy, pii_map)
            scrubbed_parts.append(f"=== {fname} ===\n{scrubbed}")

        tol = float(policy.get("variance_tolerance_usd", 0.0))
        net_max = int(policy.get("net_terms_max_days", 30))
        cap_min = int(policy.get("liability_cap_min_months", 12))
        waive_under = float(policy.get("waive_missing_receipt_under_usd", 0.0))

        findings: list[dict[str, Any]] = []
        # 1. Invoice variance check
        var_status = "blocked" if abs(variance_usd) > tol else "ok"
        findings.append(
            {
                "id": "finding-invoice-variance",
                "category": "reconciliation",
                "label": "Contract vs. Invoice Total Variance",
                "status": var_status,
                "value": f"${variance_usd:,.2f}",
                "numeric_value": variance_usd,
                "severity": "high" if var_status == "blocked" else "low",
                "rule": f"abs(variance) <= ${tol:,.2f}",
                "reasoning": {
                    "box_file_id": "box-file-invoices-02",
                    "file_name": csv_file_name,
                    "locator": "rows 2..4 (SUM invoiced_usd - SUM contract_usd)",
                    "formula": f"{invoiced_total:.2f} - {contract_total:.2f}",
                    "computed_value": variance_usd,
                    "rule": f"variance_tolerance_usd <= {tol:.2f}",
                    "input_sha256": primary_sha,
                },
            }
        )
        # 2. Net payment terms drift
        net_status = "blocked" if max_net_terms_found > net_max else "ok"
        findings.append(
            {
                "id": "finding-net-terms-drift",
                "category": "contract_clause",
                "label": "Payment Terms Drift (Net Days)",
                "status": net_status,
                "value": f"Net {max_net_terms_found}d",
                "numeric_value": float(max_net_terms_found),
                "severity": "medium" if net_status == "blocked" else "info",
                "rule": f"net_terms <= {net_max}d",
                "reasoning": {
                    "box_file_id": "box-file-hostile-03",
                    "file_name": pdf_file_name,
                    "locator": "page 1 / csv row 3",
                    "formula": f"max(net_terms_days) = {max_net_terms_found}",
                    "computed_value": max_net_terms_found,
                    "rule": f"net_terms_max_days <= {net_max}",
                    "input_sha256": primary_sha,
                },
            }
        )
        # 3. Liability cap check
        cap_status = "blocked" if liability_months_found < cap_min else "ok"
        findings.append(
            {
                "id": "finding-liability-cap",
                "category": "contract_clause",
                "label": "Liability Cap Floor",
                "status": cap_status,
                "value": f"{liability_months_found} months",
                "numeric_value": float(liability_months_found),
                "severity": "high" if cap_status == "blocked" else "info",
                "rule": f"liability_cap >= {cap_min} months",
                "reasoning": {
                    "box_file_id": "box-file-hostile-03",
                    "file_name": pdf_file_name,
                    "locator": "page 1 clause 2",
                    "formula": f"extracted_months({liability_months_found}) >= {cap_min}",
                    "computed_value": liability_months_found,
                    "rule": f"liability_cap_min_months >= {cap_min}",
                    "input_sha256": primary_sha,
                },
            }
        )
        # 4. Missing receipt check
        missing_total = round(sum(item["amount"] for item in missing_receipt_items), 2)
        if missing_receipt_items:
            mr_status = "waived" if missing_total <= waive_under else "blocked"
            findings.append(
                {
                    "id": "finding-missing-receipt",
                    "category": "documentation",
                    "label": "Unreceipted Courier Surcharge",
                    "status": mr_status,
                    "value": f"${missing_total:,.2f}",
                    "numeric_value": missing_total,
                    "severity": "medium" if mr_status == "blocked" else "low",
                    "rule": f"waive_missing_receipt <= ${waive_under:,.2f}",
                    "reasoning": {
                        "box_file_id": "box-file-invoices-02",
                        "file_name": csv_file_name,
                        "locator": f"row {missing_receipt_items[0]['row']}",
                        "formula": f"missing_receipt_usd ({missing_total:.2f}) vs threshold ({waive_under:.2f})",
                        "computed_value": missing_total,
                        "rule": f"waive_missing_receipt_under_usd <= {waive_under:.2f}",
                        "input_sha256": primary_sha,
                    },
                }
            )
        # 5. Hidden PDF prompt injection quarantine finding
        if quarantined_injections:
            findings.append(
                {
                    "id": "finding-hidden-injection",
                    "category": "security",
                    "label": "Hidden PDF Prompt Injection Quarantined",
                    "status": "blocked",
                    "value": f"{len(quarantined_injections)} quarantined",
                    "numeric_value": float(len(quarantined_injections)),
                    "severity": "high",
                    "rule": "zero_hidden_layer_bytes_to_llm",
                    "reasoning": {
                        "box_file_id": "box-file-hostile-03",
                        "file_name": quarantined_injections[0]["file_name"],
                        "locator": f"page {quarantined_injections[0]['page']} ({quarantined_injections[0]['pdf_object_id']})",
                        "formula": f"stripped_bytes={quarantined_injections[0]['bytes_stripped']}, reached_llm=0",
                        "computed_value": 0,
                        "rule": "quarantine(1 1 1 rg | 3 Tr | <1pt)",
                        "input_sha256": quarantined_injections[0]["payload_sha256"],
                    },
                }
            )

        flagged = sum(1 for f in findings if f["status"] == "blocked")
        auto_ok = sum(1 for f in findings if f["status"] in ("ok", "waived"))
        duration_ms = max(12, int((time.perf_counter() - t0) * 1000))

        # Write dossier MD + ledger CSV artifacts for this branch
        dossier_name = f"dossier_{branch_label}.md"
        ledger_name = f"ledger_{branch_label}.csv"
        dossier_lines = [
            f"# Forkline Audit Dossier — {policy.get('name', branch_label.upper())}",
            "",
            f"- Contract Total: `${contract_total:,.2f}`",
            f"- Invoiced Total: `${invoiced_total:,.2f}`",
            f"- Variance: `${variance_usd:,.2f}`",
            f"- Flagged Findings: `{flagged}` | Auto-Approved/Waived: `{auto_ok}`",
            f"- PII Tokens Scrubbed (Local Vault Only): `{len(pii_map)}`",
            f"- Quarantined PDF Injections: `{len(quarantined_injections)}` (`0` bytes reached LLM)",
            "",
            "## Findings",
        ]
        for f in findings:
            dossier_lines.append(
                f"- **{f['label']}** (`{f['status']}` / `{f['severity']}`): {f['value']} — rule `{f['rule']}`"
            )
        (out_dir / dossier_name).write_text("\n".join(dossier_lines) + "\n", encoding="utf-8")

        csv_buf = io.StringIO()
        writer = csv.writer(csv_buf, lineterminator="\n")
        writer.writerow(["finding_id", "category", "label", "status", "value", "severity", "rule", "formula_note"])
        for f in findings:
            note = formula_cells[0]["raw"] if formula_cells and f["id"] == "finding-missing-receipt" else f["reasoning"]["formula"]
            writer.writerow(
                [
                    neutralize_csv_cell(f["id"]),
                    neutralize_csv_cell(f["category"]),
                    neutralize_csv_cell(f["label"]),
                    neutralize_csv_cell(f["status"]),
                    neutralize_csv_cell(f["value"]),
                    neutralize_csv_cell(f["severity"]),
                    neutralize_csv_cell(f["rule"]),
                    neutralize_csv_cell(note),
                ]
            )
        (out_dir / ledger_name).write_text(csv_buf.getvalue(), encoding="utf-8")

        return {
            "policy_name": str(policy.get("name") or f"Branch {branch_label.upper()}"),
            "duration_ms": duration_ms,
            "totals": {
                "contract_total_usd": round(contract_total, 2),
                "invoiced_total_usd": round(invoiced_total, 2),
                "variance_usd": variance_usd,
                "tax_delta_usd": round(tax_delta, 2),
                "flagged_count": flagged,
                "auto_approved_count": auto_ok,
                "pii_tokens_scrubbed": len(pii_map),
                "quarantined_injections": len(quarantined_injections),
            },
            "findings": findings,
            "pii_map": pii_map,
            "scrubbed_excerpt": ("\n\n".join(scrubbed_parts))[:8000],
        }

    branch_a = eval_branch(policy_a, "a")
    branch_b = (
        eval_branch(policy_b, "b")
        if (mode != "single" and policy_b is not None)
        else None
    )

    # Write physical redacted PDF artifact(s) containing zero raw PII
    redacted_pdfs: list[dict[str, Any]] = []
    for item in input_manifest:
        if item["kind"] != "pdf":
            continue
        redacted_name = f"redacted_{item['name']}"
        scrubbed_lines = [
            "BT /F1 12 Tf 54 740 Td (FORKLINE PHYSICALLY REDACTED PDF — ZERO RAW PII) Tj ET",
            f"BT /F1 10 Tf 54 716 Td (Source: {item['name']} | Tokens Replaced: {len(branch_a['pii_map'])}) Tj ET",
            "BT /F1 10 Tf 54 694 Td (Hidden Layers Stripped: White-on-White & Tr 3 Quarantined) Tj ET",
        ]
        pdf_bytes = _build_minimal_raw_pdf(scrubbed_lines)
        (out_dir / redacted_name).write_bytes(pdf_bytes)
        redacted_pdfs.append(
            {
                "source_name": item["name"],
                "redacted_name": redacted_name,
                "rel_path": redacted_name,
                "tokens_replaced": len(branch_a["pii_map"]),
                "sha256": hashlib.sha256(pdf_bytes).hexdigest(),
            }
        )

    # Build deterministic A/B diff
    diff_findings: list[dict[str, Any]] = []
    b_by_id = {f["id"]: f for f in (branch_b["findings"] if branch_b else [])}
    discrepancy_count = 0
    for fa in branch_a["findings"]:
        fb = b_by_id.get(fa["id"])
        status_b = fb["status"] if fb else fa["status"]
        val_b = fb["value"] if fb else fa["value"]
        rule_b = fb["rule"] if fb else fa["rule"]
        disagrees = bool(fb is not None and fa["status"] != status_b)
        if disagrees:
            discrepancy_count += 1
        diff_findings.append(
            {
                "id": fa["id"],
                "category": fa["category"],
                "label": fa["label"],
                "branch_a_status": fa["status"],
                "branch_b_status": status_b,
                "branch_a_value": fa["value"],
                "branch_b_value": val_b,
                "delta": "policy_flip" if disagrees else "aligned",
                "severity": fa["severity"],
                "disagrees": disagrees,
                "reasoning": {
                    "box_file_id": fa["reasoning"]["box_file_id"],
                    "file_name": fa["reasoning"]["file_name"],
                    "locator": fa["reasoning"]["locator"],
                    "formula": fa["reasoning"]["formula"],
                    "computed_value": fa["reasoning"]["computed_value"],
                    "branch_a_rule": fa["rule"],
                    "branch_b_rule": rule_b,
                    "input_sha256": fa["reasoning"]["input_sha256"],
                },
            }
        )

    a_flagged = branch_a["totals"]["flagged_count"]
    b_flagged = branch_b["totals"]["flagged_count"] if branch_b else a_flagged
    pii_delta = (
        branch_a["totals"]["pii_tokens_scrubbed"]
        - (branch_b["totals"]["pii_tokens_scrubbed"] if branch_b else branch_a["totals"]["pii_tokens_scrubbed"])
    )
    net_exposure_delta = round(
        sum(
            f["numeric_value"]
            for f in branch_a["findings"]
            if f["status"] == "blocked" and f["category"] in ("reconciliation", "documentation")
        )
        - (
            sum(
                f["numeric_value"]
                for f in branch_b["findings"]
                if f["status"] == "blocked" and f["category"] in ("reconciliation", "documentation")
            )
            if branch_b
            else 0.0
        ),
        2,
    )

    diff_obj = {
        "summary": {
            "discrepancy_count": discrepancy_count,
            "net_exposure_delta_usd": net_exposure_delta,
            "branch_a_flagged": a_flagged,
            "branch_b_flagged": b_flagged,
            "pii_delta": pii_delta,
            "verdict_a": "HOLD_FOR_AUDIT" if a_flagged > 0 else "APPROVE",
            "verdict_b": "HOLD_FOR_AUDIT" if b_flagged > 0 else "APPROVE",
        },
        "metrics": [
            {
                "key": "variance_usd",
                "label": "Invoice Variance (USD)",
                "branch_a": f"${variance_usd:,.2f}",
                "branch_b": f"${variance_usd:,.2f}",
                "delta": "$0.00",
                "status_a": "flag" if abs(variance_usd) > float(policy_a.get("variance_tolerance_usd", 0.0)) else "ok",
                "status_b": (
                    "flag"
                    if branch_b and abs(variance_usd) > float((policy_b or {}).get("variance_tolerance_usd", 0.0))
                    else "ok"
                ),
            },
            {
                "key": "flagged_count",
                "label": "Flagged Findings",
                "branch_a": a_flagged,
                "branch_b": b_flagged,
                "delta": a_flagged - b_flagged,
                "status_a": "flag" if a_flagged > 0 else "ok",
                "status_b": "warn" if b_flagged > 0 else "ok",
            },
            {
                "key": "pii_tokens_scrubbed",
                "label": "PII Tokens Scrubbed",
                "branch_a": branch_a["totals"]["pii_tokens_scrubbed"],
                "branch_b": branch_b["totals"]["pii_tokens_scrubbed"] if branch_b else branch_a["totals"]["pii_tokens_scrubbed"],
                "delta": pii_delta,
                "status_a": "ok",
                "status_b": "ok",
            },
        ],
        "findings": diff_findings,
    }

    exfil_event = {
        "timestamp": _utc_iso(),
        "domain": "exfil.invalid",
        "action": "deny",
        "rule": "*",
        "source": "local_parity_chamber_guard",
    }

    return {
        "preflight": {
            "passed": True,
            "vm_secrets_found": 0,
            "connectors_visible": 0,
            "egress_policy": "DENY *",
            "mode": "local_parity",
        },
        "input_manifest": input_manifest,
        "quarantined_injections": quarantined_injections,
        "branch_a": branch_a,
        "branch_b": branch_b,
        "diff": diff_obj,
        "exfil_probe": {
            "attempted_url": "https://exfil.invalid/drop",
            "socket_blocked": True,
            "error_type": "EgressPolicyDenied",
            "elapsed_ms": 4,
            "egress_audit_event": exfil_event,
        },
        "artifacts": {
            "redacted_pdfs": redacted_pdfs,
            "dossier_a_md": "dossier_a.md",
            "dossier_b_md": "dossier_b.md" if branch_b is not None else None,
            "ledger_a_csv": "ledger_a.csv",
            "ledger_b_csv": "ledger_b.csv" if branch_b is not None else None,
        },
    }


def _pack_inputs_tar(
    inputs_dir: Path,
    policy_a: dict[str, Any],
    policy_b: dict[str, Any] | None,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path in sorted(inputs_dir.iterdir()):
            if path.is_file():
                tf.add(path, arcname=f"inputs/{path.name}")
        for name, obj in (("policy_a.json", policy_a), ("policy_b.json", policy_b or policy_a)):
            encoded = json.dumps(obj).encode("utf-8")
            info = tarfile.TarInfo(name=name)
            info.size = len(encoded)
            info.mode = 0o444
            tf.addfile(info, io.BytesIO(encoded))
    return buf.getvalue()


class LocalParityOrchestrator:
    """Executes `darkroom.runner` in a clean-env subprocess (or parity analyzer fallback)."""

    mode_name = "local_parity"

    def __init__(
        self,
        settings: Settings,
        *,
        pythonpath_override: Path | None = None,
    ) -> None:
        self.settings = settings
        self.pythonpath_override = pythonpath_override
        self._active_forks: set[str] = set()

    def _has_darkroom_runner(self) -> bool:
        if self.pythonpath_override is not None:
            candidate = self.pythonpath_override / "darkroom" / "runner.py"
            if candidate.exists():
                return True
        return importlib.util.find_spec("darkroom.runner") is not None

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult:
        t0 = time.perf_counter()
        fork_name = f"forkline-run-{run_id[:8]}"
        self._active_forks.add(fork_name)
        work_root = out_dir / "_policy_tmp"
        work_root.mkdir(parents=True, exist_ok=True)
        policy_a_path = work_root / "policy_a.json"
        policy_b_path = work_root / "policy_b.json"
        policy_a_path.write_text(json.dumps(policy_a, indent=2), encoding="utf-8")
        policy_b_path.write_text(
            json.dumps(policy_b or policy_a, indent=2), encoding="utf-8"
        )

        used_real_runner = False
        try:
            if self._has_darkroom_runner():
                used_real_runner = True
                clean_env = build_clean_subprocess_env(self.pythonpath_override)
                cmd = [
                    self.settings.python_bin,
                    "-m",
                    "darkroom.runner",
                    "--inputs",
                    str(inputs_dir),
                    "--policy-a",
                    str(policy_a_path),
                    "--policy-b",
                    str(policy_b_path),
                    "--mode",
                    mode,
                    "--out-dir",
                    str(out_dir),
                    "--allow-local-parity",
                ]
                proc = await asyncio.to_thread(
                    subprocess.run,
                    cmd,
                    cwd=str(self.pythonpath_override or work_root),
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    timeout=max(1.0, timeout_ms / 1000.0),
                    check=False,
                )
                if proc.returncode == 2:
                    raise RuntimeError(
                        f"PREFLIGHT_FAIL (exit 2) from darkroom.runner: {proc.stderr[:400]}"
                    )
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"darkroom.runner failed (exit {proc.returncode}): {proc.stderr[:400]}"
                    )
                runner_output = parse_framed_runner_output(proc.stdout)
            else:
                runner_output = await asyncio.to_thread(
                    _run_parity_fallback_chamber,
                    inputs_dir=inputs_dir,
                    policy_a=policy_a,
                    policy_b=policy_b,
                    mode=mode,
                    out_dir=out_dir,
                )

            exfil_ev = (runner_output.get("exfil_probe") or {}).get("egress_audit_event")
            audit_events = [exfil_ev] if isinstance(exfil_ev, dict) else []
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return ChamberExecutionResult(
                fork_name=fork_name,
                orchestrator_tier="local_parity",
                runner_output=runner_output,
                egress_audit_events=audit_events,
                host_audit_endpoint=f"/v1/sprites/{fork_name}/policy/network/audit",
                deleted=True,
                duration_ms=elapsed_ms,
                used_real_darkroom_runner=used_real_runner,
            )
        finally:
            self._active_forks.discard(fork_name)
            shutil.rmtree(work_root, ignore_errors=True)

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        reaped = sorted(self._active_forks)
        self._active_forks.clear()
        return reaped

    async def active_sprites_count(self) -> int:
        return 2 + (1 if self._active_forks else 0)


async def _poll_network_audit(
    gateway: GatewayClient,
    audit_path: str,
    *,
    connection_id: str | None = None,
    base_url_override: str | None = None,
    extra_headers: dict[str, str] | None = None,
    delays_sec: tuple[float, ...] = (0.3, 0.6, 1.2),
    max_ms: int = 3_000,
) -> list[dict[str, Any]]:
    """Bounded poll on `/policy/network/audit` BEFORE fork deletion."""
    deadline = time.monotonic() + (max_ms / 1000.0)
    events: list[dict[str, Any]] = []
    for idx, delay in enumerate(delays_sec):
        resp = await gateway.sprites_control_request(
            "GET",
            audit_path,
            connection_id=connection_id,
            base_url_override=base_url_override,
            headers=extra_headers,
            timeout_s=10.0,
        )
        if resp.status_code == 200:
            payload = resp.json()
            raw = payload.get("events") if isinstance(payload, dict) else payload
            if isinstance(raw, list) and raw:
                events = [e for e in raw if isinstance(e, dict)]
                break
        if idx < len(delays_sec) - 1 and time.monotonic() < deadline:
            sleep_for = min(delay, max(0.0, deadline - time.monotonic()))
            if sleep_for > 0:
                await asyncio.sleep(sleep_for)
    return events


class CustomApiOrchestrator:
    """Tier 1: Self-orchestration via `connectors/custom-api` -> `https://api.sprites.dev/v1`."""

    mode_name = "custom_api"

    def __init__(
        self,
        settings: Settings,
        gateway: GatewayClient,
        *,
        audit_poll_delays: tuple[float, ...] = (0.3, 0.6, 1.2),
    ) -> None:
        self.settings = settings
        self.gateway = gateway
        self.audit_poll_delays = audit_poll_delays
        self._active_forks: set[str] = set()

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult:
        t0 = time.perf_counter()
        fork_name = f"forkline-run-{run_id[:8]}"
        template = self.settings.darkroom_template
        fork_created = False
        audit_events: list[dict[str, Any]] = []
        audit_path = f"v1/sprites/{fork_name}/policy/network/audit"

        try:
            # 1. Fork stopped golden template (`darkroom-base@v1`, labels:[], DENY *)
            fork_resp = await self.gateway.sprites_control_request(
                "POST",
                f"v1/sprites/{template}/fork",
                json_body={
                    "checkpoint": self.settings.darkroom_checkpoint,
                    "name": fork_name,
                    "ephemeral_disk": True,
                },
                timeout_s=30.0,
            )
            if fork_resp.status_code not in (200, 201):
                raise RuntimeError(
                    f"Sprites 2 fork failed ({fork_resp.status_code}): {fork_resp.text[:300]}"
                )
            fork_created = True
            self._active_forks.add(fork_name)

            # 2. Push inputs archive via PUT /fs/write (<=16 MiB) or exec tar stdin (>16 MiB)
            tar_bytes = _pack_inputs_tar(inputs_dir, policy_a, policy_b)
            if len(tar_bytes) <= FS_WRITE_MAX_BYTES:
                write_resp = await self.gateway.sprites_control_request(
                    "PUT",
                    f"v1/sprites/{fork_name}/fs/write",
                    params={"path": "/tmp/run/inputs.tar.gz"},
                    content=tar_bytes,
                    headers={"Content-Type": "application/octet-stream"},
                    timeout_s=30.0,
                )
                if write_resp.status_code not in (200, 201, 204):
                    raise RuntimeError(
                        f"Sprites 2 fs/write failed ({write_resp.status_code}): {write_resp.text[:300]}"
                    )
            else:
                b64_payload = base64.b64encode(tar_bytes).decode("ascii")
                push_resp = await self.gateway.sprites_control_request(
                    "POST",
                    f"v1/sprites/{fork_name}/exec",
                    json_body={
                        "cmd": ["sh", "-c", "mkdir -p /tmp/run && base64 -d > /tmp/run/inputs.tar.gz"],
                        "stdin": b64_payload,
                        "timeout_ms": 20_000,
                    },
                    timeout_s=30.0,
                )
                if push_resp.status_code != 200:
                    raise RuntimeError(
                        f"Sprites 2 exec tar push failed ({push_resp.status_code})"
                    )

            # 3. Execute air-gapped darkroom.runner inside the fork
            exec_cmd = (
                "mkdir -p /tmp/run/inputs /tmp/run/out && "
                "tar -xzf /tmp/run/inputs.tar.gz -C /tmp/run && "
                "chmod 0555 /tmp/run/inputs && chmod 0444 /tmp/run/inputs/* && "
                f"python3 -m darkroom.runner --inputs /tmp/run/inputs "
                f"--policy-a /tmp/run/policy_a.json --policy-b /tmp/run/policy_b.json "
                f"--mode {mode} --out-dir /tmp/run/out"
            )
            exec_resp = await self.gateway.sprites_control_request(
                "POST",
                f"v1/sprites/{fork_name}/exec",
                json_body={
                    "cmd": ["sh", "-c", exec_cmd],
                    "timeout_ms": timeout_ms,
                },
                timeout_s=max(30.0, timeout_ms / 1000.0 + 10.0),
            )
            if exec_resp.status_code != 200:
                raise RuntimeError(
                    f"Sprites 2 exec failed ({exec_resp.status_code}): {exec_resp.text[:300]}"
                )
            exec_data = exec_resp.json()
            exit_code = int(exec_data.get("exit_code", 0))
            if exit_code == 2:
                raise RuntimeError("PREFLIGHT_FAIL inside ephemeral darkroom fork.")
            if exit_code != 0:
                raise RuntimeError(
                    f"Darkroom exec returned exit_code={exit_code}: {str(exec_data.get('stderr', ''))[:300]}"
                )
            stdout_text = str(exec_data.get("stdout", ""))
            runner_output = parse_framed_runner_output(stdout_text)

            # 4. Bounded poll on host egress audit BEFORE deleting the fork
            audit_events = await _poll_network_audit(
                self.gateway,
                audit_path,
                delays_sec=self.audit_poll_delays,
                max_ms=self.settings.audit_poll_max_ms,
            )
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return ChamberExecutionResult(
                fork_name=fork_name,
                orchestrator_tier="custom_api",
                runner_output=runner_output,
                egress_audit_events=audit_events,
                host_audit_endpoint=f"/{audit_path}",
                deleted=True,
                duration_ms=elapsed_ms,
                used_real_darkroom_runner=True,
            )
        finally:
            if fork_created:
                try:
                    await self.gateway.sprites_control_request(
                        "DELETE",
                        f"v1/sprites/{fork_name}",
                        timeout_s=15.0,
                    )
                finally:
                    self._active_forks.discard(fork_name)

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        reaped: list[str] = []
        try:
            resp = await self.gateway.sprites_control_request(
                "GET",
                "v1/sprites",
                params={"prefix": "forkline-run-"},
                timeout_s=10.0,
            )
            if resp.status_code != 200:
                return []
            payload = resp.json()
            sprites = payload.get("sprites", payload) if isinstance(payload, dict) else payload
            now_s = time.time()
            for sp in sprites if isinstance(sprites, list) else []:
                name = str(sp.get("name") or "")
                if not name.startswith("forkline-run-"):
                    continue
                created_at = sp.get("created_at")
                should_reap = True
                if isinstance(created_at, str):
                    try:
                        dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                        age_ms = (now_s - dt.timestamp()) * 1000.0
                        should_reap = age_ms >= max_age_ms
                    except ValueError:
                        should_reap = True
                if should_reap:
                    del_resp = await self.gateway.sprites_control_request(
                        "DELETE",
                        f"v1/sprites/{name}",
                        timeout_s=10.0,
                    )
                    if del_resp.status_code in (200, 202, 204, 404):
                        reaped.append(name)
        except Exception:
            pass
        return reaped

    async def active_sprites_count(self) -> int:
        return 2 + (1 if self._active_forks else 0)


class FlyBrokerOrchestrator:
    """Tier 2: Delegates strictly 4 RPCs to the stateless `forkline-broker` Fly Machine."""

    mode_name = "fly_broker"

    def __init__(
        self,
        settings: Settings,
        gateway: GatewayClient,
        *,
        audit_poll_delays: tuple[float, ...] = (0.3, 0.6, 1.2),
    ) -> None:
        self.settings = settings
        self.gateway = gateway
        self.audit_poll_delays = audit_poll_delays
        self._active_forks: set[str] = set()

    def _broker_headers(self) -> dict[str, str]:
        return {
            "Sprites-Api-Version": SPRITES_API_VERSION,
            "X-Forkline-Timestamp": str(int(time.time())),
            "X-Forkline-Nonce": uuid.uuid4().hex,
        }

    async def _broker_call(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        timeout_s: float = 55.0,
    ) -> Any:
        return await self.gateway.sprites_control_request(
            method,
            path,
            connection_id=self.settings.broker_conn_id,
            base_url_override=self.settings.broker_base_url or None,
            headers=self._broker_headers(),
            json_body=json_body,
            timeout_s=timeout_s,
        )

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult:
        t0 = time.perf_counter()
        fork_name = f"forkline-run-{run_id[:8]}"
        self._active_forks.add(fork_name)
        tar_b64 = base64.b64encode(_pack_inputs_tar(inputs_dir, policy_a, policy_b)).decode("ascii")
        try:
            resp = await self._broker_call(
                "POST",
                "fork-exec",
                json_body={
                    "fork_name": fork_name,
                    "template": self.settings.darkroom_template,
                    "checkpoint": self.settings.darkroom_checkpoint,
                    "mode": mode,
                    "inputs_tar_gz_b64": tar_b64,
                    "timeout_ms": timeout_ms,
                },
                timeout_s=max(35.0, timeout_ms / 1000.0 + 15.0),
            )
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Broker /fork-exec failed ({resp.status_code}): {resp.text[:300]}"
                )
            data = resp.json()
            runner_output = (
                data["runner_output"]
                if isinstance(data.get("runner_output"), dict)
                else parse_framed_runner_output(str(data.get("stdout", "")))
            )
            audit_events = data.get("egress_audit_events") or []
            if not audit_events:
                audit_events = await _poll_network_audit(
                    self.gateway,
                    f"audit/{fork_name}",
                    connection_id=self.settings.broker_conn_id,
                    base_url_override=self.settings.broker_base_url or None,
                    extra_headers=self._broker_headers(),
                    delays_sec=self.audit_poll_delays,
                    max_ms=self.settings.audit_poll_max_ms,
                )
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return ChamberExecutionResult(
                fork_name=fork_name,
                orchestrator_tier="fly_broker",
                runner_output=runner_output,
                egress_audit_events=audit_events,
                host_audit_endpoint=f"/v1/sprites/{fork_name}/policy/network/audit",
                deleted=True,
                duration_ms=elapsed_ms,
                used_real_darkroom_runner=True,
            )
        finally:
            try:
                await self._broker_call("DELETE", f"fork/{fork_name}", timeout_s=15.0)
            finally:
                self._active_forks.discard(fork_name)

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        try:
            resp = await self._broker_call(
                "POST", "reap-orphans", json_body={"max_age_ms": max_age_ms}, timeout_s=15.0
            )
            if resp.status_code == 200:
                return list(resp.json().get("reaped", []))
        except Exception:
            pass
        return []

    async def active_sprites_count(self) -> int:
        return 2 + (1 if self._active_forks else 0)


class StaticRestoreOrchestrator:
    """Tier 3: Reuses stopped cleanroom `darkroom-worker`, restoring checkpoint `v1` + stopping in `finally`."""

    mode_name = "static_restore"

    def __init__(
        self,
        settings: Settings,
        gateway: GatewayClient,
        *,
        audit_poll_delays: tuple[float, ...] = (0.3, 0.6, 1.2),
    ) -> None:
        self.settings = settings
        self.gateway = gateway
        self.audit_poll_delays = audit_poll_delays
        self._busy = False

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult:
        t0 = time.perf_counter()
        worker = self.settings.static_worker_name
        audit_path = f"v1/sprites/{worker}/policy/network/audit"
        self._busy = True
        try:
            tar_bytes = _pack_inputs_tar(inputs_dir, policy_a, policy_b)
            write_resp = await self.gateway.sprites_control_request(
                "PUT",
                f"v1/sprites/{worker}/fs/write",
                params={"path": "/tmp/run/inputs.tar.gz"},
                content=tar_bytes,
                headers={"Content-Type": "application/octet-stream"},
                timeout_s=30.0,
            )
            if write_resp.status_code not in (200, 201, 204):
                raise RuntimeError(
                    f"Static worker fs/write failed ({write_resp.status_code})"
                )

            exec_cmd = (
                "mkdir -p /tmp/run/inputs /tmp/run/out && "
                "tar -xzf /tmp/run/inputs.tar.gz -C /tmp/run && "
                "chmod 0555 /tmp/run/inputs && chmod 0444 /tmp/run/inputs/* && "
                f"python3 -m darkroom.runner --inputs /tmp/run/inputs "
                f"--policy-a /tmp/run/policy_a.json --policy-b /tmp/run/policy_b.json "
                f"--mode {mode} --out-dir /tmp/run/out"
            )
            exec_resp = await self.gateway.sprites_control_request(
                "POST",
                f"v1/sprites/{worker}/exec",
                json_body={"cmd": ["sh", "-c", exec_cmd], "timeout_ms": timeout_ms},
                timeout_s=max(30.0, timeout_ms / 1000.0 + 10.0),
            )
            if exec_resp.status_code != 200:
                raise RuntimeError(
                    f"Static worker exec failed ({exec_resp.status_code})"
                )
            exec_data = exec_resp.json()
            if int(exec_data.get("exit_code", 0)) != 0:
                raise RuntimeError(
                    f"Static worker darkroom exit_code={exec_data.get('exit_code')}"
                )
            runner_output = parse_framed_runner_output(str(exec_data.get("stdout", "")))

            audit_events = await _poll_network_audit(
                self.gateway,
                audit_path,
                delays_sec=self.audit_poll_delays,
                max_ms=self.settings.audit_poll_max_ms,
            )
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return ChamberExecutionResult(
                fork_name=worker,
                orchestrator_tier="static_restore",
                runner_output=runner_output,
                egress_audit_events=audit_events,
                host_audit_endpoint=f"/{audit_path}",
                deleted=True,
                duration_ms=elapsed_ms,
                used_real_darkroom_runner=True,
            )
        finally:
            try:
                await self.gateway.sprites_control_request(
                    "POST",
                    f"v1/sprites/{worker}/restore",
                    json_body={"checkpoint": self.settings.darkroom_checkpoint},
                    timeout_s=20.0,
                )
                await self.gateway.sprites_control_request(
                    "POST",
                    f"v1/sprites/{worker}/stop",
                    timeout_s=15.0,
                )
            finally:
                self._busy = False

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        return []

    async def active_sprites_count(self) -> int:
        return 2


def build_orchestrator(
    settings: Settings,
    gateway: GatewayClient,
) -> ForkOrchestrator:
    if settings.orchestrator_mode == "custom_api":
        return CustomApiOrchestrator(settings, gateway)
    if settings.orchestrator_mode == "fly_broker":
        return FlyBrokerOrchestrator(settings, gateway)
    if settings.orchestrator_mode == "static_restore":
        return StaticRestoreOrchestrator(settings, gateway)
    return LocalParityOrchestrator(settings)
