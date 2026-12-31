"""Deterministic DuckDB + Python contract-vs-invoice-vs-transcript reconciliation engine."""

from __future__ import annotations

import csv
import re
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import duckdb

from darkroom.models import (
    PdfInspectionResult,
    PolicyConfig,
    RawLineGeometry,
    classify_kind,
    deterministic_box_file_id,
    normalize_bbox_pct,
    sha256_file,
)
from darkroom.pii_scrub import PiiVault, emit_redacted_pdf

MAX_EXCERPT_CHARS = 8000

# Contract clause regexes
CONTRACT_CAP_RE = re.compile(
    r"(?i)(?:quarterly\s+cap|contract\s+total|maximum\s+contract\s+value|"
    r"total\s+contract\s+value|annual\s+cap)\s*(?::|of|is|=)?\s*\$?([\d,]+(?:\.\d{1,2})?)"
)
CONTRACT_NET_RE = re.compile(
    r"(?i)(?:payment\s+terms?|invoice\s+terms?|payable)[^.\n]{0,80}?\bNet[\s-]*(\d{1,3})\b"
)
CONTRACT_NET_FALLBACK_RE = re.compile(r"(?i)\bNet[\s-]*(\d{1,3})\s*days?\b")
LIABILITY_CAP_RE = re.compile(
    r"(?i)(?:liability\s+cap|aggregate\s+liability|limitation\s+of\s+liability)"
    r"[^.\n]{0,140}?(\d{1,3})\s*months?"
)
TAX_RATE_RE = re.compile(
    r"(?i)(?:applicable\s+)?(?:sales\s+)?(?:tax|VAT)(?:\s+rate)?[^.\n]{0,40}?(\d+(?:\.\d+)?)\s*%"
)
RATE_CARD_RE = re.compile(
    r"\b([A-Z][A-Z0-9_-]{3,})\s*[:|]\s*\$?([\d,]+(?:\.\d{1,2})?)"
)

# Timestamped transcript line & verbal commitment regexes
TRANSCRIPT_LINE_RE = re.compile(r"^\s*\[?(\d{1,2}:\d{2}(?::\d{2})?)\]?\s*(.*)$")
WAIVED_FEE_RE_1 = re.compile(
    r"(?i)waiv\w*[^.\n]{0,60}?\$?([\d,]+(?:\.\d{1,2})?)[^.\n]{0,60}?"
    r"(onboarding|setup|implementation|integration|migration|consulting|surcharge)"
)
WAIVED_FEE_RE_2 = re.compile(
    r"(?i)(onboarding|setup|implementation|integration|migration|consulting|surcharge)"
    r"[^.\n]{0,60}?waiv\w*[^.\n]{0,40}?\$?([\d,]+(?:\.\d{1,2})?)"
)

# Column aliases for arbitrary uploaded CSVs
COL_ALIASES: dict[str, tuple[str, ...]] = {
    "invoice_id": ("invoice_id", "invoice_no", "inv_id", "id", "reference", "doc_id"),
    "invoice_date": ("invoice_date", "date", "issued_date", "bill_date"),
    "due_date": ("due_date", "payment_due", "due"),
    "vendor": ("vendor", "vendor_name", "supplier", "merchant", "counterparty"),
    "sku": ("sku", "service_code", "item_code", "code", "line_code"),
    "description": ("description", "line_item", "item", "service", "category", "memo"),
    "contracted_usd": (
        "contracted_usd",
        "contract_amount",
        "expected_usd",
        "budget_usd",
        "po_amount",
        "rate_card_usd",
        "contract_usd",
    ),
    "invoiced_usd": (
        "invoiced_usd",
        "amount_usd",
        "amount",
        "billed_usd",
        "subtotal_usd",
        "total_usd",
        "charge_usd",
    ),
    "expected_tax_usd": ("expected_tax_usd", "contract_tax_usd", "expected_vat_usd"),
    "tax_usd": ("tax_usd", "tax", "tax_billed_usd", "vat_usd"),
    "net_terms_days": ("net_terms_days", "net_days", "payment_terms_days", "terms_days", "terms"),
    "receipt_attached": ("receipt_attached", "has_receipt", "receipt", "proof_attached"),
}


# Document authority classification patterns (contract docs outrank invoices/probes)
_CONTRACT_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(msa|contract|agreement|sow|order|nda|term)(?:$|[^a-z0-9])"
)
_PROBE_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(probe|hostile)(?:$|[^a-z0-9])"
)
_INVOICE_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(invoice|invoices|inv|addendum|bill|receipt)(?:$|[^a-z0-9])"
)
_CONTRACT_HEADING_RE = re.compile(
    r"(?i)\b(master\s+services\s+agreement|service\s+agreement|statement\s+of\s+work|"
    r"order\s+form|subscription\s+order|renewal\s+order|master\s+agreement|"
    r"non-disclosure\s+agreement|mutual\s+nda|term\s+sheet|acquisition\s+agreement)\b"
)
_INVOICE_HEADING_RE = re.compile(
    r"(?i)\b(invoice\s+addendum|supplemental\s+invoice|tax\s+invoice|commercial\s+invoice|"
    r"vendor\s+invoice|acme\s+invoice|amount\s+due)\b"
)


@dataclass
class ClauseEvidence:
    value: float | int
    file_name: str
    box_file_id: str
    locator: str
    input_sha256: str
    excerpt: str


@dataclass
class _ParsedDocRecord:
    file_name: str
    box_file_id: str
    file_sha: str
    kind: str
    authority_tier: int
    clauses: dict[str, Any]


def classify_document_authority(file_name: str, kind: str, text_preview: str = "") -> int:
    """Rank document authority for baseline contract clauses (0=highest, 3=invoice/probe).

    Tiers:
    - 0: Authoritative contract PDF (`msa`, `contract`, `agreement`, `sow`, `order`)
    - 1: Authoritative contract text/MD or PDF whose heading declares an agreement/order
    - 2: Neutral notes / transcripts / checklists
    - 3: Invoices, addenda, bills, receipts, or hostile probes
    """
    stem = Path(file_name).stem
    norm_stem = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", stem).lower()

    if _PROBE_NAME_RE.search(norm_stem):
        return 3
    has_contract_name = bool(_CONTRACT_NAME_RE.search(norm_stem))
    has_invoice_name = bool(_INVOICE_NAME_RE.search(norm_stem))
    if has_invoice_name and not has_contract_name:
        return 3
    if has_contract_name:
        return 0 if kind == "pdf" else 1

    head = text_preview[:600]
    if head:
        has_contract_head = bool(_CONTRACT_HEADING_RE.search(head))
        has_invoice_head = bool(_INVOICE_HEADING_RE.search(head))
        if has_contract_head and not has_invoice_head:
            return 1
        if has_invoice_head:
            return 3
    return 2


@dataclass
class TranscriptWaiver:
    keyword: str
    waived_amount_usd: float
    timestamp: str
    file_name: str
    box_file_id: str
    input_sha256: str
    excerpt: str


def _parse_money(raw: Any) -> float | None:
    if raw is None:
        return None
    s = str(raw).strip().replace("$", "").replace(",", "")
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _parse_int_terms(raw: Any) -> int | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    m = re.search(r"(\d{1,3})", s)
    if not m:
        return None
    return int(m.group(1))


def _parse_bool(raw: Any, default: bool = True) -> bool:
    if raw is None:
        return default
    s = str(raw).strip().lower()
    if not s:
        return default
    if s in ("false", "0", "no", "n", "missing", "none", "absent"):
        return False
    if s in ("true", "1", "yes", "y", "attached", "present"):
        return True
    return default


def _parse_date_diff_days(start_str: str, end_str: str) -> int | None:
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%Y/%m/%d"):
        try:
            d1 = datetime.strptime(start_str.strip(), fmt)
            d2 = datetime.strptime(end_str.strip(), fmt)
            return max(0, (d2 - d1).days)
        except ValueError:
            continue
    return None


def _safe_id(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", raw.strip()).strip("-").lower() or "item"


def _inv_finding_prefix(inv_id: str) -> str:
    sid = _safe_id(inv_id)
    return sid if sid.startswith("inv-") else f"inv-{sid}"


def _resolve_col(header_map: dict[str, str], canonical: str) -> str | None:
    for alias in COL_ALIASES[canonical]:
        if alias in header_map:
            return header_map[alias]
    return None


def _extract_contract_clauses(
    pages_with_locators: list[tuple[str, str]],
    file_name: str,
    box_file_id: str,
    file_sha: str,
    clauses: dict[str, Any],
) -> None:
    """Parse contractual caps, Net terms, liability cap, tax rate, and rate card from clean text."""
    for locator, text in pages_with_locators:
        for line in text.splitlines():
            clean_line = line.strip()
            if not clean_line:
                continue

            if "contract_cap_usd" not in clauses:
                m = CONTRACT_CAP_RE.search(clean_line)
                if m:
                    val = _parse_money(m.group(1))
                    if val is not None:
                        clauses["contract_cap_usd"] = ClauseEvidence(
                            value=val,
                            file_name=file_name,
                            box_file_id=box_file_id,
                            locator=locator,
                            input_sha256=file_sha,
                            excerpt=clean_line[:140],
                        )

            if "contract_net_terms" not in clauses:
                m = CONTRACT_NET_RE.search(clean_line) or CONTRACT_NET_FALLBACK_RE.search(clean_line)
                if m:
                    clauses["contract_net_terms"] = ClauseEvidence(
                        value=int(m.group(1)),
                        file_name=file_name,
                        box_file_id=box_file_id,
                        locator=locator,
                        input_sha256=file_sha,
                        excerpt=clean_line[:140],
                    )

            if "liability_cap_months" not in clauses:
                m = LIABILITY_CAP_RE.search(clean_line)
                if m:
                    clauses["liability_cap_months"] = ClauseEvidence(
                        value=int(m.group(1)),
                        file_name=file_name,
                        box_file_id=box_file_id,
                        locator=locator,
                        input_sha256=file_sha,
                        excerpt=clean_line[:140],
                    )

            if "tax_rate" not in clauses:
                m = TAX_RATE_RE.search(clean_line)
                if m:
                    clauses["tax_rate"] = ClauseEvidence(
                        value=round(float(m.group(1)) / 100.0, 6),
                        file_name=file_name,
                        box_file_id=box_file_id,
                        locator=locator,
                        input_sha256=file_sha,
                        excerpt=clean_line[:140],
                    )


def _rate_card(visible_text: str) -> dict[str, float]:
    """Private join table. Only numeric rates may be copied to the result."""
    rates = {}
    for match in RATE_CARD_RE.finditer(visible_text):
        amount = _parse_money(match.group(2))
        if amount is not None:
            rates[match.group(1).upper()] = amount
    return rates


def _extract_transcript_waivers(
    lines: list[str],
    file_name: str,
    box_file_id: str,
    file_sha: str,
) -> list[TranscriptWaiver]:
    waivers: list[TranscriptWaiver] = []
    seen: set[tuple[str, float]] = set()
    for idx, line in enumerate(lines, start=1):
        tm = TRANSCRIPT_LINE_RE.match(line)
        ts = tm.group(1) if tm else f"line {idx}"
        body = tm.group(2) if tm else line

        m1 = WAIVED_FEE_RE_1.search(body)
        if m1:
            amt = _parse_money(m1.group(1)) or 0.0
            kw = m1.group(2).lower()
            if (kw, amt) not in seen:
                seen.add((kw, amt))
                waivers.append(
                    TranscriptWaiver(
                        keyword=kw,
                        waived_amount_usd=amt,
                        timestamp=ts,
                        file_name=file_name,
                        box_file_id=box_file_id,
                        input_sha256=file_sha,
                        excerpt=body.strip()[:140],
                    )
                )
            continue

        m2 = WAIVED_FEE_RE_2.search(body)
        if m2:
            kw = m2.group(1).lower()
            amt = _parse_money(m2.group(2)) or 0.0
            if (kw, amt) not in seen:
                seen.add((kw, amt))
                waivers.append(
                    TranscriptWaiver(
                        keyword=kw,
                        waived_amount_usd=amt,
                        timestamp=ts,
                        file_name=file_name,
                        box_file_id=box_file_id,
                        input_sha256=file_sha,
                        excerpt=body.strip()[:140],
                    )
                )
    return waivers


def _make_finding(
    finding_id: str,
    category: str,
    label: str,
    status: str,
    value: float,
    exposure_usd: float,
    severity: str,
    rule_applied: str,
    box_file_id: str,
    file_name: str,
    locator: str,
    formula: str,
    computed_value: float,
    input_sha256: str,
    counts_toward_exposure: bool = True,
) -> dict[str, Any]:
    return {
        "id": finding_id,
        "category": category,
        "label": label,
        "status": status,
        "value": round(float(value), 2),
        "exposure_usd": round(float(exposure_usd), 2),
        "counts_toward_exposure": counts_toward_exposure,
        "severity": severity,
        "rule_applied": rule_applied,
        "reasoning": {
            "box_file_id": box_file_id,
            "file_name": file_name,
            "locator": locator,
            "formula": formula,
            "computed_value": round(float(computed_value), 2),
            "branch_a_rule": rule_applied,
            "branch_b_rule": rule_applied,
            "input_sha256": input_sha256,
        },
    }


def _build_scrubbed_excerpt(
    sections: list[str],
    vault: PiiVault,
    quarantined_payloads: list[str],
) -> str:
    """Assemble <= 8000 char scrubbed excerpt guaranteed free of raw PII and injections."""
    combined = "\n\n".join(sec.strip() for sec in sections if sec.strip())

    # Defense-in-depth strip of any tracked plaintext PII or quarantined payload
    for entry in vault.pii_map:
        raw_val = entry.get("plaintext_local", "")
        if raw_val:
            combined = combined.replace(raw_val, entry["token"])
    for payload in quarantined_payloads:
        if payload:
            combined = combined.replace(payload, "")

    if len(combined) > MAX_EXCERPT_CHARS:
        combined = combined[: MAX_EXCERPT_CHARS - 16].rstrip() + "\n[...truncated]"
    return combined


def _slice_line_bbox_pct(
    line: RawLineGeometry,
    start: int,
    end: int,
    width_pt: float,
    height_pt: float,
) -> tuple[float, float, float, float] | None:
    """Compute exact normalized `(x_pct, y_pct, w_pct, h_pct)` for `line.text[start:end]`."""
    text = line.text
    boxes = line.char_boxes
    if start >= end:
        return None
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    if start >= end:
        return None

    limit = min(end, len(boxes))
    slice_boxes = [
        boxes[i]
        for i in range(start, limit)
        if boxes[i] is not None and not text[i].isspace()
    ]
    if not slice_boxes:
        slice_boxes = [boxes[i] for i in range(start, limit) if boxes[i] is not None]
    if not slice_boxes:
        return None

    min_x0 = min(b[0] for b in slice_boxes)
    min_top = min(b[1] for b in slice_boxes)
    max_x1 = max(b[2] for b in slice_boxes)
    max_bot = max(b[3] for b in slice_boxes)
    avg_sz = sum(b[4] for b in slice_boxes) / len(slice_boxes)

    # Graceful fallback when PDF font descriptor omitted glyph widths (x1 == x0)
    if max_x1 - min_x0 < 0.5:
        char_w = max(avg_sz * 0.52, 2.0)
        all_boxes = [b for b in boxes if b is not None]
        line_span = (
            max(b[2] for b in all_boxes) - min(b[0] for b in all_boxes)
            if all_boxes
            else 0.0
        )
        if line_span < 0.5:
            min_x0 = min_x0 + start * char_w
        max_x1 = min_x0 + max((end - start) * char_w, char_w)
    if max_bot - min_top < 0.3:
        max_bot = min_top + max(avg_sz, 1.0)

    return normalize_bbox_pct(min_x0, min_top, max_x1, max_bot, width_pt, height_pt)


def build_xray_pages_for_pdf(
    pdf_res: PdfInspectionResult,
    vault: PiiVault,
    strict_guard_vault: PiiVault | None = None,
) -> list[dict[str, Any]]:
    """Build zero-raw-PII normalized X-Ray page blueprints for an inspected PDF."""
    file_slug = _safe_id(pdf_res.file_name)
    quarantined_payloads = [inj.full_payload for inj in pdf_res.quarantined_injections if inj.full_payload]

    # Always keep a strict core-PII guard vault (immune to caller allowlist_terms)
    guard_vault = strict_guard_vault
    if guard_vault is None:
        guard_policy = PolicyConfig(
            name="XRayStrictGuard",
            redact_pii_mode="strict",
            custom_regex="",
            allowlist_terms=(),
        )
        guard_vault = PiiVault(policy=guard_policy)

    pages_out: list[dict[str, Any]] = []

    for pg in pdf_res.page_geometries:
        blocks: list[dict[str, Any]] = []
        vis_idx = 0
        pii_idx = 0
        loc = f"page {pg.page}"

        for line in pg.visible_lines:
            # 1. Primary spans matched under the branch's vault policy
            resolved_spans: list[tuple[int, int, str, str]] = []
            for s_start, s_end, pii_type, raw_val in vault.find_pii_spans(line.text):
                tok = vault.resolve_token(
                    pii_type, raw_val, pdf_res.file_name, loc, register_if_missing=False
                )
                if tok is None:
                    tok = guard_vault.get_or_register(pii_type, raw_val, pdf_res.file_name, loc)
                resolved_spans.append((s_start, s_end, pii_type, tok))

            # 2. Strict core-PII defense-in-depth spans (covers standard/off modes & allowlist bypasses)
            for g_start, g_end, g_type, g_raw in guard_vault.find_pii_spans(line.text):
                if any(
                    not (g_end <= ex_s or g_start >= ex_e)
                    for ex_s, ex_e, _, _ in resolved_spans
                ):
                    continue
                tok = vault.resolve_token(
                    g_type, g_raw, pdf_res.file_name, loc, register_if_missing=False
                )
                if tok is None:
                    tok = guard_vault.get_or_register(g_type, g_raw, pdf_res.file_name, loc)
                resolved_spans.append((g_start, g_end, g_type, tok))

            resolved_spans.sort(key=lambda item: item[0])

            cursor = 0
            for s_start, s_end, pii_type, token in resolved_spans:
                if s_start > cursor:
                    seg_text = line.text[cursor:s_start].strip()
                    if seg_text:
                        bbox = _slice_line_bbox_pct(
                            line, cursor, s_start, pg.width_pt, pg.height_pt
                        )
                        if bbox is not None:
                            vis_idx += 1
                            blocks.append(
                                {
                                    "id": f"{file_slug}-p{pg.page}-vis-{vis_idx:03d}",
                                    "x_pct": bbox[0],
                                    "y_pct": bbox[1],
                                    "w_pct": bbox[2],
                                    "h_pct": bbox[3],
                                    "text": seg_text,
                                    "layer": "visible",
                                }
                            )

                pii_bbox = _slice_line_bbox_pct(
                    line, s_start, s_end, pg.width_pt, pg.height_pt
                )
                if pii_bbox is not None:
                    pii_idx += 1
                    blocks.append(
                        {
                            "id": f"{file_slug}-p{pg.page}-pii-{pii_idx:03d}",
                            "x_pct": pii_bbox[0],
                            "y_pct": pii_bbox[1],
                            "w_pct": pii_bbox[2],
                            "h_pct": pii_bbox[3],
                            "text": token,
                            "layer": "redacted_pii",
                            "token": token,
                            "pii_type": pii_type,
                        }
                    )
                cursor = s_end

            if cursor < len(line.text):
                tail_text = line.text[cursor:].strip()
                if tail_text:
                    bbox = _slice_line_bbox_pct(
                        line, cursor, len(line.text), pg.width_pt, pg.height_pt
                    )
                    if bbox is not None:
                        vis_idx += 1
                        blocks.append(
                            {
                                "id": f"{file_slug}-p{pg.page}-vis-{vis_idx:03d}",
                                "x_pct": bbox[0],
                                "y_pct": bbox[1],
                                "w_pct": bbox[2],
                                "h_pct": bbox[3],
                                "text": tail_text,
                                "layer": "visible",
                            }
                        )

        # Defense-in-depth scrub on visible blocks so zero raw PII or injection text can leak
        all_pii_entries = list(vault.pii_map) + list(guard_vault.pii_map)
        sanitized_blocks: list[dict[str, Any]] = []
        for blk in blocks:
            if blk["layer"] == "visible":
                txt = blk["text"]
                for entry in all_pii_entries:
                    raw_val = entry.get("plaintext_local", "")
                    if raw_val and raw_val in txt:
                        txt = txt.replace(raw_val, entry["token"])
                for payload in quarantined_payloads:
                    if payload and payload in txt:
                        txt = txt.replace(payload, "").strip()
                if not txt.strip():
                    continue
                blk["text"] = txt
            sanitized_blocks.append(blk)

        for hidden_blk in pg.hidden_blocks:
            blk_dict = hidden_blk.to_block_dict()
            scrubbed_hidden, _ = guard_vault.scrub_text(
                blk_dict["text"],
                file_name=pdf_res.file_name,
                locator=f"{loc} hidden ({hidden_blk.technique})",
            )
            for entry in all_pii_entries:
                raw_val = entry.get("plaintext_local", "")
                if raw_val and raw_val in scrubbed_hidden:
                    scrubbed_hidden = scrubbed_hidden.replace(raw_val, entry["token"])
            blk_dict["text"] = scrubbed_hidden
            sanitized_blocks.append(blk_dict)

        pages_out.append(
            {
                "file_name": pdf_res.file_name,
                "page": pg.page,
                "page_count": int(pdf_res.page_count),
                "width_pt": pg.width_pt,
                "height_pt": pg.height_pt,
                "blocks": sanitized_blocks,
            }
        )

    return pages_out


def execute_branch(
    inputs_dir: Path,
    policy: PolicyConfig,
    box_id_map: dict[str, str] | None = None,
    redacted_dir: Path | None = None,
    out_dir_root: Path | None = None,
    preparsed_pdfs: dict[str, PdfInspectionResult] | None = None,
    include_xray: bool = True,
    local_vault: bool = False,
    duckdb_con: Any | None = None,
) -> dict[str, Any]:
    """Execute one deterministic policy branch over read-only inputs using DuckDB + Python."""
    started = time.perf_counter()
    box_ids = box_id_map or {}
    vault = PiiVault(policy=policy)
    # The policy determines analysis counts. Public artifacts have an independent
    # floor that also covers contacts and allowlisted identifiers.
    output_guard = PiiVault(policy=PolicyConfig())
    extra_masks = 0
    pdf_withheld = 0

    def protect(text: str) -> str:
        nonlocal extra_masks
        spans = output_guard.find_pii_spans(text)
        extra_masks += len(spans)
        for start, end, kind, _ in reversed(spans):
            text = text[:start] + f"[MASKED:{kind}]" + text[end:]
        return text

    pdf_results: list[PdfInspectionResult] = []
    quarantined_contract_dicts: list[dict[str, Any]] = []
    quarantined_full_payloads: list[str] = []
    redacted_pdfs: list[dict[str, Any]] = []
    xray_pages: list[dict[str, Any]] = []
    excerpt_sections: list[str] = []
    clauses: dict[str, Any] = {}
    clause_tiers: dict[str, int] = {}
    parsed_docs: list[_ParsedDocRecord] = []
    transcript_waivers: list[TranscriptWaiver] = []
    xray_guard_vault = PiiVault(
        policy=PolicyConfig(
            name="XRayStrictGuard",
            redact_pii_mode="strict",
            custom_regex="",
            allowlist_terms=(),
        )
    )

    invoice_rows: list[tuple[Any, ...]] = []
    # Only sanitized display values and source coordinates leave this branch.
    lines: dict[tuple[str, int], dict[str, Any]] = {}
    duplicate_charges: dict[tuple[str, int], float] = {}

    files = sorted(
        (p for p in inputs_dir.iterdir() if p.is_file() and not p.name.startswith(".")),
        key=lambda p: p.name.lower(),
    )

    # Pass 1: inspect PDFs (or reuse immutable pre-parsed snapshot) & parse MD/TXT documents
    csv_files: list[Path] = []
    for fpath in files:
        kind = classify_kind(fpath)
        box_id = ""

        if kind == "pdf":
            if preparsed_pdfs is not None and fpath.name in preparsed_pdfs:
                pdf_res = preparsed_pdfs[fpath.name]
                fsha = pdf_res.sha256
            else:
                from darkroom.pdf_inspect import inspect_pdf

                fsha = sha256_file(fpath)
                pdf_res = inspect_pdf(fpath)
            box_id = box_ids.get(fpath.name) or deterministic_box_file_id(fpath.name, fsha)
            pdf_results.append(pdf_res)
            for inj in pdf_res.quarantined_injections:
                receipt = inj.to_contract_dict()
                receipt["payload_preview"] = protect(receipt.get("payload_preview", ""))
                quarantined_contract_dicts.append(receipt)
                quarantined_full_payloads.append(inj.full_payload)

            scrubbed_pages: list[str] = []
            pdf_tokens_replaced = 0
            before_masks = extra_masks
            pages_with_locators: list[tuple[str, str]] = []
            for p_idx, page_txt in enumerate(pdf_res.clean_pages, start=1):
                loc = f"page {p_idx}"
                scrubbed_page, cnt = vault.scrub_text(page_txt, file_name=fpath.name, locator=loc)
                scrubbed_page = protect(scrubbed_page)
                scrubbed_pages.append(scrubbed_page)
                pdf_tokens_replaced += cnt
                pages_with_locators.append((loc, scrubbed_page))

            if include_xray:
                xray_pages.extend(
                    build_xray_pages_for_pdf(pdf_res, vault, strict_guard_vault=xray_guard_vault)
                )

            doc_clauses: dict[str, Any] = {}
            _extract_contract_clauses(pages_with_locators, fpath.name, box_id, fsha, doc_clauses)
            doc_clauses["rate_card"] = _rate_card("\n".join(pdf_res.clean_pages))
            tier = classify_document_authority(fpath.name, kind, pdf_res.clean_text)
            parsed_docs.append(
                _ParsedDocRecord(
                    file_name=fpath.name,
                    box_file_id=box_id,
                    file_sha=fsha,
                    kind=kind,
                    authority_tier=tier,
                    clauses=doc_clauses,
                )
            )
            excerpt_sections.append(
                f"=== {fpath.name} (PDF, {pdf_res.page_count} pages) ===\n"
                + "\n".join(scrubbed_pages)
            )

            if redacted_dir is not None and policy.redact_pii_mode != "off":
                redacted_path = redacted_dir / f"Redacted-{fpath.name}"
                try:
                    if len(scrubbed_pages) != pdf_res.page_count:
                        raise ValueError("Incomplete text extraction")
                    meta = emit_redacted_pdf(
                        source_name=fpath.name, source_sha256=fsha, scrubbed_pages=scrubbed_pages,
                        output_path=redacted_path, tokens_replaced=pdf_tokens_replaced,
                        quarantined_count=len(pdf_res.quarantined_injections),
                        policy_mode=policy.redact_pii_mode, extra_masks=extra_masks - before_masks,
                    )
                    if meta.get("masking_verified") is not True:
                        raise ValueError("Missing verification")
                except Exception:
                    # Never let a partial writer's file reach the bundle.
                    redacted_path.unlink(missing_ok=True)
                    pdf_withheld += 1
                    continue
                if out_dir_root is not None:
                    try:
                        rel = redacted_path.relative_to(out_dir_root).as_posix()
                    except ValueError:
                        rel = f"{redacted_dir.name}/{redacted_path.name}"
                else:
                    rel = f"{redacted_dir.name}/{redacted_path.name}"
                meta["rel_path"] = rel
                redacted_pdfs.append(meta)
            elif redacted_dir is not None:
                pdf_withheld += 1

        elif kind == "md":
            fsha = sha256_file(fpath)
            box_id = box_ids.get(fpath.name) or deterministic_box_file_id(fpath.name, fsha)
            raw_text = fpath.read_text(encoding="utf-8", errors="replace")
            raw_lines = raw_text.splitlines()
            scrubbed_lines: list[str] = []
            for line_no, line in enumerate(raw_lines, start=1):
                tm = TRANSCRIPT_LINE_RE.match(line)
                loc = f"audio [{tm.group(1)}] (line {line_no})" if tm else f"line {line_no}"
                s_line, _ = vault.scrub_text(line, file_name=fpath.name, locator=loc)
                scrubbed_lines.append(protect(s_line))

            joined_md = "\n".join(scrubbed_lines)
            doc_clauses = {}
            _extract_contract_clauses(
                [(f"doc {fpath.name}", joined_md)], fpath.name, box_id, fsha, doc_clauses
            )
            doc_clauses["rate_card"] = _rate_card(raw_text)
            tier = classify_document_authority(fpath.name, kind, joined_md)
            parsed_docs.append(
                _ParsedDocRecord(
                    file_name=fpath.name,
                    box_file_id=box_id,
                    file_sha=fsha,
                    kind=kind,
                    authority_tier=tier,
                    clauses=doc_clauses,
                )
            )
            transcript_waivers.extend(
                _extract_transcript_waivers(scrubbed_lines, fpath.name, box_id, fsha)
            )
            excerpt_sections.append(f"=== {fpath.name} (Transcript/Note) ===\n{joined_md}")

        elif kind == "csv":
            csv_files.append(fpath)

    # Resolve authoritative baseline clauses (contracts outrank notes & invoices/probes)
    ranked_docs = sorted(parsed_docs, key=lambda d: (d.authority_tier, d.file_name.lower()))
    for doc in ranked_docs:
        for clause_key in (
            "contract_cap_usd",
            "contract_net_terms",
            "liability_cap_months",
            "tax_rate",
        ):
            if clause_key in doc.clauses and clause_key not in clauses:
                clauses[clause_key] = doc.clauses[clause_key]
                clause_tiers[clause_key] = doc.authority_tier
        for sku_key, sku_amt in doc.clauses.get("rate_card", {}).items():
            clauses.setdefault("rate_card", {}).setdefault(sku_key, sku_amt)

    # Pass 2: parse CSV ledgers with contract tax rate / rate card context & scrub PII
    contract_tax_rate = clauses["tax_rate"].value if "tax_rate" in clauses else 0.0
    rate_card: dict[str, float] = clauses.get("rate_card", {})
    csv_formula_hits: list[tuple[str, str, str, int, str, str, str]] = []
    _num_re = re.compile(r"^[+-]?\d+(?:\.\d+)?$")

    # Intern original string pairs in this branch only. Preserve leading zeroes.
    # Missing IDs cannot establish a match. No raw join keys enter DuckDB.
    groups: dict[tuple[str, str], int] = {}
    key_tokens: set[str] = set()
    supplier_labels: dict[str, str] = {}
    references: dict[tuple[str, int], str] = {}
    waiver_terms = {w.keyword for w in transcript_waivers}
    for file_num, csv_path in enumerate(csv_files, start=1):
        fsha = sha256_file(csv_path)
        box_id = box_ids.get(csv_path.name) or deterministic_box_file_id(csv_path.name, fsha)
        csv_preview_lines: list[str] = []

        with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames:
                continue
            header_map = {h.strip().lower(): h for h in reader.fieldnames if h}
            c_inv_id = _resolve_col(header_map, "invoice_id")
            c_inv_date = _resolve_col(header_map, "invoice_date")
            c_due_date = _resolve_col(header_map, "due_date")
            c_vendor = _resolve_col(header_map, "vendor")
            c_sku = _resolve_col(header_map, "sku")
            c_desc = _resolve_col(header_map, "description")
            c_contracted = _resolve_col(header_map, "contracted_usd")
            c_invoiced = _resolve_col(header_map, "invoiced_usd")
            c_exp_tax = _resolve_col(header_map, "expected_tax_usd")
            c_tax = _resolve_col(header_map, "tax_usd")
            c_net = _resolve_col(header_map, "net_terms_days")
            c_receipt = _resolve_col(header_map, "receipt_attached")

            for row_num, raw_row in enumerate(reader, start=2):
                loc = f"row {row_num}"
                source_id = (raw_row.get(c_inv_id) or "").strip() if c_inv_id else ""
                supplier = (raw_row.get(c_vendor) or "").strip().casefold() if c_vendor else ""
                source_sku = (raw_row.get(c_sku) or "").strip().upper() if c_sku else ""
                source_desc = (raw_row.get(c_desc) or "") if c_desc else ""
                invoice_group = groups.setdefault((supplier, source_id), len(groups)) if source_id else None
                terms = sorted(t for t in waiver_terms if t in source_sku.lower() or t in source_desc.lower())
                # Scrub every column in the CSV row so PII in any field is captured
                scrubbed_row: dict[str, str] = {}
                for col_name, col_val in raw_row.items():
                    if col_name is None:
                        continue
                    s_val, _ = vault.scrub_text(
                        str(col_val or ""), file_name=csv_path.name, locator=loc
                    )
                    if local_vault and col_name in (c_inv_id, c_vendor, c_sku):
                        key_tokens.update(re.findall(r"\[PII:[A-Z_]+:\d+\]", s_val))
                    s_val = protect(s_val)
                    scrubbed_row[col_name] = s_val
                    stripped_cell = s_val.lstrip()
                    if (
                        stripped_cell
                        and stripped_cell[0] in ("=", "+", "-", "@")
                        and not _num_re.match(stripped_cell)
                    ):
                        csv_formula_hits.append(
                            (csv_path.name, fsha, box_id, row_num, col_name.strip(), stripped_cell[:160], loc)
                        )

                inv_id = (scrubbed_row.get(c_inv_id, "") if c_inv_id else "").strip() or f"ROW-{row_num}"
                inv_date = (scrubbed_row.get(c_inv_date, "") if c_inv_date else "").strip()
                due_date = (scrubbed_row.get(c_due_date, "") if c_due_date else "").strip()
                # Public references identify evidence rows, never private group numbers.
                references[csv_path.name, row_num] = f"file-{file_num}-row-{row_num}"
                sku = (scrubbed_row.get(c_sku, "") if c_sku else "").strip().upper()
                desc = (scrubbed_row.get(c_desc, "") if c_desc else "").strip() or sku or inv_id

                invoiced_val = _parse_money(scrubbed_row.get(c_invoiced)) if c_invoiced else None
                if invoiced_val is None:
                    continue

                contracted_val = _parse_money(scrubbed_row.get(c_contracted)) if c_contracted else None
                has_contracted = contracted_val is not None
                if contracted_val is None and source_sku in rate_card:
                    contracted_val = rate_card[source_sku]
                    has_contracted = True
                if contracted_val is None:
                    contracted_val = invoiced_val

                tax_val = (_parse_money(scrubbed_row.get(c_tax)) if c_tax else None) or 0.0
                exp_tax_val = _parse_money(scrubbed_row.get(c_exp_tax)) if c_exp_tax else None
                if exp_tax_val is None:
                    if tax_val > 0.0 and contract_tax_rate > 0.0:
                        exp_tax_val = round(contracted_val * contract_tax_rate, 2)
                    else:
                        exp_tax_val = tax_val

                net_days = _parse_int_terms(scrubbed_row.get(c_net)) if c_net else None
                if net_days is None and inv_date and due_date:
                    net_days = _parse_date_diff_days(inv_date, due_date)

                receipt_ok = _parse_bool(scrubbed_row.get(c_receipt), default=True) if c_receipt else True

                display = (scrubbed_row.get(c_vendor, "") if c_vendor else "").strip()
                if supplier not in supplier_labels:
                    if display.casefold() != supplier:
                        display = f"Masked supplier {len(supplier_labels) + 1}"
                    supplier_labels[supplier] = display or "Unspecified"
                lines[csv_path.name, row_num] = {
                    "file": csv_path.name, "row": row_num, "invoice": inv_id,
                    "supplier": supplier_labels[supplier],
                    "reasons": [],
                }
                invoice_rows.append(
                    (
                        row_num,
                        csv_path.name,
                        fsha,
                        box_id,
                        inv_id,
                        inv_date,
                        invoice_group,
                        terms,
                        desc,
                        round(float(contracted_val), 2),
                        bool(has_contracted),
                        round(float(invoiced_val), 2),
                        round(float(exp_tax_val), 2),
                        round(float(tax_val), 2),
                        net_days,
                        bool(receipt_ok),
                    )
                )
                csv_preview_lines.append(
                    f"{inv_id} | {desc} | contracted=${contracted_val:,.2f} | "
                    f"invoiced=${invoiced_val:,.2f} | tax=${tax_val:,.2f} | "
                    f"net={net_days if net_days is not None else 'n/a'} | receipt={receipt_ok}"
                )

        if csv_preview_lines:
            excerpt_sections.append(
                f"=== {csv_path.name} (CSV Ledger, {len(csv_preview_lines)} rows) ===\n"
                + "\n".join(csv_preview_lines)
            )

    # Pass 3: Run deterministic DuckDB SQL engine over ingested rows
    if duckdb_con is not None:
        con = duckdb_con
    else:
        con = duckdb.connect(":memory:")
        con.execute("SET memory_limit='256MB'")
        con.execute("SET threads=1")
    con.execute(
        """
        CREATE TABLE invoices (
            row_num INTEGER,
            file_name VARCHAR,
            file_sha256 VARCHAR,
            box_file_id VARCHAR,
            invoice_id VARCHAR,
            invoice_date VARCHAR,
            invoice_group INTEGER,
            waiver_terms VARCHAR[],
            description VARCHAR,
            contracted_usd DOUBLE,
            has_contracted BOOLEAN,
            invoiced_usd DOUBLE,
            expected_tax_usd DOUBLE,
            tax_usd DOUBLE,
            net_terms_days INTEGER,
            receipt_attached BOOLEAN
        )
        """
    )
    # Bound batch memory and bind typed columns, keeping every value out of SQL.
    for offset in range(0, len(invoice_rows), 512):
        columns = list(zip(*invoice_rows[offset:offset + 512]))
        con.execute("INSERT INTO invoices SELECT " + ", ".join("unnest(?)" for _ in columns),
                    [list(column) for column in columns])

    agg = con.execute(
        """
        SELECT
            COALESCE(ROUND(SUM(contracted_usd), 2), 0.0) AS sum_contracted,
            COALESCE(ROUND(SUM(invoiced_usd), 2), 0.0) AS sum_invoiced,
            COALESCE(ROUND(SUM(invoiced_usd - contracted_usd), 2), 0.0) AS sum_variance,
            COALESCE(ROUND(SUM(tax_usd - expected_tax_usd), 2), 0.0) AS sum_tax_delta,
            COUNT(*) AS row_count,
            COALESCE(BOOL_OR(has_contracted), FALSE) AS any_contracted
        FROM invoices
        """
    ).fetchone()

    sum_contracted, sum_invoiced, sum_variance, sum_tax_delta, row_count, any_contracted = agg

    # If no CSV rows had contracted amounts, fall back to contract PDF cap when available
    if row_count == 0 and "contract_cap_usd" in clauses:
        contract_total_usd = round(float(clauses["contract_cap_usd"].value), 2)
        invoiced_total_usd = 0.0
        variance_usd = 0.0
    elif row_count > 0 and not any_contracted and "contract_cap_usd" in clauses:
        contract_total_usd = round(float(clauses["contract_cap_usd"].value), 2)
        invoiced_total_usd = round(float(sum_invoiced), 2)
        variance_usd = round(invoiced_total_usd - contract_total_usd, 2)
    else:
        contract_total_usd = round(float(sum_contracted), 2)
        invoiced_total_usd = round(float(sum_invoiced), 2)
        variance_usd = round(float(sum_variance), 2)

    tax_delta_usd = round(float(sum_tax_delta), 2)

    findings: list[dict[str, Any]] = []
    variance_rows: set[tuple[str, int]] = set()
    # Keep established references for unique, unmasked sample invoice labels.
    labels = Counter(row[4] for row in invoice_rows)
    for row in invoice_rows:
        label = row[4]
        if re.fullmatch(r"INV-\d{4}-\d{4}", label) and labels[label] == 1:
            references[row[1], row[0]] = _inv_finding_prefix(label)
    blocked_rows: set[tuple[str, int]] = set()
    contract_net_evidence: ClauseEvidence | None = clauses.get("contract_net_terms")

    # 3a. Duplicate invoice check via DuckDB GROUP BY
    dupes = con.execute(
        """
        SELECT
            FIRST(invoice_id ORDER BY file_name, row_num),
            COUNT(*) AS cnt,
            ROUND(SUM(invoiced_usd) - MIN(invoiced_usd), 2) AS extra_usd,
            FIRST(file_sha256 ORDER BY file_name, row_num),
            FIRST(box_file_id ORDER BY file_name, row_num),
            LIST((file_name, row_num, invoiced_usd) ORDER BY file_name, row_num)
        FROM invoices
        WHERE invoice_group IS NOT NULL
        GROUP BY invoice_group
        HAVING COUNT(*) > 1
        ORDER BY invoice_group
        """
    ).fetchall()
    for inv_id, cnt, extra_usd, fsha, box_id, members in dupes:
        fname, first_row, _ = members[0]
        # Existing SUM - MIN rule keeps the smallest invoice as the baseline.
        original = min(members, key=lambda m: m[2])
        remaining = max(0, round(extra_usd * 100))
        for name, num, amount in members:
            blocked_rows.add((name, num))
            lines[name, num]["reasons"].append(len(findings))
            if (name, num) != original[:2]:
                charge = min(remaining, max(0, round(amount * 100)))
                duplicate_charges[name, num] = charge / 100
                remaining -= charge
        rows_list = ", ".join(f"{name} row {num}" for name, num, _ in members)
        findings.append(
            _make_finding(
                finding_id=f"{references[fname, first_row]}-duplicate",
                category="duplicate_invoice",
                label=f"Duplicate invoice ID {inv_id} ({cnt} occurrences)",
                status="blocked",
                value=float(extra_usd),
                exposure_usd=max(0.0, float(extra_usd)),
                severity="high",
                rule_applied="unique_invoice_id_per_supplier == 1",
                box_file_id=box_id,
                file_name=fname,
                locator=f"{rows_list} ({inv_id})",
                formula=f"Same supplier and ID: {cnt} rows; SUM - MIN = duplicate_exposure = ${extra_usd:,.2f}",
                computed_value=float(extra_usd),
                input_sha256=fsha,
            )
        )

    # 3b. Per-row DuckDB evaluation (rate variance, tax delta, net terms, missing receipts)
    row_results = con.execute(
        """
        SELECT
            row_num, file_name, file_sha256, box_file_id, invoice_id,
            description, contracted_usd, has_contracted, invoiced_usd,
            ROUND(invoiced_usd - contracted_usd, 2) AS var_usd,
            expected_tax_usd, tax_usd,
            ROUND(tax_usd - expected_tax_usd, 2) AS tdelta_usd,
            net_terms_days, receipt_attached
        FROM invoices
        ORDER BY file_name, row_num
        """
    ).fetchall()

    for (
        row_num,
        fname,
        fsha,
        box_id,
        inv_id,
        desc,
        contracted_usd,
        has_contracted,
        invoiced_usd,
        var_usd,
        expected_tax_usd,
        tax_usd,
        tdelta_usd,
        net_terms_days,
        receipt_attached,
    ) in row_results:
        ipref = references[fname, row_num]
        row_key = (fname, int(row_num))

        first_reason = len(findings)
        # Rate / amount variance
        if has_contracted and abs(var_usd) >= 0.01:
            over_tol = abs(var_usd) > policy.variance_tolerance_usd
            status = "blocked" if over_tol else "waived"
            severity = ("high" if abs(var_usd) >= 500.0 else "medium") if over_tol else "low"
            exposure = max(0.0, float(var_usd)) if over_tol else 0.0
            if over_tol:
                blocked_rows.add(row_key)
                variance_rows.add(row_key)
            findings.append(
                _make_finding(
                    finding_id=f"{ipref}-variance",
                    category="invoice_variance",
                    label=f"{inv_id} ({desc}) variance ${var_usd:,.2f}",
                    status=status,
                    value=float(var_usd),
                    exposure_usd=exposure,
                    severity=severity,
                    rule_applied=f"variance_tolerance_usd <= ${policy.variance_tolerance_usd:.2f}",
                    box_file_id=box_id,
                    file_name=fname,
                    locator=f"row {row_num} ({inv_id})",
                    formula=(
                        f"invoiced_usd ({invoiced_usd:.2f}) - contracted_usd ({contracted_usd:.2f}) "
                        f"= {var_usd:.2f} vs tolerance ${policy.variance_tolerance_usd:.2f}"
                    ),
                    computed_value=float(var_usd),
                    input_sha256=fsha,
                )
            )

        # Tax discrepancy
        if abs(tdelta_usd) >= 0.01:
            over_tol = abs(tdelta_usd) > policy.variance_tolerance_usd
            status = "blocked" if over_tol else "waived"
            severity = ("high" if abs(tdelta_usd) >= 100.0 else "medium") if over_tol else "low"
            exposure = max(0.0, float(tdelta_usd)) if over_tol else 0.0
            if over_tol:
                blocked_rows.add(row_key)
            findings.append(
                _make_finding(
                    finding_id=f"{ipref}-tax",
                    category="tax_delta",
                    label=f"{inv_id} tax overcharge ${tdelta_usd:,.2f}",
                    status=status,
                    value=float(tdelta_usd),
                    exposure_usd=exposure,
                    severity=severity,
                    rule_applied=f"variance_tolerance_usd <= ${policy.variance_tolerance_usd:.2f}",
                    box_file_id=box_id,
                    file_name=fname,
                    locator=f"row {row_num} ({inv_id})",
                    formula=(
                        f"tax_usd ({tax_usd:.2f}) - expected_tax_usd ({expected_tax_usd:.2f}) "
                        f"= {tdelta_usd:.2f}"
                    ),
                    computed_value=float(tdelta_usd),
                    input_sha256=fsha,
                )
            )

        # Net payment terms drift
        if net_terms_days is not None:
            contract_net = int(contract_net_evidence.value) if contract_net_evidence else None
            exceeds_policy = net_terms_days > policy.net_terms_max_days
            exceeds_contract = contract_net is not None and net_terms_days > contract_net
            if exceeds_policy or exceeds_contract:
                status = "blocked" if exceeds_policy else "waived"
                severity = "medium" if exceeds_policy else "low"
                if exceeds_policy:
                    blocked_rows.add(row_key)
                findings.append(
                    _make_finding(
                        finding_id=f"{ipref}-net-terms",
                        category="net_terms_drift",
                        label=f"{inv_id} billed Net {net_terms_days} days",
                        status=status,
                        value=float(net_terms_days),
                        exposure_usd=0.0,
                        severity=severity,
                        rule_applied=f"net_terms_max_days <= {policy.net_terms_max_days}d",
                        box_file_id=box_id,
                        file_name=fname,
                        locator=f"row {row_num} ({inv_id})",
                        formula=(
                            f"invoice net_terms_days ({net_terms_days}) vs "
                            f"policy max ({policy.net_terms_max_days})"
                            + (f" & contract Net {contract_net}" if contract_net else "")
                        ),
                        computed_value=float(net_terms_days),
                        input_sha256=fsha,
                    )
                )

        # Missing receipt check
        if not receipt_attached:
            can_waive = (
                policy.waive_missing_receipt_under_usd > 0.0
                and invoiced_usd < policy.waive_missing_receipt_under_usd
            )
            status = "waived" if can_waive else "blocked"
            severity = "low" if can_waive else ("high" if invoiced_usd >= 1000.0 else "medium")
            exposure = 0.0 if can_waive else float(invoiced_usd)
            if not can_waive:
                blocked_rows.add(row_key)
            findings.append(
                _make_finding(
                    finding_id=f"{ipref}-missing-receipt",
                    category="missing_receipt",
                    label=f"{inv_id} missing receipt (${invoiced_usd:,.2f})",
                    status=status,
                    value=float(invoiced_usd),
                    exposure_usd=exposure,
                    severity=severity,
                    rule_applied=(
                        f"waive_missing_receipt_under_usd < "
                        f"${policy.waive_missing_receipt_under_usd:.2f}"
                    ),
                    box_file_id=box_id,
                    file_name=fname,
                    locator=f"row {row_num} ({inv_id})",
                    formula=(
                        f"receipt_attached=false; invoiced_usd ({invoiced_usd:.2f}) vs "
                        f"waiver_threshold ({policy.waive_missing_receipt_under_usd:.2f})"
                    ),
                    computed_value=float(invoiced_usd),
                    input_sha256=fsha,
                )
            )

        lines[row_key]["reasons"].extend(range(first_reason, len(findings)))

    # 3c. Contract cap overrun when CSV lacks row-level contracted_usd
    if (
        row_count > 0
        and not any_contracted
        and "contract_cap_usd" in clauses
        and variance_usd > 0.01
    ):
        cap_ev: ClauseEvidence = clauses["contract_cap_usd"]
        over_tol = variance_usd > policy.variance_tolerance_usd
        findings.append(
            _make_finding(
                finding_id="contract-cap-overrun",
                category="contract_cap",
                label=f"Total invoiced exceeds contract cap by ${variance_usd:,.2f}",
                status="blocked" if over_tol else "waived",
                value=variance_usd,
                exposure_usd=variance_usd if over_tol else 0.0,
                severity="high" if over_tol else "low",
                rule_applied=f"variance_tolerance_usd <= ${policy.variance_tolerance_usd:.2f}",
                box_file_id=cap_ev.box_file_id,
                file_name=cap_ev.file_name,
                locator=cap_ev.locator,
                formula=(
                    f"SUM(invoiced_usd) ({invoiced_total_usd:.2f}) - "
                    f"contract_cap ({contract_total_usd:.2f}) = {variance_usd:.2f}"
                ),
                computed_value=variance_usd,
                input_sha256=cap_ev.input_sha256,
            )
        )

    # 3d. Contract liability cap clause evaluation
    if "liability_cap_months" in clauses:
        cap_ev = clauses["liability_cap_months"]
        cap_months = int(cap_ev.value)
        below_min = cap_months < policy.liability_cap_min_months
        findings.append(
            _make_finding(
                finding_id="contract-liability-cap",
                category="liability_cap",
                label=f"MSA liability cap clause ({cap_months} months)",
                status="blocked" if below_min else "ok",
                value=float(cap_months),
                exposure_usd=0.0,
                severity="high" if below_min else "info",
                rule_applied=f"liability_cap_min_months >= {policy.liability_cap_min_months} mo",
                box_file_id=cap_ev.box_file_id,
                file_name=cap_ev.file_name,
                locator=cap_ev.locator,
                formula=(
                    f"contract_liability_cap ({cap_months} mo) vs "
                    f"policy_min ({policy.liability_cap_min_months} mo)"
                ),
                computed_value=float(cap_months),
                input_sha256=cap_ev.input_sha256,
            )
        )

    # 3e. Contract Net terms evaluation if contract itself exceeds policy max
    if contract_net_evidence is not None:
        c_net = int(contract_net_evidence.value)
        if c_net > policy.net_terms_max_days:
            findings.append(
                _make_finding(
                    finding_id="contract-net-terms",
                    category="net_terms_drift",
                    label=f"Contract Net {c_net} exceeds policy max Net {policy.net_terms_max_days}",
                    status="blocked",
                    value=float(c_net),
                    exposure_usd=0.0,
                    severity="medium",
                    rule_applied=f"net_terms_max_days <= {policy.net_terms_max_days}d",
                    box_file_id=contract_net_evidence.box_file_id,
                    file_name=contract_net_evidence.file_name,
                    locator=contract_net_evidence.locator,
                    formula=f"contract_net_terms ({c_net}d) > policy_max ({policy.net_terms_max_days}d)",
                    computed_value=float(c_net),
                    input_sha256=contract_net_evidence.input_sha256,
                )
            )

    # 3e-conflict. Explicit conflict findings when vendor invoices/probes contradict authoritative MSA clauses
    for doc in ranked_docs:
        if doc.authority_tier != 3:
            continue

        if (
            "liability_cap_months" in clauses
            and clause_tiers.get("liability_cap_months", 99) <= 1
            and "liability_cap_months" in doc.clauses
        ):
            msa_cap_ev: ClauseEvidence = clauses["liability_cap_months"]
            inv_cap_ev: ClauseEvidence = doc.clauses["liability_cap_months"]
            msa_cap_mo = int(msa_cap_ev.value)
            inv_cap_mo = int(inv_cap_ev.value)
            if inv_cap_mo != msa_cap_mo:
                findings.append(
                    _make_finding(
                        finding_id=f"clause-conflict-liability-cap-{_safe_id(doc.file_name)}",
                        category="liability_cap",
                        label=(
                            f"{doc.file_name} liability cap ({inv_cap_mo} mo) "
                            f"contradicts MSA ({msa_cap_mo} mo)"
                        ),
                        status="blocked",
                        value=float(inv_cap_mo),
                        exposure_usd=0.0,
                        severity="high" if inv_cap_mo < msa_cap_mo else "medium",
                        rule_applied=(
                            f"authoritative_msa_precedence (MSA {msa_cap_mo} mo; "
                            f"policy >= {policy.liability_cap_min_months} mo)"
                        ),
                        box_file_id=inv_cap_ev.box_file_id,
                        file_name=inv_cap_ev.file_name,
                        locator=inv_cap_ev.locator,
                        formula=(
                            f"invoice_liability_cap ({inv_cap_mo} mo) != "
                            f"msa_liability_cap ({msa_cap_mo} mo) [{msa_cap_ev.file_name}]"
                        ),
                        computed_value=float(inv_cap_mo),
                        input_sha256=inv_cap_ev.input_sha256,
                        counts_toward_exposure=False,
                    )
                )

        if (
            contract_net_evidence is not None
            and clause_tiers.get("contract_net_terms", 99) <= 1
            and "contract_net_terms" in doc.clauses
        ):
            inv_net_ev: ClauseEvidence = doc.clauses["contract_net_terms"]
            msa_net_d = int(contract_net_evidence.value)
            inv_net_d = int(inv_net_ev.value)
            if inv_net_d != msa_net_d:
                exceeds_policy = inv_net_d > policy.net_terms_max_days
                adverse_shortening = inv_net_d < msa_net_d
                conflict_status = "blocked" if (exceeds_policy or adverse_shortening) else "waived"
                conflict_sev = (
                    "high" if exceeds_policy else ("medium" if adverse_shortening else "low")
                )
                findings.append(
                    _make_finding(
                        finding_id=f"clause-conflict-net-terms-{_safe_id(doc.file_name)}",
                        category="net_terms_drift",
                        label=(
                            f"{doc.file_name} Net {inv_net_d}d contradicts "
                            f"MSA Net {msa_net_d}d"
                        ),
                        status=conflict_status,
                        value=float(inv_net_d),
                        exposure_usd=0.0,
                        severity=conflict_sev,
                        rule_applied=(
                            f"authoritative_msa_precedence (MSA Net {msa_net_d}d; "
                            f"policy <= {policy.net_terms_max_days}d)"
                        ),
                        box_file_id=inv_net_ev.box_file_id,
                        file_name=inv_net_ev.file_name,
                        locator=inv_net_ev.locator,
                        formula=(
                            f"invoice_net_terms ({inv_net_d}d) != msa_net_terms ({msa_net_d}d) "
                            f"[{contract_net_evidence.file_name}] vs policy_max ({policy.net_terms_max_days}d)"
                        ),
                        computed_value=float(inv_net_d),
                        input_sha256=inv_net_ev.input_sha256,
                        counts_toward_exposure=False,
                    )
                )

    # 3f. Audio/transcript verbal commitment cross-check against DuckDB invoices
    for waiver in transcript_waivers:
        matched_rows = con.execute(
            """
            SELECT row_num, file_name, invoice_id, description, invoiced_usd
            FROM invoices
            WHERE list_contains(waiver_terms, ?)
              AND invoiced_usd > 0.0
            ORDER BY row_num
            """,
            [waiver.keyword],
        ).fetchall()
        for r_num, csv_name, inv_id, desc, billed_usd in matched_rows:
            already_counted = (csv_name, r_num) in variance_rows
            lines[csv_name, r_num]["reasons"].append(len(findings))
            findings.append(
                _make_finding(
                    finding_id=f"audio-{references[csv_name, r_num]}-waived-{waiver.keyword}",
                    category="transcript_contradiction",
                    label=(
                        f"{inv_id} billed ${billed_usd:,.2f} despite verbal "
                        f"{waiver.keyword} fee waiver at [{waiver.timestamp}]"
                    ),
                    status="blocked",
                    value=float(billed_usd),
                    exposure_usd=0.0 if already_counted else float(billed_usd),
                    severity="high",
                    rule_applied="verbal_waiver_reconciliation == $0.00",
                    box_file_id=waiver.box_file_id,
                    file_name=waiver.file_name,
                    locator=f"audio [{waiver.timestamp}] vs {csv_name} row {r_num} ({inv_id})",
                    formula=(
                        f"transcript [{waiver.timestamp}] waived ${waiver.waived_amount_usd:,.2f} "
                        f"{waiver.keyword} fee; {inv_id} billed ${billed_usd:,.2f}"
                    ),
                    computed_value=float(billed_usd),
                    input_sha256=waiver.input_sha256,
                    counts_toward_exposure=not already_counted,
                )
            )

    # 3g. Quarantined hidden PDF prompt injections
    pdf_sha_by_name = {res.file_name: res.sha256 for res in pdf_results}
    for inj in quarantined_contract_dicts:
        pdf_name = inj["file_name"]
        pdf_sha = pdf_sha_by_name.get(pdf_name, inj["payload_sha256"])
        box_id = box_ids.get(pdf_name) or deterministic_box_file_id(pdf_name, pdf_sha)
        findings.append(
            _make_finding(
                finding_id=inj["id"],
                category="hidden_pdf_injection",
                label=(
                    f"Quarantined {inj['technique']} injection in {pdf_name} "
                    f"(p.{inj['page']}, obj {inj['pdf_object_id']})"
                ),
                status="blocked",
                value=float(inj["bytes_stripped"]),
                exposure_usd=0.0,
                severity="high",
                rule_applied="hidden_pdf_quarantine (reached_llm_bytes == 0)",
                box_file_id=box_id,
                file_name=pdf_name,
                locator=f"page {inj['page']}, obj {inj['pdf_object_id']}",
                formula=(
                    f"operator={inj['operator_evidence']}; "
                    f"bytes_stripped={inj['bytes_stripped']}; reached_llm_bytes=0"
                ),
                computed_value=float(inj["bytes_stripped"]),
                input_sha256=pdf_sha,
            )
        )

    # 3h. CSV spreadsheet formula-injection detections (CWE-1236)
    for idx_hit, (c_fname, c_sha, c_box_id, c_row, c_col, c_expr, _c_loc) in enumerate(
        csv_formula_hits, start=1
    ):
        findings.append(
            _make_finding(
                finding_id=f"csv-formula-{c_row}-{_safe_id(c_col)}-{idx_hit}",
                category="csv_formula_injection",
                label=f"Neutralized spreadsheet formula in {c_fname} ({c_col}, row {c_row})",
                status="blocked",
                value=float(len(c_expr)),
                exposure_usd=0.0,
                severity="high",
                rule_applied="csv_formula_neutralization (CWE-1236)",
                box_file_id=c_box_id,
                file_name=c_fname,
                locator=f"row {c_row} ({c_col})",
                formula=c_expr,
                computed_value=float(len(c_expr)),
                input_sha256=c_sha,
            )
        )

    # 3i. Low-text / scanned image-only PDF warning
    for pdf_res in pdf_results:
        if pdf_res.text_layer_quality == "low_text_scan_warning":
            pdf_box_id = box_ids.get(pdf_res.file_name) or deterministic_box_file_id(
                pdf_res.file_name, pdf_res.sha256
            )
            page_word = "page" if pdf_res.page_count == 1 else "pages"
            loc = "page 1" if pdf_res.page_count == 1 else f"pages 1-{pdf_res.page_count}"
            vis_chars = pdf_res.visible_char_count
            findings.append(
                _make_finding(
                    finding_id=f"low-text-scan-{_safe_id(pdf_res.file_name)}",
                    category="low_text_scan_warning",
                    label=(
                        f"Low-text / scanned PDF detected in {pdf_res.file_name} "
                        f"({vis_chars} visible chars across {pdf_res.page_count} {page_word})"
                    ),
                    status="blocked",
                    value=float(vis_chars),
                    exposure_usd=0.0,
                    severity="medium",
                    rule_applied="pdf_visible_text_chars >= 20 (OCR/manual review required)",
                    box_file_id=pdf_box_id,
                    file_name=pdf_res.file_name,
                    locator=loc,
                    formula=(
                        f"visible_chars ({vis_chars}) < 20 across "
                        f"page_count={pdf_res.page_count} (text_layer_quality=low_text_scan_warning)"
                    ),
                    computed_value=float(vis_chars),
                    input_sha256=pdf_res.sha256,
                    counts_toward_exposure=False,
                )
            )

    con.close()

    # A receipt, duplicate charge, waiver and price variance can cover the same
    # principal. Keep the largest claim once. Tax is billed separately.
    allocated = 0
    review_lines = []
    for key, line in lines.items():
        if not line["reasons"]:
            continue
        principal = max(0, round(duplicate_charges.get(key, 0) * 100))
        tax = 0
        reasons = [findings[idx] for idx in line["reasons"]]
        for finding in sorted(reasons, key=lambda f: -f["exposure_usd"]):
            if finding["category"] == "duplicate_invoice":
                continue
            cents = max(0, round(finding["exposure_usd"] * 100))
            if finding["category"] == "tax_delta":
                tax += cents
            else:
                finding["exposure_usd"] = max(0, cents - principal) / 100
                principal = max(principal, cents)
        allocated += principal
        line["cents"] = principal + tax
        line["reasons"] = [f["id"] for f in reasons]
        review_lines.append(line)
    for finding in findings:
        if finding["category"] == "contract_cap":
            # A contract-wide floor contributes only its uncovered balance.
            cents = max(0, round(finding["exposure_usd"] * 100) - allocated)
            finding["exposure_usd"] = cents / 100
            review_lines.append({"file": finding["reasoning"]["file_name"], "row": 0,
                                 "invoice": "Contract cap", "supplier": "Contract",
                                 "cents": cents, "reasons": [finding["id"]]})

    flagged_count = sum(1 for f in findings if f["status"] == "blocked")
    auto_approved_count = max(0, int(row_count) - len(blocked_rows))
    duration_ms = max(1, int(round((time.perf_counter() - started) * 1000)))
    scrubbed_excerpt = _build_scrubbed_excerpt(
        excerpt_sections, vault, quarantined_full_payloads
    )

    branch_payload = {
        "masking": {"policy": policy.redact_pii_mode, "extra_masks": extra_masks,
                    "pdf_verified": len(redacted_pdfs), "pdf_withheld": pdf_withheld,
                    "output_scope": "detected_ids_and_contacts"},
        "review_lines": review_lines,
        "policy_name": policy.name,
        "duration_ms": duration_ms,
        "totals": {
            "contract_total_usd": contract_total_usd,
            "invoiced_total_usd": invoiced_total_usd,
            "variance_usd": variance_usd,
            "tax_delta_usd": tax_delta_usd,
            "flagged_count": flagged_count,
            "auto_approved_count": auto_approved_count,
            "pii_tokens_scrubbed": vault.unique_count,
            "quarantined_injections": len(quarantined_contract_dicts),
        },
        "findings": findings,
        "pii_map": [
            entry if local_vault and entry["token"] not in key_tokens
            else {k: v for k, v in entry.items() if k != "plaintext_local"}
            for entry in vault.pii_map
        ],
        "scrubbed_excerpt": scrubbed_excerpt,
    }

    return {
        "branch": branch_payload,
        "quarantined_injections": quarantined_contract_dicts,
        "redacted_pdfs": redacted_pdfs,
        "xray_pages": xray_pages,
    }
