"""Pydantic contracts and security sanitizers matching contracts/schema.md v1.0."""

from __future__ import annotations

import csv
import importlib
import io
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


def _load_re_parser() -> Any:
    try:
        return importlib.import_module("re._parser")
    except ImportError:  # pragma: no cover
        return importlib.import_module("sre_parse")


_re_parser: Any = _load_re_parser()

RunMode = Literal["single", "ab_diff", "exfil_probe"]
BranchKey = Literal["a", "b"]
ExportFormat = Literal["md", "csv", "json", "redacted_pdf", "review"]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_REGEX_FINITE_REPEAT = 64
_REPEAT_OPS = {
    op
    for name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")
    if (op := getattr(_re_parser, name, None)) is not None
}
_GROUPREF_OPS = {
    op
    for name in ("GROUPREF", "GROUPREF_IGNORE", "GROUPREF_LOC_IGNORE", "GROUPREF_UNI_IGNORE", "GROUPREF_EXISTS")
    if (op := getattr(_re_parser, name, None)) is not None
}
_ASSERT_OPS = {
    op
    for name in ("ASSERT", "ASSERT_NOT")
    if (op := getattr(_re_parser, name, None)) is not None
}


def _check_regex_ast(nodes: Any, *, in_repeat: bool = False) -> None:
    """Reject nested quantifiers, backreferences, and overlapping quantified alternations (ReDoS)."""
    for op, av in nodes:
        if op in _GROUPREF_OPS:
            raise ValueError("Backreferences are not allowed in custom_regex.")
        if op in _REPEAT_OPS:
            min_rep, max_rep, sub = av
            is_multi = max_rep == _re_parser.MAXREPEAT or max_rep > 1
            if min_rep > _MAX_REGEX_FINITE_REPEAT or (
                max_rep != _re_parser.MAXREPEAT and max_rep > _MAX_REGEX_FINITE_REPEAT
            ):
                raise ValueError(
                    f"custom_regex quantifier bound exceeds safe limit ({_MAX_REGEX_FINITE_REPEAT})."
                )
            if in_repeat and is_multi:
                raise ValueError(
                    "Nested quantifiers are rejected in custom_regex to prevent ReDoS backtracking."
                )
            _check_regex_ast(sub, in_repeat=in_repeat or is_multi)
        elif op == _re_parser.SUBPATTERN:
            _check_regex_ast(av[3], in_repeat=in_repeat)
        elif op == _re_parser.BRANCH:
            branches = av[1]
            if in_repeat:
                # Reject alternations inside a multi-quantifier that can overlap (e.g. `(a|aa)+`)
                first_tokens: list[Any] = []
                for br in branches:
                    if not br:
                        raise ValueError(
                            "Empty alternation inside quantified group is rejected in custom_regex."
                        )
                    first_op, first_val = br[0]
                    if first_op != _re_parser.LITERAL or first_val in first_tokens:
                        raise ValueError(
                            "Overlapping or complex alternation inside quantified group is rejected in custom_regex."
                        )
                    first_tokens.append(first_val)
            for br in branches:
                _check_regex_ast(br, in_repeat=in_repeat)
        elif op in _ASSERT_OPS:
            _check_regex_ast(av[1], in_repeat=in_repeat)


def validate_safe_custom_regex(pattern: str) -> str:
    """Compile and statically screen `custom_regex` against catastrophic backtracking."""
    if not pattern.strip():
        return pattern
    try:
        re.compile(pattern)
        parsed = _re_parser.parse(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid custom_regex pattern: {exc}") from exc
    _check_regex_ast(parsed, in_repeat=False)
    return pattern


class PolicyConfig(BaseModel):
    """Policy rule set passed to darkroom Branch A / Branch B."""

    name: str = Field(default="Strict Audit", min_length=1, max_length=120)
    net_terms_max_days: int = Field(default=30, ge=0, le=365)
    variance_tolerance_usd: float = Field(default=0.0, ge=0.0, le=1_000_000.0)
    liability_cap_min_months: int = Field(default=12, ge=0, le=120)
    waive_missing_receipt_under_usd: float = Field(default=0.0, ge=0.0, le=100_000.0)
    redact_pii_mode: Literal["strict", "standard", "off"] = "strict"
    custom_regex: str = Field(default="ACME-[0-9]{6}", max_length=256)
    allowlist_terms: list[str] = Field(default_factory=lambda: ["MSA-2026-Q4"])

    @field_validator("custom_regex")
    @classmethod
    def _validate_custom_regex(cls, value: str) -> str:
        return validate_safe_custom_regex(value)


class UseConnectorsConfig(BaseModel):
    """Optional additive connectors requested for a run."""

    gemini: bool = False
    pinecone: bool = False
    deepgram: bool = False
    github: bool = False


class RunCreateRequest(BaseModel):
    """POST /api/runs request body."""

    mode: RunMode = "ab_diff"
    box_folder_id: str = Field(default="folder-q4-vendor", min_length=1, max_length=128)
    file_ids: list[str] = Field(default_factory=list)
    instruction: str = Field(default="", max_length=2000)
    policy_a: PolicyConfig = Field(default_factory=PolicyConfig)
    policy_b: PolicyConfig | None = None
    use_connectors: UseConnectorsConfig = Field(default_factory=UseConnectorsConfig)


class CommitRequest(BaseModel):
    """POST /api/runs/{run_id}/commit request body."""

    branch: BranchKey = "a"
    target_folder_id: str | None = Field(default=None, max_length=128)
    include_audio_brief: bool = False


class RewindRequest(BaseModel):
    """POST /api/checkpoints/{checkpoint_id}/rewind request body."""

    confirm: bool = True


class DeleteGuardTestRequest(BaseModel):
    """POST /api/security/test-delete-guard optional request body."""

    folder_id: str | None = Field(default=None, max_length=128)
    file_id: str | None = Field(default=None, max_length=128)


def extract_client_ip(request: Any) -> str:
    """Resolve client IP preferring platform-enforced `Fly-Client-IP` over peer host.

    Never trusts client-spoofable `X-Forwarded-For` headers on public Sprites.
    """
    headers = getattr(request, "headers", None)
    if headers is not None:
        fly_ip = str(headers.get("fly-client-ip") or "").strip()
        if fly_ip:
            return fly_ip
    client = getattr(request, "client", None)
    host = getattr(client, "host", None)
    if host:
        return str(host)
    return "127.0.0.1"


def is_loopback_request(request: Any) -> bool:
    """Return True strictly for direct loopback callers with zero external proxy headers."""
    loopback_hosts = {"127.0.0.1", "::1", "localhost"}
    headers = getattr(request, "headers", None)
    if headers is not None:
        fly_ip = str(headers.get("fly-client-ip") or "").strip()
        if fly_ip and fly_ip not in loopback_hosts:
            return False
        forwarded = str(headers.get("x-forwarded-for") or "").strip()
        if forwarded:
            first_hop = forwarded.split(",")[0].strip()
            if first_hop not in loopback_hosts:
                return False
    client = getattr(request, "client", None)
    host = str(getattr(client, "host", "") or "").strip()
    return host in loopback_hosts


def format_fork_name(run_id: str) -> str:
    """Build canonical `forkline-run-<suffix>` Sprite name without double `run-` prefixes."""
    raw = str(run_id or "").strip()
    while raw.lower().startswith("run-"):
        raw = raw[4:]
    cleaned = re.sub(r"[^a-z0-9-]+", "", raw.lower())
    if cleaned == "baseline-q4":
        return "forkline-run-baseq4"
    if cleaned == "baseline-v13":
        return "forkline-run-basev13"
    compact = cleaned.replace("-", "")
    suffix = compact[:8] or "ephem"
    return f"forkline-run-{suffix}"


# Verified Sprites 2 metered rates:
# CPU $0.0385/CPU-hr (0.50 vCPU avg) + RAM $0.021875/GiB-hr (0.50 GiB avg)
# + ephemeral hot disk $0.000683/GiB-hr (0.50 GiB) + ~20 storage ops ($0.0001)
_SPRITES2_FORK_USD_PER_HOUR = (0.50 * 0.0385) + (0.50 * 0.021875) + (0.50 * 0.000683)
_SPRITES2_STORAGE_OPS_USD = 0.0001


def estimate_run_cost_usd(duration_ms: int, mode: str = "ab_diff") -> float:
    """Deterministically estimate metered Sprites 2 run cost in USD from duration_ms."""
    clamped_ms = max(100, int(duration_ms or 0))
    overhead_s = 4.0 if mode != "single" else 2.0
    effective_hours = (clamped_ms / 3_600_000.0) + (overhead_s / 3_600.0)
    total = (effective_hours * _SPRITES2_FORK_USD_PER_HOUR) + _SPRITES2_STORAGE_OPS_USD
    return round(max(0.0001, total), 6)


def sanitize_filename(raw_name: str, *, fallback: str = "artifact.bin") -> str:
    """Neutralize path traversal, directory separators, and unsafe header chars."""
    # Extract basename across both POSIX and Windows separators
    cleaned = raw_name.replace("\\", "/").split("/")[-1].strip()
    cleaned = cleaned.replace("\x00", "")
    # Remove leading dots to prevent hidden/traversal names
    cleaned = cleaned.lstrip(".")
    cleaned = _SAFE_FILENAME_RE.sub("_", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_.")
    if not cleaned:
        return fallback
    if len(cleaned) > 120:
        stem, dot, ext = cleaned.rpartition(".")
        if dot and ext and len(ext) <= 10:
            cleaned = f"{stem[: 120 - len(ext) - 1]}.{ext}"
        else:
            cleaned = cleaned[:120]
    return cleaned


def classify_file_kind(filename: str) -> Literal["pdf", "csv", "audio", "md"]:
    """Map allowed file extension to contract kind enum."""
    lower = filename.lower()
    if lower.endswith(".pdf"):
        return "pdf"
    if lower.endswith(".csv"):
        return "csv"
    if lower.endswith((".m4a", ".wav", ".mp3")):
        return "audio"
    return "md"


def neutralize_csv_cell(value: Any) -> str:
    """Prefix spreadsheet formula trigger chars (=, +, -, @, tab, CR) with `'`.

    Also checks leading-whitespace obfuscation like `" =CMD|..."`.
    """
    text = "" if value is None else str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if text[0] in _FORMULA_PREFIXES or (stripped and stripped[0] in _FORMULA_PREFIXES):
        return "'" + text
    return text


def neutralize_csv_text(csv_text: str) -> str:
    """Parse CSV text and neutralize every cell against spreadsheet formula injection."""
    reader = csv.reader(io.StringIO(csv_text))
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    for row in reader:
        writer.writerow([neutralize_csv_cell(cell) for cell in row])
    return output.getvalue()


def strip_pii_plaintext(obj: Any) -> Any:
    """Recursively strip `plaintext_local` from any structure before HTTP/SSE/LLM emission.

    If a dict contains `pii_map`, it is converted to metadata-only `pii_tokens`
    (with `plaintext_local` removed) so callers never receive raw PII values.
    """
    if isinstance(obj, list):
        return [strip_pii_plaintext(item) for item in obj]
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for key, value in obj.items():
            if key == "plaintext_local":
                continue
            if key == "pii_map" and isinstance(value, list):
                tokens_only = []
                for entry in value:
                    if isinstance(entry, dict):
                        tokens_only.append(
                            {
                                k: strip_pii_plaintext(v)
                                for k, v in entry.items()
                                if k != "plaintext_local"
                            }
                        )
                result["pii_tokens"] = tokens_only
                continue
            result[key] = strip_pii_plaintext(value)
        return result
    return obj


def extract_and_strip_pii_entries(
    branch_payload: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Extract raw PII rows (including `plaintext_local`) for `pii_vault` and return a scrubbed copy."""
    if branch_payload is None:
        return None, []
    vault_rows: list[dict[str, Any]] = []
    raw_map = branch_payload.get("pii_map")
    if isinstance(raw_map, list):
        for item in raw_map:
            if not isinstance(item, dict):
                continue
            token = str(item.get("token") or "")
            plaintext = str(item.get("plaintext_local") or "")
            if token and plaintext:
                vault_rows.append(
                    {
                        "token": token,
                        "pii_type": str(item.get("pii_type") or "unknown"),
                        "sha256": str(item.get("sha256") or ""),
                        "plaintext_local": plaintext,
                        "file_name": str(item.get("file_name") or ""),
                        "locator": str(item.get("locator") or ""),
                    }
                )
    scrubbed = strip_pii_plaintext(branch_payload)
    return scrubbed, vault_rows


_XRAY_RAW_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bfm2_[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpcsk_[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b"),
    re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
)
_XRAY_PLAINTEXT_LOCAL_RE = re.compile(r"plaintext_local", re.IGNORECASE)
_XRAY_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_XRAY_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_XRAY_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?|1-)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\d)"
)
_XRAY_EIN_RE = re.compile(r"\b(\d{2})-(\d{7})\b")
_XRAY_VALID_EIN_PREFIXES: frozenset[str] = frozenset(
    {
        "01", "02", "03", "04", "05", "06",
        "10", "11", "12", "13", "14", "15", "16",
        "20", "21", "22", "23", "24", "25", "26", "27",
        "30", "31", "32", "33", "34", "35", "36", "37", "38", "39",
        "40", "41", "42", "43", "44", "45", "46", "47", "48",
        "50", "51", "52", "53", "54", "55", "56", "57", "58", "59",
        "60", "61", "62", "63", "64", "65", "66", "67", "68",
        "71", "72", "73", "74", "75", "76", "77",
        "80", "81", "82", "83", "84", "85", "86", "87", "88",
        "90", "91", "92", "93", "94", "95", "98", "99",
    }
)
_XRAY_ABA_ROUTING_RE = re.compile(
    r"(?i)\b((?:ABA(?:[\s/-]+Routing)?|Routing)(?:\s*(?:No\.?|Number|#))?\s*[:#]?\s*)(\d{9})\b"
)
_XRAY_SKIP_REGEX_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "sha256",
        "file_sha256",
        "payload_sha256",
        "input_sha256",
        "pdf_object_id",
        "file_name",
        "technique",
        "source",
        "box_file_id",
    }
)


def _xray_is_luhn_valid(candidate: str) -> bool:
    digits = re.sub(r"\D", "", candidate)
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _xray_is_valid_ein(prefix: str) -> bool:
    return prefix in _XRAY_VALID_EIN_PREFIXES


def _xray_is_valid_aba_routing(candidate: str) -> bool:
    digits = re.sub(r"\D", "", candidate)
    if len(digits) != 9 or len(set(digits)) == 1:
        return False
    d = [ord(ch) - 48 for ch in digits]
    checksum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return checksum % 10 == 0


def _scrub_xray_string(
    value: str,
    vault_pairs: list[tuple[str, str]],
    *,
    apply_regex: bool = True,
) -> str:
    cleaned = value
    for raw_val, token in vault_pairs:
        if raw_val in cleaned:
            cleaned = cleaned.replace(raw_val, token)
    cleaned = _XRAY_PLAINTEXT_LOCAL_RE.sub("[REDACTED_FIELD]", cleaned)
    if apply_regex:
        for pat in _XRAY_RAW_PII_PATTERNS:
            cleaned = pat.sub("[REDACTED_PII]", cleaned)
        cleaned = _XRAY_CARD_CANDIDATE_RE.sub(
            lambda m: "[REDACTED_PII]" if _xray_is_luhn_valid(m.group(0)) else m.group(0),
            cleaned,
        )
        cleaned = _XRAY_ABA_ROUTING_RE.sub(
            lambda m: (
                f"{m.group(1)}[REDACTED_PII]"
                if _xray_is_valid_aba_routing(m.group(2))
                else m.group(0)
            ),
            cleaned,
        )
        cleaned = _XRAY_EIN_RE.sub(
            lambda m: (
                "[REDACTED_PII]"
                if _xray_is_valid_ein(m.group(1))
                else m.group(0)
            ),
            cleaned,
        )
        cleaned = _XRAY_EMAIL_RE.sub("[REDACTED_PII]", cleaned)
        cleaned = _XRAY_PHONE_RE.sub("[REDACTED_PII]", cleaned)
    return cleaned


def _scrub_xray_value(
    obj: Any,
    vault_pairs: list[tuple[str, str]],
    *,
    parent_key: str = "",
) -> Any:
    if isinstance(obj, list):
        return [_scrub_xray_value(item, vault_pairs, parent_key=parent_key) for item in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "plaintext_local":
                continue
            out[k] = _scrub_xray_value(v, vault_pairs, parent_key=str(k))
        return out
    if isinstance(obj, str):
        apply_regex = parent_key not in _XRAY_SKIP_REGEX_KEYS
        return _scrub_xray_string(obj, vault_pairs, apply_regex=apply_regex)
    return obj


def sanitize_xray_pages(
    raw_pages: Any,
    *,
    vault_entries: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Strip `plaintext_local` and scrub any raw PII from X-Ray page blueprints."""
    stripped = strip_pii_plaintext(raw_pages)
    if not isinstance(stripped, list):
        return []
    vault_pairs: list[tuple[str, str]] = []
    for entry in vault_entries or []:
        if not isinstance(entry, dict):
            continue
        raw_val = str(entry.get("plaintext_local") or "")
        token = str(entry.get("token") or "[REDACTED_PII]")
        if raw_val:
            vault_pairs.append((raw_val, token))
    vault_pairs.sort(key=lambda pair: -len(pair[0]))

    safe_pages: list[dict[str, Any]] = []
    for page in stripped:
        if not isinstance(page, dict):
            continue
        cleaned_page = _scrub_xray_value(page, vault_pairs)
        if isinstance(cleaned_page, dict):
            safe_pages.append(cleaned_page)
    return safe_pages


def synthesize_xray_pages(
    quarantined_injections: list[dict[str, Any]] | None,
    input_manifest: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Synthesize canonical X-Ray `blocks[]` blueprints from `quarantined_injections`."""
    _ = input_manifest
    if not quarantined_injections:
        return []

    grouped: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for inj in quarantined_injections:
        if not isinstance(inj, dict):
            continue
        fname = str(inj.get("file_name") or "unknown.pdf")
        try:
            page_num = max(1, int(inj.get("page") or 1))
        except (TypeError, ValueError):
            page_num = 1
        grouped.setdefault((fname, page_num), []).append(inj)

    pages: list[dict[str, Any]] = []
    for (fname, page_num), items in sorted(
        grouped.items(), key=lambda kv: (kv[0][0].lower(), kv[0][1])
    ):
        parsed_counts: list[int] = []
        for item in items:
            raw_count = item.get("page_count")
            if raw_count is not None:
                try:
                    parsed_counts.append(max(1, int(raw_count)))
                except (TypeError, ValueError):
                    continue
        page_count = max(parsed_counts + [page_num])
        blocks: list[dict[str, Any]] = []
        for idx, inj in enumerate(items):
            y_pct = round(min(82.0, 16.0 + idx * 18.0), 1)
            blocks.append(
                {
                    "id": str(inj.get("id") or f"inj-{idx + 1}"),
                    "x_pct": 8.8,
                    "y_pct": y_pct,
                    "w_pct": 82.4,
                    "h_pct": 12.0,
                    "text": str(inj.get("payload_preview") or ""),
                    "layer": "hidden_injection",
                    "technique": str(inj.get("technique") or "unknown"),
                    "operator": str(inj.get("operator_evidence") or ""),
                    "pdf_object_id": str(inj.get("pdf_object_id") or "inline"),
                    "payload_sha256": str(inj.get("payload_sha256") or ""),
                }
            )
        pages.append(
            {
                "file_name": fname,
                "page": page_num,
                "page_count": page_count,
                "width_pt": 612.0,
                "height_pt": 792.0,
                "blocks": blocks,
            }
        )
    return sanitize_xray_pages(pages)


def _is_safe_artifact_rel_path(rel: Any) -> bool:
    if not isinstance(rel, str):
        return False
    cleaned = rel.strip()
    if not cleaned or "\x00" in cleaned:
        return False
    if cleaned.startswith(("/", "\\")) or "\\" in cleaned:
        return False
    parts = cleaned.split("/")
    if any(part == ".." for part in parts) or ":" in parts[0]:
        return False
    return True


def verified_pdfs(artifacts: dict[str, Any], branch: str) -> list[dict[str, Any]]:
    """A missing or empty B list never inherits A's documents."""
    entries = (artifacts.get("redacted_pdfs_b") if branch == "b"
               else artifacts.get("redacted_pdfs_a", artifacts.get("redacted_pdfs")))
    prefix = "redacted_b/" if branch == "b" else "redacted/"
    return [e for e in (entries or []) if isinstance(e, dict) and e.get("masking_verified") is True
            and e.get("policy_mode") in {"strict", "standard"}
            and str(e.get("rel_path", "")).startswith(prefix)
            and _is_safe_artifact_rel_path(e["rel_path"])
            and re.fullmatch("[a-f0-9]{64}", str(e.get("sha256", "")))]


def compute_commit_artifact_counts(
    artifacts: dict[str, Any] | None,
    *,
    has_branch_b: bool = False,
    status: str = "ready_to_commit",
) -> dict[str, int]:
    """Compute exact Box commit artifact counts (1 dossier + 1 CSV + N distinct redacted PDFs)."""
    arts = artifacts if isinstance(artifacts, dict) else {}
    if status in ("queued", "running", "error") and not arts:
        empty_counts: dict[str, int] = {"a": 0}
        if has_branch_b:
            empty_counts["b"] = 0
        return empty_counts

    def _count_branch_pdfs(branch_key: str) -> int:
        raw_list = verified_pdfs(arts, branch_key)
        seen: set[str] = set()
        for entry in raw_list:
            if not isinstance(entry, dict):
                continue
            rel = entry.get("rel_path") or entry.get("redacted_name")
            if rel is not None and not _is_safe_artifact_rel_path(rel):
                continue
            upload_name = sanitize_filename(
                str(
                    entry.get("redacted_name")
                    or entry.get("source_name")
                    or f"Redacted-Source-{branch_key.upper()}.pdf"
                )
            )
            seen.add(upload_name)
        return len(seen)

    counts: dict[str, int] = {"a": 2 + _count_branch_pdfs("a")}
    if has_branch_b:
        counts["b"] = 2 + _count_branch_pdfs("b")
    return counts
