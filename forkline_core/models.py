"""Pydantic contracts and security sanitizers matching contracts/schema.md v1.0."""

from __future__ import annotations

import csv
import io
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

try:
    import re._parser as _re_parser  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    import sre_parse as _re_parser  # type: ignore[no-redef]

RunMode = Literal["single", "ab_diff", "exfil_probe"]
BranchKey = Literal["a", "b"]
ExportFormat = Literal["md", "csv", "json", "redacted_pdf"]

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
