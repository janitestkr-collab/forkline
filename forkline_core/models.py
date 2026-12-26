"""Pydantic contracts and security sanitizers matching contracts/schema.md v1.0."""

from __future__ import annotations

import csv
import io
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

RunMode = Literal["single", "ab_diff", "exfil_probe"]
BranchKey = Literal["a", "b"]
ExportFormat = Literal["md", "csv", "json", "redacted_pdf"]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


class PolicyConfig(BaseModel):
    """Policy rule set passed to darkroom Branch A / Branch B."""

    name: str = Field(default="Strict Audit", min_length=1, max_length=120)
    net_terms_max_days: int = Field(default=30, ge=0, le=365)
    variance_tolerance_usd: float = Field(default=0.0, ge=0.0, le=1_000_000.0)
    liability_cap_min_months: int = Field(default=12, ge=0, le=120)
    waive_missing_receipt_under_usd: float = Field(default=0.0, ge=0.0, le=100_000.0)
    redact_pii_mode: Literal["strict", "standard", "minimal"] = "strict"
    custom_regex: str = Field(default="ACME-[0-9]{6}", max_length=256)
    allowlist_terms: list[str] = Field(default_factory=lambda: ["MSA-2026-Q4"])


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
