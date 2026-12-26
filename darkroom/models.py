"""Shared data contracts and utilities for the Forkline air-gapped darkroom."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

RESULT_START_MARKER = "<<<FORKLINE_RESULT_START>>>"
RESULT_END_MARKER = "<<<FORKLINE_RESULT_END>>>"
ARTIFACTS_B64_START_MARKER = "<<<FORKLINE_ARTIFACTS_B64_START>>>"
ARTIFACTS_B64_END_MARKER = "<<<FORKLINE_ARTIFACTS_B64_END>>>"
MAX_ARTIFACTS_B64_BYTES = 12 * 1024 * 1024

RedactPiiMode = Literal["strict", "standard", "off"]
VALID_REDACT_PII_MODES: tuple[str, ...] = ("strict", "standard", "off")

AUDIO_EXTENSIONS = {".m4a", ".wav", ".mp3", ".ogg", ".flac"}
TEXT_EXTENSIONS = {".md", ".txt"}


def normalize_redact_pii_mode(raw: Any) -> RedactPiiMode:
    """Validate and normalize redact_pii_mode to strict | standard | off."""
    val = str(raw if raw is not None else "strict").strip().lower()
    if not val:
        return "strict"
    if val in VALID_REDACT_PII_MODES:
        return val  # type: ignore[return-value]
    if val == "minimal":
        return "standard"
    raise ValueError(
        f"Invalid redact_pii_mode {raw!r}; expected one of 'strict', 'standard', 'off'"
    )


@dataclass(frozen=True)
class PolicyConfig:
    """Policy parameters controlling deterministic evaluation and redaction."""

    name: str = "Strict Audit"
    net_terms_max_days: int = 30
    variance_tolerance_usd: float = 0.0
    liability_cap_min_months: int = 12
    waive_missing_receipt_under_usd: float = 0.0
    redact_pii_mode: RedactPiiMode = "strict"
    custom_regex: str = ""
    allowlist_terms: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "redact_pii_mode",
            normalize_redact_pii_mode(self.redact_pii_mode),
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PolicyConfig":
        raw_allow = data.get("allowlist_terms") or []
        if isinstance(raw_allow, str):
            raw_allow = [raw_allow]
        return cls(
            name=str(data.get("name") or "Unnamed Policy"),
            net_terms_max_days=int(data.get("net_terms_max_days", 30)),
            variance_tolerance_usd=float(data.get("variance_tolerance_usd", 0.0)),
            liability_cap_min_months=int(data.get("liability_cap_min_months", 12)),
            waive_missing_receipt_under_usd=float(
                data.get("waive_missing_receipt_under_usd", 0.0)
            ),
            redact_pii_mode=normalize_redact_pii_mode(data.get("redact_pii_mode", "strict")),
            custom_regex=str(data.get("custom_regex") or ""),
            allowlist_terms=tuple(str(item) for item in raw_allow if str(item).strip()),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "PolicyConfig":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Policy file {path} must contain a JSON object")
        return cls.from_dict(raw)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "net_terms_max_days": self.net_terms_max_days,
            "variance_tolerance_usd": self.variance_tolerance_usd,
            "liability_cap_min_months": self.liability_cap_min_months,
            "waive_missing_receipt_under_usd": self.waive_missing_receipt_under_usd,
            "redact_pii_mode": self.redact_pii_mode,
            "custom_regex": self.custom_regex,
            "allowlist_terms": list(self.allowlist_terms),
        }


def sha256_bytes(data: bytes) -> str:
    """Return hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Return hex SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Stream-hash a file on disk."""
    hasher = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def classify_kind(path: Path) -> str:
    """Map file extension to contract kind enum."""
    ext = path.suffix.lower()
    if ext == ".pdf":
        return "pdf"
    if ext == ".csv":
        return "csv"
    if ext in TEXT_EXTENSIONS:
        return "md"
    if ext in AUDIO_EXTENSIONS:
        return "audio"
    return "other"


def deterministic_box_file_id(file_name: str, file_sha256: str) -> str:
    """Return deterministic fallback Box file ID when no gateway metadata map is attached."""
    digest = sha256_text(f"{file_name}:{file_sha256}")[:12]
    return f"box_{digest}"


def build_input_manifest(
    inputs_dir: Path,
    box_id_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Build deterministic sorted manifest for all visible input files."""
    manifest: list[dict[str, Any]] = []
    if not inputs_dir.exists():
        return manifest

    files = sorted(
        (p for p in inputs_dir.iterdir() if p.is_file() and not p.name.startswith(".")),
        key=lambda p: p.name.lower(),
    )
    for file_path in files:
        digest = sha256_file(file_path)
        entry: dict[str, Any] = {
            "name": file_path.name,
            "bytes": file_path.stat().st_size,
            "sha256": digest,
            "kind": classify_kind(file_path),
        }
        if box_id_map and file_path.name in box_id_map:
            entry["box_file_id"] = str(box_id_map[file_path.name])
        manifest.append(entry)
    return manifest


def load_optional_box_id_map(inputs_dir: Path) -> dict[str, str]:
    """Load optional sidecar `.forkline_meta.json` mapping filenames to Box file IDs."""
    meta_path = inputs_dir / ".forkline_meta.json"
    if not meta_path.is_file():
        return {}
    try:
        payload = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if isinstance(payload, dict):
        mapping = payload.get("box_file_ids", payload)
        if isinstance(mapping, dict):
            return {str(k): str(v) for k, v in mapping.items() if isinstance(v, str)}
    return {}
