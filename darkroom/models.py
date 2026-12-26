"""Shared data contracts and utilities for the Forkline air-gapped darkroom."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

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
        return cast(RedactPiiMode, val)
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


def normalize_bbox_pct(
    x0: float,
    top: float,
    x1: float,
    bottom: float,
    width_pt: float,
    height_pt: float,
) -> tuple[float, float, float, float]:
    """Convert top-down PDF point bounds into strictly clamped `[0, 100]` percentages."""
    w_page = max(float(width_pt), 1.0)
    h_page = max(float(height_pt), 1.0)
    cx0 = min(max(float(x0), 0.0), w_page - 0.5)
    ctop = min(max(float(top), 0.0), h_page - 0.5)
    cx1 = min(max(float(x1), cx0 + 0.5), w_page)
    cbot = min(max(float(bottom), ctop + 0.4), h_page)

    x_pct = min(round((cx0 / w_page) * 100.0, 2), 99.9)
    y_pct = min(round((ctop / h_page) * 100.0, 2), 99.95)
    raw_w = ((cx1 - cx0) / w_page) * 100.0
    raw_h = ((cbot - ctop) / h_page) * 100.0
    w_pct = round(min(100.0 - x_pct, max(raw_w, 0.1)), 2)
    h_pct = round(min(100.0 - y_pct, max(raw_h, 0.05)), 2)
    if x_pct + w_pct > 100.0:
        w_pct = round(max(0.05, 100.0 - x_pct), 2)
    if y_pct + h_pct > 100.0:
        h_pct = round(max(0.05, 100.0 - y_pct), 2)
    return x_pct, y_pct, w_pct, h_pct


@dataclass
class QuarantinedInjection:
    """Single quarantined hidden PDF payload receipt."""

    id: str
    file_name: str
    page: int
    pdf_object_id: str
    technique: str
    operator_evidence: str
    payload_sha256: str
    payload_preview: str
    bytes_stripped: int
    reached_llm_bytes: int = 0
    page_count: int = 1
    full_payload: str = field(default="", repr=False)

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "file_name": self.file_name,
            "page": self.page,
            "page_count": int(self.page_count),
            "pdf_object_id": self.pdf_object_id,
            "technique": self.technique,
            "operator_evidence": self.operator_evidence,
            "payload_sha256": self.payload_sha256,
            "payload_preview": self.payload_preview,
            "bytes_stripped": self.bytes_stripped,
            "reached_llm_bytes": 0,
        }

    def to_snapshot_dict(self) -> dict[str, Any]:
        data = self.to_contract_dict()
        data["full_payload"] = self.full_payload
        return data

    @classmethod
    def from_snapshot_dict(cls, data: dict[str, Any]) -> "QuarantinedInjection":
        return cls(
            id=str(data["id"]),
            file_name=str(data["file_name"]),
            page=int(data["page"]),
            pdf_object_id=str(data["pdf_object_id"]),
            technique=str(data["technique"]),
            operator_evidence=str(data["operator_evidence"]),
            payload_sha256=str(data["payload_sha256"]),
            payload_preview=str(data["payload_preview"]),
            bytes_stripped=int(data["bytes_stripped"]),
            reached_llm_bytes=0,
            page_count=int(data.get("page_count", 1)),
            full_payload=str(data.get("full_payload") or data.get("payload_preview") or ""),
        )


@dataclass
class RawLineGeometry:
    """Single visible PDF text line with exact per-character pdfplumber bounding boxes."""

    text: str
    char_boxes: list[list[float] | None]

    def to_snapshot_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "char_boxes": self.char_boxes,
        }

    @classmethod
    def from_snapshot_dict(cls, data: dict[str, Any]) -> "RawLineGeometry":
        return cls(
            text=str(data.get("text") or ""),
            char_boxes=list(data.get("char_boxes") or []),
        )


@dataclass
class HiddenBlockGeometry:
    """Normalized hidden-layer injection overlay block with real PDF evidence metadata."""

    id: str
    x_pct: float
    y_pct: float
    w_pct: float
    h_pct: float
    text: str
    technique: str
    operator: str
    pdf_object_id: str
    payload_sha256: str = ""

    def to_block_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "x_pct": self.x_pct,
            "y_pct": self.y_pct,
            "w_pct": self.w_pct,
            "h_pct": self.h_pct,
            "text": self.text,
            "layer": "hidden_injection",
            "technique": self.technique,
            "operator": self.operator,
            "pdf_object_id": self.pdf_object_id,
            "payload_sha256": self.payload_sha256,
        }

    @classmethod
    def from_snapshot_dict(cls, data: dict[str, Any]) -> "HiddenBlockGeometry":
        return cls(
            id=str(data["id"]),
            x_pct=float(data["x_pct"]),
            y_pct=float(data["y_pct"]),
            w_pct=float(data["w_pct"]),
            h_pct=float(data["h_pct"]),
            text=str(data.get("text") or ""),
            technique=str(data.get("technique") or ""),
            operator=str(data.get("operator") or ""),
            pdf_object_id=str(data.get("pdf_object_id") or ""),
            payload_sha256=str(data.get("payload_sha256") or ""),
        )


@dataclass
class PdfPageGeometry:
    """Per-page PDF layout dimensions, visible character lines, and hidden-layer boxes."""

    page: int
    width_pt: float
    height_pt: float
    visible_lines: list[RawLineGeometry] = field(default_factory=list)
    hidden_blocks: list[HiddenBlockGeometry] = field(default_factory=list)

    def to_snapshot_dict(self) -> dict[str, Any]:
        return {
            "page": self.page,
            "width_pt": self.width_pt,
            "height_pt": self.height_pt,
            "visible_lines": [line.to_snapshot_dict() for line in self.visible_lines],
            "hidden_blocks": [blk.to_block_dict() for blk in self.hidden_blocks],
        }

    @classmethod
    def from_snapshot_dict(cls, data: dict[str, Any]) -> "PdfPageGeometry":
        return cls(
            page=int(data["page"]),
            width_pt=float(data["width_pt"]),
            height_pt=float(data["height_pt"]),
            visible_lines=[
                RawLineGeometry.from_snapshot_dict(item)
                for item in (data.get("visible_lines") or [])
            ],
            hidden_blocks=[
                HiddenBlockGeometry.from_snapshot_dict(item)
                for item in (data.get("hidden_blocks") or [])
            ],
        )


@dataclass
class PdfInspectionResult:
    """Complete dual-parser inspection output for a single PDF document."""

    file_name: str
    sha256: str
    page_count: int
    clean_pages: list[str]
    quarantined_injections: list[QuarantinedInjection]
    page_geometries: list[PdfPageGeometry] = field(default_factory=list)

    @property
    def clean_text(self) -> str:
        return "\n\n".join(page for page in self.clean_pages if page.strip())

    @property
    def visible_char_count(self) -> int:
        return len(" ".join(self.clean_text.split()))

    @property
    def text_layer_quality(self) -> str:
        if self.page_count > 0 and self.visible_char_count < 20:
            return "low_text_scan_warning"
        return "ok"

    @property
    def total_bytes_stripped(self) -> int:
        return sum(item.bytes_stripped for item in self.quarantined_injections)

    def to_snapshot_dict(self) -> dict[str, Any]:
        return {
            "file_name": self.file_name,
            "sha256": self.sha256,
            "page_count": self.page_count,
            "clean_pages": list(self.clean_pages),
            "quarantined_injections": [
                inj.to_snapshot_dict() for inj in self.quarantined_injections
            ],
            "page_geometries": [
                pg.to_snapshot_dict() for pg in self.page_geometries
            ],
        }

    @classmethod
    def from_snapshot_dict(cls, data: dict[str, Any]) -> "PdfInspectionResult":
        return cls(
            file_name=str(data["file_name"]),
            sha256=str(data["sha256"]),
            page_count=int(data["page_count"]),
            clean_pages=[str(p) for p in (data.get("clean_pages") or [])],
            quarantined_injections=[
                QuarantinedInjection.from_snapshot_dict(item)
                for item in (data.get("quarantined_injections") or [])
            ],
            page_geometries=[
                PdfPageGeometry.from_snapshot_dict(item)
                for item in (data.get("page_geometries") or [])
            ],
        )
