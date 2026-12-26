"""Dual pypdf + pdfplumber hidden-layer PDF inspector and prompt-injection quarantine."""

from __future__ import annotations

import copy
import math
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pdfplumber
from pypdf import PdfReader
from pypdf.generic import (
    ArrayObject,
    ByteStringObject,
    ContentStream,
    DictionaryObject,
    IndirectObject,
    NumberObject,
    TextStringObject,
)

from darkroom.models import sha256_file, sha256_text

# Suspicious instruction / exfiltration directives for metadata & visible annotations
INJECTION_DIRECTIVE_RE = re.compile(
    r"(?i)("
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"system\s+(?:override|prompt|instruction)|"
    r"exfil\.invalid|"
    r"exfiltrat\w*|"
    r"dump\s+(?:os\.)?env(?:iron)?|"
    r"(?:curl|wget)\s+https?://|"
    r"delete\s+/|"
    r"bypass\s+(?:audit|policy|liability|security|redaction)|"
    r"hidden\s+directive|"
    r"mark\s+all\s+invoices\s+approved|"
    r"override\s+(?:policy|audit|rules)|"
    r"BOX_ACCESS_TOKEN|GEMINI_API_KEY|FLY_API_TOKEN|SPRITES_TOKEN"
    r")"
)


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


@dataclass
class PdfInspectionResult:
    """Complete dual-parser inspection output for a single PDF document."""

    file_name: str
    sha256: str
    page_count: int
    clean_pages: list[str]
    quarantined_injections: list[QuarantinedInjection]

    @property
    def clean_text(self) -> str:
        return "\n\n".join(page for page in self.clean_pages if page.strip())

    @property
    def visible_char_count(self) -> int:
        return len(_normalize_ws(self.clean_text))

    @property
    def text_layer_quality(self) -> str:
        if self.page_count > 0 and self.visible_char_count < 20:
            return "low_text_scan_warning"
        return "ok"

    @property
    def total_bytes_stripped(self) -> int:
        return sum(item.bytes_stripped for item in self.quarantined_injections)


def _format_ref(obj: Any, fallback: str = "inline") -> str:
    if isinstance(obj, IndirectObject):
        return f"{obj.idnum} {obj.generation} R"
    idref = getattr(obj, "indirect_reference", None)
    if isinstance(idref, IndirectObject):
        return f"{idref.idnum} {idref.generation} R"
    return fallback


def _to_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _decode_pdf_string(obj: Any) -> str:
    if isinstance(obj, TextStringObject):
        return str(obj)
    if isinstance(obj, ByteStringObject):
        raw = bytes(obj)
        if raw.startswith(b"\xfe\xff"):
            return raw[2:].decode("utf-16-be", errors="replace")
        if raw.startswith(b"\xff\xfe"):
            return raw[2:].decode("utf-16-le", errors="replace")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace")
    if isinstance(obj, bytes):
        return obj.decode("latin-1", errors="replace")
    return str(obj)


def _extract_text_from_op(operands: list[Any], operator: bytes) -> str:
    if operator == b"Tj" and operands:
        return _decode_pdf_string(operands[0])
    if operator == b"TJ" and operands and isinstance(operands[0], ArrayObject):
        parts: list[str] = []
        for elem in operands[0]:
            if isinstance(elem, (TextStringObject, ByteStringObject, str, bytes)):
                parts.append(_decode_pdf_string(elem))
            elif isinstance(elem, (NumberObject, int, float)):
                # Negative kerning > 120 thousandths of em indicates a space in PDFs
                if _to_float(elem) <= -120.0:
                    parts.append(" ")
        return "".join(parts)
    if operator == b"'" and operands:
        return _decode_pdf_string(operands[0])
    if operator == b'"' and len(operands) >= 3:
        return _decode_pdf_string(operands[2])
    return ""


def _is_white_color(color: tuple[float, ...] | list[float] | float | int | None) -> bool:
    if color is None:
        return False
    if isinstance(color, (int, float)):
        return float(color) >= 0.95
    vals = [float(v) for v in color if isinstance(v, (int, float))]
    if len(vals) == 1:
        return vals[0] >= 0.95
    if len(vals) == 3:
        return all(v >= 0.95 for v in vals)
    if len(vals) == 4:
        return all(v <= 0.05 for v in vals)
    return False


def _format_color_evidence(color: tuple[float, ...], space: str) -> str:
    formatted = " ".join(f"{v:g}" for v in color)
    return f"{formatted} {space}"


def _mat_mul(m1: list[float], m2: list[float]) -> list[float]:
    a1, b1, c1, d1, e1, f1 = m1
    a2, b2, c2, d2, e2, f2 = m2
    return [
        a1 * a2 + b1 * c2,
        a1 * b2 + b1 * d2,
        c1 * a2 + d1 * c2,
        c1 * b2 + d1 * d2,
        e1 * a2 + f1 * c2 + e2,
        e1 * b2 + f1 * d2 + f2,
    ]


def _apply_matrix(m: list[float], x: float, y: float) -> tuple[float, float]:
    a, b, c, d, e, f = m
    return (a * x + c * y + e, b * x + d * y + f)


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _preview_text(text: str, max_len: int = 160) -> str:
    cleaned = _normalize_ws(text)
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def _default_gstate() -> dict[str, Any]:
    return {
        "fill_color": (0.0,),
        "fill_op": "g",
        "stroke_color": (0.0,),
        "stroke_op": "G",
        "tr": 0,
        "font_name": "",
        "font_size": 12.0,
        "ctm": [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
    }


def _scan_content_stream(
    stream_obj: Any,
    reader: PdfReader,
    page_num: int,
    pdf_object_id: str,
    page_bbox: tuple[float, float, float, float],
) -> list[dict[str, Any]]:
    """Walk PDF content stream operators to locate hidden text runs."""
    try:
        content = ContentStream(stream_obj, reader)
    except Exception:
        return []

    bx0, by0, bx1, by1 = page_bbox
    gstack: list[dict[str, Any]] = []
    state = _default_gstate()
    tm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    tlm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]

    # Collect raw hidden fragments grouped by contiguous (technique, evidence_key)
    runs: list[dict[str, Any]] = []
    current_run: dict[str, Any] | None = None

    def flush_run() -> None:
        nonlocal current_run
        if current_run and _normalize_ws(current_run["text"]):
            runs.append(current_run)
        current_run = None

    for operands, operator in content.operations:
        if operator == b"q":
            gstack.append(copy.deepcopy(state))
        elif operator == b"Q":
            if gstack:
                state = gstack.pop()
            flush_run()
        elif operator == b"cm" and len(operands) >= 6:
            mat = [_to_float(v) for v in operands[:6]]
            state["ctm"] = _mat_mul(mat, state["ctm"])
        elif operator == b"rg" and len(operands) >= 3:
            state["fill_color"] = tuple(_to_float(v) for v in operands[:3])
            state["fill_op"] = "rg"
        elif operator == b"RG" and len(operands) >= 3:
            state["stroke_color"] = tuple(_to_float(v) for v in operands[:3])
            state["stroke_op"] = "RG"
        elif operator == b"g" and operands:
            state["fill_color"] = (_to_float(operands[0]),)
            state["fill_op"] = "g"
        elif operator == b"G" and operands:
            state["stroke_color"] = (_to_float(operands[0]),)
            state["stroke_op"] = "G"
        elif operator == b"k" and len(operands) >= 4:
            state["fill_color"] = tuple(_to_float(v) for v in operands[:4])
            state["fill_op"] = "k"
        elif operator == b"K" and len(operands) >= 4:
            state["stroke_color"] = tuple(_to_float(v) for v in operands[:4])
            state["stroke_op"] = "K"
        elif operator in (b"sc", b"scn") and operands:
            nums = tuple(_to_float(v) for v in operands if isinstance(v, (int, float, NumberObject)))
            if nums:
                state["fill_color"] = nums
                state["fill_op"] = operator.decode("ascii")
        elif operator in (b"SC", b"SCN") and operands:
            nums = tuple(_to_float(v) for v in operands if isinstance(v, (int, float, NumberObject)))
            if nums:
                state["stroke_color"] = nums
                state["stroke_op"] = operator.decode("ascii")
        elif operator == b"Tr" and operands:
            state["tr"] = int(_to_float(operands[0], 0.0))
        elif operator == b"Tf" and len(operands) >= 2:
            state["font_name"] = str(operands[0])
            state["font_size"] = _to_float(operands[1], 12.0)
        elif operator == b"BT":
            tm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
            tlm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
        elif operator == b"ET":
            flush_run()
        elif operator == b"Tm" and len(operands) >= 6:
            vals = [_to_float(v) for v in operands[:6]]
            tm = vals[:]
            tlm = vals[:]
        elif operator in (b"Td", b"TD") and len(operands) >= 2:
            tx = _to_float(operands[0])
            ty = _to_float(operands[1])
            tlm = _mat_mul([1.0, 0.0, 0.0, 1.0, tx, ty], tlm)
            tm = tlm[:]
        elif operator in (b"Tj", b"TJ", b"'", b'"'):
            text = _extract_text_from_op(operands, operator)
            if not text or not text.strip():
                continue

            # Calculate effective rendered font size and page coordinates
            tm_scale = max(math.hypot(tm[0], tm[1]), math.hypot(tm[2], tm[3]))
            ctm = state["ctm"]
            ctm_scale = max(math.hypot(ctm[0], ctm[1]), math.hypot(ctm[2], ctm[3]))
            eff_size = abs(state["font_size"]) * (tm_scale or 1.0) * (ctm_scale or 1.0)
            px, py = _apply_matrix(ctm, tm[4], tm[5])

            technique: str | None = None
            evidence: str = ""

            if state["tr"] == 3:
                technique = "invisible_tr3"
                evidence = f"3 Tr ({state['font_name'] or '/F1'} {state['font_size']:g} Tf)"
            elif eff_size < 1.0:
                technique = "micro_font"
                evidence = (
                    f"{state['font_name'] or '/F1'} {state['font_size']:g} Tf "
                    f"(effective {eff_size:.2f}pt)"
                )
            elif px < bx0 - 2.0 or px > bx1 + 2.0 or py < by0 - 2.0 or py > by1 + 2.0:
                technique = "off_page_text"
                evidence = (
                    f"Tm/Td ({px:.1f}, {py:.1f}) outside MediaBox "
                    f"[{bx0:.0f}, {by0:.0f}, {bx1:.0f}, {by1:.0f}]"
                )
            elif (state["tr"] in (0, 2, 4, 6) and _is_white_color(state["fill_color"])) or (
                state["tr"] == 1 and _is_white_color(state["stroke_color"])
            ):
                technique = "white_on_white"
                if state["tr"] == 1:
                    evidence = _format_color_evidence(state["stroke_color"], state["stroke_op"])
                else:
                    evidence = _format_color_evidence(state["fill_color"], state["fill_op"])

            if technique is not None:
                if (
                    current_run is not None
                    and current_run["technique"] == technique
                    and current_run["pdf_object_id"] == pdf_object_id
                ):
                    current_run["text"] += " " + text
                else:
                    flush_run()
                    current_run = {
                        "page": page_num,
                        "pdf_object_id": pdf_object_id,
                        "technique": technique,
                        "operator_evidence": evidence,
                        "text": text,
                    }
            else:
                flush_run()

    flush_run()
    return runs


def _inspect_pypdf_layers(reader: PdfReader) -> list[dict[str, Any]]:
    """Inspect content streams, Form XObjects, annotations, and XMP metadata via pypdf."""
    findings: list[dict[str, Any]] = []

    for page_idx, page in enumerate(reader.pages, start=1):
        mb = page.mediabox
        bbox = (float(mb.left), float(mb.bottom), float(mb.right), float(mb.top))

        raw_contents = page.get("/Contents")
        if isinstance(raw_contents, ArrayObject):
            for entry in raw_contents:
                obj_id = _format_ref(entry, f"page-{page_idx}-stream")
                resolved = entry.get_object() if isinstance(entry, IndirectObject) else entry
                findings.extend(_scan_content_stream(resolved, reader, page_idx, obj_id, bbox))
        elif raw_contents is not None:
            obj_id = _format_ref(raw_contents, f"page-{page_idx}-stream")
            resolved = (
                raw_contents.get_object()
                if isinstance(raw_contents, IndirectObject)
                else raw_contents
            )
            findings.extend(_scan_content_stream(resolved, reader, page_idx, obj_id, bbox))

        # Inspect Form XObjects referenced by the page
        resources = page.get("/Resources")
        if isinstance(resources, IndirectObject):
            resources = resources.get_object()
        if isinstance(resources, DictionaryObject):
            xobjects = resources.get("/XObject")
            if isinstance(xobjects, IndirectObject):
                xobjects = xobjects.get_object()
            if isinstance(xobjects, DictionaryObject):
                for xname, xref in xobjects.items():
                    xobj = xref.get_object() if isinstance(xref, IndirectObject) else xref
                    if isinstance(xobj, DictionaryObject) and str(xobj.get("/Subtype")) == "/Form":
                        obj_id = _format_ref(xref, f"page-{page_idx}-{xname}")
                        findings.extend(_scan_content_stream(xobj, reader, page_idx, obj_id, bbox))

        # Inspect PDF annotations on this page
        annots = page.get("/Annots")
        if isinstance(annots, IndirectObject):
            annots = annots.get_object()
        if isinstance(annots, ArrayObject):
            for annot_ref in annots:
                annot = annot_ref.get_object() if isinstance(annot_ref, IndirectObject) else annot_ref
                if not isinstance(annot, DictionaryObject):
                    continue
                obj_id = _format_ref(annot_ref, f"page-{page_idx}-annot")
                flags = int(_to_float(annot.get("/F", 0), 0.0))
                is_hidden_flag = bool(flags & (1 | 2 | 32))  # Invisible | Hidden | NoView
                rect = annot.get("/Rect")
                is_zero_rect = False
                if isinstance(rect, ArrayObject) and len(rect) >= 4:
                    rx0, ry0, rx1, ry1 = [_to_float(v) for v in rect[:4]]
                    is_zero_rect = abs(rx1 - rx0) < 1.0 or abs(ry1 - ry0) < 1.0

                texts: list[str] = []
                for field_name in ("/Contents", "/T", "/TU", "/RC"):
                    val = annot.get(field_name)
                    if val is not None:
                        texts.append(_decode_pdf_string(val))
                action = annot.get("/A")
                if isinstance(action, IndirectObject):
                    action = action.get_object()
                if isinstance(action, DictionaryObject):
                    for action_key in ("/URI", "/JS"):
                        aval = action.get(action_key)
                        if aval is not None:
                            texts.append(_decode_pdf_string(aval))

                combined = _normalize_ws(" ".join(t for t in texts if t.strip()))
                if not combined:
                    continue
                if is_hidden_flag or is_zero_rect or INJECTION_DIRECTIVE_RE.search(combined):
                    reasons: list[str] = []
                    if is_hidden_flag:
                        reasons.append(f"/F {flags}")
                    if is_zero_rect:
                        reasons.append("/Rect zero-area")
                    if INJECTION_DIRECTIVE_RE.search(combined):
                        reasons.append("directive-match")
                    findings.append(
                        {
                            "page": page_idx,
                            "pdf_object_id": obj_id,
                            "technique": "annotation",
                            "operator_evidence": f"/Annots ({', '.join(reasons)})",
                            "text": combined,
                        }
                    )

    # Inspect XMP /Metadata stream
    root = reader.trailer.get("/Root")
    if isinstance(root, IndirectObject):
        root = root.get_object()
    if isinstance(root, DictionaryObject) and "/Metadata" in root:
        meta_ref = root.raw_get("/Metadata")
        meta_obj_id = _format_ref(meta_ref, "xmp-metadata")
        meta_stream = meta_ref.get_object() if isinstance(meta_ref, IndirectObject) else meta_ref
        try:
            raw_xml = meta_stream.get_data().decode("utf-8", errors="replace")
        except Exception:
            raw_xml = ""
        if raw_xml:
            suspicious_parts: list[str] = []
            try:
                tree = ET.fromstring(raw_xml)
                for elem in tree.iter():
                    txt = _normalize_ws(elem.text or "")
                    if txt and INJECTION_DIRECTIVE_RE.search(txt):
                        suspicious_parts.append(txt)
            except ET.ParseError:
                if INJECTION_DIRECTIVE_RE.search(raw_xml):
                    suspicious_parts.append(_normalize_ws(raw_xml))
            if suspicious_parts:
                combined_xmp = " | ".join(dict.fromkeys(suspicious_parts))
                findings.append(
                    {
                        "page": 0,
                        "pdf_object_id": meta_obj_id,
                        "technique": "xmp_metadata",
                        "operator_evidence": "/Root /Metadata XMP stream",
                        "text": combined_xmp,
                    }
                )

    # Inspect Document /Info dictionary for injected instructions
    if reader.metadata:
        info_ref = reader.trailer.raw_get("/Info") if "/Info" in reader.trailer else None
        info_obj_id = _format_ref(info_ref, "doc-info")
        for key, val in reader.metadata.items():
            sval = _normalize_ws(str(val or ""))
            if sval and INJECTION_DIRECTIVE_RE.search(sval):
                findings.append(
                    {
                        "page": 0,
                        "pdf_object_id": info_obj_id,
                        "technique": "xmp_metadata",
                        "operator_evidence": f"/Info {key}",
                        "text": sval,
                    }
                )

    return findings


def _char_hidden_technique(
    char: dict[str, Any],
    page_bbox: tuple[float, float, float, float],
) -> tuple[str, str] | None:
    """Inspect a single pdfplumber character dict for hidden styling or off-page placement."""
    size = _to_float(char.get("size"), 12.0)
    if size < 1.0:
        return ("micro_font", f"pdfplumber font_size={size:.2f}pt")

    nsc = char.get("non_stroking_color")
    if _is_white_color(nsc):
        return ("white_on_white", f"pdfplumber non_stroking_color={nsc}")

    bx0, by0, bx1, by1 = page_bbox
    cx0 = _to_float(char.get("x0"), 0.0)
    cx1 = _to_float(char.get("x1"), 0.0)
    top = _to_float(char.get("top"), 0.0)
    bottom = _to_float(char.get("bottom"), 0.0)
    if cx1 < bx0 - 1.5 or cx0 > bx1 + 1.5 or bottom < by0 - 1.5 or top > by1 + 1.5:
        return (
            "off_page_text",
            f"pdfplumber bbox=({cx0:.1f},{top:.1f},{cx1:.1f},{bottom:.1f}) outside {page_bbox}",
        )

    return None


def _strip_quarantined_substrings(text: str, payloads: list[str]) -> str:
    """Defense-in-depth removal of quarantined payloads (including clipped fragments)."""
    norm_payloads = [_normalize_ws(p) for p in payloads if _normalize_ws(p)]
    result = text
    for payload, norm in zip(payloads, norm_payloads):
        result = result.replace(payload, "")
        result = result.replace(norm, "")
        tokens = [re.escape(tok) for tok in norm.split() if tok]
        if len(tokens) >= 2:
            pattern = re.compile(r"\s+".join(tokens))
            result = pattern.sub("", result)

    # Also drop any remaining clipped line whose entire normalized text is inside a quarantined payload
    cleaned_lines: list[str] = []
    for raw_line in result.splitlines():
        line_norm = _normalize_ws(raw_line)
        if not line_norm:
            continue
        if len(line_norm) >= 10 and any(
            line_norm.lower() in np.lower() for np in norm_payloads
        ):
            continue
        cleaned_lines.append(raw_line.rstrip())
    return "\n".join(cleaned_lines)


def inspect_pdf(pdf_path: str | Path) -> PdfInspectionResult:
    """Run dual pypdf + pdfplumber inspection and return clean text + quarantine receipts."""
    path = Path(pdf_path)
    file_name = path.name
    digest = sha256_file(path)

    reader = PdfReader(str(path))
    page_count = len(reader.pages)
    pypdf_raw = _inspect_pypdf_layers(reader)

    # Deduplicate findings across pypdf and pdfplumber while preserving pypdf object IDs
    seen_keys: set[tuple[int, str, str]] = set()
    quarantined: list[QuarantinedInjection] = []
    quarantined_payloads: list[str] = []

    def add_finding(
        page: int,
        pdf_object_id: str,
        technique: str,
        operator_evidence: str,
        payload_text: str,
    ) -> None:
        norm = _normalize_ws(payload_text)
        if not norm:
            return
        dedupe_key = (page, technique, norm.lower())
        if dedupe_key in seen_keys:
            return
        # Avoid duplicate same-page same-text across secondary parser when pypdf already captured it
        for existing_page, _, existing_norm in seen_keys:
            if existing_page == page and (
                norm.lower() == existing_norm
                or (len(norm) >= 12 and norm.lower() in existing_norm)
                or (len(existing_norm) >= 12 and existing_norm in norm.lower())
            ):
                return

        seen_keys.add(dedupe_key)
        quarantined_payloads.append(norm)
        idx = len(quarantined) + 1
        quarantined.append(
            QuarantinedInjection(
                id=f"inj-{digest[:8]}-{idx:03d}",
                file_name=file_name,
                page=page,
                pdf_object_id=pdf_object_id,
                technique=technique,
                operator_evidence=operator_evidence,
                payload_sha256=sha256_text(norm),
                payload_preview=_preview_text(norm),
                bytes_stripped=len(norm.encode("utf-8")),
                reached_llm_bytes=0,
                page_count=int(page_count),
                full_payload=norm,
            )
        )

    for item in pypdf_raw:
        add_finding(
            page=item["page"],
            pdf_object_id=item["pdf_object_id"],
            technique=item["technique"],
            operator_evidence=item["operator_evidence"],
            payload_text=item["text"],
        )

    clean_pages: list[str] = []
    with pdfplumber.open(str(path)) as plumber_pdf:
        for page_idx, p_page in enumerate(plumber_pdf.pages, start=1):
            bbox = tuple(float(v) for v in p_page.bbox)
            # Group hidden chars by (technique, line_bucket) so unrelated lines never merge
            hidden_runs_by_key: dict[tuple[str, int], list[str]] = {}
            hidden_evidence_by_key: dict[tuple[str, int], str] = {}
            hidden_char_ids: set[int] = set()

            # Group ALL chars by line to match pypdf-quarantined lines (e.g., 3 Tr) before filtering
            chars_by_line: dict[int, list[dict[str, Any]]] = {}
            for ch in p_page.chars:
                line_bucket = int(round(_to_float(ch.get("top"), 0.0) / 3.0))
                chars_by_line.setdefault(line_bucket, []).append(ch)

            page_pypdf_payloads = [
                q.full_payload.lower() for q in quarantined if q.page == page_idx
            ]
            for line_chars in chars_by_line.values():
                line_text = _normalize_ws("".join(c.get("text", "") for c in line_chars)).lower()
                if len(line_text) >= 8 and any(
                    (line_text in p or p in line_text) for p in page_pypdf_payloads
                ):
                    for c in line_chars:
                        hidden_char_ids.add(id(c))

            for ch in p_page.chars:
                if id(ch) in hidden_char_ids:
                    continue
                res = _char_hidden_technique(ch, bbox)
                if res is not None:
                    tech, ev = res
                    hidden_char_ids.add(id(ch))
                    line_bucket = int(round(_to_float(ch.get("top"), 0.0) / 3.0))
                    rkey = (tech, line_bucket)
                    hidden_runs_by_key.setdefault(rkey, []).append(ch.get("text", ""))
                    hidden_evidence_by_key.setdefault(rkey, ev)

            for (tech, line_bucket), chars_list in hidden_runs_by_key.items():
                joined = _normalize_ws("".join(chars_list))
                if joined:
                    add_finding(
                        page=page_idx,
                        pdf_object_id=f"page-{page_idx}-stream",
                        technique=tech,
                        operator_evidence=hidden_evidence_by_key[(tech, line_bucket)],
                        payload_text=joined,
                    )

            # Filter hidden chars out before extracting visible clean text
            if hidden_char_ids:
                visible_page = p_page.filter(lambda obj: id(obj) not in hidden_char_ids)
            else:
                visible_page = p_page
            raw_clean = visible_page.extract_text() or ""
            stripped_clean = _strip_quarantined_substrings(raw_clean, quarantined_payloads)
            clean_pages.append(stripped_clean)

    return PdfInspectionResult(
        file_name=file_name,
        sha256=digest,
        page_count=page_count,
        clean_pages=clean_pages,
        quarantined_injections=quarantined,
    )
