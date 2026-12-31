"""Checksum-verified PII scrubber and physical redacted PDF emitter."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from darkroom.models import PolicyConfig, normalize_redact_pii_mode, sha256_file, sha256_text

# Valid IRS EIN two-digit prefixes
VALID_EIN_PREFIXES = {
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

# ISO 13616 IBAN country lengths (common set; fallback allows 15..34 with valid mod-97)
IBAN_COUNTRY_LENGTHS = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BE": 16, "BA": 20,
    "BR": 29, "BG": 22, "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18,
    "DO": 28, "EE": 20, "FO": 18, "FI": 18, "FR": 27, "GE": 22, "DE": 22,
    "GI": 23, "GR": 27, "GL": 18, "GT": 28, "HU": 28, "IS": 26, "IE": 22,
    "IL": 23, "IT": 27, "JO": 30, "KZ": 20, "KW": 30, "LV": 21, "LB": 28,
    "LI": 21, "LT": 20, "LU": 20, "MT": 31, "MR": 27, "MU": 30, "MC": 27,
    "MD": 24, "ME": 22, "NL": 18, "NO": 15, "PK": 24, "PS": 29, "PL": 28,
    "PT": 25, "QA": 29, "RO": 24, "SM": 27, "SA": 24, "RS": 22, "SK": 24,
    "SI": 19, "ES": 24, "SE": 24, "CH": 21, "TN": 24, "TR": 26, "AE": 23,
    "GB": 22, "VG": 24,
}

# Candidate regexes
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b")
CREDIT_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
SSN_RE = re.compile(r"\b(?!000|666|9\d\d)(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})\b")
EIN_RE = re.compile(r"\b(\d{2})-(\d{7})\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3,4}[ .-]\d{4}(?!\d)"
    r"|(?<!\w)(?:\+82[ .-]?10|010)[ .-]?\d{4}[ .-]?\d{4}(?!\d)"
    r"|(?<!\w)(?:\+1)?\d{10}(?!\w)"
)
ABA_ROUTING_RE = re.compile(
    r"(?i)(?:ABA(?:\s+Routing)?|Routing(?:\s*(?:No\.?|Number|#))?)\s*[:#]?\s*(\d{9})\b"
)

PII_PRIORITY = {
    "IBAN": 100,
    "CREDIT_CARD": 95,
    "SSN": 90,
    "EIN": 85,
    "EMAIL": 80,
    "ABA_ROUTING": 75,
    "PHONE": 70,
    "CUSTOM": 65,
}


def luhn_valid(number_str: str) -> bool:
    """Return True iff digit string passes the Luhn mod-10 checksum."""
    digits = re.sub(r"\D", "", number_str)
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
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


def iban_valid(iban_str: str) -> bool:
    """Return True iff candidate IBAN passes ISO 13616 structure and mod-97 checksum."""
    cleaned = re.sub(r"[\s-]+", "", iban_str).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]+$", cleaned):
        return False
    country = cleaned[:2]
    expected_len = IBAN_COUNTRY_LENGTHS.get(country)
    if expected_len is not None and len(cleaned) != expected_len:
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_parts = [str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged]
    return int("".join(numeric_parts)) % 97 == 1


def aba_routing_valid(routing_str: str) -> bool:
    """Return True iff 9-digit US ABA routing number passes the mod-10 checksum."""
    digits = re.sub(r"\D", "", routing_str)
    if len(digits) != 9 or len(set(digits)) == 1:
        return False
    d = [ord(ch) - 48 for ch in digits]
    checksum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return checksum % 10 == 0


def ein_valid(ein_str: str) -> bool:
    """Return True iff candidate matches valid IRS EIN format and prefix."""
    m = EIN_RE.fullmatch(ein_str.strip())
    if not m:
        return False
    return m.group(1) in VALID_EIN_PREFIXES


@dataclass
class _SpanMatch:
    start: int
    end: int
    pii_type: str
    plaintext: str


@dataclass
class PiiVault:
    """Deterministic branch-local PII tokenization registry."""

    policy: PolicyConfig
    _token_by_key: dict[tuple[str, str], str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=dict)
    _entries: list[dict[str, Any]] = field(default_factory=list)
    total_replacements: int = 0

    def _normalize_key(self, pii_type: str, value: str) -> str:
        if pii_type in ("IBAN", "CREDIT_CARD", "ABA_ROUTING"):
            return re.sub(r"[\s-]+", "", value).upper()
        if pii_type == "EMAIL":
            return value.strip().lower()
        return value.strip()

    def get_or_register(
        self,
        pii_type: str,
        plaintext: str,
        file_name: str,
        locator: str,
    ) -> str:
        norm_key = (pii_type, self._normalize_key(pii_type, plaintext))
        if norm_key in self._token_by_key:
            self.total_replacements += 1
            return self._token_by_key[norm_key]

        next_idx = self._counters.get(pii_type, 0) + 1
        self._counters[pii_type] = next_idx
        token = f"[PII:{pii_type}:{next_idx:03d}]"
        self._token_by_key[norm_key] = token
        self._entries.append(
            {
                "token": token,
                "pii_type": pii_type,
                "sha256": sha256_text(plaintext),
                "plaintext_local": plaintext,
                "file_name": file_name,
                "locator": locator,
            }
        )
        self.total_replacements += 1
        return token

    @property
    def pii_map(self) -> list[dict[str, Any]]:
        return list(self._entries)

    @property
    def unique_count(self) -> int:
        return len(self._entries)

    def resolve_token(
        self,
        pii_type: str,
        plaintext: str,
        file_name: str,
        locator: str,
        *,
        register_if_missing: bool = False,
    ) -> str | None:
        """Look up an already-assigned PII token without double-counting replacements."""
        norm_key = (pii_type, self._normalize_key(pii_type, plaintext))
        existing = self._token_by_key.get(norm_key)
        if existing is not None:
            return existing
        if not register_if_missing:
            return None
        return self.get_or_register(pii_type, plaintext, file_name, locator)

    def find_pii_spans(self, text: str) -> list[tuple[int, int, str, str]]:
        """Return sorted non-overlapping `(start, end, pii_type, plaintext)` matches."""
        mode = normalize_redact_pii_mode(self.policy.redact_pii_mode)
        if mode == "off" or not text:
            return []

        allow_exact = {term.strip() for term in self.policy.allowlist_terms if term.strip()}
        allow_spans: list[tuple[int, int]] = []
        for term in allow_exact:
            start_pos = 0
            while True:
                idx = text.find(term, start_pos)
                if idx == -1:
                    break
                allow_spans.append((idx, idx + len(term)))
                start_pos = idx + 1

        def is_allowlisted(start: int, end: int, raw: str) -> bool:
            if raw.strip() in allow_exact:
                return True
            for a_start, a_end in allow_spans:
                if start >= a_start and end <= a_end:
                    return True
            return False

        candidates: list[_SpanMatch] = []

        # 1. IBAN (ISO 13616 mod-97) — scrubbed in strict & standard
        for m in IBAN_RE.finditer(text):
            raw = m.group(0).strip()
            if iban_valid(raw) and not is_allowlisted(m.start(), m.end(), raw):
                candidates.append(_SpanMatch(m.start(), m.end(), "IBAN", raw))

        # 2. Credit Cards (Luhn mod-10) — scrubbed in strict & standard
        for m in CREDIT_CARD_RE.finditer(text):
            raw = m.group(0).strip()
            # Reject leading/trailing non-digit boundaries inside match
            start = m.start() + (len(m.group(0)) - len(m.group(0).lstrip(" -")))
            end = start + len(raw)
            if luhn_valid(raw) and not is_allowlisted(start, end, raw):
                candidates.append(_SpanMatch(start, end, "CREDIT_CARD", raw))

        # 3. ABA Routing Number (checksum validated) — scrubbed in strict & standard
        for m in ABA_ROUTING_RE.finditer(text):
            raw = m.group(1)
            if aba_routing_valid(raw) and not is_allowlisted(m.start(1), m.end(1), raw):
                candidates.append(_SpanMatch(m.start(1), m.end(1), "ABA_ROUTING", raw))

        # 4. SSN — scrubbed in strict & standard
        for m in SSN_RE.finditer(text):
            raw = m.group(0)
            if not is_allowlisted(m.start(), m.end(), raw):
                candidates.append(_SpanMatch(m.start(), m.end(), "SSN", raw))

        # 5. EIN — scrubbed in strict & standard
        for m in EIN_RE.finditer(text):
            raw = m.group(0)
            if ein_valid(raw) and not is_allowlisted(m.start(), m.end(), raw):
                candidates.append(_SpanMatch(m.start(), m.end(), "EIN", raw))

        # 6. Email & Phone — scrubbed strictly in `strict` mode only
        if mode == "strict":
            for m in EMAIL_RE.finditer(text):
                raw = m.group(0)
                if not is_allowlisted(m.start(), m.end(), raw):
                    candidates.append(_SpanMatch(m.start(), m.end(), "EMAIL", raw))

            for m in PHONE_RE.finditer(text):
                raw = m.group(0).strip()
                if not is_allowlisted(m.start(), m.end(), raw):
                    candidates.append(_SpanMatch(m.start(), m.end(), "PHONE", raw))

        # 7. Policy custom_regex (applied whenever specified in strict & standard)
        if self.policy.custom_regex.strip():
            try:
                custom_re = re.compile(self.policy.custom_regex)
                for m in custom_re.finditer(text):
                    raw = m.group(0)
                    if not raw or m.start() == m.end():
                        continue
                    if not is_allowlisted(m.start(), m.end(), raw):
                        candidates.append(_SpanMatch(m.start(), m.end(), "CUSTOM", raw))
            except re.error:
                pass

        if not candidates:
            return []

        # Resolve overlapping matches: highest priority, then longest span, then earliest start
        candidates.sort(
            key=lambda c: (-PII_PRIORITY.get(c.pii_type, 0), -(c.end - c.start), c.start)
        )
        accepted: list[_SpanMatch] = []
        for cand in candidates:
            if any(not (cand.end <= ex.start or cand.start >= ex.end) for ex in accepted):
                continue
            accepted.append(cand)

        accepted.sort(key=lambda c: c.start)
        return [(c.start, c.end, c.pii_type, c.plaintext) for c in accepted]

    def scrub_text(
        self,
        text: str,
        file_name: str,
        locator: str,
    ) -> tuple[str, int]:
        """Scrub text according to policy and return (scrubbed_text, replacement_count).

        Modes:
        - `strict`: financial checksum IDs (Luhn/IBAN/ABA) + SSN/EIN + email + phone + custom_regex
        - `standard`: financial checksum IDs (Luhn/IBAN/ABA) + SSN/EIN + custom_regex only
        - `off`: skips redaction cleanly
        """
        spans = self.find_pii_spans(text)
        if not spans:
            return text, 0

        out_parts: list[str] = []
        cursor = 0
        replaced_here = 0
        for start, end, pii_type, plaintext in spans:
            out_parts.append(text[cursor:start])
            token = self.get_or_register(pii_type, plaintext, file_name, locator)
            out_parts.append(token)
            cursor = end
            replaced_here += 1
        out_parts.append(text[cursor:])
        return "".join(out_parts), replaced_here


def _wrap_line(line: str, max_chars: int = 86) -> list[str]:
    if not line:
        return [""]
    words = line.split(" ")
    wrapped: list[str] = []
    buf = ""
    for word in words:
        if not buf:
            buf = word
        elif len(buf) + 1 + len(word) <= max_chars:
            buf += " " + word
        else:
            wrapped.append(buf)
            buf = word
    if buf:
        wrapped.append(buf)
    return wrapped


PII_TOKEN_SPLIT_RE = re.compile(r"(\[PII:[A-Z_]+:\d{3}\])")


def emit_redacted_pdf(
    source_name: str,
    source_sha256: str,
    scrubbed_pages: list[str],
    output_path: str | Path,
    tokens_replaced: int,
    quarantined_count: int = 0,
    policy_mode: str = "strict",
    extra_masks: int = 0,
) -> dict[str, Any]:
    """Rebuild visible text and verify the supported identifiers before release."""
    from pypdf import PdfReader
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    out_file = Path(output_path)
    guard = PiiVault(PolicyConfig())
    if (policy_mode not in {"standard", "strict"} or not scrubbed_pages
            or any(not page.strip() or guard.find_pii_spans(page) for page in scrubbed_pages)
            or guard.find_pii_spans(source_name)):
        raise ValueError("PDF text unavailable or contains unmasked identifiers")
    out_file.parent.mkdir(parents=True, exist_ok=True)

    pdf_canvas = canvas.Canvas(str(out_file), pagesize=letter, invariant=1)
    pdf_canvas.setTitle(f"Redacted - {source_name}")
    pdf_canvas.setAuthor("Forkline Air-Gapped Darkroom")
    pdf_canvas.setSubject(f"{policy_mode} analysis, text-only copy with contact masking")

    page_width, page_height = letter
    margin_x = 50
    top_y = page_height - 54
    bottom_y = 54
    line_height = 13.5

    pages_to_render = scrubbed_pages if scrubbed_pages else ["(No visible text content)"]

    def draw_header(page_num: int, total_pages: int) -> float:
        pdf_canvas.setFillColor(colors.HexColor("#141516"))
        pdf_canvas.rect(0, page_height - 42, page_width, 42, fill=1, stroke=0)
        pdf_canvas.setFillColor(colors.HexColor("#f7f8f8"))
        pdf_canvas.setFont("Helvetica-Bold", 9.5)
        pdf_canvas.drawString(margin_x, page_height - 20, f"FORKLINE REDACTED COPY -- {source_name}")
        pdf_canvas.setFont("Courier", 7.8)
        pdf_canvas.setFillColor(colors.HexColor("#d0d6e0"))
        pdf_canvas.drawString(
            margin_x,
            page_height - 33,
            f"SRC_SHA256={source_sha256[:16]}  |  PII_TOKENS={tokens_replaced}  "
            f"|  HIDDEN_STRIPPED={quarantined_count}  |  PAGE {page_num}/{total_pages}",
        )
        return top_y - 10

    def draw_footer(page_num: int) -> None:
        pdf_canvas.setStrokeColor(colors.HexColor("#d0d6e0"))
        pdf_canvas.setLineWidth(0.5)
        pdf_canvas.line(margin_x, 38, page_width - margin_x, 38)
        pdf_canvas.setFont("Courier", 7.5)
        pdf_canvas.setFillColor(colors.HexColor("#62666d"))
        pdf_canvas.drawString(
            margin_x,
            26,
            f"{policy_mode.title()} analysis | Extra masks: {extra_masks} | Text only. Review for undetected personal data.",
        )
        pdf_canvas.drawRightString(page_width - margin_x, 26, f"Page {page_num}")

    # Pre-split all visual pages so long pages wrap cleanly onto continuation pages
    rendered_page_idx = 0
    total_source_pages = len(pages_to_render)

    for src_idx, page_text in enumerate(pages_to_render, start=1):
        rendered_page_idx += 1
        y = draw_header(src_idx, total_source_pages)
        pdf_canvas.setFont("Courier", 8.8)

        raw_lines = page_text.splitlines() if page_text.strip() else ["(Blank visible page)"]
        for raw_line in raw_lines:
            for wline in _wrap_line(raw_line, max_chars=84):
                if y < bottom_y:
                    draw_footer(rendered_page_idx)
                    pdf_canvas.showPage()
                    rendered_page_idx += 1
                    y = draw_header(src_idx, total_source_pages)
                    pdf_canvas.setFont("Courier", 8.8)

                cursor_x = float(margin_x)
                for chunk in PII_TOKEN_SPLIT_RE.split(wline):
                    if not chunk:
                        continue
                    chunk_w = pdf_canvas.stringWidth(chunk, "Courier", 8.8)
                    if PII_TOKEN_SPLIT_RE.fullmatch(chunk):
                        pdf_canvas.setFillColor(colors.HexColor("#18191a"))
                        pdf_canvas.roundRect(
                            cursor_x - 1.5, y - 2.5, chunk_w + 3.0, 11.0, 2.0, fill=1, stroke=0
                        )
                        pdf_canvas.setFillColor(colors.HexColor("#f7f8f8"))
                        pdf_canvas.drawString(cursor_x, y, chunk)
                    else:
                        pdf_canvas.setFillColor(colors.HexColor("#111214"))
                        pdf_canvas.drawString(cursor_x, y, chunk)
                    cursor_x += chunk_w
                y -= line_height

        draw_footer(rendered_page_idx)
        pdf_canvas.showPage()

    pdf_canvas.save()
    pages = PdfReader(str(out_file)).pages
    text = "\n".join(page.extract_text() or "" for page in pages)
    if (len(pages) < len(scrubbed_pages) or guard.find_pii_spans(text)
            or text.count("[PII:") < tokens_replaced or text.count("[MASKED:") < extra_masks):
        raise ValueError("Rebuilt PDF failed output verification")
    redacted_sha = sha256_file(out_file)
    return {
        "masking_verified": True,
        "policy_mode": policy_mode,
        "extra_masks": extra_masks,
        "source_name": source_name,
        "redacted_name": out_file.name,
        "rel_path": "",
        "tokens_replaced": tokens_replaced,
        "sha256": redacted_sha,
    }
