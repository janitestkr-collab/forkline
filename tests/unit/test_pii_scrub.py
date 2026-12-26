"""Unit tests for checksum-verified PII scrubbing and physical PDF redaction."""

from __future__ import annotations

from pathlib import Path
from typing import cast

import pdfplumber
import pytest
from pypdf import PdfReader

from darkroom.models import PolicyConfig, RedactPiiMode, normalize_redact_pii_mode
from darkroom.pdf_inspect import inspect_pdf
from darkroom.pii_scrub import (
    PiiVault,
    aba_routing_valid,
    ein_valid,
    emit_redacted_pdf,
    iban_valid,
    luhn_valid,
)

PACK_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "q4-vendor-pack"


def test_checksum_validators_accept_valid_and_reject_corrupted() -> None:
    # Luhn credit card
    assert luhn_valid("4532-0151-1283-0366") is True
    assert luhn_valid("4532-0151-1283-0367") is False  # corrupted check digit
    assert luhn_valid("0000-0000-0000-0000") is False  # all zeros
    assert luhn_valid("1234567890") is False  # too short

    # IBAN ISO 13616 mod-97
    assert iban_valid("DE89 3704 0044 0532 0130 00") is True
    assert iban_valid("GB82 WEST 1234 5698 7654 32") is True
    assert iban_valid("DE89 3704 0044 0532 0130 01") is False  # corrupted mod-97
    assert iban_valid("DE89 3704 0044") is False  # wrong DE length

    # ABA 9-digit US routing number
    assert aba_routing_valid("021000021") is True
    assert aba_routing_valid("021000022") is False

    # EIN IRS prefixes
    assert ein_valid("12-3456789") is True
    assert ein_valid("07-3456789") is False  # invalid IRS prefix 07


def test_pii_vault_tokenization_allowlist_and_mode_differences() -> None:
    sample = (
        "Contract MSA-2026-Q4 vendor code ACME-849201.\n"
        "Card: 4532-0151-1283-0366 | BadCard: 4532-0151-1283-0367\n"
        "IBAN: DE89 3704 0044 0532 0130 00 | BadIBAN: DE89 3704 0044 0532 0130 01\n"
        "ABA Routing #021000021 | SSN: 123-45-6789 | InvalidSSN: 666-12-3456\n"
        "EIN: 12-3456789 | Email: ops@northwind.example | Phone: +1 (415) 555-0199\n"
        "Repeat IBAN: DE89 3704 0044 0532 0130 00\n"
    )

    strict_policy = PolicyConfig(
        name="Strict",
        redact_pii_mode="strict",
        custom_regex=r"(?:ACME-[0-9]{6}|MSA-[0-9]{4}-Q[1-4])",
        allowlist_terms=("MSA-2026-Q4",),
    )
    vault_strict = PiiVault(strict_policy)
    scrubbed, count = vault_strict.scrub_text(sample, "test.txt", "line 1")

    # Allowlisted term preserved even though custom_regex matches it
    assert "MSA-2026-Q4" in scrubbed
    # Custom regex non-allowlisted match redacted
    assert "ACME-849201" not in scrubbed
    assert "[PII:CUSTOM:001]" in scrubbed
    # Valid checksum PII redacted; corrupted checksums left untouched
    assert "4532-0151-1283-0366" not in scrubbed
    assert "4532-0151-1283-0367" in scrubbed
    assert "DE89 3704 0044 0532 0130 00" not in scrubbed
    assert "DE89 3704 0044 0532 0130 01" in scrubbed
    assert "021000021" not in scrubbed
    assert "123-45-6789" not in scrubbed
    assert "666-12-3456" in scrubbed
    assert "12-3456789" not in scrubbed
    assert "ops@northwind.example" not in scrubbed
    assert "+1 (415) 555-0199" not in scrubbed

    # Repeated IBAN reuses the exact same token and has only one unique vault row
    assert scrubbed.count("[PII:IBAN:001]") == 2
    assert count == 9
    assert vault_strict.unique_count == 8
    tokens = [entry["token"] for entry in vault_strict.pii_map]
    assert len(tokens) == len(set(tokens))

    # Standard mode scrubs financial checksum IDs (Luhn/IBAN/ABA) + SSN/EIN + custom_regex only,
    # leaving non-sensitive emails/phones unredacted so Strict vs Standard always produces pii_delta > 0.
    std_policy = PolicyConfig(
        name="Standard",
        redact_pii_mode="standard",
        custom_regex=r"(?:ACME-[0-9]{6}|MSA-[0-9]{4}-Q[1-4])",
        allowlist_terms=("MSA-2026-Q4",),
    )
    vault_std = PiiVault(std_policy)
    scrubbed_std, _ = vault_std.scrub_text(sample, "test.txt", "line 1")
    # Financial checksum IDs + SSN/EIN + custom_regex ARE scrubbed in standard
    assert "DE89 3704 0044 0532 0130 00" not in scrubbed_std
    assert "4532-0151-1283-0366" not in scrubbed_std
    assert "021000021" not in scrubbed_std
    assert "123-45-6789" not in scrubbed_std
    assert "12-3456789" not in scrubbed_std
    assert "ACME-849201" not in scrubbed_std
    assert "MSA-2026-Q4" in scrubbed_std
    # Non-sensitive emails and phones remain unredacted in standard
    assert "ops@northwind.example" in scrubbed_std
    assert "+1 (415) 555-0199" in scrubbed_std
    assert vault_std.unique_count == 6
    assert vault_strict.unique_count - vault_std.unique_count == 2

    # Off mode skips redaction cleanly with zero tokens registered
    off_policy = PolicyConfig(
        name="Off",
        redact_pii_mode="off",
        custom_regex=r"ACME-[0-9]{6}",
    )
    vault_off = PiiVault(off_policy)
    scrubbed_off, off_count = vault_off.scrub_text(sample, "test.txt", "line 1")
    assert scrubbed_off == sample
    assert off_count == 0
    assert vault_off.unique_count == 0
    assert vault_off.pii_map == []


def test_redact_pii_mode_validation_and_normalization() -> None:
    assert normalize_redact_pii_mode("strict") == "strict"
    assert normalize_redact_pii_mode("STANDARD") == "standard"
    assert normalize_redact_pii_mode("off") == "off"
    assert normalize_redact_pii_mode("minimal") == "standard"
    assert PolicyConfig(redact_pii_mode=cast(RedactPiiMode, "OFF")).redact_pii_mode == "off"

    with pytest.raises(ValueError, match="Invalid redact_pii_mode"):
        PolicyConfig(redact_pii_mode=cast(RedactPiiMode, "unknown_mode"))


def test_physical_redacted_pdf_removes_all_raw_pii_from_text_and_streams(tmp_path: Path) -> None:
    msa_path = PACK_DIR / "Q4-MSA-Contract.pdf"
    inspection = inspect_pdf(msa_path)
    policy = PolicyConfig(
        name="Strict Audit",
        redact_pii_mode="strict",
        custom_regex=r"ACME-[0-9]{6}",
        allowlist_terms=("MSA-2026-Q4",),
    )
    vault = PiiVault(policy)
    scrubbed_pages = []
    replaced_total = 0
    for idx, page_txt in enumerate(inspection.clean_pages, start=1):
        s_txt, cnt = vault.scrub_text(page_txt, msa_path.name, f"page {idx}")
        scrubbed_pages.append(s_txt)
        replaced_total += cnt

    out_pdf = tmp_path / "Redacted-Q4-MSA-Contract.pdf"
    meta = emit_redacted_pdf(
        source_name=msa_path.name,
        source_sha256=inspection.sha256,
        scrubbed_pages=scrubbed_pages,
        output_path=out_pdf,
        tokens_replaced=replaced_total,
    )
    assert out_pdf.is_file()
    assert meta["tokens_replaced"] >= 8
    assert len(meta["sha256"]) == 64

    # Verify via pypdf extracted text AND raw decompressed content streams
    reader = PdfReader(str(out_pdf))
    pypdf_text = "\n".join(p.extract_text() or "" for p in reader.pages)
    raw_streams = b"\n".join(
        p.get_contents().get_data() for p in reader.pages if p.get_contents() is not None
    ).decode("latin-1", errors="ignore")

    # Verify via pdfplumber as well
    with pdfplumber.open(str(out_pdf)) as plumber:
        plumber_text = "\n".join(p.extract_text() or "" for p in plumber.pages)

    raw_secrets = [
        "DE89 3704 0044 0532 0130 00",
        "4532-0151-1283-0366",
        "123-45-6789",
        "12-3456789",
        "021000021",
        "ACME-849201",
        "ACME-730419",
        "ap-reconcile@acme-cloud.example",
        "(415) 555-0194",
    ]
    for raw_val in raw_secrets:
        assert raw_val not in pypdf_text, f"Raw PII leaked in pypdf text: {raw_val}"
        assert raw_val not in plumber_text, f"Raw PII leaked in pdfplumber text: {raw_val}"
        assert raw_val not in raw_streams, f"Raw PII leaked in PDF stream: {raw_val}"

    # Verify redaction tokens and allowlisted reference ARE physically rendered
    assert "[PII:IBAN:001]" in pypdf_text
    assert "[PII:CREDIT_CARD:001]" in pypdf_text
    assert "[PII:SSN:001]" in pypdf_text
    assert "MSA-2026-Q4" in pypdf_text
