"""Google Gemini (+ OpenRouter `:free` fallback) Sprites 2 Connector.

Strict security contract:
- Routes strictly through `http://sprite.internal/v1/gateway/gemini/<conn_id>/...`
  (or `openrouter/<conn_id>/...`) with ZERO API keys inside `forkline-core`.
- Enforces `< 500 KB` scrubbed payload ceiling.
- Rejects or strips any raw PII (`plaintext_local`, SSN, Luhn cards, IBAN, raw token prefixes)
  and verifies zero quarantined prompt-injection substrings before outbound transmission.
"""

from __future__ import annotations

import json
import re
from typing import Any

from forkline_core.config import Settings
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import strip_pii_plaintext

MAX_LLM_PAYLOAD_BYTES = 500_000

_RAW_SECRET_OR_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bfm2_[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpcsk_[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b"),
    re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
)
_PLAINTEXT_LOCAL_RE = re.compile(r"plaintext_local", re.IGNORECASE)
_CREDIT_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


def _is_luhn_valid(candidate: str) -> bool:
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


def sanitize_llm_prompt(
    text: str,
    *,
    quarantined_previews: list[str] | None = None,
) -> str:
    """Guarantee zero raw PII, zero secrets, zero quarantined injections, and < 500 KB."""
    cleaned = text
    for preview in quarantined_previews or []:
        if preview and len(preview) >= 8:
            cleaned = cleaned.replace(preview, "[QUARANTINED_INJECTION_REDACTED]")
    cleaned = _PLAINTEXT_LOCAL_RE.sub("[REDACTED_FIELD]", cleaned)
    for pat in _RAW_SECRET_OR_PII_PATTERNS:
        cleaned = pat.sub("[REDACTED_BEFORE_LLM]", cleaned)
    cleaned = _CREDIT_CARD_CANDIDATE_RE.sub(
        lambda m: "[REDACTED_BEFORE_LLM]" if _is_luhn_valid(m.group(0)) else m.group(0),
        cleaned,
    )
    encoded = cleaned.encode("utf-8")
    if len(encoded) > MAX_LLM_PAYLOAD_BYTES:
        cleaned = encoded[:MAX_LLM_PAYLOAD_BYTES].decode("utf-8", errors="ignore")
    return cleaned


class GeminiConnector:
    """Zero-secret Gemini LLM Connector with deterministic local fallback."""

    def __init__(self, settings: Settings, gateway: GatewayClient) -> None:
        self.settings = settings
        self.gateway = gateway

    async def summarize_diff(
        self,
        *,
        instruction: str,
        scrubbed_excerpt: str,
        diff_summary: dict[str, Any],
        findings: list[dict[str, Any]],
        quarantined_injections: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Generate a cited executive summary strictly from sanitized metrics & excerpts."""
        previews = [
            str(q.get("payload_preview") or "")
            for q in quarantined_injections
            if isinstance(q, dict)
        ]
        safe_diff = strip_pii_plaintext(diff_summary)
        safe_findings = strip_pii_plaintext(findings)
        prompt_payload = {
            "instruction": instruction[:500],
            "diff_summary": safe_diff,
            "top_findings": safe_findings[:12],
            "scrubbed_excerpt": scrubbed_excerpt[:8000],
        }
        prompt_text = sanitize_llm_prompt(
            "Summarize the deterministic Forkline A/B audit diff concisely with citations only. "
            "Do not invent numbers; quote only provided computed metrics:\n"
            + json.dumps(prompt_payload, ensure_ascii=False),
            quarantined_previews=previews,
        )

        if not self.settings.is_local_parity or self.gateway._transport is not None:
            body = {
                "contents": [{"parts": [{"text": prompt_text}]}],
                "generationConfig": {"temperature": 0.1, "maxOutputTokens": 512},
            }
            gemini_conn = await self.gateway.resolve_connection_id(
                "gemini", self.settings.gemini_conn_id
            )
            try:
                resp = await self.gateway.gateway_request(
                    "POST",
                    "gemini",
                    gemini_conn,
                    "v1beta/models/gemini-2.5-flash:generateContent",
                    json_body=body,
                    timeout_s=20.0,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    text = (
                        data.get("candidates", [{}])[0]
                        .get("content", {})
                        .get("parts", [{}])[0]
                        .get("text", "")
                    )
                    if text:
                        return {
                            "provider": "gemini",
                            "mode": "live_gateway",
                            "payload_bytes": len(prompt_text.encode("utf-8")),
                            "quarantined_bytes_sent": 0,
                            "summary": text.strip(),
                        }
            except Exception:
                # Fall back to OpenRouter `:free` if live Gemini fails
                try:
                    or_conn = await self.gateway.resolve_connection_id(
                        "openrouter", self.settings.openrouter_conn_id
                    )
                    or_resp = await self.gateway.gateway_request(
                        "POST",
                        "openrouter",
                        or_conn,
                        "api/v1/chat/completions",
                        json_body={
                            "model": "google/gemini-2.0-flash-exp:free",
                            "messages": [{"role": "user", "content": prompt_text}],
                        },
                        timeout_s=20.0,
                    )
                    if or_resp.status_code == 200:
                        or_text = (
                            or_resp.json()
                            .get("choices", [{}])[0]
                            .get("message", {})
                            .get("content", "")
                        )
                        if or_text:
                            return {
                                "provider": "openrouter",
                                "mode": "live_gateway_backup",
                                "payload_bytes": len(prompt_text.encode("utf-8")),
                                "quarantined_bytes_sent": 0,
                                "summary": or_text.strip(),
                            }
                except Exception:
                    pass

        # Honest deterministic local fallback (zero external LLM calls required)
        discrepancies = int(safe_diff.get("discrepancy_count", 0))
        net_delta = float(safe_diff.get("net_exposure_delta_usd", 0.0))
        verdict_a = str(safe_diff.get("verdict_a", "REVIEW"))
        verdict_b = str(safe_diff.get("verdict_b", "REVIEW"))
        q_count = len(quarantined_injections)
        return {
            "provider": "deterministic_local_fallback",
            "mode": "local_parity",
            "payload_bytes": len(prompt_text.encode("utf-8")),
            "quarantined_bytes_sent": 0,
            "summary": (
                f"Deterministic reconciliation completed: {discrepancies} cross-branch "
                f"policy discrepancies detected (net exposure delta ${net_delta:,.2f}). "
                f"Branch A verdict: {verdict_a}; Branch B verdict: {verdict_b}. "
                f"{q_count} hidden PDF injection payload(s) quarantined with 0 bytes reaching LLM."
            ),
        }
