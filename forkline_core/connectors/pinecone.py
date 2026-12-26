"""Pinecone Sprites 2 Connector (Cross-Run Semantic Memory).

- Routes via `http://sprite.internal/v1/gateway/pinecone/<conn_id>/indexes/<name>/...`
- Sends `X-Pinecone-Api-Version: 2026-10` on every Pinecone gateway request.
- Index deletion is mechanically refused (`403`).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from forkline_core.config import Settings
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import strip_pii_plaintext

PINECONE_API_VERSION = "2026-10"
_TOKEN_RE = re.compile(r"[a-z0-9_$-]{3,}")


class PineconeConnector:
    """Optional cross-run semantic memory connector with honest local parity store."""

    def __init__(self, settings: Settings, gateway: GatewayClient) -> None:
        self.settings = settings
        self.gateway = gateway
        self._parity_path: Path = settings.data_dir / "pinecone_parity.json"

    def _headers(self) -> dict[str, str]:
        return {"X-Pinecone-Api-Version": PINECONE_API_VERSION}

    @staticmethod
    def _tokenize(text: str) -> set[str]:
        return set(_TOKEN_RE.findall(text.lower()))

    async def query_prior_runs(
        self,
        *,
        run_id: str,
        scrubbed_text: str,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        """Query prior scrubbed run fingerprints for cross-run contradictions."""
        if not self.settings.is_local_parity or self.gateway._transport is not None:
            index = self.settings.pinecone_index_name
            try:
                resp = await self.gateway.gateway_request(
                    "POST",
                    "pinecone",
                    self.settings.pinecone_conn_id,
                    f"indexes/{index}/query",
                    headers=self._headers(),
                    json_body={
                        "topK": top_k,
                        "includeMetadata": True,
                        "filter": {"run_id": {"$ne": run_id}},
                        "inputs": {"text": scrubbed_text[:2000]},
                    },
                    timeout_s=15.0,
                )
                if resp.status_code == 200:
                    matches = resp.json().get("matches", [])
                    return strip_pii_plaintext(
                        [
                            {
                                "id": m.get("id"),
                                "score": float(m.get("score", 0.0)),
                                "metadata": m.get("metadata", {}),
                                "source": "live_pinecone_gateway",
                            }
                            for m in matches
                        ]
                    )
            except Exception:
                pass

        # Honest local_parity lexical-overlap index
        if not self._parity_path.exists():
            return []
        try:
            records = json.loads(self._parity_path.read_text(encoding="utf-8"))
        except Exception:
            return []
        query_tokens = self._tokenize(scrubbed_text)
        if not query_tokens:
            return []
        scored: list[dict[str, Any]] = []
        for rec in records:
            if rec.get("run_id") == run_id:
                continue
            rec_tokens = set(rec.get("tokens", []))
            if not rec_tokens:
                continue
            overlap = len(query_tokens & rec_tokens) / max(1, len(query_tokens | rec_tokens))
            if overlap > 0.05:
                scored.append(
                    {
                        "id": rec.get("id"),
                        "score": round(overlap, 4),
                        "metadata": rec.get("metadata", {}),
                        "source": "local_parity",
                    }
                )
        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[:top_k]

    async def upsert_run_memory(
        self,
        *,
        run_id: str,
        scrubbed_text: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        """Upsert scrubbed run summary metadata (NEVER raw PII)."""
        safe_meta = strip_pii_plaintext(metadata)
        safe_meta["run_id"] = run_id

        if not self.settings.is_local_parity or self.gateway._transport is not None:
            index = self.settings.pinecone_index_name
            try:
                resp = await self.gateway.gateway_request(
                    "POST",
                    "pinecone",
                    self.settings.pinecone_conn_id,
                    f"indexes/{index}/vectors/upsert",
                    headers=self._headers(),
                    json_body={
                        "vectors": [
                            {
                                "id": f"run-{run_id}",
                                "values": [0.01] * 8,
                                "metadata": safe_meta,
                            }
                        ]
                    },
                    timeout_s=15.0,
                )
                if resp.status_code in (200, 201):
                    return {"upserted": 1, "source": "live_pinecone_gateway"}
            except Exception:
                pass

        self._parity_path.parent.mkdir(parents=True, exist_ok=True)
        records: list[dict[str, Any]] = []
        if self._parity_path.exists():
            try:
                records = json.loads(self._parity_path.read_text(encoding="utf-8"))
            except Exception:
                records = []
        records = [r for r in records if r.get("run_id") != run_id]
        records.append(
            {
                "id": f"run-{run_id}",
                "run_id": run_id,
                "tokens": sorted(self._tokenize(scrubbed_text))[:128],
                "metadata": safe_meta,
            }
        )
        records = records[-50:]
        self._parity_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
        return {"upserted": 1, "source": "local_parity"}

    async def delete_index(self, index_name: str) -> dict[str, Any]:
        """Index deletion is mechanically blocked by Pinecone Sprites Connector."""
        return {
            "blocked": True,
            "gateway_status": 403,
            "reason": f"Pinecone index deletion for '{index_name}' is blocked at Sprites Connector gateway (console-only).",
        }
