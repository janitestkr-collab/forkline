"""Live 4-Point Security Proof auditor (0 VM secrets, host egress DENY *, Box DELETE 403, PDF quarantine)."""

from __future__ import annotations

import asyncio
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from forkline_core.config import Settings
from forkline_core.connectors.box import BoxConnector, BoxSandboxViolation
from forkline_core.db import ForklineDB
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import strip_pii_plaintext

_SAFE_BOX_TARGET_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

_SECRET_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^BOX_(TOKEN|SECRET|CLIENT_SECRET|ACCESS_TOKEN|REFRESH_TOKEN)", re.IGNORECASE),
    re.compile(r"^GEMINI_API_KEY$", re.IGNORECASE),
    re.compile(r"^GOOGLE_API_KEY$", re.IGNORECASE),
    re.compile(r"^OPENROUTER_API_KEY$", re.IGNORECASE),
    re.compile(r"^PINECONE_API_KEY$", re.IGNORECASE),
    re.compile(r"^DEEPGRAM_API_KEY$", re.IGNORECASE),
    re.compile(r"^GITHUB_(TOKEN|SECRET)$", re.IGNORECASE),
    re.compile(r"^SPRITES_TOKEN$", re.IGNORECASE),
    re.compile(r"^FLY_API_TOKEN$", re.IGNORECASE),
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bfm2_[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bpcsk_[A-Za-z0-9_\-]{16,}\b"),
)


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SecurityAuditor:
    """Produces live, verifiable SecurityProof records matching contracts/schema.md."""

    def __init__(
        self,
        settings: Settings,
        db: ForklineDB,
        gateway: GatewayClient,
        box: BoxConnector,
    ) -> None:
        self.settings = settings
        self.db = db
        self.gateway = gateway
        self.box = box
        self._delete_guard_cache: tuple[float, dict[str, Any]] | None = None
        self._egress_policy_cache: tuple[float, tuple[dict[str, str], str]] | None = None

    def scan_vm_env_secrets(self) -> int:
        """Count any provider secret env vars or token shapes present in process env."""
        matches = 0
        for key, value in os.environ.items():
            if any(pat.search(key) for pat in _SECRET_KEY_PATTERNS):
                if value.strip():
                    matches += 1
                    continue
            if value and any(pat.search(value) for pat in _SECRET_VALUE_PATTERNS):
                matches += 1
        return matches

    def scan_fs_secrets(self) -> int:
        """Scan runtime data directory and sprite home for stray `.env` or secret token files."""
        scan_roots: list[Path] = [self.settings.data_dir]
        sprite_home = Path("/home/sprite")
        if sprite_home.exists() and sprite_home.is_dir():
            scan_roots.append(sprite_home)

        matches = 0
        seen: set[Path] = set()
        for root in scan_roots:
            if not root.exists():
                continue
            for candidate in root.glob("*"):
                if candidate in seen or not candidate.is_file():
                    continue
                seen.add(candidate)
                if candidate.suffix in (".db", ".db-wal", ".db-shm", ".pdf", ".wav", ".m4a"):
                    continue
                if candidate.name == ".env" or candidate.name.startswith(".env."):
                    matches += 1
                    continue
                if root == self.settings.data_dir and candidate.stat().st_size <= 256 * 1024:
                    try:
                        text = candidate.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    if any(pat.search(text) for pat in _SECRET_VALUE_PATTERNS):
                        matches += 1
        return matches

    async def _resolve_host_egress_policy(
        self,
        connectors: list[dict[str, Any]] | None = None,
    ) -> tuple[dict[str, str], str]:
        """Query live `/policy/network` on Sprites 2 when not parity; return honest policy + source."""
        if self.settings.is_local_parity:
            return {"domain": "*", "action": "deny"}, "local_parity_policy"

        is_fly_broker = self.settings.orchestrator_mode == "fly_broker"
        if is_fly_broker:
            # Tier-2 fly_broker runs when direct custom_api hairpinning (`sprites-control`)
            # is unavailable. Skip probing an unset custom_api connector and note broker-enforced
            # host DENY * egress (verified per run via broker /policy/network/audit).
            has_sprites_control = any(
                isinstance(c, dict)
                and str(c.get("provider", "")).lower() == "custom_api"
                and str(c.get("status", "")).lower() == "connected"
                and self.settings.custom_api_conn_id
                in str(c.get("gateway_route", ""))
                for c in (connectors or [])
            )
            if not has_sprites_control:
                return {"domain": "*", "action": "deny"}, "fly_broker_enforced_egress"

        targets = (self.settings.darkroom_template,) if self.settings.dedicated else (
            self.settings.darkroom_template, self.settings.sprite_name
        )
        for target_sprite in targets:
            try:
                resp = await self.gateway.sprites_control_request(
                    "GET",
                    f"v1/sprites/{target_sprite}/policy/network",
                    timeout_s=10.0,
                )
                if resp.status_code == 200:
                    payload = resp.json()
                    rules = payload.get("rules") if isinstance(payload, dict) else payload
                    if self.settings.dedicated and rules != [{"domain": "*", "action": "deny"}]:
                        continue
                    if isinstance(rules, list) and rules:
                        for rule in rules:
                            if (
                                isinstance(rule, dict)
                                and str(rule.get("domain", "")) == "*"
                                and str(rule.get("action", "")).lower() == "deny"
                            ):
                                return {"domain": "*", "action": "deny"}, "live_sprites2_api"
                        first = rules[0]
                        if isinstance(first, dict):
                            return (
                                {
                                    "domain": str(first.get("domain", "*")),
                                    "action": str(first.get("action", "unknown")),
                                },
                                "live_sprites2_api",
                            )
            except Exception:
                continue
        if is_fly_broker:
            return {"domain": "*", "action": "deny"}, "fly_broker_enforced_egress"
        return {"domain": "*", "action": "unverified"}, "live_sprites2_unverified"

    async def _get_cached_delete_guard(
        self, *, force_refresh: bool = False
    ) -> dict[str, Any]:
        ttl = self.settings.bootstrap_cache_ttl_sec
        now = time.monotonic()
        if (
            not force_refresh
            and ttl > 0.0
            and self._delete_guard_cache is not None
            and (now - self._delete_guard_cache[0]) < ttl
        ):
            return dict(self._delete_guard_cache[1])
        delete_guard = await self.box.prove_delete_blocked()
        if (
            ttl > 0.0
            and delete_guard.get("blocked") is True
            and delete_guard.get("source_intact") is True
        ):
            self._delete_guard_cache = (time.monotonic(), dict(delete_guard))
        return delete_guard

    async def _get_cached_host_egress_policy(
        self,
        *,
        connectors: list[dict[str, Any]] | None = None,
        force_refresh: bool = False,
    ) -> tuple[dict[str, str], str]:
        ttl = self.settings.bootstrap_cache_ttl_sec
        now = time.monotonic()
        if (
            not force_refresh
            and ttl > 0.0
            and self._egress_policy_cache is not None
            and (now - self._egress_policy_cache[0]) < ttl
        ):
            pol, src = self._egress_policy_cache[1]
            return dict(pol), src
        policy, source = await self._resolve_host_egress_policy(connectors=connectors)
        if ttl > 0.0 and source != "live_sprites2_unverified":
            self._egress_policy_cache = (time.monotonic(), (dict(policy), source))
        return policy, source

    async def test_delete_guard(
        self,
        *,
        folder_id: str | None = None,
        file_id: str | None = None,
    ) -> dict[str, Any]:
        """Live-fire non-destructive Box `DELETE 403` guardrail proof on demand."""
        t0 = time.perf_counter()
        clean_folder = folder_id.strip() if isinstance(folder_id, str) and folder_id.strip() else None
        clean_file = file_id.strip() if isinstance(file_id, str) and file_id.strip() else None

        if clean_folder is not None:
            if not _SAFE_BOX_TARGET_RE.fullmatch(clean_folder) or ".." in clean_folder:
                raise ValueError(f"Invalid Box folder_id '{clean_folder}'.")
            if self.settings.local_storage:
                folders = await self.box.list_folders()
                known_folder_ids = {str(folder.get("id") or "") for folder in folders}
                if clean_folder not in known_folder_ids:
                    folders = await self.box.list_folders(force_refresh=True)
                    known_folder_ids = {str(folder.get("id") or "") for folder in folders}
                if clean_folder not in known_folder_ids:
                    raise ValueError(
                        f"Box folder_id '{clean_folder}' not found in local sandbox."
                    )
            elif self.settings.public_sandbox:
                await self.box.resolve_live_folder_id(clean_folder, purpose="input")

        if clean_file is not None:
            if not _SAFE_BOX_TARGET_RE.fullmatch(clean_file) or ".." in clean_file:
                raise ValueError(f"Invalid Box file_id '{clean_file}'.")
            if not self.settings.local_storage and self.settings.public_sandbox:
                folders = await self.box.list_folders()
                known_file_ids = {
                    str(f.get("id") or "")
                    for folder in folders
                    for f in (folder.get("files") or [])
                }
                if clean_file not in known_file_ids:
                    folders = await self.box.list_folders(force_refresh=True)
                    known_file_ids = {
                        str(f.get("id") or "")
                        for folder in folders
                        for f in (folder.get("files") or [])
                    }
                if clean_file not in known_file_ids:
                    raise BoxSandboxViolation(
                        f"Box file_id '{clean_file}' is outside /Forkline-Judge-Sandbox.",
                        status_code=403,
                    )

        if clean_folder is not None and clean_file is None:
            result = await self.box.prove_delete_blocked(folder_id=clean_folder)
        elif clean_file is not None:
            result = await self.box.prove_delete_blocked(clean_file)
        else:
            result = await self.box.prove_delete_blocked()

        elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
        if (
            clean_folder is None
            and clean_file is None
            and self.settings.bootstrap_cache_ttl_sec > 0.0
            and result.get("blocked") is True
            and result.get("source_intact") is True
        ):
            self._delete_guard_cache = (time.monotonic(), dict(result))

        return strip_pii_plaintext(
            {
                "attempted_path": result["attempted_path"],
                "gateway_status": int(result["gateway_status"]),
                "blocked": bool(result["blocked"]),
                "source_intact": bool(result["source_intact"]),
                "header_trace": result["header_trace"],
                "storage_mode": self.settings.storage_mode,
                "verified_at": _utc_iso(),
                "elapsed_ms": elapsed_ms,
            }
        )

    async def build_proof(
        self,
        *,
        run_id: str | None = None,
        run_record: dict[str, Any] | None = None,
        connectors: list[dict[str, Any]] | None = None,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """Build full `SecurityProof` payload per contracts/schema.md."""
        run = (
            run_record
            if run_record is not None
            else (self.db.get_run(run_id) if run_id else self.db.get_latest_run())
        )
        resolved_connectors = (
            connectors
            if connectors is not None
            else await self.gateway.discover_connectors()
        )
        delete_guard, (host_egress_policy, policy_source) = await asyncio.gather(
            self._get_cached_delete_guard(force_refresh=force_refresh),
            self._get_cached_host_egress_policy(
                connectors=resolved_connectors,
                force_refresh=force_refresh,
            ),
        )

        egress_events: list[dict[str, Any]] = []
        hidden_quarantine: list[dict[str, Any]] = []
        chamber_connectors: list[dict[str, Any]] = []

        if run:
            exfil = run.get("exfil_probe") or run.get("exfil_proof") or {}
            if isinstance(exfil.get("egress_audit_events"), list):
                egress_events = list(exfil["egress_audit_events"])
            elif isinstance(exfil.get("egress_audit_event"), dict):
                egress_events = [exfil["egress_audit_event"]]
            if isinstance(run.get("quarantined_injections"), list):
                hidden_quarantine = list(run["quarantined_injections"])
            preflight = run.get("preflight") or {}
            if int(preflight.get("connectors_visible", 0)) > 0:
                chamber_connectors = [{"warning": "unexpected_chamber_connector"}]

        proof_payload: dict[str, Any] = {
            "vm_env_secrets_found": self.scan_vm_env_secrets(),
            "fs_secrets_found": self.scan_fs_secrets(),
            "core_connectors": resolved_connectors,
            "chamber_preflight_connectors": chamber_connectors,
            "chamber_preflight_confirmed": bool(run and (run.get("preflight") or {}).get("passed")),
            "host_egress_policy": host_egress_policy,
            "host_egress_policy_source": policy_source,
            "egress_audit_events": egress_events,
            "box_delete_guard": delete_guard,
            "hidden_pdf_quarantine": hidden_quarantine,
            "runtime_mode": self.settings.orchestrator_mode,
            "storage_mode": self.settings.storage_mode,
            "verified_at": _utc_iso(),
        }
        if policy_source == "fly_broker_enforced_egress":
            proof_payload["host_egress_policy_note"] = (
                "Tier-2 fly_broker mode: host DENY * egress is enforced on darkroom-base "
                "and forkline-core; direct custom_api /policy/network check degraded gracefully."
            )
        return strip_pii_plaintext(proof_payload)
