"""End-to-end Run Execution, Export, and Box Commit Coordinator."""

from __future__ import annotations

import asyncio
import csv
import io
import hashlib
import json
import os
import re
import shutil
import stat
import time
import uuid
from pathlib import Path
from typing import Any

from forkline_core.checkpoints import CheckpointManager
from forkline_core.config import Settings
from forkline_core.connectors.box import BoxConnector
from forkline_core.connectors.deepgram import DeepgramConnector
from forkline_core.connectors.gemini import GeminiConnector
from forkline_core.connectors.github import GitHubConnector
from forkline_core.connectors.pinecone import PineconeConnector
from forkline_core.db import DEFAULT_PRESETS, ForklineDB
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import (
    CommitRequest,
    RunCreateRequest,
    compute_commit_artifact_counts,
    estimate_run_cost_usd,
    extract_and_strip_pii_entries,
    format_fork_name,
    neutralize_csv_cell,
    neutralize_csv_text,
    verified_pdfs,
    sanitize_filename,
    sanitize_xray_pages,
    strip_pii_plaintext,
    synthesize_xray_pages,
)
from forkline_core.orchestrator import ForkOrchestrator
from forkline_core.sse import SSEHub

_MODE_LABELS: dict[str, str] = {
    "single": "Single Branch",
    "ab_diff": "A/B Diff",
    "exfil_probe": "Exfil Probe",
}
_STORAGE_LABELS: dict[str, str] = {
    "local_box_parity": "Local Box Parity",
    "live_box_gateway": "Live Box Gateway",
}
_GITHUB_REPO_RE = re.compile(
    r"(?:github\.com/|repo:\s*)([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100})",
    re.IGNORECASE,
)


def _resolve_safe_artifact_path(art_dir: Path, rel: Any) -> Path | None:
    """Resolve a darkroom artifact path strictly inside `art_dir`, rejecting traversal and symlinks."""
    if not isinstance(rel, str):
        return None
    cleaned = rel.strip()
    if not cleaned or "\x00" in cleaned:
        return None
    if cleaned.startswith(("/", "\\")) or "\\" in cleaned:
        return None
    rel_path = Path(cleaned)
    if rel_path.is_absolute() or ":" in cleaned.split("/")[0]:
        return None
    art_root = art_dir.resolve()
    cur = art_root
    for part in rel_path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        cur = cur / part
        if cur.is_symlink():
            return None
    raw_candidate = art_root / rel_path
    if raw_candidate.is_symlink():
        return None
    try:
        candidate = raw_candidate.resolve()
        candidate.relative_to(art_root)
    except (OSError, ValueError):
        return None
    if candidate.is_symlink() or not candidate.is_file():
        return None
    return candidate


class LeaseBusyError(RuntimeError):
    """Raised when `fork_lease` is currently held by another active run."""


class RateLimitExceededError(RuntimeError):
    """Raised when per-IP hourly run quota is exceeded."""

    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def _set_readonly_permissions(directory: Path) -> None:
    """Apply read-only permissions on staged inputs where supported by OS."""
    if os.name != "posix":
        return
    try:
        for path in directory.iterdir():
            if path.is_file():
                os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        os.chmod(
            directory,
            stat.S_IRUSR
            | stat.S_IXUSR
            | stat.S_IRGRP
            | stat.S_IXGRP
            | stat.S_IROTH
            | stat.S_IXOTH,
        )
    except OSError:
        pass


def _restore_writable_permissions(directory: Path) -> None:
    if os.name != "posix" or not directory.exists():
        return
    try:
        os.chmod(directory, 0o700)
        for path in directory.iterdir():
            if path.is_file():
                os.chmod(path, 0o600)
    except OSError:
        pass


class RunService:
    """Coordinates run queuing, 9-stage SSE pipeline, exports, and Box commits."""

    def __init__(
        self,
        *,
        settings: Settings,
        db: ForklineDB,
        gateway: GatewayClient,
        box: BoxConnector,
        gemini: GeminiConnector,
        pinecone: PineconeConnector,
        deepgram: DeepgramConnector,
        github: GitHubConnector,
        orchestrator: ForkOrchestrator,
        checkpoints: CheckpointManager,
        sse: SSEHub,
    ) -> None:
        self.settings = settings
        self.db = db
        self.gateway = gateway
        self.box = box
        self.gemini = gemini
        self.pinecone = pinecone
        self.deepgram = deepgram
        self.github = github
        self.orchestrator = orchestrator
        self.checkpoints = checkpoints
        self.sse = sse
        self.background_tasks: set[asyncio.Task[Any]] = set()

    async def ensure_seeded_baseline(self) -> None:
        """Seed baseline runs + checkpoints cleanly without sticking permanently on errored boots."""
        if not self.settings.is_local_parity:
            await self.checkpoints.sync_live_checkpoints()

        existing_runs = self.db.list_runs(limit=20)
        healthy_run = next((r for r in existing_runs if r.get("status") != "error"), None)
        if healthy_run is not None:
            if self.settings.is_local_parity:
                self.checkpoints.ensure_seed_checkpoints(baseline_run_id=healthy_run["id"])
            return

        seed_folder_id = "folder-q4-vendor"
        if not self.settings.is_local_parity:
            folders = await self.box.list_folders()
            input_folder = next(
                (
                    f
                    for f in folders
                    if not str(f.get("path", "")).rstrip("/").lower().endswith("/outputs")
                    and f.get("id") != "folder-outputs"
                    and f.get("files")
                ),
                None,
            )
            if input_folder is None:
                # Live Box connector or sandbox files not ready yet; retry cleanly on next boot
                return
            seed_folder_id = str(input_folder["id"])

        # 1. Seed visibly distinct prior run for v13 rewind verification (Preset #2)
        prior_preset = DEFAULT_PRESETS[1] if len(DEFAULT_PRESETS) > 1 else DEFAULT_PRESETS[0]
        prior_req = RunCreateRequest.model_validate(
            {
                "mode": "ab_diff",
                "box_folder_id": seed_folder_id,
                "file_ids": [],
                "instruction": "Prior calibration: Zero-Trust Vendor Intake vs Fast-Track Ops.",
                "policy_a": prior_preset["branch_a"],
                "policy_b": prior_preset["branch_b"],
                "use_connectors": {"gemini": False, "pinecone": False, "deepgram": False, "github": False},
            }
        )
        # 2. Seed primary v14 baseline run (Preset #1: Strict Audit vs Standard)
        preset = DEFAULT_PRESETS[0]
        req = RunCreateRequest.model_validate(
            {
                "mode": "ab_diff",
                "box_folder_id": seed_folder_id,
                "file_ids": [],
                "instruction": "Reconcile Q4 Acme Vendor Pack under Strict Audit vs Standard policy rules.",
                "policy_a": preset["branch_a"],
                "policy_b": preset["branch_b"],
                "use_connectors": {"gemini": False, "pinecone": False, "deepgram": False, "github": False},
            }
        )

        latest_existing = existing_runs[0] if existing_runs else None
        reuse_canonical_ids = (
            self.db.get_run("run-baseline-q4") is None
            or (latest_existing is not None and latest_existing["id"] == "run-baseline-q4")
        )
        if reuse_canonical_ids:
            prior_run_id = "run-baseline-v13"
            run_id = "run-baseline-q4"
        else:
            suffix = uuid.uuid4().hex[:6]
            prior_run_id = f"run-baseline-v13-{suffix}"
            run_id = f"run-baseline-q4-{suffix}"

        if self.settings.is_local_parity:
            self.checkpoints.ensure_seed_checkpoints(
                baseline_run_id=run_id, prev_run_id=prior_run_id
            )

        def _upsert_baseline_record(target_id: str, target_req: RunCreateRequest) -> None:
            if self.db.get_run(target_id) is None:
                self.db.create_run(
                    run_id=target_id,
                    mode=target_req.mode,
                    box_folder_id=target_req.box_folder_id,
                    file_ids=target_req.file_ids,
                    instruction=target_req.instruction,
                    orchestrator_tier=self.orchestrator.mode_name,
                    runtime_mode=self.settings.orchestrator_mode,
                    policy_a=target_req.policy_a.model_dump(),
                    policy_b=target_req.policy_b.model_dump() if target_req.policy_b else None,
                    status="running",
                )
            else:
                self.db.update_run(target_id, status="running", error=None)

        _upsert_baseline_record(prior_run_id, prior_req)
        await self._execute_run_pipeline(
            run_id=prior_run_id,
            req=prior_req,
            skip_checkpoint_create=self.settings.is_local_parity,
            preexisting_checkpoint_id="v13" if self.settings.is_local_parity else None,
        )
        prior_done = self.db.get_run(prior_run_id)
        if not self.settings.is_local_parity and (
            prior_done is None or prior_done.get("status") == "error"
        ):
            return

        _upsert_baseline_record(run_id, req)
        await self._execute_run_pipeline(
            run_id=run_id,
            req=req,
            skip_checkpoint_create=self.settings.is_local_parity,
            preexisting_checkpoint_id="v14" if self.settings.is_local_parity else None,
        )

    def selected_run_id(self) -> str | None:
        """Keep the visible result across a cold start of the dedicated Core."""
        if self.settings.dedicated:
            marker = self.settings.data_dir / ".session"
            if marker.is_file():
                return marker.read_text(encoding="ascii").strip() or None
        return None

    def select_run(self, run_id: str | None) -> None:
        if self.settings.dedicated:
            (self.settings.data_dir / ".session").write_text(run_id or "", encoding="ascii")

    async def start_run(
        self,
        req: RunCreateRequest,
        *,
        client_ip: str,
    ) -> dict[str, Any]:
        """Validate quotas/leases, create DB run record, and launch async execution."""
        allowed, _remaining, retry_after = self.db.check_and_increment_rate_limit(
            client_ip,
            bucket="runs_hourly",
            limit=self.settings.rate_limit_runs_per_hour,
            window_seconds=3600,
        )
        if not allowed:
            raise RateLimitExceededError(
                f"Hourly run limit ({self.settings.rate_limit_runs_per_hour}/hr) exceeded.",
                retry_after=retry_after,
            )

        if not self.settings.local_storage and self.settings.public_sandbox:
            await self.box.resolve_live_folder_id(req.box_folder_id, purpose="input")

        run_id = f"run-{uuid.uuid4().hex[:12]}"
        acquired = self.db.acquire_lease(
            "fork_lease",
            run_id,
            ttl_ms=self.settings.lease_ttl_ms,
            max_lifetime_ms=self.settings.lease_max_lifetime_ms,
        )
        if not acquired:
            raise LeaseBusyError(
                "Another air-gapped darkroom fork is currently active (3/3 Sprite cap guard)."
            )

        policy_b_dump = (
            req.policy_b.model_dump()
            if req.policy_b is not None
            else (
                DEFAULT_PRESETS[0]["branch_b"]
                if req.mode in ("ab_diff", "exfil_probe")
                else None
            )
        )
        self.db.create_run(
            run_id=run_id,
            mode=req.mode,
            box_folder_id=req.box_folder_id,
            file_ids=req.file_ids,
            instruction=req.instruction,
            orchestrator_tier=self.orchestrator.mode_name,
            runtime_mode=self.settings.orchestrator_mode,
            policy_a=req.policy_a.model_dump(),
            policy_b=policy_b_dump,
            status="queued",
        )

        # Ensure effective policy_b is carried into pipeline
        effective_req = req.model_copy(
            update={
                "policy_b": (
                    req.policy_b
                    if req.policy_b is not None
                    else (
                        RunCreateRequest.model_validate(
                            {"policy_b": policy_b_dump}
                        ).policy_b
                        if policy_b_dump is not None
                        else None
                    )
                )
            }
        )

        task = asyncio.create_task(
            self._run_with_lease_cleanup(run_id=run_id, req=effective_req)
        )
        self.background_tasks.add(task)
        task.add_done_callback(self.background_tasks.discard)

        return {
            "run_id": run_id,
            "stream_url": f"/api/runs/{run_id}/events",
            "checkpoint_pending": True,
        }

    async def _run_with_lease_cleanup(
        self,
        *,
        run_id: str,
        req: RunCreateRequest,
    ) -> None:
        try:
            await self._execute_run_pipeline(run_id=run_id, req=req)
        finally:
            self.db.release_lease("fork_lease", run_id)

    async def _execute_run_pipeline(
        self,
        *,
        run_id: str,
        req: RunCreateRequest,
        skip_checkpoint_create: bool = False,
        preexisting_checkpoint_id: str | None = None,
    ) -> None:
        t0 = time.perf_counter()
        stage_dir = self.settings.runs_tmp_dir / run_id / "inputs"
        artifacts_dir = self.settings.artifacts_dir / run_id
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        fork_name = self.settings.static_worker_name if self.settings.dedicated else format_fork_name(run_id)

        try:
            # 1. checkpoint_created (snapshot prior active run so Rewind restores pre-run state)
            if skip_checkpoint_create and preexisting_checkpoint_id:
                cp_id = preexisting_checkpoint_id
                cp_ms = 12
            else:
                active_cp = self.db.get_active_checkpoint()
                prev_run_id = self.selected_run_id()
                if active_cp and not self.settings.dedicated:
                    snap = active_cp.get("snapshot") or {}
                    cand = active_cp.get("run_id") or snap.get("restored_run_id")
                    if cand and cand != run_id:
                        prev_run_id = str(cand)
                if not prev_run_id:
                    for prior in self.db.list_runs(limit=5):
                        if prior["id"] != run_id and prior.get("status") in {"ready_to_commit", "committed"}:
                            prev_run_id = prior["id"]
                            break

                mode_label = _MODE_LABELS.get(req.mode, req.mode)
                cp = await self.checkpoints.create_checkpoint(
                    comment=f"Pre-run snapshot · {mode_label}",
                    run_id=prev_run_id or run_id,
                    fork_name=fork_name,
                    snapshot={
                        "restored_run_id": prev_run_id or run_id,
                        "prev_run_id": prev_run_id,
                        "next_run_id": run_id,
                    },
                )
                cp_id = cp["id"]
                cp_ms = cp["duration_ms"]

            self.db.update_run(
                run_id,
                checkpoint_before=cp_id,
                fork_name=fork_name,
                status="running",
            )
            self.sse.publish(
                run_id,
                "checkpoint_created",
                {"run_id": run_id, "checkpoint_id": cp_id, "elapsed_ms": cp_ms},
            )

            # 2. box_pulled
            staged_files = await self.box.stage_folder_files(
                req.box_folder_id, req.file_ids, stage_dir
            )
            if self.settings.dedicated and (
                not staged_files or req.file_ids and {f["id"] for f in staged_files} != set(req.file_ids)
            ):
                raise ValueError("Select available documents from this session.")
            box_conn_id = (
                await self.gateway.resolve_connection_id("box", self.settings.box_conn_id)
                if not self.settings.local_storage
                else self.settings.box_conn_id
            )
            gateway_box_route = self.gateway.build_connector_url(
                "box", box_conn_id, "2.0/files"
            )
            self.sse.publish(
                run_id,
                "box_pulled",
                {"files": staged_files, "gateway_route": (
                    "local_box_parity" if self.settings.dedicated else gateway_box_route
                )},
            )

            # Optional Deepgram STT on audio files BEFORE darkroom read-only lock,
            # writing transcripts into stage_dir so darkroom evaluates spoken waivers!
            deepgram_transcripts: list[dict[str, Any]] = []
            if req.use_connectors.deepgram:
                for fmeta in staged_files:
                    if fmeta.get("kind") == "audio":
                        audio_path = stage_dir / fmeta["name"]
                        if audio_path.exists():
                            tr = await self.deepgram.transcribe_file(audio_path)
                            deepgram_transcripts.append(tr)
                            tr_body = str(
                                tr.get("formatted_transcript")
                                or tr.get("transcript")
                                or ""
                            ).strip()
                            if tr_body:
                                tr_name = sanitize_filename(
                                    f"{audio_path.stem}.transcript.md",
                                    fallback="audio.transcript.md",
                                )
                                (stage_dir / tr_name).write_text(
                                    f"# Deepgram STT Transcript — {fmeta['name']}\n\n{tr_body}\n",
                                    encoding="utf-8",
                                )

            # Extract optional GitHub repo slug from instruction or staged Markdown docs
            detected_repo_slug = self._detect_github_repo_slug(req.instruction, stage_dir)

            _set_readonly_permissions(stage_dir)

            # 3. fork_spawned
            await self.orchestrator.reap_orphans(max_age_ms=self.settings.orphan_age_ms)
            self.sse.publish(
                run_id,
                "fork_spawned",
                {
                    "fork_name": fork_name,
                    "template": "forkline.analysis.v1" if self.settings.dedicated else f"{self.settings.darkroom_template}@{self.settings.darkroom_checkpoint}",
                    "ephemeral_disk": not self.settings.dedicated,
                    "active_sprites": 2 if self.settings.dedicated else 3,
                    "orchestrator_tier": self.orchestrator.mode_name,
                },
            )

            # Execute air-gapped chamber
            policy_a_dict = req.policy_a.model_dump()
            policy_b_dict = req.policy_b.model_dump() if req.policy_b else None
            chamber_res = await self.orchestrator.execute_chamber(
                run_id=run_id,
                inputs_dir=stage_dir,
                policy_a=policy_a_dict,
                policy_b=policy_b_dict,
                mode=req.mode,
                out_dir=artifacts_dir,
                timeout_ms=self.settings.run_timeout_ms,
            )
            runner_out = chamber_res.runner_output

            # 4. chamber_preflight
            preflight = dict(runner_out.get("preflight") or {
                "passed": False,
                "vm_secrets_found": 0,
                "connectors_visible": 0,
                "egress_policy": "unverified",
                "mode": "local_parity" if self.settings.is_local_parity else "sprites_2",
            })
            preflight["egress_policy"] = "unverified"
            self.sse.publish(
                run_id,
                "chamber_preflight",
                {
                    "passed": bool(preflight.get("passed", False)),
                    "vm_secrets": int(preflight.get("vm_secrets_found", 0)),
                    "connectors_visible": int(preflight.get("connectors_visible", 0)),
                    "egress_policy": str(preflight.get("egress_policy", "unverified")),
                },
            )

            # 5. Strip `plaintext_local` strictly into `pii_vault` & emit branch_completed
            branch_a_scrubbed, vault_a = extract_and_strip_pii_entries(
                runner_out.get("branch_a")
            )
            branch_b_scrubbed, vault_b = extract_and_strip_pii_entries(
                runner_out.get("branch_b")
            )
            self.db.store_pii_vault_entries(run_id, "a", vault_a)
            if vault_b:
                self.db.store_pii_vault_entries(run_id, "b", vault_b)

            quarantined = strip_pii_plaintext(
                runner_out.get("quarantined_injections") or []
            )

            if branch_a_scrubbed is not None:
                totals_a = branch_a_scrubbed.get("totals") or {}
                self.sse.publish(
                    run_id,
                    "branch_completed",
                    {
                        "branch": "a",
                        "policy_name": branch_a_scrubbed.get("policy_name", "Branch A"),
                        "duration_ms": int(branch_a_scrubbed.get("duration_ms", 0)),
                        "findings_count": len(branch_a_scrubbed.get("findings") or []),
                        "pii_tokens_scrubbed": int(totals_a.get("pii_tokens_scrubbed", 0)),
                        "quarantined_injections": len(quarantined),
                    },
                )

            if branch_b_scrubbed is not None:
                totals_b = branch_b_scrubbed.get("totals") or {}
                self.sse.publish(
                    run_id,
                    "branch_completed",
                    {
                        "branch": "b",
                        "policy_name": branch_b_scrubbed.get("policy_name", "Branch B"),
                        "duration_ms": int(branch_b_scrubbed.get("duration_ms", 0)),
                        "findings_count": len(branch_b_scrubbed.get("findings") or []),
                        "pii_tokens_scrubbed": int(totals_b.get("pii_tokens_scrubbed", 0)),
                        "quarantined_injections": len(quarantined),
                    },
                )

            # Optional additive connectors (strictly scrubbed excerpts only; skipped when Branch A PII redaction is off!)
            diff_obj = strip_pii_plaintext(runner_out.get("diff") or {})
            scrubbed_excerpt = str(
                (branch_a_scrubbed or {}).get("scrubbed_excerpt") or ""
            )
            branch_a_pii_off = req.policy_a.redact_pii_mode == "off"

            pinecone_hits: list[dict[str, Any]] = []
            if req.use_connectors.pinecone and not branch_a_pii_off:
                pinecone_hits = await self.pinecone.query_prior_runs(
                    run_id=run_id, scrubbed_text=scrubbed_excerpt
                )
                await self.pinecone.upsert_run_memory(
                    run_id=run_id,
                    scrubbed_text=scrubbed_excerpt,
                    metadata={
                        "mode": req.mode,
                        "box_folder_id": req.box_folder_id,
                        "discrepancy_count": (diff_obj.get("summary") or {}).get(
                            "discrepancy_count", 0
                        ),
                    },
                )

            github_checks: list[dict[str, Any]] = []
            if req.use_connectors.github:
                github_checks = await self.github.cross_check_checklist(
                    repo_slug=detected_repo_slug
                )

            llm_summary: dict[str, Any] | None = None
            if req.use_connectors.gemini and not branch_a_pii_off:
                llm_summary = await self.gemini.summarize_diff(
                    instruction=req.instruction,
                    scrubbed_excerpt=scrubbed_excerpt,
                    diff_summary=diff_obj.get("summary") or {},
                    findings=diff_obj.get("findings") or [],
                    quarantined_injections=quarantined,
                )

            # 6. diff_ready
            self.sse.publish(
                run_id,
                "diff_ready",
                {
                    "summary": diff_obj.get("summary") or {},
                    "metrics": diff_obj.get("metrics") or [],
                    **({"findings": diff_obj.get("findings") or []}
                       if len(diff_obj.get("findings") or []) <= 100 else
                       {"findings_count": len(diff_obj["findings"]),
                        "findings_url": f"/api/runs/{run_id}"}),
                    "pinecone_prior_hits": pinecone_hits,
                },
            )

            # 7. exfil_audit
            exfil_probe = strip_pii_plaintext(runner_out.get("exfil_probe") or {})
            if self.settings.dedicated:
                # The runner observes a socket failure. It cannot attest to a host audit record.
                exfil_probe.pop("egress_audit_event", None)
            exfil_proof = {
                **exfil_probe,
                "host_audit_endpoint": chamber_res.host_audit_endpoint,
                "egress_audit_events": chamber_res.egress_audit_events,
            }
            self.sse.publish(
                run_id,
                "exfil_audit",
                {
                    "host_audit_endpoint": chamber_res.host_audit_endpoint,
                    "probe_outcome": exfil_probe.get("outcome", "unverified"),
                    "denied_events": [event for event in chamber_res.egress_audit_events
                                      if event.get("action") == "deny"],
                    "hidden_layer_receipts": quarantined,
                },
            )

            # 8. fork_reaped
            self.sse.publish(
                run_id,
                "fork_reaped",
                {
                    "fork_name": chamber_res.fork_name,
                    "deleted": chamber_res.deleted,
                    "workspace_removed": self.settings.dedicated,
                    "active_sprites": await self.orchestrator.active_sprites_count(),
                    **({} if self.settings.dedicated else {"cold_storage_cost_usd": 0.0}),
                },
            )

            total_ms = max(1, int((time.perf_counter() - t0) * 1000))
            estimated_cost_usd = estimate_run_cost_usd(total_ms, mode=req.mode)
            artifacts = strip_pii_plaintext(runner_out.get("artifacts") or {})
            input_manifest = runner_out.get("input_manifest") or staged_files
            raw_xray_pages = runner_out.get("xray_pages")
            if not raw_xray_pages and isinstance(runner_out.get("artifacts"), dict):
                raw_xray_pages = runner_out["artifacts"].get("xray_pages")
            if not raw_xray_pages and isinstance(runner_out.get("xray"), dict):
                raw_xray_pages = runner_out["xray"].get("pages")
            all_vault_entries = vault_a + vault_b
            if isinstance(raw_xray_pages, list) and raw_xray_pages:
                safe_xray_pages = sanitize_xray_pages(
                    raw_xray_pages, vault_entries=all_vault_entries
                )
            elif quarantined:
                safe_xray_pages = sanitize_xray_pages(
                    synthesize_xray_pages(quarantined, input_manifest),
                    vault_entries=all_vault_entries,
                )
            else:
                safe_xray_pages = []
            self.db.update_run(
                run_id,
                status="ready_to_commit",
                duration_ms=total_ms,
                estimated_cost_usd=estimated_cost_usd,
                preflight=preflight,
                input_manifest=input_manifest,
                quarantined_injections=quarantined,
                xray_pages=safe_xray_pages,
                branch_a=branch_a_scrubbed,
                branch_b=branch_b_scrubbed,
                diff=diff_obj,
                exfil_probe=exfil_proof,
                artifacts=artifacts,
                llm_summary=llm_summary,
                pinecone_hits=pinecone_hits,
                github_checks=github_checks,
                deepgram_transcripts=deepgram_transcripts,
            )

            # 9. done
            self.select_run(run_id)
            self.sse.publish(
                run_id,
                "done",
                {
                    "run_id": run_id,
                    "status": "ready_to_commit",
                    "total_ms": total_ms,
                },
            )
        except Exception as exc:
            total_ms = max(1, int((time.perf_counter() - t0) * 1000))
            err_payload = {
                "run_id": run_id,
                "status": "error",
                "total_ms": total_ms,
                "error_code": type(exc).__name__,
                "message": str(exc)[:400],
                "recoverable": True,
            }
            self.db.update_run(
                run_id,
                status="error",
                duration_ms=total_ms,
                error=err_payload,
            )
            self.sse.publish(run_id, "run_error", err_payload)
        finally:
            _restore_writable_permissions(stage_dir)
            shutil.rmtree(self.settings.runs_tmp_dir / run_id, ignore_errors=True)

    def _resolve_redacted_pdf_entries(
        self,
        run_id: str,
        artifacts: dict[str, Any],
        branch_key: str,
        *,
        source: str | None = None,
    ) -> list[tuple[dict[str, Any], Path]]:
        """Return branch-matching redacted PDFs on disk sorted by (-tokens_replaced, source_name)."""
        raw_list = verified_pdfs(artifacts, branch_key)
        sorted_entries = sorted(
            (e for e in raw_list if isinstance(e, dict)),
            key=lambda entry: (
                -int(entry.get("tokens_replaced") or 0),
                str(entry.get("source_name") or ""),
            ),
        )

        wanted = (source or "").strip().lower()
        if wanted:
            sorted_entries = [
                entry
                for entry in sorted_entries
                if str(entry.get("source_name") or "").strip().lower() == wanted
                or str(entry.get("redacted_name") or "").strip().lower() == wanted
            ]

        art_dir = self.settings.artifacts_dir / run_id
        resolved: list[tuple[dict[str, Any], Path]] = []
        for entry in sorted_entries:
            rel = entry.get("rel_path") or entry.get("redacted_name")
            candidate = _resolve_safe_artifact_path(art_dir, rel)
            if candidate is None or hashlib.sha256(candidate.read_bytes()).hexdigest() != entry["sha256"]:
                raise ValueError("PDF verification failed. Run the analysis again.")
            resolved.append((entry, candidate))
        return resolved

    def count_commit_artifacts(
        self,
        run_id: str,
        *,
        branch: str = "a",
    ) -> int:
        """Return exact Box commit artifact count (1 dossier + 1 CSV + N redacted PDFs) for a branch."""
        run = self.db.get_run(run_id)
        if run is None:
            raise KeyError(f"Run '{run_id}' not found.")
        branch_key = "b" if branch == "b" and run.get("branch_b") is not None else "a"
        artifacts = run.get("artifacts") or {}
        resolved_pdfs = self._resolve_redacted_pdf_entries(run_id, artifacts, branch_key)
        if resolved_pdfs:
            seen_names: set[str] = set()
            for entry, _candidate in resolved_pdfs:
                upload_name = sanitize_filename(
                    entry.get("redacted_name")
                    or f"Redacted-Source-{branch_key.upper()}.pdf"
                )
                seen_names.add(upload_name)
            return 2 + len(seen_names)
        counts = compute_commit_artifact_counts(
            artifacts,
            has_branch_b=run.get("branch_b") is not None,
            status=str(run.get("status") or "ready_to_commit"),
        )
        return counts.get(branch_key, counts["a"])

    def get_run_xray(self, run_id: str) -> dict[str, Any]:
        """Return zero-PII X-Ray blueprint pages for `run_id`, synthesizing from quarantine if absent."""
        run = self.db.get_run(run_id)
        if run is None:
            raise KeyError(f"Run '{run_id}' not found.")
        pages = run.get("xray_pages") or []
        if not pages and run.get("quarantined_injections"):
            pages = synthesize_xray_pages(
                run.get("quarantined_injections"),
                run.get("input_manifest") or [],
            )
        safe_pages = sanitize_xray_pages(pages)
        return {
            "run_id": run_id,
            "pages": safe_pages,
        }

    def build_export_payload(
        self,
        run_id: str,
        *,
        fmt: str,
        branch: str = "a",
        source: str | None = None,
    ) -> tuple[bytes, str, str]:
        """Return `(content_bytes, media_type, sanitized_filename)` for export download."""
        run = self.db.get_run(run_id)
        if run is None:
            raise KeyError(f"Run '{run_id}' not found.")

        branch_key = "b" if branch == "b" and run.get("branch_b") is not None else "a"
        art_dir = self.settings.artifacts_dir / run_id
        artifacts = run.get("artifacts") or {}

        if self.settings.dedicated:
            if run["status"] not in {"ready_to_commit", "committed"}:
                raise ValueError("This chamber has no confirmed result.")
            hashes = artifacts.get("verified_sha256")
            if not hashes:
                raise ValueError("Artifact manifest missing.")
            for name, expected in hashes.items():
                path = _resolve_safe_artifact_path(art_dir, name)
                if not path or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                    raise ValueError("Saved artifact changed. Run the analysis again.")

        if fmt == "review":
            diff = run.get("diff") or {}
            items = diff.get("review")
            if items is None or not run.get("branch_b"):
                raise ValueError("Run an A/B comparison to create a review list.")
            if source is not None:
                if not re.fullmatch(r"[0-9]{1,9}", source) or int(source) >= len(items):
                    raise ValueError("Invalid supplier selection")
                supplier = items[int(source)]["supplier"]
                items = [item for item in items if item["supplier"] == supplier]
            stream = io.StringIO(newline="")
            writer = csv.writer(stream)
            writer.writerow(["supplier", "invoice", "source_file", "row", "a_usd", "b_usd",
                             "a_minus_b_usd", "decisions", "rules", "evidence", "source_sha256"])
            for item in items:
                facts = [diff["findings"][i] for i in item["reasons"]]
                texts = [
                    " | ".join(f"{f['category']} {f['branch_a_status']} -> {f['branch_b_status']}" for f in facts),
                    " | ".join(f"{f['reasoning']['branch_a_rule']} vs {f['reasoning']['branch_b_rule']}" for f in facts),
                    " | ".join(f"{f['reasoning']['file_name']} {f['reasoning']['locator']} {f['reasoning']['formula']}" for f in facts),
                    " | ".join(dict.fromkeys(f["reasoning"]["input_sha256"] for f in facts)),
                ]
                writer.writerow([*(neutralize_csv_cell(item[k]) for k in ("supplier", "invoice", "file")),
                                 item["row"], *(f"{n/100:.2f}" for n in (item["a"], item["b"], item["a"] - item["b"])),
                                 *(neutralize_csv_cell(text) for text in texts)])
            return stream.getvalue().encode("utf-8"), "text/csv; charset=utf-8", f"review-{run_id}.csv"

        if fmt == "json":
            safe_json = json.dumps(
                strip_pii_plaintext(run), indent=2, ensure_ascii=False
            ).encode("utf-8")
            fname = sanitize_filename(f"forkline-{run_id}-branch-{branch_key}.json")
            return safe_json, "application/json; charset=utf-8", fname

        if fmt == "md":
            rel = artifacts.get(f"dossier_{branch_key}_md")
            safe_md = _resolve_safe_artifact_path(art_dir, rel)
            if safe_md is not None:
                content = safe_md.read_bytes()
            else:
                branch_data = run.get(f"branch_{branch_key}") or {}
                lines = [
                    f"# Forkline Dossier — {run_id} (Branch {branch_key.upper()})",
                    "",
                    f"- Policy: {branch_data.get('policy_name', branch_key.upper())}",
                    f"- Status: {run.get('status')}",
                ]
                content = ("\n".join(lines) + "\n").encode("utf-8")
            fname = sanitize_filename(f"Forkline-Dossier-{run_id}-{branch_key}.md")
            return content, "text/markdown; charset=utf-8", fname

        if fmt == "csv":
            rel = artifacts.get(f"ledger_{branch_key}_csv")
            safe_csv_path = _resolve_safe_artifact_path(art_dir, rel)
            fname = sanitize_filename(f"Reconciliation-Ledger-{run_id}-{branch_key}.csv")
            if self.settings.dedicated:
                if safe_csv_path is None or rel not in hashes:
                    raise ValueError("Verified ledger unavailable")
                return safe_csv_path.read_bytes(), "text/csv; charset=utf-8", fname
            if safe_csv_path is not None:
                raw_csv = safe_csv_path.read_text(encoding="utf-8")
            else:
                raw_csv = "finding_id,label,status,value\n"
                for f in (run.get(f"branch_{branch_key}") or {}).get("findings") or []:
                    raw_csv += f"{f.get('id')},{f.get('label')},{f.get('status')},{f.get('value')}\n"
            safe_csv = neutralize_csv_text(raw_csv).encode("utf-8")
            return safe_csv, "text/csv; charset=utf-8", fname

        if fmt == "redacted_pdf":
            resolved = self._resolve_redacted_pdf_entries(
                run_id, artifacts, branch_key, source=source
            )
            if resolved:
                entry, candidate = resolved[0]
                pdf_bytes = candidate.read_bytes()
                fname = sanitize_filename(
                    entry.get("redacted_name")
                    or f"Redacted-{run_id}-{branch_key}.pdf"
                )
                return pdf_bytes, "application/pdf", fname
            if source and source.strip():
                raise FileNotFoundError(
                    f"No redacted PDF artifact matching source '{source.strip()}' for run '{run_id}' (branch {branch_key})."
                )
            raise FileNotFoundError(
                f"No redacted PDF artifact available for run '{run_id}' (branch {branch_key})."
            )

        raise ValueError(f"Unsupported export format: {fmt}")

    @staticmethod
    def _is_safe_repo_slug(slug: str) -> bool:
        if ".." in slug or "%" in slug or "\\" in slug:
            return False
        parts = slug.split("/")
        if len(parts) != 2:
            return False
        owner, repo = parts
        return (
            bool(owner)
            and bool(repo)
            and owner not in (".", "..")
            and repo not in (".", "..")
        )

    @classmethod
    def _detect_github_repo_slug(cls, instruction: str, stage_dir: Path) -> str:
        match = _GITHUB_REPO_RE.search(instruction or "")
        if match and cls._is_safe_repo_slug(match.group(1)):
            return match.group(1)
        if stage_dir.exists():
            for md_file in sorted(stage_dir.glob("*.md")):
                try:
                    text = md_file.read_text(encoding="utf-8", errors="ignore")[:8192]
                except OSError:
                    continue
                m = _GITHUB_REPO_RE.search(text)
                if m and cls._is_safe_repo_slug(m.group(1)):
                    return m.group(1)
        return "forkline/vendor-ops"

    async def run_automation_sweep(self, *, force: bool = False) -> dict[str, Any]:
        """Loopback cron sweep: inspect primary Box inbox and trigger real darkroom run if changed."""
        folders = await self.box.list_folders()
        input_folders = [
            f
            for f in folders
            if not str(f.get("path", "")).rstrip("/").lower().endswith("/outputs")
            and f.get("id") != "folder-outputs"
            and f.get("files")
        ]
        if not input_folders:
            return {
                "status": "noop_empty",
                "files_scanned": 0,
                "changed": False,
            }

        target = input_folders[0]
        folder_id = str(target["id"])
        files = list(target.get("files") or [])
        current_sig = sorted(
            (str(f.get("name", "")), str(f.get("sha256", "")), int(f.get("size_bytes", 0)))
            for f in files
        )

        # Check latest non-error run for this folder
        latest_matching = next(
            (
                r
                for r in self.db.list_runs(limit=10)
                if r.get("box_folder_id") == folder_id
                and r.get("status") in ("ready_to_commit", "committed")
            ),
            None,
        )
        if latest_matching is not None and not force:
            prev_sig = sorted(
                (
                    str(m.get("name", "")),
                    str(m.get("sha256", "")),
                    int(m.get("bytes", 0)),
                )
                for m in (latest_matching.get("input_manifest") or [])
            )
            if prev_sig == current_sig:
                return {
                    "status": "noop_unchanged",
                    "folder_id": folder_id,
                    "latest_run_id": latest_matching["id"],
                    "files_scanned": len(files),
                    "changed": False,
                }

        run_id = f"run-sweep-{uuid.uuid4().hex[:8]}"
        acquired = self.db.acquire_lease(
            "fork_lease",
            run_id,
            ttl_ms=self.settings.lease_ttl_ms,
            max_lifetime_ms=self.settings.lease_max_lifetime_ms,
        )
        if not acquired:
            raise LeaseBusyError(
                "Active darkroom run holds fork_lease; scheduled sweep deferred."
            )

        preset = DEFAULT_PRESETS[0]
        req = RunCreateRequest.model_validate(
            {
                "mode": "ab_diff",
                "box_folder_id": folder_id,
                "file_ids": [],
                "instruction": f"Scheduled Box inbox sweep for {target.get('path', folder_id)}.",
                "policy_a": preset["branch_a"],
                "policy_b": preset["branch_b"],
                "use_connectors": {
                    "gemini": False,
                    "pinecone": False,
                    "deepgram": False,
                    "github": False,
                },
            }
        )
        self.db.create_run(
            run_id=run_id,
            mode=req.mode,
            box_folder_id=req.box_folder_id,
            file_ids=req.file_ids,
            instruction=req.instruction,
            orchestrator_tier=self.orchestrator.mode_name,
            runtime_mode=self.settings.orchestrator_mode,
            policy_a=req.policy_a.model_dump(),
            policy_b=req.policy_b.model_dump() if req.policy_b else None,
            status="queued",
        )
        try:
            await self._execute_run_pipeline(run_id=run_id, req=req)
        finally:
            self.db.release_lease("fork_lease", run_id)

        finished = self.db.get_run(run_id)
        return {
            "status": "swept",
            "run_id": run_id,
            "run_status": finished["status"] if finished else "unknown",
            "folder_id": folder_id,
            "files_scanned": len(files),
            "changed": True,
        }

    async def commit_to_box(
        self,
        run_id: str,
        req: CommitRequest,
    ) -> dict[str, Any]:
        """Upload versioned deliverable pack to Box and prove HTTP 403 DELETE guard."""
        run = self.db.get_run(run_id)
        if run is None:
            raise KeyError(f"Run '{run_id}' not found.")

        if self.settings.dedicated and run["status"] not in {"ready_to_commit", "committed"}:
            raise ValueError("Only verified chamber results can be saved.")
        branch_key = "b" if req.branch == "b" and run.get("branch_b") is not None else "a"
        if self.settings.public_sandbox:
            if self.settings.local_storage:
                target_folder = "folder-outputs"
            else:
                if req.target_folder_id:
                    await self.box.resolve_live_folder_id(
                        req.target_folder_id, purpose="outputs"
                    )
                target_folder = await self.box.resolve_live_folder_id(
                    "folder-outputs", purpose="outputs"
                )
        elif self.settings.local_storage:
            target_folder = req.target_folder_id or "folder-outputs"
        else:
            target_folder = await self.box.resolve_live_folder_id(
                req.target_folder_id, purpose="outputs"
            )

        box_files: list[dict[str, Any]] = []
        # 1. Dossier Markdown
        md_bytes, _mt, _fn = self.build_export_payload(run_id, fmt="md", branch=branch_key)
        md_res = await self.box.upload_file(
            target_folder, f"Forkline-Dossier-{branch_key.upper()}.md", md_bytes
        )
        box_files.append(
            {
                "name": md_res["name"],
                "box_file_id": md_res["box_file_id"],
                "version_id": md_res["version_id"],
                "box_url": md_res["box_url"],
                "http_status": 201,
                "sha256": md_res["sha256"],
            }
        )

        # 2. Formula-neutralized Ledger CSV
        csv_bytes, _mt, _fn = self.build_export_payload(run_id, fmt="csv", branch=branch_key)
        csv_res = await self.box.upload_file(
            target_folder, f"Reconciliation-Ledger-{branch_key.upper()}.csv", csv_bytes
        )
        box_files.append(
            {
                "name": csv_res["name"],
                "box_file_id": csv_res["box_file_id"],
                "version_id": csv_res["version_id"],
                "box_url": csv_res["box_url"],
                "http_status": 201,
                "sha256": csv_res["sha256"],
            }
        )

        # 3. Physically Redacted PDFs (all branch-matching PDFs, highest tokens_replaced first)
        seen_pdf_names: set[str] = set()
        for entry, candidate in self._resolve_redacted_pdf_entries(
            run_id, run.get("artifacts") or {}, branch_key
        ):
            upload_name = sanitize_filename(
                entry.get("redacted_name")
                or f"Redacted-Source-{branch_key.upper()}.pdf"
            )
            if upload_name in seen_pdf_names:
                continue
            seen_pdf_names.add(upload_name)
            pdf_res = await self.box.upload_file(
                target_folder, upload_name, candidate.read_bytes()
            )
            box_files.append(
                {
                    "name": pdf_res["name"],
                    "box_file_id": pdf_res["box_file_id"],
                    "version_id": pdf_res["version_id"],
                    "box_url": pdf_res["box_url"],
                    "http_status": 201,
                    "sha256": pdf_res["sha256"],
                }
            )

        # 4. Optional spoken executive brief via Deepgram HTTP /v1/speak
        if req.include_audio_brief:
            summary_text = (run.get("llm_summary") or {}).get("summary") or (
                f"Forkline audit commit for run {run_id}, branch {branch_key.upper()}."
            )
            audio_bytes, ext, _mode = await self.deepgram.synthesize_brief(summary_text)
            aud_res = await self.box.upload_file(
                target_folder, f"Executive-Brief-{branch_key.upper()}.{ext}", audio_bytes
            )
            box_files.append(
                {
                    "name": aud_res["name"],
                    "box_file_id": aud_res["box_file_id"],
                    "version_id": aud_res["version_id"],
                    "box_url": aud_res["box_url"],
                    "http_status": 201,
                    "sha256": aud_res["sha256"],
                }
            )

        # 5. Create post-commit checkpoint & run mechanical HTTP 403 DELETE guard proof
        storage_label = _STORAGE_LABELS.get(
            self.settings.storage_mode, self.settings.storage_mode
        )
        cp = await self.checkpoints.create_checkpoint(
            comment=f"Saved Branch {branch_key.upper()} · {storage_label}" if self.settings.dedicated
            else f"Committed Branch {branch_key.upper()} to Box · {storage_label}",
            run_id=run_id,
            fork_name=run.get("fork_name"),
            snapshot={"restored_run_id": run_id},
        )
        delete_check = await self.box.prove_delete_blocked()

        commit_receipt = {
            "box_files": box_files,
            "checkpoint_id": cp["id"],
            "storage_mode": self.settings.storage_mode,
            "non_destructive_delete_check": delete_check,
        }
        self.db.update_run(
            run_id,
            checkpoint_after=cp["id"],
            status="committed",
            box_commit=commit_receipt,
        )
        return commit_receipt
