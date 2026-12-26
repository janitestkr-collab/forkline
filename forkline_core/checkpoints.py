"""Sprites 2 Checkpoint & Atomic Time-Travel Rewind Manager.

- In live Sprites 2, invokes `sprite-env checkpoints create --comment ...` from the
  in-Sprite service process (or control-plane `POST /v1/sprites/{name}/checkpoint`
  with `Sprites-Api-Version: 2026-12-01`), and `POST /v1/sprites/{name}/checkpoints/{id}/restore`.
- Serializes rewinds via SQLite `restore_lease` mutex and blocks rewind while a
  `fork_lease` run is active.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import time
from typing import Any

import httpx

from forkline_core.config import Settings
from forkline_core.db import ForklineDB
from forkline_core.gateway_client import GatewayClient
from forkline_core.orchestrator import build_broker_signed_headers

_CHECKPOINT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


class CheckpointConflictError(RuntimeError):
    """Raised when a rewind collides with an active fork or restore lease."""


class CheckpointNotFoundError(KeyError):
    """Raised when a requested checkpoint ID does not exist."""


class CheckpointManager:
    """Durable checkpoint lifecycle backed by SQLite WAL + Sprites 2 API."""

    def __init__(
        self,
        settings: Settings,
        db: ForklineDB,
        gateway: GatewayClient,
    ) -> None:
        self.settings = settings
        self.db = db
        self.gateway = gateway

    def ensure_seed_checkpoints(
        self,
        baseline_run_id: str | None = None,
        prev_run_id: str | None = None,
    ) -> None:
        """Seed synthetic baseline checkpoints (v12 -> v13 -> v14) strictly in `local_parity` mode."""
        if not self.settings.is_local_parity:
            return
        if self.db.list_checkpoints():
            return
        prior_id = prev_run_id or baseline_run_id
        self.db.create_checkpoint(
            checkpoint_id="v12",
            seq=12,
            comment="Baseline workspace initialized (/Forkline-Judge-Sandbox)",
            run_id=prior_id,
            fork_name="forkline-run-seed12",
            duration_ms=790,
            snapshot={"restored_run_id": prior_id},
            set_active=False,
        )
        self.db.create_checkpoint(
            checkpoint_id="v13",
            seq=13,
            comment="Pre-run snapshot · Zero-Trust vs Fast-Track calibration",
            run_id=prior_id,
            fork_name="forkline-run-basev13",
            duration_ms=815,
            snapshot={"restored_run_id": prior_id},
            set_active=False,
        )
        self.db.create_checkpoint(
            checkpoint_id="v14",
            seq=14,
            comment="Verified A/B reconciliation baseline (0 VM secrets · DENY *)",
            run_id=baseline_run_id,
            fork_name="forkline-run-baseq4",
            duration_ms=840,
            snapshot={"restored_run_id": baseline_run_id},
            set_active=True,
        )

    @staticmethod
    def _parse_seq(checkpoint_id: str) -> int | None:
        if checkpoint_id.startswith("v") and checkpoint_id[1:].isdigit():
            return int(checkpoint_id[1:])
        return None

    async def sync_live_checkpoints(self) -> list[dict[str, Any]]:
        """Sync real Sprites 2 checkpoints into SQLite when running in live mode."""
        if self.settings.is_local_parity:
            return self.db.list_checkpoints()

        raw_items: list[dict[str, Any]] = []
        sprite_env_bin = shutil.which("sprite-env")
        if sprite_env_bin:
            try:
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [sprite_env_bin, "checkpoints", "list", "--json"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    parsed = json.loads(proc.stdout)
                    items = (
                        parsed.get("checkpoints")
                        or parsed.get("items")
                        or (parsed if isinstance(parsed, list) else [])
                    )
                    if isinstance(items, list):
                        raw_items = [e for e in items if isinstance(e, dict)]
            except Exception:
                raw_items = []
        elif self.settings.orchestrator_mode != "fly_broker":
            try:
                resp = await self.gateway.sprites_control_request(
                    "GET",
                    f"v1/sprites/{self.settings.sprite_name}/checkpoints",
                    timeout_s=10.0,
                )
                if resp.status_code == 200:
                    parsed = resp.json()
                    items = (
                        parsed.get("checkpoints")
                        or parsed.get("items")
                        or (parsed if isinstance(parsed, list) else [])
                        if isinstance(parsed, dict)
                        else parsed
                    )
                    if isinstance(items, list):
                        raw_items = [e for e in items if isinstance(e, dict)]
            except Exception:
                raw_items = []

        if raw_items:
            existing_active = self.db.get_active_checkpoint()
            for idx, item in enumerate(raw_items):
                cid = str(item.get("id") or item.get("checkpoint_id") or "").strip()
                if not cid or not _CHECKPOINT_ID_RE.fullmatch(cid):
                    continue
                existing = self.db.get_checkpoint(cid)
                prior_snap = dict(existing.get("snapshot") or {}) if existing else {}
                prior_snap["remote_verified"] = True
                prior_snap.setdefault("source", "sprites_2")
                is_last = idx == len(raw_items) - 1
                self.db.create_checkpoint(
                    checkpoint_id=cid,
                    seq=self._parse_seq(cid) or (existing["seq"] if existing else idx + 1),
                    comment=str(
                        item.get("comment")
                        or (existing["comment"] if existing else f"Sprites 2 checkpoint {cid}")
                    ),
                    run_id=existing["run_id"] if existing else None,
                    fork_name=existing["fork_name"] if existing else None,
                    duration_ms=int(
                        item.get("duration_ms")
                        or (existing["duration_ms"] if existing else 0)
                    ),
                    snapshot=prior_snap,
                    set_active=bool(
                        existing["active"] if existing else (existing_active is None and is_last)
                    ),
                )
        return self.db.list_checkpoints()

    async def _broker_checkpoint_request(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        timeout_s: float = 20.0,
    ) -> Any:
        body_bytes = json.dumps(
            payload, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        headers = build_broker_signed_headers(
            os.environ.get("BROKER_HMAC_SECRET", ""), body_bytes
        )
        headers["Content-Type"] = "application/json"
        return await self.gateway.sprites_control_request(
            "POST",
            path,
            connection_id=self.settings.broker_conn_id,
            base_url_override=self.settings.broker_base_url or None,
            headers=headers,
            content=body_bytes,
            timeout_s=timeout_s,
        )

    async def create_checkpoint(
        self,
        *,
        comment: str,
        run_id: str | None = None,
        fork_name: str | None = None,
        snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a ~1s checkpoint in Sprites 2 (or SQLite WAL snapshot in parity mode)."""
        t0 = time.perf_counter()
        remote_id: str | None = None

        if not self.settings.is_local_parity:
            sprite_env_bin = shutil.which("sprite-env")
            if sprite_env_bin:
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [sprite_env_bin, "checkpoints", "create", "--comment", comment],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    for token in proc.stdout.strip().split():
                        if token.startswith("v") and token[1:].isdigit():
                            remote_id = token
                            break
            elif self.settings.orchestrator_mode == "fly_broker":
                resp = await self._broker_checkpoint_request(
                    "checkpoint-create",
                    {"sprite_name": self.settings.sprite_name, "comment": comment},
                    timeout_s=15.0,
                )
                if resp.status_code in (200, 201):
                    data = resp.json()
                    if isinstance(data, dict) and data.get("id"):
                        remote_id = str(data["id"])
            else:
                resp = await self.gateway.sprites_control_request(
                    "POST",
                    f"v1/sprites/{self.settings.sprite_name}/checkpoint",
                    json_body={"comment": comment},
                    timeout_s=15.0,
                )
                if resp.status_code in (200, 201):
                    data = resp.json()
                    if isinstance(data, dict) and data.get("id"):
                        remote_id = str(data["id"])

        elapsed_ms = max(5, int((time.perf_counter() - t0) * 1000))
        snap_payload = dict(snapshot or {"restored_run_id": run_id})
        if not self.settings.is_local_parity:
            snap_payload["remote_verified"] = remote_id is not None
        return self.db.create_checkpoint(
            checkpoint_id=remote_id,
            seq=self._parse_seq(remote_id) if remote_id else None,
            comment=comment,
            run_id=run_id,
            fork_name=fork_name,
            duration_ms=elapsed_ms,
            snapshot=snap_payload,
            set_active=True,
        )

    async def rewind(
        self,
        checkpoint_id: str,
        *,
        confirm: bool = True,
    ) -> dict[str, Any]:
        """Atomically rewind active state to `checkpoint_id`."""
        if not confirm:
            raise ValueError("Explicit confirm=true is required to rewind a checkpoint.")
        if not _CHECKPOINT_ID_RE.fullmatch(checkpoint_id):
            raise ValueError(f"Invalid checkpoint identifier '{checkpoint_id}'.")

        if self.db.get_active_lease(
            "fork_lease", max_lifetime_ms=self.settings.lease_max_lifetime_ms
        ):
            raise CheckpointConflictError(
                "Cannot rewind while an ephemeral darkroom fork is currently active."
            )

        holder_id = f"rewind-{checkpoint_id}-{int(time.time() * 1000)}"
        acquired = self.db.acquire_lease(
            "restore_lease",
            holder_id,
            ttl_ms=15_000,
            max_lifetime_ms=30_000,
        )
        if not acquired:
            raise CheckpointConflictError("Another checkpoint rewind is already in progress.")

        try:
            target = self.db.get_checkpoint(checkpoint_id)
            previous = self.db.get_active_checkpoint()
            previous_id = previous["id"] if previous else checkpoint_id

            if self.settings.is_local_parity:
                if target is None:
                    raise CheckpointNotFoundError(
                        f"Checkpoint '{checkpoint_id}' not found."
                    )
            else:
                if target is not None and (target.get("snapshot") or {}).get(
                    "remote_verified"
                ) is False:
                    raise CheckpointConflictError(
                        f"Checkpoint '{checkpoint_id}' is local-only and cannot be restored on Sprites 2."
                    )
                if target is None and self.settings.orchestrator_mode != "fly_broker":
                    await self.sync_live_checkpoints()
                    target = self.db.get_checkpoint(checkpoint_id)
                    if target is None and self.db.list_checkpoints():
                        raise ValueError(
                            f"Checkpoint '{checkpoint_id}' does not exist in live Sprites 2 checkpoints."
                        )

                try:
                    if self.settings.orchestrator_mode == "fly_broker":
                        resp = await self._broker_checkpoint_request(
                            "checkpoint-restore",
                            {
                                "sprite_name": self.settings.sprite_name,
                                "checkpoint_id": checkpoint_id,
                            },
                            timeout_s=20.0,
                        )
                    else:
                        resp = await self.gateway.sprites_control_request(
                            "POST",
                            f"v1/sprites/{self.settings.sprite_name}/checkpoints/{checkpoint_id}/restore",
                            timeout_s=20.0,
                        )
                except httpx.HTTPError as exc:
                    raise CheckpointConflictError(
                        f"Sprites 2 checkpoint restore unreachable: {exc}"
                    ) from exc

                if resp.status_code in (400, 404, 422):
                    raise ValueError(
                        f"Sprites 2 checkpoint '{checkpoint_id}' not found or non-remote ({resp.status_code}): {resp.text[:250]}"
                    )
                if resp.status_code == 409:
                    raise CheckpointConflictError(
                        f"Sprites 2 checkpoint restore conflict ({resp.status_code}): {resp.text[:250]}"
                    )
                if resp.status_code == 502 and any(
                    tok in resp.text.lower() for tok in ("404", "400", "not found")
                ):
                    raise ValueError(
                        f"Sprites 2 checkpoint '{checkpoint_id}' not available remotely: {resp.text[:250]}"
                    )
                if resp.status_code not in (200, 202):
                    raise CheckpointConflictError(
                        f"Sprites 2 checkpoint restore unavailable ({resp.status_code}): {resp.text[:250]}"
                    )

                if target is None:
                    self.db.create_checkpoint(
                        checkpoint_id=checkpoint_id,
                        seq=self._parse_seq(checkpoint_id),
                        comment=f"Restored Sprites 2 checkpoint {checkpoint_id}",
                        snapshot={"remote_verified": True, "source": "sprites_2"},
                        set_active=True,
                    )
                    target = self.db.get_checkpoint(checkpoint_id)

            self.db.set_active_checkpoint(checkpoint_id)
            snapshot = (target.get("snapshot") or {}) if target else {}
            restored_run_id = (
                snapshot.get("prev_run_id")
                or snapshot.get("restored_run_id")
                or (target.get("run_id") if target else None)
            )
            if restored_run_id is None:
                latest = self.db.get_latest_run()
                restored_run_id = latest["id"] if latest else None

            return {
                "rewinding_to": checkpoint_id,
                "previous_checkpoint": previous_id,
                "expected_reconnect_ms": 2500 if not self.settings.is_local_parity else 150,
                "restored_run_id": restored_run_id,
                "checkpoints": self.db.list_checkpoints(),
            }
        finally:
            self.db.release_lease("restore_lease", holder_id)
