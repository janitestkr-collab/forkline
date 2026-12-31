"""Boxless Custom API path. Only a dedicated, disposable darkroom-base may be reset."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import httpx

from forkline_core.config import Settings
from forkline_core.gateway_client import GatewayClient
from forkline_core.orchestrator import (
    FS_WRITE_MAX_BYTES, VALID_CHAMBER_MODES, ChamberExecutionResult,
    _pack_inputs_tar, extract_artifacts_tar_bytes,
)

_ROOT = "v1/sprites/darkroom-base"
_ARCHIVE = "/tmp/forkline-input.tar.gz"
_PROGRAM = Path(__file__).with_name("chamber_entry.py").read_text(encoding="utf8")
_PROGRESS = {"sprite_status", "image_status", "sprite_suspended"}


def terminal(response: httpx.Response, kind: str) -> dict[str, Any]:
    """An HTTP 200 may end with an error, truncation, or no terminal event."""
    progress = _PROGRESS | ({"exec_status"} if kind == "exec" else set())
    final = None
    for line in response.iter_lines():
        if not line.strip():
            continue
        event = json.loads(line)
        if final is not None or not isinstance(event, dict):
            raise RuntimeError(f"Invalid {kind} stream")
        if event.get("type") == kind:
            final = event
        elif event.get("type") not in progress:
            raise RuntimeError(f"Sprites {kind} failed or returned an unexpected event")
    if final is None:
        raise RuntimeError(f"Missing {kind} confirmation")
    return final


def verify(stdout: str, digest: str, mode: str, inputs: Path, out: Path) -> dict[str, Any]:
    payload = json.loads(stdout)
    result = payload["result"]
    preflight = result["preflight"]
    if (payload["input_digest"] != digest or preflight.get("passed") is not True
            or preflight.get("mode") != "sprites_2" or preflight.get("connectors_visible") != 0
            or preflight.get("vm_secrets_found") != 0 or preflight.get("fs_secrets_found") != 0):
        raise RuntimeError("Chamber identity or preflight failed")
    manifest = {entry["name"]: entry["sha256"] for entry in result["input_manifest"]}
    if not manifest or manifest != {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                    for p in inputs.iterdir() if p.is_file() and p.name != ".forkline_meta.json"}:
        raise RuntimeError("Chamber input manifest mismatch")
    expected = payload["sha256"]
    artifacts = result["artifacts"]
    for branch in ("a",) if mode == "single" else ("a", "b"):
        if not result.get(f"branch_{branch}"):
            raise RuntimeError("Missing branch")
        for key, name in (("dossier", "Forkline-Dossier-{}.md"), ("ledger", "Reconciliation-Ledger-{}.csv")):
            rel = "artifacts/" + name.format(branch.upper())
            if artifacts.get(f"{key}_{branch}_{rel.split('.')[-1]}") != rel or rel not in expected:
                raise RuntimeError("Missing chamber export")
    for key in ("redacted_pdfs", "redacted_pdfs_b"):
        for pdf in artifacts.get(key, []):
            if expected.get(pdf["rel_path"]) != pdf["sha256"]:
                raise RuntimeError("Redaction digest mismatch")
    extracted = extract_artifacts_tar_bytes(base64.b64decode(payload["bundle"], validate=True), out)
    if len(extracted) != len(expected) or set(extracted) != set(expected) or any(
        path.split("/")[0] not in {"redacted", "redacted_b", "artifacts"}
        or hashlib.sha256((out / path).read_bytes()).hexdigest() != expected.get(path)
        for path in extracted
    ):
        raise RuntimeError("Artifact digest mismatch")
    artifacts["verified_sha256"] = expected
    return result


class DedicatedChamber:
    mode_name = "custom_api"

    def __init__(self, settings: Settings, gateway: GatewayClient):
        if not settings.dedicated:
            raise ValueError("Dedicated worker not configured")
        self.gateway = gateway
        # Shared by every session in the single Core process.
        self.lock = asyncio.Lock()
        self.cleanup_failed = False

    async def active_sprites_count(self) -> int:
        return 1 + int(self.lock.locked())

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        return []  # No create, list or destroy privileges.

    async def call(self, method: str, suffix: str, *, seconds: float = 15, **kwargs: Any):
        async with asyncio.timeout(seconds):
            response = await self.gateway.sprites_control_request(
                method, _ROOT + suffix, timeout_s=seconds, **kwargs
            )
        if response.status_code != 200:
            raise RuntimeError(f"Chamber {suffix or 'metadata'} HTTP {response.status_code}")
        return response

    async def check(self, *, restored: bool = False) -> None:
        meta = (await self.call("GET", "")).json()
        cap = meta.get("spend_limit") or {}
        if (meta.get("name") != "darkroom-base" or meta.get("backend") != "sprites_2"
                or meta.get("labels") != [] or meta.get("services") != {}
                or meta["url_settings"].get("auth") != "sprite"
                or any(s.get("auth") != "sprite" for s in meta["url_settings"].get("services", {}).values())
                or not 0 < (cap.get("amount_cents") or 0) <= 10 or cap.get("reached") is not False):
            raise RuntimeError("Check private chamber, zero labels and spending limit")
        if restored and meta.get("current_checkpoint_id") != "v1":
            raise RuntimeError("Chamber checkpoint unconfirmed")
        policy = (await self.call("GET", "/policy/network")).json()
        if policy.get("rules") != [{"domain": "*", "action": "deny"}]:
            raise RuntimeError("Host DENY * policy unverified")

    async def restore(self):
        terminal(await self.call("POST", "/restore", json_body={"id": "v1"}, seconds=30), "restore")

    async def cleanup(self):
        try:
            await self.restore()
        finally:
            event = terminal(await self.call("POST", "/stop", json_body={"cold": True}), "sprite_stopped")
            if (event.get("name", "darkroom-base") != "darkroom-base"
                    or event.get("mode", "cold") != "cold"
                    or event.get("status", "cold") not in {"cold", "stopped"}):
                raise RuntimeError("Unexpected stop event")
            # The stream's optional status is not the authoritative runtime status.
            meta = (await self.call("GET", "")).json()
            if (meta.get("name") != "darkroom-base" or meta.get("status") != "cold"
                    or meta.get("current_checkpoint_id") != "v1"):
                raise RuntimeError("Cold stop unconfirmed")

    async def execute_chamber(self, *, run_id: str, inputs_dir: Path, policy_a: dict,
                              policy_b: dict | None, mode: str, out_dir: Path,
                              timeout_ms: int = 45_000) -> ChamberExecutionResult:
        if mode not in VALID_CHAMBER_MODES or not 0 < timeout_ms <= 45_000:
            raise ValueError("Invalid analysis mode or time limit")
        if self.lock.locked():
            raise RuntimeError("Dedicated chamber busy. Try again shortly.")
        if self.cleanup_failed:
            raise RuntimeError("Chamber unavailable. Operator must verify reset and restart Core.")
        start = time.monotonic()
        raw = _pack_inputs_tar(inputs_dir, policy_a, policy_b)
        if len(raw) > FS_WRITE_MAX_BYTES:
            raise ValueError("Select fewer documents (16 MiB packed limit).")
        digest = hashlib.sha256(raw).hexdigest()
        async with self.lock:
            try:
                await self.check()
                try:
                    await self.restore()
                    await self.check(restored=True)
                    written = (await self.call("PUT", "/fs/write", content=raw,
                        params={"path": _ARCHIVE}, headers={"Content-Type": "application/octet-stream"})).json()
                    if written.get("path") != _ARCHIVE or written.get("size") != len(raw):
                        raise RuntimeError("Chamber upload incomplete")
                    response = await self.call("POST", "/exec", json_body={
                        "argv": ["/home/sprite/venv/bin/python3", "-c", _PROGRAM, digest, mode],
                        "dir": "/home/sprite/app", "timeout_ms": timeout_ms,
                        "stream": False, "max_output_bytes": 10 * 1024 * 1024,
                    }, seconds=timeout_ms / 1000 + 10)
                    event = terminal(response, "exec")
                    if (type(event.get("exit_status")) is not int or event["exit_status"] != 0 or event.get("lossy")
                            or event.get("truncated") or not event.get("stdout")):
                        raise RuntimeError("Chamber execution failed or output incomplete")
                finally:
                    # A pending or failed reset never produces a successful receipt.
                    self.cleanup_failed = True
                    await self.cleanup()
                    self.cleanup_failed = False
                result = verify(event["stdout"], digest, mode, inputs_dir, out_dir)
            except (httpx.HTTPError, TimeoutError) as exc:
                raise RuntimeError("Chamber unavailable or timed out. Verify reset before retrying.") from exc
            except (KeyError, ValueError, TypeError, AttributeError) as exc:
                raise RuntimeError("Invalid chamber response or artifact") from exc
        return ChamberExecutionResult(
            fork_name="darkroom-base", orchestrator_tier=self.mode_name, runner_output=result,
            egress_audit_events=[], host_audit_endpoint="", deleted=False,
            duration_ms=int((time.monotonic()-start)*1000), used_real_darkroom_runner=True,
            restored_clean=True,
        )
