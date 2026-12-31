"""Document-only gateway to the authenticated worker. No Sprite management calls."""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import json
import re
import tarfile
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

from forkline_core.config import Settings
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import neutralize_csv_cell
from forkline_core.orchestrator import (
    VALID_CHAMBER_MODES, ChamberExecutionResult,
    extract_artifacts_tar_bytes,
)

CONTRACT = "forkline.analysis.v1"


def verify(payload: dict, digest: str, mode: str, inputs: Path, out: Path) -> dict[str, Any]:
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
        data = result[f"branch_{branch}"]
        if "citation_refs_v1" in data:
            diff = result["diff"]["findings"]
            data["findings"] = []
            for index, status, value, exposure, rule, changes, reasons in data.pop("citation_refs_v1"):
                if (type(index) is not int or not 0 <= index < len(diff)
                        or set(changes) - {"category", "label", "severity"}):
                    raise RuntimeError("Invalid citation reference")
                base = diff[index]
                if set(reasons) - set(base["reasoning"]):
                    raise RuntimeError("Unexpected citation fields")
                data["findings"].append({
                    **{k: base[k] for k in ("id", "category", "label", "severity")}, **changes,
                    "status": status, "value": value, "exposure_usd": exposure, "rule_applied": rule,
                    "reasoning": {**base["reasoning"], **reasons},
                })
    for key in ("redacted_pdfs", "redacted_pdfs_b"):
        for pdf in artifacts.get(key, []):
            if expected.get(pdf["rel_path"]) != pdf["sha256"]:
                raise RuntimeError("Redaction digest mismatch")
    out.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=out) as scratch:
        stage = Path(scratch)
        extracted = extract_artifacts_tar_bytes(base64.b64decode(payload["bundle"], validate=True), stage)
        if len(extracted) != len(expected) or set(extracted) != set(expected) or any(
            path.split("/")[0] not in {"redacted", "redacted_b", "artifacts"}
            or hashlib.sha256((stage / path).read_bytes()).hexdigest() != expected.get(path)
            for path in extracted
        ):
            raise RuntimeError("Artifact digest mismatch")
        # Validate the original ledger before publishing it. Re-serializing it at
        # download would change CRLF and invalidate the worker's byte digest.
        for ledger in (stage / "artifacts").glob("*.csv"):
            with ledger.open(encoding="utf-8-sig", newline="") as stream:
                for row in csv.reader(stream, strict=True):
                    if any(neutralize_csv_cell(cell) != cell and not re.fullmatch(r"-[0-9]+(?:\.[0-9]+)?", cell)
                           for cell in row):
                        raise RuntimeError("Unsafe ledger cell")
        for name in ("artifacts", "redacted", "redacted_b"):
            if (stage / name).is_dir():
                (stage / name).rename(out / name)
    artifacts["verified_sha256"] = expected
    return result


class DedicatedChamber:
    mode_name = "custom_api"

    def __init__(self, settings: Settings, gateway: GatewayClient):
        if not settings.dedicated:
            raise ValueError("Dedicated worker not configured")
        if settings.custom_api_conn_id in {"sprites-control", "default"}:
            raise ValueError("Set a dedicated document service connection ID")
        self.gateway = gateway
        self.conn_id = settings.custom_api_conn_id
        self.lock = asyncio.Lock()

    async def active_sprites_count(self) -> int:
        return 1 + int(self.lock.locked())

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        return []  # No management capability.

    async def call(self, body: bytes | None = None, timeout: float = 14) -> dict:
        connection = await self.gateway.resolve_connection_id("custom_api", self.conn_id)
        response = await self.gateway.gateway_request(
            "GET" if body is None else "POST", "custom_api", connection,
            "health" if body is None else "analyze", content=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            timeout_s=timeout,
        )
        if response.status_code == 413:
            raise RuntimeError("Batch exceeds the service limit. Split the files and compare again. No partial results saved.")
        if response.status_code != 200:
            raise RuntimeError(f"Document service HTTP {response.status_code}")
        if (len(response.content) > 10 * 1024**2
                or response.headers.get("content-type", "").split(";")[0] != "application/json"):
            raise RuntimeError("Invalid document service response")
        doc = response.json()
        if not isinstance(doc, dict) or doc.get("contract") != CONTRACT:
            raise RuntimeError("Document service contract mismatch")
        if body is None and (doc.get("ready") is not True or doc.get("workspaces") != 0):
            raise RuntimeError("Document service not ready")
        return doc

    async def execute_chamber(self, *, run_id: str, inputs_dir: Path, policy_a: dict,
                              policy_b: dict | None, mode: str, out_dir: Path,
                              timeout_ms: int = 45_000) -> ChamberExecutionResult:
        if mode not in VALID_CHAMBER_MODES or not 0 < timeout_ms <= 45_000:
            raise ValueError("Invalid analysis mode or time limit")
        if self.lock.locked():
            raise RuntimeError("Document service busy. Try again shortly.")
        start = time.monotonic()
        request_id = uuid.uuid4().hex
        files = []
        total = 0
        for file in sorted(inputs_dir.iterdir()):
            if file.name == ".forkline_meta.json":
                continue
            if file.is_symlink() or not file.is_file() or not 0 < file.stat().st_size <= 5 * 1024**2:
                raise ValueError("Invalid file or size")
            total += file.stat().st_size
            if len(files) >= 24 or total > 16 * 1024**2:
                raise ValueError("Select up to 24 documents and 16 MiB")
            data = file.read_bytes()
            files.append({"name": file.name, "sha256": hashlib.sha256(data).hexdigest(),
                          "data": base64.b64encode(data).decode("ascii")})
        if not files:
            raise ValueError("Select at least one file")
        body = json.dumps({"contract": CONTRACT, "request_id": request_id, "files": files,
                           "mode": mode, "policy_a": policy_a, "policy_b": policy_b or policy_a},
                          separators=(",", ":"), allow_nan=False).encode()
        digest = hashlib.sha256(body).hexdigest()
        async with self.lock:
            try:
                async with asyncio.timeout(timeout_ms / 1000 + 20):
                    await self.call()
                    payload = await self.call(body, timeout=timeout_ms / 1000)
                    if payload.get("request_id") != request_id or payload.get("workspace_removed") is not True:
                        raise RuntimeError("Unconfirmed request or workspace cleanup")
                    result = verify(payload, digest, mode, inputs_dir, out_dir)
                    result["artifacts"]["service_receipt"] = {
                        "contract": CONTRACT, "request_id": request_id, "request_sha256": digest,
                        "workspace_removed": True,
                    }
            except (httpx.HTTPError, TimeoutError) as exc:
                raise RuntimeError("Document service unavailable or timed out") from exc
            except (KeyError, ValueError, TypeError, AttributeError, EOFError, OSError, tarfile.TarError, csv.Error) as exc:
                raise RuntimeError("Invalid document service response or artifact") from exc
        return ChamberExecutionResult(
            fork_name="darkroom-base", orchestrator_tier=self.mode_name, runner_output=result,
            egress_audit_events=[], host_audit_endpoint="", deleted=False,
            duration_ms=int((time.monotonic()-start)*1000), used_real_darkroom_runner=True,
        )
