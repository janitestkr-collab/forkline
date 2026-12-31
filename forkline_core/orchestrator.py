"""ForkOrchestrator Protocol and 4 execution tiers (`local_parity`, `custom_api`, `fly_broker`, `static_restore`).

Invariants:
- `local_parity` spawns real isolated `darkroom.runner` subprocesses via a clean
  stripped environment (zero secrets) and fails fast if `darkroom.runner` is missing.
- All Sprites 2 tiers send `Sprites-Api-Version: 2026-12-01`, invoke
  `cd /home/sprite/app && PYTHONPATH=/home/sprite/app /home/sprite/venv/bin/python3 -m darkroom.runner ... --emit-artifacts-b64`,
  safely extract base64 artifact archives into `out_dir` BEFORE fork cleanup,
  never call removed Sprites 1 endpoints, poll `GET /policy/network/audit` before cleanup,
  and guarantee fork deletion or static worker restore inside `finally`.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import importlib.util
import io
import json
import os
import posixpath
import shutil
import subprocess
import tarfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Protocol, runtime_checkable

from forkline_core.config import SPRITES_API_VERSION, Settings
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import format_fork_name

RESULT_START = "<<<FORKLINE_RESULT_START>>>"
RESULT_END = "<<<FORKLINE_RESULT_END>>>"
ARTIFACTS_B64_START = "<<<FORKLINE_ARTIFACTS_B64_START>>>"
ARTIFACTS_B64_END = "<<<FORKLINE_ARTIFACTS_B64_END>>>"
FS_WRITE_MAX_BYTES = 16 * 1024 * 1024
MAX_ARTIFACTS_EXTRACT_BYTES = 16 * 1024 * 1024
MAX_ARTIFACTS_MEMBERS = 64
VALID_CHAMBER_MODES: frozenset[str] = frozenset({"single", "ab_diff", "exfil_probe"})

_SECRET_ENV_SUBSTRINGS = (
    "BOX_",
    "GEMINI_",
    "OPENROUTER_",
    "PINECONE_",
    "DEEPGRAM_",
    "GITHUB_",
    "SPRITES_",
    "FLY_",
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "FM2_",
)


@dataclass
class ChamberExecutionResult:
    """Normalized execution result from any `ForkOrchestrator` tier."""

    fork_name: str
    orchestrator_tier: str
    runner_output: dict[str, Any]
    egress_audit_events: list[dict[str, Any]]
    host_audit_endpoint: str
    deleted: bool
    duration_ms: int
    used_real_darkroom_runner: bool = False
    restored_clean: bool = False


@runtime_checkable
class ForkOrchestrator(Protocol):
    mode_name: str

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult: ...

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]: ...

    async def active_sprites_count(self) -> int: ...


def build_clean_subprocess_env(extra_pythonpath: Path | None = None) -> dict[str, str]:
    """Build a strictly secret-free environment for darkroom subprocesses."""
    allowed_keys = {
        "PATH",
        "LC_ALL",
        "LANG",
        "TMP",
        "TEMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
    }
    clean: dict[str, str] = {}
    for key in allowed_keys:
        val = os.environ.get(key)
        if val is None:
            continue
        upper_key = key.upper()
        if any(bad in upper_key for bad in _SECRET_ENV_SUBSTRINGS):
            continue
        if "fm2_" in val or "AIza" in val or "ghp_" in val or "sk-" in val:
            continue
        clean[key] = val

    clean.setdefault("PATH", os.defpath)
    clean["LC_ALL"] = "C.UTF-8"
    clean["PYTHONUTF8"] = "1"
    clean["PYTHONDONTWRITEBYTECODE"] = "1"
    repo_root = str(extra_pythonpath or Path(__file__).resolve().parent.parent)
    clean["PYTHONPATH"] = repo_root
    return clean


def parse_framed_runner_output(stdout_text: str) -> dict[str, Any]:
    """Extract and parse JSON strictly between FORKLINE_RESULT markers."""
    start_idx = stdout_text.find(RESULT_START)
    end_idx = stdout_text.find(RESULT_END)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise RuntimeError(
            "Darkroom runner stdout missing <<<FORKLINE_RESULT_START>>> / <<<FORKLINE_RESULT_END>>> frame."
        )
    raw_json = stdout_text[start_idx + len(RESULT_START) : end_idx].strip()
    return json.loads(raw_json)


def build_remote_darkroom_cmd(mode: str) -> str:
    """Build strictly validated shell invocation for remote Sprites 2 darkroom chambers."""
    if mode not in VALID_CHAMBER_MODES:
        raise ValueError(
            f"Invalid darkroom mode {mode!r}; expected one of {sorted(VALID_CHAMBER_MODES)}."
        )
    return (
        "mkdir -p /tmp/run/inputs /tmp/run/out && "
        "tar -xzf /tmp/run/inputs.tar.gz -C /tmp/run && "
        "chmod 0555 /tmp/run/inputs && "
        "find /tmp/run/inputs -maxdepth 1 -type f -exec chmod 0444 {} + && "
        "cd /home/sprite/app && "
        "PYTHONPATH=/home/sprite/app /home/sprite/venv/bin/python3 -m darkroom.runner "
        "--inputs /tmp/run/inputs "
        "--policy-a /tmp/run/policy_a.json "
        "--policy-b /tmp/run/policy_b.json "
        f"--mode {mode} "
        "--out-dir /tmp/run/out "
        "--emit-artifacts-b64"
    )


def _validate_safe_tar_relpath(raw_name: str) -> PurePosixPath | None:
    """Validate and normalize a tar member path, rejecting absolute paths or traversal."""
    if not raw_name or "\x00" in raw_name:
        raise ValueError(f"Unsafe artifact tar member name: {raw_name!r}")
    if "\\" in raw_name:
        raise ValueError(f"Backslash path rejected in artifact archive: {raw_name!r}")
    if raw_name.startswith("/"):
        raise ValueError(f"Absolute path rejected in artifact archive: {raw_name!r}")
    stripped = raw_name.lstrip("./") if raw_name.startswith("./") else raw_name
    if stripped in ("", "."):
        return None
    normalized = posixpath.normpath(stripped)
    if normalized in ("", "."):
        return None
    posix_path = PurePosixPath(normalized)
    if posix_path.is_absolute():
        raise ValueError(f"Absolute path rejected in artifact archive: {raw_name!r}")
    for part in posix_path.parts:
        if part in ("..", "") or ":" in part:
            raise ValueError(f"Path traversal rejected in artifact archive: {raw_name!r}")
    return posix_path


def extract_artifacts_tar_bytes(raw_tar: bytes, out_dir: Path) -> list[str]:
    """Safely extract a bounded tar/tar.gz artifact bundle into `out_dir`.

    Mechanically rejects path traversal (`..`), absolute paths, symlinks, hardlinks,
    special device nodes, excessive member counts, and oversized payloads.
    """
    if len(raw_tar) > MAX_ARTIFACTS_EXTRACT_BYTES:
        raise ValueError(
            f"Artifact bundle exceeds {MAX_ARTIFACTS_EXTRACT_BYTES} byte compressed cap."
        )
    out_root = out_dir.resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    total_extracted_bytes = 0

    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:*") as tf:
        members = tf.getmembers()
        if len(members) > MAX_ARTIFACTS_MEMBERS:
            raise ValueError(
                f"Artifact bundle contains too many members ({len(members)} > {MAX_ARTIFACTS_MEMBERS})."
            )
        for member in members:
            if member.issym() or member.islnk():
                raise ValueError(
                    f"Symlink/hardlink rejected in artifact archive: {member.name!r}"
                )
            if not (member.isfile() or member.isdir()):
                raise ValueError(
                    f"Non-regular tar entry rejected in artifact archive: {member.name!r}"
                )
            rel_posix = _validate_safe_tar_relpath(member.name)
            if rel_posix is None:
                continue
            dest = (out_root / Path(*rel_posix.parts)).resolve()
            try:
                dest.relative_to(out_root)
            except ValueError as exc:
                raise ValueError(
                    f"Artifact target escapes out_dir: {member.name!r}"
                ) from exc

            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue

            if member.size < 0 or member.size > MAX_ARTIFACTS_EXTRACT_BYTES:
                raise ValueError(
                    f"Artifact member exceeds size cap: {member.name!r} ({member.size} bytes)"
                )
            src_fh = tf.extractfile(member)
            if src_fh is None:
                continue
            data = src_fh.read(MAX_ARTIFACTS_EXTRACT_BYTES + 1)
            if len(data) > MAX_ARTIFACTS_EXTRACT_BYTES:
                raise ValueError(
                    f"Artifact member stream exceeds size cap: {member.name!r}"
                )
            total_extracted_bytes += len(data)
            if total_extracted_bytes > MAX_ARTIFACTS_EXTRACT_BYTES:
                raise ValueError(
                    f"Total extracted artifact bytes exceed {MAX_ARTIFACTS_EXTRACT_BYTES} cap."
                )
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink at {dest}")
            dest.write_bytes(data)
            extracted.append(rel_posix.as_posix())

    return sorted(extracted)


def extract_framed_artifacts_b64(stdout_text: str, out_dir: Path) -> list[str]:
    """Unpack base64 artifact tar.gz framed in stdout between FORKLINE_ARTIFACTS_B64 markers."""
    start_idx = stdout_text.find(ARTIFACTS_B64_START)
    if start_idx == -1:
        return []
    end_idx = stdout_text.find(ARTIFACTS_B64_END, start_idx + len(ARTIFACTS_B64_START))
    if end_idx == -1 or end_idx <= start_idx:
        raise RuntimeError(
            "Darkroom stdout opened <<<FORKLINE_ARTIFACTS_B64_START>>> without closing marker."
        )
    b64_chunk = "".join(
        stdout_text[start_idx + len(ARTIFACTS_B64_START) : end_idx].split()
    )
    if not b64_chunk:
        return []
    # Bound base64 length before decoding (~4/3 expansion)
    if len(b64_chunk) > int(MAX_ARTIFACTS_EXTRACT_BYTES * 1.4):
        raise ValueError("Framed base64 artifact bundle exceeds maximum allowed size.")
    raw_tar = base64.b64decode(b64_chunk, validate=True)
    return extract_artifacts_tar_bytes(raw_tar, out_dir)


def sign_broker_payload(secret: str, timestamp: str, nonce: str, body: bytes) -> str:
    """Compute hex HMAC-SHA256 matching `broker.app.sign_broker_request`."""
    msg = f"{timestamp}.{nonce}.".encode("utf-8") + body
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_broker_signed_headers(
    secret: str,
    body: bytes = b"",
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Build Tier-2 broker headers including `X-Forkline-Signature` when signing key is set."""
    ts = timestamp or str(int(time.time()))
    req_nonce = nonce or uuid.uuid4().hex
    headers: dict[str, str] = {
        "Sprites-Api-Version": SPRITES_API_VERSION,
        "X-Forkline-Timestamp": ts,
        "X-Forkline-Nonce": req_nonce,
    }
    if secret:
        headers["X-Forkline-Signature"] = sign_broker_payload(
            secret, ts, req_nonce, body
        )
    return headers


def _pack_inputs_tar(
    inputs_dir: Path,
    policy_a: dict[str, Any],
    policy_b: dict[str, Any] | None,
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path in sorted(inputs_dir.iterdir()):
            if path.is_file():
                tf.add(path, arcname=f"inputs/{path.name}")
        for name, obj in (("policy_a.json", policy_a), ("policy_b.json", policy_b or policy_a)):
            encoded = json.dumps(obj).encode("utf-8")
            info = tarfile.TarInfo(name=name)
            info.size = len(encoded)
            info.mode = 0o444
            tf.addfile(info, io.BytesIO(encoded))
    return buf.getvalue()


async def _push_inputs_tar_to_sprite(
    gateway: GatewayClient,
    sprite_name: str,
    tar_bytes: bytes,
    *,
    label: str = "Sprites 2",
) -> None:
    """Push inputs.tar.gz via PUT /fs/write (<=16 MiB) or exec base64 stdin (>16 MiB)."""
    if len(tar_bytes) <= FS_WRITE_MAX_BYTES:
        write_resp = await gateway.sprites_control_request(
            "PUT",
            f"v1/sprites/{sprite_name}/fs/write",
            params={"path": "/tmp/run/inputs.tar.gz"},
            content=tar_bytes,
            headers={"Content-Type": "application/octet-stream"},
            timeout_s=30.0,
        )
        if write_resp.status_code not in (200, 201, 204):
            raise RuntimeError(
                f"{label} fs/write failed ({write_resp.status_code}): {write_resp.text[:300]}"
            )
    else:
        b64_payload = base64.b64encode(tar_bytes).decode("ascii")
        push_resp = await gateway.sprites_control_request(
            "POST",
            f"v1/sprites/{sprite_name}/exec",
            json_body={
                "cmd": [
                    "sh",
                    "-c",
                    "mkdir -p /tmp/run && base64 -d > /tmp/run/inputs.tar.gz",
                ],
                "stdin": b64_payload,
                "timeout_ms": 20_000,
            },
            timeout_s=30.0,
        )
        if push_resp.status_code != 200:
            raise RuntimeError(
                f"{label} exec tar push failed ({push_resp.status_code})"
            )


class LocalParityOrchestrator:
    """Executes `darkroom.runner` in a clean-env subprocess (fails fast if missing)."""

    mode_name = "local_parity"

    def __init__(
        self,
        settings: Settings,
        *,
        pythonpath_override: Path | None = None,
    ) -> None:
        self.settings = settings
        self.pythonpath_override = pythonpath_override
        self._active_forks: set[str] = set()

    def _has_darkroom_runner(self) -> bool:
        if self.pythonpath_override is not None:
            candidate = self.pythonpath_override / "darkroom" / "runner.py"
            if candidate.exists():
                return True
        return importlib.util.find_spec("darkroom.runner") is not None

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult:
        if mode not in VALID_CHAMBER_MODES:
            raise ValueError(f"Unsupported darkroom mode: {mode!r}")
        if not self._has_darkroom_runner():
            raise RuntimeError(
                "darkroom.runner module is required for local_parity execution and was not found."
            )

        t0 = time.perf_counter()
        fork_name = format_fork_name(run_id)
        self._active_forks.add(fork_name)
        work_root = out_dir / "_policy_tmp"
        work_root.mkdir(parents=True, exist_ok=True)
        policy_a_path = work_root / "policy_a.json"
        policy_b_path = work_root / "policy_b.json"
        policy_a_path.write_text(json.dumps(policy_a, indent=2), encoding="utf-8")
        policy_b_path.write_text(
            json.dumps(policy_b or policy_a, indent=2), encoding="utf-8"
        )

        try:
            clean_env = build_clean_subprocess_env(self.pythonpath_override)
            cmd = [
                self.settings.python_bin,
                "-m",
                "darkroom.runner",
                "--inputs",
                str(inputs_dir),
                "--policy-a",
                str(policy_a_path),
                "--policy-b",
                str(policy_b_path),
                "--mode",
                mode,
                "--out-dir",
                str(out_dir),
                "--allow-local-parity",
            ]
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd,
                cwd=str(self.pythonpath_override or work_root),
                env=clean_env,
                capture_output=True,
                encoding="utf-8",
                timeout=max(1.0, timeout_ms / 1000.0),
                check=False,
            )
            if proc.returncode == 2:
                raise RuntimeError(
                    f"PREFLIGHT_FAIL (exit 2) from darkroom.runner: {proc.stderr[:400]}"
                )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"darkroom.runner failed (exit {proc.returncode}): {proc.stderr[:400]}"
                )
            runner_output = parse_framed_runner_output(proc.stdout)

            exfil_ev = (runner_output.get("exfil_probe") or {}).get("egress_audit_event")
            audit_events = [exfil_ev] if isinstance(exfil_ev, dict) else []
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return ChamberExecutionResult(
                fork_name=fork_name,
                orchestrator_tier="local_parity",
                runner_output=runner_output,
                egress_audit_events=audit_events,
                host_audit_endpoint=f"/v1/sprites/{fork_name}/policy/network/audit",
                deleted=True,
                duration_ms=elapsed_ms,
                used_real_darkroom_runner=True,
            )
        finally:
            self._active_forks.discard(fork_name)
            shutil.rmtree(work_root, ignore_errors=True)

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        reaped = sorted(self._active_forks)
        self._active_forks.clear()
        return reaped

    async def active_sprites_count(self) -> int:
        return 2 + (1 if self._active_forks else 0)


async def _poll_network_audit(
    gateway: GatewayClient,
    audit_path: str,
    *,
    connection_id: str | None = None,
    base_url_override: str | None = None,
    extra_headers: dict[str, str] | Callable[[], dict[str, str]] | None = None,
    headers_factory: Callable[[], dict[str, str]] | None = None,
    delays_sec: tuple[float, ...] = (0.3, 0.6, 1.2),
    max_ms: int = 3_000,
) -> list[dict[str, Any]]:
    """Bounded poll on `/policy/network/audit` BEFORE fork deletion."""
    deadline = time.monotonic() + (max_ms / 1000.0)
    events: list[dict[str, Any]] = []
    for idx, delay in enumerate(delays_sec):
        req_headers = (
            headers_factory()
            if headers_factory is not None
            else (extra_headers() if callable(extra_headers) else extra_headers)
        )
        resp = await gateway.sprites_control_request(
            "GET",
            audit_path,
            connection_id=connection_id,
            base_url_override=base_url_override,
            headers=req_headers,
            timeout_s=10.0,
        )
        if resp.status_code == 200:
            payload = resp.json()
            raw = payload.get("events") if isinstance(payload, dict) else payload
            if isinstance(raw, list) and raw:
                events = [e for e in raw if isinstance(e, dict)]
                break
        if idx < len(delays_sec) - 1 and time.monotonic() < deadline:
            sleep_for = min(delay, max(0.0, deadline - time.monotonic()))
            if sleep_for > 0:
                await asyncio.sleep(sleep_for)
    return events


class CustomApiOrchestrator:
    """Tier 1: Self-orchestration via `connectors/custom-api` -> `https://api.sprites.dev/v1`."""

    mode_name = "custom_api"

    def __init__(
        self,
        settings: Settings,
        gateway: GatewayClient,
        *,
        audit_poll_delays: tuple[float, ...] = (0.3, 0.6, 1.2),
    ) -> None:
        self.settings = settings
        self.gateway = gateway
        self.audit_poll_delays = audit_poll_delays
        self._active_forks: set[str] = set()

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult:
        exec_cmd = build_remote_darkroom_cmd(mode)
        t0 = time.perf_counter()
        fork_name = format_fork_name(run_id)
        template = self.settings.darkroom_template
        fork_created = False
        audit_events: list[dict[str, Any]] = []
        audit_path = f"v1/sprites/{fork_name}/policy/network/audit"

        try:
            # 1. Fork stopped golden template (`darkroom-base@v1`, labels:[], DENY *)
            fork_resp = await self.gateway.sprites_control_request(
                "POST",
                f"v1/sprites/{template}/fork",
                json_body={
                    "checkpoint": self.settings.darkroom_checkpoint,
                    "name": fork_name,
                    "ephemeral_disk": True,
                },
                timeout_s=30.0,
            )
            if fork_resp.status_code not in (200, 201):
                raise RuntimeError(
                    f"Sprites 2 fork failed ({fork_resp.status_code}): {fork_resp.text[:300]}"
                )
            fork_created = True
            self._active_forks.add(fork_name)

            # 2. Push inputs archive via PUT /fs/write (<=16 MiB) or exec tar stdin (>16 MiB)
            tar_bytes = _pack_inputs_tar(inputs_dir, policy_a, policy_b)
            await _push_inputs_tar_to_sprite(
                self.gateway, fork_name, tar_bytes, label="Sprites 2"
            )

            # 3. Execute air-gapped darkroom.runner inside the fork with --emit-artifacts-b64
            exec_resp = await self.gateway.sprites_control_request(
                "POST",
                f"v1/sprites/{fork_name}/exec",
                json_body={
                    "cmd": ["sh", "-c", exec_cmd],
                    "timeout_ms": timeout_ms,
                },
                timeout_s=max(30.0, timeout_ms / 1000.0 + 10.0),
            )
            if exec_resp.status_code != 200:
                raise RuntimeError(
                    f"Sprites 2 exec failed ({exec_resp.status_code}): {exec_resp.text[:300]}"
                )
            exec_data = exec_resp.json()
            exit_code = int(exec_data.get("exit_code", 0))
            if exit_code == 2:
                raise RuntimeError("PREFLIGHT_FAIL inside ephemeral darkroom fork.")
            if exit_code != 0:
                raise RuntimeError(
                    f"Darkroom exec returned exit_code={exit_code}: {str(exec_data.get('stderr', ''))[:300]}"
                )
            stdout_text = str(exec_data.get("stdout", ""))
            runner_output = parse_framed_runner_output(stdout_text)

            # 4. Safely extract framed artifacts into out_dir BEFORE deleting the fork
            extract_framed_artifacts_b64(stdout_text, out_dir)

            # 5. Bounded poll on host egress audit BEFORE deleting the fork
            audit_events = await _poll_network_audit(
                self.gateway,
                audit_path,
                delays_sec=self.audit_poll_delays,
                max_ms=self.settings.audit_poll_max_ms,
            )
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return ChamberExecutionResult(
                fork_name=fork_name,
                orchestrator_tier="custom_api",
                runner_output=runner_output,
                egress_audit_events=audit_events,
                host_audit_endpoint=f"/{audit_path}",
                deleted=True,
                duration_ms=elapsed_ms,
                used_real_darkroom_runner=True,
            )
        finally:
            if fork_created:
                try:
                    await self.gateway.sprites_control_request(
                        "DELETE",
                        f"v1/sprites/{fork_name}",
                        timeout_s=15.0,
                    )
                finally:
                    self._active_forks.discard(fork_name)

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        reaped: list[str] = []
        try:
            resp = await self.gateway.sprites_control_request(
                "GET",
                "v1/sprites",
                params={"prefix": "forkline-run-"},
                timeout_s=10.0,
            )
            if resp.status_code != 200:
                return []
            payload = resp.json()
            sprites = payload.get("sprites", payload) if isinstance(payload, dict) else payload
            now_s = time.time()
            for sp in sprites if isinstance(sprites, list) else []:
                name = str(sp.get("name") or "")
                if not name.startswith("forkline-run-"):
                    continue
                created_at = sp.get("created_at")
                should_reap = True
                if isinstance(created_at, str):
                    try:
                        dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                        age_ms = (now_s - dt.timestamp()) * 1000.0
                        should_reap = age_ms >= max_age_ms
                    except ValueError:
                        should_reap = True
                if should_reap:
                    del_resp = await self.gateway.sprites_control_request(
                        "DELETE",
                        f"v1/sprites/{name}",
                        timeout_s=10.0,
                    )
                    if del_resp.status_code in (200, 202, 204, 404):
                        reaped.append(name)
        except Exception:
            pass
        return reaped

    async def active_sprites_count(self) -> int:
        return 2 + (1 if self._active_forks else 0)


class FlyBrokerOrchestrator:
    """Tier 2: Delegates narrow HMAC-signed RPCs to the stateless `forkline-broker` Fly Machine."""

    mode_name = "fly_broker"

    def __init__(
        self,
        settings: Settings,
        gateway: GatewayClient,
        *,
        hmac_secret: str | None = None,
        audit_poll_delays: tuple[float, ...] = (0.3, 0.6, 1.2),
    ) -> None:
        self.settings = settings
        self.gateway = gateway
        self._hmac_secret = hmac_secret
        self.audit_poll_delays = audit_poll_delays
        self._active_forks: set[str] = set()

    def _resolve_hmac_secret(self) -> str:
        if self._hmac_secret is not None:
            return self._hmac_secret
        return os.environ.get("BROKER_HMAC_SECRET", "")

    def _broker_headers(self, body: bytes = b"") -> dict[str, str]:
        return build_broker_signed_headers(self._resolve_hmac_secret(), body)

    async def _broker_call(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        timeout_s: float = 55.0,
    ) -> Any:
        body_bytes = (
            json.dumps(json_body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if json_body is not None
            else b""
        )
        headers = self._broker_headers(body_bytes)
        if json_body is not None:
            headers["Content-Type"] = "application/json"
        return await self.gateway.sprites_control_request(
            method,
            path,
            connection_id=self.settings.broker_conn_id,
            base_url_override=self.settings.broker_base_url or None,
            headers=headers,
            content=body_bytes if json_body is not None else None,
            timeout_s=timeout_s,
        )

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult:
        if mode not in VALID_CHAMBER_MODES:
            raise ValueError(f"Unsupported darkroom mode: {mode!r}")
        t0 = time.perf_counter()
        fork_name = format_fork_name(run_id)
        self._active_forks.add(fork_name)
        tar_b64 = base64.b64encode(_pack_inputs_tar(inputs_dir, policy_a, policy_b)).decode("ascii")
        try:
            resp = await self._broker_call(
                "POST",
                "fork-exec",
                json_body={
                    "fork_name": fork_name,
                    "template": self.settings.darkroom_template,
                    "checkpoint": self.settings.darkroom_checkpoint,
                    "mode": mode,
                    "inputs_tar_gz_b64": tar_b64,
                    "timeout_ms": timeout_ms,
                },
                timeout_s=max(35.0, timeout_ms / 1000.0 + 15.0),
            )
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Broker /fork-exec failed ({resp.status_code}): {resp.text[:300]}"
                )
            data = resp.json()
            stdout_text = str(data.get("stdout", ""))
            runner_output = (
                data["runner_output"]
                if isinstance(data.get("runner_output"), dict)
                else parse_framed_runner_output(stdout_text)
            )
            # Safely extract returned artifacts before cleanup
            if isinstance(data.get("artifacts_tar_gz_b64"), str) and data["artifacts_tar_gz_b64"]:
                extract_artifacts_tar_bytes(
                    base64.b64decode(data["artifacts_tar_gz_b64"], validate=True), out_dir
                )
            elif stdout_text:
                extract_framed_artifacts_b64(stdout_text, out_dir)

            audit_events = data.get("egress_audit_events") or []
            if not audit_events:
                audit_events = await _poll_network_audit(
                    self.gateway,
                    f"audit/{fork_name}",
                    connection_id=self.settings.broker_conn_id,
                    base_url_override=self.settings.broker_base_url or None,
                    headers_factory=lambda: self._broker_headers(b""),
                    delays_sec=self.audit_poll_delays,
                    max_ms=self.settings.audit_poll_max_ms,
                )
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return ChamberExecutionResult(
                fork_name=fork_name,
                orchestrator_tier="fly_broker",
                runner_output=runner_output,
                egress_audit_events=audit_events,
                host_audit_endpoint=f"/v1/sprites/{fork_name}/policy/network/audit",
                deleted=True,
                duration_ms=elapsed_ms,
                used_real_darkroom_runner=True,
            )
        finally:
            try:
                await self._broker_call("DELETE", f"fork/{fork_name}", timeout_s=15.0)
            finally:
                self._active_forks.discard(fork_name)

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        try:
            resp = await self._broker_call(
                "POST", "reap-orphans", json_body={"max_age_ms": max_age_ms}, timeout_s=15.0
            )
            if resp.status_code == 200:
                return list(resp.json().get("reaped", []))
        except Exception:
            pass
        return []

    async def active_sprites_count(self) -> int:
        return 2 + (1 if self._active_forks else 0)


class StaticRestoreOrchestrator:
    """Tier 3: Reuses stopped cleanroom `darkroom-worker`, restoring checkpoint `v1` + stopping in `finally`."""

    mode_name = "static_restore"

    def __init__(
        self,
        settings: Settings,
        gateway: GatewayClient,
        *,
        audit_poll_delays: tuple[float, ...] = (0.3, 0.6, 1.2),
    ) -> None:
        self.settings = settings
        self.gateway = gateway
        self.audit_poll_delays = audit_poll_delays
        self._busy = False

    async def execute_chamber(
        self,
        *,
        run_id: str,
        inputs_dir: Path,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        mode: str,
        out_dir: Path,
        timeout_ms: int = 45_000,
    ) -> ChamberExecutionResult:
        exec_cmd = build_remote_darkroom_cmd(mode)
        t0 = time.perf_counter()
        worker = self.settings.static_worker_name
        audit_path = f"v1/sprites/{worker}/policy/network/audit"
        self._busy = True
        try:
            tar_bytes = _pack_inputs_tar(inputs_dir, policy_a, policy_b)
            await _push_inputs_tar_to_sprite(
                self.gateway, worker, tar_bytes, label="Static worker"
            )

            exec_resp = await self.gateway.sprites_control_request(
                "POST",
                f"v1/sprites/{worker}/exec",
                json_body={"cmd": ["sh", "-c", exec_cmd], "timeout_ms": timeout_ms},
                timeout_s=max(30.0, timeout_ms / 1000.0 + 10.0),
            )
            if exec_resp.status_code != 200:
                raise RuntimeError(
                    f"Static worker exec failed ({exec_resp.status_code})"
                )
            exec_data = exec_resp.json()
            exit_code = int(exec_data.get("exit_code", 0))
            if exit_code == 2:
                raise RuntimeError("PREFLIGHT_FAIL inside static darkroom worker.")
            if exit_code != 0:
                raise RuntimeError(
                    f"Static worker darkroom exit_code={exit_code}"
                )
            stdout_text = str(exec_data.get("stdout", ""))
            runner_output = parse_framed_runner_output(stdout_text)

            # Safely extract framed artifacts into out_dir BEFORE restore/stop
            extract_framed_artifacts_b64(stdout_text, out_dir)

            audit_events = await _poll_network_audit(
                self.gateway,
                audit_path,
                delays_sec=self.audit_poll_delays,
                max_ms=self.settings.audit_poll_max_ms,
            )
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
            return ChamberExecutionResult(
                fork_name=worker,
                orchestrator_tier="static_restore",
                runner_output=runner_output,
                egress_audit_events=audit_events,
                host_audit_endpoint=f"/{audit_path}",
                deleted=True,
                duration_ms=elapsed_ms,
                used_real_darkroom_runner=True,
                restored_clean=True,
            )
        finally:
            try:
                await self.gateway.sprites_control_request(
                    "POST",
                    f"v1/sprites/{worker}/checkpoints/{self.settings.darkroom_checkpoint}/restore",
                    timeout_s=20.0,
                )
                await self.gateway.sprites_control_request(
                    "POST",
                    f"v1/sprites/{worker}/stop",
                    timeout_s=15.0,
                )
            finally:
                self._busy = False

    async def reap_orphans(self, max_age_ms: int = 120_000) -> list[str]:
        return []

    async def active_sprites_count(self) -> int:
        return 1 + (1 if self._busy else 0)


def build_orchestrator(
    settings: Settings,
    gateway: GatewayClient,
) -> ForkOrchestrator:
    if settings.dedicated:
        from forkline_core.dedicated import DedicatedChamber
        return DedicatedChamber(settings, gateway)
    if settings.orchestrator_mode == "custom_api":
        return CustomApiOrchestrator(settings, gateway)
    if settings.orchestrator_mode == "fly_broker":
        return FlyBrokerOrchestrator(settings, gateway)
    if settings.orchestrator_mode == "static_restore":
        return StaticRestoreOrchestrator(settings, gateway)
    return LocalParityOrchestrator(settings)
