"""Optional Tier-2 Stateless Control Broker (`forkline-broker` Fly Machine).

Deployed ONLY if `connectors/custom-api` blocks hairpinning to `api.sprites.dev`.
Holds the attenuated Sprites fork-only token completely outside `forkline-core`
and exposes strictly narrow HMAC-authenticated RPCs:
- `POST /fork-exec`
- `GET /audit/{fork_name}`
- `DELETE /fork/{fork_name}`
- `POST /reap-orphans`
- `POST /checkpoint-create`
- `POST /checkpoint-restore`

Security invariants:
- Fail-closed HTTP 503 whenever `BROKER_HMAC_SECRET` is unset in production.
- Strict `Literal["single", "ab_diff", "exfil_probe"]` mode (zero shell injection).
- `try/finally DELETE` inside `/fork-exec` guaranteeing zero Sprite leaks on errors.
- Every outbound call to `https://api.sprites.dev/v1/...` sends
  `Sprites-Api-Version: 2026-12-01` and strictly restricts fork mutations to the
  `forkline-run-` prefix (and checkpoint calls strictly to the allowlisted core sprite).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import os
import re
import time
from datetime import datetime
from typing import Any, Literal

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError

SPRITES_API_VERSION = "2026-12-01"
SPRITES_API_BASE = "https://api.sprites.dev/v1"
FORK_PREFIX = "forkline-run-"
FORK_NAME_PATTERN = r"^forkline-run-[a-z0-9][a-z0-9_-]{0,50}$"
_FORK_NAME_RE = re.compile(FORK_NAME_PATTERN)
FS_WRITE_MAX_BYTES = 16 * 1024 * 1024
MAX_INPUTS_B64_BYTES = 24 * 1024 * 1024

BrokerRunMode = Literal["single", "ab_diff", "exfil_probe"]


class ForkExecRequest(BaseModel):
    fork_name: str = Field(
        ...,
        pattern=FORK_NAME_PATTERN,
        min_length=len(FORK_PREFIX) + 1,
        max_length=64,
    )
    template: str = Field(
        default="darkroom-base",
        pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$",
        max_length=64,
    )
    checkpoint: str = Field(
        default="v1",
        pattern=r"^[A-Za-z0-9._-]{1,32}$",
        max_length=32,
    )
    mode: BrokerRunMode = "ab_diff"
    inputs_tar_gz_b64: str = Field(..., min_length=1, max_length=MAX_INPUTS_B64_BYTES)
    timeout_ms: int = Field(default=45_000, ge=1000, le=60_000)


class ReapOrphansRequest(BaseModel):
    max_age_ms: int = Field(default=120_000, ge=5_000, le=3_600_000)


class CheckpointCreateRequest(BaseModel):
    sprite_name: str = Field(
        default="forkline-core",
        pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$",
        max_length=64,
    )
    comment: str = Field(default="Forkline checkpoint", min_length=1, max_length=240)


class CheckpointRestoreRequest(BaseModel):
    sprite_name: str = Field(
        default="forkline-core",
        pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$",
        max_length=64,
    )
    checkpoint_id: str = Field(
        ...,
        pattern=r"^[A-Za-z0-9._-]{1,32}$",
        max_length=32,
    )


def sign_broker_request(secret: str, timestamp: str, nonce: str, body: bytes) -> str:
    msg = f"{timestamp}.{nonce}.".encode("utf-8") + body
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _parse_json_model(model_cls: type[BaseModel], raw_body: bytes) -> Any:
    try:
        return model_cls.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422, detail=exc.errors(include_url=False)
        ) from exc


def create_broker_app(
    *,
    sprites_token: str | None = None,
    hmac_secret: str | None = None,
    allowed_core_sprite: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    app = FastAPI(title="Forkline Tier-2 Control Broker", version="1.1.0")
    seen_nonces: dict[str, float] = {}

    def _get_token() -> str:
        tok = (
            sprites_token
            if sprites_token is not None
            else os.environ.get("SPRITES_ATTENUATED_TOKEN", "")
        )
        if not tok:
            raise HTTPException(
                status_code=503, detail="Broker attenuated token not configured."
            )
        return tok

    def _get_hmac_secret() -> str:
        return (
            hmac_secret
            if hmac_secret is not None
            else os.environ.get("BROKER_HMAC_SECRET", "")
        )

    def _get_allowed_core_sprite() -> str:
        return (
            allowed_core_sprite
            if allowed_core_sprite is not None
            else os.environ.get("FORKLINE_CORE_SPRITE_NAME", "forkline-core")
        )

    def _assert_fork_prefix(fork_name: str) -> None:
        if not _FORK_NAME_RE.fullmatch(fork_name):
            raise HTTPException(
                status_code=403,
                detail=f"Broker only permits valid '{FORK_PREFIX}*' ephemeral fork names.",
            )

    def _assert_core_sprite(sprite_name: str) -> None:
        allowed = _get_allowed_core_sprite()
        if sprite_name != allowed or "/" in sprite_name or ".." in sprite_name:
            raise HTTPException(
                status_code=403,
                detail=f"Broker only permits checkpoint RPCs on '{allowed}'.",
            )

    async def _verify_hmac(request: Request, body: bytes) -> None:
        secret = _get_hmac_secret()
        if not secret:
            raise HTTPException(
                status_code=503,
                detail="BROKER_HMAC_SECRET is not configured (fail-closed).",
            )
        ts_raw = request.headers.get("x-forkline-timestamp", "")
        nonce = request.headers.get("x-forkline-nonce", "")
        sig = request.headers.get("x-forkline-signature", "")
        if not ts_raw or not nonce or not sig:
            raise HTTPException(
                status_code=401, detail="Missing HMAC authentication headers."
            )
        try:
            ts_int = int(ts_raw)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail="Invalid timestamp header.") from exc
        now = time.time()
        if abs(now - ts_int) > 60:
            raise HTTPException(status_code=401, detail="Stale HMAC timestamp (>60s skew).")

        for k, exp in list(seen_nonces.items()):
            if exp < now:
                seen_nonces.pop(k, None)
        if nonce in seen_nonces:
            raise HTTPException(status_code=401, detail="Replayed nonce rejected.")
        expected = sign_broker_request(secret, ts_raw, nonce, body)
        if not hmac.compare_digest(expected, sig):
            raise HTTPException(status_code=401, detail="Invalid HMAC signature.")
        seen_nonces[nonce] = now + 120.0

    def _sprites_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {_get_token()}",
            "Sprites-Api-Version": SPRITES_API_VERSION,
        }
        if extra:
            headers.update(extra)
        return headers

    def _client(timeout_s: float = 55.0) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {"timeout": httpx.Timeout(timeout_s)}
        if transport is not None:
            kwargs["transport"] = transport
        return httpx.AsyncClient(**kwargs)

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "forkline-broker",
            "sprites_api_version": SPRITES_API_VERSION,
            "hmac_configured": bool(_get_hmac_secret()),
        }

    @app.post("/fork-exec")
    async def fork_exec(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        await _verify_hmac(request, raw_body)
        if len(raw_body) > MAX_INPUTS_B64_BYTES + 1024 * 1024:
            raise HTTPException(
                status_code=413,
                detail="Request body exceeds 24 MiB base64 payload limit.",
            )
        payload: ForkExecRequest = _parse_json_model(ForkExecRequest, raw_body)
        _assert_fork_prefix(payload.fork_name)

        try:
            tar_bytes = base64.b64decode(payload.inputs_tar_gz_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(
                status_code=400,
                detail="Invalid base64 payload for inputs_tar_gz_b64.",
            ) from exc
        fork_created = False
        async with _client(
            timeout_s=max(35.0, payload.timeout_ms / 1000.0 + 15.0)
        ) as client:
            try:
                fork_resp = await client.post(
                    f"{SPRITES_API_BASE}/sprites/{payload.template}/fork",
                    headers=_sprites_headers(),
                    json={
                        "checkpoint": payload.checkpoint,
                        "name": payload.fork_name,
                        "ephemeral_disk": True,
                    },
                )
                if fork_resp.status_code not in (200, 201):
                    raise HTTPException(
                        status_code=502,
                        detail=f"Sprites fork failed: {fork_resp.status_code}",
                    )
                fork_created = True

                if len(tar_bytes) <= FS_WRITE_MAX_BYTES:
                    write_resp = await client.put(
                        f"{SPRITES_API_BASE}/sprites/{payload.fork_name}/fs/write",
                        params={"path": "/tmp/run/inputs.tar.gz"},
                        headers=_sprites_headers(
                            {"Content-Type": "application/octet-stream"}
                        ),
                        content=tar_bytes,
                    )
                    if write_resp.status_code not in (200, 201, 204):
                        raise HTTPException(
                            status_code=502,
                            detail=f"Sprites fs/write failed: {write_resp.status_code}",
                        )
                else:
                    push_resp = await client.post(
                        f"{SPRITES_API_BASE}/sprites/{payload.fork_name}/exec",
                        headers=_sprites_headers(),
                        json={
                            "cmd": [
                                "sh",
                                "-c",
                                "mkdir -p /tmp/run && base64 -d > /tmp/run/inputs.tar.gz",
                            ],
                            "stdin": base64.b64encode(tar_bytes).decode("ascii"),
                            "timeout_ms": 20_000,
                        },
                    )
                    if push_resp.status_code != 200:
                        raise HTTPException(
                            status_code=502,
                            detail=f"Sprites exec tar push failed: {push_resp.status_code}",
                        )

                exec_cmd = (
                    "mkdir -p /tmp/run/inputs /tmp/run/out && "
                    "tar -xzf /tmp/run/inputs.tar.gz -C /tmp/run && "
                    "chmod 0555 /tmp/run/inputs && "
                    "find /tmp/run/inputs -maxdepth 1 -type f -exec chmod 0444 {} + && "
                    "cd /home/sprite/app && "
                    "PYTHONPATH=/home/sprite/app /home/sprite/venv/bin/python3 -m darkroom.runner "
                    "--inputs /tmp/run/inputs "
                    "--policy-a /tmp/run/policy_a.json "
                    "--policy-b /tmp/run/policy_b.json "
                    f"--mode {payload.mode} "
                    "--out-dir /tmp/run/out "
                    "--emit-artifacts-b64"
                )
                exec_resp = await client.post(
                    f"{SPRITES_API_BASE}/sprites/{payload.fork_name}/exec",
                    headers=_sprites_headers(),
                    json={"cmd": ["sh", "-c", exec_cmd], "timeout_ms": payload.timeout_ms},
                )
                if exec_resp.status_code != 200:
                    raise HTTPException(
                        status_code=502,
                        detail=f"Sprites exec failed: {exec_resp.status_code}",
                    )

                audit_events: list[dict[str, Any]] = []
                for idx, delay in enumerate((0.25, 0.5)):
                    audit_resp = await client.get(
                        f"{SPRITES_API_BASE}/sprites/{payload.fork_name}/policy/network/audit",
                        headers=_sprites_headers(),
                    )
                    if audit_resp.status_code == 200:
                        data = audit_resp.json()
                        raw = data.get("events", data) if isinstance(data, dict) else data
                        if isinstance(raw, list) and raw:
                            audit_events = [e for e in raw if isinstance(e, dict)]
                            break
                    if idx == 0:
                        await asyncio.sleep(delay)

                exec_json = exec_resp.json()
                return {
                    "fork_name": payload.fork_name,
                    "exit_code": int(exec_json.get("exit_code", 0)),
                    "stdout": str(exec_json.get("stdout", "")),
                    "stderr": str(exec_json.get("stderr", "")),
                    "egress_audit_events": audit_events,
                    "deleted": True,
                }
            finally:
                if fork_created:
                    try:
                        await client.delete(
                            f"{SPRITES_API_BASE}/sprites/{payload.fork_name}",
                            headers=_sprites_headers(),
                        )
                    except Exception:
                        pass

    @app.get("/audit/{fork_name}")
    async def get_audit(fork_name: str, request: Request) -> dict[str, Any]:
        await _verify_hmac(request, b"")
        _assert_fork_prefix(fork_name)
        async with _client(timeout_s=15.0) as client:
            resp = await client.get(
                f"{SPRITES_API_BASE}/sprites/{fork_name}/policy/network/audit",
                headers=_sprites_headers(),
            )
            if resp.status_code != 200:
                raise HTTPException(status_code=resp.status_code, detail="Audit fetch failed.")
            data = resp.json()
            events = data.get("events", data) if isinstance(data, dict) else data
            return {"events": events if isinstance(events, list) else []}

    @app.delete("/fork/{fork_name}")
    async def delete_fork(fork_name: str, request: Request) -> dict[str, Any]:
        await _verify_hmac(request, b"")
        _assert_fork_prefix(fork_name)
        async with _client(timeout_s=15.0) as client:
            resp = await client.delete(
                f"{SPRITES_API_BASE}/sprites/{fork_name}",
                headers=_sprites_headers(),
            )
            return {
                "fork_name": fork_name,
                "deleted": resp.status_code in (200, 202, 204, 404),
            }

    @app.post("/checkpoint-create")
    async def checkpoint_create(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        await _verify_hmac(request, raw_body)
        payload: CheckpointCreateRequest = _parse_json_model(
            CheckpointCreateRequest, raw_body
        )
        _assert_core_sprite(payload.sprite_name)
        async with _client(timeout_s=20.0) as client:
            resp = await client.post(
                f"{SPRITES_API_BASE}/sprites/{payload.sprite_name}/checkpoint",
                headers=_sprites_headers(),
                json={"comment": payload.comment},
            )
            if resp.status_code not in (200, 201):
                raise HTTPException(
                    status_code=502,
                    detail=f"Sprites checkpoint create failed: {resp.status_code}",
                )
            data = resp.json()
            return data if isinstance(data, dict) else {"id": None}

    @app.post("/checkpoint-restore")
    async def checkpoint_restore(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        await _verify_hmac(request, raw_body)
        payload: CheckpointRestoreRequest = _parse_json_model(
            CheckpointRestoreRequest, raw_body
        )
        _assert_core_sprite(payload.sprite_name)
        async with _client(timeout_s=20.0) as client:
            resp = await client.post(
                f"{SPRITES_API_BASE}/sprites/{payload.sprite_name}/checkpoints/{payload.checkpoint_id}/restore",
                headers=_sprites_headers(),
            )
            if resp.status_code not in (200, 202):
                raise HTTPException(
                    status_code=502,
                    detail=f"Sprites checkpoint restore failed: {resp.status_code}",
                )
            return {
                "sprite_name": payload.sprite_name,
                "checkpoint_id": payload.checkpoint_id,
                "restoring": True,
            }

    @app.post("/reap-orphans")
    async def reap_orphans(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        await _verify_hmac(request, raw_body)
        payload: ReapOrphansRequest = _parse_json_model(
            ReapOrphansRequest, raw_body or b"{}"
        )
        reaped: list[str] = []
        async with _client(timeout_s=20.0) as client:
            list_resp = await client.get(
                f"{SPRITES_API_BASE}/sprites",
                params={"prefix": FORK_PREFIX},
                headers=_sprites_headers(),
            )
            if list_resp.status_code != 200:
                return {"reaped": []}
            data = list_resp.json()
            items = data.get("sprites", data) if isinstance(data, dict) else data
            now_s = time.time()
            for sp in items if isinstance(items, list) else []:
                name = str(sp.get("name") or "")
                if not name.startswith(FORK_PREFIX):
                    continue
                created_at = sp.get("created_at")
                should_reap = True
                if isinstance(created_at, str):
                    try:
                        dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                        should_reap = (
                            (now_s - dt.timestamp()) * 1000.0
                        ) >= payload.max_age_ms
                    except ValueError:
                        should_reap = True
                if should_reap:
                    del_resp = await client.delete(
                        f"{SPRITES_API_BASE}/sprites/{name}",
                        headers=_sprites_headers(),
                    )
                    if del_resp.status_code in (200, 202, 204, 404):
                        reaped.append(name)
        return {"reaped": reaped}

    return app


app = create_broker_app()
