"""Forkline Core FastAPI ASGI application, security middleware, and SPA fallback host."""

from __future__ import annotations

import asyncio
import mimetypes
import hashlib
import re
import secrets
import time
import shutil
import stat
from dataclasses import replace
from types import SimpleNamespace
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response

from forkline_core.checkpoints import CheckpointManager
from forkline_core.config import Settings
from forkline_core.connectors.box import BoxConnector
from forkline_core.connectors.deepgram import DeepgramConnector
from forkline_core.connectors.gemini import GeminiConnector
from forkline_core.connectors.github import GitHubConnector
from forkline_core.connectors.pinecone import PineconeConnector
from forkline_core.db import ForklineDB
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import extract_client_ip
from forkline_core.orchestrator import ForkOrchestrator, build_orchestrator
from forkline_core.routes import box_commit, checkpoints, runs, security, workspace
from forkline_core.run_service import RunService
from forkline_core.security_audit import SecurityAuditor
from forkline_core.sse import SSEHub

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)

_FALLBACK_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Forkline Core</title>
</head>
<body style="background:#010102;color:#f7f8f8;font-family:system-ui,sans-serif;padding:2rem">
  <h1>Forkline Core API</h1>
  <p>Static SPA bundle not yet built into <code>forkline_core/static/</code>. Inspect <code>/api/health</code> or <code>/api/bootstrap</code>.</p>
</body>
</html>
"""


def _extract_client_ip(request: Request) -> str:
    return extract_client_ip(request)


def _workspace(cfg: Settings, gateway: GatewayClient, orchestrator: ForkOrchestrator):
    state = SimpleNamespace()
    db = ForklineDB(cfg.db_path)
    box = BoxConnector(cfg, gateway)
    gemini = GeminiConnector(cfg, gateway)
    pinecone = PineconeConnector(cfg, gateway)
    deepgram = DeepgramConnector(cfg, gateway)
    github = GitHubConnector(cfg, gateway)
    cp_mgr = CheckpointManager(cfg, db, gateway)
    sse_hub = SSEHub(db, heartbeat_sec=cfg.sse_heartbeat_sec)
    auditor = SecurityAuditor(cfg, db, gateway, box)
    run_svc = RunService(
        settings=cfg,
        db=db,
        gateway=gateway,
        box=box,
        gemini=gemini,
        pinecone=pinecone,
        deepgram=deepgram,
        github=github,
        orchestrator=orchestrator,
        checkpoints=cp_mgr,
        sse=sse_hub,
    )

    state.settings = cfg
    state.db = db
    state.gateway = gateway
    state.box = box
    state.gemini = gemini
    state.pinecone = pinecone
    state.deepgram = deepgram
    state.github = github
    state.orchestrator = orchestrator
    state.checkpoints = cp_mgr
    state.sse = sse_hub
    state.auditor = auditor
    state.run_service = run_svc

    return state


_SESSION_TTL = 3600
_SESSION_ID = re.compile("[0-9a-f]{64}")


def _real_directory(path: Path) -> bool:
    try:
        return stat.S_ISDIR(path.lstat().st_mode) and not path.is_junction()
    except OSError:
        return False


def _session_stamp(folder: Path) -> tuple[int, int, int, int] | None:
    """Only consider direct, server-created directories with a regular private marker."""
    if not _SESSION_ID.fullmatch(folder.name) or not _real_directory(folder):
        return None
    try:
        info = folder.lstat()
        marker = (folder / ".session").lstat()
        if not stat.S_ISREG(marker.st_mode) or marker.st_nlink != 1:
            return None
        return info.st_dev, info.st_ino, marker.st_ino, marker.st_mtime_ns
    except OSError:
        return None


def _expire_sessions(root: Path, sessions: dict[str, SimpleNamespace]) -> None:
    """One Core event loop owns this registry. No await between selection and claim."""
    if not _real_directory(root):
        raise RuntimeError("Invalid session storage root")
    now, cutoff = time.monotonic(), time.time_ns() - _SESSION_TTL * 1_000_000_000
    live = {ws.settings.data_dir: (sid, ws) for sid, ws in sessions.items()}
    for folder in root.iterdir():
        present = live.get(folder)
        if present:
            sid, ws = present
            if ws.active or ws.run_service.background_tasks or now - ws.last_use < _SESSION_TTL:
                continue
        stamp = _session_stamp(folder)
        if not stamp or stamp[-1] > cutoff:
            continue
        # Rename to a fresh private name, then verify identity and timestamp again
        # before removal. Never recurse through a replacement symlink or junction.
        claimed = root / secrets.token_hex(32)
        try:
            if claimed.exists() or claimed.is_symlink():
                continue
            folder.rename(claimed)
            if _session_stamp(claimed) != stamp:
                if not folder.exists() and not folder.is_symlink():
                    claimed.rename(folder)
                continue
            if present:
                sessions.pop(sid, None)
            shutil.rmtree(claimed)
        except OSError:
            # A locked directory with a surviving marker is retried next request.
            continue


def create_app(
    settings: Settings | None = None,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    orchestrator_override: ForkOrchestrator | None = None,
) -> FastAPI:
    """Create a fully wired Forkline Core FastAPI instance."""
    cfg = settings or Settings.from_env()
    gateway = GatewayClient(cfg, transport=transport)
    orchestrator = orchestrator_override or build_orchestrator(cfg, gateway)
    default = _workspace(cfg, gateway, orchestrator)
    db = default.db
    sessions: dict[str, SimpleNamespace] = {}
    session_root = cfg.data_dir / "sessions"

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await orchestrator.reap_orphans(max_age_ms=cfg.orphan_age_ms)
        if cfg.dedicated:
            session_root.mkdir(parents=True, exist_ok=True)
            _expire_sessions(session_root, sessions)
        else:
            await default.run_service.ensure_seeded_baseline()
        yield
        pending = [task for ws in [default, *sessions.values()]
                   for task in ws.run_service.background_tasks]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    app = FastAPI(
        title="Forkline Core",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )

    for key, value in vars(default).items():
        setattr(app.state, key, value)

    @app.middleware("http")
    async def security_and_rate_limit_middleware(
        request: Request,
        call_next,
    ) -> Response:
        path = request.url.path

        # Per-IP RPM guard for API routes (excluding /api/health)
        if path.startswith("/api/") and path != "/api/health":
            allowed, remaining, retry_after = db.check_and_increment_rate_limit(
                _extract_client_ip(request),
                bucket="rpm",
                limit=cfg.rate_limit_rpm,
                window_seconds=60,
            )
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": f"Per-IP rate limit ({cfg.rate_limit_rpm} req/min) exceeded."
                    },
                    headers={
                        "Retry-After": str(retry_after),
                        "Cache-Control": "no-store",
                        "Content-Security-Policy": CSP_HEADER,
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                        "Referrer-Policy": "no-referrer",
                    },
                )
        else:
            remaining = cfg.rate_limit_rpm

        request.state.workspace = default
        new_cookie = None
        if cfg.dedicated and path.startswith("/api/") and path != "/api/health":
            if request.headers.get("sec-fetch-site") == "cross-site":
                return JSONResponse({"detail": "Cross-site request refused"}, status_code=403)
            now = time.monotonic()
            if not _real_directory(session_root):
                return JSONResponse({"detail": "Session storage unavailable."}, status_code=503)
            _expire_sessions(session_root, sessions)
            sid = request.cookies.get("forkline_session", "")
            if sid not in sessions:
                if len(sessions) >= 64:
                    return JSONResponse({"detail": "Workspace capacity reached."}, status_code=503)
                root = session_root / hashlib.sha256(sid.encode()).hexdigest()
                stamp = _session_stamp(root)
                if (not _SESSION_ID.fullmatch(sid) or not stamp
                        or time.time_ns() - stamp[-1] >= _SESSION_TTL * 1_000_000_000):
                    if path != "/api/bootstrap":
                        return JSONResponse({"detail": "Session expired. Reload the workspace."}, status_code=401)
                    sid = new_cookie = secrets.token_hex(32)
                    root = session_root / hashlib.sha256(sid.encode()).hexdigest()
                    root.mkdir(mode=0o700)
                    (root / ".session").touch(mode=0o600, exist_ok=False)
                ws = _workspace(replace(cfg, data_dir=root), gateway, orchestrator)
                ws.active = 0
                sessions[sid] = ws
            ws = sessions[sid]
            if not _session_stamp(ws.settings.data_dir):
                return JSONResponse({"detail": "Session storage unavailable."}, status_code=503)
            (ws.settings.data_dir / ".session").touch(exist_ok=True)
            ws.last_use = now
            ws.active += 1
            request.state.workspace = ws
            if path == "/api/runs" and request.method == "POST":
                allowed, _, retry = db.check_and_increment_rate_limit(
                    "all", bucket="dedicated_runs", limit=cfg.rate_limit_runs_per_hour,
                    window_seconds=3600,
                )
                if not allowed:
                    ws.active -= 1
                    return JSONResponse({"detail": "Chamber hourly limit reached."},
                                        status_code=429, headers={"Retry-After": str(retry)})
            try:
                response = await call_next(request)
            except BaseException:
                ws.active -= 1
                raise
            stream = response.body_iterator

            async def leased_stream():
                try:
                    async for chunk in stream:
                        yield chunk
                finally:
                    ws.active -= 1
                    ws.last_use = time.monotonic()

            response.body_iterator = leased_stream()
        else:
            response = await call_next(request)
        if new_cookie:
            response.set_cookie("forkline_session", new_cookie, httponly=True, samesite="strict",
                                secure=request.url.hostname not in {"testserver", "localhost", "127.0.0.1"})
        response.headers.setdefault("Content-Security-Policy", CSP_HEADER)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response

    app.include_router(workspace.router)
    app.include_router(runs.router)
    app.include_router(checkpoints.router)
    app.include_router(box_commit.router)
    app.include_router(security.router)

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa_static_fallback(full_path: str) -> Response:
        if full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API route not found.")

        static_root: Path = cfg.static_dir.resolve()
        if static_root.exists() and static_root.is_dir():
            rel = full_path.lstrip("/")
            if rel:
                candidate = (static_root / rel).resolve()
                try:
                    candidate.relative_to(static_root)
                except ValueError as exc:
                    raise HTTPException(status_code=404, detail="Not found.") from exc
                if candidate.is_file():
                    media_type, _ = mimetypes.guess_type(str(candidate))
                    return FileResponse(
                        path=candidate,
                        media_type=media_type or "application/octet-stream",
                    )

            index_file = static_root / "index.html"
            if index_file.is_file():
                return FileResponse(path=index_file, media_type="text/html; charset=utf-8")

        return HTMLResponse(content=_FALLBACK_HTML, status_code=200)

    return app


app = create_app()
