"""Forkline Core FastAPI ASGI application, security middleware, and SPA fallback host."""

from __future__ import annotations

import asyncio
import mimetypes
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
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def create_app(
    settings: Settings | None = None,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    orchestrator_override: ForkOrchestrator | None = None,
) -> FastAPI:
    """Create a fully wired Forkline Core FastAPI instance."""
    cfg = settings or Settings.from_env()
    db = ForklineDB(cfg.db_path)
    gateway = GatewayClient(cfg, transport=transport)
    box = BoxConnector(cfg, gateway)
    gemini = GeminiConnector(cfg, gateway)
    pinecone = PineconeConnector(cfg, gateway)
    deepgram = DeepgramConnector(cfg, gateway)
    github = GitHubConnector(cfg, gateway)
    orchestrator = orchestrator_override or build_orchestrator(cfg, gateway)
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

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await orchestrator.reap_orphans(max_age_ms=cfg.orphan_age_ms)
        await run_svc.ensure_seeded_baseline()
        yield
        pending = list(run_svc.background_tasks)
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

    app.state.settings = cfg
    app.state.db = db
    app.state.gateway = gateway
    app.state.box = box
    app.state.gemini = gemini
    app.state.pinecone = pinecone
    app.state.deepgram = deepgram
    app.state.github = github
    app.state.orchestrator = orchestrator
    app.state.checkpoints = cp_mgr
    app.state.sse = sse_hub
    app.state.auditor = auditor
    app.state.run_service = run_svc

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

        response: Response = await call_next(request)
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
