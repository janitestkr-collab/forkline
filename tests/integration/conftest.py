"""Shared async ASGI fixtures for Forkline Core integration tests (zero deprecation warnings)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

from forkline_core.config import Settings
from forkline_core.main import create_app


class AsgiAppClient(httpx.AsyncClient):
    """`httpx.AsyncClient` subclass carrying a typed reference to the ASGI `FastAPI` app."""

    app: FastAPI


@asynccontextmanager
async def asgi_client(app: FastAPI) -> AsyncIterator[AsgiAppClient]:
    """Run FastAPI lifespan and yield an `AsgiAppClient` backed by `ASGITransport`."""
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with AsgiAppClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            client.app = app
            yield client


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    static_dir = tmp_path / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    (static_dir / "index.html").write_text(
        "<!doctype html><html><body><div id='root'>Forkline SPA</div></body></html>",
        encoding="utf-8",
    )
    (static_dir / "app.js").write_text("console.log('forkline');", encoding="utf-8")

    return Settings(
        orchestrator_mode="local_parity",
        data_dir=tmp_path / "data",
        static_dir=static_dir,
        public_sandbox=True,
        rate_limit_rpm=200,
        rate_limit_runs_per_hour=50,
        sse_heartbeat_sec=0.15,
    )


@pytest_asyncio.fixture()
async def client(test_settings: Settings) -> AsyncIterator[AsgiAppClient]:
    app = create_app(settings=test_settings)
    async with asgi_client(app) as ac:
        yield ac
