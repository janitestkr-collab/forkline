"""Run creation, status inspection, typed SSE stream, and artifact export routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse

from forkline_core.models import (
    BranchKey,
    ExportFormat,
    RunCreateRequest,
    extract_client_ip,
    strip_pii_plaintext,
)
from forkline_core.run_service import LeaseBusyError, RateLimitExceededError

router = APIRouter(prefix="/api", tags=["runs"])


def _client_ip(request: Request) -> str:
    return extract_client_ip(request)


@router.post("/runs", status_code=202)
async def create_run(
    payload: RunCreateRequest,
    request: Request,
) -> dict[str, Any]:
    state = request.state.workspace
    if state.settings.dedicated and any(payload.use_connectors.model_dump().values()):
        raise HTTPException(status_code=400, detail="Optional providers are disabled in this workspace.")
    if state.settings.dedicated and payload.box_folder_id not in {
        folder["id"] for folder in await state.box.list_folders() if folder["id"] != "folder-outputs"
    }:
        raise HTTPException(status_code=400, detail="Select a session input folder.")
    try:
        created = await state.run_service.start_run(payload, client_ip=_client_ip(request))
        return created
    except RateLimitExceededError as exc:
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except LeaseBusyError as exc:
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": "3"},
        ) from exc


@router.get("/runs/{run_id}")
async def get_run(run_id: str, request: Request) -> dict[str, Any]:
    run = request.state.workspace.db.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
    return strip_pii_plaintext(run)


@router.get("/runs/{run_id}/xray")
async def get_run_xray(
    run_id: str,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        return strip_pii_plaintext(request.state.workspace.run_service.get_run_xray(run_id))
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/runs/{run_id}/events")
async def stream_run_events(run_id: str, request: Request) -> StreamingResponse:
    state = request.state.workspace
    if state.db.get_run(run_id) is None:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    return StreamingResponse(
        state.sse.stream(run_id, heartbeat_sec=state.settings.sse_heartbeat_sec),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@router.get("/runs/{run_id}/export")
async def export_run_artifact(
    run_id: str,
    request: Request,
    format: ExportFormat = Query(default="md"),
    branch: BranchKey = Query(default="a"),
    source: str | None = Query(default=None),
) -> Response:
    state = request.state.workspace
    try:
        content, media_type, filename = state.run_service.build_export_payload(
            run_id, fmt=format, branch=branch, source=source
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )
