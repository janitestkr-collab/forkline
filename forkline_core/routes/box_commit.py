"""Non-destructive Box commit route."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from forkline_core.models import CommitRequest

router = APIRouter(prefix="/api", tags=["box_commit"])


@router.post("/runs/{run_id}/commit", status_code=201)
async def commit_run_to_box(
    run_id: str,
    payload: CommitRequest,
    request: Request,
) -> dict[str, Any]:
    state = request.state.workspace
    if state.settings.dedicated and payload.include_audio_brief:
        raise HTTPException(status_code=400, detail="Audio provider disabled.")
    try:
        receipt = await state.run_service.commit_to_box(run_id, payload)
        state.run_service.select_run(run_id)
        return receipt
    except HTTPException:
        raise
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
