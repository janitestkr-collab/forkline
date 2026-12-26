"""Checkpoint time-travel rewind route."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from forkline_core.checkpoints import CheckpointConflictError, CheckpointNotFoundError
from forkline_core.models import RewindRequest

router = APIRouter(prefix="/api", tags=["checkpoints"])


@router.post("/checkpoints/{checkpoint_id}/rewind", status_code=202)
async def rewind_checkpoint(
    checkpoint_id: str,
    payload: RewindRequest,
    request: Request,
) -> dict[str, Any]:
    state = request.app.state
    try:
        return await state.checkpoints.rewind(checkpoint_id, confirm=payload.confirm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except CheckpointNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except CheckpointConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
