"""Live 4-Point Security Proof and on-demand Box DELETE 403 guardrail routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, HTTPException, Query, Request, Response

from forkline_core.models import DeleteGuardTestRequest, extract_client_ip

router = APIRouter(prefix="/api", tags=["security"])


@router.get("/security/proof")
async def get_security_proof(
    request: Request,
    run_id: str | None = Query(default=None),
) -> dict[str, Any]:
    return await request.state.workspace.auditor.build_proof(run_id=run_id)


@router.post("/security/test-delete-guard")
async def test_delete_guard(
    request: Request,
    response: Response,
    payload: DeleteGuardTestRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Execute an on-demand non-destructive Box `DELETE 403` proof (per-IP rate-limited)."""
    state = request.state.workspace
    cfg = state.settings
    limit = min(cfg.rate_limit_rpm, cfg.rate_limit_delete_guard_rpm)
    allowed, _remaining, retry_after = state.db.check_and_increment_rate_limit(
        extract_client_ip(request),
        bucket="delete_guard_rpm",
        limit=limit,
        window_seconds=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Per-IP delete-guard test limit ({limit} req/min) exceeded.",
            headers={
                "Retry-After": str(retry_after),
                "Cache-Control": "no-store",
            },
        )

    response.headers["Cache-Control"] = "no-store"
    folder_id = payload.folder_id if payload is not None else None
    file_id = payload.file_id if payload is not None else None
    try:
        return await state.auditor.test_delete_guard(
            folder_id=folder_id,
            file_id=file_id,
        )
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
