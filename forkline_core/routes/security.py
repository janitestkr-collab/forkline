"""Live 4-Point Security Proof route."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query, Request

router = APIRouter(prefix="/api", tags=["security"])


@router.get("/security/proof")
async def get_security_proof(
    request: Request,
    run_id: str | None = Query(default=None),
) -> dict[str, Any]:
    return await request.app.state.auditor.build_proof(run_id=run_id)
