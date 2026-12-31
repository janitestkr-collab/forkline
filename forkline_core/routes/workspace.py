"""Workspace, Health, Bootstrap, and Box Upload routes."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile

from forkline_core.config import SPRITES_API_VERSION
from forkline_core.models import is_loopback_request, sanitize_filename, strip_pii_plaintext
from forkline_core.run_service import LeaseBusyError

router = APIRouter(prefix="/api", tags=["workspace"])


@router.get("/health")
async def get_health(request: Request) -> dict[str, Any]:
    settings = request.state.workspace.settings
    return {
        "status": "ok",
        "orchestrator_mode": settings.orchestrator_mode,
        "sprites_api_version": SPRITES_API_VERSION,
    }


@router.get("/bootstrap")
async def get_bootstrap(request: Request) -> dict[str, Any]:
    state = request.state.workspace
    settings = state.settings
    db = state.db
    snapshot = db.get_bootstrap_snapshot()
    checkpoints = snapshot["checkpoints"]
    active_cp = snapshot["active_checkpoint"]
    presets = snapshot["presets"]
    latest_run = snapshot["latest_run"]
    spend_usd = snapshot["spend_usd"]
    selection = state.run_service.selected_run_id()
    if selection:
        latest_run = db.get_run(selection)

    connectors, box_folders, active_sprites = await asyncio.gather(
        state.gateway.discover_connectors(),
        state.box.list_folders(),
        state.orchestrator.active_sprites_count(),
    )
    security_proof = await state.auditor.build_proof(
        run_id=latest_run["id"] if latest_run else None,
        run_record=latest_run,
        connectors=connectors,
    )
    if settings.dedicated:
        box_folders = [folder for folder in box_folders if folder["id"] != "folder-outputs"]

    payload = {
        "runtime": {
            "environment": settings.orchestrator_mode,
            "badge_label": settings.badge_label,
            "storage_mode": settings.storage_mode,
            "dedicated_chamber": settings.dedicated,
            "sprite_name": settings.sprite_name,
            "region": settings.region,
            "state": "running",
            "active_sprites_count": active_sprites,
            "max_sprites": settings.max_sprites,
            "spend_usd": spend_usd,
            "spend_limit_usd": settings.spend_limit_usd,
            "current_checkpoint_id": active_cp["id"] if active_cp else ("—" if settings.dedicated else "v14"),
            "sprites_api_version": SPRITES_API_VERSION,
        },
        "connectors": connectors,
        "box_folders": box_folders,
        "checkpoints": checkpoints,
        "presets": presets,
        "latest_run": latest_run,
        "security_proof": security_proof,
    }
    return strip_pii_plaintext(payload)


@router.post("/box/upload")
async def upload_box_file(
    request: Request,
    folder_id: str = Form(default="folder-q4-vendor"),
    file: UploadFile = File(...),
) -> dict[str, Any]:
    state = request.state.workspace
    settings = state.settings

    raw_name = file.filename or ""
    safe_name = sanitize_filename(raw_name, fallback="")
    if not safe_name:
        raise HTTPException(status_code=400, detail="Filename is required.")

    ext = Path(safe_name).suffix.lower()
    if ext not in settings.allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Disallowed file extension '{ext or '(none)'}'. "
                f"Allowed: {', '.join(settings.allowed_extensions)}."
            ),
        )

    max_bytes = settings.upload_max_bytes
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"File exceeds maximum upload limit of "
                    f"{max_bytes // (1024 * 1024)} MiB."
                ),
            )
        chunks.append(chunk)
    await file.close()

    content = b"".join(chunks)
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file cannot be empty.")

    if settings.dedicated:
        folders = await state.box.list_folders()
        folder = next((f for f in folders if f["id"] == folder_id and folder_id != "folder-outputs"), None)
        if not folder or len(folder["files"]) >= 24 or sum(f["size_bytes"] for f in folder["files"]) + total > 16 * 1024**2:
            raise HTTPException(status_code=400, detail="Select an input folder below 24 files and 16 MiB.")
    res = await state.box.upload_file(folder_id, safe_name, content)
    return {
        "box_file_id": res["box_file_id"],
        "name": res["name"],
        "size_bytes": res["size_bytes"],
        "sha256": res["sha256"],
        "version_id": res["version_id"],
        "folder_path": res["folder_path"],
        "kind": res["kind"],
        "threat_tag": res.get("threat_tag", "clean"),
    }


@router.post("/automations/sweep")
async def run_nightly_box_sweep(
    request: Request,
    force: bool = Query(default=False),
) -> dict[str, Any]:
    """Loopback-only Sprites 2 cron Automation endpoint (`nightly-box-sweep`)."""
    if request.state.workspace.settings.dedicated or not is_loopback_request(request):
        raise HTTPException(
            status_code=403,
            detail="Automation sweep endpoint is restricted to loopback (127.0.0.1 / ::1) callers.",
        )
    try:
        return await request.state.workspace.run_service.run_automation_sweep(force=force)
    except LeaseBusyError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc
