"""Integration tests for non-destructive Box commits (201 + 403 DELETE proof) and checkpoint rewind."""

from __future__ import annotations

import httpx
import pytest


@pytest.mark.asyncio
async def test_box_commit_versioned_receipts_and_403_delete_proof(
    client: httpx.AsyncClient,
) -> None:
    run_id = (await client.get("/api/bootstrap")).json()["latest_run"]["id"]

    # First commit with audio brief included
    resp1 = await client.post(
        f"/api/runs/{run_id}/commit",
        json={"branch": "a", "include_audio_brief": True},
    )
    assert resp1.status_code == 201
    data1 = resp1.json()
    assert data1["storage_mode"] == "local_box_parity"
    assert data1["checkpoint_id"].startswith("v")
    assert len(data1["box_files"]) == 4  # md + csv + redacted_pdf + audio brief
    for bf in data1["box_files"]:
        assert bf["http_status"] == 201
        assert bf["version_id"] == "v1"
        assert len(bf["sha256"]) == 64

    del_check = data1["non_destructive_delete_check"]
    assert del_check["gateway_status"] == 403
    assert del_check["blocked"] is True
    assert del_check["source_intact"] is True
    assert "attempted_path" in del_check
    assert "header_trace" in del_check

    # Second commit increments file versions monotonically (v1 -> v2)
    resp2 = await client.post(
        f"/api/runs/{run_id}/commit",
        json={"branch": "a", "include_audio_brief": False},
    )
    assert resp2.status_code == 201
    data2 = resp2.json()
    assert all(bf["version_id"] == "v2" for bf in data2["box_files"])

    # Checkpoint comments are humanized (no internal snake_case leaks)
    cps = (await client.get("/api/bootstrap")).json()["checkpoints"]
    latest_cp = cps[0]
    assert "(local_box_parity)" not in latest_cp["comment"]
    assert "Local Box Parity" in latest_cp["comment"]


@pytest.mark.asyncio
async def test_checkpoint_rewind_validation_conflict_and_restore(
    client: httpx.AsyncClient,
) -> None:
    boot = (await client.get("/api/bootstrap")).json()
    assert boot["runtime"]["current_checkpoint_id"] == "v14"

    # confirm=false rejected 400
    bad_confirm = await client.post("/api/checkpoints/v13/rewind", json={"confirm": False})
    assert bad_confirm.status_code == 400

    # Unknown checkpoint rejected 404
    missing = await client.post("/api/checkpoints/v999/rewind", json={"confirm": True})
    assert missing.status_code == 404

    # Active fork_lease blocks rewind with 409 Conflict
    db = client.app.state.db  # type: ignore[attr-defined]
    assert db.acquire_lease("fork_lease", "active-run-conflict", ttl_ms=30_000) is True
    try:
        conflict = await client.post("/api/checkpoints/v13/rewind", json={"confirm": True})
        assert conflict.status_code == 409
    finally:
        db.release_lease("fork_lease", "active-run-conflict")

    # Clean rewind to v13 succeeds 202 and restores visibly distinct prior run (`run-baseline-v13`)
    ok = await client.post("/api/checkpoints/v13/rewind", json={"confirm": True})
    assert ok.status_code == 202
    body = ok.json()
    assert body["rewinding_to"] == "v13"
    assert body["previous_checkpoint"] == "v14"
    assert body["restored_run_id"] == "run-baseline-v13"
    assert body["restored_run_id"] != boot["latest_run"]["id"]
    active_cps = [c["id"] for c in body["checkpoints"] if c["active"]]
    assert active_cps == ["v13"]

    v13_run = (await client.get(f"/api/runs/{body['restored_run_id']}")).json()
    assert v13_run["policy_b"]["redact_pii_mode"] == "off"
    assert v13_run["policy_a"]["name"] != boot["latest_run"]["policy_a"]["name"]

    boot_after = (await client.get("/api/bootstrap")).json()
    assert boot_after["runtime"]["current_checkpoint_id"] == "v13"

    # Rewind back to v14, trigger a new run, and verify checkpoint_before stores prev_run_id
    await client.post("/api/checkpoints/v14/rewind", json={"confirm": True})
    preset = boot["presets"][0]
    new_run_resp = await client.post(
        "/api/runs",
        json={
            "mode": "single",
            "box_folder_id": "folder-q4-vendor",
            "policy_a": preset["branch_a"],
        },
    )
    assert new_run_resp.status_code == 202
    new_run_id = new_run_resp.json()["run_id"]
    await client.get(f"/api/runs/{new_run_id}/events")
    new_run = (await client.get(f"/api/runs/{new_run_id}")).json()
    cp_before = new_run["checkpoint_before"]
    assert cp_before is not None

    # Verify pre-run checkpoint comment is humanized (no raw `(single)` or `(ab_diff)`)
    cp_entry = next(
        c for c in (await client.get("/api/bootstrap")).json()["checkpoints"] if c["id"] == cp_before
    )
    assert "(single)" not in cp_entry["comment"]
    assert "Single Branch" in cp_entry["comment"]

    # Rewinding to checkpoint_before restores the prior v14 baseline run, NOT the new run
    rewind_before = await client.post(
        f"/api/checkpoints/{cp_before}/rewind", json={"confirm": True}
    )
    assert rewind_before.status_code == 202
    assert rewind_before.json()["restored_run_id"] == "run-baseline-q4"
