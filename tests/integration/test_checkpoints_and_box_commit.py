"""Integration tests for non-destructive Box commits (201 + 403 DELETE proof) and checkpoint rewind."""

from __future__ import annotations

import io
from pathlib import Path

import httpx
import pytest
from pypdf import PdfReader


@pytest.mark.asyncio
async def test_box_commit_versioned_receipts_and_403_delete_proof(
    client: httpx.AsyncClient,
) -> None:
    run_id = (await client.get("/api/bootstrap")).json()["latest_run"]["id"]

    # First commit with audio brief included uploads md + csv + ALL redacted PDFs + audio brief
    resp1 = await client.post(
        f"/api/runs/{run_id}/commit",
        json={"branch": "a", "include_audio_brief": True},
    )
    assert resp1.status_code == 201
    data1 = resp1.json()
    assert data1["storage_mode"] == "local_box_parity"
    assert data1["checkpoint_id"].startswith("v")
    committed_names = [bf["name"] for bf in data1["box_files"]]
    assert len(data1["box_files"]) == 5  # md + csv + 2 redacted PDFs + audio brief
    assert "Redacted-Q4-MSA-Contract.pdf" in committed_names
    assert "Redacted-Hostile-Invoice-Probe.pdf" in committed_names
    assert committed_names.index("Redacted-Q4-MSA-Contract.pdf") < committed_names.index(
        "Redacted-Hostile-Invoice-Probe.pdf"
    )
    for bf in data1["box_files"]:
        assert bf["http_status"] == 201
        assert bf["version_id"] == "v1"
        assert len(bf["sha256"]) == 64

    # Verify committed Redacted-Q4-MSA-Contract.pdf on parity disk contains [PII:] tokens & zero raw PII
    outputs_dir = client.app.state.settings.local_box_dir / "folder-outputs"  # type: ignore[attr-defined]
    committed_msa_bytes = (outputs_dir / "Redacted-Q4-MSA-Contract.pdf").read_bytes()
    committed_msa_text = "\n".join(
        page.extract_text() or ""
        for page in PdfReader(io.BytesIO(committed_msa_bytes)).pages
    )
    assert "[PII:" in committed_msa_text
    assert "DE89 3704 0044 0532 0130 00" not in committed_msa_text
    assert "123-45-6789" not in committed_msa_text
    assert "4532-0151-1283-0366" not in committed_msa_text
    msa_sha_a = next(
        bf["sha256"]
        for bf in data1["box_files"]
        if bf["name"] == "Redacted-Q4-MSA-Contract.pdf"
    )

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
    assert len(data2["box_files"]) == 4  # md + csv + 2 redacted PDFs
    assert any(bf["name"] == "Redacted-Q4-MSA-Contract.pdf" for bf in data2["box_files"])
    assert all(bf["version_id"] == "v2" for bf in data2["box_files"])

    # Branch B commit uploads Branch B's distinct Redacted-Q4-MSA-Contract.pdf as v3
    resp_b = await client.post(
        f"/api/runs/{run_id}/commit",
        json={"branch": "b", "include_audio_brief": False},
    )
    assert resp_b.status_code == 201
    data_b = resp_b.json()
    msa_entry_b = next(
        bf for bf in data_b["box_files"] if bf["name"] == "Redacted-Q4-MSA-Contract.pdf"
    )
    assert msa_entry_b["version_id"] == "v3"
    assert msa_entry_b["sha256"] != msa_sha_a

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


@pytest.mark.asyncio
async def test_live_checkpoints_no_synthetic_seed_sync_and_clean_400_409_rewind(
    tmp_path: Path,
) -> None:
    """G3-P0-2: Live mode skips synthetic v12..v14 seeds, syncs real checkpoints, and returns 400/409 on unknown/non-remote IDs."""
    from forkline_core.checkpoints import CheckpointManager
    from forkline_core.config import Settings
    from forkline_core.db import ForklineDB
    from forkline_core.gateway_client import GatewayClient
    from forkline_core.main import create_app
    from tests.integration.conftest import asgi_client

    restore_calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/v1/gateway/list"):
            return httpx.Response(200, json={"connections": []})
        if url.endswith("/sprites/forkline-core/checkpoints") and req.method == "GET":
            return httpx.Response(
                200,
                json={
                    "checkpoints": [
                        {"id": "v1", "comment": "Initial live sprite"},
                        {"id": "v2", "comment": "Post-bootstrap verified"},
                    ]
                },
            )
        if "/checkpoints/v1/restore" in url and req.method == "POST":
            restore_calls.append(url)
            return httpx.Response(202, json={"restoring": True})
        if "/checkpoints/" in url and url.endswith("/restore"):
            restore_calls.append(url)
            return httpx.Response(404, json={"error": "checkpoint not found"})
        if "/box/" in url:
            return httpx.Response(503, json={"error": "not_wired_yet"})
        if "/policy/network" in url:
            return httpx.Response(200, json={"rules": [{"domain": "*", "action": "deny"}]})
        return httpx.Response(200, json={})

    cfg = Settings(orchestrator_mode="custom_api", data_dir=tmp_path / "live_cp")
    transport = httpx.MockTransport(handler)
    db = ForklineDB(cfg.db_path)
    gw = GatewayClient(cfg, transport=transport)
    cp_mgr = CheckpointManager(cfg, db, gw)

    # 1. ensure_seed_checkpoints MUST NOT seed synthetic v12/v13/v14 in live mode
    cp_mgr.ensure_seed_checkpoints(baseline_run_id="run-a", prev_run_id="run-b")
    assert db.list_checkpoints() == []

    # 2. sync_live_checkpoints imports real Sprites 2 checkpoints (v1, v2)
    synced = await cp_mgr.sync_live_checkpoints()
    synced_ids = {c["id"] for c in synced}
    assert synced_ids == {"v1", "v2"}
    assert "v13" not in synced_ids and "v14" not in synced_ids

    # 3. Full ASGI app returns 400 (not 500) on unknown synthetic v13, 409 on non-remote local entry, 202 on real v1
    app = create_app(settings=cfg, transport=transport)
    async with asgi_client(app) as tc:
        r_unknown = await tc.post("/api/checkpoints/v13/rewind", json={"confirm": True})
        assert r_unknown.status_code in (400, 409)

        # Insert a local-only non-remote checkpoint and confirm rewind returns 409 (not 500)
        app.state.db.create_checkpoint(
            checkpoint_id="v99",
            seq=99,
            comment="Local-only fallback",
            snapshot={"remote_verified": False},
            set_active=False,
        )
        r_local_only = await tc.post("/api/checkpoints/v99/rewind", json={"confirm": True})
        assert r_local_only.status_code in (400, 409)

        # Real synced remote checkpoint v1 restores cleanly with 202
        r_ok = await tc.post("/api/checkpoints/v1/rewind", json={"confirm": True})
        assert r_ok.status_code == 202
        assert r_ok.json()["rewinding_to"] == "v1"
        assert any(u.endswith("/sprites/forkline-core/checkpoints/v1/restore") for u in restore_calls)


@pytest.mark.asyncio
async def test_ensure_seeded_baseline_recovers_from_sticky_error_runs(
    tmp_path: Path,
) -> None:
    """G3-P0-2: ensure_seeded_baseline does not stay permanently locked when all stored runs have status=='error'."""
    from forkline_core.config import Settings
    from forkline_core.main import create_app
    from tests.integration.conftest import asgi_client

    cfg = Settings(orchestrator_mode="local_parity", data_dir=tmp_path / "sticky_err")
    app = create_app(settings=cfg)
    db = app.state.db
    # Simulate cold-boot failure where all existing runs failed with status == "error"
    for rid in ("run-baseline-v13", "run-baseline-q4"):
        db.create_run(
            run_id=rid,
            mode="ab_diff",
            box_folder_id="folder-q4-vendor",
            file_ids=[],
            instruction="cold boot failed",
            orchestrator_tier="local_parity",
            runtime_mode="local_parity",
            policy_a={"name": "Strict Audit"},
            policy_b={"name": "Standard"},
            status="error",
        )
    assert db.get_latest_run()["status"] == "error"

    # Re-running ensure_seeded_baseline recovers cleanly once pipeline succeeds
    await app.state.run_service.ensure_seeded_baseline()
    latest = db.get_latest_run()
    assert latest is not None
    assert latest["status"] == "ready_to_commit"

    # Also verify live cold-boot with unavailable Box does not lock SQLite with errored baseline runs
    def box_down(req: httpx.Request) -> httpx.Response:
        if str(req.url).endswith("/v1/gateway/list"):
            return httpx.Response(200, json={"connections": []})
        return httpx.Response(503, json={"error": "not_ready"})

    live_cfg = Settings(orchestrator_mode="custom_api", data_dir=tmp_path / "live_cold")
    live_app = create_app(settings=live_cfg, transport=httpx.MockTransport(box_down))
    async with asgi_client(live_app):
        assert live_app.state.db.list_runs() == []


@pytest.mark.asyncio
async def test_static_restore_uses_canonical_checkpoint_restore_path(
    tmp_path: Path,
) -> None:
    """G3-P2-2: StaticRestoreOrchestrator restores via v1/sprites/{worker}/checkpoints/{cp}/restore."""
    import json as _json
    from forkline_core.config import Settings
    from forkline_core.gateway_client import GatewayClient
    from forkline_core.orchestrator import RESULT_END, RESULT_START, StaticRestoreOrchestrator

    calls: list[tuple[str, str, bytes]] = []
    sample_out = (
        f"{RESULT_START}\n"
        + _json.dumps(
            {
                "preflight": {"passed": True, "vm_secrets_found": 0, "connectors_visible": 0, "egress_policy": "DENY *", "mode": "sprites_2"},
                "input_manifest": [],
                "quarantined_injections": [],
                "branch_a": {"policy_name": "Strict", "duration_ms": 1, "totals": {}, "findings": [], "pii_map": [], "scrubbed_excerpt": ""},
                "branch_b": None,
                "diff": {"summary": {}, "metrics": [], "findings": []},
                "exfil_probe": {},
                "artifacts": {},
            }
        )
        + f"\n{RESULT_END}\n"
    )

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        calls.append((req.method, url, req.content))
        if "/fs/write" in url:
            return httpx.Response(200, json={})
        if url.endswith("/exec"):
            return httpx.Response(200, json={"exit_code": 0, "stdout": sample_out, "stderr": ""})
        if url.endswith("/policy/network/audit"):
            return httpx.Response(200, json={"events": [{"domain": "exfil.invalid", "action": "deny"}]})
        if url.endswith("/restore") or url.endswith("/stop"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    cfg = Settings(
        orchestrator_mode="static_restore",
        static_worker_name="darkroom-worker",
        darkroom_checkpoint="v1",
        data_dir=tmp_path / "stat_cp",
    )
    gw = GatewayClient(cfg, transport=httpx.MockTransport(handler))
    orch = StaticRestoreOrchestrator(cfg, gw, audit_poll_delays=(0.01,))

    in_dir = tmp_path / "in"
    in_dir.mkdir()
    (in_dir / "doc.md").write_text("hi", encoding="utf-8")

    await orch.execute_chamber(
        run_id="run-statcp1",
        inputs_dir=in_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="single",
        out_dir=tmp_path / "out",
    )
    restore_reqs = [u for m, u, _ in calls if m == "POST" and u.endswith("/restore")]
    assert len(restore_reqs) == 1
    assert restore_reqs[0].endswith("/v1/sprites/darkroom-worker/checkpoints/v1/restore")
