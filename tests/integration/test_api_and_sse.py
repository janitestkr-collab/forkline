"""Integration tests for REST routes, SSE lifecycle/replay/heartbeat, exports, and SPA fallback."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
from pathlib import Path

import httpx
import pytest
from pypdf import PdfReader

from forkline_core.config import LOCAL_PARITY_BADGE, SPRITES_API_VERSION, Settings
from forkline_core.connectors.box import BoxConnector
from forkline_core.db import ForklineDB
from forkline_core.gateway_client import GatewayClient
from forkline_core.models import neutralize_csv_text
from forkline_core.sse import SSEHub


def _parse_sse_frames(raw_text: str) -> list[tuple[str, dict]]:
    frames: list[tuple[str, dict]] = []
    for block in raw_text.strip().split("\n\n"):
        lines = [line for line in block.splitlines() if line and not line.startswith(":")]
        event_name = None
        data_lines: list[str] = []
        for line in lines:
            if line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].strip())
        if event_name and data_lines:
            frames.append((event_name, json.loads("\n".join(data_lines))))
    return frames


@pytest.mark.asyncio
async def test_health_and_security_headers(client: httpx.AsyncClient) -> None:
    resp = await client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body == {
        "status": "ok",
        "orchestrator_mode": "local_parity",
        "sprites_api_version": SPRITES_API_VERSION,
    }
    assert resp.headers.get("cache-control") == "no-store"
    assert "default-src 'self'" in resp.headers.get("content-security-policy", "")
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"


@pytest.mark.asyncio
async def test_bootstrap_contract_and_honest_parity_labels(client: httpx.AsyncClient) -> None:
    resp = await client.get("/api/bootstrap")
    assert resp.status_code == 200
    assert "plaintext_local" not in resp.text
    data = resp.json()

    runtime = data["runtime"]
    assert runtime["environment"] == "local_parity"
    assert runtime["badge_label"] == LOCAL_PARITY_BADGE
    assert runtime["sprites_api_version"] == "2026-12-01"
    assert runtime["max_sprites"] == 3
    assert runtime["spend_usd"] > 0.0
    assert runtime["spend_limit_usd"] == 0.8
    assert runtime["current_checkpoint_id"] == "v14"

    assert any(c["provider"] == "box" and c["required"] is True for c in data["connectors"])
    assert len(data["box_folders"]) >= 3
    q4_folder = next(f for f in data["box_folders"] if f["id"] == "folder-q4-vendor")
    assert q4_folder["path"] == "/Forkline-Judge-Sandbox/Q4-Vendor-Pack"
    assert len(q4_folder["files"]) == 5
    assert any(f["threat_tag"] == "hostile_probe" for f in q4_folder["files"])
    saas_folder = next(
        f for f in data["box_folders"] if f["id"] == "folder-q4-saas-renewal"
    )
    assert saas_folder["path"] == "/Forkline-Judge-Sandbox/Q4-SaaS-Renewal-Pack"
    assert len(saas_folder["files"]) >= 3

    assert len(data["checkpoints"]) >= 3
    assert len(data["presets"]) >= 2
    assert data["presets"][0]["branch_b"]["custom_regex"] == ""
    assert data["presets"][1]["branch_b"]["redact_pii_mode"] == "off"

    latest = data["latest_run"]
    assert latest is not None
    assert latest["status"] == "ready_to_commit"
    assert latest["exfil_probe"] is not None
    assert latest["fork_name"] == "forkline-run-baseq4"
    assert latest["estimated_cost_usd"] > 0.0
    assert len(latest["quarantined_injections"]) == 4
    assert latest["diff"]["summary"]["pii_delta"] >= 3
    assert data["security_proof"]["vm_env_secrets_found"] == 0


@pytest.mark.asyncio
async def test_run_ab_diff_and_sse_exact_order_and_replay(client: httpx.AsyncClient) -> None:
    preset = (await client.get("/api/bootstrap")).json()["presets"][0]
    create_resp = await client.post(
        "/api/runs",
        json={
            "mode": "ab_diff",
            "box_folder_id": "folder-q4-vendor",
            "file_ids": [],
            "instruction": "Diff Q4 vendor invoices under Strict vs Standard policies.",
            "policy_a": preset["branch_a"],
            "policy_b": preset["branch_b"],
            "use_connectors": {
                "gemini": True,
                "pinecone": True,
                "deepgram": True,
                "github": True,
            },
        },
    )
    assert create_resp.status_code == 202
    created = create_resp.json()
    run_id = created["run_id"]
    assert created["stream_url"] == f"/api/runs/{run_id}/events"
    assert created["checkpoint_pending"] is True

    # Stream SSE to completion
    sse_resp = await client.get(created["stream_url"])
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp.headers["content-type"]
    assert "plaintext_local" not in sse_resp.text
    frames = _parse_sse_frames(sse_resp.text)
    event_names = [name for name, _ in frames]
    assert event_names == [
        "checkpoint_created",
        "box_pulled",
        "fork_spawned",
        "chamber_preflight",
        "branch_completed",
        "branch_completed",
        "diff_ready",
        "exfil_audit",
        "fork_reaped",
        "done",
    ]
    branch_events = [payload["branch"] for name, payload in frames if name == "branch_completed"]
    assert branch_events == ["a", "b"]

    # Reconnecting after completion replays all completed events identically
    replay_resp = await client.get(created["stream_url"])
    assert replay_resp.status_code == 200
    replay_names = [name for name, _ in _parse_sse_frames(replay_resp.text)]
    assert replay_names == event_names

    # GET /api/runs/{run_id} returns full sanitized RunRecord
    run_resp = await client.get(f"/api/runs/{run_id}")
    assert run_resp.status_code == 200
    assert "plaintext_local" not in run_resp.text
    run_data = run_resp.json()
    assert run_data["status"] == "ready_to_commit"
    assert run_data["branch_a"] is not None
    assert run_data["branch_b"] is not None
    assert run_data["diff"]["summary"]["discrepancy_count"] >= 1
    assert len(run_data["quarantined_injections"]) >= 1
    assert run_data["quarantined_injections"][0]["reached_llm_bytes"] == 0
    assert run_data["llm_summary"]["mode"] == "local_parity"


@pytest.mark.asyncio
async def test_run_single_mode_emits_only_branch_a(client: httpx.AsyncClient) -> None:
    preset = (await client.get("/api/bootstrap")).json()["presets"][0]
    resp = await client.post(
        "/api/runs",
        json={
            "mode": "single",
            "box_folder_id": "folder-q4-vendor",
            "policy_a": preset["branch_a"],
        },
    )
    assert resp.status_code == 202
    run_id = resp.json()["run_id"]
    sse_resp = await client.get(f"/api/runs/{run_id}/events")
    frames = _parse_sse_frames(sse_resp.text)
    branch_events = [payload["branch"] for name, payload in frames if name == "branch_completed"]
    assert branch_events == ["a"]
    run_data = (await client.get(f"/api/runs/{run_id}")).json()
    assert run_data["branch_b"] is None


@pytest.mark.asyncio
async def test_sse_hub_emits_keepalive_heartbeat(tmp_path: Path) -> None:
    db = ForklineDB(tmp_path / "hb.db")
    db.create_run(
        run_id="run-hb-1",
        mode="single",
        box_folder_id="folder-q4-vendor",
        file_ids=[],
        instruction="",
        orchestrator_tier="local_parity",
        runtime_mode="local_parity",
        policy_a={"name": "Strict"},
        policy_b=None,
    )
    hub = SSEHub(db, heartbeat_sec=0.05)

    async def publisher() -> None:
        await asyncio.sleep(0.13)
        hub.publish("run-hb-1", "done", {"run_id": "run-hb-1", "status": "ready_to_commit"})

    pub_task = asyncio.create_task(publisher())
    chunks: list[str] = []
    async for chunk in hub.stream("run-hb-1", heartbeat_sec=0.05):
        chunks.append(chunk)
    await pub_task

    assert any(chunk == ": keepalive\n\n" for chunk in chunks)
    assert any("event: done" in chunk for chunk in chunks)


@pytest.mark.asyncio
async def test_exports_csv_formula_neutralization_and_redacted_pdf(
    client: httpx.AsyncClient,
) -> None:
    run_id = (await client.get("/api/bootstrap")).json()["latest_run"]["id"]

    # Markdown export
    md_resp = await client.get(f"/api/runs/{run_id}/export?format=md&branch=a")
    assert md_resp.status_code == 200
    assert "attachment;" in md_resp.headers["content-disposition"]
    assert md_resp.headers["cache-control"] == "no-store"
    assert b"Forkline Audit Dossier" in md_resp.content

    # CSV export with formula neutralization
    csv_resp = await client.get(f"/api/runs/{run_id}/export?format=csv&branch=a")
    assert csv_resp.status_code == 200
    assert "attachment;" in csv_resp.headers["content-disposition"]
    assert "'=HYPERLINK" in csv_resp.text
    assert ",=HYPERLINK" not in csv_resp.text

    # Direct sanitizer edge cases (=, +, -, @, leading whitespace)
    neutralized = neutralize_csv_text(
        "col1,col2,col3,col4,col5\n=CMD(),+1+1,-2+3,@SUM(A1), =EVIL()\n"
    )
    assert "'=CMD()" in neutralized
    assert "'+1+1" in neutralized
    assert "'-2+3" in neutralized
    assert "'@SUM(A1)" in neutralized
    assert "' =EVIL()" in neutralized

    # JSON export has zero plaintext_local
    json_resp = await client.get(f"/api/runs/{run_id}/export?format=json&branch=a")
    assert json_resp.status_code == 200
    assert "plaintext_local" not in json_resp.text

    # Redacted PDF export returns real PDF bytes with zero raw PII
    pdf_resp = await client.get(f"/api/runs/{run_id}/export?format=redacted_pdf&branch=a")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert "Redacted-Q4-MSA-Contract.pdf" in pdf_resp.headers["content-disposition"]
    assert pdf_resp.content.startswith(b"%PDF-1.4")
    assert b"DE89370400440532013000" not in pdf_resp.content
    assert b"DE89 3704 0044 0532 0130 00" not in pdf_resp.content
    assert b"123-45-6789" not in pdf_resp.content
    assert b"4532-0151-1283-0366" not in pdf_resp.content


@pytest.mark.asyncio
async def test_redacted_pdf_export_branch_a_vs_b_distinct_and_source_filter(
    client: httpx.AsyncClient,
) -> None:
    run_id = (await client.get("/api/bootstrap")).json()["latest_run"]["id"]

    resp_a = await client.get(f"/api/runs/{run_id}/export?format=redacted_pdf&branch=a")
    resp_b = await client.get(f"/api/runs/{run_id}/export?format=redacted_pdf&branch=b")
    assert resp_a.status_code == 200
    assert resp_b.status_code == 200
    assert resp_a.headers["content-type"] == "application/pdf"
    assert resp_b.headers["content-type"] == "application/pdf"
    assert "Redacted-Q4-MSA-Contract.pdf" in resp_a.headers["content-disposition"]
    assert "Redacted-Q4-MSA-Contract.pdf" in resp_b.headers["content-disposition"]
    assert resp_a.content != resp_b.content

    text_a = "\n".join(
        page.extract_text() or "" for page in PdfReader(io.BytesIO(resp_a.content)).pages
    )
    text_b = "\n".join(
        page.extract_text() or "" for page in PdfReader(io.BytesIO(resp_b.content)).pages
    )

    assert "[PII:" in text_a
    assert "[PII:" in text_b
    # Strict Branch A redacts contact email while Standard Branch B retains non-sensitive contact email
    assert "ap-reconcile@acme-cloud.example" not in text_a
    assert "ap-reconcile@acme-cloud.example" in text_b

    # Neither Branch A nor Branch B leaks raw IBAN, SSN, or credit-card plaintext
    raw_pii_samples = (
        "DE89 3704 0044 0532 0130 00",
        "DE89370400440532013000",
        "123-45-6789",
        "4532-0151-1283-0366",
    )
    for raw_val in raw_pii_samples:
        assert raw_val not in text_a
        assert raw_val not in text_b
        assert raw_val.encode("utf-8") not in resp_a.content
        assert raw_val.encode("utf-8") not in resp_b.content

    # Optional ?source= query param selects a specific source PDF or 404s cleanly
    by_msa = await client.get(
        f"/api/runs/{run_id}/export?format=redacted_pdf&branch=a&source=Q4-MSA-Contract.pdf"
    )
    assert by_msa.status_code == 200
    assert by_msa.content == resp_a.content

    by_probe = await client.get(
        f"/api/runs/{run_id}/export?format=redacted_pdf&branch=a&source=Hostile-Invoice-Probe.pdf"
    )
    assert by_probe.status_code == 200
    assert "Redacted-Hostile-Invoice-Probe.pdf" in by_probe.headers["content-disposition"]
    assert by_probe.content != resp_a.content

    missing_src = await client.get(
        f"/api/runs/{run_id}/export?format=redacted_pdf&branch=a&source=Does-Not-Exist.pdf"
    )
    assert missing_src.status_code == 404


@pytest.mark.asyncio
async def test_spa_fallback_and_api_404_isolation(client: httpx.AsyncClient) -> None:
    root_resp = await client.get("/")
    assert root_resp.status_code == 200
    assert "Forkline SPA" in root_resp.text
    assert "default-src 'self'" in root_resp.headers["content-security-policy"]

    deep_resp = await client.get("/console/runs/123")
    assert deep_resp.status_code == 200
    assert "Forkline SPA" in deep_resp.text

    asset_resp = await client.get("/app.js")
    assert asset_resp.status_code == 200
    assert "console.log('forkline')" in asset_resp.text

    missing_api = await client.get("/api/does-not-exist")
    assert missing_api.status_code == 404
    assert re.search(r"not found", missing_api.text, re.IGNORECASE)


@pytest.mark.asyncio
async def test_redact_pii_mode_off_and_branch_b_redacted_pdf_selection(
    client: httpx.AsyncClient,
) -> None:
    preset = (await client.get("/api/bootstrap")).json()["presets"][0]
    policy_b = dict(preset["branch_b"], redact_pii_mode="off", custom_regex="")
    resp = await client.post(
        "/api/runs",
        json={
            "mode": "ab_diff",
            "box_folder_id": "folder-q4-vendor",
            "policy_a": preset["branch_a"],
            "policy_b": policy_b,
        },
    )
    assert resp.status_code == 202
    run_id = resp.json()["run_id"]
    sse = await client.get(f"/api/runs/{run_id}/events")
    assert sse.status_code == 200
    run = (await client.get(f"/api/runs/{run_id}")).json()
    assert run["status"] == "ready_to_commit"
    assert run["exfil_probe"] is not None
    assert "run-run-" not in run["fork_name"]
    assert run["branch_a"]["totals"]["pii_tokens_scrubbed"] >= 8
    assert run["branch_b"]["totals"]["pii_tokens_scrubbed"] == 0

    # Verify Branch B redacted PDF selection uses `redacted_pdfs_b` when emitted
    run_svc = client.app.state.run_service  # type: ignore[attr-defined]
    db = client.app.state.db  # type: ignore[attr-defined]
    art_dir = client.app.state.settings.artifacts_dir / run_id  # type: ignore[attr-defined]
    (art_dir / "redacted_b").mkdir(parents=True, exist_ok=True)
    b_pdf = b"%PDF-1.4\n%BRANCH_B_REDACTED_MARKER\n%%EOF\n"
    (art_dir / "redacted_b" / "Redacted-BranchB.pdf").write_bytes(b_pdf)
    arts = dict(run["artifacts"] or {})
    arts["redacted_pdfs_b"] = [
        {
            "source_name": "Q4-MSA-Contract.pdf",
            "redacted_name": "Redacted-BranchB.pdf",
            "rel_path": "redacted_b/Redacted-BranchB.pdf",
            "tokens_replaced": 0,
            "sha256": "0" * 64,
        }
    ]
    db.update_run(run_id, artifacts=arts)
    pdf_bytes, media_type, fname = run_svc.build_export_payload(
        run_id, fmt="redacted_pdf", branch="b"
    )
    assert media_type == "application/pdf"
    assert fname == "Redacted-BranchB.pdf"
    assert b"BRANCH_B_REDACTED_MARKER" in pdf_bytes


@pytest.mark.asyncio
async def test_loopback_only_automation_sweep_endpoint(
    client: httpx.AsyncClient,
) -> None:
    # Non-loopback headers must be rejected 403
    denied_fly = await client.post(
        "/api/automations/sweep", headers={"Fly-Client-IP": "203.0.113.42"}
    )
    assert denied_fly.status_code == 403
    denied_xff = await client.post(
        "/api/automations/sweep", headers={"X-Forwarded-For": "198.51.100.7"}
    )
    assert denied_xff.status_code == 403

    # Unchanged inbox returns noop_unchanged without wasting compute
    noop = await client.post("/api/automations/sweep")
    assert noop.status_code == 200
    assert noop.json()["status"] == "noop_unchanged"
    assert noop.json()["changed"] is False

    # Upload a new note -> loopback sweep detects delta and runs darkroom synchronously
    up = await client.post(
        "/api/box/upload",
        data={"folder_id": "folder-q4-vendor"},
        files={"file": ("sweep_addendum.md", b"# Addendum\nNew note.\n", "text/markdown")},
    )
    assert up.status_code == 200
    swept = await client.post("/api/automations/sweep")
    assert swept.status_code == 200
    body = swept.json()
    assert body["status"] == "swept"
    assert body["changed"] is True
    assert body["run_status"] == "ready_to_commit"

    # Active fork_lease returns 409 Conflict
    db = client.app.state.db  # type: ignore[attr-defined]
    assert db.acquire_lease("fork_lease", "busy-sweep-test", ttl_ms=30_000) is True
    try:
        conflict = await client.post("/api/automations/sweep?force=true")
        assert conflict.status_code == 409
    finally:
        db.release_lease("fork_lease", "busy-sweep-test")


@pytest.mark.asyncio
async def test_second_box_pack_and_deepgram_stage_transcript(
    client: httpx.AsyncClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    boot = (await client.get("/api/bootstrap")).json()
    preset = boot["presets"][0]

    # 1. Verify folder-q4-saas-renewal is seeded from canonical fixtures/q4-saas-renewal-pack/
    saas_folder = next(
        f for f in boot["box_folders"] if f["id"] == "folder-q4-saas-renewal"
    )
    fixture_dir = (
        Path(__file__).resolve().parents[2] / "fixtures" / "q4-saas-renewal-pack"
    )
    expected_names = {
        "SaaS-Renewal-Order.pdf",
        "SaaS-Invoices.csv",
        "Renewal-Review-Notes.md",
    }
    assert {f["name"] for f in saas_folder["files"]} == expected_names
    for fmeta in saas_folder["files"]:
        disk_bytes = (fixture_dir / fmeta["name"]).read_bytes()
        assert fmeta["sha256"] == hashlib.sha256(disk_bytes).hexdigest()

    # 2. Run 2nd Box pack (Q4-SaaS-Renewal-Pack) and verify canonical fixture totals
    r_saas = await client.post(
        "/api/runs",
        json={
            "mode": "ab_diff",
            "box_folder_id": "folder-q4-saas-renewal",
            "policy_a": preset["branch_a"],
            "policy_b": preset["branch_b"],
        },
    )
    assert r_saas.status_code == 202
    saas_id = r_saas.json()["run_id"]
    await client.get(f"/api/runs/{saas_id}/events")
    saas_run = (await client.get(f"/api/runs/{saas_id}")).json()
    assert saas_run["status"] == "ready_to_commit"
    assert saas_run["branch_a"]["totals"]["contract_total_usd"] == 84095.0
    assert saas_run["branch_a"]["totals"]["invoiced_total_usd"] == 87363.0
    assert saas_run["branch_a"]["totals"]["variance_usd"] == 3268.0
    assert saas_run["branch_a"]["totals"]["tax_delta_usd"] == 190.0

    # 3. Verify inline fallback still seeds folder-q4-saas-renewal when fixture dir is absent
    import forkline_core.connectors.box as box_mod

    monkeypatch.setattr(box_mod, "_CANONICAL_SAAS_FIXTURES_DIR", tmp_path / "missing_saas")
    fb_cfg = Settings(orchestrator_mode="local_parity", data_dir=tmp_path / "fb_box")
    fb_box = BoxConnector(fb_cfg, GatewayClient(fb_cfg))
    fb_folders = await fb_box.list_folders()
    fb_saas = next(f for f in fb_folders if f["id"] == "folder-q4-saas-renewal")
    assert {f["name"] for f in fb_saas["files"]} == expected_names
    assert all(f["size_bytes"] > 0 for f in fb_saas["files"])

    # 4. Verify Deepgram STT writes transcript into stage_dir so darkroom ingests it
    r_dg = await client.post(
        "/api/runs",
        json={
            "mode": "single",
            "box_folder_id": "folder-q4-vendor",
            "policy_a": preset["branch_a"],
            "use_connectors": {
                "gemini": False,
                "pinecone": False,
                "deepgram": True,
                "github": False,
            },
        },
    )
    assert r_dg.status_code == 202
    dg_id = r_dg.json()["run_id"]
    await client.get(f"/api/runs/{dg_id}/events")
    dg_run = (await client.get(f"/api/runs/{dg_id}")).json()
    assert len(dg_run["deepgram_transcripts"]) >= 1
    assert any(
        m["name"].endswith(".transcript.md") for m in dg_run["input_manifest"]
    )
    assert "Deepgram STT Transcript" in dg_run["branch_a"]["scrubbed_excerpt"]


@pytest.mark.asyncio
async def test_policy_custom_regex_rejects_redos_nested_quantifiers(
    client: httpx.AsyncClient,
) -> None:
    """G3-P2-6 / SEC-P2-3: PolicyConfig.custom_regex rejects nested-quantifier ReDoS and invalid patterns."""
    from pydantic import ValidationError
    from forkline_core.models import PolicyConfig

    # Legitimate patterns succeed
    for safe_pat in (
        "",
        "ACME-[0-9]{6}",
        r"INV-\d{4}-[A-Z0-9]{2,8}",
        r"(?:SKU|PO)-\d{4,10}",
        r"[\+\*]+",
    ):
        cfg = PolicyConfig(custom_regex=safe_pat)
        assert cfg.custom_regex == safe_pat

    # Nested-quantifier ReDoS, overlapping alternation repeat, backreferences, and invalid syntax rejected
    for bad_pat in (
        "(a+)+$",
        "([a-z]+)*",
        "(a*)+",
        "(?:[0-9]+){2,}",
        "(a|aa)+",
        r"(a)\1+",
        "[unclosed",
    ):
        with pytest.raises(ValidationError):
            PolicyConfig(custom_regex=bad_pat)

    # HTTP POST /api/runs rejects ReDoS custom_regex with 422 before acquiring lease
    resp = await client.post(
        "/api/runs",
        json={
            "mode": "single",
            "box_folder_id": "folder-q4-vendor",
            "policy_a": {
                "name": "ReDoS Probe",
                "custom_regex": "(a+)+$",
            },
        },
    )
    assert resp.status_code == 422
