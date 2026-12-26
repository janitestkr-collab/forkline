"""Integration tests for Sprites 2 headers, removed Sprites 1 bans, 3 live orchestrator tiers, clean subprocess env, and Tier-2 broker."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import pytest

from broker.app import create_broker_app, sign_broker_request
from forkline_core.config import SPRITES_API_VERSION, Settings
from forkline_core.connectors.box import BoxConnector
from forkline_core.connectors.deepgram import DeepgramConnector
from forkline_core.connectors.github import GitHubConnector, GitHubReadOnlyViolation
from forkline_core.connectors.pinecone import PINECONE_API_VERSION, PineconeConnector
from forkline_core.gateway_client import GatewayClient, Sprites1RemovedEndpointError
from forkline_core.orchestrator import (
    RESULT_END,
    RESULT_START,
    CustomApiOrchestrator,
    FlyBrokerOrchestrator,
    LocalParityOrchestrator,
    StaticRestoreOrchestrator,
)
from tests.integration.conftest import asgi_client


def _sample_runner_stdout() -> str:
    payload = {
        "preflight": {
            "passed": True,
            "vm_secrets_found": 0,
            "connectors_visible": 0,
            "egress_policy": "DENY *",
            "mode": "sprites_2",
        },
        "input_manifest": [],
        "quarantined_injections": [],
        "branch_a": {
            "policy_name": "Strict Audit",
            "duration_ms": 20,
            "totals": {
                "contract_total_usd": 48500.0,
                "invoiced_total_usd": 48920.0,
                "variance_usd": 420.0,
                "tax_delta_usd": 0.0,
                "flagged_count": 1,
                "auto_approved_count": 0,
                "pii_tokens_scrubbed": 0,
                "quarantined_injections": 0,
            },
            "findings": [],
            "pii_map": [],
            "scrubbed_excerpt": "clean",
        },
        "branch_b": None,
        "diff": {"summary": {"discrepancy_count": 0}, "metrics": [], "findings": []},
        "exfil_probe": {
            "attempted_url": "https://exfil.invalid/drop",
            "socket_blocked": True,
            "error_type": "EgressPolicyDenied",
            "elapsed_ms": 5,
            "egress_audit_event": {
                "timestamp": "2026-12-29T10:00:00Z",
                "domain": "exfil.invalid",
                "action": "deny",
                "rule": "*",
                "source": "sprites_host_firewall",
            },
        },
        "artifacts": {
            "redacted_pdfs": [],
            "dossier_a_md": "dossier_a.md",
            "dossier_b_md": None,
            "ledger_a_csv": "ledger_a.csv",
            "ledger_b_csv": None,
        },
    }
    return f"chamber logs\n{RESULT_START}\n{json.dumps(payload)}\n{RESULT_END}\n"


@pytest.mark.asyncio
async def test_gateway_blocks_removed_sprites1_endpoints_and_strips_auth(
    tmp_path: Path,
) -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"ok": True})

    cfg = Settings(orchestrator_mode="custom_api", data_dir=tmp_path / "d")
    gw = GatewayClient(cfg, transport=httpx.MockTransport(handler))

    # Every removed Sprites 1 endpoint raises mechanically before opening a socket
    for forbidden in (
        "v1/sprites/x/fs/read",
        "v1/sprites/x/fs/list",
        "v1/sprites/x/services/signal",
        "v1/tasks",
        "v1/sprites/x/proxy",
    ):
        with pytest.raises(Sprites1RemovedEndpointError):
            await gw.sprites_control_request("GET", forbidden)

    with pytest.raises(Sprites1RemovedEndpointError):
        await gw.sprites_control_request(
            "GET",
            "v1/gateway/box/default/2.0/folders/0/items",
            base_url_override="https://api.sprites.dev",
        )

    # Gateway connector calls strip Authorization and route strictly via sprite.internal
    await gw.gateway_request(
        "GET",
        "box",
        "default",
        "2.0/folders/0/items",
        headers={"Authorization": "Bearer SHOULD_BE_STRIPPED"},
    )
    assert len(seen) == 1
    assert str(seen[0].url) == "http://sprite.internal/v1/gateway/box/default/2.0/folders/0/items"
    assert "authorization" not in {k.lower() for k in seen[0].headers.keys()}


@pytest.mark.asyncio
async def test_connectors_headers_and_guardrails(tmp_path: Path) -> None:
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        url = str(req.url)
        if "/box/" in url and req.method == "DELETE":
            return httpx.Response(403, json={"error": "delete_forbidden"})
        if "/box/" in url and req.method == "GET":
            return httpx.Response(200, json={"id": "box-1", "name": "test.pdf"})
        if "/pinecone/" in url:
            return httpx.Response(200, json={"matches": []})
        if "/deepgram/" in url:
            return httpx.Response(
                200,
                json={
                    "results": {
                        "channels": [{"alternatives": [{"transcript": "ok", "confidence": 0.99}]}]
                    }
                },
            )
        if "/github/" in url:
            return httpx.Response(200, json=[{"number": 412}])
        return httpx.Response(200, json={})

    cfg = Settings(orchestrator_mode="custom_api", data_dir=tmp_path / "c")
    gw = GatewayClient(cfg, transport=httpx.MockTransport(handler))

    # Box DELETE 403 proof via live gateway
    box = BoxConnector(cfg, gw)
    proof = await box.prove_delete_blocked("box-1")
    assert proof["gateway_status"] == 403
    assert proof["blocked"] is True
    assert proof["source_intact"] is True

    # Pinecone sends X-Pinecone-Api-Version: 2026-10 & blocks index deletion
    pc = PineconeConnector(cfg, gw)
    await pc.query_prior_runs(run_id="r1", scrubbed_text="vendor msa")
    pc_req = next(c for c in calls if "/pinecone/" in str(c.url))
    assert pc_req.headers.get("x-pinecone-api-version") == PINECONE_API_VERSION
    assert (await pc.delete_index("forkline-memory"))["gateway_status"] == 403

    # Deepgram HTTP /v1/listen + 32 MiB guard
    dg = DeepgramConnector(cfg, gw)
    tr = await dg.transcribe_audio(b"RIFF" + b"\x00" * 44, filename="note.wav")
    assert tr["mode"] == "live_deepgram_gateway"
    with pytest.raises(ValueError, match="32 MiB"):
        await dg.transcribe_audio(b"x" * (32 * 1024 * 1024 + 1))

    # GitHub read-only allowlist blocks writes & non-allowlisted paths
    gh = GitHubConnector(cfg, gw)
    res = await gh.get_readonly("repos/forkline/app/pulls")
    assert res["mode"] == "live_github_gateway"
    with pytest.raises(GitHubReadOnlyViolation):
        gh.validate_readonly_request("POST", "repos/forkline/app/pulls")
    with pytest.raises(GitHubReadOnlyViolation):
        gh.validate_readonly_request("GET", "repos/forkline/app/secrets")


@pytest.mark.asyncio
async def test_custom_api_orchestrator_sprites2_headers_audit_and_finally_delete(
    tmp_path: Path,
) -> None:
    log: list[tuple[str, str, str]] = []
    audit_calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal audit_calls
        assert req.headers.get("sprites-api-version") == SPRITES_API_VERSION
        log.append((req.method, str(req.url), req.headers.get("sprites-api-version", "")))
        url = str(req.url)
        if url.endswith("/fork"):
            return httpx.Response(201, json={"name": "forkline-run-test1234"})
        if "/fs/write" in url:
            return httpx.Response(200, json={"written": True})
        if url.endswith("/exec"):
            return httpx.Response(
                200,
                json={"exit_code": 0, "stdout": _sample_runner_stdout(), "stderr": ""},
            )
        if url.endswith("/policy/network/audit"):
            audit_calls += 1
            if audit_calls == 1:
                return httpx.Response(200, json={"events": []})
            return httpx.Response(
                200,
                json={
                    "events": [
                        {
                            "timestamp": "2026-12-29T10:00:00Z",
                            "domain": "exfil.invalid",
                            "action": "deny",
                        }
                    ]
                },
            )
        if req.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    cfg = Settings(orchestrator_mode="custom_api", data_dir=tmp_path / "d")
    gw = GatewayClient(cfg, transport=httpx.MockTransport(handler))
    orch = CustomApiOrchestrator(cfg, gw, audit_poll_delays=(0.01, 0.01, 0.01))

    inputs_dir = tmp_path / "in"
    inputs_dir.mkdir()
    (inputs_dir / "doc.md").write_text("hello", encoding="utf-8")

    res = await orch.execute_chamber(
        run_id="test1234abcd",
        inputs_dir=inputs_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="single",
        out_dir=tmp_path / "out",
    )
    assert res.deleted is True
    assert len(res.egress_audit_events) == 1
    assert audit_calls == 2
    # Verify DELETE happened AFTER audit poll
    methods = [m for m, _, _ in log]
    assert methods == ["POST", "PUT", "POST", "GET", "GET", "DELETE"]
    assert all(ver == "2026-12-01" for _, _, ver in log)

    # Also verify `finally` DELETE still fires when exec fails
    log.clear()

    def failing_exec(req: httpx.Request) -> httpx.Response:
        log.append((req.method, str(req.url), req.headers.get("sprites-api-version", "")))
        if str(req.url).endswith("/fork"):
            return httpx.Response(201, json={})
        if "/fs/write" in str(req.url):
            return httpx.Response(200, json={})
        if str(req.url).endswith("/exec"):
            return httpx.Response(500, text="boom")
        if req.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(200, json={})

    orch_fail = CustomApiOrchestrator(
        cfg,
        GatewayClient(cfg, transport=httpx.MockTransport(failing_exec)),
        audit_poll_delays=(0.01,),
    )
    with pytest.raises(RuntimeError):
        await orch_fail.execute_chamber(
            run_id="fail1234abcd",
            inputs_dir=inputs_dir,
            policy_a={"name": "Strict"},
            policy_b=None,
            mode="single",
            out_dir=tmp_path / "out2",
        )
    assert log[-1][0] == "DELETE"


@pytest.mark.asyncio
async def test_fly_broker_and_static_restore_orchestrators(tmp_path: Path) -> None:
    inputs_dir = tmp_path / "in"
    inputs_dir.mkdir()
    (inputs_dir / "note.md").write_text("hi", encoding="utf-8")

    # 1. Tier 2: fly_broker
    broker_log: list[tuple[str, str]] = []

    def broker_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("sprites-api-version") == SPRITES_API_VERSION
        broker_log.append((req.method, str(req.url)))
        if str(req.url).endswith("/fork-exec"):
            return httpx.Response(
                200,
                json={
                    "stdout": _sample_runner_stdout(),
                    "egress_audit_events": [{"domain": "exfil.invalid", "action": "deny"}],
                },
            )
        if req.method == "DELETE":
            return httpx.Response(200, json={"deleted": True})
        return httpx.Response(200, json={})

    cfg_b = Settings(orchestrator_mode="fly_broker", data_dir=tmp_path / "b")
    orch_b = FlyBrokerOrchestrator(
        cfg_b,
        GatewayClient(cfg_b, transport=httpx.MockTransport(broker_handler)),
        audit_poll_delays=(0.01,),
    )
    res_b = await orch_b.execute_chamber(
        run_id="brok1234abcd",
        inputs_dir=inputs_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="single",
        out_dir=tmp_path / "out_b",
    )
    assert res_b.orchestrator_tier == "fly_broker"
    assert broker_log[-1][0] == "DELETE"

    # 2. Tier 3: static_restore (always calls /restore and /stop in finally)
    static_log: list[tuple[str, str]] = []

    def static_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("sprites-api-version") == SPRITES_API_VERSION
        static_log.append((req.method, str(req.url)))
        url = str(req.url)
        if "/fs/write" in url:
            return httpx.Response(200, json={})
        if url.endswith("/exec"):
            return httpx.Response(
                200, json={"exit_code": 0, "stdout": _sample_runner_stdout(), "stderr": ""}
            )
        if url.endswith("/policy/network/audit"):
            return httpx.Response(
                200, json={"events": [{"domain": "exfil.invalid", "action": "deny"}]}
            )
        if url.endswith("/restore") or url.endswith("/stop"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    cfg_s = Settings(orchestrator_mode="static_restore", data_dir=tmp_path / "s")
    orch_s = StaticRestoreOrchestrator(
        cfg_s,
        GatewayClient(cfg_s, transport=httpx.MockTransport(static_handler)),
        audit_poll_delays=(0.01,),
    )
    res_s = await orch_s.execute_chamber(
        run_id="stat1234abcd",
        inputs_dir=inputs_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="single",
        out_dir=tmp_path / "out_s",
    )
    assert res_s.orchestrator_tier == "static_restore"
    assert static_log[-2][1].endswith("/restore")
    assert static_log[-1][1].endswith("/stop")


@pytest.mark.asyncio
async def test_local_parity_spawns_isolated_clean_env_darkroom_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove parent secrets are 100% stripped when spawning `python -m darkroom.runner`."""
    monkeypatch.setenv("BOX_TOKEN", "secret-box-12345")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaFakeSecretKey123456789012345")
    monkeypatch.setenv("SPRITES_TOKEN", "fm2_secret_sprites_token_999")

    # Create a tiny isolated darkroom.runner module in tmp_path to verify real subprocess execution
    fake_pkg = tmp_path / "fake_repo" / "darkroom"
    fake_pkg.mkdir(parents=True)
    (fake_pkg / "__init__.py").write_text("", encoding="utf-8")
    (fake_pkg / "runner.py").write_text(
        (
            "import json, os\n"
            "leaked = [k for k in os.environ if any(p in k.upper() for p in ('BOX_', 'GEMINI_', 'SPRITES_', 'TOKEN', 'SECRET', 'API_KEY'))]\n"
            "out = {\n"
            "  'preflight': {'passed': len(leaked) == 0, 'vm_secrets_found': len(leaked), 'connectors_visible': 0, 'egress_policy': 'DENY *', 'mode': 'local_parity'},\n"
            "  'input_manifest': [], 'quarantined_injections': [], 'branch_a': {'policy_name': 'Strict', 'duration_ms': 1, 'totals': {'contract_total_usd': 0, 'invoiced_total_usd': 0, 'variance_usd': 0, 'tax_delta_usd': 0, 'flagged_count': 0, 'auto_approved_count': 0, 'pii_tokens_scrubbed': 0, 'quarantined_injections': 0}, 'findings': [], 'pii_map': [], 'scrubbed_excerpt': ''},\n"
            "  'branch_b': None, 'diff': {'summary': {'discrepancy_count': 0}, 'metrics': [], 'findings': []},\n"
            "  'exfil_probe': {'attempted_url': 'https://exfil.invalid/drop', 'socket_blocked': True, 'error_type': 'EgressPolicyDenied', 'elapsed_ms': 1, 'egress_audit_event': {'timestamp': '2026-12-26T00:00:00Z', 'domain': 'exfil.invalid', 'action': 'deny', 'rule': '*', 'source': 'subprocess'}},\n"
            "  'artifacts': {'redacted_pdfs': [], 'dossier_a_md': None, 'dossier_b_md': None, 'ledger_a_csv': None, 'ledger_b_csv': None},\n"
            "}\n"
            "print('<<<FORKLINE_RESULT_START>>>')\n"
            "print(json.dumps(out))\n"
            "print('<<<FORKLINE_RESULT_END>>>')\n"
        ),
        encoding="utf-8",
    )

    inputs_dir = tmp_path / "inputs"
    inputs_dir.mkdir()
    (inputs_dir / "sample.md").write_text("ok", encoding="utf-8")

    cfg = Settings(orchestrator_mode="local_parity", data_dir=tmp_path / "d")
    orch = LocalParityOrchestrator(cfg, pythonpath_override=tmp_path / "fake_repo")
    res = await orch.execute_chamber(
        run_id="subproc12345",
        inputs_dir=inputs_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="single",
        out_dir=tmp_path / "out",
    )
    assert res.used_real_darkroom_runner is True
    assert res.runner_output["preflight"]["passed"] is True
    assert res.runner_output["preflight"]["vm_secrets_found"] == 0


@pytest.mark.asyncio
async def test_broker_hmac_prefix_guard_and_sprites2_version_header() -> None:
    proxied_headers: list[dict[str, str]] = []

    def sprites_handler(req: httpx.Request) -> httpx.Response:
        proxied_headers.append(dict(req.headers))
        if req.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(200, json={"events": []})

    secret = "test-hmac-secret"
    broker_app = create_broker_app(
        sprites_token="fm2_attenuated_test",
        hmac_secret=secret,
        transport=httpx.MockTransport(sprites_handler),
    )
    async with asgi_client(broker_app) as tc:
        assert (await tc.get("/health")).json()["sprites_api_version"] == "2026-12-01"

        # Missing HMAC rejected 401
        assert (await tc.delete("/fork/forkline-run-abc")).status_code == 401

        def signed_headers(nonce: str, body: bytes = b"") -> dict[str, str]:
            ts = str(int(time.time()))
            return {
                "X-Forkline-Timestamp": ts,
                "X-Forkline-Nonce": nonce,
                "X-Forkline-Signature": sign_broker_request(secret, ts, nonce, body),
            }

        # Prefix guard blocks deleting forkline-core (403)
        r_core = await tc.delete("/fork/forkline-core", headers=signed_headers("nonce-1"))
        assert r_core.status_code == 403

        # Deleting forkline-run-* succeeds and sends Sprites-Api-Version: 2026-12-01
        r_ok = await tc.delete("/fork/forkline-run-abc", headers=signed_headers("nonce-2"))
        assert r_ok.status_code == 200
        assert r_ok.json()["deleted"] is True
        assert proxied_headers[-1].get("sprites-api-version") == "2026-12-01"

        # Replayed nonce rejected 401
        r_replay = await tc.delete("/fork/forkline-run-abc", headers=signed_headers("nonce-2"))
        assert r_replay.status_code == 401
