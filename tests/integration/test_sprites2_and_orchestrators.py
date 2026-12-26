"""Integration tests for Sprites 2 headers, removed Sprites 1 bans, 3 live orchestrator tiers, clean subprocess env, and Tier-2 broker."""

from __future__ import annotations

import base64
import io
import json
import re
import subprocess
import tarfile
import time
import tomllib
from pathlib import Path

import httpx
import pytest

from pydantic import ValidationError

from broker.app import (
    MAX_INPUTS_B64_BYTES,
    ForkExecRequest,
    create_broker_app,
    sign_broker_request,
)
from forkline_core.checkpoints import CheckpointManager
from forkline_core.config import SPRITES_API_VERSION, Settings
from forkline_core.connectors.box import BoxConnector
from forkline_core.connectors.deepgram import DeepgramConnector
from forkline_core.connectors.github import GitHubConnector, GitHubReadOnlyViolation
from forkline_core.connectors.pinecone import PINECONE_API_VERSION, PineconeConnector
from forkline_core.db import ForklineDB
from forkline_core.gateway_client import GatewayClient, Sprites1RemovedEndpointError
from forkline_core.security_audit import SecurityAuditor
from forkline_core.orchestrator import (
    ARTIFACTS_B64_END,
    ARTIFACTS_B64_START,
    RESULT_END,
    RESULT_START,
    CustomApiOrchestrator,
    FlyBrokerOrchestrator,
    LocalParityOrchestrator,
    StaticRestoreOrchestrator,
    extract_framed_artifacts_b64,
)
from tests.integration.conftest import asgi_client


def _build_framed_artifacts_block(files: dict[str, bytes]) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel_name, data in files.items():
            info = tarfile.TarInfo(name=rel_name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"{ARTIFACTS_B64_START}\n{encoded}\n{ARTIFACTS_B64_END}\n"


def _sample_runner_stdout(*, with_artifacts: bool = False) -> str:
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
    base = f"chamber logs\n{RESULT_START}\n{json.dumps(payload)}\n{RESULT_END}\n"
    if with_artifacts:
        base += _build_framed_artifacts_block(
            {
                "artifacts/Forkline-Dossier-A.md": b"# Pulled Dossier A\n",
                "artifacts/Reconciliation-Ledger-A.csv": b"finding_id,status\nf1,blocked\n",
                "redacted/Redacted-Q4-MSA-Contract.pdf": b"%PDF-1.4\n%REDACTED\n%%EOF\n",
            }
        )
    return base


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
    exec_cmds: list[str] = []
    audit_calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal audit_calls
        assert req.headers.get("sprites-api-version") == SPRITES_API_VERSION
        url = str(req.url)
        if url.endswith("/v1/gateway/list"):
            return httpx.Response(
                200,
                json={"connections": [{"provider": "custom_api", "id": "sprites-control"}]},
            )
        log.append((req.method, url, req.headers.get("sprites-api-version", "")))
        if url.endswith("/fork"):
            return httpx.Response(201, json={"name": "forkline-run-test1234"})
        if "/fs/write" in url:
            return httpx.Response(200, json={"written": True})
        if url.endswith("/exec"):
            body = json.loads(req.content.decode("utf-8"))
            exec_cmds.append(" ".join(body.get("cmd", [])))
            return httpx.Response(
                200,
                json={
                    "exit_code": 0,
                    "stdout": _sample_runner_stdout(with_artifacts=True),
                    "stderr": "",
                },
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
    out_dir = tmp_path / "out"

    res = await orch.execute_chamber(
        run_id="run-test1234abcd",
        inputs_dir=inputs_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="single",
        out_dir=out_dir,
    )
    assert res.deleted is True
    assert res.fork_name == "forkline-run-test1234"
    assert len(res.egress_audit_events) == 1
    assert audit_calls == 2
    # Verify venv python3, PYTHONPATH, cd /home/sprite/app, and --emit-artifacts-b64
    assert len(exec_cmds) == 1
    assert "cd /home/sprite/app && PYTHONPATH=/home/sprite/app /home/sprite/venv/bin/python3 -m darkroom.runner" in exec_cmds[0]
    assert "--emit-artifacts-b64" in exec_cmds[0]
    # Verify artifacts were unpacked into out_dir BEFORE fork deletion
    assert (out_dir / "artifacts" / "Forkline-Dossier-A.md").read_bytes() == b"# Pulled Dossier A\n"
    assert (out_dir / "redacted" / "Redacted-Q4-MSA-Contract.pdf").read_bytes().startswith(b"%PDF-1.4")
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


@pytest.mark.asyncio
async def test_extract_framed_artifacts_b64_rejects_traversal_and_symlinks(
    tmp_path: Path,
) -> None:
    def make_tar_stdout(builder) -> str:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            builder(tf)
        enc = base64.b64encode(buf.getvalue()).decode("ascii")
        return f"{ARTIFACTS_B64_START}\n{enc}\n{ARTIFACTS_B64_END}\n"

    # 1. Path traversal `../escape.txt` rejected
    def add_traversal(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo(name="../escape.txt")
        data = b"pwned"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    with pytest.raises(ValueError, match="traversal|Unsafe"):
        extract_framed_artifacts_b64(make_tar_stdout(add_traversal), tmp_path / "out1")
    assert not (tmp_path / "escape.txt").exists()

    # 2. Absolute path `/etc/passwd` rejected
    def add_abs(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo(name="/etc/passwd")
        data = b"root:x"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    with pytest.raises(ValueError, match="Absolute"):
        extract_framed_artifacts_b64(make_tar_stdout(add_abs), tmp_path / "out2")

    # 3. Symlink member rejected
    def add_symlink(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo(name="artifacts/link.md")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)

    with pytest.raises(ValueError, match="Symlink"):
        extract_framed_artifacts_b64(make_tar_stdout(add_symlink), tmp_path / "out3")


@pytest.mark.asyncio
async def test_static_restore_tar_stdin_fallback_and_artifact_unpack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import forkline_core.orchestrator as orch_mod

    monkeypatch.setattr(orch_mod, "FS_WRITE_MAX_BYTES", 16)  # Force >16 MiB stdin fallback path
    exec_payloads: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/v1/gateway/list"):
            return httpx.Response(200, json={"connections": []})
        if url.endswith("/exec"):
            body = json.loads(req.content.decode("utf-8"))
            exec_payloads.append(body)
            if "base64 -d" in " ".join(body.get("cmd", [])):
                return httpx.Response(200, json={"exit_code": 0, "stdout": "", "stderr": ""})
            return httpx.Response(
                200,
                json={
                    "exit_code": 0,
                    "stdout": _sample_runner_stdout(with_artifacts=True),
                    "stderr": "",
                },
            )
        if url.endswith("/policy/network/audit"):
            return httpx.Response(200, json={"events": [{"domain": "exfil.invalid", "action": "deny"}]})
        if url.endswith("/restore") or url.endswith("/stop"):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    cfg = Settings(orchestrator_mode="static_restore", data_dir=tmp_path / "st")
    gw = GatewayClient(cfg, transport=httpx.MockTransport(handler))
    orch = StaticRestoreOrchestrator(cfg, gw, audit_poll_delays=(0.01,))

    inputs_dir = tmp_path / "in"
    inputs_dir.mkdir()
    (inputs_dir / "large.md").write_text("x" * 200, encoding="utf-8")
    out_dir = tmp_path / "out_st"

    assert await orch.active_sprites_count() == 1
    res = await orch.execute_chamber(
        run_id="run-stat9999",
        inputs_dir=inputs_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="single",
        out_dir=out_dir,
    )
    assert res.restored_clean is True
    assert await orch.active_sprites_count() == 1
    assert len(exec_payloads) == 2  # 1 tar-stdin push + 1 darkroom.runner exec
    assert "stdin" in exec_payloads[0]
    assert "--emit-artifacts-b64" in " ".join(exec_payloads[1]["cmd"])
    assert (out_dir / "artifacts" / "Forkline-Dossier-A.md").is_file()


@pytest.mark.asyncio
async def test_live_box_subfolder_walk_409_version_update_and_connector_discovery(
    tmp_path: Path,
) -> None:
    box_calls: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/v1/gateway/list"):
            return httpx.Response(
                200,
                json={"connections": [{"provider": "box", "id": "box-oauth-77"}]},
            )
        assert "/box/box-oauth-77/" in url
        box_calls.append((req.method, url))
        if url.endswith("2.0/folders/0/items") or "2.0/folders/0/items?" in url:
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {"type": "folder", "id": "900", "name": "Forkline-Judge-Sandbox"}
                    ]
                },
            )
        if "2.0/folders/900/items" in url:
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {"type": "folder", "id": "1001", "name": "Q4-Vendor-Pack"},
                        {"type": "folder", "id": "1002", "name": "Outputs"},
                    ]
                },
            )
        if "2.0/folders/1001/items" in url:
            return httpx.Response(
                200,
                json={
                    "entries": [
                        {
                            "type": "file",
                            "id": "5001",
                            "name": "Q4-MSA-Contract.pdf",
                            "size": 1200,
                            "sha1": "abc123",
                        }
                    ]
                },
            )
        if "2.0/folders/1002/items" in url:
            return httpx.Response(200, json={"entries": []})
        if url.endswith("upload/2.0/files/content"):
            # Simulate Box 409 item_name_in_use conflict
            assert '"id": "1002"' in req.content.decode("utf-8", errors="ignore")
            return httpx.Response(
                409,
                json={
                    "code": "item_name_in_use",
                    "context_info": {"conflicts": {"id": "5555", "name": "Forkline-Dossier-A.md"}},
                },
            )
        if url.endswith("upload/2.0/files/5555/content"):
            return httpx.Response(
                201,
                json={
                    "entries": [
                        {
                            "id": "5555",
                            "name": "Forkline-Dossier-A.md",
                            "file_version": {"id": "ver-2"},
                        }
                    ]
                },
            )
        return httpx.Response(404)

    cfg = Settings(orchestrator_mode="custom_api", data_dir=tmp_path / "live_box")
    gw = GatewayClient(cfg, transport=httpx.MockTransport(handler))
    box = BoxConnector(cfg, gw)

    folders = await box.list_folders()
    assert len(folders) == 2
    assert folders[0]["id"] == "1001"
    assert folders[0]["path"] == "/Forkline-Judge-Sandbox/Q4-Vendor-Pack"
    assert folders[0]["files"][0]["id"] == "5001"
    assert folders[1]["id"] == "1002"
    assert folders[1]["path"] == "/Forkline-Judge-Sandbox/Outputs"

    # Numeric folder resolution + HTTP 409 -> version upload to /upload/2.0/files/5555/content
    assert await box.resolve_live_folder_id("folder-outputs", purpose="outputs") == "1002"
    up = await box.upload_file("folder-outputs", "Forkline-Dossier-A.md", b"# Dossier v2\n")
    assert up["box_file_id"] == "5555"
    assert up["version_id"] == "ver-2"
    assert up["storage_mode"] == "live_box_gateway"
    assert any(u.endswith("upload/2.0/files/5555/content") for _, u in box_calls)


@pytest.mark.asyncio
async def test_pinecone_2026_10_integrated_records_upsert_and_search(
    tmp_path: Path,
) -> None:
    seen_reqs: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if str(req.url).endswith("/v1/gateway/list"):
            return httpx.Response(
                200,
                json={"connections": [{"provider": "pinecone", "id": "pc-prod-1"}]},
            )
        seen_reqs.append(req)
        if str(req.url).endswith("/records/namespaces/default/upsert"):
            return httpx.Response(201, json={})
        if str(req.url).endswith("/records/namespaces/default/search"):
            return httpx.Response(
                200,
                json={
                    "result": {
                        "hits": [
                            {
                                "_id": "run-prev",
                                "_score": 0.92,
                                "fields": {"run_id": "prev", "mode": "ab_diff"},
                            }
                        ]
                    }
                },
            )
        return httpx.Response(404)

    cfg = Settings(orchestrator_mode="custom_api", data_dir=tmp_path / "pc")
    gw = GatewayClient(cfg, transport=httpx.MockTransport(handler))
    pc = PineconeConnector(cfg, gw)

    up = await pc.upsert_run_memory(
        run_id="r2", scrubbed_text="MSA-2026-Q4 variance", metadata={"mode": "ab_diff"}
    )
    assert up == {"upserted": 1, "source": "live_pinecone_gateway"}

    hits = await pc.query_prior_runs(run_id="r2", scrubbed_text="MSA-2026-Q4 variance")
    assert len(hits) == 1
    assert hits[0]["id"] == "run-prev"
    assert hits[0]["score"] == 0.92
    assert len(seen_reqs) == 2
    assert all(
        r.headers.get("x-pinecone-api-version") == PINECONE_API_VERSION
        and "/pinecone/pc-prod-1/" in str(r.url)
        for r in seen_reqs
    )
    assert seen_reqs[0].headers.get("content-type") == "application/x-ndjson"


@pytest.mark.asyncio
async def test_broker_fail_closed_503_signed_client_finally_delete_and_checkpoint_restore(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Fail-closed 503 when BROKER_HMAC_SECRET is unset
    monkeypatch.delenv("BROKER_HMAC_SECRET", raising=False)
    unconfigured_broker = create_broker_app(sprites_token="fm2_test", hmac_secret="")
    async with asgi_client(unconfigured_broker) as tc_closed:
        resp_closed = await tc_closed.delete("/fork/forkline-run-abc")
        assert resp_closed.status_code == 503

    # 2. Signed FlyBrokerOrchestrator -> real broker_app end-to-end + finally DELETE on exec error + checkpoint-restore
    sprites_calls: list[tuple[str, str]] = []
    fail_exec = False

    def sprites_backend(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("sprites-api-version") == SPRITES_API_VERSION
        url = str(req.url)
        sprites_calls.append((req.method, url))
        if url.endswith("/fork"):
            return httpx.Response(201, json={"name": "forkline-run-e2e12345"})
        if "/fs/write" in url:
            return httpx.Response(200, json={"written": True})
        if url.endswith("/exec"):
            if fail_exec:
                return httpx.Response(500, text="exec boom")
            body = json.loads(req.content.decode("utf-8"))
            cmd_str = " ".join(body.get("cmd", []))
            assert "PYTHONPATH=/home/sprite/app /home/sprite/venv/bin/python3 -m darkroom.runner" in cmd_str
            assert "--emit-artifacts-b64" in cmd_str
            return httpx.Response(
                200,
                json={
                    "exit_code": 0,
                    "stdout": _sample_runner_stdout(with_artifacts=True),
                    "stderr": "",
                },
            )
        if url.endswith("/policy/network/audit"):
            return httpx.Response(
                200, json={"events": [{"domain": "exfil.invalid", "action": "deny"}]}
            )
        if "/checkpoints/" in url and url.endswith("/restore"):
            return httpx.Response(202, json={"restoring": True})
        if req.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(404)

    secret = "prod-hmac-secret-xyz"
    broker_app = create_broker_app(
        sprites_token="fm2_attenuated",
        hmac_secret=secret,
        allowed_core_sprite="forkline-core",
        transport=httpx.MockTransport(sprites_backend),
    )

    # Wire FlyBrokerOrchestrator directly to broker_app via ASGITransport!
    cfg = Settings(
        orchestrator_mode="fly_broker",
        broker_base_url="http://broker.internal",
        data_dir=tmp_path / "brk_e2e",
    )
    gw = GatewayClient(cfg, transport=httpx.ASGITransport(app=broker_app))
    orch = FlyBrokerOrchestrator(cfg, gw, hmac_secret=secret, audit_poll_delays=(0.01,))

    inputs_dir = tmp_path / "in"
    inputs_dir.mkdir()
    (inputs_dir / "doc.md").write_text("hi", encoding="utf-8")
    out_dir = tmp_path / "out_brk"

    res = await orch.execute_chamber(
        run_id="run-e2e12345abcd",
        inputs_dir=inputs_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="ab_diff",
        out_dir=out_dir,
    )
    assert res.fork_name == "forkline-run-e2e12345"
    assert (out_dir / "artifacts" / "Forkline-Dossier-A.md").is_file()
    assert any(m == "DELETE" and "forkline-run-e2e12345" in u for m, u in sprites_calls)

    # Shell injection attempt in `mode` rejected 422 by Literal schema
    async with asgi_client(broker_app) as tc_brk:
        bad_body = json.dumps(
            {
                "fork_name": "forkline-run-inj1",
                "mode": "ab_diff; id",
                "inputs_tar_gz_b64": base64.b64encode(b"x").decode("ascii"),
            }
        ).encode("utf-8")
        ts = str(int(time.time()))
        r_inj = await tc_brk.post(
            "/fork-exec",
            content=bad_body,
            headers={
                "Content-Type": "application/json",
                "X-Forkline-Timestamp": ts,
                "X-Forkline-Nonce": "inj-nonce-1",
                "X-Forkline-Signature": sign_broker_request(secret, ts, "inj-nonce-1", bad_body),
            },
        )
        assert r_inj.status_code == 422

    # When exec fails (502), broker's try/finally STILL deletes the fork
    sprites_calls.clear()
    fail_exec = True
    with pytest.raises(RuntimeError, match="502"):
        await orch.execute_chamber(
            run_id="run-leaktest1",
            inputs_dir=inputs_dir,
            policy_a={"name": "Strict"},
            policy_b=None,
            mode="single",
            out_dir=tmp_path / "out_fail",
        )
    assert any(m == "DELETE" and "forkline-run-leaktest" in u for m, u in sprites_calls)

    # CheckpointManager.rewind in fly_broker mode routes signed POST /checkpoint-restore
    monkeypatch.setenv("BROKER_HMAC_SECRET", secret)
    db = ForklineDB(cfg.db_path)
    cp_mgr = CheckpointManager(cfg, db, gw)
    cp_mgr.ensure_seed_checkpoints(baseline_run_id="run-baseline-q4", prev_run_id="run-baseline-v13")
    rewind_res = await cp_mgr.rewind("v13", confirm=True)
    assert rewind_res["rewinding_to"] == "v13"
    assert any(u.endswith("/sprites/forkline-core/checkpoints/v13/restore") for _, u in sprites_calls)


@pytest.mark.asyncio
async def test_fly_broker_audit_retries_use_unique_nonces_per_request(
    tmp_path: Path,
) -> None:
    """Prove FlyBrokerOrchestrator fallback audit retries mint fresh X-Forkline-Nonce per attempt."""
    sprites_audit_calls = 0

    def sprites_backend(req: httpx.Request) -> httpx.Response:
        nonlocal sprites_audit_calls
        assert req.headers.get("sprites-api-version") == SPRITES_API_VERSION
        url = str(req.url)
        if url.endswith("/fork"):
            return httpx.Response(201, json={"name": "forkline-run-nonce123"})
        if "/fs/write" in url:
            return httpx.Response(200, json={"written": True})
        if url.endswith("/exec"):
            return httpx.Response(
                200,
                json={
                    "exit_code": 0,
                    "stdout": _sample_runner_stdout(with_artifacts=False),
                    "stderr": "",
                },
            )
        if url.endswith("/policy/network/audit"):
            sprites_audit_calls += 1
            # First 3 polls empty (2 inside broker /fork-exec + 1st fallback retry); 4th returns event
            if sprites_audit_calls < 4:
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

    secret = "broker-retry-nonce-secret"
    broker_app = create_broker_app(
        sprites_token="fm2_attenuated",
        hmac_secret=secret,
        transport=httpx.MockTransport(sprites_backend),
    )

    recorded: list[dict[str, object]] = []
    inner_transport = httpx.ASGITransport(app=broker_app)

    class _RecordingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            response = await inner_transport.handle_async_request(request)
            recorded.append(
                {
                    "method": request.method,
                    "url": str(request.url),
                    "nonce": request.headers.get("x-forkline-nonce", ""),
                    "signature": request.headers.get("x-forkline-signature", ""),
                    "api_version": request.headers.get("sprites-api-version", ""),
                    "status_code": response.status_code,
                }
            )
            return response

        async def aclose(self) -> None:
            await inner_transport.aclose()

    cfg = Settings(
        orchestrator_mode="fly_broker",
        broker_base_url="http://broker.internal",
        data_dir=tmp_path / "brk_nonce",
    )
    gw = GatewayClient(cfg, transport=_RecordingTransport())
    orch = FlyBrokerOrchestrator(
        cfg,
        gw,
        hmac_secret=secret,
        audit_poll_delays=(0.01, 0.01, 0.01),
    )

    inputs_dir = tmp_path / "in"
    inputs_dir.mkdir()
    (inputs_dir / "doc.md").write_text("hi", encoding="utf-8")

    res = await orch.execute_chamber(
        run_id="run-nonce123abcd",
        inputs_dir=inputs_dir,
        policy_a={"name": "Strict"},
        policy_b=None,
        mode="single",
        out_dir=tmp_path / "out_nonce",
    )

    audit_reqs = [r for r in recorded if "/audit/" in str(r["url"])]
    assert len(audit_reqs) == 2
    assert all(r["status_code"] == 200 for r in audit_reqs)
    assert all(r["api_version"] == SPRITES_API_VERSION for r in recorded)

    audit_nonces = [str(r["nonce"]) for r in audit_reqs]
    assert all(audit_nonces)
    assert len(audit_nonces) == len(set(audit_nonces))

    all_nonces = [str(r["nonce"]) for r in recorded if r["nonce"]]
    assert len(all_nonces) == len(set(all_nonces))
    assert len(res.egress_audit_events) == 1
    assert res.egress_audit_events[0]["domain"] == "exfil.invalid"
    assert res.egress_audit_events[0]["action"] == "deny"


def test_ops_scripts_lf_msys_and_darkroom_cp_propagation() -> None:
    """Verify LF shell endings, .gitattributes, Git Bash fallback + MSYS_NO_PATHCONV, and DARKROOM_CP_ID propagation."""
    repo_root = Path(__file__).resolve().parents[2]
    gitattributes = (repo_root / ".gitattributes").read_text(encoding="utf-8")
    assert "*.sh text eol=lf" in gitattributes

    forbidden_sprites1 = (
        "fs/read",
        "fs/list",
        "services/signal",
        "/v1/tasks",
        "/proxy",
        "api.sprites.dev/v1/gateway",
    )

    darkroom_path = repo_root / "ops" / "sprites" / "bootstrap-darkroom.sh"
    core_path = repo_root / "ops" / "sprites" / "bootstrap-core.sh"
    deploy_path = repo_root / "ops" / "sprites" / "deploy-forkline.ps1"

    for sh_path in (darkroom_path, core_path):
        raw = sh_path.read_bytes()
        assert b"\r" not in raw, f"{sh_path.name} must use strict LF line endings"
        text = raw.decode("utf-8")
        assert "2026-12-01" in text
        assert "--idle-timeout 30s" in text
        assert "MSYS_NO_PATHCONV=1" in text
        assert not re.search(r"[A-Za-z]:\\Users\\", text)
        for bad in forbidden_sprites1:
            assert bad not in text, f"Forbidden Sprites 1 endpoint '{bad}' in {sh_path.name}"

    darkroom_text = darkroom_path.read_text(encoding="utf-8")
    assert 'echo "DARKROOM_CP_ID=${DARKROOM_CP_ID}"' in darkroom_text

    core_text = core_path.read_text(encoding="utf-8")
    assert 'FORKLINE_DARKROOM_CHECKPOINT="${DARKROOM_CP_ID:-v1}"' in core_text
    assert 'SPEND_LIMIT_USD="${FORKLINE_SPEND_LIMIT_USD:-0.80}"' in core_text

    deploy_text = deploy_path.read_text(encoding="utf-8")
    assert r"C:\Program Files\Git\bin\bash.exe" in deploy_text
    assert '$env:MSYS_NO_PATHCONV = "1"' in deploy_text
    assert "^DARKROOM_CP_ID=" in deploy_text
    assert "$env:FORKLINE_DARKROOM_CHECKPOINT = $DarkroomCpId" in deploy_text
    assert "2026-12-01" in deploy_text
    assert 'SpendLimitUsd = "0.80"' in deploy_text
    assert not re.search(r"[A-Za-z]:\\Users\\", deploy_text)


def test_verify_live_sprite_dynamic_checkpoint_selection() -> None:
    """Verify verify-live-sprite.mjs dynamically selects non-active checkpoint IDs for live v1+ and parity runs."""
    repo_root = Path(__file__).resolve().parents[2]
    verifier_url = (repo_root / "ops" / "sprites" / "verify-live-sprite.mjs").as_uri()
    js_probe = f"""
import {{ selectRewindTarget }} from {json.dumps(verifier_url)};
const results = {{
  parity_prefers_v13: selectRewindTarget(
    [
      {{ id: "v14", active: true, fork_name: "forkline-run-baseq4" }},
      {{ id: "v13", active: false, fork_name: "forkline-run-basev13" }},
      {{ id: "v12", active: false, fork_name: "forkline-run-seed12" }},
    ],
    {{ activeCheckpointId: "v14", runtimeEnvironment: "local_parity" }}
  ),
  live_v1_v3_no_v13: selectRewindTarget(
    [
      {{ id: "v3", active: true }},
      {{ id: "v2", active: false }},
      {{ id: "v1", active: false }},
    ],
    {{ activeCheckpointId: "v3", runtimeEnvironment: "custom_api" }}
  ),
  live_v1_v2_only: selectRewindTarget(
    [
      {{ id: "v2", active: true }},
      {{ id: "v1", active: false }},
    ],
    {{ activeCheckpointId: "v2", runtimeEnvironment: "custom_api" }}
  ),
  live_prefers_real_over_synthetic_seed: selectRewindTarget(
    [
      {{ id: "v3", active: true, fork_name: "forkline-run-commit01" }},
      {{ id: "v2", active: false, fork_name: "forkline-run-probe01" }},
      {{ id: "v14", active: false, fork_name: "forkline-run-baseq4" }},
      {{ id: "v13", active: false, fork_name: "forkline-run-basev13" }},
      {{ id: "v12", active: false, fork_name: "forkline-run-seed12" }},
    ],
    {{ activeCheckpointId: "v3", runtimeEnvironment: "custom_api" }}
  ),
  live_real_v13_preferred: selectRewindTarget(
    [
      {{ id: "v14", active: true, fork_name: "forkline-run-live14" }},
      {{ id: "v13", active: false, fork_name: "forkline-run-live13" }},
      {{ id: "v12", active: false, fork_name: "forkline-run-live12" }},
    ],
    {{ activeCheckpointId: "v14", runtimeEnvironment: "custom_api" }}
  ),
  single_cp_fallback: selectRewindTarget(
    [{{ id: "v1", active: true }}],
    {{ activeCheckpointId: "v1", runtimeEnvironment: "custom_api" }}
  ),
}};
process.stdout.write(JSON.stringify(results));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", js_probe],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    results = json.loads(proc.stdout)
    assert results == {
        "parity_prefers_v13": "v13",
        "live_v1_v3_no_v13": "v2",
        "live_v1_v2_only": "v1",
        "live_prefers_real_over_synthetic_seed": "v2",
        "live_real_v13_preferred": "v13",
        "single_cp_fallback": "v1",
    }


@pytest.mark.asyncio
async def test_broker_build_context_and_security_audit_fly_broker_degradation(
    tmp_path: Path,
) -> None:
    """Verify broker/fly.toml context & non-colliding app name plus SecurityAuditor Tier-2 fly_broker fallback."""
    repo_root = Path(__file__).resolve().parents[2]
    fly_toml_text = (repo_root / "broker" / "fly.toml").read_text(encoding="utf-8")
    fly_cfg = tomllib.loads(fly_toml_text)
    assert "app" not in fly_cfg, "broker/fly.toml must not hardcode a global app name"
    assert fly_cfg["build"]["dockerfile"] == "Dockerfile"
    assert "fly deploy ./broker" in fly_toml_text

    dockerfile_text = (repo_root / "broker" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY app.py /app/broker/app.py" in dockerfile_text
    assert "fly deploy ./broker" in dockerfile_text

    # 1. Tier-2 fly_broker with unset custom_api (box only) degrades gracefully without probing /policy/network
    policy_hits: list[str] = []

    def broker_only_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/v1/gateway/list"):
            return httpx.Response(
                200,
                json={"connections": [{"provider": "box", "id": "box-live-1"}]},
            )
        if "/policy/network" in url:
            policy_hits.append(url)
            return httpx.Response(404, json={"error": "custom_api_unset"})
        if "/box/" in url and req.method == "DELETE":
            return httpx.Response(403, json={"error": "delete_forbidden"})
        if "/box/" in url and req.method == "GET":
            return httpx.Response(200, json={"entries": [], "id": "box-1"})
        return httpx.Response(200, json={})

    cfg_broker = Settings(orchestrator_mode="fly_broker", data_dir=tmp_path / "sec_broker")
    db_broker = ForklineDB(cfg_broker.db_path)
    gw_broker = GatewayClient(cfg_broker, transport=httpx.MockTransport(broker_only_handler))
    auditor_broker = SecurityAuditor(
        cfg_broker, db_broker, gw_broker, BoxConnector(cfg_broker, gw_broker)
    )
    proof_broker = await auditor_broker.build_proof()
    assert policy_hits == []
    assert proof_broker["host_egress_policy"] == {"domain": "*", "action": "deny"}
    assert proof_broker["host_egress_policy_source"] == "fly_broker_enforced_egress"
    assert "broker" in proof_broker.get("host_egress_policy_note", "").lower()
    assert proof_broker["box_delete_guard"]["blocked"] is True

    # 2. Tier-2 fly_broker where sprites-control is listed but unreachable still degrades gracefully
    def broker_degraded_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/v1/gateway/list"):
            return httpx.Response(
                200,
                json={
                    "connections": [
                        {"provider": "box", "id": "box-live-1"},
                        {"provider": "custom_api", "id": "sprites-control"},
                    ]
                },
            )
        if "/policy/network" in url:
            return httpx.Response(503, json={"error": "hairpin_blocked"})
        if "/box/" in url and req.method == "DELETE":
            return httpx.Response(403, json={"error": "delete_forbidden"})
        if "/box/" in url and req.method == "GET":
            return httpx.Response(200, json={"entries": [], "id": "box-1"})
        return httpx.Response(200, json={})

    cfg_broker2 = Settings(orchestrator_mode="fly_broker", data_dir=tmp_path / "sec_broker2")
    gw_broker2 = GatewayClient(cfg_broker2, transport=httpx.MockTransport(broker_degraded_handler))
    auditor_broker2 = SecurityAuditor(
        cfg_broker2,
        ForklineDB(cfg_broker2.db_path),
        gw_broker2,
        BoxConnector(cfg_broker2, gw_broker2),
    )
    proof_broker2 = await auditor_broker2.build_proof()
    assert proof_broker2["host_egress_policy"] == {"domain": "*", "action": "deny"}
    assert proof_broker2["host_egress_policy_source"] == "fly_broker_enforced_egress"

    # 3. Tier-1 custom_api when /policy/network fails still honestly reports unverified
    cfg_t1 = Settings(orchestrator_mode="custom_api", data_dir=tmp_path / "sec_t1")
    gw_t1 = GatewayClient(cfg_t1, transport=httpx.MockTransport(broker_degraded_handler))
    auditor_t1 = SecurityAuditor(
        cfg_t1, ForklineDB(cfg_t1.db_path), gw_t1, BoxConnector(cfg_t1, gw_t1)
    )
    proof_t1 = await auditor_t1.build_proof()
    assert proof_t1["host_egress_policy"] == {"domain": "*", "action": "unverified"}
    assert proof_t1["host_egress_policy_source"] == "live_sprites2_unverified"


@pytest.mark.asyncio
async def test_broker_fork_name_regex_and_b64_payload_guards() -> None:
    """Verify strict fork_name regex, 24 MiB base64 upper bound, and HTTP 400 on malformed base64."""
    assert MAX_INPUTS_B64_BYTES == 24 * 1024 * 1024

    # Oversized (> 24 MiB) base64 payload rejected by ForkExecRequest bound
    with pytest.raises(ValidationError):
        ForkExecRequest(
            fork_name="forkline-run-valid1",
            inputs_tar_gz_b64="A" * (MAX_INPUTS_B64_BYTES + 1),
        )

    secret = "broker-strict-guards-secret"
    broker_app = create_broker_app(sprites_token="fm2_attenuated", hmac_secret=secret)

    def signed_headers(nonce: str, body: bytes = b"") -> dict[str, str]:
        ts = str(int(time.time()))
        headers = {
            "X-Forkline-Timestamp": ts,
            "X-Forkline-Nonce": nonce,
            "X-Forkline-Signature": sign_broker_request(secret, ts, nonce, body),
        }
        if body:
            headers["Content-Type"] = "application/json"
        return headers

    async with asgi_client(broker_app) as tc:
        # Strict regex inside _assert_fork_prefix rejects uppercase / shell chars on path routes (403)
        r_bad_del = await tc.delete(
            "/fork/forkline-run-BAD;id", headers=signed_headers("guard-nonce-1")
        )
        assert r_bad_del.status_code == 403
        r_bad_audit = await tc.get(
            "/audit/forkline-run-UPPER", headers=signed_headers("guard-nonce-2")
        )
        assert r_bad_audit.status_code == 403

        # Strict regex on ForkExecRequest.fork_name rejects malformed fork names (422)
        bad_fork_body = json.dumps(
            {
                "fork_name": "forkline-run-BAD;id",
                "inputs_tar_gz_b64": base64.b64encode(b"ok").decode("ascii"),
            }
        ).encode("utf-8")
        r_bad_fork = await tc.post(
            "/fork-exec",
            content=bad_fork_body,
            headers=signed_headers("guard-nonce-3", bad_fork_body),
        )
        assert r_bad_fork.status_code == 422

        # Invalid base64 payload returns HTTP 400 instead of 500
        bad_b64_body = json.dumps(
            {
                "fork_name": "forkline-run-badb64",
                "inputs_tar_gz_b64": "!!!not-valid-base64!!!",
            }
        ).encode("utf-8")
        r_bad_b64 = await tc.post(
            "/fork-exec",
            content=bad_b64_body,
            headers=signed_headers("guard-nonce-4", bad_b64_body),
        )
        assert r_bad_b64.status_code == 400
