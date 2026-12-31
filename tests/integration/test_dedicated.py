"""No credentials. Simulate only the Sprites gateway, exercise the real HTTP app."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from forkline_core.config import Settings
from forkline_core.main import create_app


def config(tmp_path):
    return Settings(data_dir=tmp_path, orchestrator_mode="custom_api",
                    box_mode="local_box_parity", static_worker_name="darkroom-base",
                    custom_api_conn_id="conn_demo", rate_limit_rpm=300, spend_limit_usd=0.65, max_sprites=2)


def test_boxless_session_and_failed_connector(tmp_path):
    def deny(request):
        assert request.url.host == "sprite.internal"
        return httpx.Response(403, text="private upstream detail")

    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(deny))) as client:
        bootstrap = client.get("/api/bootstrap").json()
        assert bootstrap["runtime"]["storage_mode"] == "local_box_parity"
        assert bootstrap["latest_run"] is None
        assert len(bootstrap["box_folders"]) >= 3
        assert client.post("/api/box/upload", files={"file": ("my.md", b"hello")}).is_success
        run = client.post("/api/runs", json={}).json()["run_id"]
        events = client.get(f"/api/runs/{run}/events").text
        assert "run_error" in events and "private upstream detail" not in events
        assert client.get(f"/api/runs/{run}").json()["status"] == "error"
        assert client.post(f"/api/runs/{run}/commit", json={}).status_code >= 400
        client.cookies.clear()
        other = client.get("/api/bootstrap")
        assert "my.md" not in other.text
        assert client.get(f"/api/runs/{run}").status_code == 404
        assert client.get(f"/api/runs/{run}/events").status_code == 404


@pytest.mark.parametrize("broken", ["error", "truncated", "timeout", "stop", "policy",
                                    "no_exit", "late_error", "nonzero", "wrong_cap", "short_write",
                                    "warm", "wrong_checkpoint"])
async def test_failure_never_publishes_artifacts(tmp_path, broken):
    from forkline_core.dedicated import DedicatedChamber
    from forkline_core.gateway_client import GatewayClient
    cfg = config(tmp_path)
    inputs = tmp_path / "input"
    inputs.mkdir()
    (inputs / "invoice.md").write_text("test")
    calls = []
    def respond(req):
        calls.append(req.url.path)
        return gateway_reply(req, broken)
    runner = DedicatedChamber(cfg, GatewayClient(cfg, transport=httpx.MockTransport(respond)))
    with pytest.raises((RuntimeError, TimeoutError, httpx.HTTPError)):
        await runner.execute_chamber(run_id="run-1", inputs_dir=inputs, policy_a={},
            policy_b={}, mode="ab_diff", out_dir=tmp_path / "results")
    assert not (tmp_path / "results" / "artifacts").exists()
    if broken not in {"policy", "wrong_cap"}:
        assert sum(p.endswith("/stop") for p in calls) == 1
        assert sum(p.endswith("/restore") for p in calls) == 2
    else:
        assert not any(p.endswith("/restore") for p in calls)
    if broken in {"stop", "warm", "wrong_checkpoint"}:
        assert runner.cleanup_failed


def lines(*events):
    return httpx.Response(200, text="".join(json.dumps(e)+"\n" for e in events),
                          headers={"Content-Type":"application/x-ndjson"})


def gateway_reply(req, broken=None, execute=None):
    assert req.url.host == "sprite.internal" and "authorization" not in req.headers
    assert req.headers["Sprites-Api-Version"] == "2026-12-01"
    root = "/v1/gateway/custom_api/conn_demo/v1/sprites/darkroom-base"
    if req.url.path == "/v1/gateway/list":
        return httpx.Response(200, json={"connections":[{"provider":"custom_api","id":"conn_demo"},
                                                         {"provider":"box","id":"unrelated"}]})
    assert req.url.path.startswith(root)
    path = req.url.path[len(root):]
    if not path:
        return httpx.Response(200, json={"backend":"sprites_2","name":"darkroom-base","labels":[],
            "url_settings":{"auth":"sprite"}, "services":{},
            "current_checkpoint_id":"v2" if broken == "wrong_checkpoint" else "v1",
            "status":"warm" if broken == "warm" else "cold",
            "spend_limit":{"amount_cents":11 if broken == "wrong_cap" else 10,"reached":False}})
    if path == "/policy/network":
        rules = [{"domain":"*","action":"deny"}]
        if broken == "policy":
            rules.append({"domain":"example.com","action":"allow"})
        return httpx.Response(200, json={"rules":rules})
    if path == "/restore":
        assert json.loads(req.content) == {"id":"v1"}
        return lines({"type":"sprite_status"},{"type":"restore"})
    if path == "/stop":
        assert json.loads(req.content) == {"cold":True}
        return lines({"type":"error"} if broken == "stop" else
                     {"type":"sprite_stopped","name":"darkroom-base","mode":"cold","status":"cold"})
    if path == "/fs/write":
        assert req.method == "PUT" and req.url.params["path"] == "/tmp/forkline-input.tar.gz"
        size = 0 if broken == "short_write" else len(req.content)
        return httpx.Response(200,json={"size":size,"path":req.url.params["path"],"mode":"0600"})
    assert path == "/exec" and req.method == "POST"
    body = json.loads(req.content)
    assert body["stream"] is False and body["argv"][0].endswith("/python3")
    if broken == "timeout":
        raise httpx.ReadTimeout("test")
    if broken == "error":
        return lines({"type":"error","code":"exec_timeout"})
    if broken == "no_exit":
        return lines({"type":"exec_status"})
    if broken == "late_error":
        return lines({"type":"exec","exit_status":0},{"type":"error"})
    stdout = execute(body) if execute else "invalid"
    return lines({"type":"exec_status"},{"type":"exec","exit_status":int(broken=="nonzero"),"stdout":stdout,
                                        "truncated":broken=="truncated"})


class LocalFly:
    """Run real chamber code on local files. Only Fly HTTP and gateway discovery are fixtures."""
    def __init__(self, directory):
        self.archive = directory / "input.tar.gz"
        self.calls = []
        self.broken = None

    def __call__(self, req):
        self.calls.append(req.url.path)
        if req.url.path.endswith("/fs/write"):
            self.archive.write_bytes(req.content)
        return gateway_reply(req, self.broken, self.execute)

    def execute(self, body):
        argv = body["argv"]
        assert argv[2] == Path("forkline_core/chamber_entry.py").read_text(encoding="utf8")
        assert argv[3] == hashlib.sha256(self.archive.read_bytes()).hexdigest()
        assert argv[4] in {"single","ab_diff","exfil_probe"} and len(argv) == 5
        from forkline_core.orchestrator import build_clean_subprocess_env
        fixture = """
from pathlib import Path
import sys
from forkline_core import chamber_entry
from darkroom import runner
chamber_entry.check_gateway = lambda: None
runner.probe_gateway_connectors = lambda **kw: 0
chamber_entry.run(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
"""
        p = subprocess.run([sys.executable, "-c", fixture, str(self.archive), *argv[3:]],
                           capture_output=True, encoding="utf8", timeout=50,
                           env=build_clean_subprocess_env())
        assert p.returncode == 0, p.stderr
        return p.stdout


def test_real_runner_with_mock_fly(tmp_path):
    mock = LocalFly(tmp_path)
    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(mock))) as client:
        bootstrap = client.get("/api/bootstrap")
        bootstrap.raise_for_status()
        assert "unrelated" not in bootstrap.text and "conn_demo" not in bootstrap.text
        assert not any(p.endswith("/exec") for p in mock.calls)
        upload = client.post("/api/box/upload", files={"file": ("memo.md", b"Payment terms net 90")})
        assert upload.status_code == 200
        run = client.post("/api/runs", json={"instruction":"$(exit 99)"}).json()["run_id"]
        stream = client.get(f"/api/runs/{run}/events").text
        assert "event: done" in stream, stream[-600:]
        detail = client.get(f"/api/runs/{run}").json()
        assert detail["branch_a"] and detail["branch_b"] and detail["diff"]
        assert any(x["name"] == "memo.md" for x in detail["input_manifest"])
        assert "plaintext_local" not in stream + json.dumps(detail)
        receipt = client.post(f"/api/runs/{run}/commit", json={"branch":"b"}).json()
        assert receipt["storage_mode"] == "local_box_parity"
        assert receipt["non_destructive_delete_check"]["gateway_status"] == 403
        data = client.get(f"/api/runs/{run}/export?format=md&branch=b").content
        assert receipt["box_files"][0]["sha256"] == hashlib.sha256(data).hexdigest()
        rewind = client.post(f"/api/checkpoints/{detail['checkpoint_before']}/rewind", json={})
        assert rewind.json()["restored_run_id"] == run
        assert sum(p.endswith("/restore") for p in mock.calls) == 2
        assert sum(p.endswith("/stop") for p in mock.calls) == 1
        assert not any("/box/" in p or "/forkline-core/" in p for p in mock.calls)
        sid = client.cookies["forkline_session"]

    # The Core service can restart when an idle Sprite wakes.
    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(mock))) as client:
        client.cookies.set("forkline_session", sid)
        assert client.get("/api/bootstrap").json()["latest_run"]["id"] == run
        dossier = next((tmp_path / "sessions").rglob("artifacts/Forkline-Dossier-B.md"))
        dossier.write_bytes(b"changed after verification")
        assert client.get(f"/api/runs/{run}/export?format=md&branch=b").status_code == 400
        assert client.post(f"/api/runs/{run}/commit", json={"branch":"b"}).status_code == 400


def test_only_fixed_chamber_and_no_external_connectors(tmp_path):
    from dataclasses import replace
    cfg = config(tmp_path)
    for override in ({"static_worker_name":"forkline-core"}, {"darkroom_checkpoint":"v2"},
                     {"spend_limit_usd":0.66}, {"rate_limit_runs_per_hour":11},
                     {"gateway_base_url":"https://example.invalid"}, {"public_sandbox":False}):
        with pytest.raises(ValueError):
            replace(cfg, **override)
    mock = LocalFly(tmp_path)
    with TestClient(create_app(cfg, transport=httpx.MockTransport(mock))) as client:
        client.get("/api/bootstrap").raise_for_status()
        for body in ({"mode":"shell"}, {"box_folder_id":"missing"},
                     {"use_connectors":{"gemini":True}}):
            assert client.post("/api/runs", json=body).status_code in {400,422}
        assert not any(p.endswith("/exec") for p in mock.calls)


def test_sample_then_custom_ledger_and_durable_rewind(tmp_path):
    mock = LocalFly(tmp_path)
    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(mock))) as client:
        client.get("/api/bootstrap").raise_for_status()

        def analyze(body):
            rid = client.post("/api/runs", json=body).json()["run_id"]
            events = client.get(f"/api/runs/{rid}/events").text
            assert "event: done" in events, events[-600:]
            return client.get(f"/api/runs/{rid}").json()

        sample = analyze({})
        ledger = (b"invoice_no,date,due_date,supplier,item,po_amount,amount,vat_usd,has_receipt\n"
                  b"BILL-901,2026-11-01,2026-12-31,=SUM(A1:A2),+1+2,500,650,0,no\n")
        uploaded = client.post("/api/box/upload", files={"file": ("custom.csv", ledger)}).json()
        custom = analyze({"file_ids": [uploaded["box_file_id"]]})
        assert [item["name"] for item in custom["input_manifest"]] == ["custom.csv"]
        assert custom["branch_a"]["totals"]["variance_usd"] == 150
        assert custom["branch_a"]["totals"] != sample["branch_a"]["totals"]
        assert client.get("/api/bootstrap").json()["latest_run"]["id"] == custom["id"]
        cp = custom["checkpoint_before"]
        assert client.post(f"/api/checkpoints/{cp}/rewind", json={}).json()["restored_run_id"] == sample["id"]
        sid = client.cookies["forkline_session"]

    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(mock))) as client:
        client.cookies.set("forkline_session", sid)
        assert client.get("/api/bootstrap").json()["latest_run"]["id"] == sample["id"]
        client.cookies.clear()
        client.get("/api/bootstrap").raise_for_status()
        assert client.get(f"/api/runs/{custom['id']}/export?format=csv").status_code == 404
