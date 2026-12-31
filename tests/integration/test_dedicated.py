"""No credentials. Simulate only the Sprites gateway, exercise the real HTTP app."""
import hashlib
import json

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


class LocalFly:
    """Simulate gateway routing only. Run the checked-in service job on real files."""
    def __init__(self, directory):
        self.directory = directory
        self.calls = []
        self.broken = None

    def __call__(self, req):
        from darkroom import service
        from unittest.mock import patch
        self.calls.append(req.url.path)
        assert req.url.host == "sprite.internal" and "authorization" not in req.headers
        if req.url.path == "/v1/gateway/list":
            return httpx.Response(200, json={"connections": [
                {"provider": "custom_api", "id": "conn_demo"}, {"provider": "box", "id": "unrelated"}]})
        root = "/v1/gateway/custom_api/conn_demo/"
        assert req.url.path in {root+"health", root+"analyze"}
        if req.url.path.endswith("/health"):
            assert req.method == "GET"
            return httpx.Response(200, json={"contract": service.CONTRACT, "ready": True, "workspaces": 0})
        assert req.method == "POST" and b"exit 99" not in req.content
        if self.broken == "redirect":
            return httpx.Response(302, headers={"location":"https://example.invalid/"})
        if self.broken == "timeout":
            raise httpx.ReadTimeout("test")
        if self.broken == "error":
            return httpx.Response(502)
        with patch.object(service, "ROOT", self.directory), patch.object(service, "check_gateway"):
            doc = service.analyze(req.content)
        assert not list(self.directory.glob("job-*"))
        if self.broken == "hash":
            doc["sha256"]["artifacts/Forkline-Dossier-A.md"] = "0" * 64
        if self.broken == "cleanup":
            doc["workspace_removed"] = False
        if self.broken == "wrong_request":
            doc["request_id"] = "a" * 32
        if self.broken == "input_digest":
            doc["input_digest"] = "0" * 64
        if self.broken == "truncated":
            doc["bundle"] = doc["bundle"][:24]
        return httpx.Response(200, json=doc)


@pytest.mark.parametrize("broken", ["error", "redirect", "timeout", "hash", "cleanup",
                                    "wrong_request", "input_digest", "truncated"])
async def test_failure_never_publishes_artifacts(tmp_path, broken):
    from forkline_core.dedicated import DedicatedChamber
    from forkline_core.gateway_client import GatewayClient
    cfg = config(tmp_path)
    inputs = tmp_path / "input"
    inputs.mkdir()
    (inputs / "invoice.md").write_text("test")
    mock = LocalFly(tmp_path)
    mock.broken = broken
    runner = DedicatedChamber(cfg, GatewayClient(cfg, transport=httpx.MockTransport(mock)))
    with pytest.raises(RuntimeError):
        await runner.execute_chamber(run_id="run-1", inputs_dir=inputs, policy_a={},
            policy_b={}, mode="ab_diff", out_dir=tmp_path / "results")
    assert not list(tmp_path.glob("job-*"))
    assert not (tmp_path / "results" / "artifacts").exists()


@pytest.mark.parametrize("invalid", ["path", "url", "command", "wrong_digest", "policy", "mode", "too_many"])
def test_worker_rejects_invalid_documents(tmp_path, invalid, monkeypatch):
    from darkroom import service
    monkeypatch.setattr(service, "ROOT", tmp_path)
    monkeypatch.setattr(service, "launch", lambda *args: pytest.fail("Job must not be launched"))
    item = {"name": "test.md", "sha256": hashlib.sha256(b"hello").hexdigest(), "data": "aGVsbG8="}
    doc = {"contract":service.CONTRACT, "request_id":"0"*32, "mode":"ab_diff",
           "files":[item], "policy_a":{}, "policy_b":{}}
    if invalid == "path":
        item["name"] = "../escape.txt"
    elif invalid == "wrong_digest":
        item["sha256"] = "0"*64
    elif invalid == "policy":
        doc["policy_a"] = {"path":"other"}
    elif invalid == "too_many":
        doc["files"] *= 25
    else:
        doc[invalid] = "unexpected"
    with pytest.raises(ValueError):
        service.analyze(json.dumps(doc).encode())
    assert not list(tmp_path.iterdir())


def test_real_runner_with_mock_fly(tmp_path):
    mock = LocalFly(tmp_path)
    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(mock))) as client:
        bootstrap = client.get("/api/bootstrap")
        bootstrap.raise_for_status()
        assert "unrelated" not in bootstrap.text and "conn_demo" not in bootstrap.text
        assert not any(p.endswith("/analyze") for p in mock.calls)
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
        ledger = client.get(f"/api/runs/{run}/export?format=csv&branch=b").content
        meta = detail["artifacts"]
        assert hashlib.sha256(ledger).hexdigest() == meta["verified_sha256"][meta["ledger_b_csv"]]
        assert receipt["box_files"][1]["sha256"] == hashlib.sha256(ledger).hexdigest()
        assert b"'=HYPERLINK" in ledger and b",=HYPERLINK" not in ledger
        rewind = client.post(f"/api/checkpoints/{detail['checkpoint_before']}/rewind", json={})
        assert rewind.json()["restored_run_id"] == run
        assert sum(p.endswith("/analyze") for p in mock.calls) == 1
        assert detail["artifacts"]["service_receipt"]["workspace_removed"] is True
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
    for override in ({"static_worker_name":"forkline-core"},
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
        assert not any(p.endswith("/analyze") for p in mock.calls)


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


def test_private_http_contract_and_timeout_cleanup(tmp_path, monkeypatch):
    import threading
    from http.server import HTTPServer
    from subprocess import TimeoutExpired
    from darkroom import service

    def timeout(root, mode):
        assert (root / "inputs" / "memo.md").read_bytes() == b"hello"
        raise TimeoutExpired("analysis", 40)

    monkeypatch.setattr(service, "ROOT", tmp_path)
    monkeypatch.setattr(service, "check_gateway", lambda: None)
    monkeypatch.setattr(service, "launch", timeout)
    with HTTPServer(("127.0.0.1", 0), service.Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{server.server_port}",
                              trust_env=False, follow_redirects=False) as client:
                assert client.get("/health").json()["workspaces"] == 0
                assert client.get("/health", headers={"Authorization":"unexpected"}).status_code == 403
                assert client.get("/health?next=other").status_code == 404
                assert client.post("/exec", json={}).status_code == 404
                body = {"contract":service.CONTRACT, "request_id":"a"*32, "mode":"ab_diff",
                        "policy_a":{}, "policy_b":{}, "files":[{"name":"memo.md","data":"aGVsbG8=",
                        "sha256":hashlib.sha256(b"hello").hexdigest()}]}
                assert client.post("/analyze", json=body).status_code == 504
                assert client.get("/health").json()["workspaces"] == 0
        finally:
            server.shutdown()
            thread.join(timeout=3)


async def test_document_connector_rejects_management_requests(tmp_path):
    from forkline_core.gateway_client import GatewayClient
    with pytest.raises(ValueError, match="control-plane"):
        await GatewayClient(config(tmp_path)).sprites_control_request("GET", "v1/sprites")
