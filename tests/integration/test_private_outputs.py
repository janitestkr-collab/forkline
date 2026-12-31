"""Regressions for output scope, stale sessions and network evidence."""
import hashlib
import io
import json
import os
import socket
import time
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader
from reportlab.pdfgen.canvas import Canvas

from darkroom import reconcile
from darkroom.exfil_probe import run_exfil_probe
from darkroom.models import PolicyConfig
from forkline_core.main import _expire_sessions, create_app
from tests.integration.test_dedicated import LocalFly, config


def contact_pdf():
    buffer = io.BytesIO()
    pdf = Canvas(buffer, invariant=1)
    pdf.drawString(50, 700, "Contact synthetic@example.org")
    pdf.drawString(50, 665, "Phone +1 (202) 555-0199")
    pdf.drawString(50, 630, "ID 123-45-6789")
    pdf.save()
    return buffer.getvalue()


def test_shared_copies_and_off_in_both_export_and_commit(tmp_path):
    mock = LocalFly(tmp_path)
    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(mock))) as client:
        client.get("/api/bootstrap").raise_for_status()
        file = client.post("/api/box/upload", files={"file": ("contacts.pdf", contact_pdf())}).json()
        body = {"file_ids": [file["box_file_id"]], "policy_a":{"redact_pii_mode":"standard"},
                "policy_b":{"redact_pii_mode":"off"}}
        rid = client.post("/api/runs", json=body).json()["run_id"]
        base = f"/api/runs/{rid}"
        assert "event: done" in client.get(base+"/events").text
        result = client.get(base).json()
        assert result["commit_artifact_counts"] == {"a": 3, "b": 2}
        assert result["branch_a"]["masking"]["extra_masks"] >= 2
        assert result["branch_b"]["masking"]["pdf_withheld"] == 1
        assert result["artifacts"]["redacted_pdfs_b"] == []
        a = client.get(base+"/export?format=redacted_pdf&branch=a")
        assert a.status_code == 200
        text = PdfReader(io.BytesIO(a.content)).pages[0].extract_text()
        assert "[MASKED:EMAIL]" in text and "[MASKED:PHONE]" in text
        assert client.get(base+"/export?format=redacted_pdf&branch=b").status_code == 404
        for branch in ("a", "b"):
            for fmt in ("md", "csv", "json"):
                response = client.get(base+"/export", params={"format": fmt, "branch": branch})
                response.raise_for_status()
                for raw in ("synthetic@example.org", "555-0199", "123-45-6789"):
                    assert raw not in text + response.text + json.dumps(result)
        receipt = client.post(base+"/commit", json={"branch":"b"}).json()
        assert len(receipt["box_files"]) == 2
        assert not any(f["name"].endswith(".pdf") for f in receipt["box_files"])


def test_partial_writer_leaves_no_export(tmp_path, monkeypatch):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "contact.pdf").write_bytes(contact_pdf())
    def interrupted(**kwargs):
        kwargs["output_path"].write_bytes(contact_pdf())
        raise OSError("interrupted writer")
    monkeypatch.setattr(reconcile, "emit_redacted_pdf", interrupted)
    folder = tmp_path / "redacted"
    folder.mkdir()
    result = reconcile.execute_branch(inputs, PolicyConfig(), redacted_dir=folder)
    assert result["redacted_pdfs"] == [] and not list(folder.iterdir())
    assert result["branch"]["masking"]["pdf_withheld"] == 1


@pytest.mark.parametrize(("error","outcome"), [(socket.gaierror, "dns_failure"),
                          (ConnectionRefusedError, "socket_refused"), (TimeoutError,"timeout")])
def test_probe_is_not_a_firewall_record(monkeypatch, error, outcome):
    def attempt(*args, **kwargs):
        raise error()
    monkeypatch.setattr(socket, "create_connection", attempt)
    result = run_exfil_probe()
    assert result["outcome"] == outcome
    assert result["socket_blocked"] == (outcome == "socket_refused")
    assert "egress_audit_event" not in result


def test_restart_then_expiry_without_return_visit(tmp_path):
    mock = LocalFly(tmp_path)
    def app():
        return create_app(config(tmp_path), transport=httpx.MockTransport(mock))
    with TestClient(app()) as client:
        client.get("/api/bootstrap").raise_for_status()
        sid = client.cookies["forkline_session"]
        client.post("/api/box/upload", files={"file":("test.md", b"synthetic")}).raise_for_status()
    path = tmp_path / "sessions" / hashlib.sha256(sid.encode()).hexdigest()
    assert (path/"forkline.db").exists() and any(path.rglob("test.md"))
    with TestClient(app()) as client:
        assert path.exists()
        client.get("/api/bootstrap").raise_for_status()
        other_sid = client.cookies["forkline_session"]
        then = time.time()-3601
        os.utime(path/".session", (then,then))
        client.get("/api/bootstrap").raise_for_status()
        assert not path.exists()
        assert client.cookies["forkline_session"] == other_sid
        client.cookies.clear()
        client.cookies.set("forkline_session",sid)
        assert client.get("/api/security/proof").status_code == 401


def test_active_and_linked_folders_survive_expiry(tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    outside = tmp_path / "unrelated"
    outside.mkdir()
    marker = outside / ".session"
    marker.touch()
    then = time.time()-3601
    os.utime(marker, (then, then))
    linked = root / ("e"*64)
    linked.mkdir()
    os.link(marker, linked/".session")
    active = root / ("a"*64)
    active.mkdir()
    (active/".session").touch()
    os.utime(active/".session", (then,then))
    ws = SimpleNamespace(settings=SimpleNamespace(data_dir=active), active=1, last_use=0,
                         run_service=SimpleNamespace(background_tasks=set()))
    sessions = {"sid":ws}
    _expire_sessions(root,sessions)
    assert active.exists() and linked.exists() and marker.exists()
    ws.active = 0
    ws.run_service.background_tasks.add("running")
    _expire_sessions(root,sessions)
    assert active.exists()
    ws.run_service.background_tasks.clear()
    ws.last_use = time.monotonic()-3601
    _expire_sessions(root,sessions)
    assert not active.exists() and not sessions and linked.exists() and marker.exists()
