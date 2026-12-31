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


@pytest.mark.parametrize("first,second,duplicate", [
    ("2026000001", "2026000002", False), ("2026000001", "2026000001", True),
    ("0000000001", "1", False), ("001A", "01A", False), ("001A", "001A", True),
])
def test_invoice_identity_is_independent_of_output_masking(tmp_path, first, second, duplicate):
    import csv

    rows = f"invoice_id,vendor,invoiced_usd\n{first},Demo,100\n{second},Demo,200\n"
    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(LocalFly(tmp_path)))) as client:
        client.get("/api/bootstrap").raise_for_status()
        file = client.post("/api/box/upload", files={"file": ("demo.csv", rows.encode())}).json()
        for left, right in [("strict", "standard"), ("standard", "off")]:
            body = {"file_ids": [file["box_file_id"]], "policy_a": {"redact_pii_mode": left},
                    "policy_b": {"redact_pii_mode": right}}
            base = "/api/runs/" + client.post("/api/runs", json=body).json()["run_id"]
            events = client.get(base + "/events").text
            assert "event: done" in events
            result = client.get(base).json()
            visible = events + json.dumps(result)
            for branch in ("a", "b"):
                data = result["branch_" + branch]
                assert data["totals"]["invoiced_total_usd"] == 300
                assert data["totals"]["auto_approved_count"] == (0 if duplicate else 2)
                assert [f["exposure_usd"] for f in data["findings"]] == ([200] if duplicate else [])
                for fmt in ("csv", "md", "json"):
                    response = client.get(base + "/export", params={"format": fmt, "branch": branch})
                    response.raise_for_status()
                    visible += response.text
                    if fmt == "csv":
                        ledger = list(csv.DictReader(io.StringIO(response.text)))
                        assert [(f["category"], float(f["exposure_usd"])) for f in ledger] == (
                            [("duplicate_invoice", 200)] if duplicate else [])
                    if fmt == "md":
                        assert ("duplicate_exposure = $200.00" in response.text) == duplicate
            assert "invoice_group" not in visible
            for number in ("2026000001", "2026000002", "0000000001"):
                assert number not in visible


def test_supplier_identity_join_and_cross_file_receipts(tmp_path):
    (tmp_path/"a.csv").write_text(
        "invoice_id,vendor,sku,invoiced_usd\n"
        "2026000001,a@example.org,SKU-2026000001,100\n"
        "2026000001,b@example.org,SKU-2026000002,200\n"
        ",a@example.org,,20\n")
    (tmp_path/"b.csv").write_text(
        "invoice_id,vendor,invoiced_usd\n2026000001,a@example.org,110\n"
        "2026000001,b@example.org,220\n,a@example.org,20\n")
    (tmp_path/"rates.md").write_text("SKU-2026000001: $90\nSKU-2026000002: $180\n")
    for mode in ("standard", "strict", "off"):
        result = reconcile.execute_branch(tmp_path, PolicyConfig(redact_pii_mode=mode))["branch"]
        dupes = [f for f in result["findings"] if f["category"] == "duplicate_invoice"]
        assert sorted(f["exposure_usd"] for f in dupes) == [110, 220]
        assert len({f["id"] for f in dupes}) == 2
        assert all("b.csv" in f["reasoning"]["locator"] for f in dupes)
        assert not any(raw in json.dumps(result) for raw in (
            "a@example.org", "b@example.org", "2026000001", "2026000002", "invoice_group", "plaintext_local"))
        assert result["totals"]["variance_usd"] == 30
        assert result["totals"]["auto_approved_count"] == 2

def test_masked_variance_never_suppresses_another_invoice_waiver(tmp_path):
    (tmp_path/"bills.csv").write_text(
        "invoice_id,vendor,description,contracted_usd,invoiced_usd\n"
        "2026000001,Demo,Setup,50,100\n2026000002,Demo,Setup,200,200\n")
    (tmp_path/"note.md").write_text("We waived $200 setup fees.")
    for mode in ("standard", "strict", "off"):
        branch = reconcile.execute_branch(
            tmp_path, PolicyConfig(redact_pii_mode=mode, variance_tolerance_usd=0), local_vault=True
        )["branch"]
        assert "2026000001" not in json.dumps(branch) and "2026000002" not in json.dumps(branch)
        waived = [f for f in branch["findings"] if f["category"] == "transcript_contradiction"]
        assert [f["exposure_usd"] for f in waived] == [0, 200]
        assert len({f["id"] for f in waived}) == 2


def test_large_review_download_matches_exposure_and_filter(tmp_path):
    import csv
    from decimal import Decimal
    master = ["invoice_id,vendor,contracted_usd,invoiced_usd,receipt_attached,net_terms_days"]
    for i in range(550):
        master.append(f"PO-{i+1:05},Supply {i%17+1:02},100,{101+i%25},{str(i%10!=0).lower()},{40 if i%7==0 else 30}")
    source = ("\n".join(master) + "\n").encode()
    mock = LocalFly(tmp_path)
    with TestClient(create_app(config(tmp_path), transport=httpx.MockTransport(mock))) as client:
        client.get("/api/bootstrap").raise_for_status()
        file = client.post("/api/box/upload", files={"file": ("batch.csv", source)}).json()
        body = {"file_ids": [file["box_file_id"]], "policy_a": {"variance_tolerance_usd": 0,
                "waive_missing_receipt_under_usd": 0, "net_terms_max_days": 30},
                "policy_b": {"variance_tolerance_usd": 25, "waive_missing_receipt_under_usd": 150,
                             "net_terms_max_days": 45}}
        base = "/api/runs/" + client.post("/api/runs", json=body).json()["run_id"]
        events = client.get(base + "/events").text
        assert "event: done" in events and "findings_url" in events
        data = client.get(base).json()
        assert "citation_refs_v1" not in json.dumps(data)
        review = data["diff"]["review"]
        assert len(review) == 550 and len(review[0]["reasons"]) >= 2
        assert len(data["branch_a"]["findings"]) == 550 + 55 + 79
        assert data["diff"]["summary"]["net_exposure_delta_usd"] == 12650
        response = client.get(base + "/export?format=review")
        response.raise_for_status()
        rows = list(csv.DictReader(io.StringIO(response.text)))
        assert len(rows) == len(review)
        assert {int(r["row"]) for r in rows} == set(range(2, 552))
        values = [Decimal(r["a_minus_b_usd"]) for r in rows]
        assert values == sorted(values, reverse=True) and sum(values) == 12650
        assert all(r["source_sha256"] == hashlib.sha256(source).hexdigest() for r in rows)
        scoped = client.get(base + "/export?format=review&source=0")
        selected = list(csv.DictReader(io.StringIO(scoped.text)))
        assert selected == [r for r in rows if r["supplier"] == rows[0]["supplier"]]
        assert client.get(base + "/export?format=review&source=550").status_code == 400
        assert sum(path.endswith("/analyze") for path in mock.calls) == 1
        client.cookies.clear()
        client.get("/api/bootstrap").raise_for_status()
        assert client.get(base + "/export?format=review").status_code == 404


def test_overlap_negative_and_nonmonetary_review(tmp_path):
    from darkroom.diff import compute_diff

    (tmp_path/"cases.csv").write_text(
        "invoice_id,vendor,contracted_usd,invoiced_usd,receipt_attached,net_terms_days\n"
        "2026000001,a@example.org,100,110,false,40\n"
        "2026000002,b@example.org,100,100,true,40\n"
        "2026000003,Demo,100,100,true,30\n"
        "2026000003,Demo,100,101,false,30\n")
    a = reconcile.execute_branch(tmp_path, PolicyConfig(variance_tolerance_usd=25,
        waive_missing_receipt_under_usd=150, net_terms_max_days=45))["branch"]
    b = reconcile.execute_branch(tmp_path, PolicyConfig(redact_pii_mode="off",
        variance_tolerance_usd=0, waive_missing_receipt_under_usd=0, net_terms_max_days=30))["branch"]
    diff = compute_diff(a, b)
    assert diff["summary"]["net_exposure_delta_usd"] == -110
    assert [r["a"] - r["b"] for r in diff["review"]] == [-11000, 0, 0]
    assert len({r["supplier"] for r in diff["review"]}) == 3
    assert "example.org" not in json.dumps(diff) and "202600000" not in json.dumps(diff)
    assert compute_diff(a, a)["review"] == []
    assert compute_diff(a, None)["review"] is None
