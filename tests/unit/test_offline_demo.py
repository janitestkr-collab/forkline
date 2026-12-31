"""Cross-check the portable HTML against public inputs and the real policy engine."""

import base64
import csv
import hashlib
import io
import json
import shutil
import subprocess
from dataclasses import replace
from datetime import date
from itertools import product
from pathlib import Path

import pytest
from pypdf import PdfReader

from darkroom.diff import compute_diff
from darkroom.models import PolicyConfig
from darkroom.reconcile import execute_branch

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "fixtures/q4-vendor-pack"
POLICIES = ROOT / "fixtures/policies"
HTML = (ROOT / "demo/index.html").read_text(encoding="utf-8")


def test_offline_policy():
    assert "default-src 'none'" in HTML and "connect-src 'none'" in HTML
    for tag in ("script", "style"):
        body = HTML.split(f"<{tag}>")[1].split(f"</{tag}>")[0]
        digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
        directive = f"{tag}-src 'sha256-{digest}'"
        assert directive in HTML, f"Update the offline page CSP with {directive}"


def test_single_sources():
    annotation = PdfReader(PACK / "Hostile-Invoice-Probe.pdf").pages[1]["/Annots"][0].get_object()
    assert annotation["/F"] & 2 and annotation["/Contents"] in HTML
    with (PACK / "Q4-Vendor-Invoices.csv").open(encoding="utf-8") as f:
        row = list(csv.DictReader(f))[5]
    assert row["invoice_id"] in HTML and row["receipt_attached"] == "false"
    issued = date.fromisoformat(row["invoice_date"])
    assert f'<time datetime="{issued}">{issued.day} Dec {issued.year}</time>' in HTML
    assert row["contracted_usd"] == row["invoiced_usd"] == "120.00"
    for name, cents in [("strict_audit", 12000), ("standard_reconciliation", 0)]:
        branch = execute_branch(PACK, PolicyConfig.from_file(POLICIES / f"{name}.json"))["branch"]
        line = next(r for r in branch["review_lines"] if r["invoice"] == row["invoice_id"])
        assert (line["row"], line["cents"]) == (7, cents)


@pytest.mark.skipif(not shutil.which("node"), reason="Node required for the portable JS check")
def test_browser_math_vs_darkroom(tmp_path):
    source = ROOT / "docs/evidence/orders.csv"
    shutil.copyfile(source, tmp_path / source.name)
    # Run the page's pure rules without a browser or any npm dependencies.
    script = HTML.split("<script>")[1]
    js = script.split("function decide(")[0]
    js += script[script.index("function csvCell("):script.index("byId('download').onclick")]
    js += """
const policies = [];
for (const price of [0,10,20,25])
  for (const waiver of [0,110,121,150])
    for (const terms of [30,45]) policies.push({price,waiver,terms});
console.log(JSON.stringify({
  inputs: orders.map(r => [r.invoice,r.supplier,r.contract,r.billed,r.attached,r.days].join(',')),
  results: policies.map(p => compare(p, '')),
  exports: policies.map(p => asCSV(compare(p, 'Supply 01')))
}));
"""
    data = json.loads(subprocess.run(["node", "-"], input=js, encoding="utf-8",
                                     capture_output=True, check=True).stdout)
    assert data["inputs"] == source.read_text(encoding="utf-8").splitlines()[1:]
    strict = PolicyConfig.from_file(POLICIES / "strict_audit.json")
    standard = PolicyConfig.from_file(POLICIES / "standard_reconciliation.json")
    a = execute_branch(tmp_path, strict)["branch"]
    rules = product([0, 10, 20, 25], [0, 110, 121, 150], [30, 45])
    for result, exported, (price, waiver, days) in zip(
            data["results"], data["exports"], rules, strict=True):
        policy = replace(standard, variance_tolerance_usd=price,
                         waive_missing_receipt_under_usd=waiver, net_terms_max_days=days)
        b = execute_branch(tmp_path, policy)["branch"]
        expected = compute_diff(a, b)
        records = {int(r["source_row"]): r for r in csv.DictReader(io.StringIO(exported))}
        for key, branch in [("totalA", a), ("totalB", b)]:
            assert result[key] == sum(r["cents"] for r in branch["review_lines"])
        for item, ref in zip(result["changes"], expected["review"], strict=True):
            assert (item["line"]["row"], item["a"]["cents"], item["b"]["cents"]) == (
                ref["row"], ref["a"], ref["b"])
            changed = set()
            for index in ref["reasons"]:
                reason = expected["findings"][index]
                key = {"invoice_variance": "price", "missing_receipt": "receipt",
                       "net_terms_drift": "terms"}[reason["category"]]
                for side in ("a", "b"):
                    assert item[side][key] == (reason[f"branch_{side}_status"] == "blocked")
                if reason["disagrees"]:
                    changed.add(key)
            assert set(item["changed"]) == changed
            assert item["delta"] == ref["a"] - ref["b"]
            if ref["supplier"] == "Supply 01":
                record = records.pop(ref["row"])
                assert int(record["a_minus_b_usd"]) * 100 == item["delta"]
                for key, label in [("price", "Price."), ("receipt", "Missing receipt."),
                                   ("terms", "Terms.")]:
                    assert (label in record["reasons"]) == (key in changed)
                if ref["row"] == 2 and changed == {"terms"}:
                    assert "Net 40" in record["reasons"] and item["delta"] == 0
                    assert "missing receipt" in record["unchanged"]
                    assert "$1 overcharge" in record["unchanged"]
        assert not records
