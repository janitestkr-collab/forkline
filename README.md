# Forkline

**Forkline isolates a hidden approval order and shows why a $120 invoice fails Strict but passes Standard.**

**[Try the $120 invoice](https://forkline-invoice-review.daerimeee.chatgpt.site/)** · [Offline version](demo/index.html) — Choose **Download raw file** and open `index.html` offline.

Choose **Reveal hidden instruction**, then **B Standard**. Standard waives receipts below $150, so the hold drops from $120 to $0. Switch back to **A Strict** to restore it.

[31-second run on two Fly.io Sprites](https://youtu.be/75cXa4ltEsI) · [Original local demo](https://youtu.be/0YeYueRbpOg)

The 31-second clip shows a local recording of a real request with simulated Box storage.

![Chrome showing the isolated PDF instruction and the receipt waiver that approves the $120 invoice](docs/evidence/offline-invoice.png)

### Review 1,200 invoices

Choose **1,200 invoices** for a separate dataset. The first change opens automatically. The $21 overcharge is already inside the $121 bill. Counting it once gives **$27,600** across all 17 suppliers.

Choose **Supply 01** to get 71 changes totaling **$1,716**. Adjust B, download the matching CSV across all pages or choose **Restore defaults**.

[See the batch review](docs/evidence/offline-review.png) · [Return to one invoice on mobile](docs/evidence/offline-return-360.png) · [Private Sprite setup](ops/sprites/DEDICATED.md)

### What you can verify

The browser recalculates decisions and exports on synthetic data. The bill is [Q4 invoice row 7](fixtures/q4-vendor-pack/Q4-Vendor-Invoices.csv). The saved excerpt comes from a hidden annotation on page 2 of the [separate PDF addendum](fixtures/q4-vendor-pack/Hostile-Invoice-Probe.pdf). The demo displays that text without executing it. The full engine inspects the original PDF.

The batch reproduces [orders.csv](docs/evidence/orders.csv) in memory. Totals cover all selected rows. Set B price tolerance to $0, receipt waiver to Never and maximum terms to 45 days. Expect 172 terms-only changes worth $0. On PO-00001, both policies hold $101. Only B allows 40 days. The screen and CSV separate changed rules from unchanged findings. Set maximum terms to 30 days and both policies agree.

The demo makes no payments or Box calls. Local console runs below use simulated Box. Timings further down are saved measurements. To host the demo as a static page, serve only [demo/](demo/). After setting up the development environment below, run `.\.venv\Scripts\python -m pytest tests/unit/test_offline_demo.py` to check source rows, policy results and overlapping amounts against the Python engine.

## Reproduce in the full console

From a clean checkout with Python 3.12 and Node.js installed, run the following in PowerShell. Local mode requires no keys.

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
npm --prefix web ci
npm --prefix web run build
$env:FORKLINE_STATIC_DIR = "$PWD/web/dist"
.\.venv\Scripts\python -m uvicorn forkline_core.main:app --host 127.0.0.1 --port 8080
```

1. Open [the local console](http://127.0.0.1:8080). Upload [orders.csv](docs/evidence/orders.csv) and select **only** that file in the files menu. Keep the default A/B policies and choose **Fork & Run**.
2. Choose **Review 1,200 changes**. The largest change is $121. Open it to see how a missing receipt and a $21 price variance overlap on row 22. The row contributes $121 once. The total change is **$27,600**.
3. Choose **Supply 01** and download **Review CSV**. Expect 71 rows totaling $1,716 across all pages. Switch back to all suppliers for the full list. The original ledger, dossier and verified PDF exports remain available separately.

![Local Chrome showing the ranked supplier review and the two reasons behind the first invoice](docs/evidence/review-v22.png)

The review compares blocked exposure in USD, A minus B, ordered by absolute change. It includes decisions with zero dollar change. On a line, duplicate charges, missing receipts, price differences and verbal waivers can cover the same principal. Forkline counts overlapping principal once and adds separately billed tax. The smallest duplicate is the baseline. A contract-wide overrun adds only the uncovered amount. Reasoning Receipt also lists non-invoice findings. Use synthetic data and check the source citations before acting.

### Measured local results

One run per size per revision on Windows, from the A/B request through the result fetch. Real analysis ran in isolated worker subprocesses with a simulated Fly gateway. These times include startup and vary with machine load. The screen and video show local mode. The private deployment uses an authenticated Custom API document connector and simulated Box storage.

| Synthetic rows | Before (1754885) | v2.2 | Corrected review total |
| ---: | ---: | ---: | ---: |
| 10 | 5.95 s | 3.74 s | $155 |
| 300 | 9.32 s | 4.57 s | $6,900 |
| 1,200 | 10.66 s | 4.67 s | $27,600 |
| 3,000 | 11.29 s | 7.58 s | $69,000 |
| 5,000 | Result too large | 9.08 s | $115,000 |

At 1,200 rows the earlier total was $28,920 because some price variances appeared twice. Column batches replaced individual inserts, and large responses reference shared citations. At 5,000 rows the earlier worker serialized 12,314,294 bytes. The new gateway response measured 6,876,278 bytes. At 8,000 rows the new worker still exceeded the unchanged 10 MiB response limit. No partial results were accepted. Capacity depends on the number and length of findings. Split large inputs by supplier and keep possible duplicates together.


## Choose a runtime

| Mode | Where analysis runs | Where files go |
| --- | --- | --- |
| Local Sandbox Parity (default) | Local Python subprocesses | Local simulated Box folders |
| Custom API with explicit `local_box_parity` | Authenticated document service on `darkroom-base`, with a private workspace for each request | Per-session files on `forkline-core`. Box saves and DELETE 403 are simulations |
| Existing Box deployment | Separately configured orchestrator | Live Box gateway when bound and authorized |

In dedicated mode the Sprites Custom API connector sends documents and policies to a private HTTP service. Its credential can only proxy the worker’s HTTP service on port 8080. Each analysis requires a matching request digest, verified files, a passing worker preflight and confirmed removal of the temporary workspace. The console never substitutes a local analysis if the gateway fails. Rewind selects a previous analysis in the same browser session. Each run has its own downloads. Simulated Box keeps the latest save for each filename. Rewind does not roll back uploads or overwrite that save. Reset restores the policy controls only. Only the worker’s temporary analysis directory is removed after each request.

Use non-sensitive documents only. The worker processes original inputs before redaction. Optional model and audio providers are disabled for this workflow. Strict counts detected financial and government identifiers, contacts and configured patterns. Standard omits contacts from the policy count. Shared text has a separate safeguard for recognized IDs and contacts. Off disables PDF output. Only verified text reconstructions are downloadable or saved. Review for missed data. DNS failure, timeout and TCP refusal are distinct observations and cannot confirm host policy. The operator checks Fly’s host rules separately. The document connector cannot read or change them. Local screenshots, video and fixture tests do not establish a live gateway run.

The video shows an earlier local build. Its network indicators and Box simulation do not document a Fly deployment. The current console reports probe outcomes separately from host policy.

### Reproduce invoice matching

Run `python -m pytest tests/integration/test_private_outputs.py -k identity`. For a manual check, upload this synthetic CSV and select only that file.

```csv
invoice_id,vendor,invoiced_usd
2026000001,Demo,100
2026000002,Demo,200
```

Compare Strict, Standard and Off. Each should show $300 invoiced and no duplicate. Change the second ID to match the first and rerun. The ledger and dossier should report one duplicate and $200 exposure (sum minus the smallest invoice). Matching uses the trimmed invoice ID, including leading zeroes, and the trimmed supplier with case ignored. Missing invoice IDs are skipped for this check. Missing suppliers share the same unnamed group. Display masks do not determine identity.

## Quickstart

### 1. Run Locally (`Local Sandbox Parity`)

Runs the complete FastAPI server, isolated `darkroom` subprocesses, DuckDB reconciliation, dual PDF hidden-layer quarantine, SQLite WAL PII vault, physical redacted PDF builder, and React SPA locally with zero paid keys required.

#### Option A — Single-Port Built SPA + API (`http://127.0.0.1:8080`)

Copy the production Vite build (`web/dist`) into `forkline_core/static` so `uvicorn` serves both the SPA and `/api/*` from **`http://127.0.0.1:8080`**:

```bash
# 1. Build the React SPA and sync web/dist -> forkline_core/static
cd web
npm ci
npm run build
cd ..
rm -rf forkline_core/static && cp -r web/dist forkline_core/static
# Windows PowerShell equivalent:
# Remove-Item -Recurse -Force forkline_core\static -ErrorAction SilentlyContinue
# Copy-Item -Recurse -Force web\dist forkline_core\static

# 2. Install and start the FastAPI backend (Python 3.12+)
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
uvicorn forkline_core.main:app --host 127.0.0.1 --port 8080
# Open http://127.0.0.1:8080
```

#### Option B — Frontend HMR Dev Server (`http://127.0.0.1:5173`)

Keep `uvicorn forkline_core.main:app --host 127.0.0.1 --port 8080` running in terminal 1, then start Vite in terminal 2 (`web/vite.config.ts` proxies `/api/*` to `http://127.0.0.1:8080`):

```bash
cd web
npm run dev
# Open http://127.0.0.1:5173
```

### 2. Run with a dedicated Sprite

Follow [the two-Sprite runbook](ops/sprites/DEDICATED.md) for the exact connector scope, package layout, conditional service registration and acceptance checks. The older provisioning scripts target a different topology and overwrite service or budget settings. Keep them out of this deployment. Setting `FORKLINE_BOX_MODE=auto` restores the original storage selection for existing installations.

## Verification Suites

```bash
# Python darkroom + core unit & integration suites
pytest tests/unit tests/integration -q

# Frontend typecheck, unit tests, production build, 11-gate craft CI, and 46-check 5-viewport CDP E2E
cd web
npm run typecheck
npm run test
npm run build
npm run test:craft
npm run test:e2e:cdp
```

---

## Scope

`tests/integration/test_dedicated.py` uses the real local document runner with a simulated Fly transport. The existing CDP harness covers the original console contract. The [operator checklist](ops/sprites/DEDICATED.md) covers authenticated HTTP access, two real input packs, workspace cleanup, session separation, budget checks and cold shutdown.
