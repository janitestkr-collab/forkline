# Forkline

**Fork sandboxes. Diff untrusted files. Commit to Box.** · [78s Walkthrough Demo (YouTube)](https://youtu.be/9aAEh6Di_QI)

Forkline is a zero-credential, air-gapped A/B policy diff console for untrusted document packs, built on **Fly.io Sprites 2** (`Sprites-Api-Version: 2026-12-01`) and **Box**. Drop an untrusted vendor contract PDF, invoice CSV, checklist Markdown, or executive voice note into Box, fork an ephemeral Linux chamber from a stopped golden checkpoint (`darkroom-base@v1`), inspect deterministic DuckDB deltas with SHA-256 reasoning citations, and commit the winning branch back to Box as versioned, physically PII-redacted artifacts—without ever storing an API key or OAuth token inside a VM.

---

## Why a Full Air-Gapped Linux Sprite Is Mandatory

Serverless functions cannot safely dissect hostile multi-layer PDFs, run deterministic DuckDB SQL over arbitrary invoice CSVs, rebuild zero-residue redacted PDFs, and roll back stateful POSIX disk + SQLite WAL workspaces in one second. Forkline runs every untrusted parser inside an ephemeral Sprites 2 fork that boots with **`labels: []`**, **`--ephemeral-disk`**, and host-enforced **`DENY *`** egress—then reaps the fork immediately after returning verified results.

## Verified Numbers

| Invariant | Verified Proof |
| :--- | :--- |
| **0 VM Secrets & 0 Chamber Connectors** | Step-0 preflight asserts `0` env/disk secrets and `0` visible connectors before parsing begins (`exit 2` fail-closed). All external calls from `forkline-core` route exclusively through `http://sprite.internal/v1/gateway/<provider>/<connection_id>/`. |
| **0 Bytes of Hidden PDF Injections to LLM** | Dual `pypdf` operator-stream + `pdfplumber` geometry quarantine isolates white-on-white (`1 1 1 rg`), invisible render mode (`3 Tr`), micro-font (`<1pt`), hidden `/Annots`, and XMP `/Metadata` layers pre-model, paired with CWE-1236 CSV formula neutralization. |
| **3 / 3 Sprites Free Plan Cap** | `forkline-core` (`30s` auto-sleep, `USD 0.80` hard spend cap) + stopped `darkroom-base@v1` (`USD 0.00` idle compute) + 1 ephemeral `forkline-run-*` (`--ephemeral-disk`, `USD 0.00` cold storage, reaped on completion). |

---

## Console Captures (`Local Sandbox Parity`)

> Captured against the real local FastAPI server + isolated `darkroom` subprocesses in `Local Sandbox Parity` mode ahead of the Dec 29 Fly.io Sprites 2 live deployment (`Sprites-Api-Version: 2026-12-01`).

![Forkline A/B Diff Console — Local Sandbox Parity (1440x900)](docs/evidence/forkline-ab-diff-desktop.png)

| 4-Point Security & Exfil Probe · Parity (1440x900) | Diff-First Mobile Console · Parity (390x844) |
| :---: | :---: |
| ![Forkline Exfil Probe — Local Sandbox Parity](docs/evidence/forkline-exfil-probe-desktop.png) | ![Forkline Mobile 390px — Local Sandbox Parity](docs/evidence/forkline-mobile-390.png) |

---

## 60-Second 3-Click Walkthrough

1. **Compare Policy Branches (`A/B Diff`) & Inspect X-Ray**: Switch across the 3 Box sandbox packs (`Q4-Vendor-Pack`, `Q4-SaaS-Renewal-Pack`, and `MA-Diligence-DataRoom`), drag-and-drop your own `.pdf/.csv/.md/.wav` onto the console stage, or compile Branch A/B thresholds in one line using the deterministic **Policy rules** NL quick-compiler (`Net <= 30d, variance $0, liability >= 12mo, redact ACME-[0-9]{6}`). Expand **Reasoning Receipt** to filter citations (`All`, `Disagreements`, `Financial`, `Security`) and search SHA-256 receipts, or open **X-Ray** to toggle `Visible Layer`, `Injection X-Ray`, and `Redacted Output` directly over vector PDF geometry.
2. **Commit & Verify Non-Destructive Guardrail (`Box` + `Checkpoints`)**: Select `Branch A` or `Branch B` as the Commit target and click the unified **Commit Branch to Box** CTA to open the **Box Commit Receipt Drawer** listing every versioned artifact (`HTTP 201`, version ID, SHA-256 copy chip) alongside a 1-click **`Test DELETE 403`** guardrail verifier (`POST /api/security/test-delete-guard` -> `403 Blocked · source_intact: true`). Trigger 2-step **Rewind** on any prior checkpoint (`v13`) to roll back POSIX disk and SQLite WAL state cleanly.
3. **Inspect Live Security Proof (`Exfil Probe`)**: Switch to **Exfil Probe** to toggle `Quarantined` vs `Model View (0 B)` across all isolated hidden PDF layers, launch **Inspect X-Ray**, verify `0` VM secrets, host `DENY *` egress refusal, `Box DELETE 403`, and the wrapped verbatim JSON proof inspector (`Cmd/Ctrl + K`).

---

## Zero-TOCTOU 3-Sprite Architecture

```mermaid
flowchart LR
    U["Operator Browser (React 19 SPA)"] -->|"HTTPS :8080 + SSE"| CORE["Sprite #1: forkline-core (SQLite WAL + PII Vault, 0 VM Secrets)"]
    CORE -->|"http://sprite.internal/v1/gateway/box/*"| BOX["Box Workspace (Versioned Upload 201 / DELETE 403)"]
    CORE -->|"Scrubbed Excerpts Only"| OPT["Sprites 2 Connectors (Gemini / Pinecone / Deepgram / GitHub)"]
    TMPL["Sprite #2: darkroom-base@v1 (Stopped, labels:[], DENY *)"] -.->|"--ephemeral-disk Fork"| FORK["Sprite #3: forkline-run-* (Step-0 Preflight -> PDF/DuckDB/PII -> Reaped)"]
    CORE -->|"Sprites-Api-Version: 2026-12-01"| FORK
    FORK -->|"Framed JSON + Redacted Artifacts"| CORE
```

### Sprites 2 & Partner Connector Stack

| Connector | Gateway Route (`sprite.internal`) | Role & Security Boundary |
| :--- | :--- | :--- |
| **Box** (Required) | `/v1/gateway/box/<id>/` | Primary read/write workspace, versioned `201` uploads, mechanical `DELETE 403` refusal proof |
| **Gemini** (+ OpenRouter fallback) | `/v1/gateway/gemini/<id>/` | Cited executive diff summary over strictly scrubbed `< 500 KB` excerpts (`0` raw PII, `0` quarantined bytes) |
| **Pinecone** (Optional) | `/v1/gateway/pinecone/<id>/` | Cross-run scrubbed memory with `X-Pinecone-Api-Version: 2026-10` (index deletion blocked) |
| **Deepgram** (Optional) | `/v1/gateway/deepgram/<id>/` | HTTP-only `/v1/listen` transcription & `/v1/speak` brief (`<= 32 MiB`) for audio cross-checks |
| **GitHub** (Optional) | `/v1/gateway/github/<id>/` | Strict read-only `GET` allowlist (`/pulls`, `/issues`, `/commits`; all writes blocked `403`) |

---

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

### 2. Deploy to Fly.io Sprites 2 & Bind Connectors

Requires `flyctl >= v0.5.39` and a Fly.io organization with Sprites 2 enabled (`Sprites-Api-Version: 2026-12-01`). Tokens remain strictly in your local deploy shell and Sprites Connectors—never inside a Sprite VM:

```bash
# Dry-run readiness check
pwsh ./ops/sprites/deploy-forkline.ps1 -DryRun

# Provision darkroom-base@v1 (stopped, labels: []) + forkline-core (label: forkline-core, :8080, 30s idle, USD 0.80 cap)
export FLY_ORG="<your-org>"
export SPRITES_TOKEN="<your-sprites-token>"
bash ./ops/sprites/bootstrap-darkroom.sh
bash ./ops/sprites/bootstrap-core.sh
```

#### Bind Box & Model Sprites Connectors (`label: forkline-core` only)

Attach credentials exclusively through Fly.io Sprites 2 Connectors scoped to the `forkline-core` Sprite label (leaving `darkroom-base@v1` and ephemeral `forkline-run-*` chambers with `labels: []` and `0` connectors):

1. **Box Connector (required)**: Bind Box OAuth/app credentials as slug `default` (override via `FORKLINE_BOX_CONN_ID`) scoped to `/Forkline-Judge-Sandbox` with `DELETE` denied at the gateway -> routes via `http://sprite.internal/v1/gateway/box/default/`.
2. **Model Connector (Gemini + optional OpenRouter fallback)**: Bind your Gemini key as slug `default` (`FORKLINE_GEMINI_CONN_ID`) and optionally OpenRouter (`FORKLINE_OPENROUTER_CONN_ID`) to label `forkline-core` -> routes via `http://sprite.internal/v1/gateway/gemini/default/` over strictly scrubbed `< 500 KB` excerpts.
3. **Orchestrator & Optional Partner Connectors**: In `custom_api` mode, bind `sprites-control` (`FORKLINE_CUSTOM_API_CONN_ID`) to `forkline-core` so it can fork and reap `darkroom-base@v1` without holding `SPRITES_TOKEN` inside the VM; optionally bind `pinecone`, `deepgram`, and read-only `github` connectors to the same `forkline-core` label.

```bash
# Verify live deployment contract after binding connectors
node ./ops/sprites/verify-live-sprite.mjs "https://<your-sprite>.sprites.app"
```

---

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

Public sandbox deployments write exclusively to `/Forkline-Judge-Sandbox` in Box with per-IP rate limits (`5 MB` upload cap, `30s` auto-sleep, `USD 0.80` spend ceiling). Local runs operate in transparent `Local Sandbox Parity` mode using real local subprocess sandboxing until deployed on Fly.io Sprites 2 with live Box and model connectors attached.
