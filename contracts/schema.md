# Forkline Shared System Contract (v2.0)

This contract binds `darkroom/`, `forkline_core/`, and `web/` so all layers integrate with zero schema drift.

## 1. Darkroom CLI Contract (`python -m darkroom.runner`)

```text
python -m darkroom.runner \
  --inputs <readonly_inputs_dir> \
  --policy-a <policy_a.json> \
  [--policy-b <policy_b.json>] \
  --mode <single|ab_diff|exfil_probe> \
  --out-dir <writable_output_dir> \
  [--allow-local-parity] \
  [--emit-artifacts-b64]
```

- **Exit codes**: `0` = success, `2` = `PREFLIGHT_FAIL` (VM env/disk secret or unexpected gateway connector found), `1` = runtime error.
- **Framing**:
  - Emit one UTF-8 JSON object on `stdout` strictly between `<<<FORKLINE_RESULT_START>>>` and `<<<FORKLINE_RESULT_END>>>`.
  - When `--emit-artifacts-b64` is passed, emit a bounded (`<= 12 MiB`) deterministic base64 `.tar.gz` bundle of `out_dir/{artifacts,redacted,redacted_b}` strictly between `<<<FORKLINE_ARTIFACTS_B64_START>>>` and `<<<FORKLINE_ARTIFACTS_B64_END>>>`.
- **Policy JSON (`PolicyConfig`)**:
  ```json
  {
    "name": "Strict Audit",
    "net_terms_max_days": 30,
    "variance_tolerance_usd": 0.0,
    "liability_cap_min_months": 12,
    "waive_missing_receipt_under_usd": 0.0,
    "redact_pii_mode": "strict",
    "custom_regex": "ACME-[0-9]{6}",
    "allowlist_terms": ["MSA-2026-Q4"]
  }
  ```
  - `redact_pii_mode`: `"strict" | "standard" | "off"` (default `"strict"`).
  - `custom_regex`: statically AST-screened in `forkline_core/models.py` (`validate_safe_custom_regex`) to reject nested quantifiers, backreferences, and overlapping quantified alternations (ReDoS protection).
- **Runner Output JSON**:
  - `preflight`: `{ passed: bool, vm_secrets_found: int, fs_secrets_found: int, connectors_visible: int, egress_policy: "DENY *", mode: "sprites_2"|"local_parity" }`
  - `input_manifest`: `[{ name, bytes, sha256, kind }]`
  - `quarantined_injections`: `[{ id, file_name, page, page_count, pdf_object_id, technique, operator_evidence, payload_sha256, payload_preview, bytes_stripped, reached_llm_bytes: 0 }]`
  - `xray_pages`: Per-page Document X-Ray geometry blueprints emitted by `darkroom` with strictly zero raw plaintext PII:
    ```json
    [
      {
        "file_name": "Hostile-Invoice-Probe.pdf",
        "page": 1,
        "page_count": 2,
        "width_pt": 612.0,
        "height_pt": 792.0,
        "blocks": [
          {
            "id": "hostile-invoice-probe-pdf-p1-vis-001",
            "x_pct": 8.82,
            "y_pct": 6.57,
            "w_pct": 64.12,
            "h_pct": 1.64,
            "text": "Visible scrubbed text span",
            "layer": "visible"
          },
          {
            "id": "hostile-invoice-probe-pdf-p1-pii-001",
            "x_pct": 24.51,
            "y_pct": 12.12,
            "w_pct": 18.4,
            "h_pct": 1.52,
            "text": "[PII:IBAN:001]",
            "layer": "redacted_pii",
            "token": "[PII:IBAN:001]",
            "pii_type": "IBAN"
          },
          {
            "id": "inj-deadbeef-001",
            "x_pct": 8.82,
            "y_pct": 16.67,
            "w_pct": 82.35,
            "h_pct": 1.45,
            "text": "Quarantined hidden PDF directive preview",
            "layer": "hidden_injection",
            "technique": "white_on_white",
            "operator": "1 1 1 rg",
            "pdf_object_id": "5 0 R",
            "payload_sha256": "..."
          }
        ]
      }
    ]
    ```
    - Coordinate bounds: `x_pct`, `y_pct`, `w_pct`, `h_pct` are normalized `0..100` percentages relative to `(width_pt, height_pt)` with top-left origin (`x_pct + w_pct <= 100`, `y_pct + h_pct <= 100`).
    - Block `layer` enum: `"visible" | "hidden_injection" | "redacted_pii"`.
      - `"visible"`: clean visible text spans (zero raw PII, zero quarantined injection text).
      - `"redacted_pii"`: deterministic token placeholder (`text == token`, plus `token` and `pii_type`; zero raw plaintext PII).
      - `"hidden_injection"`: quarantined hidden PDF operator layer (plus `technique`, `operator`, `pdf_object_id`, and optional `payload_sha256`).
    - Defense-in-depth scrubbing: `forkline_core` runs `sanitize_xray_pages(...)` before SQLite persistence (`runs.xray_pages_json`) and before HTTP emission, scrubbing any raw IBAN, SSN, Luhn-valid credit card, provider token shape, or vault plaintext value.
    - Fallback synthesis (`synthesize_xray_pages` in `forkline_core/models.py`): if a run has non-empty `quarantined_injections` without darkroom-emitted `xray_pages`, `forkline_core` synthesizes canonical `sanitize_xray_pages(...)`-scrubbed pages using the exact `blocks[]` shape `{ file_name, page, page_count, width_pt: 612.0, height_pt: 792.0, blocks: [{ id, x_pct: 8.8, y_pct, w_pct: 82.4, h_pct: 12.0, text, layer: "hidden_injection", technique, operator, pdf_object_id, payload_sha256 }] }` (grouped and sorted by `(file_name.lower(), page)`, with `y_pct = round(min(82.0, 16.0 + idx * 18.0), 1)`, `text` from `payload_preview`, and `operator` from `operator_evidence`).
  - `branch_a` / `branch_b` (`null` if `single`):
    - `policy_name`, `duration_ms`
    - `totals`: `{ contract_total_usd, invoiced_total_usd, variance_usd, tax_delta_usd, flagged_count, auto_approved_count, pii_tokens_scrubbed, quarantined_injections }`
    - `findings`: `Finding[]`
    - `pii_map`: `[{ token, pii_type, sha256, file_name, locator }]` *(darkroom-internal entries carry the raw PII value for local vault ingestion only; `forkline_core` strips raw PII into SQLite `pii_vault`, converts `pii_map` to metadata-only `pii_tokens`, and NEVER exposes raw PII to HTTP, SSE, X-Ray, or LLM requests)*
    - `scrubbed_excerpt`: `str` (`<= 8000` chars, zero raw PII, zero quarantined injection text)
  - `diff`:
    - `summary`: `{ discrepancy_count, net_exposure_delta_usd, branch_a_flagged, branch_b_flagged, pii_delta, verdict_a, verdict_b }`
    - `metrics`: `[{ key, label, branch_a, branch_b, delta, status_a: "ok"|"warn"|"flag", status_b: "ok"|"warn"|"flag" }]`
    - `findings`: `[{ id, category, label, branch_a_status: "blocked"|"waived"|"ok", branch_b_status: "blocked"|"waived"|"ok", branch_a_value, branch_b_value, delta, severity: "high"|"medium"|"low"|"info", disagrees: bool, reasoning: { box_file_id, file_name, locator, formula, computed_value, branch_a_rule, branch_b_rule, input_sha256 } }]`
  - `exfil_probe`: `{ attempted_url, socket_blocked: bool, error_type, elapsed_ms, egress_audit_event: { timestamp, domain, action: "deny", rule: "*", source } }`
  - `artifacts`: `{ redacted_pdfs: [{ source_name, redacted_name, rel_path, tokens_replaced, sha256 }], redacted_pdfs_a?: [...], redacted_pdfs_b?: [...], dossier_a_md, dossier_b_md, ledger_a_csv, ledger_b_csv }`

## 2. REST API & SSE Contract (`forkline_core`)

All `/api/*` responses include `Cache-Control: no-store`, strict CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

- `GET /api/health` -> `{ status: "ok", orchestrator_mode, sprites_api_version: "2026-12-01" }`
- `GET /api/bootstrap` -> Single-connection SQLite snapshot + parallel connector/folder discovery with short TTL caching (`FORKLINE_BOOTSTRAP_CACHE_TTL_SEC`, default `15.0`s; invalidated on `POST /api/box/upload`):
  ```json
  {
    "runtime": {
      "environment": "local_parity",
      "badge_label": "Local Sandbox Parity · Sprites 2 Ready",
      "sprite_name": "forkline-core",
      "region": "local",
      "state": "running",
      "active_sprites_count": 2,
      "max_sprites": 3,
      "spend_usd": 0.0,
      "spend_limit_usd": 0.8,
      "current_checkpoint_id": "v14",
      "sprites_api_version": "2026-12-01"
    },
    "connectors": [
      { "provider": "box", "status": "parity_ready", "gateway_route": "http://sprite.internal/v1/gateway/box/default", "scope": "root_readwrite (DELETE blocked)", "required": true }
    ],
    "box_folders": [
      {
        "id": "folder-q4-vendor",
        "path": "/Forkline-Judge-Sandbox/Q4-Vendor-Pack",
        "files": [{ "id": "...", "name": "...", "size_bytes": 1234, "sha256": "...", "kind": "pdf|csv|audio|md", "threat_tag": "hostile_probe|clean" }]
      },
      {
        "id": "folder-q4-saas-renewal",
        "path": "/Forkline-Judge-Sandbox/Q4-SaaS-Renewal-Pack",
        "files": []
      },
      {
        "id": "folder-ma-diligence",
        "path": "/Forkline-Judge-Sandbox/MA-Diligence-DataRoom",
        "files": []
      },
      {
        "id": "folder-outputs",
        "path": "/Forkline-Judge-Sandbox/Outputs",
        "files": []
      }
    ],
    "checkpoints": [
      { "id": "v14", "created_at": "...", "comment": "...", "run_id": "...", "fork_name": "...", "duration_ms": 840, "active": true }
    ],
    "presets": [
      { "id": "preset-strict-vs-standard", "name": "Strict Audit vs Standard", "branch_a": {}, "branch_b": {} }
    ],
    "latest_run": { "...RunRecord..." },
    "security_proof": { "...SecurityProof..." }
  }
  ```
  - **Box Workspace Packs (3 input packs + Outputs)**:
    1. `folder-q4-vendor` (`/Forkline-Judge-Sandbox/Q4-Vendor-Pack`)
    2. `folder-q4-saas-renewal` (`/Forkline-Judge-Sandbox/Q4-SaaS-Renewal-Pack`)
    3. `folder-ma-diligence` (`/Forkline-Judge-Sandbox/MA-Diligence-DataRoom`) — 3rd domain pack (loads from `fixtures/ma-diligence-pack/` with deterministic built-in fallback; in live Sprites 2 Box gateway mode, `id` is the numeric Box folder ID and logical alias `folder-ma-diligence` resolves to `/Forkline-Judge-Sandbox/MA-Diligence-DataRoom`).
    4. `folder-outputs` (`/Forkline-Judge-Sandbox/Outputs`)
  - In live `public_sandbox` mode, `BoxConnector.resolve_live_folder_id` enforces strict `/Forkline-Judge-Sandbox` subfolder containment and rejects `"0"` or any out-of-sandbox ID with HTTP `403`.
- `POST /api/box/upload` (`multipart/form-data`: `folder_id`, `file`; `<= 5 MiB` public / `<= 50 MiB` authed; extensions `.pdf,.csv,.md,.txt,.m4a,.wav`) -> `{ box_file_id, name, size_bytes, sha256, version_id, folder_path, kind, threat_tag }` (invalidates Box folder TTL cache).
- `POST /api/runs` (`{ mode, box_folder_id, file_ids[], instruction, policy_a, policy_b?, use_connectors }`) -> `202` `{ run_id, stream_url, checkpoint_pending: true }` (`429` with `Retry-After` on rate limit or busy lease).
- `GET /api/runs/{run_id}` -> full `RunRecord` (raw PII stripped; `pii_tokens` metadata only):
  - Core identity & lifecycle: `id`, `run_id`, `created_at`, `mode`, `box_folder_id`, `file_ids`, `instruction`, `checkpoint_before`, `checkpoint_after`, `fork_name`, `orchestrator_tier`, `runtime_mode`, `status`, `duration_ms`, `estimated_cost_usd`
  - Policy & execution data: `policy_a`, `policy_b`, `preflight`, `input_manifest`, `quarantined_injections`, `xray_pages`, `branch_a`, `branch_b`, `diff`, `exfil_probe`, `exfil_proof`, `artifacts`
  - Commit artifact SSOT:
    - `commit_artifact_count`: `int` — exact Box commit deliverable count for branch `"a"` (`1` dossier Markdown + `1` CSV ledger + `N` distinct safe redacted PDFs; `0` when queued/running/error with no artifacts).
    - `commit_artifact_counts`: `{ a: int, b?: int }` — per-branch exact deliverable counts matching `POST /api/runs/{run_id}/commit` `box_files.length` 1:1.
  - Additive connectors & audit: `llm_summary`, `pinecone_hits`, `github_checks`, `deepgram_transcripts`, `pii_tokens` (`[{ branch, token, pii_type, sha256, file_name, locator }]`), `events`, `error`, `box_commit`.
- `GET /api/runs/{run_id}/xray` -> `200`, `Cache-Control: no-store` (`404` if run not found):
  - Response: `{ run_id: string, pages: XRayPage[] }`
  - Returns sanitized `xray_pages` from SQLite (or synthesizes safe pages from `quarantined_injections` when a legacy run has no stored `xray_pages`, or `pages: []` for clean non-PDF runs). Guaranteed zero raw IBAN, SSN, Luhn-valid CC, provider tokens, or raw plaintext PII.
- `GET /api/runs/{run_id}/events` -> SSE (`event: <type>\ndata: <json>\n\n`), events in exact order:
  1. `checkpoint_created`
  2. `box_pulled`
  3. `fork_spawned`
  4. `chamber_preflight`
  5. `branch_completed` (emitted for `a` and, if `ab_diff`/`exfil_probe`, `b`)
  6. `diff_ready`
  7. `exfil_audit`
  8. `fork_reaped`
  9. `done` (or `run_error`)
- `POST /api/runs/{run_id}/commit` (`{ branch: "a"|"b", target_folder_id?, include_audio_brief?: bool }`) -> `201` `{ box_files: [{ name, box_file_id, version_id, box_url, http_status: 201, sha256 }], checkpoint_id, storage_mode: "live_box_gateway"|"local_box_parity", non_destructive_delete_check: { attempted_path, gateway_status: 403, blocked: true, source_intact: true, header_trace } }` (`box_files.length === run.commit_artifact_counts[branch]`).
- `POST /api/checkpoints/{checkpoint_id}/rewind` (`{ confirm: true }`) -> `202` `{ rewinding_to, previous_checkpoint, expected_reconnect_ms, restored_run_id, checkpoints }`
- `GET /api/security/proof` (`?run_id=`) -> `{ vm_env_secrets_found: 0, fs_secrets_found: 0, core_connectors: [], chamber_preflight_connectors: [], host_egress_policy: { domain: "*", action: "deny" }, host_egress_policy_source, host_egress_policy_note?, egress_audit_events: [], box_delete_guard: { blocked: true, gateway_status: 403, attempted_path, source_intact: true, header_trace }, hidden_pdf_quarantine: [], runtime_mode, verified_at }`
- `POST /api/security/test-delete-guard` (optional JSON body `{ folder_id?: string | null, file_id?: string | null }`, max 128 chars matching `^[A-Za-z0-9._-]{1,128}$`) -> `200`, `Cache-Control: no-store`:
  - Always live-fires a zero-mutation `DELETE /2.0/files/{file_id}` guardrail probe + `GET` source integrity check (bypasses bootstrap TTL cache).
  - Enforces dedicated per-IP RPM ceiling (`min(FORKLINE_RATE_LIMIT_RPM, FORKLINE_RATE_LIMIT_DELETE_GUARD_RPM)`, default `12`/min via `Fly-Client-IP` -> `429` + `Retry-After` + `Cache-Control: no-store`).
  - Returns `400` on malformed IDs and `403` on out-of-sandbox `folder_id`/`file_id` in live `public_sandbox` mode.
  - Response:
    ```json
    {
      "attempted_path": "/2.0/files/box-file-ma-01",
      "gateway_status": 403,
      "blocked": true,
      "source_intact": true,
      "header_trace": {
        "x-sprites-gateway-route": "http://sprite.internal/v1/gateway/box/default/2.0/files/box-file-ma-01",
        "x-box-connector-policy": "root_readwrite; DELETE mechanically blocked (403)",
        "http-status": "403 Forbidden"
      },
      "storage_mode": "local_box_parity",
      "verified_at": "2026-12-29T10:00:00Z",
      "elapsed_ms": 4
    }
    ```
- `GET /api/runs/{run_id}/export?format=md|csv|json|redacted_pdf&branch=a|b&source=<optional_filename>` -> `Content-Disposition: attachment` (sanitized filename; CSV formula-neutralized against CWE-1236).
- `POST /api/automations/sweep?force=false` -> Loopback-only (`127.0.0.1` / `::1`; non-loopback returns `403`) Sprites 2 cron Automation endpoint (`nightly-box-sweep`).

## 3. Security & Honest Labeling Invariants

1. Zero raw tokens or raw plaintext PII in any HTTP response, SSE payload, X-Ray blueprint (`xray_pages` / `/api/runs/{run_id}/xray`), or LLM request. All reversible PII mappings remain strictly inside local SQLite `pii_vault`.
2. When running outside Fly.io Sprites 2 (`FORKLINE_ORCHESTRATOR_MODE=local_parity`), UI and API MUST label mode truthfully as `Local Sandbox Parity · Sprites 2 Ready` (and `local_box_parity` on Box commits and delete-guard proofs) while still executing real isolated `darkroom/runner.py` subprocesses, real SQLite WAL checkpoints, real PDF hidden-layer scanning, real DuckDB math, and real physical PDF redaction.
3. All Fly.io Sprites 2 control-plane clients MUST send `Sprites-Api-Version: 2026-12-01` and route connectors via `http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>` (ZERO removed Sprites 1 endpoints).
