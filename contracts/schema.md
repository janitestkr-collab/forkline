# Forkline Shared System Contract (v1.0)

This contract binds `darkroom/` (`W3-Chamber`), `forkline_core/` (`W3-Core`), and `web/` (`W3-UI`) so all three parallel branches integrate with zero schema drift.

## 1. Darkroom CLI Contract (`python -m darkroom.runner`)

```text
python -m darkroom.runner \
  --inputs <readonly_inputs_dir> \
  --policy-a <policy_a.json> \
  --policy-b <policy_b.json> \
  --mode <single|ab_diff|exfil_probe> \
  --out-dir <writable_output_dir> \
  [--allow-local-parity]
```

- **Exit codes**: `0` = success, `2` = `PREFLIGHT_FAIL` (VM secret or unexpected connector found), `1` = runtime error.
- **Framing**: Emit one UTF-8 JSON object on `stdout` strictly between:
  `<<<FORKLINE_RESULT_START>>>` and `<<<FORKLINE_RESULT_END>>>`.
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
- **Runner Output JSON**:
  - `preflight`: `{ passed: bool, vm_secrets_found: int, connectors_visible: int, egress_policy: "DENY *", mode: "sprites_2"|"local_parity" }`
  - `input_manifest`: `[{ name, bytes, sha256, kind }]`
  - `quarantined_injections`: `[{ id, file_name, page, pdf_object_id, technique, operator_evidence, payload_sha256, payload_preview, bytes_stripped, reached_llm_bytes: 0 }]`
  - `branch_a` / `branch_b` (`null` if `single`):
    - `policy_name`, `duration_ms`
    - `totals`: `{ contract_total_usd, invoiced_total_usd, variance_usd, tax_delta_usd, flagged_count, auto_approved_count, pii_tokens_scrubbed, quarantined_injections }`
    - `findings`: `Finding[]`
    - `pii_map`: `[{ token, pii_type, sha256, plaintext_local, file_name, locator }]` *(Note: `forkline_core` strips `plaintext_local` into SQLite `pii_vault` and NEVER exposes it to HTTP/SSE/LLM!)*
    - `scrubbed_excerpt`: `str` (`<= 8000` chars, zero raw PII, zero quarantined injection text)
  - `diff`:
    - `summary`: `{ discrepancy_count, net_exposure_delta_usd, branch_a_flagged, branch_b_flagged, pii_delta, verdict_a, verdict_b }`
    - `metrics`: `[{ key, label, branch_a, branch_b, delta, status_a: "ok"|"warn"|"flag", status_b: "ok"|"warn"|"flag" }]`
    - `findings`: `[{ id, category, label, branch_a_status: "blocked"|"waived"|"ok", branch_b_status: "blocked"|"waived"|"ok", branch_a_value, branch_b_value, delta, severity: "high"|"medium"|"low"|"info", disagrees: bool, reasoning: { box_file_id, file_name, locator, formula, computed_value, branch_a_rule, branch_b_rule, input_sha256 } }]`
  - `exfil_probe`: `{ attempted_url, socket_blocked: bool, error_type, elapsed_ms, egress_audit_event: { timestamp, domain, action: "deny", rule: "*", source } }`
  - `artifacts`: `{ redacted_pdfs: [{ source_name, redacted_name, rel_path, tokens_replaced, sha256 }], dossier_a_md, dossier_b_md, ledger_a_csv, ledger_b_csv }`

## 2. REST API & SSE Contract (`forkline_core`)

All JSON endpoints return `Cache-Control: no-store` on sensitive/mutating data.

- `GET /api/health` -> `{ status: "ok", orchestrator_mode, sprites_api_version: "2026-12-01" }`
- `GET /api/bootstrap` ->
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
- `POST /api/box/upload` (`multipart/form-data`: `folder_id`, `file`; `<= 5 MiB` public / `<= 50 MiB` authed; extensions `.pdf,.csv,.md,.txt,.m4a,.wav`) -> `{ box_file_id, name, size_bytes, sha256, version_id, folder_path, kind }`
- `POST /api/runs` (`{ mode, box_folder_id, file_ids[], instruction, policy_a, policy_b?, use_connectors }`) -> `202` `{ run_id, stream_url, checkpoint_pending: true }`
- `GET /api/runs/{run_id}` -> full `RunRecord` (PII `plaintext_local` stripped; `pii_tokens` metadata only!)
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
- `POST /api/runs/{run_id}/commit` (`{ branch: "a"|"b", target_folder_id?, include_audio_brief?: bool }`) -> `201` `{ box_files: [{ name, box_file_id, version_id, box_url, http_status: 201, sha256 }], checkpoint_id, storage_mode: "live_box_gateway"|"local_box_parity", non_destructive_delete_check: { attempted_path, gateway_status: 403, blocked: true, source_intact: true, header_trace } }`
- `POST /api/checkpoints/{checkpoint_id}/rewind` (`{ confirm: true }`) -> `202` `{ rewinding_to, previous_checkpoint, expected_reconnect_ms, restored_run_id, checkpoints }`
- `GET /api/security/proof` (`?run_id=`) -> `{ vm_env_secrets_found: 0, fs_secrets_found: 0, core_connectors: [], chamber_preflight_connectors: [], host_egress_policy: { domain: "*", action: "deny" }, egress_audit_events: [], box_delete_guard: { blocked: true, gateway_status: 403, attempted_path, source_intact: true, header_trace }, hidden_pdf_quarantine: [], runtime_mode, verified_at }`
- `GET /api/runs/{run_id}/export?format=md|csv|json|redacted_pdf&branch=a|b` -> `Content-Disposition: attachment` (sanitized filename; CSV formula-neutralized).

## 3. Security & Honest Labeling Invariants

1. Zero raw tokens or `plaintext_local` PII in any HTTP response, SSE payload, or LLM request.
2. When running outside Fly.io Sprites 2 (`FORKLINE_ORCHESTRATOR_MODE=local_parity`), UI and API MUST label mode truthfully as `Local Sandbox Parity · Sprites 2 Ready` (and `local_box_parity` on Box commits) while still executing real isolated `darkroom/runner.py` subprocesses, real SQLite WAL checkpoints, real PDF hidden-layer scanning, real DuckDB math, and real physical PDF redaction.
3. All Fly.io Sprites 2 control-plane clients MUST send `Sprites-Api-Version: 2026-12-01` and route connectors via `http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>` (ZERO Sprites 1 endpoints).
