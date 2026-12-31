# Forkline with one reserved analysis Sprite

This deployment uses the Sprites 2 Custom API gateway to run the document parser on a second VM. Box is simulated on the core. No public route accepts an exec command, a worker name, a filesystem path or a checkpoint to restore on the worker.

## Before connecting

Use an existing private, disposable `darkroom-base` with a verified `v1` checkpoint. **Every analysis discards all worker changes since v1**, including on errors. Reserve this Sprite exclusively for Forkline. Keep an unverified template offline. Do not run `deploy-forkline.ps1` or either provisioning script against this pair.

* Inspect monthly limits and remaining no-card credit before any authorized test. Keep `forkline-core` at USD 0.65 and `darkroom-base` at USD 0.10. [Per-Sprite limits](https://docs.fly.io/sprites/sprites-2/spend-limits) are delayed, reset monthly UTC and exclude cold storage. The [Free plan](https://docs.fly.io/about/free-plan) has a separate one-time USD 1 credit lasting seven days. Stop if credit, eligibility or limits cannot be confirmed. No card, extra Machine, new Sprite, cron or paid provider is required.
* Worker settings must be `backend=sprites_2`, no labels, URL auth `sprite`, no public endpoints, no granted connectors, services or scheduled jobs, and exactly one host rule `{"domain":"*","action":"deny"}`. Check the current policy because checkpoint restore does not reset policy or labels. Use a 30-second idle timeout on both Sprites. Core keeps its own egress policy and label `forkline-core`.
* The existing checkpoint must contain trusted `darkroom/` at `/home/sprite/app` and a compatible Python 3.12+ environment at `/home/sprite/venv/bin/python3` with DuckDB, pypdf, pdfplumber, reportlab and pydantic. Verify the installed code matches the reviewed runner. The wrapper ships with Core. Never copy the connector credential to either Sprite.

## Custom API setup for the operator

Use a short-lived [scoped credential](https://docs.fly.io/sprites/sprites-2/scoped-tokens) limited to the existing worker ID via `sprites={"darkroom-base":["read","exec","fs","restore","stop"]}`. File writes require exec. No wildcard, create, fork, destroy, update, checkpoint, token administration or Core access. The exec capability is powerful. Anyone controlling the authorized Core can exercise it on the reserved VM. Keep Core private while verifying and restrict who can launch code there.

Use [Custom API](https://docs.fly.io/sprites/concepts/connectors) with a unique name, `base_api_url=https://api.sprites.dev` (no trailing `/v1`), `auth_method=header`, `auth_header_prefix=Bearer` and absolute test URL `https://api.sprites.dev/v1/sprites/darkroom-base`. Have the operator supply the scoped credential directly to Fly. Saving a duplicate name overwrites that connector. Check the [test response](https://docs.fly.io/sprites/api/connectors/test-a-custom-api-connector) for `result.status=ok` even on HTTP 200. Apply the following access policy through the Connectors API. The dashboard alone may not expose path restrictions.

```json
{
  "allow_all": false,
  "name_prefix": "forkline-core",
  "sprite_labels": ["forkline-core"],
  "allowed_endpoints": [
    "/v1/sprites/darkroom-base",
    "/v1/sprites/darkroom-base/policy/network",
    "/v1/sprites/darkroom-base/restore",
    "/v1/sprites/darkroom-base/fs/write",
    "/v1/sprites/darkroom-base/exec",
    "/v1/sprites/darkroom-base/stop"
  ]
}
```

Ensure no other Sprite matches both conditions. From an authorized Core, use `sprite-env connectors find api.sprites.dev` to confirm the exact connected ID and `gateway_base_url`. Requests must use `http://sprite.internal/v1/gateway/custom_api/<ID>/v1/sprites/darkroom-base` with `Sprites-Api-Version: 2026-12-01` and no client Authorization header. Verify GET returns the correct worker metadata and policy through the gateway. The public [API description](https://api.sprites.dev/openapi.json?version=2026-12-01) does not guarantee that Custom API permits this upstream host or forwards this header. Stop on a rejected host, scope or version. Do not widen credentials or bypass gateway policy.

## Core package and service

From the reviewed commit build the SPA with `cd web && npm ci && npm run build`. Package only tracked `forkline_core/`, `fixtures/`, `contracts/`, `pyproject.toml` and the built `web/dist/`. Place these under `/home/sprite/app` on Core with the SPA at `/home/sprite/app/web/dist`. Exclude local runtime data, dependency caches, test doubles and secrets. Use a Python 3.12+ environment with FastAPI, uvicorn, httpx, pydantic, python-multipart, pypdf and reportlab. Keep the dedicated data directory separate from previous installations.

The following example replaces the HTTP service **only after deployment approval**. Substitute the actual non-secret connection ID. Exactly one Core process must own the shared chamber lock.

```sh
fly sprites services register -s forkline-core http --port 8080 --protocol http \
  --cwd /home/sprite/app --restart always \
  --env FORKLINE_ORCHESTRATOR_MODE=custom_api \
  --env FORKLINE_BOX_MODE=local_box_parity \
  --env FORKLINE_STATIC_WORKER_NAME=darkroom-base \
  --env FORKLINE_DARKROOM_CHECKPOINT=v1 \
  --env FORKLINE_CUSTOM_API_CONN_ID=REPLACE_WITH_CONNECTION_ID \
  --env FORKLINE_DATA_DIR=/home/sprite/forkline-sessions \
  --env FORKLINE_STATIC_DIR=/home/sprite/app/web/dist \
  --env FORKLINE_SPEND_LIMIT_USD=0.65 \
  -- /home/sprite/venv/bin/uvicorn forkline_core.main:app --host 0.0.0.0 --port 8080 --workers 1
```

The UI starts with sample folders and no completed run. HTTP-only session cookies isolate each visitor's SQLite history, uploads, exports and guard checks. Use HTTPS and synthetic files only. Sessions expire after one idle hour, with cleanup on subsequent requests. The app limits the deployment to ten requested analyses per hour by default. Each input is limited to 5 MiB, each pack to 16 MiB, final exec output to 10 MiB and analysis to 45 seconds.

## Acceptance on an authorized private deployment

1. Open a fresh session. Confirm simulated Box storage and the exact worker host policy. No analysis should start just from visiting.
2. Run the vendor sample and a modified pack. Change a variance threshold or an invoice, compare both branches and confirm the manifest and result change. Confirm the gateway carried the input archive and a fixed runner invocation, not just a discovery call.
3. Check that the NDJSON stream ends in `exec` with `exit_status=0`, complete output and matching digests. A worker-side DNS refusal on `.invalid` alone cannot prove a firewall event. Verify the terminal `restore` and `sprite_stopped` events and the subsequent metadata read with `status=cold` and `current_checkpoint_id=v1`. No fork was created or deleted. If cleanup fails, keep the worker offline and verify reset before restarting Core.
4. Save branch B locally, compare downloaded file hashes to the receipt, run the simulated DELETE 403 check, then rewind to a prior result. Rewind never restores another visitor's VM or rolls back uploads. A second browser context must see neither the upload nor the first session's run or exports.
5. Keep private until all checks pass. Never claim a Box API call, a real Box denial, a disposable per-run VM or a host audit event from this mode. The historical Box-specific verifier does not validate this deployment.
