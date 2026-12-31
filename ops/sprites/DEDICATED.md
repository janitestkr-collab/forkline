# Private document service on two Sprites

Use only the existing Core and worker. Neither application holds a Fly credential. The Custom API connector calls an authenticated document service, never the Sprites management API. Box storage and the DELETE 403 exercise are local simulations. The UI can select earlier results from the same session. It cannot restore disks or delete a Sprite.

## Preflight and rollback

* Verify the [billing plan](https://docs.fly.io/about/free-plan), remaining credit, expiry, [spend limits](https://docs.fly.io/sprites/sprites-2/spend-limits) and both private services before starting. Use USD 0.65 on Core and USD 0.10 on the worker. Limits are delayed, reset monthly and exclude cold storage. Stop if credits or limits cannot be confirmed. Session costs in the console are estimates.
* Require `sprites_2`, a 30-second idle timeout, URL auth `sprite`, private access `admins`, no other HTTP ports, grants or scheduled jobs. The only Core label must be `forkline-core`. The worker must have no labels, no visible connectors and exactly one network rule `{"domain":"*","action":"deny"}`. Check the rule separately as operator. The service cannot inspect the control plane.
* Verify ownership, absence of unrelated work and existing processes, and keep the original worker checkpoint `v1`. Record a recovery checkpoint on both Sprites before replacing anything. Verify via the checkpoint list. No deployment or analysis requires restoring a checkpoint. Preserve prior release directories and data. On failure stop the service, investigate and re-register the previous definition only with authorization. A disk restore discards later changes.
* Do not run the legacy provisioning scripts for this topology. They can overwrite budgets or switch the deployment to a different execution mode.

## Worker

Copy tracked `darkroom/*.py`, `forkline_core/__init__.py` and `forkline_core/models.py` into a fresh private release directory. Use a verified Python 3.12+ environment with DuckDB, pypdf, pdfplumber, reportlab and pydantic. Verify file hashes after unpacking. Register the worker's authenticated [http service](https://docs.fly.io/sprites/concepts/services) on port 8080 with that release as cwd and the fixed argv `/home/sprite/venv/bin/python3 -B -m darkroom.service`. Never attach a credential or enable public access.

* `GET /health` checks gateway visibility and returns the protocol identifier, readiness and number of remaining workspaces.
* `POST /analyze` accepts JSON labeled `forkline.analysis.v1` with a unique request ID, mode, two validated policy objects and named documents containing base64 bytes and SHA-256 hashes. Paths, arbitrary commands, URL inputs and unknown fields are rejected. Documents are processed before redaction. Use synthetic files only.
* A single request owns a private directory on memory-backed storage. Up to 24 files, 5 MiB each and 16 MiB combined are accepted. Encoded requests are capped at 23 MiB and responses at 10 MiB. The job has a 40-second timeout and Linux process limits. On failure, process-group termination and temporary directory cleanup run before the response. Startup removes stale jobs in the service's own directory.
* The worker has no log of request bodies, headers or analysis results. A successful response includes the exact request digest, the document manifest, the analysis, the artifact bundle, per-file hashes and confirmation that the workspace was removed. Core verifies these before publishing results. A timeout or failed check must not trigger a local substitute.

## Custom API

Use the [Sprites API](https://api.sprites.dev/openapi.json?version=2026-12-01) with `Sprites-Api-Version: 2026-12-01` as operator, outside both Sprites. Use only `POST /v1/tokens/attenuate` on the existing signed-in Sprites macaroon. Set a short positive integer TTL ending before the authorized cutoff. Never create a root or put credentials into commands, files, logs, the repository, application environments or the VMs.

| Field | Value |
| --- | --- |
| sprites | `{"darkroom-base":["proxy"]}` |
| services | `{"http":[8080]}` |
| privileges | `["service.proxy"]` |
| max_sprites, mint_ttl | `0` for both |

Verify the [scope](https://docs.fly.io/sprites/sprites-2/scoped-tokens) through `GET /v1/tokens/self`, including the resolved single Sprite ID, exact actions, service, expiry and zero child TTL. Confirm metadata, network policy, token and organization connector access are denied and no Sprite is listed. Use the exact authenticated HTTPS URL from the worker's metadata. Never point it at the management API, a redirect or a relay.

Test `GET /health` with the [Custom API connector test](https://docs.fly.io/sprites/api/2026-12-01/connectors/test-a-custom-api-connector). A 502 can mean nothing is listening. Require HTTP 200 *and* `result.status=ok`. Stop on a host rejection. Verify no duplicate connection exists before creating one. A duplicate name can overwrite an existing credential. Store the narrowed credential only in Fly's [connector](https://docs.fly.io/sprites/concepts/connectors), with header authentication, Bearer prefix and this policy.

```json
{
  "allow_all": false,
  "name_prefix": "forkline-core",
  "sprite_labels": ["forkline-core"],
  "allowed_endpoints": ["/health", "/analyze"]
}
```

Verify that only Core matches. From Core, check the ID against `http://sprite.internal/v1/gateway/list`. Require health 200, zero workspaces, and HTTP 403 on an unlisted path through `http://sprite.internal/v1/gateway/custom_api/<ID>/`. Core never supplies Authorization and does not follow redirects.

## Core

Build the SPA with `cd web && npm ci && npm run build`. Package only the tracked Python modules in `forkline_core/`, the fixture packs and `web/dist/`. Verify the installed release. Use a Python environment with FastAPI, uvicorn, httpx, pydantic, python-multipart, pypdf and reportlab. Configure the existing private http service to run one process on port 8080 from the release directory.

```text
FORKLINE_ORCHESTRATOR_MODE=custom_api
FORKLINE_BOX_MODE=local_box_parity
FORKLINE_STATIC_WORKER_NAME=darkroom-base
FORKLINE_CUSTOM_API_CONN_ID=<verified document connector ID>
FORKLINE_DATA_DIR=<private deployment-specific directory outside the release>
FORKLINE_STATIC_DIR=<release>/web/dist
FORKLINE_SPEND_LIMIT_USD=0.65
```

Use `/home/sprite/venv/bin/python3 -B -m uvicorn forkline_core.main:app --host 0.0.0.0 --port 8080 --workers 1 --no-access-log --log-level warning`. New browser sessions start with samples and no completed run. Each visitor has separate SQLite history, uploads, saved files and guard checks. Idle sessions expire after one hour and are collected on subsequent activity or startup. Ten analysis submissions per hour are allowed across the deployment.

## Acceptance

1. Confirm anonymous JSON requests to both URLs return 401 without redirects. Check private settings, the worker network rule and both checkpoint inventories again.
2. Run a sample A/B comparison and a new synthetic ledger with different values. Compare input hashes, request IDs, totals and branch findings. Match saved and downloaded bytes against their hashes for both branches. Confirm the worker sees zero connectors or provider secrets.
3. Verify the simulated Box receipt, simulated DELETE 403 and session rewind. A second browser session must receive 404 for the first session's run, stream and exports.
4. Verify no job directories remain, then stop both Sprites cold and confirm the control-plane states and metered spend. A socket refusal is an observation, not a host audit record. Leave access private. After the delegated credential expires, a new authorized connection decision is required.
