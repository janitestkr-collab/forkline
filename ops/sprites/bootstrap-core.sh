#!/usr/bin/env bash
# Provision Sprite #1: `forkline-core` (Persistent Gateway Core, :8080, 30s Auto-Sleep)
# - Zero provider secrets inside VM (all calls route via http://sprite.internal/v1/gateway/...)
# - Hard spend cap: $0.80 inside Fly.io Free Plan $1.00 no-card credit
# - Host-enforced egress lockdown (`DENY *`), public `:8080` wake-on-request, cron sweep

set -euo pipefail
export MSYS_NO_PATHCONV=1

FLY_ORG="${FLY_ORG:?Set FLY_ORG to your Fly.io organization slug}"
SPRITES_TOKEN="${SPRITES_TOKEN:?Set SPRITES_TOKEN (fm2_...) for Sprites 2 control-plane calls}"
CORE_SPRITE="${CORE_SPRITE:-forkline-core}"
ORCHESTRATOR_MODE="${FORKLINE_ORCHESTRATOR_MODE:-custom_api}"
SPEND_LIMIT_USD="${FORKLINE_SPEND_LIMIT_USD:-0.80}"
DARKROOM_CP_ID="${DARKROOM_CP_ID:-${FORKLINE_DARKROOM_CHECKPOINT:-v1}}"
SPRITES_API="https://api.sprites.dev/v1"
SPRITES_API_VERSION="2026-12-01"
REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"

parse_checkpoint_id() {
  local raw="$1"
  local parsed=""
  local py
  for py in python3 python; do
    if command -v "${py}" >/dev/null 2>&1; then
      parsed="$(printf '%s' "${raw}" | "${py}" -c 'import sys,json; d=json.load(sys.stdin); print(d.get("id") or "")' 2>/dev/null || true)"
      if [[ -n "${parsed}" ]]; then
        printf '%s' "${parsed}"
        return 0
      fi
    fi
  done
  if command -v node >/dev/null 2>&1; then
    parsed="$(printf '%s' "${raw}" | node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8")); process.stdout.write(String(d.id||""));' 2>/dev/null || true)"
    if [[ -n "${parsed}" ]]; then
      printf '%s' "${parsed}"
      return 0
    fi
  fi
  printf 'v1'
}

echo "[1/8] Creating Sprite '${CORE_SPRITE}' with label 'forkline-core'..."
fly sprites create -o "${FLY_ORG}" "${CORE_SPRITE}" \
  --label forkline-core \
  --max-cpus 2 \
  --max-ram-gb 4 \
  --skip-console

echo "[2/8] Installing lean Python runtime for forkline_core..."
fly sprites exec -o "${FLY_ORG}" -s "${CORE_SPRITE}" --timeout 4m -- bash -lc '
  set -euo pipefail
  mkdir -p /home/sprite/app /home/sprite/data
  python3 -m venv /home/sprite/venv
  /home/sprite/venv/bin/pip install --no-cache-dir -q \
    fastapi uvicorn httpx pydantic python-multipart pypdf reportlab
'

echo "[3/8] Verifying built static SPA bundle & pushing forkline_core/..."
if [[ ! -f "${REPO_ROOT}/forkline_core/static/index.html" ]]; then
  echo "ERROR: ${REPO_ROOT}/forkline_core/static/index.html not found. Build web/ SPA before packaging." >&2
  exit 1
fi
TAR_ITEMS=(forkline_core contracts pyproject.toml)
LOCAL_TAR_POSIX="${TMPDIR:-/tmp}/forkline-core.tar.gz"
LOCAL_TAR_HOST="${LOCAL_TAR_POSIX}"
if command -v cygpath >/dev/null 2>&1; then
  LOCAL_TAR_HOST="$(cygpath -m "${LOCAL_TAR_POSIX}")"
fi
tar -czf "${LOCAL_TAR_POSIX}" -C "${REPO_ROOT}" "${TAR_ITEMS[@]}"
MSYS_NO_PATHCONV=1 fly sprites file push -o "${FLY_ORG}" -s "${CORE_SPRITE}" \
  "${LOCAL_TAR_HOST}" /tmp/forkline-core.tar.gz
rm -f "${LOCAL_TAR_POSIX}"

fly sprites exec -o "${FLY_ORG}" -s "${CORE_SPRITE}" --timeout 2m -- bash -lc '
  set -euo pipefail
  tar -xzf /tmp/forkline-core.tar.gz -C /home/sprite/app
  rm -f /tmp/forkline-core.tar.gz
  sudo chown -R sprite:sprite /home/sprite/app /home/sprite/data /home/sprite/venv
'

echo "[4/8] Registering Sprites 2 HTTP service on :8080 (darkroom checkpoint: ${DARKROOM_CP_ID:-v1})..."
fly sprites services register -o "${FLY_ORG}" -s "${CORE_SPRITE}" http \
  --port 8080 \
  --protocol http \
  --restart always -- \
  env FORKLINE_ORCHESTRATOR_MODE="${ORCHESTRATOR_MODE}" \
      FORKLINE_DATA_DIR="/home/sprite/data" \
      FORKLINE_SPRITE_NAME="${CORE_SPRITE}" \
      FORKLINE_DARKROOM_CHECKPOINT="${DARKROOM_CP_ID:-v1}" \
      PYTHONPATH="/home/sprite/app" \
  /home/sprite/venv/bin/uvicorn forkline_core.main:app --host 0.0.0.0 --port 8080

echo "[5/8] Setting public wake-on-request URL auth, 30s idle timeout, and \$${SPEND_LIMIT_USD} spend cap..."
fly sprites config update -o "${FLY_ORG}" "${CORE_SPRITE}" \
  --url-auth public \
  --idle-timeout 30s
fly sprites spend-limit set -o "${FLY_ORG}" "${CORE_SPRITE}" "${SPEND_LIMIT_USD}"

echo "[6/8] Locking host-side egress policy DENY * (Connectors still route via sprite.internal)..."
curl -fsS -X POST "${SPRITES_API}/sprites/${CORE_SPRITE}/policy/network" \
  -H "Authorization: Bearer ${SPRITES_TOKEN}" \
  -H "Sprites-Api-Version: ${SPRITES_API_VERSION}" \
  -H "Content-Type: application/json" \
  -d '{"rules":[{"domain":"*","action":"deny"}]}' >/dev/null

echo "[7/8] Registering Sprites 2 cron Automation 'nightly-box-sweep' (sleep_if_woken: true)..."
curl -fsS -X PUT "${SPRITES_API}/sprites/${CORE_SPRITE}/automations/nightly-box-sweep" \
  -H "Authorization: Bearer ${SPRITES_TOKEN}" \
  -H "Sprites-Api-Version: ${SPRITES_API_VERSION}" \
  -H "Content-Type: application/json" \
  -d '{
    "schedule": "0 3,15 * * *",
    "sleep_if_woken": true,
    "command": ["curl", "-fsS", "-X", "POST", "http://127.0.0.1:8080/api/automations/sweep"]
  }' >/dev/null

echo "[8/8] Creating baseline checkpoint & fetching public URL..."
CORE_CP_RESP="$(curl -fsS -X POST "${SPRITES_API}/sprites/${CORE_SPRITE}/checkpoint" \
  -H "Authorization: Bearer ${SPRITES_TOKEN}" \
  -H "Sprites-Api-Version: ${SPRITES_API_VERSION}" \
  -H "Content-Type: application/json" \
  -d '{"comment":"forkline-core initial production baseline"}')"
CORE_CP_ID="$(parse_checkpoint_id "${CORE_CP_RESP}")"
echo "  -> Captured core baseline checkpoint ID: ${CORE_CP_ID}"
echo "CORE_CP_ID=${CORE_CP_ID}"

LIVE_URL="$(fly sprites url -o "${FLY_ORG}" "${CORE_SPRITE}")"
echo "DONE: Forkline Core live at ${LIVE_URL} (checkpoint ${CORE_CP_ID}, darkroom ${DARKROOM_CP_ID:-v1}, 0 VM secrets, spend-limit \$${SPEND_LIMIT_USD}, 30s idle auto-sleep)."
