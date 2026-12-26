#!/usr/bin/env bash
# Provision Sprite #2: `darkroom-base@v1` (Zero-TOCTOU Stopped Golden Template)
# - ZERO connector labels (`labels: []`)
# - Host-enforced egress lockdown (`DENY *`) baked BEFORE checkpoint `v1`
# - Strictly Sprites 2 (`flyctl >= v0.5.39` + `Sprites-Api-Version: 2026-12-01`)
# - Stopped immediately after checkpoint `v1` -> $0.00 active compute

set -euo pipefail
export MSYS_NO_PATHCONV=1

FLY_ORG="${FLY_ORG:?Set FLY_ORG to your Fly.io organization slug}"
SPRITES_TOKEN="${SPRITES_TOKEN:?Set SPRITES_TOKEN (fm2_...) for Sprites 2 control-plane calls}"
DARKROOM_SPRITE="${DARKROOM_SPRITE:-darkroom-base}"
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

echo "[1/7] Creating zero-label Sprite '${DARKROOM_SPRITE}' in org '${FLY_ORG}'..."
fly sprites create -o "${FLY_ORG}" "${DARKROOM_SPRITE}" \
  --max-cpus 2 \
  --max-ram-gb 4 \
  --skip-console

echo "[2/7] Installing deterministic darkroom OS & Python packages (before egress lockdown)..."
fly sprites exec -o "${FLY_ORG}" -s "${DARKROOM_SPRITE}" --timeout 5m -- bash -lc '
  set -euo pipefail
  sudo apt-get update -qq
  sudo apt-get install -y -qq sqlite3 python3-venv python3-pip
  mkdir -p /home/sprite/app /tmp/run
  python3 -m venv /home/sprite/venv
  /home/sprite/venv/bin/pip install --no-cache-dir -q duckdb pypdf pdfplumber reportlab pydantic
'

echo "[3/7] Pushing darkroom/ package via Sprites 2 file push..."
LOCAL_TAR_POSIX="${TMPDIR:-/tmp}/forkline-darkroom.tar.gz"
LOCAL_TAR_HOST="${LOCAL_TAR_POSIX}"
if command -v cygpath >/dev/null 2>&1; then
  LOCAL_TAR_HOST="$(cygpath -m "${LOCAL_TAR_POSIX}")"
fi
tar -czf "${LOCAL_TAR_POSIX}" -C "${REPO_ROOT}" darkroom pyproject.toml
MSYS_NO_PATHCONV=1 fly sprites file push -o "${FLY_ORG}" -s "${DARKROOM_SPRITE}" \
  "${LOCAL_TAR_HOST}" /tmp/forkline-darkroom.tar.gz
rm -f "${LOCAL_TAR_POSIX}"

fly sprites exec -o "${FLY_ORG}" -s "${DARKROOM_SPRITE}" --timeout 2m -- bash -lc '
  set -euo pipefail
  tar -xzf /tmp/forkline-darkroom.tar.gz -C /home/sprite/app
  rm -f /tmp/forkline-darkroom.tar.gz
  sudo chown -R sprite:sprite /home/sprite/app /home/sprite/venv
  sudo ln -sf /home/sprite/venv/bin/python3 /usr/local/bin/forkline-python
'

echo "[4/7] Locking private URL auth & 30s idle timeout..."
fly sprites config update -o "${FLY_ORG}" "${DARKROOM_SPRITE}" \
  --url-auth private \
  --idle-timeout 30s

echo "[5/7] Enforcing host-side Egress Policy DENY * (Sprites-Api-Version: ${SPRITES_API_VERSION})..."
curl -fsS -X POST "${SPRITES_API}/sprites/${DARKROOM_SPRITE}/policy/network" \
  -H "Authorization: Bearer ${SPRITES_TOKEN}" \
  -H "Sprites-Api-Version: ${SPRITES_API_VERSION}" \
  -H "Content-Type: application/json" \
  -d '{"rules":[{"domain":"*","action":"deny"}]}' >/dev/null

echo "[6/7] Creating golden template checkpoint..."
CP_RESP="$(curl -fsS -X POST "${SPRITES_API}/sprites/${DARKROOM_SPRITE}/checkpoint" \
  -H "Authorization: Bearer ${SPRITES_TOKEN}" \
  -H "Sprites-Api-Version: ${SPRITES_API_VERSION}" \
  -H "Content-Type: application/json" \
  -d '{"comment":"darkroom-base golden template v1 (labels:[], egress DENY *)"}')"
DARKROOM_CP_ID="$(parse_checkpoint_id "${CP_RESP}")"
echo "  -> Captured golden checkpoint ID: ${DARKROOM_CP_ID}"
echo "DARKROOM_CP_ID=${DARKROOM_CP_ID}"

echo "[7/7] Stopping '${DARKROOM_SPRITE}' so cold template burns \$0.00 active compute..."
curl -fsS -X POST "${SPRITES_API}/sprites/${DARKROOM_SPRITE}/stop" \
  -H "Authorization: Bearer ${SPRITES_TOKEN}" \
  -H "Sprites-Api-Version: ${SPRITES_API_VERSION}" >/dev/null

echo "DONE: ${DARKROOM_SPRITE}@${DARKROOM_CP_ID} provisioned, egress-locked (DENY *), zero labels, and stopped."
