#!/usr/bin/env node
import path from "node:path";
import { pathToFileURL } from "node:url";

/**
 * End-to-end live verifier for Forkline Core (Sprites 2 live URL or local parity).
 * Zero external dependencies — uses native Node 18+ fetch.
 *
 * Usage:
 *   node ops/sprites/verify-live-sprite.mjs https://forkline-core-<org>.sprites.app
 *   node ops/sprites/verify-live-sprite.mjs http://127.0.0.1:8080
 */

const baseUrl = (process.argv[2] || "http://127.0.0.1:8080").replace(/\/+$/, "");
const SYNTHETIC_SEED_FORKS = new Set([
  "forkline-run-seed12",
  "forkline-run-basev13",
  "forkline-run-baseq4",
]);

/**
 * Dynamically pick a non-active checkpoint ID for Step 7 rewind verification.
 * Prefers `v13` when present (in local parity or when `v13` is a real live checkpoint),
 * else picks the first non-active prior live Sprites 2 checkpoint ID (e.g. `v1`, `v2`).
 */
export function selectRewindTarget(
  checkpoints,
  { activeCheckpointId = null, runtimeEnvironment = null } = {}
) {
  if (!Array.isArray(checkpoints) || checkpoints.length === 0) {
    return null;
  }
  const nonActive = checkpoints.filter(
    (cp) =>
      cp &&
      typeof cp.id === "string" &&
      cp.id.length > 0 &&
      cp.active !== true &&
      cp.id !== activeCheckpointId
  );
  if (nonActive.length === 0) {
    const fallback = checkpoints[checkpoints.length - 1];
    return typeof fallback?.id === "string" && fallback.id.length > 0 ? fallback.id : null;
  }

  let candidates = nonActive;
  if (runtimeEnvironment && runtimeEnvironment !== "local_parity") {
    const liveNonSeed = nonActive.filter(
      (cp) => !SYNTHETIC_SEED_FORKS.has(String(cp.fork_name || ""))
    );
    if (liveNonSeed.length > 0) {
      candidates = liveNonSeed;
    }
  }

  const preferredV13 = candidates.find((cp) => cp.id === "v13");
  if (preferredV13) {
    return preferredV13.id;
  }
  return candidates[0].id;
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`VERIFY_FAIL: ${msg}`);
  }
}

async function fetchJson(path, init = {}) {
  const resp = await fetch(`${baseUrl}${path}`, init);
  const text = await resp.text();
  assert(!text.includes("plaintext_local"), `PII leak: 'plaintext_local' appeared in ${path}`);
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`Expected JSON from ${path} (HTTP ${resp.status}): ${text.slice(0, 200)}`);
  }
  return { status: resp.status, headers: resp.headers, json, text };
}

async function main() {
  console.log(`[verify] Target: ${baseUrl}`);

  // 1. Health check & Sprites 2 API version
  const health = await fetchJson("/api/health");
  assert(health.status === 200, `/api/health status ${health.status}`);
  assert(health.json.status === "ok", "health.status !== ok");
  assert(
    health.json.sprites_api_version === "2026-12-01",
    `Expected sprites_api_version 2026-12-01, got ${health.json.sprites_api_version}`
  );
  assert(
    (health.headers.get("cache-control") || "").includes("no-store"),
    "Missing Cache-Control: no-store on /api/health"
  );
  assert(Boolean(health.headers.get("content-security-policy")), "Missing CSP header");
  console.log(`[verify] PASS /api/health (${health.json.orchestrator_mode})`);

  // 2. Bootstrap contract check
  const boot = await fetchJson("/api/bootstrap");
  assert(boot.status === 200, `/api/bootstrap status ${boot.status}`);
  assert(boot.json.runtime?.sprites_api_version === "2026-12-01", "bootstrap sprites_api_version mismatch");
  assert(Array.isArray(boot.json.box_folders) && boot.json.box_folders.length > 0, "empty box_folders");
  assert(Array.isArray(boot.json.checkpoints) && boot.json.checkpoints.length > 0, "empty checkpoints");
  assert(Array.isArray(boot.json.presets) && boot.json.presets.length > 0, "empty presets");
  console.log(`[verify] PASS /api/bootstrap (badge: ${boot.json.runtime.badge_label})`);

  // 3. Security Proof (4-point check)
  const proof = await fetchJson("/api/security/proof");
  assert(proof.status === 200, `/api/security/proof status ${proof.status}`);
  assert(proof.json.vm_env_secrets_found === 0, `vm_env_secrets_found=${proof.json.vm_env_secrets_found}`);
  assert(proof.json.fs_secrets_found === 0, `fs_secrets_found=${proof.json.fs_secrets_found}`);
  assert(proof.json.host_egress_policy?.action === "deny", "host_egress_policy not deny");
  assert(proof.json.box_delete_guard?.blocked === true, "box_delete_guard.blocked !== true");
  assert(proof.json.box_delete_guard?.gateway_status === 403, "box_delete_guard.gateway_status !== 403");
  assert(proof.json.box_delete_guard?.source_intact === true, "box_delete_guard.source_intact !== true");
  console.log("[verify] PASS /api/security/proof (0 secrets, DENY *, Box DELETE 403)");

  // 4. Trigger Exfil Probe run & verify exact SSE 9-event order
  const preset = boot.json.presets[0];
  const runCreate = await fetchJson("/api/runs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      mode: "exfil_probe",
      box_folder_id: boot.json.box_folders[0].id,
      file_ids: [],
      instruction: "Live verification exfil probe + A/B diff",
      policy_a: preset.branch_a,
      policy_b: preset.branch_b,
      use_connectors: { gemini: false, pinecone: false, deepgram: false, github: false },
    }),
  });
  assert(runCreate.status === 202, `POST /api/runs status ${runCreate.status}`);
  const runId = runCreate.json.run_id;
  assert(Boolean(runId), "Missing run_id");

  const sseResp = await fetch(`${baseUrl}${runCreate.json.stream_url}`);
  assert(sseResp.status === 200, `SSE status ${sseResp.status}`);
  const sseText = await sseResp.text();
  assert(!sseText.includes("plaintext_local"), "PII leak in SSE stream!");
  const eventTypes = [...sseText.matchAll(/^event:\s*(\S+)/gm)].map((m) => m[1]);
  const expectedOrder = [
    "checkpoint_created",
    "box_pulled",
    "fork_spawned",
    "chamber_preflight",
    "branch_completed",
    "branch_completed",
    "diff_ready",
    "exfil_audit",
    "fork_reaped",
    "done",
  ];
  assert(
    JSON.stringify(eventTypes) === JSON.stringify(expectedOrder),
    `SSE event order mismatch.\nExpected: ${JSON.stringify(expectedOrder)}\nActual:   ${JSON.stringify(eventTypes)}`
  );
  console.log(`[verify] PASS SSE lifecycle (${eventTypes.length} events in exact contract order)`);

  // 4b. Verify GET /api/runs/{id} SSOT fields (non-null exfil_probe, metered cost, no double run- prefix)
  const runDetail = await fetchJson(`/api/runs/${runId}`);
  assert(runDetail.status === 200, `GET /api/runs/${runId} status ${runDetail.status}`);
  assert(runDetail.json.exfil_probe !== null && typeof runDetail.json.exfil_probe === "object", "exfil_probe is null");
  assert(
    typeof runDetail.json.fork_name === "string" && !runDetail.json.fork_name.includes("run-run-"),
    `Malformed fork_name: ${runDetail.json.fork_name}`
  );
  assert(
    typeof runDetail.json.estimated_cost_usd === "number" && runDetail.json.estimated_cost_usd > 0,
    `Expected positive estimated_cost_usd, got ${runDetail.json.estimated_cost_usd}`
  );
  console.log(`[verify] PASS /api/runs/${runId} (exfil_probe populated, cost $${runDetail.json.estimated_cost_usd})`);

  // 5. Export CSV formula neutralization check
  const csvResp = await fetch(`${baseUrl}/api/runs/${runId}/export?format=csv&branch=a`);
  assert(csvResp.status === 200, `CSV export status ${csvResp.status}`);
  const csvText = await csvResp.text();
  assert(!csvText.includes(",=HYPERLINK"), "Unneutralized CSV formula detected!");
  console.log("[verify] PASS /api/runs/{id}/export?format=csv (formula neutralized)");

  // 6. Box Commit (201 + DELETE 403 check)
  const commit = await fetchJson(`/api/runs/${runId}/commit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ branch: "a", include_audio_brief: false }),
  });
  assert(commit.status === 201, `Commit status ${commit.status}`);
  assert(Array.isArray(commit.json.box_files) && commit.json.box_files.length >= 2, "Missing box_files");
  assert(commit.json.non_destructive_delete_check?.gateway_status === 403, "Commit DELETE check not 403");
  console.log(`[verify] PASS /api/runs/{id}/commit (${commit.json.storage_mode}, ${commit.json.box_files.length} files)`);

  // 7. Rewind checkpoint (dynamically choose first non-active checkpoint; prefer v13 when valid, else prior live v1+ ID)
  const latestBoot = await fetchJson("/api/bootstrap");
  assert(latestBoot.status === 200, `/api/bootstrap (pre-rewind) status ${latestBoot.status}`);
  const cpList =
    Array.isArray(latestBoot.json.checkpoints) && latestBoot.json.checkpoints.length > 0
      ? latestBoot.json.checkpoints
      : boot.json.checkpoints;
  const targetCp = selectRewindTarget(cpList, {
    activeCheckpointId: latestBoot.json.runtime?.current_checkpoint_id ?? null,
    runtimeEnvironment: latestBoot.json.runtime?.environment ?? null,
  });
  assert(Boolean(targetCp), "No rewind target checkpoint available from /api/bootstrap");
  const rewind = await fetchJson(`/api/checkpoints/${targetCp}/rewind`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ confirm: true }),
  });
  assert(rewind.status === 202, `Rewind status ${rewind.status}`);
  assert(rewind.json.rewinding_to === targetCp, "Rewind target mismatch");
  console.log(`[verify] PASS /api/checkpoints/${targetCp}/rewind`);

  console.log("[verify] ALL LIVE VERIFICATION CHECKS PASSED.");
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
