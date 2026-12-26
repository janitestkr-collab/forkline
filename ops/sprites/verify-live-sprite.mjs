#!/usr/bin/env node
import path from "node:path";
import { pathToFileURL } from "node:url";

/**
 * End-to-end live verifier for Forkline Core v2.0 (Sprites 2 live URL or local parity).
 * Zero external dependencies — uses native Node 18+ fetch.
 *
 * Usage:
 *   node ops/sprites/verify-live-sprite.mjs https://forkline-core-<org>.sprites.app
 *   node ops/sprites/verify-live-sprite.mjs http://127.0.0.1:8080
 */

const baseUrl = (process.argv[2] || "http://127.0.0.1:8080").replace(/\/+$/, "");
const FORBIDDEN_PII_KEY = ["plaintext", "local"].join("_");
const SYNTHETIC_SEED_FORKS = new Set([
  "forkline-run-seed12",
  "forkline-run-basev13",
  "forkline-run-baseq4",
]);
const VALID_XRAY_LAYERS = new Set(["visible", "hidden_injection", "redacted_pii"]);
const OPAQUE_ID_KEYS = new Set([
  "id",
  "sha256",
  "file_sha256",
  "payload_sha256",
  "input_sha256",
  "pdf_object_id",
  "box_file_id",
]);
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/;
const IBAN_SPACED_RE = /\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/;
const IBAN_COMPACT_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/;
const CARD_CANDIDATE_RE = /(?<![A-Za-z0-9_-])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9])/g;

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

/**
 * Locate the 3rd Box workspace pack (`folder-ma-diligence` / `/Forkline-Judge-Sandbox/MA-Diligence-DataRoom`)
 * across both local parity logical IDs and live Sprites 2 numeric Box folder IDs.
 */
export function findMaDiligencePack(boxFolders) {
  if (!Array.isArray(boxFolders)) {
    return null;
  }
  return (
    boxFolders.find((folder) => {
      if (!folder || typeof folder !== "object") {
        return false;
      }
      if (folder.id === "folder-ma-diligence") {
        return true;
      }
      const normPath = String(folder.path || "").replace(/\/+$/, "").toLowerCase();
      return (
        normPath === "/forkline-judge-sandbox/ma-diligence-dataroom" ||
        normPath.endsWith("/ma-diligence-dataroom")
      );
    }) || null
  );
}

/**
 * Validate credit-card candidates using the Luhn checksum (13..19 digits, non-uniform).
 */
export function isLuhnValid(candidate) {
  const digits = String(candidate || "").replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  if (new Set(digits).size === 1) {
    return false;
  }
  let sum = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let val = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      val *= 2;
      if (val > 9) {
        val -= 9;
      }
    }
    sum += val;
  }
  return sum % 10 === 0;
}

/**
 * Recursively scan a parsed JSON payload for forbidden raw IBAN, SSN, Luhn-valid CC,
 * or forbidden PII vault field leaks. Returns `{ kind, path }[]` without echoing raw values.
 */
export function findRawPiiPatterns(value, currentPath = "$", parentKey = "") {
  const findings = [];
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      findings.push(...findRawPiiPatterns(value[i], `${currentPath}[${i}]`, parentKey));
    }
    return findings;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (k.toLowerCase() === FORBIDDEN_PII_KEY) {
        findings.push({ kind: "FORBIDDEN_PII_KEY", path: `${currentPath}.${k}` });
        continue;
      }
      findings.push(...findRawPiiPatterns(v, `${currentPath}.${k}`, k));
    }
    return findings;
  }
  if (typeof value === "string") {
    if (value.toLowerCase().includes(FORBIDDEN_PII_KEY)) {
      findings.push({ kind: "FORBIDDEN_PII_KEY", path: currentPath });
    }
    if (OPAQUE_ID_KEYS.has(parentKey)) {
      return findings;
    }
    if (SSN_RE.test(value)) {
      findings.push({ kind: "SSN", path: currentPath });
    }
    if (IBAN_SPACED_RE.test(value) || IBAN_COMPACT_RE.test(value)) {
      findings.push({ kind: "IBAN", path: currentPath });
    }
    for (const match of value.matchAll(CARD_CANDIDATE_RE)) {
      if (isLuhnValid(match[0])) {
        findings.push({ kind: "CC", path: currentPath });
        break;
      }
    }
  }
  return findings;
}

function isNormalizedPct(num) {
  return typeof num === "number" && Number.isFinite(num) && num >= 0 && num <= 100;
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`VERIFY_FAIL: ${msg}`);
  }
}

/**
 * Validate GET /api/runs/{run_id}/xray payload structure, normalized 0..100 geometry,
 * allowed layer values, and zero raw IBAN/SSN/CC patterns.
 */
export function validateXRayPayload(payload, expectedRunId, { requireNonEmpty = false } = {}) {
  assert(payload && typeof payload === "object", "X-Ray payload must be a JSON object");
  assert(
    payload.run_id === expectedRunId,
    `X-Ray run_id mismatch: expected ${expectedRunId}, got ${payload.run_id}`
  );
  assert(Array.isArray(payload.pages), "X-Ray pages must be an array");
  if (requireNonEmpty) {
    assert(payload.pages.length > 0, "Expected non-empty X-Ray pages for PDF/quarantined run");
  }

  for (let i = 0; i < payload.pages.length; i += 1) {
    const page = payload.pages[i];
    const pLoc = `pages[${i}]`;
    assert(page && typeof page === "object", `${pLoc} must be an object`);
    assert(
      typeof page.file_name === "string" && page.file_name.length > 0,
      `${pLoc}.file_name must be a non-empty string`
    );
    assert(
      typeof page.page === "number" && Number.isFinite(page.page) && page.page >= 0,
      `${pLoc}.page must be a non-negative number`
    );
    assert(
      typeof page.page_count === "number" &&
        Number.isFinite(page.page_count) &&
        page.page_count >= 1,
      `${pLoc}.page_count must be >= 1`
    );
    assert(
      typeof page.width_pt === "number" && Number.isFinite(page.width_pt) && page.width_pt > 0,
      `${pLoc}.width_pt must be > 0`
    );
    assert(
      typeof page.height_pt === "number" && Number.isFinite(page.height_pt) && page.height_pt > 0,
      `${pLoc}.height_pt must be > 0`
    );

    const hasBlocks = Array.isArray(page.blocks);
    const hasFallbackRegions = Array.isArray(page.hidden_regions);
    assert(
      hasBlocks || hasFallbackRegions,
      `${pLoc} must include blocks[] (or fallback hidden_regions[])`
    );

    if (hasBlocks) {
      for (let j = 0; j < page.blocks.length; j += 1) {
        const blk = page.blocks[j];
        const bLoc = `${pLoc}.blocks[${j}]`;
        assert(blk && typeof blk === "object", `${bLoc} must be an object`);
        assert(typeof blk.id === "string" && blk.id.length > 0, `${bLoc}.id missing`);
        assert(isNormalizedPct(blk.x_pct), `${bLoc}.x_pct out of 0..100 range`);
        assert(isNormalizedPct(blk.y_pct), `${bLoc}.y_pct out of 0..100 range`);
        assert(isNormalizedPct(blk.w_pct), `${bLoc}.w_pct out of 0..100 range`);
        assert(isNormalizedPct(blk.h_pct), `${bLoc}.h_pct out of 0..100 range`);
        assert(typeof blk.text === "string", `${bLoc}.text must be a string`);
        assert(
          VALID_XRAY_LAYERS.has(blk.layer),
          `${bLoc}.layer '${blk.layer}' not in visible|hidden_injection|redacted_pii`
        );
      }
    } else {
      for (let j = 0; j < page.hidden_regions.length; j += 1) {
        const reg = page.hidden_regions[j];
        const rLoc = `${pLoc}.hidden_regions[${j}]`;
        assert(reg && typeof reg === "object", `${rLoc} must be an object`);
        assert(isNormalizedPct(reg.x_pct), `${rLoc}.x_pct out of 0..100 range`);
        assert(isNormalizedPct(reg.y_pct), `${rLoc}.y_pct out of 0..100 range`);
        assert(isNormalizedPct(reg.w_pct), `${rLoc}.w_pct out of 0..100 range`);
        assert(isNormalizedPct(reg.h_pct), `${rLoc}.h_pct out of 0..100 range`);
        assert(reg.reached_llm_bytes === 0, `${rLoc}.reached_llm_bytes must be 0`);
      }
    }
  }

  const piiLeaks = findRawPiiPatterns(payload);
  assert(
    piiLeaks.length === 0,
    `Raw PII pattern detected in X-Ray response: ${piiLeaks
      .map((f) => `${f.kind}@${f.path}`)
      .join(", ")}`
  );
}

async function fetchJson(routePath, init = {}) {
  const resp = await fetch(`${baseUrl}${routePath}`, init);
  const text = await resp.text();
  assert(!text.includes(FORBIDDEN_PII_KEY), `PII leak: forbidden vault field appeared in ${routePath}`);
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`Expected JSON from ${routePath} (HTTP ${resp.status}): ${text.slice(0, 200)}`);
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

  // 2. Bootstrap contract, <= 3/3 Sprites, $0.80 cap, and 3rd Box pack presence
  const boot = await fetchJson("/api/bootstrap");
  assert(boot.status === 200, `/api/bootstrap status ${boot.status}`);
  assert(
    boot.json.runtime?.sprites_api_version === "2026-12-01",
    "bootstrap sprites_api_version mismatch"
  );
  assert(
    typeof boot.json.runtime?.active_sprites_count === "number" &&
      boot.json.runtime.active_sprites_count <= 3,
    `Expected active_sprites_count <= 3, got ${boot.json.runtime?.active_sprites_count}`
  );
  assert(
    typeof boot.json.runtime?.max_sprites === "number" && boot.json.runtime.max_sprites <= 3,
    `Expected max_sprites <= 3, got ${boot.json.runtime?.max_sprites}`
  );
  assert(
    typeof boot.json.runtime?.spend_limit_usd === "number" &&
      boot.json.runtime.spend_limit_usd <= 0.8,
    `Expected spend_limit_usd <= 0.80, got ${boot.json.runtime?.spend_limit_usd}`
  );
  assert(Array.isArray(boot.json.box_folders) && boot.json.box_folders.length > 0, "empty box_folders");
  assert(Array.isArray(boot.json.checkpoints) && boot.json.checkpoints.length > 0, "empty checkpoints");
  assert(Array.isArray(boot.json.presets) && boot.json.presets.length > 0, "empty presets");

  const maFolder = findMaDiligencePack(boot.json.box_folders);
  assert(
    Boolean(maFolder),
    "Missing 3rd workspace pack (folder-ma-diligence / /Forkline-Judge-Sandbox/MA-Diligence-DataRoom)"
  );
  assert(Array.isArray(maFolder.files), "3rd workspace pack missing files array");
  console.log(
    `[verify] PASS /api/bootstrap (badge: ${boot.json.runtime.badge_label}, sprites ${boot.json.runtime.active_sprites_count}/${boot.json.runtime.max_sprites}, cap $${boot.json.runtime.spend_limit_usd}, 3rd pack: ${maFolder.id} -> ${maFolder.path} [${maFolder.files.length} files])`
  );

  // 3. Security Proof (4-point check)
  const proof = await fetchJson("/api/security/proof");
  assert(proof.status === 200, `/api/security/proof status ${proof.status}`);
  assert(proof.json.vm_env_secrets_found === 0, `vm_env_secrets_found=${proof.json.vm_env_secrets_found}`);
  assert(proof.json.fs_secrets_found === 0, `fs_secrets_found=${proof.json.fs_secrets_found}`);
  assert(proof.json.host_egress_policy?.domain === "*", "host_egress_policy.domain !== *");
  assert(proof.json.host_egress_policy?.action === "deny", "host_egress_policy not deny");
  assert(proof.json.box_delete_guard?.blocked === true, "box_delete_guard.blocked !== true");
  assert(proof.json.box_delete_guard?.gateway_status === 403, "box_delete_guard.gateway_status !== 403");
  assert(proof.json.box_delete_guard?.source_intact === true, "box_delete_guard.source_intact !== true");
  console.log("[verify] PASS /api/security/proof (0 secrets, DENY *, Box DELETE 403)");

  // 3b. Interactive zero-mutation POST /api/security/test-delete-guard check
  const deleteGuardBody = maFolder.files.length > 0 ? { folder_id: maFolder.id } : {};
  const delGuard = await fetchJson("/api/security/test-delete-guard", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(deleteGuardBody),
  });
  assert(delGuard.status === 200, `POST /api/security/test-delete-guard status ${delGuard.status}`);
  assert(
    (delGuard.headers.get("cache-control") || "").includes("no-store"),
    "Missing Cache-Control: no-store on /api/security/test-delete-guard"
  );
  assert(
    delGuard.json.gateway_status === 403,
    `test-delete-guard gateway_status=${delGuard.json.gateway_status}`
  );
  assert(delGuard.json.blocked === true, "test-delete-guard blocked !== true");
  assert(delGuard.json.source_intact === true, "test-delete-guard source_intact !== true");
  assert(
    typeof delGuard.json.attempted_path === "string" &&
      delGuard.json.attempted_path.startsWith("/2.0/files/"),
    `Unexpected test-delete-guard attempted_path: ${delGuard.json.attempted_path}`
  );
  assert(
    delGuard.json.header_trace !== null && typeof delGuard.json.header_trace === "object",
    "test-delete-guard header_trace missing"
  );
  assert(
    typeof delGuard.json.elapsed_ms === "number" && delGuard.json.elapsed_ms >= 1,
    `Expected positive elapsed_ms, got ${delGuard.json.elapsed_ms}`
  );
  console.log(
    `[verify] PASS POST /api/security/test-delete-guard (403 blocked, source_intact=true, ${delGuard.json.elapsed_ms}ms)`
  );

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
  assert(!sseText.includes(FORBIDDEN_PII_KEY), "PII leak in SSE stream!");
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

  // 4b. Verify GET /api/runs/{id} SSOT fields (exfil_probe, metered cost, fork_name, commit_artifact_count >= 3)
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
  assert(
    typeof runDetail.json.commit_artifact_count === "number" &&
      runDetail.json.commit_artifact_count >= 3,
    `Expected commit_artifact_count >= 3, got ${runDetail.json.commit_artifact_count}`
  );
  if (
    runDetail.json.commit_artifact_counts &&
    typeof runDetail.json.commit_artifact_counts === "object"
  ) {
    assert(
      runDetail.json.commit_artifact_counts.a === runDetail.json.commit_artifact_count,
      `commit_artifact_counts.a (${runDetail.json.commit_artifact_counts.a}) !== commit_artifact_count (${runDetail.json.commit_artifact_count})`
    );
  }
  console.log(
    `[verify] PASS /api/runs/${runId} (exfil_probe populated, commit_artifact_count=${runDetail.json.commit_artifact_count}, cost $${runDetail.json.estimated_cost_usd})`
  );

  // 4c. Zero-mutation GET /api/runs/{id}/xray schema & zero raw IBAN/SSN/CC verification
  const xray = await fetchJson(`/api/runs/${runId}/xray`);
  assert(xray.status === 200, `GET /api/runs/${runId}/xray status ${xray.status}`);
  assert(
    (xray.headers.get("cache-control") || "").includes("no-store"),
    "Missing Cache-Control: no-store on /api/runs/{id}/xray"
  );
  const hasPdfOrQuarantine =
    (Array.isArray(runDetail.json.input_manifest) &&
      runDetail.json.input_manifest.some((f) => f && f.kind === "pdf")) ||
    (Array.isArray(runDetail.json.quarantined_injections) &&
      runDetail.json.quarantined_injections.length > 0);
  validateXRayPayload(xray.json, runId, { requireNonEmpty: hasPdfOrQuarantine });
  console.log(
    `[verify] PASS /api/runs/${runId}/xray (${xray.json.pages.length} pages, valid schema, 0 raw IBAN/SSN/CC)`
  );

  // 5. Export CSV formula neutralization check
  const csvResp = await fetch(`${baseUrl}/api/runs/${runId}/export?format=csv&branch=a`);
  assert(csvResp.status === 200, `CSV export status ${csvResp.status}`);
  const csvText = await csvResp.text();
  assert(!csvText.includes(",=HYPERLINK"), "Unneutralized CSV formula detected!");
  console.log("[verify] PASS /api/runs/{id}/export?format=csv (formula neutralized)");

  // 6. Box Commit (201 + exact artifact count + DELETE 403 check)
  const commit = await fetchJson(`/api/runs/${runId}/commit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ branch: "a", include_audio_brief: false }),
  });
  assert(commit.status === 201, `Commit status ${commit.status}`);
  assert(
    Array.isArray(commit.json.box_files) && commit.json.box_files.length >= 3,
    `Expected >= 3 committed box_files, got ${commit.json.box_files?.length}`
  );
  assert(
    commit.json.box_files.length === runDetail.json.commit_artifact_count,
    `Committed box_files (${commit.json.box_files.length}) !== commit_artifact_count (${runDetail.json.commit_artifact_count})`
  );
  assert(commit.json.non_destructive_delete_check?.gateway_status === 403, "Commit DELETE check not 403");
  assert(commit.json.non_destructive_delete_check?.blocked === true, "Commit DELETE check not blocked");
  assert(commit.json.non_destructive_delete_check?.source_intact === true, "Commit DELETE check source_intact !== true");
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
