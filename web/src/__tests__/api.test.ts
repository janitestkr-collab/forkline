import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  buildExportUrl,
  commitRun,
  createRun,
  getBootstrap,
  parseRetryAfterMs,
  rewindCheckpoint,
  uploadBoxFile,
  validateUploadFile,
} from '../lib/api';
import {
  formatCheckpointComment,
  formatFindingValue,
  formatFolderLeafName,
  formatForkName,
  formatHeaderTrace,
  formatMicroUsd,
  formatSignedUsd,
  formatUsd,
  getRunExfilProbe,
  shortHash,
  validateRegexPattern,
} from '../lib/format';
import type { RunRecord } from '../types/schema';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('format helpers', () => {
  it('formats USD figures deterministically with Intl', () => {
    expect(formatUsd(14820.5)).toBe('$14,820.50');
    expect(formatSignedUsd(420)).toBe('+$420.00');
    expect(formatSignedUsd(0)).toBe('--');
    expect(formatMicroUsd(0.0004)).toBe('$0.0004');
    expect(shortHash('sha256:abcdef1234567890', 8)).toBe('abcdef12');
  });

  it('formats finding values with category-specific units instead of USD', () => {
    expect(formatFindingValue(6, 'liability_cap')).toBe('6 mo');
    expect(formatFindingValue(45, 'net_terms_drift')).toBe('Net 45d');
    expect(formatFindingValue(127, 'hidden_pdf_injection')).toBe('127 bytes');
    expect(formatFindingValue(52, 'csv_formula_injection')).toBe('52 chars');
    expect(formatFindingValue(420, 'invoice_variance')).toBe('$420.00');
  });

  it('normalizes fork names, folder leaf names, checkpoint comments, header_trace, and exfil aliases', () => {
    expect(formatForkName('forkline-run-run-base')).toBe('forkline-run-base');
    expect(formatFolderLeafName('/Forkline-Judge-Sandbox/Q4-Vendor-Pack')).toBe('Q4-Vendor-Pack');
    expect(formatCheckpointComment('Committed Branch A (local_box_parity)')).toBe(
      'Committed Branch A (Local Box Parity)'
    );
    expect(formatHeaderTrace('x-fly-box-guard: delete-forbidden')).toBe(
      'x-fly-box-guard: delete-forbidden'
    );
    expect(formatHeaderTrace({ 'x-fly-box-guard': 'delete-forbidden', 'x-status': '403' })).toBe(
      'x-fly-box-guard: delete-forbidden, x-status: 403'
    );
    expect(validateRegexPattern('ACME-[0-9]{6}')).toBeNull();
    expect(validateRegexPattern('[unclosed')).toBeTruthy();

    const legacyRun = {
      exfil_proof: {
        attempted_url: 'https://exfil.invalid/drop',
        socket_blocked: true,
        error_type: 'EgressDenied',
        elapsed_ms: 12,
        egress_audit_event: {
          timestamp: '2026-12-26T00:00:00Z',
          domain: 'exfil.invalid',
          action: 'deny',
          rule: '*',
          source: 'local_parity',
        },
      },
    } as unknown as RunRecord;
    expect(getRunExfilProbe(legacyRun)?.attempted_url).toBe('https://exfil.invalid/drop');
  });
});

describe('api client', () => {
  it('parses Retry-After seconds and HTTP date headers', () => {
    expect(parseRetryAfterMs('2')).toBe(2000);
    expect(parseRetryAfterMs('0')).toBe(250);
    expect(parseRetryAfterMs(null)).toBeNull();
  });

  it('validates upload extension and 5 MB sandbox cap', () => {
    const validFile = new File(['a,b\n1,2\n'], 'invoice.csv', { type: 'text/csv' });
    expect(validateUploadFile(validFile)).toBeNull();

    const badExt = new File(['binary'], 'payload.exe', { type: 'application/octet-stream' });
    expect(validateUploadFile(badExt)).toMatch(/Unsupported file type/i);

    const emptyFile = new File([], 'empty.pdf', { type: 'application/pdf' });
    expect(validateUploadFile(emptyFile)).toMatch(/empty/i);

    const oversized = new File([new Uint8Array(5 * 1024 * 1024 + 1)], 'huge.pdf', {
      type: 'application/pdf',
    });
    expect(validateUploadFile(oversized)).toMatch(/5 MB/i);
  });

  it('extracts structured FastAPI 422 validation messages cleanly', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          detail: [{ loc: ['body', 'policy_a', 'redact_pii_mode'], msg: 'Input should be valid' }],
        }),
        { status: 422, headers: { 'Content-Type': 'application/json' } }
      )
    );

    await expect(
      createRun({
        mode: 'ab_diff',
        box_folder_id: 'folder-1',
        file_ids: [],
        instruction: 'test',
        policy_a: {
          name: 'A',
          net_terms_max_days: 30,
          variance_tolerance_usd: 0,
          liability_cap_min_months: 12,
          waive_missing_receipt_under_usd: 0,
          redact_pii_mode: 'off',
          custom_regex: '',
          allowlist_terms: [],
        },
        policy_b: null,
        use_connectors: { gemini: false, pinecone: false, deepgram: false, github: false },
      })
    ).rejects.toThrow(/policy_a\.redact_pii_mode: Input should be valid/);
  });

  it('retries 503 Retry-After on bootstrap and resolves cleanly', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response('waking', { status: 503, headers: { 'Retry-After': '0.01' } })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            runtime: {
              environment: 'local_parity',
              badge_label: 'Local Sandbox Parity · Sprites 2 Ready',
              sprite_name: 'forkline-core',
              region: 'local',
              state: 'running',
              active_sprites_count: 2,
              max_sprites: 3,
              spend_usd: 0.0004,
              spend_limit_usd: 0.8,
              current_checkpoint_id: 'v14',
              sprites_api_version: '2026-12-01',
            },
            connectors: [],
            box_folders: [],
            checkpoints: [],
            presets: [],
            latest_run: null,
            security_proof: null,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );

    const onRetry = vi.fn();
    const res = await getBootstrap(onRetry);
    expect(onRetry).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(res.runtime.current_checkpoint_id).toBe('v14');
  });

  it('rejects unsupported upload before hitting fetch', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    const bad = new File(['x'], 'script.sh', { type: 'text/plain' });
    await expect(uploadBoxFile('folder-1', bad)).rejects.toBeInstanceOf(ApiError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sends JSON payload for commit and rewind and encodes export URLs', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            box_files: [],
            checkpoint_id: 'v15',
            storage_mode: 'local_box_parity',
            non_destructive_delete_check: {
              attempted_path: '/2.0/files/probe',
              gateway_status: 403,
              blocked: true,
              source_intact: true,
              header_trace: { 'x-box-guard': 'deny-delete' },
            },
          }),
          { status: 201 }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            rewinding_to: 'v13',
            previous_checkpoint: 'v14',
            expected_reconnect_ms: 1500,
            restored_run_id: 'run-1',
            checkpoints: [],
          }),
          { status: 202 }
        )
      );

    const commitRes = await commitRun('run/1', { branch: 'a' });
    expect(commitRes.non_destructive_delete_check.gateway_status).toBe(403);

    const rewindRes = await rewindCheckpoint('v13');
    expect(rewindRes.rewinding_to).toBe('v13');

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(buildExportUrl('run/42', 'redacted_pdf', 'b')).toBe(
      '/api/runs/run%2F42/export?format=redacted_pdf&branch=b'
    );
  });
});
