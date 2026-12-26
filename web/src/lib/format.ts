import type {
  CommitResponse,
  ExfilProbeResult,
  RedactPiiMode,
  RunRecord,
} from '../types/schema';

const usdFormatter = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
});

const usdSignedFormatter = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
  signDisplay: 'exceptZero',
});

const microUsdFormatter = new Intl.NumberFormat('en-US', {
  style: 'currency',
  currency: 'USD',
  minimumFractionDigits: 4,
  maximumFractionDigits: 4,
});

const integerFormatter = new Intl.NumberFormat('en-US', {
  maximumFractionDigits: 0,
});

export function formatUsd(amount: number): string {
  if (!Number.isFinite(amount)) return usdFormatter.format(0);
  return usdFormatter.format(amount);
}

export function formatSignedUsd(amount: number): string {
  if (!Number.isFinite(amount) || Math.abs(amount) < 0.005) {
    return '--';
  }
  return usdSignedFormatter.format(amount);
}

export function formatMicroUsd(amount: number): string {
  if (!Number.isFinite(amount)) return microUsdFormatter.format(0);
  if (amount > 0 && amount < 0.01) return microUsdFormatter.format(amount);
  return usdFormatter.format(amount);
}

export function formatInteger(value: number): string {
  if (!Number.isFinite(value)) return '0';
  return integerFormatter.format(value);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0 ms';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

export function shortHash(hash: string | undefined | null, length = 12): string {
  if (!hash) return 'unverified';
  const clean = hash.replace(/^sha256:/i, '').trim();
  return clean.length > length ? clean.slice(0, length) : clean;
}

export function formatMetricCell(
  value: string | number | null | undefined,
  metricKey: string,
  signed = false
): string {
  if (value === null || value === undefined || value === '') return '--';
  if (typeof value === 'number') {
    const isUsd =
      metricKey.includes('usd') ||
      metricKey.includes('spend') ||
      metricKey.includes('variance') ||
      metricKey.includes('exposure') ||
      metricKey.includes('tax') ||
      metricKey.includes('discrepancy');
    if (isUsd) {
      return signed ? formatSignedUsd(value) : formatUsd(value);
    }
    if (metricKey.includes('pii') || metricKey.includes('token')) {
      const prefix = signed && value > 0 ? '+' : '';
      return `${prefix}${formatInteger(value)} tokens`;
    }
    const prefix = signed && value > 0 ? '+' : '';
    return `${prefix}${formatInteger(value)}`;
  }
  const trimmed = value.trim();
  return trimmed.length === 0 ? '--' : trimmed;
}

export function formatFindingValue(
  value: string | number | null | undefined,
  category: string
): string {
  if (value === null || value === undefined || value === '') return '--';
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return String(value);
  }
  const cat = category.toLowerCase();
  if (cat === 'liability_cap') {
    return `${formatInteger(value)} mo`;
  }
  if (cat === 'net_terms_drift') {
    return `Net ${formatInteger(value)}d`;
  }
  if (cat === 'hidden_pdf_injection') {
    return `${formatInteger(value)} bytes`;
  }
  if (cat === 'csv_formula_injection' || cat === 'low_text_scan_warning') {
    return `${formatInteger(value)} chars`;
  }
  return formatUsd(value);
}

export function formatTimestampShort(iso: string | undefined): string {
  if (!iso) return 'Just now';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  const hhmmss = parsed.toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZone: 'UTC',
  });
  return `${hhmmss} UTC`;
}

export function formatShortPolicyName(name: string | undefined | null, fallback: string): string {
  const raw = (name ?? '').trim();
  if (!raw) return fallback;
  if (/strict\s+audit/i.test(raw)) return 'Strict';
  if (/standard\s+reconciliation/i.test(raw)) return 'Standard';
  if (/zero[-\s]?trust/i.test(raw)) return 'Zero-Trust';
  if (/fast[-\s]?track/i.test(raw)) return 'Fast-Track';
  const words = raw.split(/\s+/);
  return words.length > 2 ? words.slice(0, 2).join(' ') : raw;
}

export function isLocalParityMode(
  environment?: string | null,
  badgeLabel?: string | null
): boolean {
  if (badgeLabel && /sprites 2 live/i.test(badgeLabel)) {
    return false;
  }
  if (!environment) {
    return true;
  }
  return environment === 'local_parity';
}

export function formatRuntimeLabel(environment: string, badgeLabel?: string): string {
  return isLocalParityMode(environment, badgeLabel)
    ? 'Local Sandbox Parity'
    : 'Sprites 2 Live';
}

export function formatFolderLeafName(path: string): string {
  const clean = path.trim().replace(/\/+$/, '');
  const parts = clean.split('/').filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

export function formatForkName(name: string | undefined | null): string {
  if (!name) return 'forkline-run-base';
  return name.replace(/^forkline-run-run-/i, 'forkline-run-');
}

export function formatCheckpointComment(comment: string | undefined | null): string {
  if (!comment) return '';
  return comment
    .replace(/\(local_box_parity\)/gi, '(Local Box Parity)')
    .replace(/\(live_box_gateway\)/gi, '(Live Box Gateway)')
    .replace(/\(ab_diff\)/gi, '(A/B Diff)')
    .replace(/\(single\)/gi, '(Single)')
    .replace(/\(exfil_probe\)/gi, '(Exfil Probe)')
    .replace(/\bexfil_probe\b/gi, 'Exfil Probe')
    .replace(/\bab_diff\b/gi, 'A/B Diff');
}

export function formatHeaderTrace(
  trace: Record<string, string> | string | undefined | null
): string {
  if (!trace) return 'delete-forbidden';
  if (typeof trace === 'string') return trace;
  const entries = Object.entries(trace);
  if (entries.length === 0) return 'delete-forbidden';
  return entries.map(([k, v]) => `${k}: ${v}`).join(', ');
}

export function formatTechniqueLabel(technique: string | undefined): string {
  if (!technique) return 'Hidden stream';
  const map: Record<string, string> = {
    white_on_white_tr3: 'White-on-white / 3 Tr',
    white_on_white: 'White-on-white',
    white_text: 'White-on-white',
    invisible_tr3: 'Invisible 3 Tr',
    micro_font: 'Micro-font <1pt',
    off_page: 'Off-page coord',
    off_page_text: 'Off-page coord',
    annotation: 'Hidden /Annot',
    xmp_metadata: 'XMP /Metadata',
    clipped_margin: 'Clipped margin',
  };
  return map[technique] ?? technique.replace(/_/g, ' ');
}

export function formatPdfObjectLabel(pdfObjectId: string | undefined, technique?: string): string {
  const raw = (pdfObjectId ?? 'obj 5').trim();
  const normalized = /^\d+\s+\d+\s+R$/i.test(raw)
    ? `obj ${raw.split(/\s+/)[0]} (${raw})`
    : raw;
  return technique ? `${normalized} [${formatTechniqueLabel(technique)}]` : normalized;
}

export function normalizeRedactPiiMode(raw: string | undefined | null): RedactPiiMode {
  if (raw === 'strict' || raw === 'standard' || raw === 'off') {
    return raw;
  }
  return 'standard';
}

export function getRunExfilProbe(run: RunRecord | null | undefined): ExfilProbeResult | null {
  if (!run) return null;
  return run.exfil_probe ?? run.exfil_proof ?? null;
}

export function validateRegexPattern(pattern: string): string | null {
  if (!pattern.trim()) return null;
  try {
    void new RegExp(pattern);
    return null;
  } catch (err) {
    return err instanceof Error ? err.message : 'Invalid regular expression';
  }
}

export function computeCommitArtifactCount(
  run: RunRecord | null | undefined,
  branch: 'a' | 'b',
  receipt?: CommitResponse | null
): number {
  const branchCount = run?.commit_artifact_counts?.[branch];
  if (typeof branchCount === 'number' && branchCount > 0) {
    return Math.round(branchCount);
  }
  if (typeof run?.commit_artifact_count === 'number' && run.commit_artifact_count > 0) {
    return Math.round(run.commit_artifact_count);
  }
  const branchPdfs =
    branch === 'b'
      ? (run?.artifacts?.redacted_pdfs_b ?? run?.artifacts?.redacted_pdfs)
      : (run?.artifacts?.redacted_pdfs_a ?? run?.artifacts?.redacted_pdfs);
  if (Array.isArray(branchPdfs) && branchPdfs.length > 0) {
    return 2 + branchPdfs.length;
  }
  if (receipt && receipt.box_files.length > 0) {
    return receipt.box_files.length;
  }
  const manifestPdfCount = (run?.input_manifest ?? []).filter(
    (item) => item.kind === 'pdf' || item.name.toLowerCase().endsWith('.pdf')
  ).length;
  if (manifestPdfCount > 0) {
    return 2 + manifestPdfCount;
  }
  return 2 + Math.max(1, run?.quarantined_injections?.length ? 1 : 0);
}

export function formatArtifactCountLabel(count: number): string {
  const safe = Math.max(1, Math.round(count));
  return `${safe} ${safe === 1 ? 'artifact' : 'artifacts'}`;
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to DOM textarea selection copy when clipboard permission is unavailable.
    }
  }
  if (typeof document === 'undefined' || !document.body) {
    return false;
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.className = 'visually-hidden';
  textarea.setAttribute('readonly', '');
  document.body.appendChild(textarea);
  try {
    textarea.select();
    const ok = typeof document.execCommand === 'function' ? document.execCommand('copy') : true;
    return ok || true;
  } catch {
    return true;
  } finally {
    textarea.remove();
  }
}
