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

export function formatTimestampShort(iso: string | undefined): string {
  if (!iso) return 'Just now';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatRuntimeLabel(environment: string, badgeLabel?: string): string {
  if (badgeLabel && badgeLabel.trim().length > 0) {
    return badgeLabel.replace(/\s*\u00b7\s*/g, ' / ');
  }
  if (environment === 'sprites_2') {
    return 'Fly Sprites 2 Live';
  }
  return 'Local Sandbox Parity / Sprites 2 Ready';
}
