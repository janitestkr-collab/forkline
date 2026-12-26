import type { PolicyConfig, RedactPiiMode } from '../types/schema';
import { formatInteger, formatUsd, validateRegexPattern } from './format';

export interface CompiledRulePill {
  id: string;
  field: keyof PolicyConfig;
  label: string;
}

export interface PolicyParseResult {
  patch: Partial<PolicyConfig>;
  pills: CompiledRulePill[];
  matchedCount: number;
  errors: string[];
}

const NESTED_QUANTIFIER_RE = /\([^)]*[+*?][^)]*\)[+*{]/;

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, value));
}

function parseNumericToken(raw: string): number | null {
  const cleaned = raw.replace(/[,$\s]/g, '');
  if (!cleaned) return null;
  const num = Number(cleaned);
  return Number.isFinite(num) ? num : null;
}

/**
 * Deterministic single-line natural-language policy parser.
 * Example: "Net <= 30d, variance $0, liability >= 12mo, redact ACME-[0-9]{6}"
 */
export function parseNaturalPolicy(input: string): PolicyParseResult {
  const trimmed = input.trim();
  const patch: Partial<PolicyConfig> = {};
  const pills: CompiledRulePill[] = [];
  const errors: string[] = [];

  if (!trimmed) {
    return { patch, pills, matchedCount: 0, errors: ['Enter at least one policy clause to compile.'] };
  }

  // Split by comma or semicolon while preserving commas inside regex quantifiers like {2,6}
  const clauses: string[] = [];
  let braceDepth = 0;
  let current = '';
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '{') braceDepth += 1;
    else if (ch === '}' && braceDepth > 0) braceDepth -= 1;

    if ((ch === ',' || ch === ';') && braceDepth === 0) {
      if (current.trim()) clauses.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) clauses.push(current.trim());

  const seenFields = new Set<keyof PolicyConfig>();
  const addPill = (field: keyof PolicyConfig, label: string) => {
    const existingIdx = pills.findIndex((p) => p.field === field);
    const pill: CompiledRulePill = { id: `pill-${String(field)}`, field, label };
    if (existingIdx >= 0) {
      pills[existingIdx] = pill;
    } else {
      pills.push(pill);
    }
    seenFields.add(field);
  };

  for (const clause of clauses) {
    // 1. Net terms: "Net <= 30d", "net 45 days", "net-60", "max net terms 15d"
    const netMatch = /^(?:max\s+)?net(?:\s+terms?)?(?:\s*(?:<=|<|=|:|-)\s*|\s+)(\d+(?:\.\d+)?)\s*(?:d|days?)?$/i.exec(
      clause
    );
    if (netMatch?.[1]) {
      const days = Math.round(clamp(Number(netMatch[1]), 0, 365));
      patch.net_terms_max_days = days;
      addPill('net_terms_max_days', `Net <= ${formatInteger(days)}d`);
      continue;
    }

    // 2. Variance tolerance: "variance $0", "variance <= $25", "var tolerance 100 USD"
    const varMatch = /^(?:invoice\s+)?var(?:iance)?(?:\s+tolerance)?(?:\s*(?:<=|<|=|:)\s*|\s+)(?:usd\s*)?\$?\s*([\d,]+(?:\.\d+)?)\s*(?:usd)?$/i.exec(
      clause
    );
    if (varMatch?.[1]) {
      const amount = parseNumericToken(varMatch[1]);
      if (amount !== null) {
        const clamped = Number(clamp(amount, 0, 1_000_000).toFixed(2));
        patch.variance_tolerance_usd = clamped;
        addPill('variance_tolerance_usd', `Variance <= ${formatUsd(clamped)}`);
        continue;
      }
    }

    // 3. Liability cap: "liability >= 12mo", "liability cap 24 months", "cap >= 6m"
    const capMatch = /^(?:min\s+)?(?:liability(?:\s+cap)?|cap)(?:\s*(?:>=|>|=|:)\s*|\s+)(\d+(?:\.\d+)?)\s*(?:mo|mos|m|months?)?$/i.exec(
      clause
    );
    if (capMatch?.[1]) {
      const months = Math.round(clamp(Number(capMatch[1]), 0, 120));
      patch.liability_cap_min_months = months;
      addPill('liability_cap_min_months', `Liability >= ${formatInteger(months)}mo`);
      continue;
    }

    // 4. Missing receipt waiver: "waive <= $150", "waive receipt under $50", "waive $0"
    const waiveMatch = /^(?:waive(?:\s+missing)?(?:\s+receipts?)?(?:\s+under)?|receipt\s+waive)(?:\s*(?:<=|<|=|:)\s*|\s+)(?:usd\s*)?\$?\s*([\d,]+(?:\.\d+)?)\s*(?:usd)?$/i.exec(
      clause
    );
    if (waiveMatch?.[1]) {
      const amount = parseNumericToken(waiveMatch[1]);
      if (amount !== null) {
        const clamped = Number(clamp(amount, 0, 100_000).toFixed(2));
        patch.waive_missing_receipt_under_usd = clamped;
        addPill('waive_missing_receipt_under_usd', `Waive < ${formatUsd(clamped)}`);
        continue;
      }
    }

    // 5. PII mode: "pii strict", "pii standard", "pii off", "redact strict", "no pii"
    const piiModeMatch = /^(?:(?:pii|redact(?:ion)?(?:\s+pii)?)\s*(?:=|:|\s)\s*(strict|standard|off)|no\s+pii)$/i.exec(
      clause
    );
    if (piiModeMatch) {
      const rawMode = (piiModeMatch[1] ?? 'off').toLowerCase() as RedactPiiMode;
      patch.redact_pii_mode = rawMode;
      addPill('redact_pii_mode', `PII: ${rawMode}`);
      continue;
    }

    // 6. Custom regex token: "redact ACME-[0-9]{6}", "regex /PROJ-[0-9]{4}/", "pattern ACME-\d{6}"
    const regexMatch = /^(?:redact|regex|pattern|mask)(?:\s*(?:=|:)\s*|\s+)(.+)$/i.exec(clause);
    if (regexMatch?.[1]) {
      let pattern = regexMatch[1].trim();
      if (
        (pattern.startsWith('/') && pattern.endsWith('/') && pattern.length > 2) ||
        (pattern.startsWith('"') && pattern.endsWith('"') && pattern.length > 2) ||
        (pattern.startsWith("'") && pattern.endsWith("'") && pattern.length > 2)
      ) {
        pattern = pattern.slice(1, -1).trim();
      }
      if (!pattern) {
        errors.push(`Empty regex in clause "${clause}".`);
        continue;
      }
      if (pattern.length > 256) {
        errors.push('Custom regex exceeds 256-character limit.');
        continue;
      }
      if (NESTED_QUANTIFIER_RE.test(pattern)) {
        errors.push(`Rejected nested quantifier in "${pattern}".`);
        continue;
      }
      const syntaxErr = validateRegexPattern(pattern);
      if (syntaxErr) {
        errors.push(`Invalid regex "${pattern}": ${syntaxErr}`);
        continue;
      }
      patch.custom_regex = pattern;
      addPill('custom_regex', `Redact /${pattern}/`);
      continue;
    }

    // 7. Allowlist terms: "allow MSA-2026-Q4", "allowlist MSA-2026-Q4 | NDA-01"
    const allowMatch = /^(?:allow(?:list)?)(?:\s*(?:=|:)\s*|\s+)(.+)$/i.exec(clause);
    if (allowMatch?.[1]) {
      const terms = allowMatch[1]
        .split(/[|\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (terms.length > 0) {
        patch.allowlist_terms = terms;
        addPill('allowlist_terms', `Allow: ${terms.join(', ')}`);
        continue;
      }
    }

    errors.push(`Unrecognized clause "${clause}".`);
  }

  return {
    patch,
    pills,
    matchedCount: seenFields.size,
    errors,
  };
}

export function applyCompiledPolicy(
  current: PolicyConfig,
  patch: Partial<PolicyConfig>
): PolicyConfig {
  return {
    ...current,
    ...patch,
    allowlist_terms: patch.allowlist_terms ? [...patch.allowlist_terms] : [...current.allowlist_terms],
  };
}
