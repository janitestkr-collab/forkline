import { describe, expect, it } from 'vitest';
import { applyCompiledPolicy, parseNaturalPolicy } from '../lib/policyParser';
import type { PolicyConfig } from '../types/schema';

const BASE_POLICY: PolicyConfig = {
  name: 'Strict Audit',
  net_terms_max_days: 45,
  variance_tolerance_usd: 25,
  liability_cap_min_months: 6,
  waive_missing_receipt_under_usd: 150,
  redact_pii_mode: 'standard',
  custom_regex: '',
  allowlist_terms: ['MSA-2026-Q4'],
};

describe('parseNaturalPolicy deterministic NL quick-compiler', () => {
  it('compiles the canonical multi-clause policy string into exact patch and pills', () => {
    const res = parseNaturalPolicy(
      'Net <= 30d, variance $0, liability >= 12mo, redact ACME-[0-9]{6}'
    );

    expect(res.errors).toEqual([]);
    expect(res.matchedCount).toBe(4);
    expect(res.patch).toEqual({
      net_terms_max_days: 30,
      variance_tolerance_usd: 0,
      liability_cap_min_months: 12,
      custom_regex: 'ACME-[0-9]{6}',
    });
    expect(res.pills.map((p) => p.label)).toEqual([
      'Net <= 30d',
      'Variance <= $0.00',
      'Liability >= 12mo',
      'Redact /ACME-[0-9]{6}/',
    ]);

    const merged = applyCompiledPolicy(BASE_POLICY, res.patch);
    expect(merged.net_terms_max_days).toBe(30);
    expect(merged.variance_tolerance_usd).toBe(0);
    expect(merged.liability_cap_min_months).toBe(12);
    expect(merged.custom_regex).toBe('ACME-[0-9]{6}');
    expect(merged.allowlist_terms).toEqual(['MSA-2026-Q4']);
  });

  it('supports waive, pii mode, allowlist, and comma quantifiers inside regex', () => {
    const res = parseNaturalPolicy(
      'net 15 days; waive <= $50; pii strict; redact PROJ-[0-9]{2,6}; allow NDA-2026 | MSA-2026-Q4'
    );

    expect(res.errors).toEqual([]);
    expect(res.matchedCount).toBe(5);
    expect(res.patch.net_terms_max_days).toBe(15);
    expect(res.patch.waive_missing_receipt_under_usd).toBe(50);
    expect(res.patch.redact_pii_mode).toBe('strict');
    expect(res.patch.custom_regex).toBe('PROJ-[0-9]{2,6}');
    expect(res.patch.allowlist_terms).toEqual(['NDA-2026', 'MSA-2026-Q4']);
  });

  it('rejects invalid regex and nested ReDoS quantifiers cleanly', () => {
    const invalid = parseNaturalPolicy('redact [unclosed');
    expect(invalid.matchedCount).toBe(0);
    expect(invalid.errors[0]).toMatch(/Invalid regex/i);

    const redos = parseNaturalPolicy('redact (a+)+');
    expect(redos.matchedCount).toBe(0);
    expect(redos.errors[0]).toMatch(/nested quantifier/i);
  });
});
