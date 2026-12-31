import { useEffect, useId, useMemo, useRef, useState, type FC } from 'react';
import type { DiffFinding, PiiTokenMetadata, RunRecord } from '../types/schema';
import { formatFindingValue } from '../lib/format';
import { rollNumericText } from '../lib/motion';
import { IconLock, IconSearch } from './Icons';
import '../styles/overlays.css';

type ReasoningFilterId = 'all' | 'disagreements' | 'financial' | 'security';

export interface ReasoningDrawerProps {
  run: RunRecord | null;
  effectiveBranch: 'a' | 'b';
  isSingle: boolean;
  totalPiiScrubbed: number;
  piiTokens: PiiTokenMetadata[];
  findings: DiffFinding[];
}

const SECURITY_CATEGORY_RE =
  /injection|security|pii|redact|exfil|formula|hostile|probe|scan|quarantine|secret|prompt/i;

const FINANCIAL_CATEGORY_RE =
  /variance|invoice|tax|receipt|price|spend|exposure|cap_table|escrow|financial|payment|net_terms|overcharge|duplicate|billing|adjustment/i;

function matchesReasoningFilter(finding: DiffFinding, filter: ReasoningFilterId): boolean {
  if (filter === 'all') return true;
  if (filter === 'disagreements') return Boolean(finding.disagrees);
  const combined = `${finding.category} ${finding.label} ${finding.reasoning.formula}`;
  if (filter === 'security') return SECURITY_CATEGORY_RE.test(combined);
  if (filter === 'financial') {
    return FINANCIAL_CATEGORY_RE.test(combined) && !SECURITY_CATEGORY_RE.test(finding.category);
  }
  return true;
}

function matchesReasoningQuery(finding: DiffFinding, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const haystack = [
    finding.label,
    finding.category,
    finding.branch_a_status,
    finding.branch_b_status,
    finding.reasoning.box_file_id,
    finding.reasoning.file_name,
    finding.reasoning.locator,
    finding.reasoning.formula,
    finding.reasoning.branch_a_rule,
    finding.reasoning.branch_b_rule,
    finding.reasoning.input_sha256,
  ]
    .join(' ')
    .toLowerCase();
  return haystack.includes(q);
}

export const ReasoningDrawer: FC<ReasoningDrawerProps> = ({
  run,
  effectiveBranch,
  isSingle,
  totalPiiScrubbed,
  piiTokens,
  findings,
}) => {
  const [reasoningFilter, setReasoningFilter] = useState<ReasoningFilterId>('all');
  const [reasoningQuery, setReasoningQuery] = useState('');
  const [offset, setOffset] = useState(0);
  const piiCountRef = useRef<HTMLSpanElement | null>(null);
  const previousCountRef = useRef<number>(totalPiiScrubbed);
  const previousBranchRef = useRef<'a' | 'b'>(effectiveBranch);
  const searchInputId = useId();

  const overflowPiiCount = Math.max(0, piiTokens.length - 6);

  const filteredFindings = useMemo(
    () =>
      findings.filter(
        (item) =>
          matchesReasoningFilter(item, reasoningFilter) &&
          matchesReasoningQuery(item, reasoningQuery)
      ),
    [findings, reasoningFilter, reasoningQuery]
  );

  useEffect(() => {
    const branchChanged = previousBranchRef.current !== effectiveBranch;
    const fromValue = branchChanged ? totalPiiScrubbed : previousCountRef.current;
    rollNumericText(
      piiCountRef.current,
      fromValue,
      totalPiiScrubbed,
      (v) => `${Math.round(v)} tokens scrubbed`
    );
    previousCountRef.current = totalPiiScrubbed;
    previousBranchRef.current = effectiveBranch;
  }, [totalPiiScrubbed, effectiveBranch]);

  const hasConnectorNotes = Boolean(
    run?.llm_summary?.summary ||
      (run?.pinecone_hits && run.pinecone_hits.length > 0) ||
      (run?.deepgram_transcripts && run.deepgram_transcripts.length > 0) ||
      (run?.github_checks && run.github_checks.length > 0)
  );

  const filterChips: Array<{ id: ReasoningFilterId; label: string }> = [
    { id: 'all', label: 'All' },
    { id: 'disagreements', label: 'Disagreements' },
    { id: 'financial', label: 'Financial' },
    { id: 'security', label: 'Security' },
  ];

  return (
    <div className="reasoning-drawer" data-testid="reasoning-drawer">
      <div className="drawer-pii-row" data-testid="pii-summary">
        <div className="recovery-banner-left">
          <IconLock className="proof-pill-icon" size={13} />
          <span>Local PII vault (SQLite WAL, zero plaintext exposed):</span>
          <span ref={piiCountRef} className="mono-figure" data-testid="pii-count-text">
            {totalPiiScrubbed} tokens scrubbed
          </span>
        </div>

        {piiTokens.length > 0 ? (
          <div className="pii-token-list" data-testid="pii-token-list">
            {piiTokens.slice(0, 6).map((item, idx) => (
              <span
                key={`${item.branch ?? effectiveBranch}-${item.token}-${item.sha256}-${idx}`}
                className="chip chip--secure mono-code"
              >
                {item.token}
              </span>
            ))}
            {overflowPiiCount > 0 ? (
              <span className="chip mono-figure" data-testid="pii-more-chip">
                +{overflowPiiCount} more
              </span>
            ) : null}
          </div>
        ) : null}
      </div>

      {hasConnectorNotes ? (
        <div className="drawer-connector-box" data-testid="connector-summary">
          <div className="drawer-connector-head">
            <span>Executive Summary &amp; Connector Cross-Checks</span>
            <span className="chip chip--secure">
              {run?.llm_summary?.mode === 'live_gateway' ? 'Live Gateway' : 'Local Parity'}
            </span>
          </div>

          {run?.llm_summary?.summary ? <p>{run.llm_summary.summary}</p> : null}

          {run?.pinecone_hits && run.pinecone_hits.length > 0 ? (
            <span className="section-meta mono-code">
              Pinecone memory: {run.pinecone_hits.length} prior run match(es)
            </span>
          ) : null}

          {run?.deepgram_transcripts && run.deepgram_transcripts.length > 0 ? (
            <span className="section-meta mono-code">
              Deepgram audio: {run.deepgram_transcripts.length} transcript(s) cross-checked
            </span>
          ) : null}

          {run?.github_checks?.[0] ? (
            <span className="section-meta mono-code">
              GitHub read-only: {run.github_checks[0].repo ?? 'repo'} (HTTP{' '}
              {run.github_checks[0].status ?? 200})
            </span>
          ) : null}
        </div>
      ) : null}

      <div className="reasoning-filter-bar" data-testid="reasoning-filter-bar">
        <div className="reasoning-chip-group" role="group" aria-label="Filter citations">
          {filterChips.map((chip) => (
            <button
              key={chip.id}
              type="button"
              className="filter-chip-btn"
              aria-pressed={reasoningFilter === chip.id}
              onClick={() => { setOffset(0); setReasoningFilter(chip.id); }}
              data-testid={`reasoning-filter-${chip.id}`}
            >
              {chip.label}
            </button>
          ))}
        </div>

        <div className="reasoning-search-wrap">
          <IconSearch size={12} />
          <label htmlFor={searchInputId} className="visually-hidden">
            Search reasoning citations
          </label>
          <input
            id={searchInputId}
            type="search"
            className="reasoning-search-input"
            placeholder="Search citations, SHA-256, rule..."
            value={reasoningQuery}
            onChange={(e) => { setOffset(0); setReasoningQuery(e.target.value); }}
            data-testid="reasoning-search-input"
          />
        </div>
      </div>

      {filteredFindings.length > 20 && <div className="review-bar">
        <button type="button" disabled={offset === 0} className="btn btn-secondary btn-compact"
          onClick={() => setOffset(offset - 20)}>Previous citations</button>
        <span>{offset + 1}–{Math.min(offset + 20, filteredFindings.length)} of {filteredFindings.length}</span>
        <button type="button" disabled={offset + 20 >= filteredFindings.length} className="btn btn-secondary btn-compact"
          onClick={() => setOffset(offset + 20)}>Next citations</button>
      </div>}
      {filteredFindings.length === 0 ? (
        <div className="reasoning-empty" data-testid="reasoning-empty">
          <span className="section-meta">No citations match the active filter.</span>
          <button
            type="button"
            className="btn btn-ghost btn-compact"
            onClick={() => {
              setReasoningFilter('all');
              setReasoningQuery('');
            }}
            data-testid="reasoning-reset-filters"
          >
            Reset filters
          </button>
        </div>
      ) : (
        <ul className="finding-list" data-testid="reasoning-finding-list">
          {filteredFindings.slice(offset, offset + 20).map((finding) => (
            <li key={finding.id} className="finding-item" data-testid={`finding-${finding.id}`}>
              <div className="finding-item-head">
                <span className="finding-title">{finding.label}</span>
                <div className="pii-token-list">
                  <span
                    className={`chip ${finding.branch_a_status === 'blocked' ? 'chip--blocked' : 'chip--success'}`}
                  >
                    A: {finding.branch_a_status}
                  </span>
                  {!isSingle ? (
                    <span
                      className={`chip ${finding.branch_b_status === 'blocked' ? 'chip--blocked' : 'chip--secure'}`}
                    >
                      B: {finding.branch_b_status}
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="finding-reasoning-grid">
                <div className="kv-pair">
                  <span className="kv-key">Source citation</span>
                  <span className="kv-val mono-id">
                    {finding.reasoning.box_file_id} / {finding.reasoning.file_name} (
                    {finding.reasoning.locator})
                  </span>
                </div>

                <div className="kv-pair">
                  <span className="kv-key">Input SHA-256</span>
                  <span className="kv-val mono-hash">{finding.reasoning.input_sha256}</span>
                </div>

                <div className="kv-pair">
                  <span className="kv-key">Deterministic formula</span>
                  <span className="kv-val mono-code">
                    <mark className="context-mark">{finding.reasoning.formula}</mark> ={' '}
                    {formatFindingValue(finding.reasoning.computed_value, finding.category)}
                  </span>
                </div>

                <div className="kv-pair">
                  <span className="kv-key">Policy evaluation</span>
                  <span className="kv-val">
                    {finding.reasoning.branch_a_rule}
                    {!isSingle ? ` vs ${finding.reasoning.branch_b_rule}` : ''}
                  </span>
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
};

export default ReasoningDrawer;
