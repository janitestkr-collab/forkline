import { useEffect, useMemo, useRef, useState, type FC } from 'react';
import type {
  CommitResponse,
  DiffFinding,
  DiffMetricRow,
  PiiTokenMetadata,
  RunMode,
  RunRecord,
} from '../types/schema';
import { buildExportUrl } from '../lib/api';
import {
  formatFindingValue,
  formatHeaderTrace,
  formatMetricCell,
  shortHash,
} from '../lib/format';
import { rollNumericText } from '../lib/motion';
import { IconCheck, IconChevron, IconDownload, IconLock, IconShield } from './Icons';

interface DiffStageProps {
  run: RunRecord | null;
  mode: RunMode;
  selectedBranch: 'a' | 'b';
  onSelectBranch: (branch: 'a' | 'b') => void;
  commitIsPrimary: boolean;
  committing: boolean;
  commitReceipt: CommitResponse | null;
  onCommitBranch: (branch: 'a' | 'b') => void;
}

const EXECUTIVE_METRIC_PRIORITY: Record<string, number> = {
  blocked_exposure_usd: 1,
  flagged_discrepancy_usd: 2,
  flagged_count: 3,
  pii_tokens_scrubbed: 4,
  pii_scrubbed_tokens: 4,
  quarantined_injections: 5,
  variance_usd: 6,
  tax_delta_usd: 7,
  verified_spend_usd: 8,
  invoiced_total_usd: 9,
  contract_total_usd: 10,
  auto_approved_count: 11,
};

function hasMeaningfulDelta(row: DiffMetricRow): boolean {
  if (row.delta === null || row.delta === undefined || row.delta === '') return false;
  if (typeof row.delta === 'number') return Math.abs(row.delta) > 0.0001;
  const trimmed = String(row.delta).trim();
  return trimmed !== '' && trimmed !== '--' && trimmed !== '0';
}

function selectExecutiveMetrics(metrics: DiffMetricRow[], maxRows = 4): DiffMetricRow[] {
  if (metrics.length <= maxRows) return metrics;
  const rank = (key: string) => EXECUTIVE_METRIC_PRIORITY[key] ?? 50;

  const diverging = metrics
    .filter((m) => hasMeaningfulDelta(m))
    .sort((a, b) => rank(a.key) - rank(b.key));
  const pickedKeys = new Set<string>();
  const picked: DiffMetricRow[] = [];

  for (const row of diverging) {
    if (picked.length >= maxRows) break;
    picked.push(row);
    pickedKeys.add(row.key);
  }

  const remaining = metrics
    .filter((m) => !pickedKeys.has(m.key))
    .sort((a, b) => rank(a.key) - rank(b.key));

  for (const row of remaining) {
    if (picked.length >= maxRows) break;
    picked.push(row);
    pickedKeys.add(row.key);
  }

  return picked.sort((a, b) => rank(a.key) - rank(b.key));
}

export const DiffStage: FC<DiffStageProps> = ({
  run,
  mode,
  selectedBranch,
  onSelectBranch,
  commitIsPrimary,
  committing,
  commitReceipt,
  onCommitBranch,
}) => {
  const [reasoningOpen, setReasoningOpen] = useState(false);
  const [showAllMetrics, setShowAllMetrics] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const piiCountRef = useRef<HTMLSpanElement | null>(null);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  const isSingle = mode === 'single';
  const effectiveBranch: 'a' | 'b' = isSingle ? 'a' : selectedBranch;

  const metrics: DiffMetricRow[] = run?.diff?.metrics ?? [];
  const findings: DiffFinding[] = run?.diff?.findings ?? [];
  const activeBranchResult =
    effectiveBranch === 'b' ? (run?.branch_b ?? null) : (run?.branch_a ?? null);
  const totalPiiScrubbed =
    activeBranchResult?.totals.pii_tokens_scrubbed ??
    (effectiveBranch === 'a' ? (run?.pii_tokens?.length ?? 0) : 0);
  const rawBranchTokens = activeBranchResult?.pii_tokens;
  const vaultBranchTokens = (run?.pii_tokens ?? []).filter(
    (item) => item.branch === effectiveBranch
  );
  const piiTokens: PiiTokenMetadata[] =
    rawBranchTokens && (rawBranchTokens.length > 0 || totalPiiScrubbed === 0)
      ? rawBranchTokens
      : vaultBranchTokens.length > 0
        ? vaultBranchTokens
        : effectiveBranch === 'a'
          ? (run?.pii_tokens ?? []).filter((item) => !item.branch || item.branch === 'a')
          : [];
  const overflowPiiCount = Math.max(0, piiTokens.length - 6);

  const previousCountRef = useRef<number>(totalPiiScrubbed);
  const previousBranchRef = useRef<'a' | 'b'>(effectiveBranch);

  const visibleMetrics = useMemo(
    () => (showAllMetrics ? metrics : selectExecutiveMetrics(metrics, 4)),
    [metrics, showAllMetrics]
  );

  const hiddenMetricsCount = Math.max(0, metrics.length - visibleMetrics.length);

  useEffect(() => {
    if (!reasoningOpen) {
      previousCountRef.current = totalPiiScrubbed;
      previousBranchRef.current = effectiveBranch;
      return;
    }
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
  }, [totalPiiScrubbed, effectiveBranch, reasoningOpen]);

  useEffect(() => {
    if (!exportOpen) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(event.target as Node)) {
        setExportOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setExportOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [exportOpen]);

  const branchALabel = `Branch A (${run?.policy_a.name ?? 'Strict Audit'})`;
  const branchBLabel = `Branch B (${run?.policy_b?.name ?? 'Standard'})`;
  const firstReasoning = findings[0]?.reasoning ?? null;
  const activeRunId = run?.id ?? run?.run_id ?? '';
  const commitBtnText = committing
    ? 'Committing to Box'
    : `Commit Branch ${effectiveBranch.toUpperCase()} to Box`;

  const hasConnectorNotes = Boolean(
    run?.llm_summary?.summary ||
      (run?.pinecone_hits && run.pinecone_hits.length > 0) ||
      (run?.deepgram_transcripts && run.deepgram_transcripts.length > 0) ||
      (run?.github_checks && run.github_checks.length > 0)
  );

  return (
    <section
      className="diff-stage"
      aria-label="Deterministic diff and evidence receipt"
      data-testid="diff-stage"
    >
      <div className="diff-stage-top">
        <h2 className="section-heading">Deterministic Diff &amp; Evidence Receipt</h2>

        {!isSingle ? (
          <div className="branch-selector" role="group" aria-label="Target commit branch">
            <span className="branch-selector-label" data-testid="branch-selector-label">
              Commit target
            </span>
            <button
              type="button"
              className="branch-choice-btn"
              aria-pressed={effectiveBranch === 'a'}
              onClick={() => onSelectBranch('a')}
              data-testid="select-branch-a"
            >
              Branch A
            </button>
            <button
              type="button"
              className="branch-choice-btn"
              aria-pressed={effectiveBranch === 'b'}
              onClick={() => onSelectBranch('b')}
              data-testid="select-branch-b"
            >
              Branch B
            </button>
          </div>
        ) : null}
      </div>

      <div
        className="diff-table-wrap"
        role="region"
        aria-labelledby="diff-table-caption"
        tabIndex={0}
      >
        <table className="diff-table" data-testid="diff-table">
          <caption id="diff-table-caption" className="visually-hidden">
            Deterministic branch policy reconciliation metrics
          </caption>
          <thead>
            <tr>
              <th scope="col">Metric</th>
              <th scope="col">{branchALabel}</th>
              {!isSingle ? <th scope="col">{branchBLabel}</th> : null}
              {!isSingle ? <th scope="col">Delta</th> : null}
            </tr>
          </thead>
          <tbody>
            {visibleMetrics.length === 0 ? (
              <tr>
                <th scope="row">Awaiting sandbox run</th>
                <td className="num-cell" data-col-label={branchALabel}>
                  --
                </td>
                {!isSingle ? (
                  <td className="num-cell" data-col-label={branchBLabel}>
                    --
                  </td>
                ) : null}
                {!isSingle ? (
                  <td className="num-cell" data-col-label="Delta">
                    --
                  </td>
                ) : null}
              </tr>
            ) : (
              visibleMetrics.map((row) => (
                <tr key={row.key}>
                  <th scope="row">{row.label}</th>
                  <td
                    className={`num-cell ${row.status_a === 'flag' ? 'cell-status-flag' : 'cell-status-ok'}`}
                    data-col-label={branchALabel}
                  >
                    {formatMetricCell(row.branch_a, row.key, false)}
                  </td>
                  {!isSingle ? (
                    <td
                      className={`num-cell ${row.status_b === 'flag' ? 'cell-status-flag' : 'cell-status-ok'}`}
                      data-col-label={branchBLabel}
                    >
                      {formatMetricCell(row.branch_b, row.key, false)}
                    </td>
                  ) : null}
                  {!isSingle ? (
                    <td className="num-cell" data-col-label="Delta">
                      {hasMeaningfulDelta(row) ? (
                        <span className="delta-highlight mono-figure">
                          {formatMetricCell(row.delta, row.key, true)}
                        </span>
                      ) : (
                        '--'
                      )}
                    </td>
                  ) : null}
                </tr>
              ))
            )}
          </tbody>
        </table>

        {metrics.length > 4 ? (
          <div className="diff-table-footer">
            <button
              type="button"
              className="diff-metrics-toggle"
              aria-expanded={showAllMetrics}
              onClick={() => setShowAllMetrics((prev) => !prev)}
              data-testid="diff-metrics-toggle"
            >
              <span>
                {showAllMetrics
                  ? 'Show top 4 metrics'
                  : `+ Show all ${metrics.length} metrics`}
              </span>
            </button>
            <span className="section-meta mono-figure">
              {showAllMetrics
                ? `${metrics.length} total`
                : `${hiddenMetricsCount} additional`}
            </span>
          </div>
        ) : null}
      </div>

      <div className="reasoning-block">
        <div className="reasoning-header-row">
          <button
            type="button"
            className="reasoning-toggle"
            aria-expanded={reasoningOpen}
            onClick={() => setReasoningOpen((prev) => !prev)}
            data-testid="reasoning-toggle"
          >
            <IconChevron className="reasoning-chevron" size={14} />
            <span className="section-heading">Reasoning Receipt</span>
          </button>

          <div className="pii-token-list">
            <span className="chip">
              {findings.length} {findings.length === 1 ? 'citation' : 'citations'}
            </span>
            <span className="chip chip--secure mono-figure" data-testid="reasoning-pii-badge">
              <IconLock size={11} />
              <span>{totalPiiScrubbed} PII vaulted</span>
            </span>
            {firstReasoning ? (
              <span className="section-meta mono-hash">
                sha256:{shortHash(firstReasoning.input_sha256, 12)}
              </span>
            ) : null}
          </div>
        </div>

        {!reasoningOpen && firstReasoning ? (
          <div className="reasoning-subline mono-id">
            {firstReasoning.box_file_id} {firstReasoning.locator}
          </div>
        ) : null}

        {reasoningOpen ? (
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
                    {run?.llm_summary?.mode === 'live_gateway'
                      ? 'Live Gateway'
                      : 'Local Parity'}
                  </span>
                </div>

                {run?.llm_summary?.summary ? (
                  <p>{run.llm_summary.summary}</p>
                ) : null}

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

            <ul className="finding-list">
              {findings.map((finding) => (
                <li key={finding.id} className="finding-item">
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
          </div>
        ) : null}
      </div>

      {commitReceipt ? (
        <div className="commit-receipt" data-testid="commit-receipt">
          <div className="commit-receipt-head">
            <div className="recovery-banner-left">
              <IconCheck className="runtime-glyph" size={15} drawing />
              <span className="section-heading">Box Commit Receipt</span>
              <span className="chip chip--success">
                {commitReceipt.storage_mode === 'live_box_gateway'
                  ? 'Live Box Gateway'
                  : 'Local Box Parity'}
              </span>
            </div>
            <span className="chip chip--blocked mono-code">
              DELETE {commitReceipt.non_destructive_delete_check.gateway_status} Blocked
            </span>
          </div>

          <ul className="commit-files-list">
            {commitReceipt.box_files.map((item) => (
              <li key={item.box_file_id} className="commit-file-row">
                <span className="mono-path">{item.name}</span>
                <div className="pii-token-list">
                  <span className="chip chip--success mono-figure">HTTP {item.http_status}</span>
                  <span className="section-meta mono-id">
                    {item.box_file_id} / {item.version_id}
                  </span>
                  <span className="section-meta mono-hash">{shortHash(item.sha256, 10)}</span>
                </div>
              </li>
            ))}
          </ul>

          <div className="section-meta">
            Non-destructive check:{' '}
            <span className="mono-path">
              {commitReceipt.non_destructive_delete_check.attempted_path}
            </span>{' '}
            refused ({formatHeaderTrace(commitReceipt.non_destructive_delete_check.header_trace)}).
          </div>
        </div>
      ) : null}

      <div className="stage-footer-bar">
        <div className="popover-anchor" ref={exportMenuRef}>
          <button
            type="button"
            className={`btn btn-compact ${exportOpen ? 'btn-surface' : 'btn-secondary'}`}
            disabled={!activeRunId}
            aria-expanded={exportOpen}
            onClick={() => setExportOpen((prev) => !prev)}
            data-testid="export-menu-trigger"
          >
            <IconDownload size={13} />
            <span>Export</span>
            <IconChevron
              className={`chevron-caret ${exportOpen ? 'is-open' : ''}`}
              size={12}
            />
          </button>

          {exportOpen && activeRunId ? (
            <div
              className="export-menu-panel"
              role="region"
              aria-label="Export reconciliation artifacts"
              data-testid="export-menu-panel"
            >
              <a
                className="export-menu-item"
                href={buildExportUrl(activeRunId, 'md', effectiveBranch)}
                download
                onClick={() => setExportOpen(false)}
                data-testid="export-link-md"
              >
                <span>Audit Dossier</span>
                <span className="export-menu-ext mono-code">.md</span>
              </a>
              <a
                className="export-menu-item"
                href={buildExportUrl(activeRunId, 'csv', effectiveBranch)}
                download
                onClick={() => setExportOpen(false)}
                data-testid="export-link-csv"
              >
                <span>Ledger Table</span>
                <span className="export-menu-ext mono-code">.csv</span>
              </a>
              <a
                className="export-menu-item"
                href={buildExportUrl(activeRunId, 'redacted_pdf', effectiveBranch)}
                download
                onClick={() => setExportOpen(false)}
                data-testid="export-link-redacted_pdf"
              >
                <span className="recovery-banner-left">
                  <IconShield size={12} />
                  <span>Redacted PDF</span>
                </span>
                <span className="export-menu-ext mono-code">.pdf</span>
              </a>
              <a
                className="export-menu-item"
                href={buildExportUrl(activeRunId, 'json', effectiveBranch)}
                download
                onClick={() => setExportOpen(false)}
                data-testid="export-link-json"
              >
                <span>Full Telemetry</span>
                <span className="export-menu-ext mono-code">.json</span>
              </a>
            </div>
          ) : null}
        </div>

        <span
          className="commit-dest-hint"
          title="/Forkline-Judge-Sandbox/Outputs · 3 artifacts (Audit Dossier, Ledger CSV, Redacted PDF)"
          data-testid="commit-dest-hint"
        >
          <span className="mono-path">/Forkline-Judge-Sandbox/Outputs</span> · 3 artifacts
        </span>

        <div className={isSingle ? 'paired-cta-group--single' : 'paired-cta-group'}>
          {!isSingle ? (
            <button
              type="button"
              className="btn btn-secondary"
              disabled={!activeRunId || committing}
              title="/Forkline-Judge-Sandbox/Outputs · 3 artifacts (Audit Dossier, Ledger CSV, Redacted PDF)"
              onClick={() => onCommitBranch(effectiveBranch === 'a' ? 'b' : 'a')}
              data-testid="commit-alt-btn"
            >
              <span>Commit Branch {effectiveBranch === 'a' ? 'B' : 'A'}</span>
            </button>
          ) : null}

          <button
            type="button"
            className={`btn ${commitIsPrimary ? 'btn-primary' : 'btn-secondary'}`}
            disabled={!activeRunId || committing}
            title="/Forkline-Judge-Sandbox/Outputs · 3 artifacts (Audit Dossier, Ledger CSV, Redacted PDF)"
            onClick={() => onCommitBranch(effectiveBranch)}
            data-testid="commit-primary-btn"
          >
            <span>{commitBtnText}</span>
          </button>
        </div>
      </div>
    </section>
  );
};
