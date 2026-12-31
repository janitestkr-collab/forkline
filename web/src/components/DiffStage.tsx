import { lazy, Suspense, useEffect, useMemo, useRef, useState, type FC } from 'react';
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
  computeCommitArtifactCount,
  formatArtifactCountLabel,
  formatMetricCell,
  shortHash,
} from '../lib/format';
import {
  IconCheck,
  IconChevron,
  IconDownload,
  IconLock,
  IconScan,
  IconShield,
} from './Icons';

import { InvoiceReview } from './InvoiceReview';

const ReasoningDrawer = lazy(() => import('./ReasoningDrawer'));

interface DiffStageProps {
  simulatedBox?: boolean;
  run: RunRecord | null;
  mode: RunMode;
  selectedBranch: 'a' | 'b';
  onSelectBranch: (branch: 'a' | 'b') => void;
  commitIsPrimary: boolean;
  committing: boolean;
  commitReceipt: CommitResponse | null;
  onCommitBranch: (branch: 'a' | 'b') => void;
  onOpenXRay: () => void;
  onOpenCommitReceipt: () => void;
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
  simulatedBox,
  commitIsPrimary,
  committing,
  commitReceipt,
  onCommitBranch,
  onOpenXRay,
  onOpenCommitReceipt,
}) => {
  const [reasoningOpen, setReasoningOpen] = useState(false);
  const [showAllMetrics, setShowAllMetrics] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  const isSingle = mode === 'single';
  const effectiveBranch: 'a' | 'b' = isSingle ? 'a' : selectedBranch;

  const metrics: DiffMetricRow[] = run?.diff?.metrics ?? [];
  const findings: DiffFinding[] = run?.diff?.findings ?? [];
  const activeBranchResult =
    effectiveBranch === 'b' ? (run?.branch_b ?? null) : (run?.branch_a ?? null);
  const masking = activeBranchResult?.masking;
  const verifiedPdfs = (effectiveBranch === 'b' ? run?.artifacts?.redacted_pdfs_b :
    run?.artifacts?.redacted_pdfs_a ?? run?.artifacts?.redacted_pdfs) ?? [];
  const canDownloadPdf = masking?.policy !== 'off' && verifiedPdfs.some(
    (pdf) => pdf.masking_verified && pdf.policy_mode === masking?.policy
  );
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

  const visibleMetrics = useMemo(
    () => (showAllMetrics ? metrics : selectExecutiveMetrics(metrics, 4)),
    [metrics, showAllMetrics]
  );

  const hiddenMetricsCount = Math.max(0, metrics.length - visibleMetrics.length);
  const commitArtifactCount = useMemo(
    () => computeCommitArtifactCount(run, effectiveBranch, commitReceipt),
    [run, effectiveBranch, commitReceipt]
  );
  const artifactCountLabel = formatArtifactCountLabel(commitArtifactCount);
  const commitDestTitle = `/Forkline-Judge-Sandbox/Outputs · ${artifactCountLabel} (Dossier, CSV${canDownloadPdf ? ', masked PDFs' : ''})`;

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

  const branchALabel = `Branch A · PII ${run?.branch_a?.masking?.policy ?? run?.policy_a.redact_pii_mode ?? 'pending'}`;
  const branchBLabel = `Branch B · PII ${run?.branch_b?.masking?.policy ?? run?.policy_b?.redact_pii_mode ?? 'pending'}`;
  const firstFinding = findings[0] ?? null;
  const firstReasoning = firstFinding?.reasoning ?? null;
  const activeRunId = run?.id ?? run?.run_id ?? '';
  const commitBtnText = simulatedBox
    ? (committing ? 'Saving…' : `Save Branch ${effectiveBranch.toUpperCase()} locally`)
    : committing
    ? 'Committing to Box'
    : `Commit Branch ${effectiveBranch.toUpperCase()} to Box`;

  return (
    <section
      className="diff-stage"
      aria-label="Deterministic diff and evidence receipt"
      data-testid="diff-stage"
    >
      <div className="diff-stage-top">
        <h2 className="section-heading">Deterministic Diff &amp; Evidence Receipt</h2>

        <div className="diff-stage-actions">
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            disabled={!activeRunId}
            onClick={onOpenXRay}
            data-testid="diff-xray-btn"
          >
            <IconScan size={13} />
            <span>X-Ray</span>
          </button>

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
      </div>

      {!isSingle && run?.diff?.review && (
        <InvoiceReview key={activeRunId} runId={activeRunId} items={run.diff.review} findings={findings} />
      )}

      <div
        className="diff-table-wrap"
        role="region"
        aria-labelledby="diff-table-caption"
        tabIndex={0}
      >
        <table
          className="diff-table"
          data-testid="diff-table"
          data-active-branch={effectiveBranch}
        >
          <caption id="diff-table-caption" className="visually-hidden">
            Deterministic branch policy reconciliation metrics
          </caption>
          <thead>
            <tr>
              <th scope="col">Metric</th>
              <th scope="col" data-col-branch="a">
                {branchALabel}
              </th>
              {!isSingle ? (
                <th scope="col" data-col-branch="b">
                  {branchBLabel}
                </th>
              ) : null}
              {!isSingle ? <th scope="col">Delta</th> : null}
            </tr>
          </thead>
          <tbody>
            {visibleMetrics.length === 0 ? (
              <tr>
                <th scope="row">Awaiting sandbox run</th>
                <td className="num-cell" data-col-label={branchALabel} data-col-branch="a">
                  --
                </td>
                {!isSingle ? (
                  <td className="num-cell" data-col-label={branchBLabel} data-col-branch="b">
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
                    data-col-branch="a"
                  >
                    {formatMetricCell(row.branch_a, row.key, false)}
                  </td>
                  {!isSingle ? (
                    <td
                      className={`num-cell ${row.status_b === 'flag' ? 'cell-status-flag' : 'cell-status-ok'}`}
                      data-col-label={branchBLabel}
                      data-col-branch="b"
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

        {!reasoningOpen && firstFinding && firstReasoning ? (
          <div className="reasoning-subline" data-testid="reasoning-top-finding">
            <span>Top finding: {firstFinding.label}</span>
            <span className="mono-id">
              {' '}
              · {firstReasoning.file_name} ({firstReasoning.locator})
            </span>
          </div>
        ) : null}

        {reasoningOpen ? (
          <Suspense fallback={null}>
            <ReasoningDrawer key={activeRunId}
              run={run}
              effectiveBranch={effectiveBranch}
              isSingle={isSingle}
              totalPiiScrubbed={totalPiiScrubbed}
              piiTokens={piiTokens}
              findings={findings}
            />
          </Suspense>
        ) : null}
      </div>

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
              {masking && (
                <span className="export-menu-item" data-testid="masking-scope">
                  {masking.policy} · {masking.extra_masks} extra masks · {masking.pdf_withheld} PDFs withheld
                </span>
              )}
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
              {canDownloadPdf ? (
              <a
                className="export-menu-item"
                href={buildExportUrl(activeRunId, 'redacted_pdf', effectiveBranch)}
                download
                onClick={() => setExportOpen(false)}
                data-testid="export-link-redacted_pdf"
              >
                <span className="recovery-banner-left">
                  <IconShield size={12} />
                  <span>Masked text PDF</span>
                </span>
                <span className="export-menu-ext mono-code">.pdf</span>
              </a>
              ) : (
                <span className="export-menu-item" data-testid="pdf-unavailable">
                  {masking?.policy === 'off' ? 'Masking off · no PDF' :
                    masking?.pdf_withheld ? 'PDF withheld · check failed' : 'No verified PDF'}
                </span>
              )}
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
          title={commitDestTitle}
          data-testid="commit-dest-hint"
        >
          <span className="mono-path">/Forkline-Judge-Sandbox/Outputs</span> · {artifactCountLabel}
        </span>

        {commitReceipt ? (
          <button
            type="button"
            className="btn btn-ghost btn-compact"
            onClick={onOpenCommitReceipt}
            data-testid="open-commit-receipt-btn"
          >
            <IconCheck className="runtime-glyph" size={12} />
            <span>Receipt ({commitReceipt.box_files.length})</span>
          </button>
        ) : null}

        <div className="paired-cta-group--single">
          <button
            type="button"
            className={`btn ${commitIsPrimary ? 'btn-primary' : 'btn-secondary'}`}
            disabled={!activeRunId || committing}
            title={commitDestTitle}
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
