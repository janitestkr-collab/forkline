import { useEffect, useRef, useState, type FC } from 'react';
import type { CommitResponse, DiffFinding, DiffMetricRow, PiiTokenMetadata, RunMode, RunRecord } from '../types/schema';
import { buildExportUrl } from '../lib/api';
import { formatMetricCell, formatUsd, shortHash } from '../lib/format';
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
  const previousCountRef = useRef<number>(0);
  const piiCountRef = useRef<HTMLSpanElement | null>(null);

  const metrics: DiffMetricRow[] = run?.diff?.metrics ?? [];
  const findings: DiffFinding[] = run?.diff?.findings ?? [];
  const piiTokens: PiiTokenMetadata[] =
    run?.pii_tokens ?? run?.branch_a?.pii_tokens ?? [];
  const totalPiiScrubbed =
    run?.branch_a?.totals.pii_tokens_scrubbed ?? piiTokens.length;

  useEffect(() => {
    rollNumericText(
      piiCountRef.current,
      previousCountRef.current,
      totalPiiScrubbed,
      (v) => `${Math.round(v)} tokens scrubbed`
    );
    previousCountRef.current = totalPiiScrubbed;
  }, [totalPiiScrubbed]);

  const branchALabel = `Branch A (${run?.policy_a.name ?? 'Strict Audit'})`;
  const branchBLabel = `Branch B (${run?.policy_b?.name ?? 'Standard'})`;
  const firstReasoning = findings[0]?.reasoning ?? null;
  const activeRunId = run?.id ?? run?.run_id ?? '';
  const isSingle = mode === 'single';
  const effectiveBranch: 'a' | 'b' = isSingle ? 'a' : selectedBranch;
  const commitBtnText = committing
    ? 'Committing to Box'
    : `Commit Branch ${effectiveBranch.toUpperCase()} to Box`;

  return (
    <section className="diff-stage" aria-label="Deterministic diff and evidence receipt">
      <div className="diff-stage-top">
        <h2 className="section-heading">Deterministic Diff &amp; Evidence Receipt</h2>

        {!isSingle ? (
          <div className="branch-selector" role="group" aria-label="Target commit branch">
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
            {metrics.length === 0 ? (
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
              metrics.map((row) => (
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
                      {row.delta !== null && row.delta !== '' && row.delta !== 0 ? (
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
      </div>

      <div className="pii-summary-bar" data-testid="pii-summary">
        <div className="recovery-banner-left">
          <IconLock className="proof-pill-icon" size={13} />
          <span>Local PII redaction (vaulted in SQLite WAL, zero plaintext exposed):</span>
          <span ref={piiCountRef} className="mono-figure">
            {totalPiiScrubbed} tokens scrubbed
          </span>
        </div>

        <div className="pii-token-list">
          {piiTokens.slice(0, 4).map((item) => (
            <span key={`${item.token}-${item.sha256}`} className="chip chip--secure mono-code">
              {item.token}
            </span>
          ))}
        </div>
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
                        {typeof finding.reasoning.computed_value === 'number'
                          ? formatUsd(finding.reasoning.computed_value)
                          : String(finding.reasoning.computed_value)}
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
            Non-destructive check: <span className="mono-path">{commitReceipt.non_destructive_delete_check.attempted_path}</span> refused by gateway (source intact).
          </div>
        </div>
      ) : null}

      <div className="stage-footer-bar">
        <div className="export-group" role="group" aria-label="Export artifacts">
          {activeRunId ? (
            <>
              <a
                className="btn btn-secondary btn-compact"
                href={buildExportUrl(activeRunId, 'md', effectiveBranch)}
                download
              >
                <IconDownload size={12} />
                <span>Dossier MD</span>
              </a>
              <a
                className="btn btn-secondary btn-compact"
                href={buildExportUrl(activeRunId, 'csv', effectiveBranch)}
                download
              >
                <IconDownload size={12} />
                <span>Ledger CSV</span>
              </a>
              <a
                className="btn btn-secondary btn-compact"
                href={buildExportUrl(activeRunId, 'redacted_pdf', effectiveBranch)}
                download
              >
                <IconShield size={12} />
                <span>Redacted PDF</span>
              </a>
              <a
                className="btn btn-secondary btn-compact"
                href={buildExportUrl(activeRunId, 'json', effectiveBranch)}
                download
              >
                <IconDownload size={12} />
                <span>JSON</span>
              </a>
            </>
          ) : null}
        </div>

        <div className={isSingle ? 'paired-cta-group--single' : 'paired-cta-group'}>
          {!isSingle ? (
            <button
              type="button"
              className="btn btn-secondary"
              disabled={!activeRunId || committing}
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
