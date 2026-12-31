import { useEffect, useRef, useState, type FC } from 'react';
import type { CommitResponse, DeleteGuardTestResponse } from '../types/schema';
import { testDeleteGuard } from '../lib/api';
import {
  copyTextToClipboard,
  formatArtifactCountLabel,
  formatDurationMs,
  formatHeaderTrace,
  formatTimestampShort,
  shortHash,
} from '../lib/format';
import type { TransientTimerHub } from '../lib/motion';
import { useOverlayFocus } from '../hooks/useOverlayFocus';
import { IconBlock, IconCheck, IconClose, IconCopy, IconFile, IconShield } from './Icons';
import '../styles/overlays.css';

interface BoxCommitDrawerProps {
  isOpen: boolean;
  receipt: CommitResponse | null;
  committedBranch: 'a' | 'b';
  folderId: string;
  timerHub: TransientTimerHub;
  onClose: () => void;
}

export const BoxCommitDrawer: FC<BoxCommitDrawerProps> = ({
  isOpen,
  receipt,
  committedBranch,
  folderId,
  timerHub,
  onClose,
}) => {
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [testingDelete, setTestingDelete] = useState<boolean>(false);
  const [deleteProbeResult, setDeleteProbeResult] = useState<DeleteGuardTestResponse | null>(null);
  const [deleteProbeError, setDeleteProbeError] = useState<string | null>(null);

  useOverlayFocus(isOpen, drawerRef, onClose);

  const checkpointId = receipt?.checkpoint_id ?? '';
  useEffect(() => {
    setDeleteProbeResult(null);
    setDeleteProbeError(null);
    setCopiedId(null);
  }, [checkpointId]);

  if (!isOpen || !receipt) return null;

  const isLiveGateway = receipt.storage_mode === 'live_box_gateway';
  const fileCount = receipt.box_files.length;

  const handleCopySha = async (fileId: string, sha256: string) => {
    const copied = await copyTextToClipboard(sha256);
    if (copied) {
      setCopiedId(fileId);
      timerHub.schedule(() => setCopiedId((prev) => (prev === fileId ? null : prev)), 1800);
    }
  };

  const handleTestDeleteGuard = async () => {
    setTestingDelete(true);
    setDeleteProbeError(null);
    try {
      const result = await testDeleteGuard(folderId || undefined);
      setDeleteProbeResult(result);
    } catch (err) {
      setDeleteProbeError(
        err instanceof Error ? err.message : 'Unable to execute Box DELETE 403 check.'
      );
    } finally {
      setTestingDelete(false);
    }
  };

  const activeDeleteCheck = deleteProbeResult ?? {
    attempted_path: receipt.non_destructive_delete_check.attempted_path,
    gateway_status: receipt.non_destructive_delete_check.gateway_status,
    blocked: receipt.non_destructive_delete_check.blocked,
    source_intact: receipt.non_destructive_delete_check.source_intact,
    header_trace: receipt.non_destructive_delete_check.header_trace,
    storage_mode: receipt.storage_mode,
    verified_at: '',
    elapsed_ms: 0,
  };

  return (
    <div
      className="overlay-backdrop overlay-backdrop--drawer"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={drawerRef}
        className="inspector-drawer commit-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="box-commit-drawer-title"
        tabIndex={-1}
        data-testid="commit-receipt"
      >
        <div className="inspector-header">
          <div className="recovery-banner-left">
            <IconCheck className="runtime-glyph" size={16} drawing />
            <h2 id="box-commit-drawer-title" className="section-heading">
              {isLiveGateway ? 'Box Commit Receipt' : 'Local save · Simulated Box'}
            </h2>
            <span className="chip chip--success">Branch {committedBranch.toUpperCase()}</span>
          </div>

          <button
            type="button"
            className="btn btn-ghost btn-compact"
            onClick={onClose}
            aria-label="Close Box Commit Receipt drawer"
            data-testid="close-commit-drawer"
          >
            <IconClose size={14} />
          </button>
        </div>

        <div className="inspector-body">
          <section className="commit-drawer-section" aria-label="Committed Box artifacts">
            <div className="section-heading-row">
              <h3 className="section-heading">{isLiveGateway ? 'Versioned Artifacts Written' : 'Latest simulated save'}</h3>
              <span className="section-meta mono-path">/Forkline-Judge-Sandbox/Outputs</span>
            </div>

            <div className="commit-drawer-meta-bar">
              <span className={`chip ${isLiveGateway ? 'chip--success' : 'chip--secure'}`}>
                {isLiveGateway ? 'Live Box Gateway' : 'Local Box Parity'}
              </span>
              <span className="chip mono-figure" data-testid="commit-drawer-count">
                {formatArtifactCountLabel(fileCount)}
              </span>
              <span className="chip mono-id" data-testid="commit-drawer-checkpoint">
                Checkpoint {receipt.checkpoint_id}
              </span>
              <span className="chip chip--blocked mono-code">
                DELETE {activeDeleteCheck.gateway_status} Blocked
              </span>
            </div>

            <ul className="commit-drawer-files" data-testid="commit-drawer-files">
              {receipt.box_files.map((item, idx) => {
                const isCopied = copiedId === item.box_file_id;
                return (
                  <li key={`${item.box_file_id}-${idx}`} className="commit-drawer-file-card">
                    <div className="commit-drawer-file-top">
                      <span className="recovery-banner-left">
                        <IconFile className="proof-pill-icon" size={13} />
                        <span className="mono-path">{item.name}</span>
                      </span>
                      <span className="chip chip--success mono-figure">
                        {isLiveGateway ? 'HTTP' : 'Simulated'} {item.http_status}
                      </span>
                    </div>

                    <div className="commit-drawer-file-bottom">
                      <span className="section-meta mono-id">
                        {item.box_file_id} · {item.version_id}
                      </span>

                      <button
                        type="button"
                        className="sha-copy-chip mono-hash"
                        onClick={() => {
                          void handleCopySha(item.box_file_id, item.sha256);
                        }}
                        aria-label={`Copy SHA-256 for ${item.name}`}
                        data-testid={`commit-copy-sha-${idx}`}
                      >
                        {isCopied ? (
                          <IconCheck className="runtime-glyph" size={12} drawing />
                        ) : (
                          <IconCopy size={12} />
                        )}
                        <span>{isCopied ? 'Copied' : `sha256:${shortHash(item.sha256, 12)}`}</span>
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          </section>

          <section className="commit-drawer-section" aria-label="Non-destructive DELETE 403 guardrail">
            <div className="section-heading-row">
              <div className="recovery-banner-left">
                <IconShield className="proof-pill-icon" size={14} />
                <h3 className="section-heading">{isLiveGateway ? 'Non-Destructive Gateway Proof' : 'Simulated Box DELETE'}</h3>
              </div>

              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={() => {
                  void handleTestDeleteGuard();
                }}
                disabled={testingDelete}
                data-testid="test-delete-guard-btn"
              >
                <IconBlock size={13} />
                <span>{testingDelete ? 'Testing DELETE 403' : 'Test DELETE 403'}</span>
              </button>
            </div>

            {deleteProbeError ? (
              <p className="field-error" role="alert" data-testid="delete-guard-error">
                {deleteProbeError}
              </p>
            ) : null}

            <div className="delete-guard-card" data-testid="delete-guard-result">
              <div className="delete-guard-head">
                <span className="chip chip--blocked mono-code" data-testid="delete-guard-badge">
                  {activeDeleteCheck.gateway_status} Blocked · source_intact:{' '}
                  {String(activeDeleteCheck.source_intact)}
                </span>
                {deleteProbeResult ? (
                  <span className="chip chip--success mono-figure">
                    {isLiveGateway ? 'Live probe' : 'Local simulation'} · {formatDurationMs(deleteProbeResult.elapsed_ms)}
                  </span>
                ) : null}
              </div>

              <div className="menu-group">
                <div className="menu-group-row">
                  <span className="section-meta">Attempted path</span>
                  <span className="mono-path">{activeDeleteCheck.attempted_path}</span>
                </div>
                <div className="menu-group-row menu-group-row--trace">
                  <span className="section-meta">{isLiveGateway ? 'Gateway trace' : 'Simulation trace'}</span>
                  <span className="mono-code delete-guard-trace-value">
                    {formatHeaderTrace(activeDeleteCheck.header_trace)}
                  </span>
                </div>
                {deleteProbeResult?.verified_at ? (
                  <div className="menu-group-row">
                    <span className="section-meta">Verified at</span>
                    <span className="mono-figure">
                      {formatTimestampShort(deleteProbeResult.verified_at)}
                    </span>
                  </div>
                ) : null}
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};

export default BoxCommitDrawer;
