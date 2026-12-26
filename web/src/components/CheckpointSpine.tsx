import { useState, type FC } from 'react';
import type { BoxFileItem, CheckpointEntry, RunMode, RunRecord, StreamStepEntry } from '../types/schema';
import { formatBytes, formatDurationMs } from '../lib/format';
import { IconCheck, IconRewind, IconStatusNode } from './Icons';

interface CheckpointSpineProps {
  checkpoints: CheckpointEntry[];
  activeRun: RunRecord | null;
  mode: RunMode;
  files: BoxFileItem[];
  selectedFileIds: string[];
  onToggleFileSelection: (fileId: string) => void;
  rewindingCheckpointId: string | null;
  onConfirmRewind: (checkpointId: string) => void;
  streamSteps: StreamStepEntry[];
  isRunning: boolean;
}

export const CheckpointSpine: FC<CheckpointSpineProps> = ({
  checkpoints,
  activeRun,
  mode,
  files,
  selectedFileIds,
  onToggleFileSelection,
  rewindingCheckpointId,
  onConfirmRewind,
  streamSteps,
  isRunning,
}) => {
  const [confirmingId, setConfirmingId] = useState<string | null>(null);

  const policyAName = activeRun?.policy_a.name ?? 'Strict Audit';
  const policyBName = activeRun?.policy_b?.name ?? 'Standard';
  const egressLabel = activeRun?.preflight.egress_policy ?? 'DENY *';
  const connectorsVisible = activeRun?.preflight.connectors_visible ?? 0;

  return (
    <aside className="spine-rail" aria-label="Checkpoint spine and source files">
      <div>
        <div className="section-heading-row">
          <h2 className="section-heading">Checkpoint &amp; Fork Spine</h2>
          {activeRun ? (
            <span className="section-meta mono-figure">
              {formatDurationMs(activeRun.duration_ms)}
            </span>
          ) : null}
        </div>

        <ol className="spine-list" data-testid="checkpoint-spine">
          {checkpoints.map((cp) => {
            const isConfirming = confirmingId === cp.id;
            const isRewindingThis = rewindingCheckpointId === cp.id;

            return (
              <li key={cp.id} className="spine-node">
                <IconStatusNode
                  className={`spine-marker ${cp.active ? 'spine-marker--active' : ''}`}
                  size={13}
                />

                <div className="spine-row">
                  <div className="spine-row-left">
                    <span className="mono-id">{cp.id}</span>
                    {cp.active ? <span className="chip chip--success">Active</span> : null}
                    {!cp.active && cp.comment ? (
                      <span className="section-meta">{cp.comment}</span>
                    ) : null}
                  </div>

                  {!cp.active ? (
                    <button
                      type="button"
                      className="btn btn-ghost btn-compact"
                      onClick={() => setConfirmingId(isConfirming ? null : cp.id)}
                      disabled={isRunning || rewindingCheckpointId !== null}
                      aria-expanded={isConfirming}
                      data-testid={`rewind-btn-${cp.id}`}
                    >
                      <IconRewind size={12} />
                      <span>{isRewindingThis ? 'Rewinding' : 'Rewind'}</span>
                    </button>
                  ) : null}
                </div>

                {cp.active ? (
                  <ul className="spine-branches" aria-label="Ephemeral fork branches">
                    <li className="spine-branch-item">
                      <span className="spine-branch-name mono-id">fork-a</span>
                      <span className="spine-branch-policy">{policyAName}</span>
                      <span className="chip chip--success mono-code">
                        {egressLabel}, labels:{connectorsVisible === 0 ? '[]' : `[${connectorsVisible}]`}
                      </span>
                    </li>
                    {mode !== 'single' ? (
                      <li className="spine-branch-item">
                        <span className="spine-branch-name mono-id">fork-b</span>
                        <span className="spine-branch-policy">{policyBName}</span>
                        <span className="chip mono-id">fork-b</span>
                      </li>
                    ) : null}
                  </ul>
                ) : null}

                {isConfirming ? (
                  <div
                    className="confirm-inline-card"
                    role="region"
                    aria-label={`Confirm rewind to ${cp.id}`}
                    data-testid={`rewind-confirm-${cp.id}`}
                  >
                    <p className="confirm-inline-text">
                      Restore POSIX disk and SQLite WAL to checkpoint{' '}
                      <span className="mono-id">{cp.id}</span>? Reconnect takes 1 to 3 seconds.
                    </p>
                    <div className="confirm-inline-actions">
                      <button
                        type="button"
                        className="btn btn-danger btn-compact"
                        onClick={() => {
                          setConfirmingId(null);
                          onConfirmRewind(cp.id);
                        }}
                        data-testid={`rewind-confirm-submit-${cp.id}`}
                      >
                        <IconRewind size={12} />
                        <span>Restore {cp.id}</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-compact"
                        onClick={() => setConfirmingId(null)}
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                ) : null}
              </li>
            );
          })}
        </ol>
      </div>

      {streamSteps.length > 0 ? (
        <div className="rail-section">
          <div className="section-heading-row">
            <h2 className="section-heading">Fork stream</h2>
            <span className="section-meta mono-figure">{streamSteps.length} events</span>
          </div>
          <ol className="stream-log" aria-live="polite" data-testid="stream-log">
            {streamSteps.map((step) => (
              <li key={step.id} className="stream-step">
                <IconCheck
                  className={step.status === 'blocked' ? 'runtime-glyph--warn' : 'runtime-glyph'}
                  size={13}
                />
                <div className="stream-step-body">
                  <span className="stream-step-title">{step.label}</span>
                  <span className="stream-step-detail">{step.detail}</span>
                </div>
              </li>
            ))}
          </ol>
        </div>
      ) : null}

      <div className="rail-section">
        <div className="section-heading-row">
          <h2 className="section-heading">Box source files</h2>
          <span className="section-meta mono-figure">
            {selectedFileIds.length}/{files.length} selected
          </span>
        </div>

        <ul className="file-list" data-testid="box-file-list">
          {files.map((file) => {
            const checked = selectedFileIds.includes(file.id);
            const isHostile = file.threat_tag === 'hostile_probe';
            return (
              <li key={file.id} className="file-row">
                <label className="file-check-label">
                  <input
                    type="checkbox"
                    className="file-checkbox"
                    checked={checked}
                    onChange={() => onToggleFileSelection(file.id)}
                  />
                  <span className="file-name mono-path" title={file.name}>
                    {file.name}
                  </span>
                </label>

                <div className="file-meta-right">
                  {isHostile ? <span className="chip chip--blocked">Probe</span> : null}
                  <span className="file-size mono-figure">{formatBytes(file.size_bytes)}</span>
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </aside>
  );
};
