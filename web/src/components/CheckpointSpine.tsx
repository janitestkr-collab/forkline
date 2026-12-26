import { useEffect, useRef, useState, type FC } from 'react';
import type { CheckpointEntry, RunMode, RunRecord, StreamStepEntry } from '../types/schema';
import { formatCheckpointComment, formatDurationMs } from '../lib/format';
import { IconCheck, IconChevron, IconRewind, IconStatusNode } from './Icons';

interface CheckpointSpineProps {
  checkpoints: CheckpointEntry[];
  activeRun: RunRecord | null;
  mode: RunMode;
  rewindingCheckpointId: string | null;
  onConfirmRewind: (checkpointId: string) => void;
  streamSteps: StreamStepEntry[];
  isRunning: boolean;
}

const STREAM_AUTO_SCROLL_THRESHOLD_PX = 52;

export const CheckpointSpine: FC<CheckpointSpineProps> = ({
  checkpoints,
  activeRun,
  mode,
  rewindingCheckpointId,
  onConfirmRewind,
  streamSteps,
  isRunning,
}) => {
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [mobileOpen, setMobileOpen] = useState<boolean>(false);
  const [showAllCheckpoints, setShowAllCheckpoints] = useState<boolean>(false);
  const [unreadCount, setUnreadCount] = useState<number>(0);

  const streamListRef = useRef<HTMLOListElement | null>(null);
  const isNearBottomRef = useRef<boolean>(true);
  const prevStepCountRef = useRef<number>(streamSteps.length);

  useEffect(() => {
    const prevCount = prevStepCountRef.current;
    const nextCount = streamSteps.length;
    prevStepCountRef.current = nextCount;

    if (nextCount === 0) {
      setUnreadCount(0);
      isNearBottomRef.current = true;
      return;
    }

    if (nextCount > prevCount) {
      const el = streamListRef.current;
      if (el && isNearBottomRef.current) {
        el.scrollTop = el.scrollHeight;
      } else if (el && !isNearBottomRef.current) {
        setUnreadCount((prev) => prev + (nextCount - prevCount));
      }
    }
  }, [streamSteps.length]);

  const handleStreamScroll = () => {
    const el = streamListRef.current;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    const nearBottom = distance <= STREAM_AUTO_SCROLL_THRESHOLD_PX;
    isNearBottomRef.current = nearBottom;
    if (nearBottom && unreadCount > 0) {
      setUnreadCount(0);
    }
  };

  const scrollStreamToBottom = () => {
    const el = streamListRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
    isNearBottomRef.current = true;
    setUnreadCount(0);
  };

  const activeIndex = checkpoints.findIndex((cp) => cp.active);
  const activeCp = activeIndex >= 0 ? checkpoints[activeIndex] : (checkpoints[0] ?? null);
  const visibleCheckpoints =
    showAllCheckpoints || checkpoints.length <= 3
      ? checkpoints
      : activeCp && activeIndex >= 3
        ? [...checkpoints.slice(0, 2), activeCp]
        : checkpoints.slice(0, 3);
  const hiddenCpCount = Math.max(0, checkpoints.length - visibleCheckpoints.length);

  const policyAName = activeRun?.policy_a.name ?? 'Strict Audit';
  const policyBName = activeRun?.policy_b?.name ?? 'Standard';
  const egressLabel = activeRun?.preflight.egress_policy ?? 'DENY *';
  const connectorsVisible = activeRun?.preflight.connectors_visible ?? 0;

  return (
    <aside
      className="spine-rail"
      aria-label="Checkpoint and fork spine"
      data-mobile-open={mobileOpen ? 'true' : 'false'}
    >
      <button
        type="button"
        className="spine-mobile-bar"
        aria-expanded={mobileOpen}
        onClick={() => setMobileOpen((prev) => !prev)}
        data-testid="spine-mobile-toggle"
      >
        <span className="spine-mobile-left">
          <IconStatusNode className="runtime-glyph" size={10} />
          <span className="mono-id">Checkpoint {activeCp?.id ?? 'v14'}</span>
          <span className="runtime-dot" aria-hidden="true" />
          <span className="section-meta">Rewind</span>
        </span>
        <span className="spine-mobile-right">
          <span className="mono-figure">{checkpoints.length}</span>
          <IconChevron
            className={`chevron-caret ${mobileOpen ? 'is-open' : ''}`}
            size={12}
          />
        </span>
      </button>

      <div className="spine-body">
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
            {visibleCheckpoints.map((cp) => {
              const isConfirming = confirmingId === cp.id;
              const isRewindingThis = rewindingCheckpointId === cp.id;
              const cleanComment = formatCheckpointComment(cp.comment);

              return (
                <li key={cp.id} className="spine-node">
                  <IconStatusNode
                    className={`spine-marker ${cp.active ? 'spine-marker--active' : ''}`}
                    size={12}
                  />

                  <div className="spine-row">
                    <div className="spine-row-left">
                      <span className="mono-id">{cp.id}</span>
                      {cp.active ? <span className="chip chip--success">Active</span> : null}
                      {!cp.active && cleanComment ? (
                        <span className="spine-comment" title={cleanComment}>
                          {cleanComment}
                        </span>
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
                          <span className="chip">isolated · Branch B</span>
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

          {hiddenCpCount > 0 || showAllCheckpoints ? (
            <button
              type="button"
              className="btn btn-ghost btn-compact spine-more-btn"
              onClick={() => setShowAllCheckpoints((prev) => !prev)}
              data-testid="spine-more-toggle"
            >
              {showAllCheckpoints ? 'Show recent 3' : `Show ${hiddenCpCount} earlier`}
            </button>
          ) : null}
        </div>

        {streamSteps.length > 0 ? (
          <div className="rail-section">
            <div className="section-heading-row">
              <h2 className="section-heading">Fork stream</h2>
              <span className="section-meta mono-figure">{streamSteps.length} events</span>
            </div>

            <div className="stream-log-wrap">
              <ol
                ref={streamListRef}
                className="stream-log"
                aria-live="polite"
                onScroll={handleStreamScroll}
                data-testid="stream-log"
              >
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

              {unreadCount > 0 ? (
                <button
                  type="button"
                  className="stream-unread-pill mono-figure"
                  onClick={scrollStreamToBottom}
                  data-testid="stream-unread-pill"
                >
                  New {unreadCount}
                </button>
              ) : null}
            </div>
          </div>
        ) : null}
      </div>
    </aside>
  );
};
