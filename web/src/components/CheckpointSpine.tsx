import { useEffect, useRef, useState, type FC } from 'react';
import type { CheckpointEntry, RunMode, RunRecord, StreamStepEntry } from '../types/schema';
import { formatCheckpointComment, formatDurationMs } from '../lib/format';
import { IconCheck, IconChevron, IconRewind, IconStatusNode } from './Icons';

interface CheckpointSpineProps {
  dedicated?: boolean;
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
  dedicated,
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
  const [streamOpen, setStreamOpen] = useState<boolean>(false);
  const [unreadCount, setUnreadCount] = useState<number>(0);

  const streamListRef = useRef<HTMLOListElement | null>(null);
  const isNearBottomRef = useRef<boolean>(true);
  const prevStepCountRef = useRef<number>(streamSteps.length);
  const prevFirstStepIdRef = useRef<string | null>(streamSteps[0]?.id ?? null);

  // Auto-open Fork stream whenever a live run starts so SSE events stream visibly
  useEffect(() => {
    if (isRunning) {
      setStreamOpen(true);
    }
  }, [isRunning]);

  // Collapse stream cleanly when Rewind replaces history with a single rewind step
  useEffect(() => {
    if (!isRunning && streamSteps.length === 1 && streamSteps[0]?.type === 'checkpoint_rewound') {
      setStreamOpen(false);
    }
  }, [isRunning, streamSteps]);

  useEffect(() => {
    const prevCount = prevStepCountRef.current;
    const prevFirstId = prevFirstStepIdRef.current;
    const nextCount = streamSteps.length;
    const nextFirstId = streamSteps[0]?.id ?? null;
    prevStepCountRef.current = nextCount;
    prevFirstStepIdRef.current = nextFirstId;

    if (nextCount === 0) {
      setUnreadCount(0);
      isNearBottomRef.current = true;
      return;
    }

    if (nextCount > prevCount) {
      const el = streamListRef.current;
      const wasPrepended = prevCount > 0 && nextFirstId !== prevFirstId;
      if (wasPrepended) {
        if (el) el.scrollTop = 0;
        return;
      }
      if (streamOpen && el && isNearBottomRef.current) {
        el.scrollTop = el.scrollHeight;
      } else if (streamOpen && el && !isNearBottomRef.current) {
        setUnreadCount((prev) => prev + (nextCount - prevCount));
      }
    }
  }, [streamSteps, streamOpen]);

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
  const egressLabel = activeRun?.preflight?.egress_policy ?? (dedicated ? 'Pending' : 'DENY *');
  const connectorsVisible = activeRun?.preflight?.connectors_visible ?? 0;
  const showPostureFooter = !streamOpen || streamSteps.length === 0;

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
          <span className="mono-id">Checkpoint {activeCp?.id ?? (dedicated ? '—' : 'v14')}</span>
          <span className="spine-mobile-rewind">
            <IconRewind size={11} />
            <span>Rewind</span>
          </span>
        </span>
        <span className="spine-mobile-right">
          <span className="spine-mobile-count">
            <span className="mono-figure">{checkpoints.length}</span>{' '}
            {checkpoints.length === 1 ? 'checkpoint' : 'checkpoints'}
          </span>
          <IconChevron
            className={`chevron-caret ${mobileOpen ? 'is-open' : ''}`}
            size={12}
          />
        </span>
      </button>

      <div className="spine-body">
        <div>
          <div className="section-heading-row">
            <h2 className="section-heading">{dedicated ? 'Session history' : 'Checkpoint & Fork Spine'}</h2>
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

                  {!cp.active && cleanComment ? (
                    <p className="spine-comment-line" title={cleanComment}>
                      {cleanComment}
                    </p>
                  ) : null}

                  {cp.active ? (
                    <ul className="spine-branches" aria-label={dedicated ? 'Policy comparison' : 'Ephemeral fork branches'}>
                      <li className="spine-branch-item">
                        <div className="spine-branch-head">
                          <span className="spine-branch-name mono-id">{dedicated ? 'policy-a' : 'fork-a'}</span>
                          <span className="chip chip--success spine-branch-pill mono-code">
                            {dedicated ? egressLabel : `${egressLabel}, labels:${connectorsVisible === 0 ? '[]' : `[${connectorsVisible}]`}`}
                          </span>
                        </div>
                        <span className="spine-branch-policy" title={policyAName}>
                          {policyAName}
                        </span>
                      </li>
                      {mode !== 'single' ? (
                        <li className="spine-branch-item" data-testid="spine-branch-b">
                          <div className="spine-branch-head">
                            <span className="spine-branch-name mono-id">{dedicated ? 'policy-b' : 'fork-b'}</span>
                            <span className="chip spine-branch-pill">{dedicated ? 'Branch B' : 'isolated · Branch B'}</span>
                          </div>
                          <span className="spine-branch-policy" title={policyBName}>
                            {policyBName}
                          </span>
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
                        {dedicated ? 'Show the saved result at' : 'Restore POSIX disk and SQLite WAL to checkpoint'}{' '}
                        <span className="mono-id">{cp.id}</span>? {dedicated ? 'Files stay unchanged.' : 'Reconnect takes 1 to 3 seconds.'}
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
            <h2 className="stream-heading">
              <button
                type="button"
                className="stream-toggle"
                aria-expanded={streamOpen}
                onClick={() => setStreamOpen((prev) => !prev)}
                data-testid="stream-toggle"
              >
                <span className="stream-toggle-label">
                  <span className="section-heading">{dedicated ? 'Analysis log' : 'Fork stream'}</span>
                  <span className="section-meta mono-figure">
                    · {streamSteps.length} {streamSteps.length === 1 ? 'event' : 'events'}
                  </span>
                </span>
                <IconChevron
                  className={`chevron-caret ${streamOpen ? 'is-open' : ''}`}
                  size={12}
                />
              </button>
            </h2>

            <div className="stream-log-wrap" hidden={!streamOpen}>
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

        {showPostureFooter ? (
          <div className="chamber-posture" data-testid="chamber-posture-footer">
            <div className="chamber-posture-row">
              <span className="section-meta">{dedicated ? 'Service' : 'Template'}</span>
              <span className="mono-id">{dedicated ? 'darkroom-base' : 'darkroom-base@v1'}</span>
            </div>
            <div className="chamber-posture-row">
              <span className="section-meta">Egress</span>
              <span className="mono-code">{egressLabel}</span>
            </div>
            <div className="chamber-posture-row">
              <span className="section-meta">Disk</span>
              <span className="mono-code">{dedicated ? (activeRun?.preflight?.passed ? 'Files cleared' : 'Pending') : '--ephemeral-disk'}</span>
            </div>
          </div>
        ) : null}
      </div>
    </aside>
  );
};
