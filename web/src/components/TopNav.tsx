import type { FC } from 'react';
import type { RunMode, RuntimeInfo } from '../types/schema';
import { formatRuntimeLabel, isLocalParityMode } from '../lib/format';
import { IconCommand, IconForkMark, IconPlay, IconSearch, IconStatusNode } from './Icons';

interface TopNavProps {
  runtime: RuntimeInfo | null;
  vmSecretsCount: number;
  mode: RunMode;
  isRunning: boolean;
  runDisabled?: boolean;
  topActionIsPrimary: boolean;
  onRunAction: () => void;
  onOpenPalette: () => void;
  onResetToConsole: () => void;
}

export const TopNav: FC<TopNavProps> = ({
  runtime,
  vmSecretsCount,
  mode,
  isRunning,
  runDisabled = false,
  topActionIsPrimary,
  onRunAction,
  onOpenPalette,
  onResetToConsole,
}) => {
  const spriteName = runtime?.sprite_name ?? 'forkline-core';
  const checkpointId = runtime?.current_checkpoint_id ?? 'v14';
  const isLocalParity = runtime
    ? isLocalParityMode(runtime.environment, runtime.badge_label)
    : true;
  const honestLabel = runtime?.dedicated_chamber ? 'Custom API · Simulated Box' : runtime
    ? formatRuntimeLabel(runtime.environment, runtime.badge_label)
    : 'Connecting sandbox';
  const mobileStatusShort = runtime?.dedicated_chamber ? 'Simulated Box' : runtime
    ? isLocalParity
      ? 'Parity'
      : 'Live'
    : 'Connecting';
  const ctaLabel =
    mode === 'exfil_probe'
      ? isRunning
        ? 'Running Probe'
        : 'Re-run Probe'
      : runtime?.dedicated_chamber ? (isRunning ? 'Analyzing…' : 'Run analysis') : isRunning
        ? 'Forking Sandbox'
        : 'Fork & Run';

  return (
    <header className="top-nav">
      <div className="top-nav-inner">
        <div className="brand-cluster">
          <button
            type="button"
            className="brand-mark-btn"
            onClick={onResetToConsole}
            aria-label="Forkline console home"
          >
            <span className="brand-mark-row">
              <IconForkMark className="brand-mark-glyph" size={19} />
              <span className="brand-wordmark">Forkline</span>
            </span>
            <span className="mobile-trust-line" data-testid="mobile-trust-line">
              <IconStatusNode
                className={`runtime-glyph ${isLocalParity ? 'runtime-glyph--parity' : ''} ${isRunning ? 'fl-icon--pulse' : ''}`.trim()}
                size={8}
              />
              <span>
                {vmSecretsCount} VM secrets · {mobileStatusShort}
              </span>
            </span>
          </button>

          <div className="runtime-bar" aria-label="Runtime status">
            <IconStatusNode
              className={`runtime-glyph ${isLocalParity ? 'runtime-glyph--parity' : ''} ${isRunning ? 'fl-icon--pulse' : ''}`.trim()}
              size={10}
            />
            <span className="runtime-seg mono-id">{spriteName}</span>
            <span className="runtime-dot" aria-hidden="true" />
            <span className="runtime-seg mono-id" data-testid="top-checkpoint-id">
              {checkpointId}
            </span>
            <span className="runtime-dot" aria-hidden="true" />
            <span className="runtime-seg mono-figure">{vmSecretsCount} VM secrets</span>
            <span className="runtime-dot" aria-hidden="true" />
            <span
              className="runtime-honest-tag"
              data-testid="runtime-badge"
              title={runtime?.badge_label ?? honestLabel}
            >
              {honestLabel}
            </span>
          </div>
        </div>

        <div className="nav-actions">
          <button
            type="button"
            className="btn btn-secondary kbd-btn"
            onClick={onOpenPalette}
            aria-label="Open command palette"
            aria-keyshortcuts="Meta+K Control+K"
            data-testid="palette-trigger"
          >
            <kbd className="kbd-chip kbd-chip--desktop">
              <IconCommand size={12} />
              <span>K</span>
            </kbd>
            <IconSearch className="kbd-search--mobile" size={16} />
          </button>

          <button
            type="button"
            className={`btn ${topActionIsPrimary ? 'btn-primary' : 'btn-secondary'}`}
            onClick={onRunAction}
            disabled={isRunning || runDisabled}
            data-testid="top-run-cta"
          >
            <IconPlay size={13} />
            <span>{ctaLabel}</span>
          </button>
        </div>
      </div>
    </header>
  );
};
