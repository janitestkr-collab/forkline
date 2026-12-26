import type { FC } from 'react';
import { IconBlock, IconCheck, IconClose, IconRewind } from './Icons';

export interface BannerNotice {
  tone: 'error' | 'success' | 'reconnect' | 'info';
  message: string;
  actionLabel?: string;
  onAction?: () => void;
}

interface RecoveryBannerProps {
  notice: BannerNotice | null;
  onDismiss: () => void;
}

export const RecoveryBanner: FC<RecoveryBannerProps> = ({ notice, onDismiss }) => {
  if (!notice) return null;

  const isCritical = notice.tone === 'error';
  const toneClass =
    notice.tone === 'error'
      ? 'recovery-banner--error'
      : notice.tone === 'success'
        ? 'recovery-banner--success'
        : notice.tone === 'reconnect'
          ? 'recovery-banner--reconnect'
          : '';

  return (
    <div
      className={`recovery-banner ${toneClass}`.trim()}
      role={isCritical ? 'alert' : 'status'}
      aria-live={isCritical ? 'assertive' : 'polite'}
      data-testid="recovery-banner"
    >
      <div className="recovery-banner-left">
        {notice.tone === 'error' ? (
          <IconBlock className="runtime-glyph--warn" size={14} />
        ) : notice.tone === 'success' ? (
          <IconCheck className="runtime-glyph" size={14} drawing />
        ) : (
          <IconRewind size={14} />
        )}
        <span>{notice.message}</span>
      </div>

      <div className="recovery-banner-actions">
        {notice.actionLabel && notice.onAction ? (
          <button
            type="button"
            className="btn btn-surface btn-compact"
            onClick={notice.onAction}
          >
            {notice.actionLabel}
          </button>
        ) : null}
        <button
          type="button"
          className="btn btn-ghost btn-compact"
          onClick={onDismiss}
          aria-label="Dismiss notification"
        >
          <IconClose size={13} />
        </button>
      </div>
    </div>
  );
};
