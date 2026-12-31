import { useRef, useState, type FC } from 'react';
import type { SecurityProof } from '../types/schema';
import { useOverlayFocus } from '../hooks/useOverlayFocus';
import { formatTimestampShort } from '../lib/format';
import type { TransientTimerHub } from '../lib/motion';
import { IconCheck, IconClose, IconCopy, IconShield } from './Icons';
import '../styles/overlays.css';

interface ProofInspectorDrawerProps {
  isOpen: boolean;
  proof: SecurityProof | null;
  timerHub: TransientTimerHub;
  onClose: () => void;
  onRefresh: () => void;
}

export const ProofInspectorDrawer: FC<ProofInspectorDrawerProps> = ({
  isOpen,
  proof,
  timerHub,
  onClose,
  onRefresh,
}) => {
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const [copied, setCopied] = useState(false);

  useOverlayFocus(isOpen, drawerRef, onClose);

  if (!isOpen) return null;

  const rawJson = JSON.stringify(proof ?? { status: 'awaiting_proof' }, null, 2);

  const handleCopy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(rawJson);
      }
      setCopied(true);
      timerHub.schedule(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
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
        className="inspector-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="proof-inspector-title"
        tabIndex={-1}
        data-testid="proof-inspector-drawer"
      >
        <div className="inspector-header">
          <div className="recovery-banner-left">
            <IconShield className="proof-pill-icon" size={16} />
            <h2 id="proof-inspector-title" className="section-heading">
              Security Proof Inspector
            </h2>
          </div>

          <div className="recovery-banner-actions">
            <button
              type="button"
              className="btn btn-secondary btn-compact"
              onClick={onRefresh}
            >
              <span>Refresh</span>
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-compact"
              onClick={onClose}
              aria-label="Close security proof inspector"
              data-testid="close-proof-drawer"
            >
              <IconClose size={14} />
            </button>
          </div>
        </div>

        <div className="inspector-body">
          <div className="menu-group">
            <div className="menu-group-row">
              <span className="section-meta">VM environment secrets</span>
              <span className="chip chip--success mono-figure">
                {proof ? `${proof.vm_env_secrets_found} found` : 'Pending'}
              </span>
            </div>
            <div className="menu-group-row">
              <span className="section-meta">Filesystem secrets</span>
              <span className="chip chip--success mono-figure">
                {proof ? `${proof.fs_secrets_found} found` : 'Pending'}
              </span>
            </div>
            <div className="menu-group-row">
              <span className="section-meta">Chamber connectors visible</span>
              <span className="chip chip--secure mono-figure">
                {!proof || proof.chamber_preflight_confirmed === false ? 'Pending' : proof.chamber_preflight_connectors.length}
              </span>
            </div>
            <div className="menu-group-row">
              <span className="section-meta">Host egress policy</span>
              <span className="chip chip--blocked mono-code">
                {proof?.host_egress_policy.action.toUpperCase() ?? 'Pending'}{' '}
                {proof?.host_egress_policy.domain}
              </span>
            </div>
            <div className="menu-group-row">
              <span className="section-meta">{proof?.storage_mode === 'local_box_parity' ? 'Simulated ' : ''}Box DELETE guardrail</span>
              <span className="chip chip--blocked mono-code">
                {proof ? `HTTP ${proof.box_delete_guard.gateway_status}${proof.box_delete_guard.gateway_status === 403 ? ' blocked' : ''}` : 'Pending'}
              </span>
            </div>
            <div className="menu-group-row">
              <span className="section-meta">Verified at</span>
              <span className="mono-figure">
                {formatTimestampShort(proof?.verified_at)}
              </span>
            </div>
          </div>

          <div>
            <div className="section-heading-row">
              <h3 className="section-heading">Raw proof JSON</h3>
              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={handleCopy}
                data-testid="copy-proof-json"
              >
                {copied ? <IconCheck size={13} drawing /> : <IconCopy size={13} />}
                <span>{copied ? 'Copied' : 'Copy JSON'}</span>
              </button>
            </div>
            <pre className="raw-json-pre mono-code" data-testid="proof-drawer-json">
              {rawJson}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ProofInspectorDrawer;
