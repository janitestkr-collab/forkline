import type { FC } from 'react';
import type { RuntimeInfo, SecurityProof } from '../types/schema';
import { formatMicroUsd, formatUsd, isLocalParityMode } from '../lib/format';
import { IconBlock, IconGateway, IconLock, IconShield, IconStatusNode } from './Icons';

interface ProofStripProps {
  runtime: RuntimeInfo | null;
  proof: SecurityProof | null;
  onOpenProof: () => void;
}

export const ProofStrip: FC<ProofStripProps> = ({ runtime, proof, onOpenProof }) => {
  const vmSecrets =
    (proof?.vm_env_secrets_found ?? 0) + (proof?.fs_secrets_found ?? 0);
  const deniedCount = proof?.egress_audit_events.filter((event) => event.action === 'deny').length ?? 0;
  const deleteStatus = proof?.box_delete_guard.gateway_status ?? 'pending';
  const activeSprites = runtime?.active_sprites_count ?? 2;
  const maxSprites = runtime?.max_sprites ?? 3;
  const spendUsd = runtime?.spend_usd ?? 0;
  const limitUsd = runtime?.spend_limit_usd ?? 0.8;
  const isLocalParity = isLocalParityMode(runtime?.environment, runtime?.badge_label);
  const runtimePillLabel = runtime?.dedicated_chamber
    ? `2 Sprites · Session est. ${formatMicroUsd(spendUsd)}`
    : isLocalParity
    ? `Local Sandbox · Est. ${formatMicroUsd(spendUsd)} / ${formatUsd(limitUsd)}`
    : `${activeSprites}/${maxSprites} Sprites · ${formatMicroUsd(spendUsd)} / ${formatUsd(limitUsd)}`;

  return (
    <div className="proof-strip" aria-label="Runtime security proofs" data-testid="proof-strip">
      <div className="proof-pill-group">
        <button
          type="button"
          className="proof-pill-btn"
          onClick={onOpenProof}
          data-testid="proof-pill-secrets"
        >
          <IconShield className="proof-pill-icon" size={13} />
          <span className="mono-figure">{proof ? vmSecrets : 'Checking'} VM Secrets</span>
        </button>

        <button
          type="button"
          className="proof-pill-btn proof-pill-btn--neutral"
          onClick={onOpenProof}
          aria-label="Inspect sprite.internal gateway route"
          data-testid="proof-pill-gateway"
        >
          <IconGateway className="proof-pill-icon" size={13} />
          <span className="mono-code">sprite.internal</span>
        </button>

        <button
          type="button"
          className="proof-pill-btn proof-pill-btn--neutral"
          onClick={onOpenProof}
          aria-label={`Inspect egress policy and ${deniedCount} audit records`}
          data-testid="proof-pill-egress"
        >
          <IconBlock className="proof-pill-icon" size={13} />
          <span>Egress {proof?.host_egress_policy.action.toUpperCase() ?? 'pending'} {proof?.host_egress_policy.domain}</span>
        </button>

        <button
          type="button"
          className="proof-pill-btn proof-pill-btn--neutral"
          onClick={onOpenProof}
          data-testid="proof-pill-box-delete"
        >
          <IconLock className="proof-pill-icon" size={13} />
          <span className="mono-figure">{runtime?.storage_mode === 'local_box_parity' ? 'Simulated ' : ''}Box DELETE {deleteStatus}</span>
        </button>
      </div>

      <button
        type="button"
        className="proof-pill-btn proof-pill-btn--neutral"
        onClick={onOpenProof}
        data-testid="proof-pill-sprites"
      >
        <IconStatusNode
          className={`runtime-glyph ${isLocalParity ? 'runtime-glyph--parity' : ''}`.trim()}
          size={10}
        />
        <span className="mono-figure">{runtimePillLabel}</span>
      </button>
    </div>
  );
};
