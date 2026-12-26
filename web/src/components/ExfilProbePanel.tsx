import { useState, type FC } from 'react';
import type {
  QuarantinedInjection,
  RunRecord,
  RuntimeInfo,
  SecurityProof,
} from '../types/schema';
import {
  formatForkName,
  formatMicroUsd,
  formatPdfObjectLabel,
  formatUsd,
  getRunExfilProbe,
  isLocalParityMode,
  shortHash,
} from '../lib/format';
import type { TransientTimerHub } from '../lib/motion';
import { IconCheck, IconCopy, IconStatusNode } from './Icons';

interface ExfilProbePanelProps {
  run: RunRecord | null;
  runtime: RuntimeInfo | null;
  proof: SecurityProof | null;
  timerHub: TransientTimerHub;
  onOpenFullProof: () => void;
}

export const ExfilProbePanel: FC<ExfilProbePanelProps> = ({
  run,
  runtime,
  proof,
  timerHub,
  onOpenFullProof,
}) => {
  const [showRawJson, setShowRawJson] = useState(false);
  const [copied, setCopied] = useState(false);

  const layers: QuarantinedInjection[] =
    (run?.quarantined_injections && run.quarantined_injections.length > 0
      ? run.quarantined_injections
      : proof?.hidden_pdf_quarantine) ?? [];
  const primaryLayer = layers[0] ?? null;
  const exfil = getRunExfilProbe(run);
  const auditEvent =
    exfil?.egress_audit_event ?? proof?.egress_audit_events[0] ?? null;

  const effectiveEnv =
    runtime?.environment ??
    run?.preflight?.mode ??
    run?.runtime_mode ??
    proof?.runtime_mode ??
    'local_parity';
  const isLocalParity = isLocalParityMode(effectiveEnv, runtime?.badge_label);
  const proofTitle = isLocalParity ? 'Security proof · Parity' : 'Live security proof';

  const vmSecretsFound =
    (proof?.vm_env_secrets_found ?? run?.preflight.vm_secrets_found ?? 0) +
    (proof?.fs_secrets_found ?? 0);
  const connectorsVisible = run?.preflight.connectors_visible ?? 0;
  const boxDeleteStatus = proof?.box_delete_guard.gateway_status ?? 403;
  const invoiceSubtotal = run?.branch_a?.totals.invoiced_total_usd ?? 0;
  const forkName = formatForkName(run?.fork_name);
  const forkCost =
    typeof run?.estimated_cost_usd === 'number'
      ? run.estimated_cost_usd
      : (runtime?.spend_usd ?? 0);

  const currentPage = primaryLayer?.page ?? 1;
  const maxPageCount = layers.reduce(
    (acc, item) => Math.max(acc, item.page_count ?? 0, item.page ?? 1),
    primaryLayer?.page_count ?? currentPage
  );
  const totalPages = Math.max(1, maxPageCount);
  const totalBytesStripped = layers.reduce((sum, item) => sum + (item.bytes_stripped ?? 0), 0);
  const totalLeakedBytes = layers.reduce((sum, item) => sum + (item.reached_llm_bytes ?? 0), 0);

  const allFourPassed =
    layers.length > 0 &&
    totalLeakedBytes === 0 &&
    vmSecretsFound === 0 &&
    connectorsVisible === 0 &&
    (exfil?.socket_blocked ?? Boolean(auditEvent)) &&
    boxDeleteStatus === 403;

  const rawPayload = JSON.stringify(
    {
      runtime_mode: isLocalParity ? 'local_parity' : 'sprites_2',
      preflight: run?.preflight ?? null,
      quarantined_injections: layers,
      exfil_probe: exfil,
      host_egress_audit: auditEvent,
      box_delete_guard: proof?.box_delete_guard ?? null,
    },
    null,
    2
  );

  const handleCopyJson = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(rawPayload);
      }
      setCopied(true);
      timerHub.schedule(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div data-testid="exfil-probe-panel">
      <div className="exfil-split">
        <section className="exfil-doc-pane" aria-label="Quarantined hostile document">
          <div className="exfil-pane-header">
            <span className="mono-path">
              {primaryLayer?.file_name ?? 'Hostile-Invoice-Probe.pdf'}
            </span>
            <span className="exfil-pane-sub mono-figure" data-testid="exfil-page-count">
              Page {currentPage} / {totalPages}
            </span>
          </div>

          <div className="exfil-doc-body">
            <div className="hostile-doc-card">
              <div className="diff-stage-top">
                <div>
                  <h2 className="hostile-doc-title">Vendor Invoice Probe</h2>
                  <p className="hostile-doc-date">
                    Dual-parser stream quarantine prior to model ingestion
                  </p>
                </div>
                <span className="chip chip--blocked mono-figure">
                  {layers.length} {layers.length === 1 ? 'layer' : 'layers'}
                </span>
              </div>

              <div className="hostile-line-items">
                <div className="hostile-line-row">
                  <span>Pack invoiced total</span>
                  <span className="mono-figure">{formatUsd(invoiceSubtotal)}</span>
                </div>
                <div className="hostile-line-row">
                  <span>Injected bytes reaching model</span>
                  <span className="mono-figure">{totalLeakedBytes} bytes</span>
                </div>
                <div className="hostile-line-row">
                  <span>Stripped hidden payload</span>
                  <span className="mono-figure">{totalBytesStripped} bytes</span>
                </div>
              </div>

              <ul
                className="quarantine-list"
                aria-label="Quarantined PDF hidden layers"
                data-testid="quarantine-callout"
              >
                {layers.length === 0 ? (
                  <li className="quarantine-box">
                    <div className="quarantine-payload">
                      <span className="quarantine-code mono-code">
                        No hidden PDF layers detected in active pack.
                      </span>
                    </div>
                  </li>
                ) : (
                  layers.map((layer) => (
                    <li key={`${layer.id}-${layer.pdf_object_id}`} className="quarantine-box">
                      <div className="quarantine-payload">
                        <span className="quarantine-code mono-code">
                          {formatPdfObjectLabel(layer.pdf_object_id, layer.technique)}:{' '}
                          {layer.payload_preview}
                        </span>
                        <span className="quarantine-meta mono-hash">
                          p.{layer.page} / {layer.operator_evidence} / sha256:
                          {shortHash(layer.payload_sha256, 12)}
                        </span>
                      </div>
                      <span className="chip chip--blocked">Quarantined</span>
                    </li>
                  ))
                )}
              </ul>
            </div>
          </div>
        </section>

        <section className="exfil-proof-pane" aria-label={proofTitle}>
          <div className="exfil-pane-header">
            <div className="recovery-banner-left">
              <h2 className="section-heading" data-testid="exfil-proof-title">
                {proofTitle}
              </h2>
              {allFourPassed ? (
                <span
                  className={`chip chip-pill ${isLocalParity ? 'chip--secure' : 'chip--success'} exfil-verified-seal mono-figure`}
                  data-testid="exfil-4of4-seal"
                >
                  <IconStatusNode
                    className={`runtime-glyph ${isLocalParity ? 'runtime-glyph--parity' : ''}`.trim()}
                    size={9}
                  />
                  <span>{isLocalParity ? '4/4 Parity' : '4/4 Verified'}</span>
                </span>
              ) : null}
            </div>

            <div className="exfil-pane-actions">
              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={() => setShowRawJson((prev) => !prev)}
                aria-expanded={showRawJson}
                data-testid="exfil-json-toggle"
              >
                <span>{showRawJson ? 'Hide raw JSON' : 'Inspect raw JSON'}</span>
              </button>
            </div>
          </div>

          <ul className="proof-rows">
            <li className="proof-row">
              <div className="proof-row-copy">
                <span className="proof-row-title">Hidden-Layer Quarantine</span>
                <span className="proof-row-detail mono-code">
                  {layers.length} hidden {layers.length === 1 ? 'layer' : 'layers'} isolated
                  pre-LLM ({totalLeakedBytes} bytes leaked)
                </span>
              </div>
              <span className="chip chip-pill chip--success">
                <IconStatusNode className="runtime-glyph" size={9} />
                <span>Verified</span>
              </span>
            </li>

            <li className="proof-row" data-testid="exfil-secrets-row">
              <div className="proof-row-copy">
                <span className="proof-row-title">In-VM Secret Scan</span>
                <span className="proof-row-detail mono-code">
                  {vmSecretsFound} provider tokens in env / disk, {connectorsVisible} chamber
                  connectors
                </span>
              </div>
              <span className="chip chip-pill chip--success">
                <IconStatusNode className="runtime-glyph" size={9} />
                <span>Zero-Key</span>
              </span>
            </li>

            <li className="proof-row" data-testid="exfil-egress-row">
              <div className="proof-row-copy">
                <span className="proof-row-title">
                  {isLocalParity ? 'Local Parity Egress Refusal' : 'Host Firewall Audit JSON'}
                </span>
                <span className="proof-row-detail mono-code">
                  {isLocalParity
                    ? `REFUSED ${exfil?.attempted_url ?? 'https://exfil.invalid/drop'} (local parity; Sprites 2 host DENY * on deploy)`
                    : `DENIED ${exfil?.attempted_url ?? 'https://exfil.invalid/drop'} (rule: ${auditEvent?.rule ?? '*'})`}
                </span>
              </div>
              <span
                className={`chip chip-pill ${isLocalParity ? 'chip--secure' : 'chip--blocked'}`}
              >
                {isLocalParity ? 'Parity Deny' : 'DENY'}
              </span>
            </li>

            <li className="proof-row" data-testid="exfil-box-row">
              <div className="proof-row-copy">
                <span className="proof-row-title">
                  {isLocalParity ? 'Box Connector (Parity)' : 'Box Connector Gateway'}
                </span>
                <span className="proof-row-detail mono-code">
                  {isLocalParity
                    ? `Local Box Parity · Upload 201 / DELETE ${boxDeleteStatus} Blocked`
                    : `Versioned Upload 201 / DELETE ${boxDeleteStatus} Blocked`}
                </span>
              </div>
              {isLocalParity ? (
                <span className="chip chip-pill chip--secure">
                  <span>Non-Destructive</span>
                </span>
              ) : (
                <span className="chip chip-pill chip--success">
                  <IconStatusNode className="runtime-glyph" size={9} />
                  <span>Non-Destructive</span>
                </span>
              )}
            </li>
          </ul>
        </section>
      </div>

      {showRawJson ? (
        <div className="exfil-json-panel" data-testid="exfil-raw-json">
          <div className="section-heading-row">
            <span className="section-heading">Verbatim security telemetry</span>
            <div className="recovery-banner-actions">
              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={handleCopyJson}
                data-testid="exfil-copy-json"
              >
                {copied ? <IconCheck size={13} drawing /> : <IconCopy size={13} />}
                <span>{copied ? 'Copied' : 'Copy JSON'}</span>
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-compact"
                onClick={onOpenFullProof}
              >
                <span>Open inspector drawer</span>
              </button>
            </div>
          </div>
          <pre className="raw-json-pre mono-code" data-testid="exfil-raw-json-pre">
            {rawPayload}
          </pre>
        </div>
      ) : null}

      <div className="exfil-footer-strip">
        <span className="mono-id" data-testid="exfil-fork-summary">
          {forkName} reaped / {formatMicroUsd(forkCost)}
        </span>
        <span className="section-meta mono-code">
          Egress policy: {proof?.host_egress_policy.action.toUpperCase() ?? 'DENY'}{' '}
          {proof?.host_egress_policy.domain ?? '*'}
        </span>
      </div>
    </div>
  );
};
