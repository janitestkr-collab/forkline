import { useId, useState, type FC, type FormEvent } from 'react';
import type {
  PolicyConfig,
  PolicyPreset,
  RedactPiiMode,
  RunMode,
  UseConnectorsConfig,
} from '../types/schema';
import { normalizeRedactPiiMode, validateRegexPattern } from '../lib/format';
import {
  applyCompiledPolicy,
  parseNaturalPolicy,
  type CompiledRulePill,
} from '../lib/policyParser';
import { IconCheck, IconRewind, IconSliders } from './Icons';
import '../styles/overlays.css';

export interface PolicyEditorPanelProps {
  dedicated?: boolean;
  mode: RunMode;
  presets: PolicyPreset[];
  activePresetId: string;
  onApplyPreset: (preset: PolicyPreset) => void;
  onResetPolicies: () => void;
  policyA: PolicyConfig;
  policyB: PolicyConfig;
  onChangePolicyA: (next: PolicyConfig) => void;
  onChangePolicyB: (next: PolicyConfig) => void;
  instruction: string;
  onChangeInstruction: (value: string) => void;
  useConnectors: UseConnectorsConfig;
  onToggleConnector: (key: keyof UseConnectorsConfig) => void;
}

const NL_POLICY_PLACEHOLDER =
  'Net <= 30d, variance $0, liability >= 12mo, redact ACME-[0-9]{6}';

const CONNECTOR_OPTIONS: Array<{ key: keyof UseConnectorsConfig; label: string }> = [
  { key: 'gemini', label: 'Gemini' },
  { key: 'pinecone', label: 'Pinecone' },
  { key: 'deepgram', label: 'Deepgram' },
  { key: 'github', label: 'GitHub' },
];

export const PolicyEditorPanel: FC<PolicyEditorPanelProps> = ({
  mode,
  presets,
  activePresetId,
  onApplyPreset,
  onResetPolicies,
  policyA,
  policyB,
  onChangePolicyA,
  onChangePolicyB,
  instruction,
  onChangeInstruction,
  dedicated,
  useConnectors,
  onToggleConnector,
}) => {
  const instructionId = useId();
  const nlInputId = useId();
  const [nlBranch, setNlBranch] = useState<'a' | 'b'>('a');
  const [nlQuery, setNlQuery] = useState<string>('');
  const [compiledPills, setCompiledPills] = useState<CompiledRulePill[]>([]);
  const [nlFeedback, setNlFeedback] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  const effectiveNlBranch: 'a' | 'b' = mode === 'single' ? 'a' : nlBranch;

  const handleCompileNl = (event?: FormEvent) => {
    event?.preventDefault();
    const result = parseNaturalPolicy(nlQuery);
    if (result.matchedCount > 0) {
      if (effectiveNlBranch === 'b') {
        onChangePolicyB(applyCompiledPolicy(policyB, result.patch));
      } else {
        onChangePolicyA(applyCompiledPolicy(policyA, result.patch));
      }
      setCompiledPills(result.pills);
      if (result.errors.length > 0) {
        setNlFeedback({
          tone: 'error',
          text: `Applied ${result.matchedCount} rule(s) to Branch ${effectiveNlBranch.toUpperCase()}; skipped: ${result.errors[0]}`,
        });
      } else {
        setNlFeedback({
          tone: 'ok',
          text: `Compiled ${result.matchedCount} rule${result.matchedCount === 1 ? '' : 's'} into Branch ${effectiveNlBranch.toUpperCase()}.`,
        });
      }
      return;
    }

    setCompiledPills([]);
    setNlFeedback({
      tone: 'error',
      text: result.errors[0] ?? 'No recognized policy rules found.',
    });
  };

  const handleResetAll = () => {
    setNlQuery('');
    setCompiledPills([]);
    setNlFeedback(null);
    onResetPolicies();
  };

  const renderPolicyForm = (
    branchKey: 'a' | 'b',
    policy: PolicyConfig,
    onChange: (next: PolicyConfig) => void
  ) => {
    const prefix = `policy-${branchKey}`;
    const regexError = validateRegexPattern(policy.custom_regex);
    const piiMode = normalizeRedactPiiMode(policy.redact_pii_mode);

    return (
      <div className="policy-panel" data-testid={`policy-panel-${branchKey}`}>
        <div className="policy-panel-head">
          <span>
            Branch {branchKey.toUpperCase()}: {policy.name}
          </span>
          <span className="chip">{piiMode} PII</span>
        </div>

        <div className="policy-grid">
          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-name`}>
              Policy name
            </label>
            <input
              id={`${prefix}-name`}
              className="text-input"
              type="text"
              value={policy.name}
              onChange={(e) => onChange({ ...policy, name: e.target.value })}
            />
          </div>

          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-net`}>
              Max net terms (days)
            </label>
            <input
              id={`${prefix}-net`}
              className="text-input mono-figure"
              type="number"
              min={0}
              max={365}
              value={policy.net_terms_max_days}
              onChange={(e) =>
                onChange({ ...policy, net_terms_max_days: Number(e.target.value) || 0 })
              }
            />
          </div>

          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-variance`}>
              Variance tolerance (USD)
            </label>
            <input
              id={`${prefix}-variance`}
              className="text-input mono-figure"
              type="number"
              min={0}
              step={1}
              value={policy.variance_tolerance_usd}
              onChange={(e) =>
                onChange({
                  ...policy,
                  variance_tolerance_usd: Math.max(0, Number(e.target.value) || 0),
                })
              }
            />
          </div>

          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-waive`}>
              Waive receipt under (USD)
            </label>
            <input
              id={`${prefix}-waive`}
              className="text-input mono-figure"
              type="number"
              min={0}
              step={5}
              value={policy.waive_missing_receipt_under_usd}
              onChange={(e) =>
                onChange({
                  ...policy,
                  waive_missing_receipt_under_usd: Math.max(0, Number(e.target.value) || 0),
                })
              }
            />
          </div>

          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-liability`}>
              Min liability cap (months)
            </label>
            <input
              id={`${prefix}-liability`}
              className="text-input mono-figure"
              type="number"
              min={0}
              max={120}
              value={policy.liability_cap_min_months}
              onChange={(e) =>
                onChange({
                  ...policy,
                  liability_cap_min_months: Math.max(0, Number(e.target.value) || 0),
                })
              }
            />
          </div>

          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-pii`}>
              PII redaction mode
            </label>
            <select
              id={`${prefix}-pii`}
              title="Standard counts financial and government IDs. Strict includes contacts. Shared text also masks detected contacts and IDs. Off disables PDF copies."
              className="text-input"
              value={piiMode}
              onChange={(e) =>
                onChange({ ...policy, redact_pii_mode: e.target.value as RedactPiiMode })
              }
            >
              <option value="strict">Strict · IDs + contacts</option>
              <option value="standard">Standard · IDs</option>
              <option value="off">Off · no PDF</option>
            </select>
          </div>

          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-regex`}>
              Custom regex token
            </label>
            <input
              id={`${prefix}-regex`}
              className={`text-input mono-code ${regexError ? 'text-input--invalid' : ''}`.trim()}
              type="text"
              value={policy.custom_regex}
              aria-invalid={Boolean(regexError)}
              onChange={(e) => onChange({ ...policy, custom_regex: e.target.value })}
            />
            {regexError ? (
              <span
                className="field-error"
                role="alert"
                data-testid={`policy-regex-error-${branchKey}`}
              >
                Invalid regex: {regexError}
              </span>
            ) : null}
          </div>

          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-allowlist`}>
              Allowlist terms (comma separated)
            </label>
            <input
              id={`${prefix}-allowlist`}
              className="text-input mono-code"
              type="text"
              value={policy.allowlist_terms.join(', ')}
              onChange={(e) =>
                onChange({
                  ...policy,
                  allowlist_terms: e.target.value
                    .split(',')
                    .map((s) => s.trim())
                    .filter(Boolean),
                })
              }
            />
          </div>
        </div>
      </div>
    );
  };

  return (
    <div className="policy-editor" data-testid="policy-editor">
      <div className="policy-toolbar">
        <div className="preset-row" role="group" aria-label="Policy presets">
          {presets.map((preset) => (
            <button
              key={preset.id}
              type="button"
              className="preset-btn"
              aria-pressed={activePresetId === preset.id}
              onClick={() => onApplyPreset(preset)}
              data-testid={`preset-${preset.id}`}
            >
              {preset.name}
            </button>
          ))}
        </div>

        <button
          type="button"
          className="btn btn-ghost btn-compact"
          onClick={handleResetAll}
          data-testid="policy-reset-btn"
        >
          <IconRewind size={12} />
          <span>Reset</span>
        </button>
      </div>

      <form className="nl-policy-box" onSubmit={handleCompileNl} data-testid="nl-policy-form">
        <div className="nl-policy-head">
          <label className="field-label" htmlFor={nlInputId}>
            Quick policy compiler (deterministic NL parser)
          </label>

          {mode !== 'single' ? (
            <div className="nl-target-group" role="group" aria-label="Quick compiler target branch">
              <button
                type="button"
                className="connector-toggle-btn"
                aria-pressed={effectiveNlBranch === 'a'}
                onClick={() => setNlBranch('a')}
                data-testid="nl-target-a"
              >
                Branch A
              </button>
              <button
                type="button"
                className="connector-toggle-btn"
                aria-pressed={effectiveNlBranch === 'b'}
                onClick={() => setNlBranch('b')}
                data-testid="nl-target-b"
              >
                Branch B
              </button>
            </div>
          ) : null}
        </div>

        <div className="nl-policy-row">
          <input
            id={nlInputId}
            className="text-input mono-code"
            type="text"
            placeholder={NL_POLICY_PLACEHOLDER}
            value={nlQuery}
            onChange={(e) => setNlQuery(e.target.value)}
            data-testid="nl-policy-input"
          />
          <button
            type="submit"
            className="btn btn-secondary btn-compact"
            data-testid="nl-policy-compile-btn"
          >
            <IconSliders size={13} />
            <span>Compile</span>
          </button>
        </div>

        {compiledPills.length > 0 ? (
          <div className="nl-pill-list" data-testid="nl-policy-pills">
            {compiledPills.map((pill) => (
              <span key={pill.id} className="chip chip--secure mono-code">
                <IconCheck size={11} />
                <span>{pill.label}</span>
              </span>
            ))}
          </div>
        ) : null}

        {nlFeedback ? (
          <p
            className={nlFeedback.tone === 'error' ? 'field-error' : 'section-meta'}
            role={nlFeedback.tone === 'error' ? 'alert' : 'status'}
            data-testid="nl-policy-feedback"
          >
            {nlFeedback.text}
          </p>
        ) : null}
      </form>

      {!dedicated && <div className="connectors-bar">
        <span className="field-label">Optional Sprites 2 connectors (scrubbed excerpts only)</span>
        <div className="connector-toggle-group" role="group" aria-label="Optional connectors">
          {CONNECTOR_OPTIONS.map((item) => (
            <button
              key={item.key}
              type="button"
              className="connector-toggle-btn"
              aria-pressed={useConnectors[item.key]}
              onClick={() => onToggleConnector(item.key)}
              data-testid={`connector-toggle-${item.key}`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>}

      <div className="policy-instruction-row">
        <label className="field-label" htmlFor={instructionId}>
          Audit instruction
        </label>
        <input
          id={instructionId}
          className="text-input"
          type="text"
          value={instruction}
          onChange={(e) => onChangeInstruction(e.target.value)}
        />
      </div>

      <div className={`policy-columns ${mode === 'single' ? 'policy-columns--single' : ''}`}>
        {renderPolicyForm('a', policyA, onChangePolicyA)}
        {mode !== 'single' ? renderPolicyForm('b', policyB, onChangePolicyB) : null}
      </div>
    </div>
  );
};

export default PolicyEditorPanel;
