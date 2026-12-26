import { useId, useRef, type ChangeEvent, type FC } from 'react';
import type { BoxFolder, PolicyConfig, PolicyPreset, RedactPiiMode, RunMode } from '../types/schema';
import { IconFolder, IconSliders, IconUpload } from './Icons';

interface CommandStripProps {
  folders: BoxFolder[];
  selectedFolderId: string;
  onSelectFolder: (folderId: string) => void;
  mode: RunMode;
  onSelectMode: (mode: RunMode) => void;
  presets: PolicyPreset[];
  activePresetId: string;
  onApplyPreset: (preset: PolicyPreset) => void;
  policyA: PolicyConfig;
  policyB: PolicyConfig;
  onChangePolicyA: (next: PolicyConfig) => void;
  onChangePolicyB: (next: PolicyConfig) => void;
  instruction: string;
  onChangeInstruction: (value: string) => void;
  policyOpen: boolean;
  onTogglePolicyOpen: () => void;
  uploading: boolean;
  onUploadFile: (file: File) => void;
}

const MODE_OPTIONS: Array<{ id: RunMode; label: string }> = [
  { id: 'single', label: 'Single' },
  { id: 'ab_diff', label: 'A/B Diff' },
  { id: 'exfil_probe', label: 'Exfil Probe' },
];

export const CommandStrip: FC<CommandStripProps> = ({
  folders,
  selectedFolderId,
  onSelectFolder,
  mode,
  onSelectMode,
  presets,
  activePresetId,
  onApplyPreset,
  policyA,
  policyB,
  onChangePolicyA,
  onChangePolicyB,
  instruction,
  onChangeInstruction,
  policyOpen,
  onTogglePolicyOpen,
  uploading,
  onUploadFile,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderSelectId = useId();
  const instructionId = useId();

  const activeFolder = folders.find((f) => f.id === selectedFolderId) ?? folders[0] ?? null;
  const fileCount = activeFolder?.files.length ?? 0;

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const picked = event.target.files?.[0];
    if (picked) {
      onUploadFile(picked);
      event.target.value = '';
    }
  };

  const renderPolicyForm = (
    branchKey: 'a' | 'b',
    policy: PolicyConfig,
    onChange: (next: PolicyConfig) => void
  ) => {
    const prefix = `policy-${branchKey}`;
    return (
      <div className="policy-panel" data-testid={`policy-panel-${branchKey}`}>
        <div className="policy-panel-head">
          <span>
            Branch {branchKey.toUpperCase()}: {policy.name}
          </span>
          <span className="chip">{policy.redact_pii_mode} PII</span>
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
                onChange({ ...policy, variance_tolerance_usd: Math.max(0, Number(e.target.value) || 0) })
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
              className="text-input"
              value={policy.redact_pii_mode}
              onChange={(e) =>
                onChange({ ...policy, redact_pii_mode: e.target.value as RedactPiiMode })
              }
            >
              <option value="strict">Strict checksum</option>
              <option value="standard">Standard</option>
              <option value="off">Off</option>
            </select>
          </div>

          <div className="policy-field">
            <label className="field-label" htmlFor={`${prefix}-regex`}>
              Custom regex token
            </label>
            <input
              id={`${prefix}-regex`}
              className="text-input mono-code"
              type="text"
              value={policy.custom_regex}
              onChange={(e) => onChange({ ...policy, custom_regex: e.target.value })}
            />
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
    <div className="command-strip">
      <div className="command-strip-row">
        <div className="folder-controls">
          <div className="folder-select-wrap">
            <IconFolder size={14} />
            <label className="folder-prefix" htmlFor={folderSelectId}>
              Box:
            </label>
            <select
              id={folderSelectId}
              className="folder-select mono-path"
              value={selectedFolderId}
              onChange={(e) => onSelectFolder(e.target.value)}
              data-testid="folder-select"
            >
              {folders.map((folder) => (
                <option key={folder.id} value={folder.id}>
                  {folder.path}
                </option>
              ))}
            </select>
            <span className="folder-count-meta mono-figure">
              ({fileCount} {fileCount === 1 ? 'file' : 'files'})
            </span>
          </div>

          <input
            ref={fileInputRef}
            type="file"
            className="visually-hidden"
            accept=".pdf,.csv,.md,.txt,.m4a,.wav"
            onChange={handleFileChange}
            aria-label="Upload file to Box folder"
            data-testid="box-file-input"
          />

          <button
            type="button"
            className="btn btn-secondary btn-compact"
            onClick={() => fileInputRef.current?.click()}
            disabled={uploading || !selectedFolderId}
            data-testid="upload-file-btn"
          >
            <IconUpload size={13} />
            <span>{uploading ? 'Uploading' : 'Upload'}</span>
          </button>

          <button
            type="button"
            className={`btn btn-compact ${policyOpen ? 'btn-surface' : 'btn-secondary'}`}
            onClick={onTogglePolicyOpen}
            aria-expanded={policyOpen}
            data-testid="policy-toggle-btn"
          >
            <IconSliders size={13} />
            <span>Policy rules</span>
          </button>
        </div>

        <div className="mode-switcher" role="group" aria-label="Execution mode">
          {MODE_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              className="mode-pill"
              aria-pressed={mode === opt.id}
              onClick={() => onSelectMode(opt.id)}
              data-testid={`mode-pill-${opt.id}`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {policyOpen ? (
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
          </div>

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
      ) : null}
    </div>
  );
};
