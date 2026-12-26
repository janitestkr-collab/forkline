import { useEffect, useId, useRef, useState, type ChangeEvent, type FC } from 'react';
import type {
  BoxFolder,
  PolicyConfig,
  PolicyPreset,
  RedactPiiMode,
  RunMode,
  UseConnectorsConfig,
} from '../types/schema';
import {
  formatBytes,
  formatFolderLeafName,
  normalizeRedactPiiMode,
  validateRegexPattern,
} from '../lib/format';
import { IconChevron, IconFolder, IconRewind, IconSliders, IconUpload } from './Icons';

interface CommandStripProps {
  folders: BoxFolder[];
  selectedFolderId: string;
  onSelectFolder: (folderId: string) => void;
  selectedFileIds: string[];
  onToggleFileSelection: (fileId: string) => void;
  onSelectAllFiles: () => void;
  onClearAllFiles: () => void;
  mode: RunMode;
  onSelectMode: (mode: RunMode) => void;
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

const CONNECTOR_OPTIONS: Array<{ key: keyof UseConnectorsConfig; label: string }> = [
  { key: 'gemini', label: 'Gemini' },
  { key: 'pinecone', label: 'Pinecone' },
  { key: 'deepgram', label: 'Deepgram' },
  { key: 'github', label: 'GitHub' },
];

export const CommandStrip: FC<CommandStripProps> = ({
  folders,
  selectedFolderId,
  onSelectFolder,
  selectedFileIds,
  onToggleFileSelection,
  onSelectAllFiles,
  onClearAllFiles,
  mode,
  onSelectMode,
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
  useConnectors,
  onToggleConnector,
  policyOpen,
  onTogglePolicyOpen,
  uploading,
  onUploadFile,
}) => {
  const [filesOpen, setFilesOpen] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const filesPopoverRef = useRef<HTMLDivElement | null>(null);
  const folderSelectId = useId();
  const instructionId = useId();

  const activeFolder = folders.find((f) => f.id === selectedFolderId) ?? folders[0] ?? null;
  const folderFiles = activeFolder?.files ?? [];
  const fileCount = folderFiles.length;
  const selectedCount = selectedFileIds.filter((id) => folderFiles.some((f) => f.id === id)).length;

  useEffect(() => {
    if (!filesOpen) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (filesPopoverRef.current && !filesPopoverRef.current.contains(event.target as Node)) {
        setFilesOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setFilesOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [filesOpen]);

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
              value={piiMode}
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

  const filesButtonLabel =
    selectedCount === fileCount
      ? `${fileCount} ${fileCount === 1 ? 'file' : 'files'}`
      : `${selectedCount}/${fileCount} files`;

  return (
    <div className="command-strip">
      <div className="command-strip-row">
        <div className="folder-controls">
          <div className="folder-select-wrap" title={activeFolder?.path ?? ''}>
            <IconFolder size={14} />
            <label className="folder-prefix" htmlFor={folderSelectId}>
              Box:
            </label>
            <select
              id={folderSelectId}
              className="folder-select mono-path"
              value={selectedFolderId}
              title={activeFolder?.path ?? ''}
              aria-label={`Box folder ${activeFolder?.path ?? ''}`}
              onChange={(e) => onSelectFolder(e.target.value)}
              data-testid="folder-select"
            >
              {folders.map((folder) => (
                <option key={folder.id} value={folder.id} title={folder.path}>
                  {formatFolderLeafName(folder.path)}
                </option>
              ))}
            </select>
          </div>

          <div className="popover-anchor" ref={filesPopoverRef}>
            <button
              type="button"
              className={`btn btn-compact files-popover-trigger ${filesOpen ? 'btn-surface' : 'btn-secondary'}`}
              onClick={() => setFilesOpen((prev) => !prev)}
              aria-expanded={filesOpen}
              data-testid="files-popover-trigger"
            >
              <span className="mono-figure">{filesButtonLabel}</span>
              <IconChevron
                className={`chevron-caret ${filesOpen ? 'is-open' : ''}`}
                size={12}
              />
            </button>

            {filesOpen ? (
              <div
                className="files-popover-panel"
                role="region"
                aria-label="Box source files selection"
                data-testid="files-popover-panel"
              >
                <div className="files-popover-head">
                  <span className="section-heading">
                    Box source files ({selectedCount}/{fileCount})
                  </span>
                  <button
                    type="button"
                    className="btn btn-ghost btn-compact"
                    onClick={selectedCount === fileCount ? onClearAllFiles : onSelectAllFiles}
                    data-testid="files-toggle-all-btn"
                  >
                    {selectedCount === fileCount ? 'Clear' : 'Select all'}
                  </button>
                </div>

                {selectedCount === 0 ? (
                  <p className="files-popover-warn" role="alert">
                    Select at least one file before running a sandbox fork.
                  </p>
                ) : null}

                <ul className="files-popover-list" data-testid="box-file-list">
                  {folderFiles.map((file) => {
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
                          <span className="file-size mono-figure">
                            {formatBytes(file.size_bytes)}
                          </span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ) : null}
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

            <button
              type="button"
              className="btn btn-ghost btn-compact"
              onClick={onResetPolicies}
              data-testid="policy-reset-btn"
            >
              <IconRewind size={12} />
              <span>Reset</span>
            </button>
          </div>

          <div className="connectors-bar">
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
