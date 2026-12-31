import { lazy, Suspense, useEffect, useId, useRef, useState, type ChangeEvent, type FC } from 'react';
import type {
  BoxFolder,
  PolicyConfig,
  PolicyPreset,
  RunMode,
  UseConnectorsConfig,
} from '../types/schema';
import { formatBytes, formatFolderLeafName } from '../lib/format';
import { IconChevron, IconFolder, IconSliders, IconUpload } from './Icons';

const PolicyEditorPanel = lazy(() => import('./PolicyEditorPanel'));

interface CommandStripProps {
  dedicated?: boolean;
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

export const CommandStrip: FC<CommandStripProps> = ({
  dedicated,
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
              {dedicated ? 'Local' : 'Box:'}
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
                    {dedicated ? 'Local' : 'Box'} source files ({selectedCount}/{fileCount})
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
                    Select at least one file before running the analysis.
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
            aria-label={dedicated ? 'Upload file to session' : 'Upload file to Box folder'}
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
        <Suspense fallback={null}>
          <PolicyEditorPanel
            dedicated={dedicated}
            mode={mode}
            presets={presets}
            activePresetId={activePresetId}
            onApplyPreset={onApplyPreset}
            onResetPolicies={onResetPolicies}
            policyA={policyA}
            policyB={policyB}
            onChangePolicyA={onChangePolicyA}
            onChangePolicyB={onChangePolicyB}
            instruction={instruction}
            onChangeInstruction={onChangeInstruction}
            useConnectors={useConnectors}
            onToggleConnector={onToggleConnector}
          />
        </Suspense>
      ) : null}
    </div>
  );
};
