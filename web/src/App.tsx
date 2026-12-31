import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type DragEvent,
} from 'react';
import {
  ApiError,
  commitRun,
  createRun,
  getBootstrap,
  getRun,
  getSecurityProof,
  rewindCheckpoint,
  uploadBoxFile,
  validateUploadFile,
} from './lib/api';
import {
  formatFolderLeafName,
  formatForkName,
  normalizeRedactPiiMode,
  validateRegexPattern,
} from './lib/format';
import { TransientTimerHub } from './lib/motion';
import { useRunStream } from './hooks/useRunStream';
import type {
  BootstrapResponse,
  BoxFolder,
  CheckpointEntry,
  CommitResponse,
  OverlayId,
  PolicyConfig,
  PolicyPreset,
  RunMode,
  RunRecord,
  SecurityProof,
  UseConnectorsConfig,
} from './types/schema';
import { TopNav } from './components/TopNav';
import { RecoveryBanner, type BannerNotice } from './components/RecoveryBanner';
import { CommandStrip } from './components/CommandStrip';
import { CheckpointSpine } from './components/CheckpointSpine';
import { DiffStage } from './components/DiffStage';
import { ProofStrip } from './components/ProofStrip';
import { IconUpload } from './components/Icons';
import type { PaletteCommand } from './components/CommandPalette';

const ExfilProbePanel = lazy(() => import('./components/ExfilProbePanel'));
const CommandPalette = lazy(() => import('./components/CommandPalette'));
const ProofInspectorDrawer = lazy(() => import('./components/ProofInspectorDrawer'));
const DocumentXRayInspector = lazy(() => import('./components/DocumentXRayInspector'));
const BoxCommitDrawer = lazy(() => import('./components/BoxCommitDrawer'));

const DEFAULT_INSTRUCTION =
  'Reconcile vendor contract PDF against invoice CSV, scrub PII locally, and quarantine hidden layers.';

const DEFAULT_CONNECTORS: UseConnectorsConfig = {
  gemini: true,
  pinecone: false,
  deepgram: false,
  github: false,
};

const DEFAULT_POLICY_A: PolicyConfig = {
  name: 'Strict Audit',
  net_terms_max_days: 30,
  variance_tolerance_usd: 0,
  liability_cap_min_months: 12,
  waive_missing_receipt_under_usd: 0,
  redact_pii_mode: 'strict',
  custom_regex: 'ACME-[0-9]{6}',
  allowlist_terms: ['MSA-2026-Q4'],
};

const DEFAULT_POLICY_B: PolicyConfig = {
  name: 'Standard',
  net_terms_max_days: 45,
  variance_tolerance_usd: 25,
  liability_cap_min_months: 6,
  waive_missing_receipt_under_usd: 150,
  redact_pii_mode: 'standard',
  custom_regex: '',
  allowlist_terms: ['MSA-2026-Q4'],
};

function sanitizePolicy(policy: PolicyConfig): PolicyConfig {
  return {
    ...policy,
    redact_pii_mode: normalizeRedactPiiMode(policy.redact_pii_mode),
    allowlist_terms: [...(policy.allowlist_terms ?? [])],
  };
}

export function App() {
  const [bootstrap, setBootstrap] = useState<BootstrapResponse | null>(null);
  const [folders, setFolders] = useState<BoxFolder[]>([]);
  const dedicated = bootstrap?.runtime.dedicated_chamber === true;
  const simulatedBox = dedicated || bootstrap?.runtime.environment === 'local_parity'
    || bootstrap?.runtime.storage_mode !== 'live_box_gateway';
  const [checkpoints, setCheckpoints] = useState<CheckpointEntry[]>([]);
  const [presets, setPresets] = useState<PolicyPreset[]>([]);
  const [activeRun, setActiveRun] = useState<RunRecord | null>(null);
  const [securityProof, setSecurityProof] = useState<SecurityProof | null>(null);
  const [commitReceipt, setCommitReceipt] = useState<CommitResponse | null>(null);
  const [committedBranch, setCommittedBranch] = useState<'a' | 'b'>('a');

  const [selectedFolderId, setSelectedFolderId] = useState<string>('');
  const [selectedFileIds, setSelectedFileIds] = useState<string[]>([]);
  const [mode, setMode] = useState<RunMode>('ab_diff');
  const [selectedBranch, setSelectedBranch] = useState<'a' | 'b'>('a');
  const [activePresetId, setActivePresetId] = useState<string>('');
  const [policyA, setPolicyA] = useState<PolicyConfig>(DEFAULT_POLICY_A);
  const [policyB, setPolicyB] = useState<PolicyConfig>(DEFAULT_POLICY_B);
  const [instruction, setInstruction] = useState<string>(DEFAULT_INSTRUCTION);
  const [useConnectors, setUseConnectors] = useState<UseConnectorsConfig>(DEFAULT_CONNECTORS);
  const [policyOpen, setPolicyOpen] = useState<boolean>(false);

  const [activeOverlay, setActiveOverlay] = useState<OverlayId>('none');
  const [banner, setBanner] = useState<BannerNotice | null>(null);
  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [uploading, setUploading] = useState<boolean>(false);
  const [committing, setCommitting] = useState<boolean>(false);
  const [rewindingCheckpointId, setRewindingCheckpointId] = useState<string | null>(null);
  const [isDragOver, setIsDragOver] = useState<boolean>(false);

  const pendingRunIdRef = useRef<string | null>(null);
  const dragDepthRef = useRef<number>(0);
  const timerHubRef = useRef<TransientTimerHub>(new TransientTimerHub());

  const loadWorkspace = useCallback(async () => {
    try {
      const data = await getBootstrap((waitMs) => {
        setBanner({
          tone: 'reconnect',
          message: `Sandbox waking from idle, reconnecting in ${(waitMs / 1000).toFixed(1)}s.`,
        });
      });

      setBootstrap(data);
      setFolders(data.box_folders);
      setCheckpoints(data.checkpoints);
      setPresets(data.presets);
      setActiveRun(data.latest_run?.status === 'error' ? null : data.latest_run);
      setSecurityProof(data.security_proof);
      setCommitReceipt(data.latest_run?.box_commit ?? null);

      const firstFolder = data.box_folders[0];
      if (firstFolder) {
        setSelectedFolderId((prev) => prev || firstFolder.id);
        setSelectedFileIds((prev) =>
          prev.length > 0 ? prev : firstFolder.files.map((f) => f.id)
        );
      }

      const firstPreset = data.presets[0];
      if (firstPreset) {
        setActivePresetId((prev) => prev || firstPreset.id);
        setPolicyA(sanitizePolicy(firstPreset.branch_a));
        setPolicyB(sanitizePolicy(firstPreset.branch_b));
      }

      setBanner(null);
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : 'Unable to reach Forkline API.';
      setBanner({
        tone: 'error',
        message: `Workspace unavailable: ${message}`,
        actionLabel: 'Retry',
        onAction: () => {
          void loadWorkspace();
        },
      });
    }
  }, []);

  const refreshProof = useCallback(async (runId?: string) => {
    try {
      const nextProof = await getSecurityProof(runId);
      setSecurityProof(nextProof);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to refresh security proof.';
      setBanner({ tone: 'error', message: msg });
    }
  }, []);

  const streamCallbacks = useMemo(
    () => ({
      onEvent: (eventType: string, payload: Record<string, unknown>) => {
        if (eventType === 'checkpoint_created' && typeof payload.checkpoint_id === 'string') {
          const cpId = payload.checkpoint_id;
          setBootstrap((prev) =>
            prev
              ? {
                  ...prev,
                  runtime: {
                    ...prev.runtime,
                    current_checkpoint_id: cpId,
                  },
                }
              : prev
          );
        }
      },
      onDone: async () => {
        const finishedId = pendingRunIdRef.current;
        setIsRunning(false);
        if (!finishedId) return;
        try {
          const nextBoot = await getBootstrap();
          const bootRunMatches =
            nextBoot.latest_run &&
            (nextBoot.latest_run.id === finishedId || nextBoot.latest_run.run_id === finishedId);
          const fullRun = bootRunMatches ? nextBoot.latest_run! : await getRun(finishedId);
          const nextProof =
            nextBoot.security_proof ?? (await getSecurityProof(finishedId));

          setActiveRun(fullRun);
          setSecurityProof(nextProof);
          setBootstrap(nextBoot);
          setFolders(nextBoot.box_folders);
          setCheckpoints(nextBoot.checkpoints);
          setCommitReceipt(fullRun.box_commit ?? null);
          setBanner({
            tone: 'success',
            message: nextBoot.runtime.dedicated_chamber
              ? 'Analysis verified. Temporary worker files were cleared.'
              : nextBoot.runtime.environment === 'local_parity'
                ? 'Local comparison complete. Box saves stay on this device.'
                : `Air-gapped fork ${formatForkName(fullRun.fork_name)} settled and reaped with zero cold storage.`,
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Failed to load completed run.';
          setBanner({ tone: 'error', message: msg });
        }
      },
      onError: (msg: string) => {
        setIsRunning(false);
        setBanner({ tone: 'error', message: msg });
      },
    }),
    []
  );

  const runStream = useRunStream(streamCallbacks);

  useEffect(() => {
    void loadWorkspace();
    const hub = timerHubRef.current;
    return () => {
      hub.clearAll();
    };
  }, [loadWorkspace]);

  useEffect(() => {
    if (runStream.reconnecting && runStream.retryInMs !== null) {
      setBanner({
        tone: 'reconnect',
        message: `Sandbox returned 503 Retry-After, reconnecting stream in ${(runStream.retryInMs / 1000).toFixed(1)}s.`,
      });
    }
  }, [runStream.reconnecting, runStream.retryInMs]);

  useEffect(() => {
    const handleGlobalShortcut = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setActiveOverlay((prev) => (prev === 'palette' ? 'none' : 'palette'));
      }
    };
    window.addEventListener('keydown', handleGlobalShortcut);
    return () => window.removeEventListener('keydown', handleGlobalShortcut);
  }, []);

  const currentFolder = useMemo(
    () => folders.find((f) => f.id === selectedFolderId) ?? folders[0] ?? null,
    [folders, selectedFolderId]
  );

  const handleSelectFolder = useCallback(
    (folderId: string) => {
      setSelectedFolderId(folderId);
      const next = folders.find((f) => f.id === folderId);
      setSelectedFileIds(next ? next.files.map((f) => f.id) : []);
    },
    [folders]
  );

  const handleToggleFile = useCallback((fileId: string) => {
    setSelectedFileIds((prev) =>
      prev.includes(fileId) ? prev.filter((id) => id !== fileId) : [...prev, fileId]
    );
  }, []);

  const handleSelectAllFiles = useCallback(() => {
    setSelectedFileIds(currentFolder ? currentFolder.files.map((f) => f.id) : []);
  }, [currentFolder]);

  const handleClearAllFiles = useCallback(() => {
    setSelectedFileIds([]);
  }, []);

  const handleApplyPreset = useCallback((preset: PolicyPreset) => {
    setActivePresetId(preset.id);
    setPolicyA(sanitizePolicy(preset.branch_a));
    setPolicyB(sanitizePolicy(preset.branch_b));
  }, []);

  const handleResetPolicies = useCallback(() => {
    const basePreset = presets[0];
    if (basePreset) {
      setActivePresetId(basePreset.id);
      setPolicyA(sanitizePolicy(basePreset.branch_a));
      setPolicyB(sanitizePolicy(basePreset.branch_b));
    } else {
      setActivePresetId('');
      setPolicyA({ ...DEFAULT_POLICY_A });
      setPolicyB({ ...DEFAULT_POLICY_B });
    }
    setInstruction(DEFAULT_INSTRUCTION);
    setUseConnectors({ ...DEFAULT_CONNECTORS });
  }, [presets]);

  const handleToggleConnector = useCallback((key: keyof UseConnectorsConfig) => {
    setUseConnectors((prev) => ({
      ...prev,
      [key]: !prev[key],
    }));
  }, []);

  const handleUploadFile = useCallback(
    async (file: File) => {
      if (!selectedFolderId) return;
      setUploading(true);
      try {
        const uploaded = await uploadBoxFile(selectedFolderId, file);
        const nextFile = {
          id: uploaded.box_file_id,
          name: uploaded.name,
          size_bytes: uploaded.size_bytes,
          sha256: uploaded.sha256,
          kind: uploaded.kind,
          threat_tag: uploaded.threat_tag ?? 'clean',
        };

        let replacedId: string | null = null;
        setFolders((prev) =>
          prev.map((folder) => {
            if (folder.id !== selectedFolderId) return folder;
            const existingIdx = folder.files.findIndex(
              (item) => item.id === nextFile.id || item.name === nextFile.name
            );
            const existingFile = existingIdx >= 0 ? folder.files[existingIdx] : undefined;
            if (existingFile) {
              replacedId = existingFile.id;
              const updatedFiles = [...folder.files];
              updatedFiles[existingIdx] = nextFile;
              return { ...folder, files: updatedFiles };
            }
            return {
              ...folder,
              files: [...folder.files, nextFile],
            };
          })
        );
        setSelectedFileIds((prev) => {
          const filtered = replacedId ? prev.filter((id) => id !== replacedId) : prev;
          return filtered.includes(nextFile.id) ? filtered : [...filtered, nextFile.id];
        });
        setBanner({
          tone: 'success',
          message: `Uploaded ${uploaded.name} to ${uploaded.folder_path} (${uploaded.box_file_id}).`,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'File upload failed.';
        setBanner({ tone: 'error', message: msg });
      } finally {
        setUploading(false);
      }
    },
    [selectedFolderId]
  );

  const handleStageDragEnter = useCallback((event: DragEvent<HTMLElement>) => {
    if (!event.dataTransfer?.types?.includes('Files')) return;
    event.preventDefault();
    dragDepthRef.current += 1;
    setIsDragOver(true);
  }, []);

  const handleStageDragOver = useCallback((event: DragEvent<HTMLElement>) => {
    if (!event.dataTransfer?.types?.includes('Files')) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = 'copy';
  }, []);

  const handleStageDragLeave = useCallback((event: DragEvent<HTMLElement>) => {
    if (!event.dataTransfer?.types?.includes('Files')) return;
    event.preventDefault();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDragOver(false);
    }
  }, []);

  const handleStageDrop = useCallback(
    (event: DragEvent<HTMLElement>) => {
      event.preventDefault();
      dragDepthRef.current = 0;
      setIsDragOver(false);
      const droppedFiles = Array.from(event.dataTransfer?.files ?? []);
      if (droppedFiles.length === 0) return;

      const invalid = droppedFiles.find((f) => validateUploadFile(f) !== null);
      if (invalid) {
        setBanner({
          tone: 'error',
          message: validateUploadFile(invalid) ?? 'Unsupported file dropped.',
        });
        return;
      }

      void (async () => {
        for (const file of droppedFiles) {
          await handleUploadFile(file);
        }
      })();
    },
    [handleUploadFile]
  );

  const hasInvalidRegex = useMemo(() => {
    if (validateRegexPattern(policyA.custom_regex)) return true;
    if (mode !== 'single' && validateRegexPattern(policyB.custom_regex)) return true;
    return false;
  }, [policyA.custom_regex, policyB.custom_regex, mode]);

  const activeFolderSelectedFiles = useMemo(() => {
    if (!currentFolder) return [];
    const allowed = new Set(currentFolder.files.map((f) => f.id));
    return selectedFileIds.filter((id) => allowed.has(id));
  }, [currentFolder, selectedFileIds]);

  const handleStartRun = useCallback(
    async (overrideMode?: RunMode) => {
      const targetMode = overrideMode ?? mode;
      const folderId = selectedFolderId || folders[0]?.id;
      if (!folderId) {
        setBanner({ tone: 'error', message: 'Select an input folder before running.' });
        return;
      }

      if (hasInvalidRegex) {
        setBanner({
          tone: 'error',
          message: 'Fix invalid custom regex in Policy rules before forking a sandbox.',
        });
        return;
      }

      if (currentFolder && currentFolder.files.length > 0 && activeFolderSelectedFiles.length === 0) {
        setBanner({
          tone: 'error',
          message: 'Select at least one source file in the files menu before running.',
        });
        return;
      }

      const fileIds =
        activeFolderSelectedFiles.length > 0
          ? activeFolderSelectedFiles
          : (currentFolder?.files.map((f) => f.id) ?? []);

      setIsRunning(true);
      if (dedicated) setActiveRun(null);
      setCommitReceipt(null);
      setBanner(null);

      try {
        const created = await createRun({
          mode: targetMode,
          box_folder_id: folderId,
          file_ids: fileIds,
          instruction,
          policy_a: policyA,
          policy_b: targetMode === 'single' ? null : policyB,
          use_connectors: dedicated ? { ...DEFAULT_CONNECTORS, gemini: false } : useConnectors,
        });
        pendingRunIdRef.current = created.run_id;
        runStream.startStream(created.stream_url);
      } catch (err) {
        setIsRunning(false);
        const message =
          err instanceof ApiError && err.status === 429
            ? 'The chamber is busy or the hourly limit was reached.'
            : err instanceof Error
              ? err.message
              : 'Failed to launch sandbox fork.';
        setBanner({ tone: 'error', message });
      }
    },
    [
      mode,
      selectedFolderId,
      folders,
      hasInvalidRegex,
      currentFolder,
      activeFolderSelectedFiles,
      instruction,
      policyA,
      policyB,
      dedicated,
      useConnectors,
      runStream,
    ]
  );

  const handleCommitBranch = useCallback(
    async (branch: 'a' | 'b') => {
      const runId = activeRun?.id ?? activeRun?.run_id;
      if (!runId) return;
      setCommitting(true);
      setBanner(null);
      try {
        const receipt = await commitRun(runId, {
          branch,
        });
        const nextCpId = receipt.checkpoint_id;
        setCommitReceipt(receipt);
        setCommittedBranch(branch);
        setActiveRun((prev) =>
          prev
            ? {
                ...prev,
                status: 'committed',
                checkpoint_after: nextCpId,
                box_commit: receipt,
              }
            : prev
        );
        setBootstrap((prev) =>
          prev
            ? {
                ...prev,
                runtime: {
                  ...prev.runtime,
                  current_checkpoint_id: nextCpId,
                },
              }
            : prev
        );
        setCheckpoints((prev) => {
          const exists = prev.some((cp) => cp.id === nextCpId);
          if (exists) {
            return prev.map((cp) => ({ ...cp, active: cp.id === nextCpId }));
          }
          const modeLabel =
            receipt.storage_mode === 'live_box_gateway'
              ? 'Live Box Gateway'
              : 'Local Box Parity';
          const committedEntry: CheckpointEntry = {
            id: nextCpId,
            created_at: new Date().toISOString(),
            comment: `Committed Branch ${branch.toUpperCase()} (${modeLabel})`,
            run_id: runId,
            fork_name: activeRun?.fork_name ?? `forkline-${runId}`,
            duration_ms: activeRun?.duration_ms ?? 0,
            active: true,
          };
          return [committedEntry, ...prev.map((cp) => ({ ...cp, active: false }))];
        });
        setActiveOverlay('commit');
        setBanner({
          tone: 'success',
          message: receipt.storage_mode === 'local_box_parity'
            ? `Saved ${receipt.box_files.length} files locally · Simulated Box DELETE 403`
            : `Committed Branch ${branch.toUpperCase()} (${receipt.box_files.length} files, HTTP 201; DELETE ${receipt.non_destructive_delete_check.gateway_status} blocked).`,
        });

        try {
          const nextBoot = await getBootstrap();
          const hasReceiptCp = nextBoot.checkpoints.some((cp) => cp.id === nextCpId);
          if (hasReceiptCp) {
            setCheckpoints(nextBoot.checkpoints);
          }
          setBootstrap({
            ...nextBoot,
            runtime: {
              ...nextBoot.runtime,
              current_checkpoint_id: hasReceiptCp
                ? nextBoot.runtime.current_checkpoint_id || nextCpId
                : nextCpId,
            },
          });
          if (nextBoot.security_proof) {
            setSecurityProof(nextBoot.security_proof);
          }
          if (
            nextBoot.latest_run &&
            (nextBoot.latest_run.id === runId || nextBoot.latest_run.run_id === runId)
          ) {
            setActiveRun({
              ...nextBoot.latest_run,
              status: 'committed',
              checkpoint_after: nextCpId,
              box_commit: nextBoot.latest_run.box_commit ?? receipt,
            });
          }
        } catch {
          // Retain optimistic checkpoint/run sync when background reconciliation is temporarily unavailable.
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Save failed.';
        setBanner({ tone: 'error', message: msg });
      } finally {
        setCommitting(false);
      }
    },
    [activeRun]
  );

  const handleConfirmRewind = useCallback(
    async (checkpointId: string) => {
      setRewindingCheckpointId(checkpointId);
      setBanner({
        tone: 'reconnect',
        message: `Restoring result at ${checkpointId}.`,
      });
      try {
        const res = await rewindCheckpoint(checkpointId);
        setCheckpoints(res.checkpoints);
        setBootstrap((prev) =>
          prev
            ? {
                ...prev,
                runtime: {
                  ...prev.runtime,
                  current_checkpoint_id: res.rewinding_to,
                },
              }
            : prev
        );
        if (res.restored_run_id) {
          const restoredRun = await getRun(res.restored_run_id);
          setActiveRun(restoredRun);
          setCommitReceipt(restoredRun.box_commit ?? null);
          if (restoredRun.policy_a) setPolicyA(sanitizePolicy(restoredRun.policy_a));
          if (restoredRun.policy_b) setPolicyB(sanitizePolicy(restoredRun.policy_b));
        }
        runStream.replaceSteps([
          {
            id: `rewind-${res.rewinding_to}-${Date.now()}`,
            type: 'checkpoint_rewound',
            label: `Rewound to ${res.rewinding_to}`,
            detail: `Restored result from ${res.previous_checkpoint}`,
            timestamp: new Date().toISOString(),
            status: 'ok',
            payload: {
              checkpoint_id: res.rewinding_to,
              previous_checkpoint: res.previous_checkpoint,
            },
          },
        ]);
        setBanner({
          tone: 'success',
          message: `Restored workspace to checkpoint ${res.rewinding_to} (previous ${res.previous_checkpoint}).`,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Checkpoint rewind failed.';
        setBanner({ tone: 'error', message: msg });
      } finally {
        setRewindingCheckpointId(null);
      }
    },
    [runStream]
  );

  const hasCommittableDiff =
    mode !== 'exfil_probe' && activeRun !== null && !isRunning;
  const topActionIsPrimary = !hasCommittableDiff;
  const commitIsPrimary = hasCommittableDiff;

  const paletteCommands = useMemo<PaletteCommand[]>(() => {
    const priorCheckpoint = checkpoints.find((cp) => !cp.active);
    const items: PaletteCommand[] = [
      {
        id: 'run-fork',
        label: dedicated ? 'Run analysis' : mode === 'exfil_probe' ? 'Re-run 4-point Exfil Probe' : 'Fork & Run air-gapped chamber',
        category: 'Execution',
        shortcut: 'Run',
        run: () => {
          void handleStartRun();
        },
      },
      {
        id: 'open-xray',
        label: 'Inspect Document X-Ray (Visible / Hidden / Redacted)',
        category: 'Forensics',
        run: () => setActiveOverlay('xray'),
      },
      {
        id: 'mode-ab',
        label: 'Switch to A/B Diff view',
        category: 'View',
        run: () => setMode('ab_diff'),
      },
      {
        id: 'mode-single',
        label: 'Switch to Single policy view',
        category: 'View',
        run: () => setMode('single'),
      },
      {
        id: 'mode-exfil',
        label: 'Switch to Exfil Probe security proof',
        category: 'Security',
        run: () => setMode('exfil_probe'),
      },
      {
        id: 'toggle-policy',
        label: policyOpen ? 'Collapse inline Policy Rules' : 'Edit Branch A / B Policy Rules',
        category: 'Policy',
        run: () => setPolicyOpen((prev) => !prev),
      },
      {
        id: 'open-proof',
        label: 'Open Security Proof JSON Inspector',
        category: 'Security',
        run: () => setActiveOverlay('proof'),
      },
    ];

    if (activeRun) {
      items.push({
        id: 'commit-branch',
        label: simulatedBox ? 'Save branch locally' : `Commit Branch ${selectedBranch.toUpperCase()} to Box`,
        category: 'Box',
        run: () => {
          void handleCommitBranch(selectedBranch);
        },
      });
    }

    if (commitReceipt) {
      items.push({
        id: 'open-commit-receipt',
        label: simulatedBox ? 'Local receipt & simulated 403' : 'Open Box Commit Receipt & DELETE 403 Proof',
        category: 'Box',
        run: () => setActiveOverlay('commit'),
      });
    }

    if (priorCheckpoint) {
      items.push({
        id: 'rewind-prior',
        label: `Rewind workspace to checkpoint ${priorCheckpoint.id}`,
        category: 'Checkpoint',
        run: () => {
          void handleConfirmRewind(priorCheckpoint.id);
        },
      });
    }

    for (const preset of presets) {
      items.push({
        id: `preset-${preset.id}`,
        label: `Apply preset: ${preset.name}`,
        category: 'Policy',
        run: () => handleApplyPreset(preset),
      });
    }

    return items;
  }, [
    checkpoints,
    mode,
    policyOpen,
    activeRun,
    selectedBranch,
    dedicated,
    simulatedBox,
    commitReceipt,
    presets,
    handleStartRun,
    handleCommitBranch,
    handleConfirmRewind,
    handleApplyPreset,
  ]);

  const vmSecretsTotal =
    (securityProof?.vm_env_secrets_found ?? activeRun?.preflight.vm_secrets_found ?? 0) +
    (securityProof?.fs_secrets_found ?? 0);

  return (
    <div
      className="app-root"
      data-overlay-open={activeOverlay !== 'none' ? 'true' : 'false'}
    >
      <a href="#main-console" className="skip-link visually-hidden">
        Skip to console
      </a>

      <div id="app-shell">
        <TopNav
          runtime={bootstrap?.runtime ?? null}
          vmSecretsCount={vmSecretsTotal}
          mode={mode}
          isRunning={isRunning}
          runDisabled={hasInvalidRegex}
          topActionIsPrimary={topActionIsPrimary}
          onRunAction={() => {
            void handleStartRun();
          }}
          onOpenPalette={() => setActiveOverlay('palette')}
          onResetToConsole={() => setMode('ab_diff')}
        />

        <main className="page-main" data-mode={mode}>
          <div className="hero-header">
            <h1 id="main-console" tabIndex={-1} className="hero-title">
              {dedicated ? 'Compare policies in a dedicated Sprite. Save to this session.' : simulatedBox ? 'Compare policies locally. Save to simulated Box.' : 'Fork sandboxes. Diff untrusted files. Commit to Box.'}
            </h1>
          </div>

          <RecoveryBanner notice={banner} onDismiss={() => setBanner(null)} />

          <section
            className={`console-stage ${isDragOver ? 'console-stage--drop-active' : ''}`.trim()}
            aria-label="Forkline interactive sandbox console"
            data-testid="signature-stage"
            data-drop-active={isDragOver ? 'true' : 'false'}
            onDragEnter={handleStageDragEnter}
            onDragOver={handleStageDragOver}
            onDragLeave={handleStageDragLeave}
            onDrop={handleStageDrop}
          >
            {isDragOver ? (
              <div className="stage-drop-notice" role="status" data-testid="stage-drop-notice">
                <IconUpload size={14} />
                <span>
                  Drop .pdf, .csv, .md, .txt, .m4a, or .wav to stage into{' '}
                  {formatFolderLeafName(currentFolder?.path ?? 'Box folder')}
                </span>
              </div>
            ) : null}

            <CommandStrip
              dedicated={dedicated}
              folders={folders}
              selectedFolderId={selectedFolderId}
              onSelectFolder={handleSelectFolder}
              selectedFileIds={selectedFileIds}
              onToggleFileSelection={handleToggleFile}
              onSelectAllFiles={handleSelectAllFiles}
              onClearAllFiles={handleClearAllFiles}
              mode={mode}
              onSelectMode={setMode}
              presets={presets}
              activePresetId={activePresetId}
              onApplyPreset={handleApplyPreset}
              onResetPolicies={handleResetPolicies}
              policyA={policyA}
              policyB={policyB}
              onChangePolicyA={setPolicyA}
              onChangePolicyB={setPolicyB}
              instruction={instruction}
              onChangeInstruction={setInstruction}
              useConnectors={useConnectors}
              onToggleConnector={handleToggleConnector}
              policyOpen={policyOpen}
              onTogglePolicyOpen={() => setPolicyOpen((prev) => !prev)}
              uploading={uploading}
              onUploadFile={(file) => {
                void handleUploadFile(file);
              }}
            />

            {mode === 'exfil_probe' ? (
              <Suspense fallback={null}>
                <ExfilProbePanel
                  run={activeRun}
                  runtime={bootstrap?.runtime ?? null}
                  proof={securityProof}
                  timerHub={timerHubRef.current}
                  onOpenFullProof={() => setActiveOverlay('proof')}
                  onOpenXRay={() => setActiveOverlay('xray')}
                />
              </Suspense>
            ) : (
              <div className="stage-split">
                <CheckpointSpine
                  dedicated={dedicated}
                  checkpoints={checkpoints}
                  activeRun={activeRun}
                  mode={mode}
                  rewindingCheckpointId={rewindingCheckpointId}
                  onConfirmRewind={(cpId) => {
                    void handleConfirmRewind(cpId);
                  }}
                  streamSteps={runStream.steps}
                  isRunning={isRunning}
                />

                <DiffStage
                  simulatedBox={simulatedBox}
                  run={activeRun}
                  mode={mode}
                  selectedBranch={selectedBranch}
                  onSelectBranch={setSelectedBranch}
                  commitIsPrimary={commitIsPrimary}
                  committing={committing}
                  commitReceipt={commitReceipt}
                  onCommitBranch={(branch) => {
                    void handleCommitBranch(branch);
                  }}
                  onOpenXRay={() => setActiveOverlay('xray')}
                  onOpenCommitReceipt={() => setActiveOverlay('commit')}
                />
              </div>
            )}
          </section>

          <ProofStrip
            runtime={bootstrap?.runtime ?? null}
            proof={securityProof}
            onOpenProof={() => setActiveOverlay('proof')}
          />
        </main>

        <footer className="scope-footer">
          <p>
            {dedicated ? 'Use synthetic files. Each run has its own downloads. Simulated Box shows the latest save by filename and simulates DELETE 403. Rewind selects a result. Reset changes policies only. Temporary worker files are cleared.' : simulatedBox
              ? 'Local analysis uses simulated Box folders. Saves and DELETE 403 checks stay local.'
              : 'Box writes use the configured gateway and its authorized sandbox folder.'}
          </p>
        </footer>
      </div>

      <Suspense fallback={null}>
        {activeOverlay === 'palette' ? (
          <CommandPalette
            isOpen
            commands={paletteCommands}
            onClose={() => setActiveOverlay('none')}
          />
        ) : null}

        {activeOverlay === 'proof' ? (
          <ProofInspectorDrawer
            isOpen
            proof={securityProof}
            timerHub={timerHubRef.current}
            onClose={() => setActiveOverlay('none')}
            onRefresh={() => {
              void refreshProof(activeRun?.id ?? activeRun?.run_id);
            }}
          />
        ) : null}

        {activeOverlay === 'xray' ? (
          <DocumentXRayInspector
            isOpen
            run={activeRun}
            selectedBranch={selectedBranch}
            initialMode="injection"
            timerHub={timerHubRef.current}
            onClose={() => setActiveOverlay('none')}
          />
        ) : null}

        {activeOverlay === 'commit' ? (
          <BoxCommitDrawer
            isOpen
            receipt={commitReceipt}
            committedBranch={committedBranch}
            folderId={selectedFolderId}
            timerHub={timerHubRef.current}
            onClose={() => setActiveOverlay('none')}
          />
        ) : null}
      </Suspense>
    </div>
  );
}

export default App;
