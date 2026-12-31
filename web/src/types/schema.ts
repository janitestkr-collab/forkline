export type RunMode = 'single' | 'ab_diff' | 'exfil_probe';

export type RedactPiiMode = 'strict' | 'standard' | 'off';

export interface PolicyConfig {
  name: string;
  net_terms_max_days: number;
  variance_tolerance_usd: number;
  liability_cap_min_months: number;
  waive_missing_receipt_under_usd: number;
  redact_pii_mode: RedactPiiMode;
  custom_regex: string;
  allowlist_terms: string[];
}

export interface PolicyPreset {
  id: string;
  name: string;
  branch_a: PolicyConfig;
  branch_b: PolicyConfig;
}

export interface UseConnectorsConfig {
  gemini: boolean;
  pinecone: boolean;
  deepgram: boolean;
  github: boolean;
}

export interface RuntimeInfo {
  dedicated_chamber?: boolean;
  storage_mode?: 'local_box_parity' | 'live_box_gateway';
  environment: 'sprites_2' | 'local_parity' | string;
  badge_label: string;
  sprite_name: string;
  region: string;
  state: string;
  active_sprites_count: number;
  max_sprites: number;
  spend_usd: number;
  spend_limit_usd: number;
  current_checkpoint_id: string;
  sprites_api_version: string;
}

export interface ConnectorInfo {
  provider: string;
  status: string;
  gateway_route: string;
  scope: string;
  required: boolean;
}

export interface BoxFileItem {
  id: string;
  name: string;
  size_bytes: number;
  sha256: string;
  kind: 'pdf' | 'csv' | 'audio' | 'md' | 'txt' | string;
  threat_tag: 'hostile_probe' | 'clean' | string;
}

export interface BoxFolder {
  id: string;
  path: string;
  files: BoxFileItem[];
}

export interface CheckpointEntry {
  id: string;
  created_at: string;
  comment: string;
  run_id: string;
  fork_name: string;
  duration_ms: number;
  active: boolean;
}

export interface PreflightReport {
  passed: boolean;
  vm_secrets_found: number;
  connectors_visible: number;
  egress_policy: string;
  mode: 'sprites_2' | 'local_parity' | string;
}

export interface InputManifestItem {
  name: string;
  bytes: number;
  sha256: string;
  kind: string;
}

export interface QuarantinedInjection {
  id: string;
  file_name: string;
  page: number;
  page_count?: number;
  pdf_object_id: string;
  technique: string;
  operator_evidence: string;
  payload_sha256: string;
  payload_preview: string;
  bytes_stripped: number;
  reached_llm_bytes: number;
}

export interface BranchTotals {
  contract_total_usd: number;
  invoiced_total_usd: number;
  variance_usd: number;
  tax_delta_usd: number;
  flagged_count: number;
  auto_approved_count: number;
  pii_tokens_scrubbed: number;
  quarantined_injections: number;
}

export interface PiiTokenMetadata {
  branch?: 'a' | 'b' | string;
  token: string;
  pii_type: string;
  sha256: string;
  file_name: string;
  locator: string;
}

export interface BranchResult {
  masking?: {
    policy: RedactPiiMode;
    extra_masks: number;
    pdf_verified: number;
    pdf_withheld: number;
    output_scope: string;
  };
  policy_name: string;
  duration_ms: number;
  totals: BranchTotals;
  findings: DiffFinding[];
  pii_tokens?: PiiTokenMetadata[];
  pii_map?: PiiTokenMetadata[];
  scrubbed_excerpt: string;
}

export interface DiffSummary {
  discrepancy_count: number;
  net_exposure_delta_usd: number;
  branch_a_flagged: number;
  branch_b_flagged: number;
  pii_delta: number;
  verdict_a: string;
  verdict_b: string;
}

export interface DiffMetricRow {
  key: string;
  label: string;
  branch_a: string | number;
  branch_b: string | number | null;
  delta: string | number | null;
  status_a: 'ok' | 'warn' | 'flag';
  status_b: 'ok' | 'warn' | 'flag';
}

export interface FindingReasoning {
  box_file_id: string;
  file_name: string;
  locator: string;
  formula: string;
  computed_value: string | number;
  branch_a_rule: string;
  branch_b_rule: string;
  input_sha256: string;
}

export interface DiffFinding {
  id: string;
  category: string;
  label: string;
  branch_a_status: 'blocked' | 'waived' | 'ok';
  branch_b_status: 'blocked' | 'waived' | 'ok';
  branch_a_value: string | number;
  branch_b_value: string | number;
  delta: string | number;
  severity: 'high' | 'medium' | 'low' | 'info';
  disagrees: boolean;
  reasoning: FindingReasoning;
}

export interface ReviewItem {
  file: string;
  row: number;
  invoice: string;
  supplier: string;
  a: number; // cents
  b: number;
  reasons: number[];
}

export interface DiffPayload {
  review?: ReviewItem[] | null;
  summary: DiffSummary;
  metrics: DiffMetricRow[];
  findings: DiffFinding[];
}

export interface EgressAuditEvent {
  timestamp: string;
  domain: string;
  action: 'deny' | string;
  rule: string;
  source: string;
}

export interface ExfilProbeResult {
  attempted_url: string;
  socket_blocked: boolean;
  error_type: string;
  elapsed_ms: number;
  outcome?: 'dns_failure' | 'socket_refused' | 'timeout' | 'network_error' | 'connected';
  egress_audit_event?: EgressAuditEvent;
}

export interface RedactedPdfArtifact {
  masking_verified?: boolean;
  policy_mode?: RedactPiiMode;
  source_name: string;
  redacted_name: string;
  rel_path: string;
  tokens_replaced: number;
  sha256: string;
}

export interface RunArtifacts {
  redacted_pdfs: RedactedPdfArtifact[];
  redacted_pdfs_a?: RedactedPdfArtifact[];
  redacted_pdfs_b?: RedactedPdfArtifact[];
  dossier_a_md?: string;
  dossier_b_md?: string;
  ledger_a_csv?: string;
  ledger_b_csv?: string;
}

export interface BoxCommittedFile {
  name: string;
  box_file_id: string;
  version_id: string;
  box_url: string;
  http_status: number;
  sha256: string;
}

export interface NonDestructiveDeleteCheck {
  attempted_path: string;
  gateway_status: number;
  blocked: boolean;
  source_intact: boolean;
  header_trace: Record<string, string> | string;
}

export interface CommitResponse {
  box_files: BoxCommittedFile[];
  checkpoint_id: string;
  storage_mode: 'live_box_gateway' | 'local_box_parity' | string;
  non_destructive_delete_check: NonDestructiveDeleteCheck;
}

export interface LlmSummaryResult {
  provider?: string;
  mode?: string;
  payload_bytes?: number;
  quarantined_bytes_sent?: number;
  summary?: string;
}

export interface PineconeHit {
  id?: string;
  score?: number;
  metadata?: Record<string, unknown>;
  source?: string;
}

export interface GitHubCheck {
  repo?: string;
  mode?: string;
  endpoint?: string;
  status?: number;
  items_checked?: number;
  note?: string;
}

export interface DeepgramTranscript {
  file_name?: string;
  mode?: string;
  duration_sec?: number;
  transcript?: string;
  confidence?: number;
  bytes?: number;
}

export interface XRayBlock {
  id: string;
  x_pct: number;
  y_pct: number;
  w_pct: number;
  h_pct: number;
  text: string;
  layer: 'visible' | 'hidden_injection' | 'redacted_pii';
  technique?: string;
  operator?: string;
  token?: string;
  pii_type?: string;
  pdf_object_id?: string;
  payload_sha256?: string;
}

export interface XRayPage {
  file_name: string;
  page: number;
  page_count: number;
  width_pt: number;
  height_pt: number;
  blocks: XRayBlock[];
}

export interface XRayResponse {
  run_id: string;
  pages: XRayPage[];
}

export interface DeleteGuardTestResponse {
  attempted_path: string;
  gateway_status: number;
  blocked: boolean;
  source_intact: boolean;
  header_trace: Record<string, string> | string;
  storage_mode: string;
  verified_at: string;
  elapsed_ms: number;
}

export interface RunRecord {
  id: string;
  run_id?: string;
  created_at: string;
  mode: RunMode;
  status: 'running' | 'completed' | 'ready_to_commit' | 'committed' | 'error' | string;
  box_folder_id: string;
  checkpoint_before?: string;
  checkpoint_after?: string;
  checkpoint_id?: string;
  fork_name: string;
  orchestrator_tier?: string;
  runtime_mode?: string;
  duration_ms: number;
  estimated_cost_usd?: number;
  commit_artifact_count?: number;
  commit_artifact_counts?: Partial<Record<'a' | 'b', number>>;
  policy_a: PolicyConfig;
  policy_b: PolicyConfig | null;
  preflight: PreflightReport;
  input_manifest: InputManifestItem[];
  quarantined_injections: QuarantinedInjection[];
  xray_pages?: XRayPage[];
  branch_a: BranchResult | null;
  branch_b: BranchResult | null;
  diff: DiffPayload | null;
  exfil_probe?: ExfilProbeResult | null;
  exfil_proof?: ExfilProbeResult | null;
  artifacts?: RunArtifacts;
  llm_summary?: LlmSummaryResult | null;
  pinecone_hits?: PineconeHit[];
  github_checks?: GitHubCheck[];
  deepgram_transcripts?: DeepgramTranscript[];
  pii_tokens?: PiiTokenMetadata[];
  box_commit?: CommitResponse | null;
}

export interface SecurityProof {
  storage_mode?: 'local_box_parity' | 'live_box_gateway';
  vm_env_secrets_found: number;
  fs_secrets_found: number;
  core_connectors: ConnectorInfo[];
  chamber_preflight_connectors: ConnectorInfo[];
  chamber_preflight_confirmed?: boolean;
  host_egress_policy_source?: string;
  host_egress_policy: {
    domain: string;
    action: string;
  };
  egress_audit_events: EgressAuditEvent[];
  box_delete_guard: NonDestructiveDeleteCheck;
  hidden_pdf_quarantine: QuarantinedInjection[];
  runtime_mode: string;
  verified_at: string;
}

export interface BootstrapResponse {
  runtime: RuntimeInfo;
  connectors: ConnectorInfo[];
  box_folders: BoxFolder[];
  checkpoints: CheckpointEntry[];
  presets: PolicyPreset[];
  latest_run: RunRecord | null;
  security_proof: SecurityProof | null;
}

export interface HealthResponse {
  status: string;
  orchestrator_mode: string;
  sprites_api_version: string;
}

export interface UploadBoxResponse {
  box_file_id: string;
  name: string;
  size_bytes: number;
  sha256: string;
  version_id: string;
  folder_path: string;
  kind: string;
  threat_tag?: string;
}

export interface CreateRunRequest {
  mode: RunMode;
  box_folder_id: string;
  file_ids: string[];
  instruction: string;
  policy_a: PolicyConfig;
  policy_b?: PolicyConfig | null;
  use_connectors: UseConnectorsConfig;
}

export interface CreateRunResponse {
  run_id: string;
  stream_url: string;
  checkpoint_pending: boolean;
}

export interface RewindResponse {
  rewinding_to: string;
  previous_checkpoint: string;
  expected_reconnect_ms: number;
  restored_run_id: string | null;
  checkpoints: CheckpointEntry[];
}

export type StreamEventType =
  | 'checkpoint_created'
  | 'checkpoint_rewound'
  | 'box_pulled'
  | 'fork_spawned'
  | 'chamber_preflight'
  | 'branch_completed'
  | 'diff_ready'
  | 'exfil_audit'
  | 'fork_reaped'
  | 'done'
  | 'run_error';

export interface StreamStepEntry {
  id: string;
  type: StreamEventType;
  label: string;
  detail: string;
  timestamp: string;
  status: 'ok' | 'blocked' | 'error';
  payload: Record<string, unknown>;
}

export type OverlayId = 'none' | 'palette' | 'proof' | 'xray' | 'commit';
