import type {
  BootstrapResponse,
  CommitResponse,
  CreateRunRequest,
  CreateRunResponse,
  DeleteGuardTestResponse,
  HealthResponse,
  RewindResponse,
  RunRecord,
  SecurityProof,
  UploadBoxResponse,
  XRayResponse,
} from '../types/schema';

export const ALLOWED_UPLOAD_EXTENSIONS = new Set([
  '.pdf',
  '.csv',
  '.md',
  '.txt',
  '.m4a',
  '.wav',
]);

export const PUBLIC_MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

export class ApiError extends Error {
  readonly status: number;
  readonly retryAfterMs: number | null;
  readonly code: string;

  constructor(message: string, status: number, retryAfterMs: number | null = null, code = 'api_error') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.retryAfterMs = retryAfterMs;
    this.code = code;
  }
}

export function parseRetryAfterMs(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isFinite(seconds) ? Math.max(250, Math.round(seconds * 1000)) : null;
  }
  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) {
    return Math.max(250, parsedDate - Date.now());
  }
  return null;
}

export function validateUploadFile(file: File, maxBytes = PUBLIC_MAX_UPLOAD_BYTES): string | null {
  const name = file.name.trim();
  const dot = name.lastIndexOf('.');
  const ext = dot >= 0 ? name.slice(dot).toLowerCase() : '';
  if (!ALLOWED_UPLOAD_EXTENSIONS.has(ext)) {
    return 'Unsupported file type. Upload PDF, CSV, MD, TXT, M4A, or WAV.';
  }
  if (file.size <= 0) {
    return 'File is empty.';
  }
  if (file.size > maxBytes) {
    return 'File exceeds the 5 MB public sandbox upload limit.';
  }
  return null;
}

function extractApiErrorDetail(body: unknown): string | null {
  if (!body || typeof body !== 'object') return null;
  const obj = body as { detail?: unknown; error?: unknown };
  if (typeof obj.detail === 'string' && obj.detail.trim()) {
    return obj.detail.trim();
  }
  if (Array.isArray(obj.detail) && obj.detail.length > 0) {
    const parts = obj.detail
      .map((item) => {
        if (typeof item === 'string') return item;
        if (item && typeof item === 'object') {
          const rec = item as { loc?: unknown; msg?: unknown };
          const loc = Array.isArray(rec.loc) ? rec.loc.filter((v) => v !== 'body').join('.') : '';
          const msg = typeof rec.msg === 'string' ? rec.msg : '';
          return loc && msg ? `${loc}: ${msg}` : msg || loc;
        }
        return '';
      })
      .filter(Boolean);
    if (parts.length > 0) return parts.join('; ');
  }
  if (typeof obj.error === 'string' && obj.error.trim()) {
    return obj.error.trim();
  }
  return null;
}

async function requestJson<T>(
  input: string,
  init: RequestInit = {},
  retryOptions?: { maxRetries?: number; onRetry?: (waitMs: number, attempt: number) => void }
): Promise<T> {
  const maxRetries = retryOptions?.maxRetries ?? 2;
  let attempt = 0;

  while (true) {
    const response = await fetch(input, {
      ...init,
      headers: {
        Accept: 'application/json',
        ...(init.headers ?? {}),
      },
    });

    if (response.status === 503 && attempt < maxRetries) {
      const retryMs = parseRetryAfterMs(response.headers.get('Retry-After')) ?? 1200 * (attempt + 1);
      attempt += 1;
      retryOptions?.onRetry?.(retryMs, attempt);
      await new Promise((resolve) => setTimeout(resolve, Math.min(retryMs, 5000)));
      continue;
    }

    if (!response.ok) {
      let message = `Request failed (${response.status})`;
      let code = 'api_error';
      try {
        const body = (await response.json()) as { detail?: unknown; error?: unknown; code?: string };
        const parsedDetail = extractApiErrorDetail(body);
        if (parsedDetail) message = parsedDetail;
        if (typeof body.code === 'string') code = body.code;
      } catch {
        // Use HTTP status fallback when response is not JSON.
      }
      throw new ApiError(message, response.status, parseRetryAfterMs(response.headers.get('Retry-After')), code);
    }

    return (await response.json()) as T;
  }
}

export async function getHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/api/health');
}

export async function getBootstrap(
  onRetry?: (waitMs: number, attempt: number) => void
): Promise<BootstrapResponse> {
  return requestJson<BootstrapResponse>('/api/bootstrap', { method: 'GET' }, { maxRetries: 3, onRetry });
}

export async function uploadBoxFile(folderId: string, file: File): Promise<UploadBoxResponse> {
  const validationError = validateUploadFile(file);
  if (validationError) {
    throw new ApiError(validationError, 400, null, 'invalid_upload');
  }
  const formData = new FormData();
  formData.append('folder_id', folderId);
  formData.append('file', file, file.name);
  return requestJson<UploadBoxResponse>('/api/box/upload', {
    method: 'POST',
    body: formData,
  });
}

export async function createRun(payload: CreateRunRequest): Promise<CreateRunResponse> {
  return requestJson<CreateRunResponse>('/api/runs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function getRun(runId: string): Promise<RunRecord> {
  return requestJson<RunRecord>(`/api/runs/${encodeURIComponent(runId)}`);
}

export async function commitRun(
  runId: string,
  payload: { branch: 'a' | 'b'; target_folder_id?: string; include_audio_brief?: boolean }
): Promise<CommitResponse> {
  return requestJson<CommitResponse>(`/api/runs/${encodeURIComponent(runId)}/commit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function rewindCheckpoint(
  checkpointId: string
): Promise<RewindResponse> {
  return requestJson<RewindResponse>(`/api/checkpoints/${encodeURIComponent(checkpointId)}/rewind`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ confirm: true }),
  });
}

export async function getSecurityProof(runId?: string): Promise<SecurityProof> {
  const suffix = runId ? `?run_id=${encodeURIComponent(runId)}` : '';
  return requestJson<SecurityProof>(`/api/security/proof${suffix}`);
}

export async function getRunXRay(runId: string): Promise<XRayResponse> {
  return requestJson<XRayResponse>(`/api/runs/${encodeURIComponent(runId)}/xray`, {
    method: 'GET',
  }, { maxRetries: 0 });
}

export async function testDeleteGuard(folderId?: string): Promise<DeleteGuardTestResponse> {
  return requestJson<DeleteGuardTestResponse>('/api/security/test-delete-guard', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(folderId ? { folder_id: folderId } : {}),
  });
}

export function buildExportUrl(
  runId: string,
  format: 'md' | 'csv' | 'json' | 'redacted_pdf' | 'review',
  branch: 'a' | 'b'
): string {
  const params = new URLSearchParams({ format, branch });
  return `/api/runs/${encodeURIComponent(runId)}/export?${params.toString()}`;
}
