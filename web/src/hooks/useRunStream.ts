import { useCallback, useEffect, useRef, useState } from 'react';
import { parseRetryAfterMs } from '../lib/api';
import { formatForkName } from '../lib/format';
import type { StreamEventType, StreamStepEntry } from '../types/schema';

export interface RunStreamCallbacks {
  onEvent?: (type: StreamEventType, payload: Record<string, unknown>) => void;
  onDone?: (payload: Record<string, unknown>) => void;
  onError?: (message: string) => void;
}

export interface RunStreamState {
  connected: boolean;
  reconnecting: boolean;
  retryInMs: number | null;
  steps: StreamStepEntry[];
  errorMessage: string | null;
  startStream: (streamUrl: string) => void;
  stopStream: () => void;
  resetSteps: () => void;
  prependStep: (entry: StreamStepEntry) => void;
  replaceSteps: (entries: StreamStepEntry[]) => void;
}

const KNOWN_EVENTS = new Set<StreamEventType>([
  'checkpoint_created',
  'box_pulled',
  'fork_spawned',
  'chamber_preflight',
  'branch_completed',
  'diff_ready',
  'exfil_audit',
  'fork_reaped',
  'done',
  'run_error',
]);

function summarizeStreamEvent(
  type: StreamEventType,
  payload: Record<string, unknown>
): { label: string; detail: string; status: 'ok' | 'blocked' | 'error' } {
  switch (type) {
    case 'checkpoint_created':
      return {
        label: 'Checkpoint created',
        detail: `${String(payload.checkpoint_id ?? 'v--')} (${String(payload.elapsed_ms ?? 0)} ms)`,
        status: 'ok',
      };
    case 'checkpoint_rewound':
      return {
        label: `Rewound to ${String(payload.checkpoint_id ?? 'v--')}`,
        detail: `Restored workspace from ${String(payload.previous_checkpoint ?? 'prior')}`,
        status: 'ok',
      };
    case 'box_pulled': {
      const files = Array.isArray(payload.files) ? payload.files.length : 0;
      return {
        label: payload.gateway_route === 'local_box_parity' ? 'Local snapshot staged' : 'Box snapshot staged',
        detail: `${files} immutable file${files === 1 ? '' : 's'} read-only`,
        status: 'ok',
      };
    }
    case 'fork_spawned':
      return {
        label: payload.ephemeral_disk === false ? 'Requesting chamber' : 'Ephemeral fork booted',
        detail: `${formatForkName(String(payload.fork_name ?? 'forkline-run'))} (${String(payload.template ?? 'darkroom-base@v1')})`,
        status: 'ok',
      };
    case 'chamber_preflight':
      return {
        label: payload.passed ? 'Preflight passed' : 'Preflight unconfirmed',
        detail: `${String(payload.vm_secrets ?? 0)} VM secrets, ${String(payload.connectors_visible ?? 0)} connectors, ${String(payload.egress_policy ?? 'unverified')}`,
        status: 'ok',
      };
    case 'branch_completed':
      return {
        label: `Branch ${String(payload.branch ?? 'a').toUpperCase()} completed`,
        detail: `${String(payload.findings_count ?? 0)} findings, ${String(payload.pii_tokens_scrubbed ?? 0)} PII scrubbed`,
        status: 'ok',
      };
    case 'diff_ready':
      return {
        label: 'Deterministic diff verified',
        detail: 'Numeric deltas and reasoning citations ready',
        status: 'ok',
      };
    case 'exfil_audit': {
      const events = Array.isArray(payload.denied_events) ? payload.denied_events : [];
      if (!events.length) return {
        label: payload.probe_outcome === 'dns_failure' ? 'DNS lookup failed' :
          payload.probe_outcome === 'socket_refused' ? 'Socket refused' : 'Connection probe',
        detail: 'Host audit unavailable',
        status: 'ok',
      };
      const denied = events.length;
      const firstSource =
        events[0] && typeof events[0] === 'object'
          ? String((events[0] as { source?: unknown }).source ?? '')
          : '';
      const isParity = /parity|local/i.test(firstSource);
      return {
        label: isParity ? 'Local parity egress refusal' : 'Host firewall audit received',
        detail: isParity
          ? `${denied} outbound probe refused (local parity)`
          : `${denied} outbound exfil attempt blocked at host`,
        status: 'blocked',
      };
    }
    case 'fork_reaped':
      if (payload.workspace_removed) return { label: 'Workspace removed', detail: 'Temporary analysis files cleared', status: 'ok' };
      return {
        label: 'Ephemeral fork destroyed',
        detail: `${formatForkName(String(payload.fork_name ?? 'fork'))} reaped, zero cold storage`,
        status: 'ok',
      };
    case 'done':
      return {
        label: 'Run settled',
        detail: `Completed in ${String(payload.total_ms ?? 0)} ms`,
        status: 'ok',
      };
    case 'run_error':
      return {
        label: 'Run interrupted',
        detail: String(payload.message ?? payload.error_code ?? 'Execution error'),
        status: 'error',
      };
  }
}

export function parseSseFrame(rawFrame: string): { event: StreamEventType; data: Record<string, unknown> } | null {
  const lines = rawFrame.split(/\r?\n/);
  let eventName = '';
  const dataLines: string[] = [];

  for (const line of lines) {
    if (!line || line.startsWith(':')) continue;
    if (line.startsWith('event:')) {
      eventName = line.slice(6).trim();
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trim());
    }
  }

  if (!eventName || !KNOWN_EVENTS.has(eventName as StreamEventType)) {
    return null;
  }

  const rawData = dataLines.join('\n');
  let parsed: Record<string, unknown> = {};
  if (rawData) {
    try {
      const obj = JSON.parse(rawData) as unknown;
      if (obj && typeof obj === 'object') {
        parsed = obj as Record<string, unknown>;
      }
    } catch {
      parsed = { raw: rawData };
    }
  }
  return { event: eventName as StreamEventType, data: parsed };
}

export function useRunStream(callbacks: RunStreamCallbacks = {}): RunStreamState {
  const [connected, setConnected] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [retryInMs, setRetryInMs] = useState<number | null>(null);
  const [steps, setSteps] = useState<StreamStepEntry[]>([]);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const callbacksRef = useRef(callbacks);
  const abortRef = useRef<AbortController | null>(null);
  const retryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const seenKeysRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    callbacksRef.current = callbacks;
  }, [callbacks]);

  const stopStream = useCallback(() => {
    if (retryTimerRef.current !== null) {
      clearTimeout(retryTimerRef.current);
      retryTimerRef.current = null;
    }
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    setConnected(false);
    setReconnecting(false);
    setRetryInMs(null);
  }, []);

  const resetSteps = useCallback(() => {
    seenKeysRef.current.clear();
    setSteps([]);
    setErrorMessage(null);
  }, []);

  const prependStep = useCallback((entry: StreamStepEntry) => {
    setSteps((prev) => [entry, ...prev]);
  }, []);

  const replaceSteps = useCallback((entries: StreamStepEntry[]) => {
    seenKeysRef.current.clear();
    setSteps(entries);
    setErrorMessage(null);
  }, []);

  const startStream = useCallback(
    (streamUrl: string) => {
      stopStream();
      seenKeysRef.current.clear();
      setSteps([]);
      setErrorMessage(null);

      let settled = false;
      let attempt = 0;

      const connect = async () => {
        if (settled) return;
        const controller = new AbortController();
        abortRef.current = controller;

        try {
          const response = await fetch(streamUrl, {
            method: 'GET',
            headers: { Accept: 'text/event-stream' },
            signal: controller.signal,
          });

          if (response.status === 503) {
            const waitMs = parseRetryAfterMs(response.headers.get('Retry-After')) ?? Math.min(4000, 1000 * (attempt + 1));
            attempt += 1;
            setConnected(false);
            setReconnecting(true);
            setRetryInMs(waitMs);
            if (attempt <= 5 && !controller.signal.aborted) {
              retryTimerRef.current = setTimeout(() => {
                retryTimerRef.current = null;
                void connect();
              }, waitMs);
              return;
            }
            const msg = 'Sandbox wake timed out after 503 Retry-After retries.';
            setReconnecting(false);
            setRetryInMs(null);
            setErrorMessage(msg);
            callbacksRef.current.onError?.(msg);
            return;
          }

          if (!response.ok || !response.body) {
            const msg = `Run stream unavailable (${response.status}).`;
            setConnected(false);
            setReconnecting(false);
            setErrorMessage(msg);
            callbacksRef.current.onError?.(msg);
            return;
          }

          attempt = 0;
          setConnected(true);
          setReconnecting(false);
          setRetryInMs(null);

          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let buffer = '';

          const handleFrame = (frameText: string) => {
            const parsed = parseSseFrame(frameText);
            if (!parsed) return;
            const dedupKey = `${parsed.event}:${String(parsed.data.branch ?? '')}:${String(parsed.data.checkpoint_id ?? '')}`;
            if (seenKeysRef.current.has(dedupKey)) {
              return;
            }
            seenKeysRef.current.add(dedupKey);

            const summary = summarizeStreamEvent(parsed.event, parsed.data);
            const entry: StreamStepEntry = {
              id: `${dedupKey}-${Date.now()}`,
              type: parsed.event,
              label: summary.label,
              detail: summary.detail,
              timestamp: new Date().toISOString(),
              status: summary.status,
              payload: parsed.data,
            };

            setSteps((prev) => [...prev, entry]);
            callbacksRef.current.onEvent?.(parsed.event, parsed.data);

            if (parsed.event === 'done') {
              settled = true;
              setConnected(false);
              callbacksRef.current.onDone?.(parsed.data);
            } else if (parsed.event === 'run_error') {
              settled = true;
              setConnected(false);
              const msg = summary.detail;
              setErrorMessage(msg);
              callbacksRef.current.onError?.(msg);
            }
          };

          while (!controller.signal.aborted) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const parts = buffer.split(/\r?\n\r?\n/);
            buffer = parts.pop() ?? '';
            for (const part of parts) {
              handleFrame(part);
            }
          }

          if (buffer.trim()) {
            handleFrame(buffer);
          }

          if (!settled && !controller.signal.aborted) {
            attempt += 1;
            if (attempt <= 3) {
              const waitMs = 1000 * attempt;
              setConnected(false);
              setReconnecting(true);
              setRetryInMs(waitMs);
              retryTimerRef.current = setTimeout(() => {
                retryTimerRef.current = null;
                void connect();
              }, waitMs);
            } else {
              setConnected(false);
              setReconnecting(false);
            }
          }
        } catch (err) {
          if (controller.signal.aborted) return;
          const message = err instanceof Error ? err.message : 'Connection interrupted';
          setConnected(false);
          setReconnecting(false);
          setErrorMessage(message);
          callbacksRef.current.onError?.(message);
        }
      };

      void connect();
    },
    [stopStream]
  );

  useEffect(() => {
    return () => {
      stopStream();
    };
  }, [stopStream]);

  return {
    connected,
    reconnecting,
    retryInMs,
    steps,
    errorMessage,
    startStream,
    stopStream,
    resetSteps,
    prependStep,
    replaceSteps,
  };
}
