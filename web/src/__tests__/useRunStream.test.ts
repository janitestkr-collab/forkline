import { act, createElement } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseSseFrame, useRunStream, type RunStreamState } from '../hooks/useRunStream';
import { mountElement, waitForAssert } from './testUtils';

function makeSseStream(frames: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const frame of frames) {
        controller.enqueue(encoder.encode(frame));
      }
      controller.close();
    },
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  document.body.innerHTML = '';
});

describe('useRunStream', () => {
  it('parses valid SSE frames and ignores keepalive comments', () => {
    expect(parseSseFrame(': keepalive')).toBeNull();
    const parsed = parseSseFrame(
      'event: chamber_preflight\ndata: {"vm_secrets":0,"connectors_visible":0,"egress_policy":"DENY *"}'
    );
    expect(parsed?.event).toBe('chamber_preflight');
    expect(parsed?.data.vm_secrets).toBe(0);
  });

  it('handles 503 Retry-After reconnect, deduplicates duplicate branch_completed frames, and processes ordered events', async () => {
    const frames = [
      'event: checkpoint_created\ndata: {"checkpoint_id":"v15","elapsed_ms":810}\n\n',
      'event: box_pulled\ndata: {"files":[{"id":"f1"}]}\n\n',
      'event: fork_spawned\ndata: {"fork_name":"forkline-run-run-9a1c","template":"darkroom-base@v1"}\n\n',
      'event: chamber_preflight\ndata: {"vm_secrets":0,"connectors_visible":0,"egress_policy":"DENY *"}\n\n',
      'event: branch_completed\ndata: {"branch":"a","findings_count":3,"pii_tokens_scrubbed":14}\n\n',
      'event: branch_completed\ndata: {"branch":"a","findings_count":3,"pii_tokens_scrubbed":14}\n\n',
      'event: branch_completed\ndata: {"branch":"b","findings_count":1,"pii_tokens_scrubbed":0}\n\n',
      'event: diff_ready\ndata: {"metrics":[]}\n\n',
      'event: exfil_audit\ndata: {"denied_events":[{"domain":"exfil.invalid","action":"deny","source":"local_parity"}]}\n\n',
      'event: fork_reaped\ndata: {"fork_name":"forkline-run-9a1c","deleted":true}\n\n',
      'event: done\ndata: {"run_id":"run-9a1c","total_ms":4200}\n\n',
    ];

    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response('waking', { status: 503, headers: { 'Retry-After': '0.01' } })
      )
      .mockResolvedValueOnce(
        new Response(makeSseStream(frames), {
          status: 200,
          headers: { 'Content-Type': 'text/event-stream' },
        })
      );

    const onDone = vi.fn();
    let latestState: RunStreamState | null = null;

    function Harness() {
      latestState = useRunStream({ onDone });
      return null;
    }

    const view = mountElement(createElement(Harness));
    try {
      act(() => {
        latestState?.startStream('/api/runs/run-9a1c/events');
      });

      await waitForAssert(() => {
        expect(onDone).toHaveBeenCalledTimes(1);
      });

      expect(latestState!.steps.map((s) => s.type)).toEqual([
        'checkpoint_created',
        'box_pulled',
        'fork_spawned',
        'chamber_preflight',
        'branch_completed',
        'branch_completed',
        'diff_ready',
        'exfil_audit',
        'fork_reaped',
        'done',
      ]);
      expect(latestState!.steps[2]?.detail).toContain('forkline-run-9a1c');
      expect(latestState!.steps[2]?.detail).not.toContain('forkline-run-run-');
      expect(latestState!.steps[7]?.label).toMatch(/Local parity/i);
      expect(latestState!.reconnecting).toBe(false);
      expect(latestState!.errorMessage).toBeNull();
    } finally {
      view.unmount();
    }
  });
});
