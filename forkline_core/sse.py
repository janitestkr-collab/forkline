"""Typed Server-Sent Events (SSE) hub with replay on reconnect and 5s heartbeat.

Security invariant: every emitted event passes through `strip_pii_plaintext`
before queuing or serialization so raw `plaintext_local` PII NEVER exits via SSE.
"""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from collections.abc import AsyncIterator
from typing import Any

from forkline_core.db import ForklineDB
from forkline_core.models import strip_pii_plaintext

TERMINAL_SSE_EVENTS = frozenset({"done", "run_error"})


def format_sse_frame(event_type: str, data: dict[str, Any]) -> str:
    """Format a single SSE frame strictly per contracts/schema.md."""
    safe_data = strip_pii_plaintext(data)
    payload = json.dumps(safe_data, ensure_ascii=False, separators=(",", ":"))
    return f"event: {event_type}\ndata: {payload}\n\n"


class SSEHub:
    """In-process async pub/sub backed by SQLite event history for full reconnect replay."""

    def __init__(self, db: ForklineDB, *, heartbeat_sec: float = 5.0) -> None:
        self.db = db
        self.heartbeat_sec = heartbeat_sec
        self._subscribers: dict[str, list[asyncio.Queue[tuple[str, dict[str, Any]]]]] = (
            defaultdict(list)
        )
        self._history: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)

    def publish(self, run_id: str, event_type: str, data: dict[str, Any]) -> None:
        safe_data = strip_pii_plaintext(data)
        record = {"event": event_type, "data": safe_data}
        self._history[run_id].append((event_type, safe_data))
        self.db.append_run_event(run_id, record)

        for queue in list(self._subscribers.get(run_id, [])):
            queue.put_nowait((event_type, safe_data))

    def _load_history(self, run_id: str) -> list[tuple[str, dict[str, Any]]]:
        mem = self._history.get(run_id)
        if mem:
            return list(mem)
        run = self.db.get_run(run_id)
        if not run:
            return []
        restored: list[tuple[str, dict[str, Any]]] = []
        for ev in run.get("events") or []:
            if isinstance(ev, dict) and ev.get("event"):
                restored.append(
                    (str(ev["event"]), strip_pii_plaintext(ev.get("data") or {}))
                )
        return restored

    async def stream(
        self,
        run_id: str,
        *,
        heartbeat_sec: float | None = None,
    ) -> AsyncIterator[str]:
        """Yield replayed events followed by live events and `: keepalive` heartbeats."""
        hb = self.heartbeat_sec if heartbeat_sec is None else heartbeat_sec
        queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue()
        self._subscribers[run_id].append(queue)
        sent_count = 0
        try:
            # 1. Replay all completed events in exact recorded order
            history = self._load_history(run_id)
            for event_type, data in history:
                sent_count += 1
                yield format_sse_frame(event_type, data)
                if event_type in TERMINAL_SSE_EVENTS:
                    return

            # Drain any duplicates that raced between subscribe and history snapshot
            while not queue.empty() and sent_count > 0:
                peeked = queue.get_nowait()
                if peeked in history:
                    continue
                yield format_sse_frame(peeked[0], peeked[1])
                if peeked[0] in TERMINAL_SSE_EVENTS:
                    return

            # 2. Stream live events with periodic `: keepalive` heartbeats
            while True:
                try:
                    event_type, data = await asyncio.wait_for(queue.get(), timeout=hb)
                    yield format_sse_frame(event_type, data)
                    if event_type in TERMINAL_SSE_EVENTS:
                        return
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            subs = self._subscribers.get(run_id)
            if subs and queue in subs:
                subs.remove(queue)
            if subs is not None and not subs:
                self._subscribers.pop(run_id, None)
