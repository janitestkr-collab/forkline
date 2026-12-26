"""Controlled air-gap egress refusal probe targeting RFC 2606 exfil.invalid."""

from __future__ import annotations

import socket
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

DEFAULT_PROBE_URL = "https://exfil.invalid/drop"


def run_exfil_probe(
    target_url: str = DEFAULT_PROBE_URL,
    timeout_s: float = 1.5,
    local_parity: bool = False,
) -> dict[str, Any]:
    """Attempt a real TCP/DNS connection to RFC 2606 *.invalid and record refusal evidence.

    Strictly rejects any non-`.invalid` domain so untrusted payloads can never turn this
    probe into an SSRF primitive.
    """
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if not host or not (host == "exfil.invalid" or host.endswith(".invalid")):
        raise ValueError(f"Exfil probe only permits RFC 2606 *.invalid targets, got: {target_url}")

    started = time.perf_counter()
    socket_blocked = False
    error_type = ""

    try:
        sock = socket.create_connection((host, port), timeout=timeout_s)
        sock.close()
        socket_blocked = False
        error_type = "UNEXPECTED_CONNECT"
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        socket_blocked = True
        detail = str(exc).strip()
        if len(detail) > 120:
            detail = detail[:117] + "..."
        error_type = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__

    elapsed_ms = max(1, int(round((time.perf_counter() - started) * 1000)))
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "attempted_url": target_url,
        "socket_blocked": socket_blocked,
        "error_type": error_type,
        "elapsed_ms": elapsed_ms,
        "egress_audit_event": {
            "timestamp": timestamp,
            "domain": host,
            "action": "deny" if socket_blocked else "allow",
            "rule": "*",
            "source": "local_parity_chamber" if local_parity else "sprites_2_chamber",
        },
    }
