"""Controlled air-gap egress refusal probe targeting RFC 2606 exfil.invalid."""

from __future__ import annotations

import socket
import time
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
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            outcome, error_type = "connected", ""
    except OSError as exc:
        error_type = type(exc).__name__
        if isinstance(exc, socket.gaierror):
            outcome = "dns_failure"
        elif isinstance(exc, ConnectionRefusedError):
            outcome = "socket_refused"
        elif isinstance(exc, TimeoutError):
            outcome = "timeout"
        else:
            outcome = "network_error"

    # A connection attempt cannot establish the host rule or generate a host audit event.
    return {
        "attempted_url": target_url,
        "outcome": outcome,
        "socket_blocked": outcome == "socket_refused",
        "error_type": error_type,
        "elapsed_ms": max(1, int(round((time.perf_counter() - started) * 1000))),
    }
