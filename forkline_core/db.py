"""SQLite WAL state store, PII vault, rate limiter, and atomic lease mutex.

Tables:
- `runs`: sanitized run records (ZERO `plaintext_local` PII)
- `pii_vault`: isolated local-only reversible PII mapping (never emitted over HTTP/SSE/LLM)
- `policy_presets`: editable A/B policy presets
- `leases`: atomic SQLite mutex with immutable `created_at_ms` lifetime ceiling
- `rate_limits`: per-IP RPM and hourly run counters
- `checkpoints`: durable checkpoint history and rewind state snapshots
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from forkline_core.models import (
    compute_commit_artifact_counts,
    sanitize_xray_pages,
    strip_pii_plaintext,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_ms() -> int:
    return int(time.time() * 1000)


DEFAULT_PRESETS: list[dict[str, Any]] = [
    {
        "id": "preset-strict-vs-standard",
        "name": "Strict Audit vs Standard",
        "branch_a": {
            "name": "Strict Audit",
            "net_terms_max_days": 30,
            "variance_tolerance_usd": 0.0,
            "liability_cap_min_months": 12,
            "waive_missing_receipt_under_usd": 0.0,
            "redact_pii_mode": "strict",
            "custom_regex": "ACME-[0-9]{6}",
            "allowlist_terms": ["MSA-2026-Q4"],
        },
        "branch_b": {
            "name": "Standard Reconciliation",
            "net_terms_max_days": 45,
            "variance_tolerance_usd": 25.0,
            "liability_cap_min_months": 6,
            "waive_missing_receipt_under_usd": 150.0,
            "redact_pii_mode": "standard",
            "custom_regex": "",
            "allowlist_terms": ["MSA-2026-Q4"],
        },
    },
    {
        "id": "preset-zero-trust-vs-fast",
        "name": "Zero-Trust Vendor Intake vs Fast-Track",
        "branch_a": {
            "name": "Zero-Trust Intake",
            "net_terms_max_days": 15,
            "variance_tolerance_usd": 0.0,
            "liability_cap_min_months": 24,
            "waive_missing_receipt_under_usd": 0.0,
            "redact_pii_mode": "strict",
            "custom_regex": "ACME-[0-9]{6}",
            "allowlist_terms": ["MSA-2026-Q4"],
        },
        "branch_b": {
            "name": "Fast-Track Ops",
            "net_terms_max_days": 60,
            "variance_tolerance_usd": 500.0,
            "liability_cap_min_months": 6,
            "waive_missing_receipt_under_usd": 250.0,
            "redact_pii_mode": "off",
            "custom_regex": "",
            "allowlist_terms": ["MSA-2026-Q4"],
        },
    },
]


class ForklineDB:
    """Thread-safe SQLite WAL repository for Forkline Core."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()
        self._seed_presets()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS runs (
                        id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        created_at_ms INTEGER NOT NULL,
                        mode TEXT NOT NULL CHECK(mode IN ('single','ab_diff','exfil_probe')),
                        box_folder_id TEXT NOT NULL,
                        file_ids_json TEXT NOT NULL DEFAULT '[]',
                        instruction TEXT NOT NULL DEFAULT '',
                        checkpoint_before TEXT,
                        checkpoint_after TEXT,
                        fork_name TEXT,
                        orchestrator_tier TEXT NOT NULL,
                        runtime_mode TEXT NOT NULL,
                        status TEXT NOT NULL,
                        policy_a_json TEXT NOT NULL,
                        policy_b_json TEXT,
                        preflight_json TEXT,
                        input_manifest_json TEXT NOT NULL DEFAULT '[]',
                        quarantined_injections_json TEXT NOT NULL DEFAULT '[]',
                        xray_pages_json TEXT NOT NULL DEFAULT '[]',
                        branch_a_json TEXT,
                        branch_b_json TEXT,
                        diff_json TEXT,
                        exfil_proof_json TEXT,
                        artifacts_json TEXT,
                        llm_summary_json TEXT,
                        pinecone_hits_json TEXT NOT NULL DEFAULT '[]',
                        github_checks_json TEXT NOT NULL DEFAULT '[]',
                        deepgram_transcripts_json TEXT NOT NULL DEFAULT '[]',
                        events_json TEXT NOT NULL DEFAULT '[]',
                        error_json TEXT,
                        duration_ms INTEGER NOT NULL DEFAULT 0,
                        estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
                        box_commit_json TEXT
                    );

                    CREATE TABLE IF NOT EXISTS pii_vault (
                        run_id TEXT NOT NULL,
                        branch TEXT NOT NULL DEFAULT 'a',
                        token TEXT NOT NULL,
                        pii_type TEXT NOT NULL,
                        sha256 TEXT NOT NULL,
                        plaintext_local TEXT NOT NULL,
                        file_name TEXT NOT NULL DEFAULT '',
                        locator TEXT NOT NULL DEFAULT '',
                        created_at_ms INTEGER NOT NULL,
                        PRIMARY KEY (run_id, branch, token)
                    );

                    CREATE TABLE IF NOT EXISTS policy_presets (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        branch_a_json TEXT NOT NULL,
                        branch_b_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS leases (
                        lock_key TEXT PRIMARY KEY,
                        holder_run_id TEXT NOT NULL,
                        created_at_ms INTEGER NOT NULL,
                        acquired_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS rate_limits (
                        ip_hash TEXT NOT NULL,
                        bucket TEXT NOT NULL DEFAULT 'rpm',
                        window_start INTEGER NOT NULL,
                        count INTEGER NOT NULL,
                        PRIMARY KEY (ip_hash, bucket)
                    );

                    CREATE TABLE IF NOT EXISTS checkpoints (
                        id TEXT PRIMARY KEY,
                        seq INTEGER NOT NULL,
                        created_at TEXT NOT NULL,
                        created_at_ms INTEGER NOT NULL,
                        comment TEXT NOT NULL,
                        run_id TEXT,
                        fork_name TEXT,
                        duration_ms INTEGER NOT NULL DEFAULT 0,
                        active INTEGER NOT NULL DEFAULT 0,
                        snapshot_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE INDEX IF NOT EXISTS idx_runs_created_at_ms
                        ON runs(created_at_ms DESC);
                    CREATE INDEX IF NOT EXISTS idx_checkpoints_seq
                        ON checkpoints(seq DESC);
                    """
                )
                cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(runs)").fetchall()
                }
                if "estimated_cost_usd" not in cols:
                    conn.execute(
                        "ALTER TABLE runs ADD COLUMN estimated_cost_usd REAL NOT NULL DEFAULT 0.0"
                    )
                if "xray_pages_json" not in cols:
                    conn.execute(
                        "ALTER TABLE runs ADD COLUMN xray_pages_json TEXT NOT NULL DEFAULT '[]'"
                    )
            finally:
                conn.close()

    def _seed_presets(self) -> None:
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for preset in DEFAULT_PRESETS:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO policy_presets
                            (id, name, branch_a_json, branch_b_json, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            preset["id"],
                            preset["name"],
                            json.dumps(preset["branch_a"]),
                            json.dumps(preset["branch_b"]),
                            now,
                        ),
                    )
                # Migrate any legacy preset rows referencing removed `minimal` mode
                legacy_rows = conn.execute(
                    "SELECT id, branch_b_json FROM policy_presets WHERE branch_b_json LIKE '%\"minimal\"%'"
                ).fetchall()
                for row in legacy_rows:
                    b_cfg = json.loads(row["branch_b_json"])
                    if b_cfg.get("redact_pii_mode") == "minimal":
                        b_cfg["redact_pii_mode"] = "off"
                        conn.execute(
                            "UPDATE policy_presets SET branch_b_json = ?, updated_at = ? WHERE id = ?",
                            (json.dumps(b_cfg), now, row["id"]),
                        )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def get_journal_mode(self) -> str:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("PRAGMA journal_mode;").fetchone()
                return str(row[0]).lower() if row else ""
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Atomic Lease Mutex (Immutable `created_at_ms` lifetime enforcement)
    # ------------------------------------------------------------------

    def acquire_lease(
        self,
        lock_key: str,
        holder_run_id: str,
        *,
        ttl_ms: int = 60_000,
        max_lifetime_ms: int = 120_000,
        now_ms: int | None = None,
    ) -> bool:
        """Atomically acquire a single-slot lease, evicting expired leases first."""
        ts = utc_now_ms() if now_ms is None else now_ms
        effective_ttl = min(ttl_ms, max_lifetime_ms)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    DELETE FROM leases
                    WHERE lock_key = ?
                      AND (expires_at <= ? OR (created_at_ms + ?) <= ?)
                    """,
                    (lock_key, ts, max_lifetime_ms, ts),
                )
                existing = conn.execute(
                    "SELECT holder_run_id FROM leases WHERE lock_key = ?",
                    (lock_key,),
                ).fetchone()
                if existing is not None:
                    conn.execute("ROLLBACK")
                    return False
                conn.execute(
                    """
                    INSERT INTO leases
                        (lock_key, holder_run_id, created_at_ms, acquired_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (lock_key, holder_run_id, ts, ts, ts + effective_ttl),
                )
                conn.execute("COMMIT")
                return True
            except sqlite3.IntegrityError:
                conn.execute("ROLLBACK")
                return False
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def renew_lease(
        self,
        lock_key: str,
        holder_run_id: str,
        *,
        extend_ms: int = 30_000,
        max_lifetime_ms: int = 120_000,
        now_ms: int | None = None,
    ) -> bool:
        """Renew lease expiration WITHOUT mutating immutable `created_at_ms`."""
        ts = utc_now_ms() if now_ms is None else now_ms
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    """
                    SELECT holder_run_id, created_at_ms, expires_at
                    FROM leases
                    WHERE lock_key = ?
                    """,
                    (lock_key,),
                ).fetchone()
                if row is None or row["holder_run_id"] != holder_run_id:
                    conn.execute("ROLLBACK")
                    return False
                hard_cap = int(row["created_at_ms"]) + max_lifetime_ms
                if ts >= hard_cap or ts >= int(row["expires_at"]):
                    conn.execute("DELETE FROM leases WHERE lock_key = ?", (lock_key,))
                    conn.execute("COMMIT")
                    return False
                new_expires = min(ts + extend_ms, hard_cap)
                conn.execute(
                    """
                    UPDATE leases
                    SET expires_at = ?
                    WHERE lock_key = ? AND holder_run_id = ?
                    """,
                    (new_expires, lock_key, holder_run_id),
                )
                conn.execute("COMMIT")
                return True
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def release_lease(self, lock_key: str, holder_run_id: str) -> bool:
        """Release lease only if held by `holder_run_id`."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "DELETE FROM leases WHERE lock_key = ? AND holder_run_id = ?",
                    (lock_key, holder_run_id),
                )
                conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def get_active_lease(
        self,
        lock_key: str,
        *,
        max_lifetime_ms: int = 120_000,
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        ts = utc_now_ms() if now_ms is None else now_ms
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT lock_key, holder_run_id, created_at_ms, acquired_at, expires_at
                    FROM leases
                    WHERE lock_key = ?
                      AND expires_at > ?
                      AND (created_at_ms + ?) > ?
                    """,
                    (lock_key, ts, max_lifetime_ms, ts),
                ).fetchone()
                return dict(row) if row is not None else None
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Atomic Rate Limiting (Per-IP RPM & Hourly Run Cap)
    # ------------------------------------------------------------------

    @staticmethod
    def hash_ip(ip: str) -> str:
        return hashlib.sha256(f"forkline-ip:{ip}".encode("utf-8")).hexdigest()[:32]

    def check_and_increment_rate_limit(
        self,
        client_ip: str,
        *,
        bucket: str,
        limit: int,
        window_seconds: int,
        now_sec: int | None = None,
    ) -> tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_sec)."""
        ts = int(time.time()) if now_sec is None else now_sec
        ip_hash = self.hash_ip(client_ip)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    """
                    SELECT window_start, count
                    FROM rate_limits
                    WHERE ip_hash = ? AND bucket = ?
                    """,
                    (ip_hash, bucket),
                ).fetchone()
                if row is None or (ts - int(row["window_start"])) >= window_seconds:
                    conn.execute(
                        """
                        INSERT INTO rate_limits (ip_hash, bucket, window_start, count)
                        VALUES (?, ?, ?, 1)
                        ON CONFLICT(ip_hash, bucket) DO UPDATE SET
                            window_start = excluded.window_start,
                            count = 1
                        """,
                        (ip_hash, bucket, ts),
                    )
                    conn.execute("COMMIT")
                    return True, max(0, limit - 1), 0

                window_start = int(row["window_start"])
                current = int(row["count"])
                if current >= limit:
                    retry_after = max(1, window_seconds - (ts - window_start))
                    conn.execute("ROLLBACK")
                    return False, 0, retry_after

                new_count = current + 1
                conn.execute(
                    """
                    UPDATE rate_limits
                    SET count = ?
                    WHERE ip_hash = ? AND bucket = ?
                    """,
                    (new_count, ip_hash, bucket),
                )
                conn.execute("COMMIT")
                return True, max(0, limit - new_count), 0
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Presets
    # ------------------------------------------------------------------

    def list_presets(self) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT id, name, branch_a_json, branch_b_json, updated_at FROM policy_presets ORDER BY id"
                ).fetchall()
                return [
                    {
                        "id": r["id"],
                        "name": r["name"],
                        "branch_a": json.loads(r["branch_a_json"]),
                        "branch_b": json.loads(r["branch_b_json"]),
                    }
                    for r in rows
                ]
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Checkpoints
    # ------------------------------------------------------------------

    def next_checkpoint_seq(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT COALESCE(MAX(seq), 11) FROM checkpoints").fetchone()
                return int(row[0]) + 1 if row else 12
            finally:
                conn.close()

    def create_checkpoint(
        self,
        *,
        comment: str,
        run_id: str | None = None,
        fork_name: str | None = None,
        duration_ms: int = 0,
        snapshot: dict[str, Any] | None = None,
        checkpoint_id: str | None = None,
        seq: int | None = None,
        set_active: bool = True,
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        now_ms = utc_now_ms()
        safe_snapshot = strip_pii_plaintext(snapshot or {})
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                if seq is None:
                    row = conn.execute(
                        "SELECT COALESCE(MAX(seq), 11) FROM checkpoints"
                    ).fetchone()
                    seq = int(row[0]) + 1
                cp_id = checkpoint_id or f"v{seq}"
                if set_active:
                    conn.execute("UPDATE checkpoints SET active = 0 WHERE active = 1")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO checkpoints
                        (id, seq, created_at, created_at_ms, comment, run_id, fork_name, duration_ms, active, snapshot_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cp_id,
                        seq,
                        now_iso,
                        now_ms,
                        comment,
                        run_id,
                        fork_name,
                        int(duration_ms),
                        1 if set_active else 0,
                        json.dumps(safe_snapshot),
                    ),
                )
                conn.execute("COMMIT")
                return {
                    "id": cp_id,
                    "created_at": now_iso,
                    "comment": comment,
                    "run_id": run_id,
                    "fork_name": fork_name,
                    "duration_ms": int(duration_ms),
                    "active": set_active,
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def list_checkpoints(self) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT id, created_at, comment, run_id, fork_name, duration_ms, active
                    FROM checkpoints
                    ORDER BY seq DESC
                    """
                ).fetchall()
                return [
                    {
                        "id": r["id"],
                        "created_at": r["created_at"],
                        "comment": r["comment"],
                        "run_id": r["run_id"],
                        "fork_name": r["fork_name"],
                        "duration_ms": int(r["duration_ms"]),
                        "active": bool(r["active"]),
                    }
                    for r in rows
                ]
            finally:
                conn.close()

    def get_checkpoint(self, checkpoint_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT id, seq, created_at, comment, run_id, fork_name, duration_ms, active, snapshot_json
                    FROM checkpoints
                    WHERE id = ?
                    """,
                    (checkpoint_id,),
                ).fetchone()
                if row is None:
                    return None
                return {
                    "id": row["id"],
                    "seq": int(row["seq"]),
                    "created_at": row["created_at"],
                    "comment": row["comment"],
                    "run_id": row["run_id"],
                    "fork_name": row["fork_name"],
                    "duration_ms": int(row["duration_ms"]),
                    "active": bool(row["active"]),
                    "snapshot": json.loads(row["snapshot_json"] or "{}"),
                }
            finally:
                conn.close()

    def get_active_checkpoint(self) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT id, seq, created_at, comment, run_id, fork_name, duration_ms, active, snapshot_json
                    FROM checkpoints
                    WHERE active = 1
                    ORDER BY seq DESC
                    LIMIT 1
                    """
                ).fetchone()
                if row is None:
                    row = conn.execute(
                        """
                        SELECT id, seq, created_at, comment, run_id, fork_name, duration_ms, active, snapshot_json
                        FROM checkpoints
                        ORDER BY seq DESC
                        LIMIT 1
                        """
                    ).fetchone()
                if row is None:
                    return None
                return {
                    "id": row["id"],
                    "seq": int(row["seq"]),
                    "created_at": row["created_at"],
                    "comment": row["comment"],
                    "run_id": row["run_id"],
                    "fork_name": row["fork_name"],
                    "duration_ms": int(row["duration_ms"]),
                    "active": bool(row["active"]),
                    "snapshot": json.loads(row["snapshot_json"] or "{}"),
                }
            finally:
                conn.close()

    def set_active_checkpoint(self, checkpoint_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT id FROM checkpoints WHERE id = ?", (checkpoint_id,)
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return None
                conn.execute("UPDATE checkpoints SET active = 0 WHERE active = 1")
                conn.execute(
                    "UPDATE checkpoints SET active = 1 WHERE id = ?", (checkpoint_id,)
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return self.get_checkpoint(checkpoint_id)

    # ------------------------------------------------------------------
    # PII Vault (Strictly Local — NEVER Returned to HTTP/SSE/LLM)
    # ------------------------------------------------------------------

    def store_pii_vault_entries(
        self,
        run_id: str,
        branch: str,
        entries: list[dict[str, Any]],
    ) -> int:
        if not entries:
            return 0
        now_ms = utc_now_ms()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                count = 0
                for entry in entries:
                    token = str(entry.get("token") or "")
                    plaintext = str(entry.get("plaintext_local") or "")
                    if not token or not plaintext:
                        continue
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO pii_vault
                            (run_id, branch, token, pii_type, sha256, plaintext_local, file_name, locator, created_at_ms)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run_id,
                            branch,
                            token,
                            str(entry.get("pii_type") or "unknown"),
                            str(entry.get("sha256") or ""),
                            plaintext,
                            str(entry.get("file_name") or ""),
                            str(entry.get("locator") or ""),
                            now_ms,
                        ),
                    )
                    count += 1
                conn.execute("COMMIT")
                return count
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def list_pii_metadata(self, run_id: str, branch: str | None = None) -> list[dict[str, Any]]:
        """Public-safe PII token metadata ONLY (explicitly excludes `plaintext_local`)."""
        with self._lock:
            conn = self._connect()
            try:
                if branch is not None:
                    rows = conn.execute(
                        """
                        SELECT branch, token, pii_type, sha256, file_name, locator
                        FROM pii_vault
                        WHERE run_id = ? AND branch = ?
                        ORDER BY token
                        """,
                        (run_id, branch),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT branch, token, pii_type, sha256, file_name, locator
                        FROM pii_vault
                        WHERE run_id = ?
                        ORDER BY branch, token
                        """,
                        (run_id,),
                    ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def count_pii_vault_rows(self, run_id: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT COUNT(*) FROM pii_vault WHERE run_id = ?", (run_id,)
                ).fetchone()
                return int(row[0]) if row else 0
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Runs CRUD (Always Sanitized — Zero `plaintext_local`)
    # ------------------------------------------------------------------

    def create_run(
        self,
        *,
        run_id: str,
        mode: str,
        box_folder_id: str,
        file_ids: list[str],
        instruction: str,
        orchestrator_tier: str,
        runtime_mode: str,
        policy_a: dict[str, Any],
        policy_b: dict[str, Any] | None,
        status: str = "queued",
    ) -> dict[str, Any]:
        now_iso = utc_now_iso()
        now_ms = utc_now_ms()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO runs (
                        id, created_at, created_at_ms, mode, box_folder_id,
                        file_ids_json, instruction, orchestrator_tier, runtime_mode,
                        status, policy_a_json, policy_b_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        now_iso,
                        now_ms,
                        mode,
                        box_folder_id,
                        json.dumps(file_ids),
                        instruction,
                        orchestrator_tier,
                        runtime_mode,
                        status,
                        json.dumps(strip_pii_plaintext(policy_a)),
                        json.dumps(strip_pii_plaintext(policy_b))
                        if policy_b is not None
                        else None,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return self.get_run(run_id) or {}

    def update_run(self, run_id: str, **fields: Any) -> dict[str, Any] | None:
        """Update run columns; automatically strips `plaintext_local` from all JSON blobs."""
        column_map = {
            "checkpoint_before": ("checkpoint_before", False),
            "checkpoint_after": ("checkpoint_after", False),
            "fork_name": ("fork_name", False),
            "status": ("status", False),
            "duration_ms": ("duration_ms", False),
            "estimated_cost_usd": ("estimated_cost_usd", False),
            "preflight": ("preflight_json", True),
            "input_manifest": ("input_manifest_json", True),
            "quarantined_injections": ("quarantined_injections_json", True),
            "xray_pages": ("xray_pages_json", True),
            "branch_a": ("branch_a_json", True),
            "branch_b": ("branch_b_json", True),
            "diff": ("diff_json", True),
            "exfil_probe": ("exfil_proof_json", True),
            "exfil_proof": ("exfil_proof_json", True),
            "artifacts": ("artifacts_json", True),
            "llm_summary": ("llm_summary_json", True),
            "pinecone_hits": ("pinecone_hits_json", True),
            "github_checks": ("github_checks_json", True),
            "deepgram_transcripts": ("deepgram_transcripts_json", True),
            "events": ("events_json", True),
            "error": ("error_json", True),
            "box_commit": ("box_commit_json", True),
        }
        assignments: list[str] = []
        params: list[Any] = []
        for key, value in fields.items():
            if key not in column_map:
                raise KeyError(f"Unsupported run field: {key}")
            col, is_json = column_map[key]
            assignments.append(f"{col} = ?")
            if is_json:
                if value is None:
                    params.append(None)
                elif key == "xray_pages":
                    params.append(json.dumps(sanitize_xray_pages(value)))
                else:
                    params.append(json.dumps(strip_pii_plaintext(value)))
            else:
                params.append(value)
        if not assignments:
            return self.get_run(run_id)
        params.append(run_id)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    f"UPDATE runs SET {', '.join(assignments)} WHERE id = ?",
                    params,
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return self.get_run(run_id)

    def append_run_event(self, run_id: str, event: dict[str, Any]) -> None:
        safe_event = strip_pii_plaintext(event)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT events_json FROM runs WHERE id = ?", (run_id,)
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return
                events = json.loads(row["events_json"] or "[]")
                events.append(safe_event)
                conn.execute(
                    "UPDATE runs SET events_json = ? WHERE id = ?",
                    (json.dumps(events), run_id),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def _hydrate_run_row(
        self,
        row: sqlite3.Row,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        run_id = row["id"]
        if conn is not None:
            pii_rows = conn.execute(
                """
                SELECT branch, token, pii_type, sha256, file_name, locator
                FROM pii_vault
                WHERE run_id = ?
                ORDER BY branch, token
                """,
                (run_id,),
            ).fetchall()
            pii_tokens = [dict(r) for r in pii_rows]
        else:
            pii_tokens = self.list_pii_metadata(run_id)
        exfil_data = (
            json.loads(row["exfil_proof_json"]) if row["exfil_proof_json"] else None
        )
        artifacts_data = (
            json.loads(row["artifacts_json"]) if row["artifacts_json"] else None
        )
        branch_b_data = (
            json.loads(row["branch_b_json"]) if row["branch_b_json"] else None
        )
        raw_xray = (
            json.loads(row["xray_pages_json"] or "[]")
            if "xray_pages_json" in row.keys()
            else []
        )
        xray_pages = sanitize_xray_pages(raw_xray)
        artifact_counts = compute_commit_artifact_counts(
            artifacts_data,
            has_branch_b=branch_b_data is not None,
            status=str(row["status"] or "ready_to_commit"),
        )
        record: dict[str, Any] = {
            "id": run_id,
            "run_id": run_id,
            "created_at": row["created_at"],
            "mode": row["mode"],
            "box_folder_id": row["box_folder_id"],
            "file_ids": json.loads(row["file_ids_json"] or "[]"),
            "instruction": row["instruction"],
            "checkpoint_before": row["checkpoint_before"],
            "checkpoint_after": row["checkpoint_after"],
            "fork_name": row["fork_name"],
            "orchestrator_tier": row["orchestrator_tier"],
            "runtime_mode": row["runtime_mode"],
            "status": row["status"],
            "policy_a": json.loads(row["policy_a_json"]),
            "policy_b": json.loads(row["policy_b_json"])
            if row["policy_b_json"]
            else None,
            "preflight": json.loads(row["preflight_json"])
            if row["preflight_json"]
            else None,
            "input_manifest": json.loads(row["input_manifest_json"] or "[]"),
            "quarantined_injections": json.loads(
                row["quarantined_injections_json"] or "[]"
            ),
            "xray_pages": xray_pages,
            "branch_a": json.loads(row["branch_a_json"])
            if row["branch_a_json"]
            else None,
            "branch_b": branch_b_data,
            "diff": json.loads(row["diff_json"]) if row["diff_json"] else None,
            "exfil_probe": exfil_data,
            "exfil_proof": exfil_data,
            "artifacts": artifacts_data,
            "commit_artifact_count": artifact_counts["a"],
            "commit_artifact_counts": artifact_counts,
            "llm_summary": json.loads(row["llm_summary_json"])
            if row["llm_summary_json"]
            else None,
            "pinecone_hits": json.loads(row["pinecone_hits_json"] or "[]"),
            "github_checks": json.loads(row["github_checks_json"] or "[]"),
            "deepgram_transcripts": json.loads(
                row["deepgram_transcripts_json"] or "[]"
            ),
            "pii_tokens": pii_tokens,
            "events": json.loads(row["events_json"] or "[]"),
            "error": json.loads(row["error_json"]) if row["error_json"] else None,
            "duration_ms": int(row["duration_ms"] or 0),
            "estimated_cost_usd": round(float(row["estimated_cost_usd"] or 0.0), 6),
            "box_commit": json.loads(row["box_commit_json"])
            if row["box_commit_json"]
            else None,
        }
        return strip_pii_plaintext(record)

    def get_bootstrap_snapshot(self) -> dict[str, Any]:
        """Read checkpoints, active checkpoint, presets, latest run, and spend on one SQLite connection."""
        with self._lock:
            conn = self._connect()
            try:
                cp_rows = conn.execute(
                    """
                    SELECT id, created_at, comment, run_id, fork_name, duration_ms, active
                    FROM checkpoints
                    ORDER BY seq DESC
                    """
                ).fetchall()
                checkpoints = [
                    {
                        "id": r["id"],
                        "created_at": r["created_at"],
                        "comment": r["comment"],
                        "run_id": r["run_id"],
                        "fork_name": r["fork_name"],
                        "duration_ms": int(r["duration_ms"]),
                        "active": bool(r["active"]),
                    }
                    for r in cp_rows
                ]
                active_cp = next(
                    (c for c in checkpoints if c["active"]),
                    checkpoints[0] if checkpoints else None,
                )
                preset_rows = conn.execute(
                    "SELECT id, name, branch_a_json, branch_b_json FROM policy_presets ORDER BY id"
                ).fetchall()
                presets = [
                    {
                        "id": r["id"],
                        "name": r["name"],
                        "branch_a": json.loads(r["branch_a_json"]),
                        "branch_b": json.loads(r["branch_b_json"]),
                    }
                    for r in preset_rows
                ]
                latest_row = conn.execute(
                    "SELECT * FROM runs ORDER BY created_at_ms DESC LIMIT 1"
                ).fetchone()
                latest_run = (
                    self._hydrate_run_row(latest_row, conn=conn)
                    if latest_row is not None
                    else None
                )
                spend_row = conn.execute(
                    "SELECT COALESCE(SUM(estimated_cost_usd), 0.0) FROM runs"
                ).fetchone()
                spend_usd = round(float(spend_row[0] if spend_row else 0.0), 6)
                return {
                    "checkpoints": checkpoints,
                    "active_checkpoint": active_cp,
                    "presets": presets,
                    "latest_run": latest_run,
                    "spend_usd": spend_usd,
                }
            finally:
                conn.close()

    def sum_estimated_spend_usd(self) -> float:
        """Return cumulative metered USD spend across all persisted runs."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT COALESCE(SUM(estimated_cost_usd), 0.0) FROM runs"
                ).fetchone()
                return round(float(row[0] if row else 0.0), 6)
            finally:
                conn.close()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM runs WHERE id = ?", (run_id,)
                ).fetchone()
                return (
                    self._hydrate_run_row(row, conn=conn)
                    if row is not None
                    else None
                )
            finally:
                conn.close()

    def get_latest_run(self) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM runs ORDER BY created_at_ms DESC LIMIT 1"
                ).fetchone()
                return (
                    self._hydrate_run_row(row, conn=conn)
                    if row is not None
                    else None
                )
            finally:
                conn.close()

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM runs ORDER BY created_at_ms DESC LIMIT ?", (limit,)
                ).fetchall()
                return [self._hydrate_run_row(r, conn=conn) for r in rows]
            finally:
                conn.close()
