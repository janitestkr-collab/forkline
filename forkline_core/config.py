"""Strict zero-secret configuration for Forkline Core.

Provider API keys, OAuth tokens, and Fly/Sprites tokens NEVER reside in
`forkline-core` environment variables or configuration objects. All external
connectors are reached exclusively through the Sprites 2 gateway at
`http://sprite.internal/v1/gateway/<provider>/<connection_id>/`.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast

OrchestratorMode = Literal[
    "local_parity",
    "custom_api",
    "fly_broker",
    "static_restore",
]

VALID_ORCHESTRATOR_MODES: frozenset[str] = frozenset(
    {"local_parity", "custom_api", "fly_broker", "static_restore"}
)

SPRITES_API_VERSION = "2026-12-01"
LOCAL_PARITY_BADGE = "Local Sandbox Parity · Sprites 2 Ready"
LIVE_SPRITES2_BADGE = "Sprites 2 Live · Zero-Secret Gateway"

ALLOWED_UPLOAD_EXTENSIONS: tuple[str, ...] = (
    ".pdf",
    ".csv",
    ".md",
    ".txt",
    ".m4a",
    ".wav",
)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, val)


def _env_float(name: str, default: float, *, minimum: float = 0.0) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        val = float(raw.strip())
    except ValueError:
        return default
    return max(minimum, val)


@dataclass(frozen=True)
class Settings:
    """Non-secret operational configuration for Forkline Core."""

    orchestrator_mode: OrchestratorMode = "local_parity"
    box_mode: str = "auto"
    data_dir: Path = field(default_factory=lambda: Path.cwd() / "data")
    static_dir: Path = field(
        default_factory=lambda: Path(__file__).resolve().parent / "static"
    )
    python_bin: str = field(default_factory=lambda: sys.executable)

    # Sprites 2 identity & topology metadata (non-secret)
    sprite_name: str = "forkline-core"
    region: str = "local"
    max_sprites: int = 3
    spend_limit_usd: float = 0.80
    sprites_api_version: str = SPRITES_API_VERSION

    # Sprites 2 gateway & orchestrator routing (zero secrets)
    gateway_base_url: str = "http://sprite.internal/v1/gateway"
    darkroom_template: str = "darkroom-base"
    darkroom_checkpoint: str = "v1"
    static_worker_name: str = "darkroom-worker"
    custom_api_conn_id: str = "sprites-control"
    broker_conn_id: str = "forkline-broker"
    broker_base_url: str = ""

    # Connector connection IDs (slugs only; credentials live outside VM)
    box_conn_id: str = "default"
    gemini_conn_id: str = "default"
    openrouter_conn_id: str = "default"
    pinecone_conn_id: str = "default"
    pinecone_index_name: str = "forkline-memory"
    deepgram_conn_id: str = "default"
    github_conn_id: str = "default"

    # Guardrails & rate limits
    public_sandbox: bool = True
    upload_max_bytes_public: int = 5 * 1024 * 1024
    upload_max_bytes_authed: int = 50 * 1024 * 1024
    allowed_extensions: tuple[str, ...] = ALLOWED_UPLOAD_EXTENSIONS
    rate_limit_rpm: int = 60
    rate_limit_delete_guard_rpm: int = 12
    rate_limit_runs_per_hour: int = 10
    bootstrap_cache_ttl_sec: float = 15.0
    run_timeout_ms: int = 45_000
    lease_ttl_ms: int = 60_000
    lease_max_lifetime_ms: int = 120_000
    orphan_age_ms: int = 120_000
    sse_heartbeat_sec: float = 5.0
    audit_poll_max_ms: int = 3_000

    @property
    def is_local_parity(self) -> bool:
        return self.orchestrator_mode == "local_parity"

    def __post_init__(self) -> None:
        if self.box_mode not in {"auto", "local_box_parity", "live_box_gateway"}:
            raise ValueError("Unknown FORKLINE_BOX_MODE")
        if self.is_local_parity and self.box_mode == "live_box_gateway":
            raise ValueError("Local execution cannot use the live Box gateway")
        if self.dedicated and (
            self.orchestrator_mode != "custom_api"
            or self.static_worker_name != "darkroom-base"
            or self.darkroom_template != "darkroom-base"
            or self.darkroom_checkpoint != "v1"
            or self.sprite_name != "forkline-core"
            or self.gateway_base_url != "http://sprite.internal/v1/gateway"
            or not self.public_sandbox
            or not 0 < self.spend_limit_usd <= 0.65
            or not 0 < self.run_timeout_ms <= 45_000
            or not 0 < self.rate_limit_runs_per_hour <= 10
            or not 0 < self.upload_max_bytes_public <= 5 * 1024 * 1024
        ):
            raise ValueError("Dedicated mode requires custom_api, darkroom-base@v1 and bounded public limits")

    @property
    def dedicated(self) -> bool:
        return self.box_mode == "local_box_parity" and not self.is_local_parity

    @property
    def local_storage(self) -> bool:
        return self.is_local_parity or self.dedicated

    @property
    def badge_label(self) -> str:
        if self.dedicated:
            return "Sprites 2 · Custom API · Simulated Box"
        return LOCAL_PARITY_BADGE if self.is_local_parity else LIVE_SPRITES2_BADGE

    @property
    def storage_mode(self) -> Literal["local_box_parity", "live_box_gateway"]:
        return "local_box_parity" if self.local_storage else "live_box_gateway"

    @property
    def upload_max_bytes(self) -> int:
        return (
            self.upload_max_bytes_public
            if self.public_sandbox
            else self.upload_max_bytes_authed
        )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "forkline.db"

    @property
    def local_box_dir(self) -> Path:
        return self.data_dir / "local_box"

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def runs_tmp_dir(self) -> Path:
        return self.data_dir / "tmp_runs"

    @classmethod
    def from_env(cls) -> "Settings":
        mode_raw = os.environ.get("FORKLINE_ORCHESTRATOR_MODE", "local_parity").strip()
        if mode_raw not in VALID_ORCHESTRATOR_MODES:
            raise ValueError(
                f"Invalid FORKLINE_ORCHESTRATOR_MODE={mode_raw!r}. "
                f"Expected one of {sorted(VALID_ORCHESTRATOR_MODES)}."
            )
        mode: OrchestratorMode = cast(OrchestratorMode, mode_raw)
        box_mode = os.environ.get("FORKLINE_BOX_MODE", "auto").strip()
        dedicated = mode == "custom_api" and box_mode == "local_box_parity"
        default_region = "local" if mode == "local_parity" else "iad"
        data_dir_env = os.environ.get("FORKLINE_DATA_DIR")
        data_dir = (
            Path(data_dir_env).expanduser().resolve()
            if data_dir_env
            else (Path.cwd() / "data").resolve()
        )
        static_dir_env = os.environ.get("FORKLINE_STATIC_DIR")
        static_dir = (
            Path(static_dir_env).expanduser().resolve()
            if static_dir_env
            else Path(__file__).resolve().parent / "static"
        )
        return cls(
            orchestrator_mode=mode,
            box_mode=box_mode,
            data_dir=data_dir,
            static_dir=static_dir,
            python_bin=os.environ.get("FORKLINE_PYTHON_BIN", sys.executable),
            sprite_name=os.environ.get("FORKLINE_SPRITE_NAME", "forkline-core").strip()
            or "forkline-core",
            region=os.environ.get("FORKLINE_REGION", default_region).strip()
            or default_region,
            max_sprites=2 if dedicated else _env_int("FORKLINE_MAX_SPRITES", 3, minimum=1),
            spend_limit_usd=_env_float("FORKLINE_SPEND_LIMIT_USD", 0.65 if dedicated else 0.80, minimum=0.05),
            sprites_api_version=SPRITES_API_VERSION,
            gateway_base_url=os.environ.get(
                "FORKLINE_GATEWAY_BASE_URL", "http://sprite.internal/v1/gateway"
            ).rstrip("/"),
            darkroom_template=os.environ.get(
                "FORKLINE_DARKROOM_TEMPLATE", "darkroom-base"
            ).strip()
            or "darkroom-base",
            darkroom_checkpoint=os.environ.get(
                "FORKLINE_DARKROOM_CHECKPOINT", "v1"
            ).strip()
            or "v1",
            static_worker_name=os.environ.get(
                "FORKLINE_STATIC_WORKER_NAME", "darkroom-worker"
            ).strip()
            or "darkroom-worker",
            custom_api_conn_id=os.environ.get(
                "FORKLINE_CUSTOM_API_CONN_ID", "sprites-control"
            ).strip()
            or "sprites-control",
            broker_conn_id=os.environ.get(
                "FORKLINE_BROKER_CONN_ID", "forkline-broker"
            ).strip()
            or "forkline-broker",
            broker_base_url=os.environ.get("FORKLINE_BROKER_URL", "").rstrip("/"),
            box_conn_id=os.environ.get("FORKLINE_BOX_CONN_ID", "default").strip()
            or "default",
            gemini_conn_id=os.environ.get("FORKLINE_GEMINI_CONN_ID", "default").strip()
            or "default",
            openrouter_conn_id=os.environ.get(
                "FORKLINE_OPENROUTER_CONN_ID", "default"
            ).strip()
            or "default",
            pinecone_conn_id=os.environ.get(
                "FORKLINE_PINECONE_CONN_ID", "default"
            ).strip()
            or "default",
            pinecone_index_name=os.environ.get(
                "FORKLINE_PINECONE_INDEX", "forkline-memory"
            ).strip()
            or "forkline-memory",
            deepgram_conn_id=os.environ.get(
                "FORKLINE_DEEPGRAM_CONN_ID", "default"
            ).strip()
            or "default",
            github_conn_id=os.environ.get("FORKLINE_GITHUB_CONN_ID", "default").strip()
            or "default",
            public_sandbox=_env_bool("FORKLINE_PUBLIC_SANDBOX", True),
            upload_max_bytes_public=_env_int(
                "FORKLINE_UPLOAD_MAX_BYTES_PUBLIC", 5 * 1024 * 1024, minimum=1024
            ),
            upload_max_bytes_authed=_env_int(
                "FORKLINE_UPLOAD_MAX_BYTES_AUTHED", 50 * 1024 * 1024, minimum=1024
            ),
            rate_limit_rpm=_env_int("FORKLINE_RATE_LIMIT_RPM", 60, minimum=1),
            rate_limit_delete_guard_rpm=_env_int(
                "FORKLINE_RATE_LIMIT_DELETE_GUARD_RPM", 12, minimum=1
            ),
            rate_limit_runs_per_hour=_env_int(
                "FORKLINE_RATE_LIMIT_RUNS_PER_HOUR", 10, minimum=1
            ),
            bootstrap_cache_ttl_sec=_env_float(
                "FORKLINE_BOOTSTRAP_CACHE_TTL_SEC", 15.0, minimum=0.0
            ),
            run_timeout_ms=_env_int("FORKLINE_RUN_TIMEOUT_MS", 45_000, minimum=1000),
            lease_ttl_ms=_env_int("FORKLINE_LEASE_TTL_MS", 60_000, minimum=1000),
            lease_max_lifetime_ms=_env_int(
                "FORKLINE_LEASE_MAX_LIFETIME_MS", 120_000, minimum=1000
            ),
            orphan_age_ms=_env_int("FORKLINE_ORPHAN_AGE_MS", 120_000, minimum=1000),
            sse_heartbeat_sec=_env_float(
                "FORKLINE_SSE_HEARTBEAT_SEC", 5.0, minimum=0.05
            ),
            audit_poll_max_ms=_env_int(
                "FORKLINE_AUDIT_POLL_MAX_MS", 3_000, minimum=100
            ),
        )
