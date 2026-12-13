"""Configuration and Raspberry Pi 4B (4 GB RAM, Cortex-A72) resource defaults."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_ROOT.parent
_BUNDLED = Path(__file__).resolve().parent / "_bundled_upstream"
UPSTREAM_DIR = _BUNDLED if _BUNDLED.is_dir() else BACKEND_ROOT / "upstream_baseline"
UPSTREAM_META_PATH = UPSTREAM_DIR / "UPSTREAM_META.json"
OPENAPI_PATH = BACKEND_ROOT / "docs" / "openapi.json"
METRICS_PATH = PROJECT_ROOT / "docs" / "test_metrics.json"

DEFAULT_TOTAL_RAM_MB = 4096
DEFAULT_OS_RESERVE_MB = 1024
DEFAULT_MAX_AI_RAM_MB = 3072
DEFAULT_THERMAL_WARN_C = 75.0
DEFAULT_THERMAL_CRITICAL_C = 80.0
DEFAULT_RING_CAPACITY = 256
DEFAULT_MAX_RECORD_BYTES = 32768
DEFAULT_MAX_EXTRA_DEPTH = 16
DEFAULT_MAX_EXTRA_KEYS = 512
DEFAULT_WAL_BATCH_SIZE = 32
DEFAULT_SQLITE_BUSY_TIMEOUT_MS = 5000
DEFAULT_MAX_REQUEST_BYTES = 262144
DEFAULT_REPLAY_TTL_SECONDS = 300
DEFAULT_CORS_ORIGINS: tuple[str, ...] = ("http://127.0.0.1:5173", "http://localhost:5173")


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


def _env_float(name: str, default: float, *, minimum: float = 0.0) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a float") from exc
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


def _env_origins(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    parts = tuple(item.strip() for item in raw.split(",") if item.strip())
    return parts or default


@dataclass(frozen=True)
class PiLogSettings:
    """Immutable runtime settings for the Raspberry Pi 4B telemetry sink."""

    total_ram_mb: int = DEFAULT_TOTAL_RAM_MB
    os_reserve_mb: int = DEFAULT_OS_RESERVE_MB
    max_ai_ram_mb: int = DEFAULT_MAX_AI_RAM_MB
    thermal_warn_c: float = DEFAULT_THERMAL_WARN_C
    thermal_critical_c: float = DEFAULT_THERMAL_CRITICAL_C
    ring_capacity: int = DEFAULT_RING_CAPACITY
    max_record_bytes: int = DEFAULT_MAX_RECORD_BYTES
    max_extra_depth: int = DEFAULT_MAX_EXTRA_DEPTH
    max_extra_keys: int = DEFAULT_MAX_EXTRA_KEYS
    wal_batch_size: int = DEFAULT_WAL_BATCH_SIZE
    sqlite_busy_timeout_ms: int = DEFAULT_SQLITE_BUSY_TIMEOUT_MS
    max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES
    replay_ttl_seconds: int = DEFAULT_REPLAY_TTL_SECONDS
    cors_origins: tuple[str, ...] = DEFAULT_CORS_ORIGINS
    sealed_dir: str = ""

    def __post_init__(self) -> None:
        if not all(math.isfinite(x) for x in (self.thermal_warn_c, self.thermal_critical_c)):
            raise ValueError("Thermal thresholds must be finite")
        if self.ring_capacity <= 0 or self.max_request_bytes <= 0 or self.max_record_bytes <= 0:
            raise ValueError("Telemetry capacities must be positive")
        if self.os_reserve_mb >= self.total_ram_mb:
            raise ValueError("os_reserve_mb must be strictly less than total_ram_mb")
        if self.max_ai_ram_mb > (self.total_ram_mb - self.os_reserve_mb):
            raise ValueError("max_ai_ram_mb cannot exceed total_ram_mb - os_reserve_mb")
        if self.thermal_warn_c >= self.thermal_critical_c:
            raise ValueError("thermal_warn_c must be less than thermal_critical_c")

    @classmethod
    def from_env(cls) -> PiLogSettings:
        """Load validated Pi 4B settings from environment variables."""
        return cls(
            total_ram_mb=_env_int("PI_LOG_TOTAL_RAM_MB", DEFAULT_TOTAL_RAM_MB, minimum=512),
            os_reserve_mb=_env_int("PI_LOG_OS_RESERVE_MB", DEFAULT_OS_RESERVE_MB, minimum=128),
            max_ai_ram_mb=_env_int("PI_LOG_MAX_AI_RAM_MB", DEFAULT_MAX_AI_RAM_MB, minimum=256),
            thermal_warn_c=_env_float("PI_LOG_THERMAL_WARN_C", DEFAULT_THERMAL_WARN_C, minimum=40.0),
            thermal_critical_c=_env_float("PI_LOG_THERMAL_CRITICAL_C", DEFAULT_THERMAL_CRITICAL_C, minimum=50.0),
            ring_capacity=_env_int("PI_LOG_RING_CAPACITY", DEFAULT_RING_CAPACITY, minimum=8),
            max_record_bytes=_env_int("PI_LOG_MAX_RECORD_BYTES", DEFAULT_MAX_RECORD_BYTES, minimum=256),
            max_extra_depth=_env_int("PI_LOG_MAX_EXTRA_DEPTH", DEFAULT_MAX_EXTRA_DEPTH, minimum=2),
            max_extra_keys=_env_int("PI_LOG_MAX_EXTRA_KEYS", DEFAULT_MAX_EXTRA_KEYS, minimum=4),
            wal_batch_size=_env_int("PI_LOG_WAL_BATCH_SIZE", DEFAULT_WAL_BATCH_SIZE, minimum=1),
            sqlite_busy_timeout_ms=_env_int(
                "PI_LOG_SQLITE_BUSY_TIMEOUT_MS", DEFAULT_SQLITE_BUSY_TIMEOUT_MS, minimum=100
            ),
            max_request_bytes=_env_int("PI_LOG_MAX_REQUEST_BYTES", DEFAULT_MAX_REQUEST_BYTES, minimum=1024),
            replay_ttl_seconds=_env_int("PI_LOG_REPLAY_TTL_SECONDS", DEFAULT_REPLAY_TTL_SECONDS, minimum=1),
            cors_origins=_env_origins("PI_LOG_CORS_ORIGINS", DEFAULT_CORS_ORIGINS),
            sealed_dir=os.getenv("PI_LOG_SEALED_DIR", "").strip(),
        )

    def to_public_dict(self) -> dict[str, object]:
        """Serialize non-sensitive defaults for /api/v1/meta."""
        return {
            "total_ram_mb": self.total_ram_mb,
            "os_reserve_mb": self.os_reserve_mb,
            "max_ai_ram_mb": self.max_ai_ram_mb,
            "thermal_warn_c": self.thermal_warn_c,
            "thermal_critical_c": self.thermal_critical_c,
            "ring_capacity": self.ring_capacity,
            "max_record_bytes": self.max_record_bytes,
            "max_extra_depth": self.max_extra_depth,
            "max_extra_keys": self.max_extra_keys,
            "wal_batch_size": self.wal_batch_size,
            "sqlite_busy_timeout_ms": self.sqlite_busy_timeout_ms,
            "max_request_bytes": self.max_request_bytes,
            "replay_ttl_seconds": self.replay_ttl_seconds,
            "cors_origins": list(self.cors_origins),
        }
