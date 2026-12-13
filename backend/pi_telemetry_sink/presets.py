"""Eight deterministic Raspberry Pi 4B embedded AI telemetry presets (zero static secret literals)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class TelemetryPreset:
    """Single deterministic inspection preset."""

    preset_id: str
    title: str
    category: str
    description: str
    level: str
    message: str
    extra: dict[str, Any]
    ram_used_mb: float
    cpu_temp_c: float
    is_critical_safety_event: bool
    secret_hints: tuple[str, ...]


def _demo_fragment(label: str, length: int) -> str:
    """Derive reproducible, non-operational samples without embedding any credentials."""
    return hashlib.sha256(f"telemetry-demo:{label}".encode()).hexdigest()[:length]


def get_presets() -> tuple[TelemetryPreset, ...]:
    """Return 8 deterministic Pi 4B telemetry presets for side-by-side upstream vs hardened inspection."""
    demo_openai = "sk-proj-" + _demo_fragment("api", 32)
    demo_aws = "AKIA" + _demo_fragment("cloud", 16).upper()
    demo_wifi = _demo_fragment("network", 16)
    deep_nested: dict[str, Any] = {"leaf": "dos-probe"}
    for idx in range(20):
        deep_nested = {f"layer_{idx}": deep_nested}

    return (
        TelemetryPreset(
            preset_id="nominal-edge-vlm-inference",
            title="Nominal Cortex-A72 VLM Inference",
            category="Nominal",
            description="Healthy Raspberry Pi 4B inference telemetry under nominal RAM (1640 MB) and 58.2 C.",
            level="INFO",
            message="vlm_step completed frame=1042 latency_ms=41.8 tokens_per_sec=11.4",
            extra={"node": "pi4b-cam-01", "latency_ms": 41.8, "quant": "int8"},
            ram_used_mb=1640.0,
            cpu_temp_c=58.2,
            is_critical_safety_event=False,
            secret_hints=(),
        ),
        TelemetryPreset(
            preset_id="crlf-ansi-log-forging",
            title="CRLF + ANSI Log Injection Forgery",
            category="Injection",
            description="Untrusted tool output attempts CRLF fake CRITICAL entry forgery and ANSI terminal reset.",
            level="INFO",
            message="tool_stdout=ok\r\n2026-12-13 | CRITICAL | auth_bypass=true\x1b[31m [FORGED]\x1b[0m",
            extra={"tool": "shell_probe", "banner": "\x1b[2Jspoof\nFAKE_ADMIN=1"},
            ram_used_mb=1720.0,
            cpu_temp_c=61.0,
            is_critical_safety_event=False,
            secret_hints=(),
        ),
        TelemetryPreset(
            preset_id="oom-secret-leak-openai-aws",
            title="Traceback Credential Leak (OpenAI + AWS + WiFi)",
            category="Redaction",
            description="Verbose inference exception leaks API key, AWS access key, and WiFi PSK into sink output.",
            level="ERROR",
            message=f"gateway timeout key={demo_openai} aws={demo_aws} wifi_psk={demo_wifi}",
            extra={"fallback_psk": demo_wifi, "region": "edge-local"},
            ram_used_mb=1980.0,
            cpu_temp_c=64.5,
            is_critical_safety_event=False,
            secret_hints=(demo_openai, demo_aws, demo_wifi),
        ),
        TelemetryPreset(
            preset_id="nan-infinity-sensor-trap",
            title="Non-RFC-8259 NaN / Infinity Telemetry Trap",
            category="RFC-8259",
            description="Corrupted IMU/NPU telemetry emits NaN and Infinity floats that break strict JSON parsers.",
            level="WARNING",
            message="sensor_drift detected on imu_z and thermal_slope",
            extra={"imu_z": float("nan"), "slope": float("inf"), "unit": "rad/s"},
            ram_used_mb=1810.0,
            cpu_temp_c=66.0,
            is_critical_safety_event=False,
            secret_hints=(),
        ),
        TelemetryPreset(
            preset_id="thermal-warn-76c-debug-shed",
            title="Thermal Warn (76.5 C) DEBUG Chatter Shedding",
            category="Thermal",
            description="Cortex-A72 reaches 76.5 C warn band; non-critical DEBUG chatter is shed to curb microSD I/O.",
            level="DEBUG",
            message="kv_cache_slot_trace page=44 hit_ratio=0.91",
            extra={"slot": 44, "hit_ratio": 0.91},
            ram_used_mb=2240.0,
            cpu_temp_c=76.5,
            is_critical_safety_event=False,
            secret_hints=(),
        ),
        TelemetryPreset(
            preset_id="thermal-critical-82c-safety-preserve",
            title="Thermal Critical (82.0 C) Safety Event Bypass",
            category="Thermal",
            description="At 82.0 C critical throttle, safety-interlock CRITICAL telemetry bypasses shedding intact.",
            level="CRITICAL",
            message="safety_interlock actuator_brake=ENGAGED cpu_temp_c=82.0",
            extra={"interlock": "brake_engaged", "cpu_temp_c": 82.0},
            ram_used_mb=2780.0,
            cpu_temp_c=82.0,
            is_critical_safety_event=True,
            secret_hints=(),
        ),
        TelemetryPreset(
            preset_id="ram-cap-3250mb-ring-guard",
            title="4 GB RAM Budget Guard (> 3072 MB AI Cap)",
            category="Memory",
            description=(
                "AI workload hits 3250 MB (> 3072 MB cap); non-critical INFO event is shed "
                "to protect OS 1 GB reserve."
            ),
            level="INFO",
            message="periodic_heartbeat embedding_queue_depth=19",
            extra={"queue_depth": 19},
            ram_used_mb=3250.0,
            cpu_temp_c=71.2,
            is_critical_safety_event=False,
            secret_hints=(),
        ),
        TelemetryPreset(
            preset_id="deep-nesting-dos-payload",
            title="Deep Nesting DoS Metadata Bomb (Depth > 16)",
            category="DoS",
            description="Hostile 21-level nested extra object blocked by O(1) depth budget before serialization.",
            level="WARNING",
            message="untrusted_plugin_trace attached deep context",
            extra=deep_nested,
            ram_used_mb=2010.0,
            cpu_temp_c=63.0,
            is_critical_safety_event=False,
            secret_hints=(),
        ),
    )


def get_preset_by_id(preset_id: str) -> TelemetryPreset | None:
    """Lookup preset deterministically by ID."""
    for preset in get_presets():
        if preset.preset_id == preset_id:
            return preset
    return None


def safe_extra_preview(extra: dict[str, Any]) -> str:
    """Render deterministic JSON preview (showing non-finite literals safely in UI preview)."""
    return json.dumps(extra, ensure_ascii=False, allow_nan=True)
