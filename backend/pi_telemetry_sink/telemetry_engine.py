"""Hardened Raspberry Pi 4B (4 GB RAM, Cortex-A72) telemetry, ring buffer, thermal governor, and audit formatter."""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections import deque
from dataclasses import dataclass, replace
from typing import Any

from .config import PiLogSettings
from .errors import RecordBudgetError
from .security import (
    LogSanitizationReport,
    RedactionReport,
    credential_fields,
    masked_preview,
    redact_sensitive_text,
    sanitize_log_text,
)

LEVEL_PRIORITY: dict[str, int] = {
    "TRACE": 5,
    "DEBUG": 10,
    "INFO": 20,
    "SUCCESS": 25,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}


@dataclass(frozen=True)
class TelemetryStageTrace:
    """Single stage verdict in the hardened telemetry pipeline."""

    stage: str
    status: str
    detail: str
    duration_us: float


@dataclass(frozen=True)
class BufferedTelemetryRecord:
    """Sanitized, redacted, RFC-8259 serialized record stored in the O(1) bounded ring."""

    seq_id: int
    level: str
    level_no: int
    sanitized_message: str
    serialized_json: str
    record_bytes: int
    record_sha256: str
    thermal_state: str
    redacted_classes: tuple[str, ...]
    redactions_count: int
    crlf_neutralized: int
    ansi_stripped: int
    non_finite_replaced: int


@dataclass(frozen=True)
class TelemetryProcessResult:
    """Complete result of processing one event through HardenedPiTelemetryEngine."""

    accepted: bool
    shed_reason: str | None
    thermal_state: str
    ram_pressure_state: str
    level: str
    sanitized_message: str
    serialized_json: str
    record_bytes: int
    record_sha256: str
    sanitization: LogSanitizationReport
    redaction: RedactionReport
    non_finite_floats_sanitized: int
    ring_size: int
    ring_capacity: int
    ring_bytes: int
    dropped_oldest_total: int
    stages: tuple[TelemetryStageTrace, ...]


def _measure_extra(value: Any, *, max_depth: int, max_keys: int) -> tuple[int, int]:
    """Iteratively validate extra payload depth and key budget without recursion."""
    max_seen_depth = 1
    total_keys = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_seen_depth:
            max_seen_depth = depth
        if depth > max_depth:
            raise RecordBudgetError(f"Extra metadata depth {depth} exceeds limit {max_depth}")
        if isinstance(node, dict):
            total_keys += len(node)
            if total_keys > max_keys:
                raise RecordBudgetError(f"Extra metadata key count {total_keys} exceeds limit {max_keys}")
            for child in node.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in node:
                if isinstance(child, (dict, list)):
                    stack.append((child, depth + 1))
    return max_seen_depth, total_keys


def _sanitize_extra_value(
    value: Any,
    *,
    redaction_classes: list[str],
    stats: dict[str, int],
) -> Any:
    """Recursively (via explicit stack/rebuild) sanitize strings, redact secrets, and replace non-finite floats."""
    if isinstance(value, str):
        san = sanitize_log_text(value)
        stats["crlf"] += san.crlf_neutralized
        stats["ansi"] += san.ansi_stripped
        stats["ctrl"] += san.control_chars_escaped
        red = redact_sensitive_text(san.sanitized_text)
        stats["redactions"] += red.total_redactions
        redaction_classes.extend(red.categories_hit)
        return red.redacted_text
    if isinstance(value, float):
        if not math.isfinite(value):
            stats["non_finite"] += 1
            return f"[NON_FINITE:{value}]"
        return value
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        fields = credential_fields(value)
        for k, v in value.items():
            key_san = sanitize_log_text(str(k))
            stats["crlf"] += key_san.crlf_neutralized
            stats["ansi"] += key_san.ansi_stripped
            stats["ctrl"] += key_san.control_chars_escaped
            key_red = redact_sensitive_text(key_san.sanitized_text)
            stats["redactions"] += key_red.total_redactions
            redaction_classes.extend(key_red.categories_hit)
            key = key_red.redacted_text
            if key in out:
                raise RecordBudgetError("Metadata key collision after sanitization")
            clean = _sanitize_extra_value(v, redaction_classes=redaction_classes, stats=stats)
            if k in fields:
                category = fields[k]
                stats["redactions"] += 1
                redaction_classes.append(category)
                clean = f"[REDACTED:{category}]"
            out[key] = clean
        return out
    if isinstance(value, list):
        return [_sanitize_extra_value(item, redaction_classes=redaction_classes, stats=stats) for item in value]
    return value


class HardenedPiTelemetryEngine:
    """Bounded-memory, thermally adaptive, injection-safe, 15-class redacted telemetry sink."""

    def __init__(self, settings: PiLogSettings | None = None) -> None:
        self._settings = settings or PiLogSettings()
        self._ring: deque[BufferedTelemetryRecord] = deque(maxlen=self._settings.ring_capacity)
        self._ring_bytes = 0
        self._peak_ring_bytes = 0
        self._seq_counter = 0
        self._dropped_oldest_total = 0
        self._shed_total = 0

    @property
    def settings(self) -> PiLogSettings:
        return self._settings

    @property
    def ring_size(self) -> int:
        return len(self._ring)

    @property
    def ring_bytes(self) -> int:
        return self._ring_bytes

    @property
    def peak_ring_bytes(self) -> int:
        return self._peak_ring_bytes

    @property
    def dropped_oldest_total(self) -> int:
        return self._dropped_oldest_total

    @property
    def shed_total(self) -> int:
        return self._shed_total

    def snapshot_records(self) -> list[BufferedTelemetryRecord]:
        return list(self._ring)

    def classify_thermal_state(self, cpu_temp_c: float) -> str:
        if cpu_temp_c >= self._settings.thermal_critical_c:
            return "THERMAL_CRITICAL"
        if cpu_temp_c >= self._settings.thermal_warn_c:
            return "THERMAL_WARN"
        return "NOMINAL"

    def classify_ram_state(self, ram_used_mb: float) -> str:
        if ram_used_mb > self._settings.max_ai_ram_mb:
            return "RAM_CAP_EXCEEDED"
        if ram_used_mb >= self._settings.max_ai_ram_mb * 0.90:
            return "RAM_HIGH_WATERMARK"
        return "NOMINAL"

    def process_event(
        self,
        *,
        level: str,
        message: str,
        extra: dict[str, Any] | None = None,
        ram_used_mb: float = 1650.0,
        cpu_temp_c: float = 58.0,
        is_critical_safety_event: bool = False,
        reject_non_finite_strict: bool = False,
    ) -> TelemetryProcessResult:
        """Execute admission, thermal/RAM governor, injection firewall, 15-class redaction, and ring append."""
        stages: list[TelemetryStageTrace] = []
        norm_level = level.strip().upper()
        if norm_level not in LEVEL_PRIORITY:
            raise RecordBudgetError("Unsupported log level")
        level_no = LEVEL_PRIORITY[norm_level]

        # Stage 1: Thermal & 4 GB RAM Resource Governor
        t0 = time.perf_counter()
        thermal_state = self.classify_thermal_state(cpu_temp_c)
        ram_state = self.classify_ram_state(ram_used_mb)
        shed_reason: str | None = None
        if not is_critical_safety_event:
            if thermal_state == "THERMAL_CRITICAL" and level_no < LEVEL_PRIORITY["WARNING"]:
                shed_reason = (
                    f"Thermal critical ({cpu_temp_c:.1f}C >= {self._settings.thermal_critical_c:.1f}C): "
                    f"shed {norm_level} to preserve WARNING+/safety telemetry"
                )
            elif thermal_state == "THERMAL_WARN" and level_no < LEVEL_PRIORITY["INFO"]:
                shed_reason = (
                    f"Thermal warn ({cpu_temp_c:.1f}C >= {self._settings.thermal_warn_c:.1f}C): "
                    f"shed {norm_level} chatter"
                )
            elif ram_state == "RAM_CAP_EXCEEDED" and level_no < LEVEL_PRIORITY["WARNING"]:
                shed_reason = (
                    f"AI RAM budget exceeded ({ram_used_mb:.0f} MB > {self._settings.max_ai_ram_mb} MB): "
                    f"shed non-critical {norm_level}"
                )
        t_gov = (time.perf_counter() - t0) * 1_000_000.0
        stages.append(
            TelemetryStageTrace(
                stage="thermal_and_ram_governor",
                status="SHED" if shed_reason else "PASS",
                detail=shed_reason or f"{thermal_state} / {ram_state} (level={norm_level})",
                duration_us=round(t_gov, 2),
            )
        )

        # Stage 2: Budget validation on message + extra
        t1 = time.perf_counter()
        extra_obj = dict(extra or {})
        depth_seen, keys_seen = _measure_extra(
            extra_obj,
            max_depth=self._settings.max_extra_depth,
            max_keys=self._settings.max_extra_keys,
        )
        t_budget = (time.perf_counter() - t1) * 1_000_000.0
        stages.append(
            TelemetryStageTrace(
                stage="dos_budget_guard",
                status="PASS",
                detail=(
                    f"depth={depth_seen}/{self._settings.max_extra_depth}, "
                    f"keys={keys_seen}/{self._settings.max_extra_keys}"
                ),
                duration_us=round(t_budget, 2),
            )
        )

        # Stage 3: Log-injection firewall (ANSI + CRLF + C0/C1)
        t2 = time.perf_counter()
        msg_san = sanitize_log_text(message)
        extra_stats = {"crlf": 0, "ansi": 0, "ctrl": 0, "redactions": 0, "non_finite": 0}
        extra_classes: list[str] = []
        clean_extra = _sanitize_extra_value(extra_obj, redaction_classes=extra_classes, stats=extra_stats)
        total_san = LogSanitizationReport(
            sanitized_text=msg_san.sanitized_text,
            crlf_neutralized=msg_san.crlf_neutralized + extra_stats["crlf"],
            ansi_stripped=msg_san.ansi_stripped + extra_stats["ansi"],
            control_chars_escaped=msg_san.control_chars_escaped + extra_stats["ctrl"],
            injection_detected=(
                msg_san.injection_detected
                or extra_stats["crlf"] > 0
                or extra_stats["ansi"] > 0
                or extra_stats["ctrl"] > 0
            ),
        )
        t_san = (time.perf_counter() - t2) * 1_000_000.0
        stages.append(
            TelemetryStageTrace(
                stage="injection_firewall",
                status="SANITIZED" if total_san.injection_detected else "CLEAN",
                detail=(
                    f"crlf={total_san.crlf_neutralized}, ansi={total_san.ansi_stripped}, "
                    f"ctrl={total_san.control_chars_escaped}"
                ),
                duration_us=round(t_san, 2),
            )
        )

        # Stage 4: 15-Class OOD Secret & PII Redaction
        t3 = time.perf_counter()
        msg_red = redact_sensitive_text(msg_san.sanitized_text)
        total_san = replace(total_san, sanitized_text=masked_preview(msg_san.sanitized_text, msg_red))
        merged_classes = tuple(dict.fromkeys([*msg_red.categories_hit, *extra_classes]))
        total_redactions = msg_red.total_redactions + extra_stats["redactions"]
        agg_red = RedactionReport(
            redacted_text=msg_red.redacted_text,
            total_redactions=total_redactions,
            categories_hit=merged_classes,
            spans=msg_red.spans,
        )
        t_red = (time.perf_counter() - t3) * 1_000_000.0
        stages.append(
            TelemetryStageTrace(
                stage="redaction_15class",
                status="REDACTED" if total_redactions > 0 else "CLEAN",
                detail=f"hits={total_redactions}, classes={list(merged_classes)}",
                duration_us=round(t_red, 2),
            )
        )

        # Stage 5: Strict RFC-8259 Serialization & Record Byte Budget
        t4 = time.perf_counter()
        if reject_non_finite_strict and extra_stats["non_finite"] > 0:
            raise RecordBudgetError("Non-finite float rejected in strict RFC-8259 mode")

        payload = {
            "level": norm_level,
            "level_no": level_no,
            "message": msg_red.redacted_text,
            "extra": clean_extra,
            "thermal_state": thermal_state,
            "ram_state": ram_state,
            "redactions": total_redactions,
            "non_finite_sanitized": extra_stats["non_finite"],
        }
        serialized = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        raw_bytes = serialized.encode("utf-8")
        if len(raw_bytes) > self._settings.max_record_bytes:
            # Truncate message deterministically inside bounded envelope so critical errors never OOM
            marker = "...[TRUNCATED]"
            payload.update(message=marker, truncated=True)
            envelope = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            available = self._settings.max_record_bytes - len(envelope.encode())
            # Count JSON escapes as well as UTF-8 bytes. Never retain an unbounded original in the ring.
            clipped = msg_red.redacted_text.encode()[:max(0, available)].decode(errors="ignore")
            while len(json.dumps(clipped, ensure_ascii=False).encode()) - 2 > max(0, available):
                clipped = clipped[:len(clipped) // 2]
            payload["message"] = clipped + marker
            serialized = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            raw_bytes = serialized.encode("utf-8")
            if len(raw_bytes) > self._settings.max_record_bytes:
                raise RecordBudgetError(
                    f"Serialized record {len(raw_bytes)}B exceeds limit {self._settings.max_record_bytes}B"
                )
        record_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        t_ser = (time.perf_counter() - t4) * 1_000_000.0
        stages.append(
            TelemetryStageTrace(
                stage="strict_rfc8259_serialize",
                status="PASS",
                detail=f"{len(raw_bytes)}B, non_finite_sanitized={extra_stats['non_finite']}",
                duration_us=round(t_ser, 2),
            )
        )

        if shed_reason is not None:
            self._shed_total += 1
            return TelemetryProcessResult(
                accepted=False,
                shed_reason=shed_reason,
                thermal_state=thermal_state,
                ram_pressure_state=ram_state,
                level=norm_level,
                sanitized_message=str(payload["message"]),
                serialized_json=serialized,
                record_bytes=len(raw_bytes),
                record_sha256=record_sha256,
                sanitization=total_san,
                redaction=agg_red,
                non_finite_floats_sanitized=extra_stats["non_finite"],
                ring_size=len(self._ring),
                ring_capacity=self._settings.ring_capacity,
                ring_bytes=self._ring_bytes,
                dropped_oldest_total=self._dropped_oldest_total,
                stages=tuple(stages),
            )

        # Stage 6: O(1) Bounded Ring Buffer Append
        self._seq_counter += 1
        if len(self._ring) == self._ring.maxlen:
            evicted = self._ring.popleft()
            self._ring_bytes -= evicted.record_bytes
            self._dropped_oldest_total += 1
        entry = BufferedTelemetryRecord(
            seq_id=self._seq_counter,
            level=norm_level,
            level_no=level_no,
            sanitized_message=str(payload["message"]),
            serialized_json=serialized,
            record_bytes=len(raw_bytes),
            record_sha256=record_sha256,
            thermal_state=thermal_state,
            redacted_classes=merged_classes,
            redactions_count=total_redactions,
            crlf_neutralized=total_san.crlf_neutralized,
            ansi_stripped=total_san.ansi_stripped,
            non_finite_replaced=extra_stats["non_finite"],
        )
        self._ring.append(entry)
        self._ring_bytes += entry.record_bytes
        if self._ring_bytes > self._peak_ring_bytes:
            self._peak_ring_bytes = self._ring_bytes

        return TelemetryProcessResult(
            accepted=True,
            shed_reason=None,
            thermal_state=thermal_state,
            ram_pressure_state=ram_state,
            level=norm_level,
            sanitized_message=str(payload["message"]),
            serialized_json=serialized,
            record_bytes=len(raw_bytes),
            record_sha256=record_sha256,
            sanitization=total_san,
            redaction=agg_red,
            non_finite_floats_sanitized=extra_stats["non_finite"],
            ring_size=len(self._ring),
            ring_capacity=self._settings.ring_capacity,
            ring_bytes=self._ring_bytes,
            dropped_oldest_total=self._dropped_oldest_total,
            stages=tuple(stages),
        )
