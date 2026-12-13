"""Tests for HardenedPiTelemetryEngine: 4 GB RAM cap, 75C/80C thermal guard, ring buffer, and DoS limits."""

from __future__ import annotations

import json

import pytest
from pi_telemetry_sink.config import PiLogSettings
from pi_telemetry_sink.errors import RecordBudgetError
from pi_telemetry_sink.presets import get_presets
from pi_telemetry_sink.telemetry_engine import HardenedPiTelemetryEngine


def test_all_eight_presets_process_deterministically() -> None:
    settings = PiLogSettings()
    for preset in get_presets():
        engine = HardenedPiTelemetryEngine(settings)
        if preset.preset_id == "deep-nesting-dos-payload":
            with pytest.raises(RecordBudgetError):
                engine.process_event(
                    level=preset.level,
                    message=preset.message,
                    extra=preset.extra,
                    ram_used_mb=preset.ram_used_mb,
                    cpu_temp_c=preset.cpu_temp_c,
                    is_critical_safety_event=preset.is_critical_safety_event,
                )
        else:
            res = engine.process_event(
                level=preset.level,
                message=preset.message,
                extra=preset.extra,
                ram_used_mb=preset.ram_used_mb,
                cpu_temp_c=preset.cpu_temp_c,
                is_critical_safety_event=preset.is_critical_safety_event,
            )
            parsed = json.loads(
                res.serialized_json,
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)),
            )
            assert isinstance(parsed, dict)
            for hint in preset.secret_hints:
                assert hint not in res.serialized_json
            assert "\r" not in res.sanitized_message
            assert "\n" not in res.sanitized_message
            assert "\x1b[" not in res.sanitized_message


def test_thermal_warn_and_critical_shedding_with_safety_bypass() -> None:
    engine = HardenedPiTelemetryEngine(PiLogSettings())
    dbg = engine.process_event(level="DEBUG", message="dbg", cpu_temp_c=76.0, ram_used_mb=1500.0)
    assert dbg.accepted is False
    assert dbg.thermal_state == "THERMAL_WARN"

    info_ok = engine.process_event(level="INFO", message="info", cpu_temp_c=76.0, ram_used_mb=1500.0)
    assert info_ok.accepted is True

    info_crit = engine.process_event(level="INFO", message="info", cpu_temp_c=81.0, ram_used_mb=1500.0)
    assert info_crit.accepted is False
    assert info_crit.thermal_state == "THERMAL_CRITICAL"

    safety_bypass = engine.process_event(
        level="INFO",
        message="safety_brake=ON",
        cpu_temp_c=84.0,
        ram_used_mb=3300.0,
        is_critical_safety_event=True,
    )
    assert safety_bypass.accepted is True


def test_o1_ring_buffer_drop_oldest_and_byte_bounds() -> None:
    cfg = PiLogSettings(ring_capacity=12, max_record_bytes=512, max_extra_depth=4, max_extra_keys=8)
    engine = HardenedPiTelemetryEngine(cfg)
    for i in range(30):
        res = engine.process_event(level="INFO", message=f"event-{i}", extra={"i": i})
        assert res.accepted is True
    assert engine.ring_size == 12
    assert engine.dropped_oldest_total == 18

    long_res = engine.process_event(level="ERROR", message="X" * 1000, extra={})
    assert long_res.record_bytes <= cfg.max_record_bytes
    assert "...[TRUNCATED]" in long_res.serialized_json

    with pytest.raises(RecordBudgetError):
        engine.process_event(level="INFO", message="ok", extra={f"k{i}": i for i in range(12)})


def test_ring_retains_only_bounded_message_and_rejects_colliding_keys() -> None:
    engine = HardenedPiTelemetryEngine(PiLogSettings(max_record_bytes=512))
    result = engine.process_event(level="ERROR", message='"\\' * 10000)
    retained = engine.snapshot_records()[0]
    assert retained.record_bytes <= 512
    assert retained.sanitized_message == json.loads(result.serialized_json)["message"]
    with pytest.raises(RecordBudgetError, match="collision"):
        engine.process_event(level="INFO", message="ok", extra={"key": 0, "\x1b[31mkey": 1})
