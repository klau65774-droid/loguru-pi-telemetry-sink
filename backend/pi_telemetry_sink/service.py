"""Application service orchestrating upstream probes, hardened telemetry, lab simulations, and benchmarks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .api_models import (
    BenchmarksResponse,
    CustomInspectRequest,
    GuardVerdict,
    InspectResponse,
    LabSimulateRequest,
    LabSimulateResponse,
    MetaResponse,
    PresetListResponse,
    PresetSummary,
    RedactionSpanOut,
    SecurityAuditRequest,
    SecurityAuditResponse,
    StageTraceOut,
    StressPointOut,
    StressSummaryOut,
    UpstreamVerdict,
    WalRecoveryOut,
)
from .benchmark_provenance import load_verified_benchmark_metrics, verify_sealed_manifest
from .config import PiLogSettings
from .errors import PayloadValidationError, ProvenanceError, RecordBudgetError
from .lab_simulator import run_stress_sweep, run_wal_crash_recovery
from .presets import get_preset_by_id, get_presets, safe_extra_preview
from .security import (
    SUPPORTED_REDACTION_CLASSES,
    ReplayFence,
    assert_no_pickle_payload,
    evaluate_payload_admission,
    masked_preview,
    parse_inspector_extra,
    redact_sensitive_text,
    sanitize_log_text,
)
from .telemetry_engine import HardenedPiTelemetryEngine
from .upstream_bridge import run_upstream_probe, verify_upstream_baseline


class TelemetryWorkbenchService:
    """Thread-safe facade serving all 8 API routes."""

    def __init__(self, settings: PiLogSettings | None = None) -> None:
        self._settings = settings or PiLogSettings.from_env()
        self._replay_fence = ReplayFence(capacity=1024, ttl_seconds=self._settings.replay_ttl_seconds)

    @property
    def settings(self) -> PiLogSettings:
        return self._settings

    def get_meta(self) -> MetaResponse:
        prov = verify_upstream_baseline()
        return MetaResponse(
            service_name="loguru-pi-telemetry-sink",
            service_version="0.1.0",
            upstream_repo=prov.repo,
            upstream_commit=prov.commit,
            upstream_license=prov.license,
            upstream_file_count=prov.file_count,
            upstream_total_bytes=prov.total_bytes,
            upstream_meta_sha256=prov.meta_sha256,
            pi4b_defaults=self._settings.to_public_dict(),
            redaction_classes=list(SUPPORTED_REDACTION_CLASSES),
        )

    def list_presets(self) -> PresetListResponse:
        items = [
            PresetSummary(
                preset_id=p.preset_id,
                title=p.title,
                category=p.category,
                description=p.description,
                level=p.level,
                message=p.message,
                extra_json=safe_extra_preview(p.extra),
                ram_used_mb=p.ram_used_mb,
                cpu_temp_c=p.cpu_temp_c,
                is_critical_safety_event=p.is_critical_safety_event,
            )
            for p in get_presets()
        ]
        return PresetListResponse(presets=items)

    def _run_side_by_side(
        self,
        *,
        preset_id: str,
        title: str,
        description: str,
        level: str,
        message: str,
        extra: dict[str, Any],
        ram_used_mb: float,
        cpu_temp_c: float,
        is_critical_safety_event: bool,
        secret_hints: tuple[str, ...] = (),
    ) -> InspectResponse:
        # 1. Unmodified upstream Delgan/loguru probe
        up = run_upstream_probe(
            level=level,
            message=message,
            extra=extra,
            serialize=True,
            secret_hints=secret_hints,
        )
        preview = up.logged_output
        if preview:
            # Preserve measurements on the untouched output. Strip server paths from the public preview.
            document = json.loads(preview)
            file_info = document["record"]["file"]
            file_info["path"] = file_info["name"]
            preview = json.dumps(document, ensure_ascii=False)
        upstream_vulnerable = bool(
            not preview.strip()
            or up.error
            or up.contains_raw_newline_injection
            or up.contains_raw_ansi_escape
            or up.emitted_non_rfc8259_nan
            or up.plaintext_secret_leaked
            or (cpu_temp_c >= self._settings.thermal_warn_c and level.upper() in {"TRACE", "DEBUG"})
            or (ram_used_mb > self._settings.max_ai_ram_mb and not is_critical_safety_event)
        )
        upstream_verdict = UpstreamVerdict(
            status="VULNERABLE" if upstream_vulnerable else "PASSED",
            logged_output=preview,
            output_bytes=up.output_bytes,
            contains_raw_newline_injection=up.contains_raw_newline_injection,
            contains_raw_ansi_escape=up.contains_raw_ansi_escape,
            emitted_non_rfc8259_nan=up.emitted_non_rfc8259_nan,
            plaintext_secret_leaked=up.plaintext_secret_leaked,
            unbounded_queue_risk=up.unbounded_queue_risk,
            error=up.error,
        )

        # 2. Hardened PiTelemetrySink engine
        engine = HardenedPiTelemetryEngine(self._settings)
        try:
            res = engine.process_event(
                level=level,
                message=message,
                extra=extra,
                ram_used_mb=ram_used_mb,
                cpu_temp_c=cpu_temp_c,
                is_critical_safety_event=is_critical_safety_event,
                reject_non_finite_strict=False,
            )
            guard_status = "SHED_PROTECTED" if not res.accepted else "PASSED"
            guard_verdict = GuardVerdict(
                status=guard_status,
                accepted=res.accepted,
                shed_reason=res.shed_reason,
                thermal_state=res.thermal_state,
                ram_pressure_state=res.ram_pressure_state,
                sanitized_message=res.sanitized_message,
                serialized_json=res.serialized_json,
                record_bytes=res.record_bytes,
                record_sha256=res.record_sha256,
                crlf_neutralized=res.sanitization.crlf_neutralized,
                ansi_stripped=res.sanitization.ansi_stripped,
                control_chars_escaped=res.sanitization.control_chars_escaped,
                total_redactions=res.redaction.total_redactions,
                redaction_classes_hit=list(res.redaction.categories_hit),
                non_finite_floats_sanitized=res.non_finite_floats_sanitized,
                ring_size=res.ring_size,
                ring_capacity=res.ring_capacity,
                ring_bytes=res.ring_bytes,
                dropped_oldest_total=res.dropped_oldest_total,
                error=None,
                stages=[
                    StageTraceOut(
                        stage=s.stage,
                        status=s.status,
                        detail=s.detail,
                        duration_us=s.duration_us,
                    )
                    for s in res.stages
                ],
            )
        except RecordBudgetError as exc:
            guard_verdict = GuardVerdict(
                status="BLOCKED_BUDGET",
                accepted=False,
                shed_reason=str(exc),
                thermal_state=engine.classify_thermal_state(cpu_temp_c),
                ram_pressure_state=engine.classify_ram_state(ram_used_mb),
                sanitized_message="",
                serialized_json="",
                record_bytes=0,
                record_sha256="",
                crlf_neutralized=0,
                ansi_stripped=0,
                control_chars_escaped=0,
                total_redactions=0,
                redaction_classes_hit=[],
                non_finite_floats_sanitized=0,
                ring_size=engine.ring_size,
                ring_capacity=self._settings.ring_capacity,
                ring_bytes=engine.ring_bytes,
                dropped_oldest_total=engine.dropped_oldest_total,
                error=str(exc),
                stages=[
                    StageTraceOut(
                        stage="dos_budget_guard",
                        status="BLOCKED",
                        detail=str(exc),
                        duration_us=0.0,
                    )
                ],
            )

        # A comparison probe may expose credentials in structured metadata even when
        # the original message contains no secret hints.
        if guard_verdict.total_redactions or up.plaintext_secret_leaked:
            upstream_verdict.plaintext_secret_leaked = bool(preview)
            upstream_verdict.status = "VULNERABLE"
            if preset_id == "custom" and preview:
                upstream_verdict.logged_output = "[Baseline preview withheld: plaintext credentials]"
        if guard_verdict.error and preset_id == "custom" and preview:
            upstream_verdict.logged_output = "[Baseline preview withheld: guard rejected input]"
        if not guard_verdict.accepted and not is_critical_safety_event:
            upstream_verdict.status = "VULNERABLE"

        return InspectResponse(
            preset_id=preset_id,
            title=title,
            description=description,
            upstream=upstream_verdict,
            guard=guard_verdict,
        )

    def inspect_preset(self, preset_id: str) -> InspectResponse:
        preset = get_preset_by_id(preset_id)
        if preset is None:
            raise PayloadValidationError("Unknown preset_id")
        return self._run_side_by_side(
            preset_id=preset.preset_id,
            title=preset.title,
            description=preset.description,
            level=preset.level,
            message=preset.message,
            extra=preset.extra,
            ram_used_mb=preset.ram_used_mb,
            cpu_temp_c=preset.cpu_temp_c,
            is_critical_safety_event=preset.is_critical_safety_event,
            secret_hints=preset.secret_hints,
        )

    def inspect_custom(self, req: CustomInspectRequest) -> InspectResponse:
        assert_no_pickle_payload(req.message)
        parsed_extra = parse_inspector_extra(req.extra_json)
        if not isinstance(parsed_extra, dict):
            raise PayloadValidationError("extra_json must decode to a JSON object")

        red = redact_sensitive_text(req.message)
        secret_hints = tuple(req.message[s.start : s.end] for s in red.spans)
        return self._run_side_by_side(
            preset_id="custom",
            title=redact_sensitive_text(sanitize_log_text(req.title or "").sanitized_text).redacted_text
            or "Custom Edge Telemetry Event",
            description=redact_sensitive_text(sanitize_log_text(req.description or "").sanitized_text).redacted_text
            or "Interactive side-by-side probe against Delgan/loguru baseline.",
            level=req.level,
            message=req.message,
            extra=parsed_extra,
            ram_used_mb=req.ram_used_mb,
            cpu_temp_c=req.cpu_temp_c,
            is_critical_safety_event=req.is_critical_safety_event,
            secret_hints=secret_hints,
        )

    def simulate_lab(self, req: LabSimulateRequest) -> LabSimulateResponse:
        stress = run_stress_sweep(
            events_per_step=req.stress.events_per_step,
            start_temp_c=req.stress.start_temp_c,
            peak_temp_c=req.stress.peak_temp_c,
            start_ram_mb=req.stress.start_ram_mb,
            peak_ram_mb=req.stress.peak_ram_mb,
            settings=self._settings,
        )
        wal = run_wal_crash_recovery(
            committed_records=req.wal_ledger.committed_records,
            batch_size=req.wal_ledger.batch_size,
            uncommitted_in_flight=req.wal_ledger.uncommitted_in_flight,
            busy_timeout_ms=self._settings.sqlite_busy_timeout_ms,
        )
        return LabSimulateResponse(
            stress=StressSummaryOut(
                points=[
                    StressPointOut(
                        step=p.step,
                        cpu_temp_c=p.cpu_temp_c,
                        ram_used_mb=p.ram_used_mb,
                        thermal_state=p.thermal_state,
                        upstream_unbounded_queue_depth=p.upstream_unbounded_queue_depth,
                        upstream_buffer_bytes=p.upstream_buffer_bytes,
                        guard_ring_depth=p.guard_ring_depth,
                        guard_ring_bytes=p.guard_ring_bytes,
                        guard_shed_count=p.guard_shed_count,
                        guard_dropped_oldest=p.guard_dropped_oldest,
                    )
                    for p in stress.points
                ],
                total_events=stress.total_events,
                guard_accepted_events=stress.guard_accepted_events,
                guard_shed_events=stress.guard_shed_events,
                guard_dropped_oldest=stress.guard_dropped_oldest,
                upstream_peak_queue_depth=stress.upstream_peak_queue_depth,
                guard_peak_ring_depth=stress.guard_peak_ring_depth,
                upstream_peak_bytes=stress.upstream_peak_bytes,
                guard_peak_bytes=stress.guard_peak_bytes,
                memory_bounded_within_cap=stress.memory_bounded_within_cap,
            ),
            wal_ledger=WalRecoveryOut(
                committed_before_crash=wal.committed_before_crash,
                uncommitted_in_flight=wal.uncommitted_in_flight,
                recovered_after_crash=wal.recovered_after_crash,
                recovery_rate_pct=wal.recovery_rate_pct,
                chain_verified=wal.chain_verified,
                head_hash=wal.head_hash,
                unbatched_commits=wal.unbatched_commits,
                batched_commits=wal.batched_commits,
                commit_reduction_pct=wal.commit_reduction_pct,
                wal_mode=wal.wal_mode,
                synchronous_mode=wal.synchronous_mode,
            ),
        )

    def audit_security(self, req: SecurityAuditRequest) -> SecurityAuditResponse:
        gate = evaluate_payload_admission(req.payload_text, max_bytes=self._settings.max_request_bytes)
        replay_ok = True
        replay_reason = "Replay fence skipped (record_replay=false)"
        if req.idempotency_key is not None and req.idempotency_key.strip():
            if req.record_replay and not gate.accepted:
                replay_ok = False
                replay_reason = "Rejected payload was not recorded"
            elif req.record_replay:
                digest = hashlib.sha256(req.payload_text.encode("utf-8", errors="replace")).hexdigest()
                replay_ok, replay_reason = self._replay_fence.check_and_record(req.idempotency_key.strip(), digest)
            else:
                replay_reason = "Idempotency key present (dry audit, not recorded)"

        san = sanitize_log_text(req.log_text)
        red = redact_sensitive_text(san.sanitized_text)
        return SecurityAuditResponse(
            admission_accepted=gate.accepted,
            pickle_blocked=gate.pickle_blocked,
            strict_json_valid=gate.strict_json_valid,
            admission_reason=gate.reason,
            replay_accepted=replay_ok,
            replay_reason=replay_reason,
            sanitized_log_text=masked_preview(san.sanitized_text, red),
            crlf_neutralized=san.crlf_neutralized,
            ansi_stripped=san.ansi_stripped,
            control_chars_escaped=san.control_chars_escaped,
            injection_detected=san.injection_detected,
            redacted_log_text=red.redacted_text,
            total_redactions=red.total_redactions,
            categories_hit=list(red.categories_hit),
            spans=[
                RedactionSpanOut(
                    category=s.category,
                    start=s.start,
                    end=s.end,
                    replacement=s.replacement,
                )
                for s in red.spans
            ],
        )

    def get_benchmarks(self) -> BenchmarksResponse:
        report = load_verified_benchmark_metrics()
        if self._settings.sealed_dir:
            try:
                hashes, _ = verify_sealed_manifest(Path(self._settings.sealed_dir))
            except (RuntimeError, OSError, ValueError) as exc:
                raise ProvenanceError("External manifest could not be verified") from exc
            if hashes != report["sealed_dataset_sha256s"]:
                raise ProvenanceError("External dataset digests have changed")
        gates = dict(report["ci_gates"])
        return BenchmarksResponse(
            generated_at_utc=str(report["generated_at_utc"]),
            upstream_repo=str(report["upstream_repo"]),
            upstream_commit=str(report["upstream_commit"]),
            upstream_meta_sha256=str(report["upstream_meta_sha256"]),
            metrics_sha256=str(report["metrics_sha256"]),
            all_ci_gates_passed=all(gates.values()),
            ci_gates=gates,
            sealed_dataset_sha256s=dict(report["sealed_dataset_sha256s"]),
            tier1=dict(report["tier1"]),
            tier2=dict(report["tier2"]),
            tier3=dict(report["tier3"]),
        )
