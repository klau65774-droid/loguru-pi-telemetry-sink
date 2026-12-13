"""Pydantic request and response schemas for the locked 8-route API contract."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str


class ErrorDetail(BaseModel):
    code: str
    message: str
    request_id: str


class ErrorEnvelope(BaseModel):
    error: ErrorDetail


class MetaResponse(BaseModel):
    service_name: str
    service_version: str
    upstream_repo: str
    upstream_commit: str
    upstream_license: str
    upstream_file_count: int
    upstream_total_bytes: int
    upstream_meta_sha256: str
    pi4b_defaults: dict[str, Any]
    redaction_classes: list[str]


class PresetSummary(BaseModel):
    preset_id: str
    title: str
    category: str
    description: str
    level: str
    message: str
    extra_json: str
    ram_used_mb: float
    cpu_temp_c: float
    is_critical_safety_event: bool


class PresetListResponse(BaseModel):
    presets: list[PresetSummary]


class PresetInspectRequest(BaseModel):
    preset_id: str = Field(..., min_length=1, max_length=128)


class CustomInspectRequest(BaseModel):
    level: str = Field(..., min_length=1, max_length=16)
    message: str = Field(..., max_length=16384)
    extra_json: str = Field(default="{}", max_length=32768)
    ram_used_mb: float = Field(default=1650.0, ge=0.0, le=16384.0)
    cpu_temp_c: float = Field(default=58.0, ge=0.0, le=120.0)
    is_critical_safety_event: bool = False
    title: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=400)


class UpstreamVerdict(BaseModel):
    status: str
    logged_output: str
    output_bytes: int
    contains_raw_newline_injection: bool
    contains_raw_ansi_escape: bool
    emitted_non_rfc8259_nan: bool
    plaintext_secret_leaked: bool
    unbounded_queue_risk: bool
    error: str | None = None


class StageTraceOut(BaseModel):
    stage: str
    status: str
    detail: str
    duration_us: float


class GuardVerdict(BaseModel):
    status: str
    accepted: bool
    shed_reason: str | None = None
    thermal_state: str
    ram_pressure_state: str
    sanitized_message: str
    serialized_json: str
    record_bytes: int
    record_sha256: str
    crlf_neutralized: int
    ansi_stripped: int
    control_chars_escaped: int
    total_redactions: int
    redaction_classes_hit: list[str]
    non_finite_floats_sanitized: int
    ring_size: int
    ring_capacity: int
    ring_bytes: int
    dropped_oldest_total: int
    error: str | None = None
    stages: list[StageTraceOut]


class InspectResponse(BaseModel):
    preset_id: str
    title: str
    description: str
    upstream: UpstreamVerdict
    guard: GuardVerdict


class StressConfig(BaseModel):
    events_per_step: int = Field(default=80, ge=10, le=300)
    start_temp_c: float = Field(default=58.0, ge=25.0, le=95.0)
    peak_temp_c: float = Field(default=83.0, ge=30.0, le=105.0)
    start_ram_mb: float = Field(default=1750.0, ge=256.0, le=4096.0)
    peak_ram_mb: float = Field(default=3300.0, ge=512.0, le=4096.0)


class WalLedgerConfig(BaseModel):
    committed_records: int = Field(default=128, ge=16, le=512)
    batch_size: int = Field(default=32, ge=2, le=128)
    uncommitted_in_flight: int = Field(default=7, ge=0, le=64)


class LabSimulateRequest(BaseModel):
    stress: StressConfig = Field(default_factory=StressConfig)
    wal_ledger: WalLedgerConfig = Field(default_factory=WalLedgerConfig)


class StressPointOut(BaseModel):
    step: int
    cpu_temp_c: float
    ram_used_mb: float
    thermal_state: str
    upstream_unbounded_queue_depth: int
    upstream_buffer_bytes: int
    guard_ring_depth: int
    guard_ring_bytes: int
    guard_shed_count: int
    guard_dropped_oldest: int


class StressSummaryOut(BaseModel):
    points: list[StressPointOut]
    total_events: int
    guard_accepted_events: int
    guard_shed_events: int
    guard_dropped_oldest: int
    upstream_peak_queue_depth: int
    guard_peak_ring_depth: int
    upstream_peak_bytes: int
    guard_peak_bytes: int
    memory_bounded_within_cap: bool


class WalRecoveryOut(BaseModel):
    committed_before_crash: int
    uncommitted_in_flight: int
    recovered_after_crash: int
    recovery_rate_pct: float
    chain_verified: bool
    head_hash: str
    unbatched_commits: int
    batched_commits: int
    commit_reduction_pct: float
    wal_mode: str
    synchronous_mode: str


class LabSimulateResponse(BaseModel):
    stress: StressSummaryOut
    wal_ledger: WalRecoveryOut


class SecurityAuditRequest(BaseModel):
    payload_text: str = Field(default='{"event":"edge_audit","status":"ok"}', max_length=65536)
    log_text: str = Field(default="", max_length=65536)
    idempotency_key: str | None = Field(default=None, max_length=128)
    record_replay: bool = False


class RedactionSpanOut(BaseModel):
    category: str
    start: int
    end: int
    replacement: str


class SecurityAuditResponse(BaseModel):
    admission_accepted: bool
    pickle_blocked: bool
    strict_json_valid: bool
    admission_reason: str
    replay_accepted: bool
    replay_reason: str
    sanitized_log_text: str
    crlf_neutralized: int
    ansi_stripped: int
    control_chars_escaped: int
    injection_detected: bool
    redacted_log_text: str
    total_redactions: int
    categories_hit: list[str]
    spans: list[RedactionSpanOut]


class BenchmarksResponse(BaseModel):
    generated_at_utc: str
    upstream_repo: str
    upstream_commit: str
    upstream_meta_sha256: str
    metrics_sha256: str
    all_ci_gates_passed: bool
    ci_gates: dict[str, bool]
    sealed_dataset_sha256s: dict[str, str]
    tier1: dict[str, Any]
    tier2: dict[str, Any]
    tier3: dict[str, Any]
