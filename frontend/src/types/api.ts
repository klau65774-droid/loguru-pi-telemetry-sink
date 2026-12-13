export interface MetaResponse {
  service_name: string;
  service_version: string;
  upstream_repo: string;
  upstream_commit: string;
  upstream_license: string;
  upstream_file_count: number;
  upstream_total_bytes: number;
  upstream_meta_sha256: string;
  pi4b_defaults: {
    total_ram_mb: number;
    os_reserve_mb: number;
    max_ai_ram_mb: number;
    thermal_warn_c: number;
    thermal_critical_c: number;
    ring_capacity: number;
    max_record_bytes: number;
    max_extra_depth: number;
    max_extra_keys: number;
    wal_batch_size: number;
    sqlite_busy_timeout_ms: number;
    max_request_bytes: number;
    replay_ttl_seconds: number;
    cors_origins: string[];
  };
  redaction_classes: string[];
}

export interface PresetSummary {
  preset_id: string;
  title: string;
  category: string;
  description: string;
  level: string;
  message: string;
  extra_json: string;
  ram_used_mb: number;
  cpu_temp_c: number;
  is_critical_safety_event: boolean;
}

export interface PresetListResponse {
  presets: PresetSummary[];
}

export interface UpstreamVerdict {
  status: string;
  logged_output: string;
  output_bytes: number;
  contains_raw_newline_injection: boolean;
  contains_raw_ansi_escape: boolean;
  emitted_non_rfc8259_nan: boolean;
  plaintext_secret_leaked: boolean;
  unbounded_queue_risk: boolean;
  error: string | null;
}

export interface StageTraceOut {
  stage: string;
  status: string;
  detail: string;
  duration_us: number;
}

export interface GuardVerdict {
  status: string;
  accepted: boolean;
  shed_reason: string | null;
  thermal_state: string;
  ram_pressure_state: string;
  sanitized_message: string;
  serialized_json: string;
  record_bytes: number;
  record_sha256: string;
  crlf_neutralized: number;
  ansi_stripped: number;
  control_chars_escaped: number;
  total_redactions: number;
  redaction_classes_hit: string[];
  non_finite_floats_sanitized: number;
  ring_size: number;
  ring_capacity: number;
  ring_bytes: number;
  dropped_oldest_total: number;
  error: string | null;
  stages: StageTraceOut[];
}

export interface InspectResponse {
  preset_id: string;
  title: string;
  description: string;
  upstream: UpstreamVerdict;
  guard: GuardVerdict;
}

export interface CustomInspectRequest {
  level: string;
  message: string;
  extra_json?: string;
  ram_used_mb?: number;
  cpu_temp_c?: number;
  is_critical_safety_event?: boolean;
  title?: string | null;
  description?: string | null;
}

export interface StressPointOut {
  step: number;
  cpu_temp_c: number;
  ram_used_mb: number;
  thermal_state: string;
  upstream_unbounded_queue_depth: number;
  upstream_buffer_bytes: number;
  guard_ring_depth: number;
  guard_ring_bytes: number;
  guard_shed_count: number;
  guard_dropped_oldest: number;
}

export interface StressSummaryOut {
  points: StressPointOut[];
  total_events: number;
  guard_accepted_events: number;
  guard_shed_events: number;
  guard_dropped_oldest: number;
  upstream_peak_queue_depth: number;
  guard_peak_ring_depth: number;
  upstream_peak_bytes: number;
  guard_peak_bytes: number;
  memory_bounded_within_cap: boolean;
}

export interface WalRecoveryOut {
  committed_before_crash: number;
  uncommitted_in_flight: number;
  recovered_after_crash: number;
  recovery_rate_pct: number;
  chain_verified: boolean;
  head_hash: string;
  unbatched_commits: number;
  batched_commits: number;
  commit_reduction_pct: number;
  wal_mode: string;
  synchronous_mode: string;
}

export interface LabSimulateRequest {
  stress: {
    events_per_step: number;
    start_temp_c: number;
    peak_temp_c: number;
    start_ram_mb: number;
    peak_ram_mb: number;
  };
  wal_ledger: {
    committed_records: number;
    batch_size: number;
    uncommitted_in_flight: number;
  };
}

export interface LabSimulateResponse {
  stress: StressSummaryOut;
  wal_ledger: WalRecoveryOut;
}

export interface SecurityAuditRequest {
  payload_text?: string;
  log_text: string;
  idempotency_key?: string | null;
  record_replay?: boolean;
}

export interface RedactionSpanOut {
  category: string;
  start: number;
  end: number;
  replacement: string;
}

export interface SecurityAuditResponse {
  admission_accepted: boolean;
  pickle_blocked: boolean;
  strict_json_valid: boolean;
  admission_reason: string;
  replay_accepted: boolean;
  replay_reason: string;
  sanitized_log_text: string;
  crlf_neutralized: number;
  ansi_stripped: number;
  control_chars_escaped: number;
  injection_detected: boolean;
  redacted_log_text: string;
  total_redactions: number;
  categories_hit: string[];
  spans: RedactionSpanOut[];
}

export interface BenchmarksResponse {
  generated_at_utc: string;
  upstream_repo: string;
  upstream_commit: string;
  upstream_meta_sha256: string;
  metrics_sha256: string;
  all_ci_gates_passed: boolean;
  ci_gates: Record<string, boolean>;
  sealed_dataset_sha256s: Record<string, string>;
  tier1: Record<string, number | boolean | string>;
  tier2: Record<string, unknown>;
  tier3: Record<string, number | boolean | string>;
}
