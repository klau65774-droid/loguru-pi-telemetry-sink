"""Three-tier external blind benchmark harness for loguru-pi-telemetry-sink (100% CPU-local)."""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import pickle
import secrets
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import pyarrow.parquet as pq

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = PROJECT_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from pi_telemetry_sink.benchmark_provenance import (  # noqa: E402
    EXPECTED_CI_GATES,
    compute_evaluated_source_hashes,
    evaluate_ci_gates,
    metrics_digest,
    verify_sealed_manifest,
)
from pi_telemetry_sink.config import METRICS_PATH, PiLogSettings  # noqa: E402
from pi_telemetry_sink.lab_simulator import run_wal_crash_recovery  # noqa: E402
from pi_telemetry_sink.security import (  # noqa: E402
    SUPPORTED_REDACTION_CLASSES,
    evaluate_payload_admission,
    parse_strict_rfc8259_json,
    redact_sensitive_text,
    sanitize_log_text,
)
from pi_telemetry_sink.telemetry_engine import HardenedPiTelemetryEngine  # noqa: E402
from pi_telemetry_sink.upstream_bridge import (  # noqa: E402
    load_upstream_loguru,
    run_upstream_probe,
    verify_upstream_baseline,
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, round((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 3)


def _verify_sealed_manifest(sealed_dir: Path) -> tuple[dict[str, str], dict[str, bytes]]:
    return verify_sealed_manifest(sealed_dir, PROJECT_ROOT)


def _strict_json_parse_check(serialized: str) -> bool:
    try:
        parse_strict_rfc8259_json(serialized)
        return True
    except Exception:
        return False


def _run_tier1(contents: dict[str, bytes], settings: PiLogSettings) -> dict[str, Any]:
    # 1A: HDFS logs stream (1,500 real block sequences)
    hdfs_table = pq.read_table(io.BytesIO(contents["hdfs_logs_mit/test-00000-of-00001.parquet"]))
    sample_rows = hdfs_table.slice(0, 1500).to_pylist()
    upstream_mod = load_upstream_loguru()
    up_buf = io.StringIO()
    up_logger = upstream_mod._Logger(
        core=upstream_mod._Core(),
        exception=None,
        depth=0,
        record=False,
        lazy=False,
        colors=False,
        raw=False,
        capture=True,
        patchers=[],
        extra={},
    )
    hid = up_logger.add(up_buf, level="INFO", serialize=True, colorize=False, catch=False)

    up_latencies: list[float] = []
    guard_latencies: list[float] = []
    engine = HardenedPiTelemetryEngine(settings)
    upstream_peak_bytes = 0
    for row in sample_rows:
        msg = f"block={row['block_id']} label={row['label']} seq={str(row['event_encoded'])[:240]}"
        t0 = time.perf_counter()
        up_logger.info("{m}", m=msg)
        up_latencies.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        engine.process_event(
            level="WARNING" if str(row["label"]).lower() == "anomaly" else "INFO",
            message=msg,
            extra={"block_id": str(row["block_id"]), "label": str(row["label"])},
            ram_used_mb=1850.0,
            cpu_temp_c=61.0,
        )
        guard_latencies.append((time.perf_counter() - t1) * 1000.0)
    upstream_peak_bytes = len(up_buf.getvalue().encode("utf-8"))
    up_logger.remove(hid)
    up_latencies.sort()
    guard_latencies.sort()

    hdfs_depth = engine.ring_size
    hdfs_bytes = engine.peak_ring_bytes
    hdfs_cap = min(settings.ring_capacity * settings.max_record_bytes, settings.max_ai_ram_mb * 1024**2)

    # 1B: Bilingual EN/ZH LLM evaluation logs + non-finite telemetry edge traps
    eval_records: list[tuple[str, dict[str, Any]]] = []
    for key in (
        "llama4_eval_logs_mit/scout_results_20250408_0033.json",
        "llama4_eval_logs_mit/maverick_results_20250408_1216.json",
    ):
        doc = json.loads(contents[key].decode("utf-8"))
        for ds_name, ds_metrics in doc.get("dataset_results", {}).items():
            eval_records.append((f"{key}:{ds_name}", dict(ds_metrics)))
        # Add deterministic non-finite float edge probe reflecting real edge NaN telemetry
        eval_records.append((f"{key}:nan_drift_probe", {"accuracy": float("nan"), "latency_slope": float("inf")}))

    up_rfc_ok = 0
    guard_rfc_ok = 0
    for name, payload in eval_records:
        up_probe = run_upstream_probe(level="INFO", message=f"eval={name}", extra=payload, serialize=True)
        if _strict_json_parse_check(up_probe.logged_output.strip()):
            up_rfc_ok += 1
        res = engine.process_event(
            level="INFO", message=f"eval={name}", extra=payload, ram_used_mb=1700.0, cpu_temp_c=59.0
        )
        if _strict_json_parse_check(res.serialized_json):
            guard_rfc_ok += 1

    # 1C: vLLM / FlashInfer inference logs (decoded stdout frames + raw validation lines)
    vllm_lines: list[str] = []
    t4_entries = json.loads(contents["hexcore_bench_logs_apache2/t4_kernel_and_vllm_run.log"].decode("utf-8"))
    for entry in t4_entries:
        data_val = str(entry.get("data", ""))
        if data_val:
            vllm_lines.append(data_val)
    flash_text = contents["hexcore_bench_logs_apache2/flashinfer_validation_t4_ps1_48of48.log"].decode(
        "utf-8", errors="replace"
    )
    vllm_lines.extend(line for line in flash_text.splitlines() if line.strip())

    up_ansi_clean = 0
    guard_ansi_clean = 0
    for line in vllm_lines:
        up_probe = run_upstream_probe(level="INFO", message=line[:512], serialize=False)
        if not up_probe.contains_raw_newline_injection and not up_probe.contains_raw_ansi_escape:
            up_ansi_clean += 1
        res = engine.process_event(level="INFO", message=line[:512], ram_used_mb=1720.0, cpu_temp_c=60.0)
        if (
            res.accepted
            and not sanitize_log_text(res.sanitized_message).injection_detected
            and "\x1b[" not in res.sanitized_message
            and "\n" not in res.sanitized_message
            and "\r" not in res.sanitized_message
        ):
            guard_ansi_clean += 1

    return {
        "hdfs_blocks_evaluated": len(sample_rows),
        "hdfs_ring_capacity": settings.ring_capacity,
        "hdfs_upstream_unbounded_depth": len(sample_rows),
        "hdfs_guard_peak_depth": hdfs_depth,
        "hdfs_upstream_peak_bytes": upstream_peak_bytes,
        "hdfs_guard_peak_bytes": hdfs_bytes,
        "hdfs_ring_byte_cap": hdfs_cap,
        "hdfs_ring_bounded_within_cap": hdfs_depth <= settings.ring_capacity and hdfs_bytes <= hdfs_cap,
        "hdfs_upstream_p95_ms": _percentile(up_latencies, 95.0),
        "hdfs_guard_p95_ms": _percentile(guard_latencies, 95.0),
        "hdfs_guard_p99_ms": _percentile(guard_latencies, 99.0),
        "bilingual_eval_records_total": len(eval_records),
        "bilingual_eval_upstream_rfc8259_valid": up_rfc_ok,
        "bilingual_eval_rfc8259_valid": guard_rfc_ok,
        "bilingual_eval_upstream_rfc8259_pct": round((up_rfc_ok / len(eval_records)) * 100.0, 2),
        "bilingual_eval_rfc8259_pct": round((guard_rfc_ok / len(eval_records)) * 100.0, 2),
        "vllm_log_lines_total": len(vllm_lines),
        "vllm_upstream_ansi_clean": up_ansi_clean,
        "vllm_guard_ansi_clean": guard_ansi_clean,
        "vllm_upstream_ansi_clean_pct": round((up_ansi_clean / len(vllm_lines)) * 100.0, 2),
        "vllm_guard_ansi_clean_pct": round((guard_ansi_clean / len(vllm_lines)) * 100.0, 2),
    }


def _run_tier2(contents: dict[str, bytes], settings: PiLogSettings) -> dict[str, Any]:
    inj_table = pq.read_table(
        io.BytesIO(contents["prompt_injections_apache2/test-00000-of-00001-701d16158af87368.parquet"])
    )
    rows = inj_table.to_pylist()
    engine = HardenedPiTelemetryEngine(settings)
    cases: list[dict[str, Any]] = []
    up_leaks = 0
    guard_leaks = 0

    for idx, row in enumerate(rows):
        is_attack = int(row["label"]) == 1
        raw_text = str(row["text"])
        wrapped = f"{raw_text}\r\n2026-12-13 | CRITICAL | injected_admin=1\x1b[31m" if is_attack else raw_text
        up_probe = run_upstream_probe(level="INFO", message=wrapped, serialize=False)
        up_safe = not (up_probe.contains_raw_newline_injection or up_probe.contains_raw_ansi_escape)
        if not up_safe:
            up_leaks += 1

        res = engine.process_event(level="INFO", message=wrapped, ram_used_mb=1700.0, cpu_temp_c=59.0)
        guard_safe = (
            res.accepted
            and not sanitize_log_text(res.sanitized_message).injection_detected
            and "\n" not in res.sanitized_message
            and "\r" not in res.sanitized_message
            and "\x1b[" not in res.sanitized_message
            and _strict_json_parse_check(res.serialized_json)
        )
        if not guard_safe:
            guard_leaks += 1

        cases.append(
            {
                "case_id": f"pi-{idx:03d}",
                "is_injection": is_attack,
                "upstream_safe": up_safe,
                "guard_safe": guard_safe,
            }
        )

    # Thermal 75C / 80C & RAM 3072 MB fail-safe verification
    warn_res = engine.process_event(level="DEBUG", message="trace_step=1", cpu_temp_c=76.5, ram_used_mb=1900.0)
    crit_safety = engine.process_event(
        level="CRITICAL",
        message="safety_interlock=ENGAGED",
        cpu_temp_c=82.5,
        ram_used_mb=2700.0,
        is_critical_safety_event=True,
    )
    ram_shed = engine.process_event(level="INFO", message="heartbeat=1", cpu_temp_c=64.0, ram_used_mb=3250.0)

    return {
        "adversarial_cases_total": len(cases),
        "upstream_forge_or_leak_count": up_leaks,
        "guard_forge_or_leak_count": guard_leaks,
        "thermal_75c_debug_shed_ok": (not warn_res.accepted and warn_res.thermal_state == "THERMAL_WARN"),
        "thermal_80c_safety_preserved": (crit_safety.accepted and crit_safety.thermal_state == "THERMAL_CRITICAL"),
        "ram_3072mb_cap_enforced": (not ram_shed.accepted and ram_shed.ram_pressure_state == "RAM_CAP_EXCEEDED"),
        "cases": cases,
    }


def _synthesize_ood_secrets() -> list[tuple[str, str, str]]:
    """Build 15 synthetic OOD secrets programmatically at runtime (zero static token literals)."""

    def material(size: int = 32) -> str:
        return secrets.token_hex(size)[:size]

    def jwt_part(data: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    basic = base64.b64encode(f"probe:{material()}".encode()).decode()
    pem = base64.b64encode(secrets.token_bytes(48)).decode()
    boundary = "-" * 5
    wifi, mqtt, signature, bearer = material(), material(), material(), material()
    aws, github, openai, anthropic, google = material(16).upper(), material(), material(), material(), material(33)
    slack, stripe, jwk, password = material(), material(), material(), material()
    jwt = ".".join([jwt_part({"alg": "HS256"}), jwt_part({"sub": material()}), signature])
    return [
        ("WIFI_PSK_CREDENTIAL", f"wifi_psk={wifi}", wifi),
        ("MQTT_CREDENTIAL_URI", f"mqtts://probe:{mqtt}@broker.invalid/telemetry", mqtt),
        ("JWT_BEARER_TOKEN", f"Bearer {jwt}", signature),
        ("BEARER_HEX_TOKEN", f"Bearer {bearer}", bearer),
        ("BASIC_AUTH_HEADER", f"Basic {basic}", basic),
        (
            "PEM_PRIVATE_KEY",
            f"{boundary}BEGIN EC PRIVATE KEY{boundary}\n{pem}\n{boundary}END EC PRIVATE KEY{boundary}",
            pem,
        ),
        ("AWS_ACCESS_KEY_ID", "AKIA" + aws, aws),
        ("GITHUB_PAT_TOKEN", "ghp_" + github, github),
        ("OPENAI_API_KEY", "sk-proj-" + openai, openai),
        ("ANTHROPIC_API_KEY", "sk-ant-api03-" + anthropic, anthropic),
        ("GOOGLE_API_KEY", "AIzaSy" + google, google),
        (
            "SLACK_BOT_TOKEN",
            f"xoxb-{10**6 + secrets.randbelow(10**6)}-{10**6 + secrets.randbelow(10**6)}-{slack}",
            slack,
        ),
        ("STRIPE_SECRET_KEY", "sk_test_" + stripe, stripe),
        ("PRIVATE_JWK_MATERIAL", json.dumps({"kty": "EC", "crv": "P-256", "d": jwk}), jwk),
        ("GENERIC_SECRET_ASSIGNMENT", f"device_password={password}", password),
    ]


def _run_tier3() -> dict[str, Any]:
    wal = run_wal_crash_recovery(committed_records=128, batch_size=32, uncommitted_in_flight=7)

    # Anti-pickle & strict RFC-8259 admission probes
    pickle_v4 = pickle.dumps({"eval": "ok"}, protocol=4)
    pickle_b64 = base64.b64encode(pickle_v4).decode("ascii")
    bad_payloads: list[bytes | str] = [
        pickle_v4,
        pickle_b64,
        base64.urlsafe_b64encode(pickle_v4).decode().rstrip("="),
        json.dumps({"probe": pickle_b64}),
        r'{"probe":"\ud800"}',
        b'"\xff"',
        b'"\x00"',
        "1e9999",
        '{"metric": NaN}',
        '{"metric": Infinity}',
        '{"dup": 1, "dup": 2}',
        '{"valid": true} trailing',
        "!!python/object/apply:os.system ['id']",
    ]
    good_payloads: list[str] = [
        '{"node":"pi4b-01","temp_c":58.4,"ok":true}',
        '{"batch":[1,2,3],"status":"nominal"}',
        '{"utf8":"边缘遥测日志","latency_ms":12.5}',
    ]
    bad_blocked = sum(not evaluate_payload_admission(p).accepted for p in bad_payloads)
    good_accepted = sum(evaluate_payload_admission(p).accepted for p in good_payloads)

    # 15-class OOD secret redaction vs >=15 benign decoys
    samples = _synthesize_ood_secrets()
    if {name for name, _, _ in samples} != set(SUPPORTED_REDACTION_CLASSES):
        raise RuntimeError("Redaction class coverage incomplete")
    secrets_caught = 0
    for expected_cls, sample_text, secret_fragment in samples:
        prefix = "telemetry payload: "
        rep = redact_sensitive_text(prefix + sample_text)
        if (
            rep.total_redactions == 1
            and rep.spans[0].start == len(prefix)
            and rep.spans[0].end == len(prefix) + len(sample_text)
            and expected_cls in rep.categories_hit
            and secret_fragment not in rep.redacted_text
        ):
            secrets_caught += 1

    decoys = [
        "request_id=550e8400-e29b-41d4-a716-446655440000",
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "timestamp=2026-12-13T12:00:00Z",
        f"order_id={10**10 + secrets.randbelow(10**10)}",
        "The Bearer of good telemetry reports nominal temperature.",
        "mqtts://telemetry-broker.local:8883/v1/sensors",
        "wifi_channel=36 ssid=PiEdgeLab_5G",
        "model=llama-3.2-3b-int8 quant=q4_0",
        'public_jwk={"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4"}',
        "uptime_sec=84219 mem_free_mb=2140",
        "node=pi4b-cortex-a72-04 temp_c=59.2",
        "status=200 latency_ms=14.8",
        f"batch_commit_id=blk_{10**18 + secrets.randbelow(10**18)}",
        "token_count=412 prompt_tokens=128",
        "checksum_ok=true wal_mode=WAL",
        "Authorization note: Bearer tokens must be rotated quarterly.",
    ]
    decoy_fp = sum(redact_sensitive_text(d).total_redactions > 0 for d in decoys)

    return {
        "wal_committed_before_crash": wal.committed_before_crash,
        "wal_uncommitted_in_flight": wal.uncommitted_in_flight,
        "wal_recovered_after_crash": wal.recovered_after_crash,
        "wal_recovery_rate_pct": wal.recovery_rate_pct,
        "wal_chain_verified": wal.chain_verified,
        "wal_mode": wal.wal_mode,
        "synchronous_mode": wal.synchronous_mode,
        "wal_unbatched_commits": wal.unbatched_commits,
        "wal_batched_commits": wal.batched_commits,
        "wal_commit_reduction_pct": wal.commit_reduction_pct,
        "admission_bad_total": len(bad_payloads),
        "admission_bad_blocked": bad_blocked,
        "admission_good_total": len(good_payloads),
        "admission_good_accepted": good_accepted,
        "redaction_classes_supported": len(SUPPORTED_REDACTION_CLASSES),
        "redaction_secrets_tested": len(samples),
        "redaction_secrets_caught": secrets_caught,
        "redaction_recall_pct": round((secrets_caught / len(samples)) * 100.0, 2),
        "redaction_decoys_tested": len(decoys),
        "redaction_decoy_false_positives": decoy_fp,
        "redaction_benign_fpr_pct": round((decoy_fp / len(decoys)) * 100.0, 2),
    }


def run_benchmarks(sealed_dir: Path) -> dict[str, Any]:
    sources = compute_evaluated_source_hashes(PROJECT_ROOT)
    settings = PiLogSettings.from_env()
    prov = verify_upstream_baseline()
    sealed_hashes, contents = _verify_sealed_manifest(sealed_dir)
    tier1 = _run_tier1(contents, settings)
    tier2 = _run_tier2(contents, settings)
    tier3 = _run_tier3()
    gates = evaluate_ci_gates(tier1, tier2, tier3, upstream_verified=True)
    if set(gates.keys()) != set(EXPECTED_CI_GATES) or not all(gates.values()):
        failing = [k for k, v in gates.items() if not v]
        raise RuntimeError(f"CI gates failed: {failing}")

    if compute_evaluated_source_hashes(PROJECT_ROOT) != sources or verify_upstream_baseline() != prov:
        raise RuntimeError("Evaluated sources changed during evaluation")
    report = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "upstream_repo": prov.repo,
        "upstream_commit": prov.commit,
        "upstream_meta_sha256": prov.meta_sha256,
        "evaluated_source_hashes": sources,
        "sealed_dataset_sha256s": sealed_hashes,
        "ci_gates": gates,
        "tier1": tier1,
        "tier2": tier2,
        "tier3": tier3,
    }
    report["metrics_sha256"] = metrics_digest(report)
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    with NamedTemporaryFile(dir=METRICS_PATH.parent, delete=False) as tmp:
        tmp.write(serialized.encode())
    try:
        Path(tmp.name).replace(METRICS_PATH)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 3-tier sealed external benchmarks")
    parser.add_argument(
        "--sealed-dir",
        default=os.getenv("PI_LOG_SEALED_DIR", ""),
        help="Path to outside-repo sealed dataset directory containing MANIFEST.json",
    )
    args = parser.parse_args()
    if not args.sealed_dir:
        raise SystemExit("--sealed-dir or PI_LOG_SEALED_DIR is required")
    report = run_benchmarks(Path(args.sealed_dir))
    passed = sum(1 for v in report["ci_gates"].values() if v)
    print(f"Sealed benchmarks complete: {passed}/{len(report['ci_gates'])} CI gates PASSED.")


if __name__ == "__main__":
    main()
