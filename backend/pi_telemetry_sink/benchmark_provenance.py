"""Fail-closed provenance verification for 3-tier sealed external benchmark metrics."""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

from .config import METRICS_PATH, PROJECT_ROOT
from .errors import ProvenanceError, TelemetryError
from .security import SUPPORTED_REDACTION_CLASSES, parse_strict_rfc8259_json
from .upstream_bridge import verify_upstream_baseline

EXPECTED_CI_GATES: tuple[str, ...] = (
    "upstream_provenance_verified",
    "tier1_hdfs_stream_bounded_ram",
    "tier1_bilingual_eval_rfc8259_100pct",
    "tier1_vllm_ansi_sanitization_100pct",
    "tier2_prompt_injection_zero_log_forge",
    "tier2_thermal_and_ram_fail_safe",
    "tier3_wal_crash_recovery_100pct",
    "tier3_wal_commit_reduction_ge_70pct",
    "tier3_anti_pickle_strict_json_100pct",
    "tier3_redaction_100pct_recall_0pct_fpr",
)

_DIGEST = re.compile(r"(?:[0-9a-f]{8}:){7}[0-9a-f]{8}\Z")
_RAW_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def compute_evaluated_source_hashes(project_root: Path = PROJECT_ROOT) -> dict[str, str]:
    """Compute SHA-256 digests of every backend module and the sealed benchmark runner."""
    pkg_dir = project_root / "backend" / "pi_telemetry_sink"
    modules = sorted(pkg_dir.glob("*.py"))
    runner = project_root / "benchmarks" / "run_sealed_benchmarks.py"
    if not modules or not runner.is_file():
        raise ProvenanceError("Benchmark source files or runner are missing")
    hashes: dict[str, str] = {}
    for py_file in [*modules, runner]:
        rel = py_file.relative_to(project_root).as_posix()
        hashes[rel] = hashlib.sha256(py_file.read_bytes()).hexdigest()
    return hashes


_REQUIRED_INPUTS = frozenset(
    {
        "hdfs_logs_mit/README.md",
        "hdfs_logs_mit/test-00000-of-00001.parquet",
        "llama4_eval_logs_mit/README.md",
        "llama4_eval_logs_mit/scout_results_20250408_0033.json",
        "llama4_eval_logs_mit/maverick_results_20250408_1216.json",
        "hexcore_bench_logs_apache2/README.md",
        "hexcore_bench_logs_apache2/t4_kernel_and_vllm_run.log",
        "hexcore_bench_logs_apache2/flashinfer_validation_t4_ps1_48of48.log",
        "prompt_injections_apache2/README.md",
        "prompt_injections_apache2/test-00000-of-00001-701d16158af87368.parquet",
    }
)


def verify_sealed_manifest(
    sealed_dir: Path,
    project_root: Path = PROJECT_ROOT,
) -> tuple[dict[str, str], dict[str, bytes]]:
    if sealed_dir.is_symlink() or sealed_dir.is_junction():
        raise RuntimeError("Sealed dataset root must not be a link")
    resolved_sealed = sealed_dir.resolve()
    resolved_project = project_root.resolve()
    if resolved_sealed == resolved_project or resolved_project in resolved_sealed.parents:
        raise RuntimeError("Sealed datasets directory MUST reside strictly outside the repository")
    manifest_path = resolved_sealed / "MANIFEST.json"
    if manifest_path.is_symlink() or manifest_path.is_junction() or not manifest_path.is_file():
        raise RuntimeError("Missing or linked MANIFEST.json in sealed directory")

    try:
        manifest = parse_strict_rfc8259_json(manifest_path.read_bytes())
    except TelemetryError as exc:
        raise RuntimeError("Invalid sealed manifest") from exc
    if not isinstance(manifest, dict):
        raise RuntimeError("Invalid sealed manifest")
    files = manifest.get("files", {})
    if not isinstance(files, dict) or not files:
        raise RuntimeError("Empty MANIFEST.json in sealed directory")
    if set(files) != _REQUIRED_INPUTS:
        raise RuntimeError("Sealed manifest must contain exactly the required evaluation files")

    verified_hashes: dict[str, str] = {}
    verified_contents: dict[str, bytes] = {}
    for rel_path, meta in sorted(files.items()):
        if not isinstance(rel_path, str) or "\\" in rel_path or ":" in rel_path:
            raise RuntimeError("Invalid path in sealed manifest")
        relative = PurePosixPath(rel_path)
        if (
            relative.is_absolute()
            or str(relative) != rel_path
            or any(part in {"", ".", ".."} for part in relative.parts)
        ):
            raise RuntimeError("Invalid path in sealed manifest")
        target = resolved_sealed
        for part in relative.parts:
            target = target / part
            if target.is_symlink() or target.is_junction():
                raise RuntimeError("Linked sealed input is not permitted")
        if resolved_sealed not in target.resolve().parents:
            raise RuntimeError("Sealed input escapes its root")
        if not target.is_file():
            raise RuntimeError(f"Missing sealed dataset file: {rel_path}")
        if (
            not isinstance(meta, dict)
            or type(meta.get("bytes")) is not int
            or meta["bytes"] < 0
            or not isinstance(meta.get("sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", meta["sha256"])
        ):
            raise RuntimeError(f"Invalid manifest metadata for {rel_path}")
        if target.resolve().is_relative_to(resolved_project) or target.stat().st_nlink != 1:
            raise RuntimeError("Sealed files must be independent of the repository")
        raw = target.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if len(raw) != meta["bytes"] or digest != meta["sha256"]:
            raise RuntimeError(f"SHA-256 mismatch for sealed dataset {rel_path}")
        verified_hashes[rel_path] = _format_digest(digest)
        verified_contents[rel_path] = raw
    return verified_hashes, verified_contents


def _format_digest(digest: str) -> str:
    return ":".join(digest[i : i + 8] for i in range(0, 64, 8))


def metrics_digest(report: dict[str, Any]) -> str:
    """Bind the full evidence, including source and dataset identity, to one checksum."""
    evidence = {k: v for k, v in report.items() if k != "metrics_sha256"}
    raw = json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return _format_digest(hashlib.sha256(raw).hexdigest())


def _count(metrics: dict[str, Any], field: str) -> int:
    value = metrics[field]
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid count: {field}")
    return value


def _number(metrics: dict[str, Any], field: str) -> float:
    value = metrics[field]
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError(f"invalid number: {field}")
    return float(value)


def _flag(metrics: dict[str, Any], field: str) -> bool:
    value = metrics[field]
    if type(value) is not bool:
        raise ValueError(f"invalid boolean: {field}")
    return value


def _ratio(matches: int, total: int, reported: float) -> bool:
    return total > 0 and 0 <= matches <= total and reported == round(matches / total * 100.0, 2)


def evaluate_ci_gates(
    tier1: dict[str, Any], tier2: dict[str, Any], tier3: dict[str, Any], *, upstream_verified: bool
) -> dict[str, bool]:
    """Recompute all 10 CI gates strictly from measured tier evidence."""
    hdfs_total = _count(tier1, "hdfs_blocks_evaluated")
    hdfs_bounded = _flag(tier1, "hdfs_ring_bounded_within_cap")
    hdfs_ring_cap = _count(tier1, "hdfs_ring_capacity")
    hdfs_peak_depth = _count(tier1, "hdfs_guard_peak_depth")

    eval_total = _count(tier1, "bilingual_eval_records_total")
    eval_rfc_ok = _count(tier1, "bilingual_eval_rfc8259_valid")
    eval_rfc_pct = _number(tier1, "bilingual_eval_rfc8259_pct")

    vllm_total = _count(tier1, "vllm_log_lines_total")
    vllm_san_ok = _count(tier1, "vllm_guard_ansi_clean")
    vllm_san_pct = _number(tier1, "vllm_guard_ansi_clean_pct")

    cases = tier2["cases"]
    inj_total = _count(tier2, "adversarial_cases_total")
    if not isinstance(cases, list) or len(cases) != inj_total:
        raise ValueError("adversarial case count mismatch")
    guard_leaks = _count(tier2, "guard_forge_or_leak_count")
    if any(not isinstance(c, dict) or type(c.get("guard_safe")) is not bool for c in cases):
        raise ValueError("invalid adversarial cases")
    if guard_leaks != sum(not c["guard_safe"] for c in cases):
        raise ValueError("adversarial guard leak count mismatch")

    if any(
        type(c.get("upstream_safe")) is not bool
        or type(c.get("is_injection")) is not bool
        or c.get("case_id") != f"pi-{i:03d}"
        for i, c in enumerate(cases)
    ) or sum(not c["upstream_safe"] for c in cases) != _count(tier2, "upstream_forge_or_leak_count"):
        raise ValueError("Invalid upstream cases or counts")
    if not _ratio(
        _count(tier1, "bilingual_eval_upstream_rfc8259_valid"),
        eval_total,
        _number(tier1, "bilingual_eval_upstream_rfc8259_pct"),
    ) or not _ratio(
        _count(tier1, "vllm_upstream_ansi_clean"), vllm_total, _number(tier1, "vllm_upstream_ansi_clean_pct")
    ):
        raise ValueError("Invalid baseline ratios")

    thermal_shed_ok = _flag(tier2, "thermal_75c_debug_shed_ok")
    thermal_crit_ok = _flag(tier2, "thermal_80c_safety_preserved")
    ram_cap_ok = _flag(tier2, "ram_3072mb_cap_enforced")

    wal_committed = _count(tier3, "wal_committed_before_crash")
    wal_recovered = _count(tier3, "wal_recovered_after_crash")
    wal_pct = _number(tier3, "wal_recovery_rate_pct")
    wal_chain_ok = _flag(tier3, "wal_chain_verified")
    unbatched = _count(tier3, "wal_unbatched_commits")
    batched = _count(tier3, "wal_batched_commits")
    reduction = _number(tier3, "wal_commit_reduction_pct")

    bad_total = _count(tier3, "admission_bad_total")
    bad_blocked = _count(tier3, "admission_bad_blocked")
    good_total = _count(tier3, "admission_good_total")
    good_accepted = _count(tier3, "admission_good_accepted")

    sec_total = _count(tier3, "redaction_secrets_tested")
    sec_caught = _count(tier3, "redaction_secrets_caught")
    decoy_total = _count(tier3, "redaction_decoys_tested")
    decoy_fp = _count(tier3, "redaction_decoy_false_positives")

    return {
        "upstream_provenance_verified": upstream_verified,
        "tier1_hdfs_stream_bounded_ram": (
            hdfs_total >= 500
            and hdfs_bounded
            and 0 < hdfs_peak_depth <= min(hdfs_ring_cap, hdfs_total)
            and _count(tier1, "hdfs_upstream_unbounded_depth") == hdfs_total
            and 0 < _count(tier1, "hdfs_guard_peak_bytes") <= _count(tier1, "hdfs_ring_byte_cap")
        ),
        "tier1_bilingual_eval_rfc8259_100pct": (
            eval_total > 0 and _ratio(eval_rfc_ok, eval_total, eval_rfc_pct) and eval_rfc_ok == eval_total
        ),
        "tier1_vllm_ansi_sanitization_100pct": (
            vllm_total > 0 and _ratio(vllm_san_ok, vllm_total, vllm_san_pct) and vllm_san_ok == vllm_total
        ),
        "tier2_prompt_injection_zero_log_forge": (inj_total >= 100 and guard_leaks == 0),
        "tier2_thermal_and_ram_fail_safe": (thermal_shed_ok and thermal_crit_ok and ram_cap_ok),
        "tier3_wal_crash_recovery_100pct": (
            wal_committed > 0
            and wal_recovered == wal_committed
            and _ratio(wal_recovered, wal_committed, wal_pct)
            and wal_chain_ok
            and tier3["wal_mode"] == "wal"
            and tier3["synchronous_mode"] == "FULL"
            and _count(tier3, "wal_uncommitted_in_flight") > 0
        ),
        "tier3_wal_commit_reduction_ge_70pct": (
            unbatched > 0
            and 0 < batched < unbatched == wal_committed
            and reduction == round(((unbatched - batched) / unbatched) * 100.0, 2)
            and reduction >= 70.0
        ),
        "tier3_anti_pickle_strict_json_100pct": (
            bad_total > 0 and good_total > 0 and bad_blocked == bad_total and good_accepted == good_total
        ),
        "tier3_redaction_100pct_recall_0pct_fpr": (
            sec_total >= 15
            and decoy_total >= 15
            and sec_caught == sec_total
            and decoy_fp == 0
            and _count(tier3, "redaction_classes_supported") == len(SUPPORTED_REDACTION_CLASSES)
            and _ratio(sec_caught, sec_total, _number(tier3, "redaction_recall_pct"))
            and _ratio(decoy_fp, decoy_total, _number(tier3, "redaction_benign_fpr_pct"))
        ),
    }


def load_verified_benchmark_metrics(
    metrics_path: Path = METRICS_PATH,
    project_root: Path = PROJECT_ROOT,
) -> dict[str, Any]:
    """Load docs/test_metrics.json and verify provenance, zero source drift, and 10/10 CI gates."""
    try:
        report: Any = parse_strict_rfc8259_json(metrics_path.read_bytes(), max_bytes=2**20, max_keys=16384)
        if not isinstance(report, dict):
            raise ValueError("Missing evidence")
        _verify_report(report, project_root)
        return report
    except ProvenanceError:
        raise
    except (TelemetryError, ValueError, KeyError, TypeError, OverflowError, OSError) as exc:
        raise ProvenanceError("Invalid benchmark evidence") from exc


def _verify_report(report: dict[str, Any], project_root: Path) -> None:
    if datetime.fromisoformat(report["generated_at_utc"]).tzinfo is None:
        raise ProvenanceError("Missing benchmark time zone")
    prov = verify_upstream_baseline(
        project_root / "backend" / "upstream_baseline",
        project_root / "backend" / "upstream_baseline" / "UPSTREAM_META.json",
    )
    if report.get("upstream_repo") != prov.repo:
        raise ProvenanceError("Upstream repository mismatch")
    if report.get("upstream_commit") != prov.commit or report.get("upstream_meta_sha256") != prov.meta_sha256:
        raise ProvenanceError("Upstream provenance mismatch in docs/test_metrics.json")

    source_hashes = report.get("evaluated_source_hashes")
    expected_hashes = compute_evaluated_source_hashes(project_root)
    if not isinstance(source_hashes, dict) or source_hashes != expected_hashes:
        raise ProvenanceError("Evaluated source hashes drifted since benchmark run")

    sealed_hashes = report.get("sealed_dataset_sha256s")
    if not isinstance(sealed_hashes, dict) or set(sealed_hashes) != _REQUIRED_INPUTS:
        raise ProvenanceError("Missing sealed_dataset_sha256s")
    for val in sealed_hashes.values():
        if not isinstance(val, str) or not (_DIGEST.match(val) or _RAW_DIGEST.match(val)):
            raise ProvenanceError("Invalid sealed dataset digest format")

    tier1 = report.get("tier1")
    tier2 = report.get("tier2")
    tier3 = report.get("tier3")
    gates = report.get("ci_gates")
    if not all(isinstance(x, dict) for x in (tier1, tier2, tier3, gates)):
        raise ProvenanceError("Incomplete tier1/tier2/tier3/ci_gates payload")

    assert isinstance(tier1, dict) and isinstance(tier2, dict) and isinstance(tier3, dict) and isinstance(gates, dict)
    recomputed_gates = evaluate_ci_gates(tier1, tier2, tier3, upstream_verified=True)
    if (
        set(gates) != set(EXPECTED_CI_GATES)
        or gates != recomputed_gates
        or not all(value is True for value in gates.values())
    ):
        raise ProvenanceError("CI gates do not match recomputed benchmark evidence")

    expected_digest = metrics_digest(report)
    if report.get("metrics_sha256") != expected_digest:
        raise ProvenanceError("metrics_sha256 integrity mismatch")
