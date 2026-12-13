"""Fail-closed provenance verification tests for docs/test_metrics.json."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from pi_telemetry_sink.benchmark_provenance import (
    EXPECTED_CI_GATES,
    load_verified_benchmark_metrics,
    metrics_digest,
    verify_sealed_manifest,
)
from pi_telemetry_sink.config import METRICS_PATH, PROJECT_ROOT
from pi_telemetry_sink.errors import ProvenanceError


def test_live_sealed_metrics_pass_all_10_ci_gates() -> None:
    report = load_verified_benchmark_metrics(METRICS_PATH, PROJECT_ROOT)
    assert set(report["ci_gates"].keys()) == set(EXPECTED_CI_GATES)
    assert all(report["ci_gates"].values())
    assert report["tier3"]["redaction_recall_pct"] == 100.0
    assert report["tier3"]["redaction_benign_fpr_pct"] == 0.0
    assert report["tier3"]["wal_recovery_rate_pct"] == 100.0


def test_tampered_source_or_metrics_fails_closed(tmp_path: Path) -> None:
    shadow = tmp_path / "repo"
    shutil.copytree(PROJECT_ROOT / "backend", shadow / "backend")
    (shadow / "benchmarks").mkdir()
    shutil.copy2(
        PROJECT_ROOT / "benchmarks" / "run_sealed_benchmarks.py",
        shadow / "benchmarks" / "run_sealed_benchmarks.py",
    )
    (shadow / "docs").mkdir()
    shutil.copy2(METRICS_PATH, shadow / "docs" / "test_metrics.json")

    # Sanity: exact copy passes
    loaded = load_verified_benchmark_metrics(shadow / "docs" / "test_metrics.json", shadow)
    assert all(loaded["ci_gates"].values())

    # 1. Tamper a backend file -> drift detected
    target_py = shadow / "backend" / "pi_telemetry_sink" / "errors.py"
    target_py.write_text(target_py.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")
    with pytest.raises(ProvenanceError, match="drifted"):
        load_verified_benchmark_metrics(shadow / "docs" / "test_metrics.json", shadow)

    # Restore file and tamper metrics_sha256
    shutil.copy2(PROJECT_ROOT / "backend" / "pi_telemetry_sink" / "errors.py", target_py)
    doc = json.loads((shadow / "docs" / "test_metrics.json").read_text(encoding="utf-8"))
    doc["metrics_sha256"] = "00000000:" * 7 + "00000000"
    (shadow / "docs" / "test_metrics.json").write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ProvenanceError, match="integrity mismatch"):
        load_verified_benchmark_metrics(shadow / "docs" / "test_metrics.json", shadow)


@pytest.mark.parametrize("case", ["identity", "type", "missing", "ratio", "wal", "gate", "digest", "duplicate"])
def test_inconsistent_evidence_is_never_served(tmp_path: Path, case: str) -> None:
    report = json.loads(METRICS_PATH.read_bytes())
    if case == "identity":
        report["upstream_repo"] = "unexpected"
    elif case == "type":
        report["ci_gates"][EXPECTED_CI_GATES[0]] = 1
    elif case == "missing":
        report["sealed_dataset_sha256s"].popitem()
    elif case == "ratio":
        report["tier3"]["redaction_recall_pct"] = 0.0
    elif case == "wal":
        report["tier3"]["wal_batched_commits"] = 0
        report["tier3"]["wal_commit_reduction_pct"] = 100.0
    elif case == "gate":
        report["tier2"]["thermal_75c_debug_shed_ok"] = False
        report["ci_gates"]["tier2_thermal_and_ram_fail_safe"] = False
    elif case == "digest":
        key = next(iter(report["sealed_dataset_sha256s"]))
        report["sealed_dataset_sha256s"][key] = "0" * 64
    if case != "digest":
        report["metrics_sha256"] = metrics_digest(report)
    payload = json.dumps(report)
    if case == "duplicate":
        payload = '{"ci_gates": {},' + payload[1:]
    path = tmp_path / "metrics.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(ProvenanceError):
        load_verified_benchmark_metrics(path)


def test_manifest_rejects_inside_project_and_mismatched_bytes(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="outside"):
        verify_sealed_manifest(PROJECT_ROOT)
    root = tmp_path / "sealed"
    root.mkdir()
    report = json.loads(METRICS_PATH.read_bytes())
    files = {}
    for key, digest in report["sealed_dataset_sha256s"].items():
        target = root / key
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(b"")
        files[key] = {"bytes": 0, "sha256": digest.replace(":", "")}
    manifest = root / "MANIFEST.json"
    manifest.write_text(json.dumps({"files": files}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        verify_sealed_manifest(root, tmp_path / "project")
    files["../escape"] = files.pop(next(iter(files)))
    manifest.write_text(json.dumps({"files": files}), encoding="utf-8")
    with pytest.raises(RuntimeError):
        verify_sealed_manifest(root, tmp_path / "project")
