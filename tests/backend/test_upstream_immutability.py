"""Tests guaranteeing byte-exact immutability of Delgan/loguru upstream_baseline."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from pi_telemetry_sink.config import UPSTREAM_DIR, UPSTREAM_META_PATH
from pi_telemetry_sink.upstream_bridge import load_upstream_loguru, run_upstream_probe, verify_upstream_baseline


def test_upstream_baseline_verified_and_zero_pyc() -> None:
    prov = verify_upstream_baseline(UPSTREAM_DIR, UPSTREAM_META_PATH)
    assert prov.repo == "Delgan/loguru"
    assert prov.commit == "13c146603d470072029c4aa9c70b78bb861e9bcb"
    assert prov.license == "MIT"
    assert prov.file_count == 282
    assert prov.total_bytes == 925323
    assert list(UPSTREAM_DIR.rglob("*.pyc")) == []
    assert list(UPSTREAM_DIR.rglob("__pycache__")) == []


def test_loading_and_probing_upstream_leaves_zero_pyc(tmp_path: Path) -> None:
    _ = tmp_path
    mod = load_upstream_loguru(UPSTREAM_DIR)
    assert hasattr(mod, "logger")
    probe = run_upstream_probe(
        level="INFO",
        message="hello\r\nforged\x1b[31m",
        extra={"bad": float("nan")},
        serialize=True,
    )
    assert probe.contains_raw_newline_injection is True
    assert probe.contains_raw_ansi_escape is True
    assert probe.emitted_non_rfc8259_nan is True
    assert list(UPSTREAM_DIR.rglob("*.pyc")) == []
    assert Path(sys.executable).exists()


def test_every_tracked_blob_matches_upstream_manifest() -> None:
    root = UPSTREAM_DIR.parents[1]
    if not (root / ".git").exists():
        # A source archive carries the manifest but no Git index.
        verify_upstream_baseline()
        return
    output = subprocess.check_output(  # noqa: S603
        ["git", "ls-files", "--stage", "--", "backend/upstream_baseline"],  # noqa: S607
        cwd=root,
        text=True,
        encoding="utf-8",
    )
    index = {path: info.split()[1] for info, path in (row.split("\t") for row in output.splitlines())}
    for name, spec in json.loads(UPSTREAM_META_PATH.read_bytes())["files"].items():
        path = UPSTREAM_DIR / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == spec["sha256"]
        assert index[path.relative_to(root).as_posix()] == spec["git_blob_sha1"]
