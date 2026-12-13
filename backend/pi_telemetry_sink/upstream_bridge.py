"""Read-only provenance verifier and isolated baseline runner for Delgan/loguru."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any

from .config import UPSTREAM_DIR, UPSTREAM_META_PATH
from .errors import ProvenanceError

_IMPORT_LOCK = Lock()
_PINNED_META_SHA256 = "c603765e13d19ea113a1a3f589f9eddbe35651805273e52390a014c441b625c9"


@dataclass(frozen=True)
class UpstreamProvenance:
    """Verified metadata about the unmodified Delgan/loguru baseline."""

    repo: str
    commit: str
    license: str
    file_count: int
    total_bytes: int
    meta_sha256: str


@dataclass(frozen=True)
class UpstreamProbeResult:
    """Verbatim output from unmodified Delgan/loguru on an edge telemetry event."""

    logged_output: str
    output_bytes: int
    contains_raw_newline_injection: bool
    contains_raw_ansi_escape: bool
    emitted_non_rfc8259_nan: bool
    plaintext_secret_leaked: bool
    unbounded_queue_risk: bool
    error: str | None


def verify_upstream_baseline(
    upstream_dir: Path = UPSTREAM_DIR,
    meta_path: Path = UPSTREAM_META_PATH,
) -> UpstreamProvenance:
    """Verify byte-exact SHA-256, Git blob SHA-1, and 0 .pyc invariants on upstream_baseline."""
    if not upstream_dir.is_dir() or not meta_path.is_file():
        raise ProvenanceError("Upstream baseline directory or UPSTREAM_META.json is missing")

    pyc_hits = list(upstream_dir.rglob("*.pyc")) + list(upstream_dir.rglob("__pycache__"))
    if pyc_hits:
        raise ProvenanceError(f"Upstream baseline must contain 0 .pyc/__pycache__ artifacts: {pyc_hits[0].name}")

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ProvenanceError("Malformed UPSTREAM_META.json") from exc

    if not isinstance(meta, dict) or meta.get("meta_sha256") != _PINNED_META_SHA256:
        raise ProvenanceError("Upstream metadata differs from the pinned manifest")
    files = meta.get("files")
    if not isinstance(files, dict) or not files:
        raise ProvenanceError("UPSTREAM_META.json files map is empty")

    actual_files: set[str] = set()
    for path in upstream_dir.rglob("*"):
        if path.is_symlink() or path.is_junction():
            raise ProvenanceError("Linked upstream entries are not permitted")
        if path.is_file() and path != meta_path:
            actual_files.add(path.relative_to(upstream_dir).as_posix())
    expected_files = set(files.keys())
    if actual_files != expected_files:
        raise ProvenanceError("Upstream file set mismatch")

    total_bytes = 0
    for rel, spec in files.items():
        if not isinstance(spec, dict):
            raise ProvenanceError("Invalid upstream file descriptor")
        target = upstream_dir / rel
        data = target.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()
        blob_sha1 = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()
        if len(data) != spec.get("bytes") or sha256 != spec.get("sha256") or blob_sha1 != spec.get("git_blob_sha1"):
            raise ProvenanceError(f"Upstream file integrity check failed: {rel}")
        total_bytes += len(data)

    if meta.get("file_count") != len(files) or meta.get("total_bytes") != total_bytes:
        raise ProvenanceError("Upstream manifest count or size mismatch")
    core = {
        "upstream_commit": meta.get("upstream_commit"),
        "upstream_repo": meta.get("upstream_repo"),
        "upstream_license": meta.get("upstream_license"),
        "file_count": len(files),
        "total_bytes": total_bytes,
        "files": files,
    }
    expected_meta_sha256 = hashlib.sha256(
        json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if expected_meta_sha256 != meta.get("meta_sha256"):
        raise ProvenanceError("UPSTREAM_META.json meta_sha256 mismatch")

    return UpstreamProvenance(
        repo=str(meta["upstream_repo"]),
        commit=str(meta["upstream_commit"]),
        license=str(meta["upstream_license"]),
        file_count=len(files),
        total_bytes=total_bytes,
        meta_sha256=expected_meta_sha256,
    )


@contextmanager
def _no_bytecode() -> Any:
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        yield
    finally:
        sys.dont_write_bytecode = prev


def load_upstream_loguru(upstream_dir: Path = UPSTREAM_DIR) -> Any:
    """Import unmodified upstream loguru package without generating .pyc files."""
    verify_upstream_baseline(upstream_dir, upstream_dir / "UPSTREAM_META.json")
    pkg_init = upstream_dir / "loguru" / "__init__.py"
    mod_name = "_upstream_loguru_baseline"
    with _IMPORT_LOCK, _no_bytecode():
        if mod_name in sys.modules:
            return sys.modules[mod_name]
        spec = importlib.util.spec_from_file_location(
            mod_name,
            str(pkg_init),
            submodule_search_locations=[str(upstream_dir / "loguru")],
        )
        if spec is None or spec.loader is None:
            raise ProvenanceError("Unable to load upstream loguru module spec")
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(mod_name, None)
            raise
        return module


def run_upstream_probe(
    *,
    level: str,
    message: str,
    extra: dict[str, Any] | None = None,
    serialize: bool = True,
    secret_hints: tuple[str, ...] = (),
) -> UpstreamProbeResult:
    """Run an isolated unmodified Delgan/loguru logger instance and capture raw output defects."""
    mod = load_upstream_loguru()
    buf = io.StringIO()
    isolated = mod._Logger(
        core=mod._Core(),
        exception=None,
        depth=0,
        record=False,
        lazy=False,
        colors=False,
        raw=False,
        capture=True,
        patchers=[],
        extra=dict(extra or {}),
    )
    handler_id = isolated.add(buf, level="TRACE", serialize=serialize, colorize=False, catch=False)
    err: str | None = None
    try:
        isolated.log(level.upper(), "{msg}", msg=message)
    except Exception:
        err = "Upstream probe failed"
    finally:
        isolated.remove(handler_id)

    output = buf.getvalue()
    # In serialize=True, JSON encodes \n as \\n, but raw ANSI escapes (\u001b) and NaN/Infinity leak verbatim
    has_raw_newline = ("\n" in message or "\r" in message) and (
        not serialize or "\\n" in output or "\\r" in output
    )
    has_raw_ansi = ("\x1b[" in message) or ("\\u001b[" in output) or ("\x1b[" in output)
    has_nan = any(tok in output for tok in (": NaN", ": Infinity", ": -Infinity", "[NaN", "[Infinity"))
    leaked = any(s in output for s in secret_hints if s)
    return UpstreamProbeResult(
        logged_output=output,
        output_bytes=len(output.encode("utf-8", errors="replace")),
        contains_raw_newline_injection=has_raw_newline,
        contains_raw_ansi_escape=has_raw_ansi,
        emitted_non_rfc8259_nan=has_nan,
        plaintext_secret_leaked=leaked,
        unbounded_queue_risk=True,
        error=err,
    )
