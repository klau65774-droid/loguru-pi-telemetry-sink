# Usage Guide — `loguru-pi-telemetry-sink`

## 1. Overview
`loguru-pi-telemetry-sink` wraps unmodified `Delgan/loguru` (`13c14660`, MIT) inside a hardened Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64) runtime featuring:
- **4 GB Memory Cap & O(1) Bounded Ring Buffer**: Enforces `PI_LOG_MAX_AI_RAM_MB=3072` (reserving `1024 MB` for Raspberry Pi OS) and replaces unbounded `SimpleQueue` growth with a bounded `deque` (`PI_LOG_RING_CAPACITY=256`).
- **75 C / 80 C Thermal-Adaptive Governor**: Automatically sheds `TRACE`/`DEBUG` chatter at `>= 75 C` and non-critical `INFO` at `>= 80 C` while preserving `WARNING`/`ERROR`/`CRITICAL` and critical safety-interlock telemetry (`is_critical_safety_event=True`).
- **Log-Injection Firewall & Strict RFC-8259 Serialization**: Neutralizes CRLF/Unicode line breaks and ANSI terminal escape sequences (`\x1b[...]`), blocks pickle binary/base64 gadgets and `!!python/` YAML tags, and guarantees strict RFC-8259 JSON (`allow_nan=False`).
- **15-Class OOD Credential & PII Redactor**: Masks WiFi PSKs, MQTT URIs, JWT/Bearer/Basic tokens, PEM/JWK private keys, and cloud/API keys (`100%` exact full-span recall, `0%` benign decoy FPR).
- **SQLite WAL (`synchronous=FULL`) Hash-Chained Audit Ledger**: Micro-batches commits (`PI_LOG_WAL_BATCH_SIZE=32`) with `100%` committed recovery in the subprocess experiment and SHA-256 chain verification.

## 2. Local Quickstart (CPU-Only)

### Backend (`:8000`)
```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -e .\backend pytest httpx ruff mypy pyarrow
$env:PI_LOG_SEALED_DIR = "<path-to-outside-repo-sealed-datasets>"
.\.venv\Scripts\python.exe -B -m uvicorn pi_telemetry_sink.api:create_app --factory --host 127.0.0.1 --port 8000
```

### Frontend (`:5173` dev or `:4173` production preview)
```powershell
cd frontend
npm install
npm run build
npm run preview
```

## 3. Running Verification Gates
```powershell
# Static checks & strict typing
.\.venv\Scripts\ruff.exe check --config backend\pyproject.toml backend tests\backend benchmarks
.\.venv\Scripts\mypy.exe --strict backend\pi_telemetry_sink

# Backend unit, security, WAL crash recovery & contract tests
.\.venv\Scripts\python.exe -B -m pytest tests\backend -v

# Frontend contract & production build
cd frontend
npm test
npm run build
```

## 4. Reproducing 3-Tier Sealed Benchmarks
Place the permissive external datasets (`honicky/hdfs-logs-encoded-blocks`, `twinkle-ai/llama-4-eval-logs-and-scores`, `HappyLite1/hl-hexcore-benchmark-logs`, `deepset/prompt-injections`) with `MANIFEST.json` strictly outside the repository and run:
```powershell
.\.venv\Scripts\python.exe -B benchmarks\run_sealed_benchmarks.py --sealed-dir "$env:PI_LOG_SEALED_DIR"
```


## 5. Operational limits and upgrades

Keep the unauthenticated workbench on loopback. Access from other hosts requires a separate authenticated boundary. The replay fence is process-local and uses bounded FIFO eviction. A key leaves protection at expiry, eviction or process restart. Only admitted payloads can reserve keys.

The revised ledger digest includes the message and redaction count. Archive existing ledgers with their original verifier and a trusted copy of the terminal digest before switching. Start a new ledger for the revised format. A legacy chain will fail the new check. Retain a trusted head separately to detect tail removal or wholesale chain replacement. The simulator uses temporary databases.

The optional browser check uses a local Playwright installation resolvable by Node, Chromium, and the built frontend served by the preview proxy with the API running. From the repository root run `node frontend/tests/console-smoke.cjs`. Set `BROWSER_BIN` for an existing Chromium executable, `PREVIEW_PORT` for a custom preview port, or `REFRESH_CONSOLE_SCREENSHOTS=1` to recapture the documentation screenshots.
