# loguru-pi-telemetry-sink

[English](README.md) | [简体中文](README.zh.md)

**Hardened Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64) embedded AI telemetry, log-injection firewall, and crash-durable SQLite WAL audit sink built atop unmodified [`Delgan/loguru`](https://github.com/Delgan/loguru) (`13c14660`, MIT).**

## Why Upstream `Delgan/loguru` Breaks on Edge AI Workflows
On a 4 GB Raspberry Pi 4B running local AI inference and agent workflows over microSD storage, unmodified `loguru` exposes five failure modes:
1. **Unbounded `enqueue=True` Queue**: `multiprocessing.SimpleQueue` grows without a memory or slot cap, risking OOM kills when AI workloads approach the 3,072 MB ceiling.
2. **Zero Secret / PII Redaction**: API keys, Bearer/JWT tokens, WiFi PSKs, MQTT URIs, and PEM/JWK keys are written verbatim into logs and serialized JSON.
3. **Log Injection & Non-RFC-8259 JSON**: Raw `\r\n` / ANSI escapes forge fake `[CRITICAL]` records, while `serialize=True` emits invalid RFC-8259 `NaN` / `Infinity` floats.
4. **No 75 C / 80 C Thermal Governor**: At Cortex-A72 thermal throttling, `loguru` keeps formatting and flushing `TRACE`/`DEBUG` chatter onto microSD flash.
5. **Unindexed Flat Files**: Power-loss brownouts drop trailing buffered writes and leave no tamper-evident SHA-256 audit chain.

## Architecture

```mermaid
flowchart LR
    In["Edge AI Event + extra JSON"] --> Gov["Thermal (75C/80C) & 4 GB RAM Governor"]
    Gov -->|"CRITICAL / Safety Bypass"| Dos["Metadata Budget Guard (Depth <= 16, Keys <= 512, <= 32 KB)"]
    Gov -->|"Shed Non-Critical Chatter"| Drop["Protected Shed Verdict"]
    Dos --> Fw["CRLF & ANSI Log-Injection Firewall"]
    Fw --> Red["15-Class OOD Secret Redactor"]
    Red --> Ser["Strict RFC-8259 Serializer (allow_nan=False)"]
    Ser --> Ring["O(1) Bounded Ring Buffer (256 slots)"]
    Ring -.->|"Explicit batch append"| Wal["SQLite WAL (synchronous=FULL) SHA-256 Hash Chain"]
```

## Verified 3-Tier Sealed External Benchmark Results

The CPU run used a Windows host. The HDFS comparison measures serialized bytes retained by an in-memory upstream sink and the guarded ring. The stress lab models queue growth. WAL recovery uses a separate SQLite experiment with abrupt process exit. Board temperatures, flash writes and physical power cuts were outside this run.
All metrics are measured 100% locally on CPU from outside-repo SHA-256-verified datasets (`10/10` CI gates passed, `metrics_sha256: a4a6ad15:36caabf6:0bbab181:959925d5:cb7dade5:b8f6e269:cae186d7:83eaa7c1`):

| Tier & External Dataset | Metric | Unmodified `Delgan/loguru` | Hardened `PiTelemetrySink` |
| :--- | :--- | :--- | :--- |
| **Tier 1**: [`honicky/hdfs-logs-encoded-blocks`](https://huggingface.co/datasets/honicky/hdfs-logs-encoded-blocks) (MIT, 1,500 blocks) | Buffered Events / Serialized Bytes | `1,500` in memory / `2,305,160 B` | **`256 / 256` cap / `123,420 B`** (`P95 = 0.191 ms`) |
| **Tier 1**: [`twinkle-ai/llama-4-eval-logs-and-scores`](https://huggingface.co/datasets/twinkle-ai/llama-4-eval-logs-and-scores) (MIT, EN/ZH evals) | Strict RFC-8259 JSON Validity | `75.0%` (`6 / 8`) | **`100.0%` (`8 / 8`)** |
| **Tier 1**: [`HappyLite1/hl-hexcore-benchmark-logs`](https://huggingface.co/datasets/HappyLite1/hl-hexcore-benchmark-logs) (Apache-2.0, 959 lines) | ANSI / CRLF Clean Serialization | `69.13%` (`663 / 959`) | **`100.0%` (`959 / 959`)** |
| **Tier 2**: [`deepset/prompt-injections`](https://huggingface.co/datasets/deepset/prompt-injections) (Apache-2.0, 116 cases) | Log Forge / ANSI Leaks | `60` leaks | **`0` leaks** (`thermal 75C/80C & RAM 3072 MB fail-safe = PASS`) |
| **Tier 3**: Subprocess `os._exit(9)` Crash WAL | Committed Recovery & Commit Reduction | 128 single-row SQLite commits | **`100.0%` (`128 / 128`)** · **`96.88%`** fewer commits (`128 -> 4`) |
| **Tier 3**: Anti-Pickle & Strict RFC-8259 Gate | Hostile Block / Clean Accept | `—` | **`100.0%` (`13 / 13`)** blocked · **`100.0%` (`3 / 3`)** accepted |
| **Tier 3**: 15-Class OOD Secret Redaction | Secret Recall / Benign Decoy FPR | Unmeasured | **`100.0%` (`15 / 15`)** recall · **`0.0%` (`0 / 16`)** FPR |

## Apple HIG Observability Console

![Telemetry Inspector Dark 1440](docs/screenshots/01_inspector_dark_1440.png)
![Stress and WAL Lab 1440](docs/screenshots/03_stress_wal_lab_1440.png)

## Locked REST API (`8` Routes)

| Method | Route | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Liveness probe (`{"status": "ok"}`) |
| `GET` | `/api/v1/meta` | Verified 282-file `Delgan/loguru` provenance, Pi 4B defaults, and 15 redaction classes |
| `GET` | `/api/v1/presets` | List 8 deterministic Raspberry Pi 4B telemetry & attack presets |
| `POST` | `/api/v1/inspect/preset` | Side-by-side upstream vs hardened inspection for a preset |
| `POST` | `/api/v1/inspect/custom` | Interactive custom telemetry & thermal/RAM stress probe |
| `POST` | `/api/v1/lab/simulate` | Dual-axis burst sweep + real subprocess `os._exit(9)` SQLite WAL crash recovery |
| `POST` | `/api/v1/security/audit` | Anti-pickle, strict RFC-8259 JSON, TTL replay fence, CRLF/ANSI & 15-class redaction |
| `GET` | `/api/v1/benchmarks` | Fail-closed provenance-verified 3-tier benchmark metrics & 10 CI gates |

## 3-Step CPU-Local Quickstart

1. **Create Python environment & start backend (`:8000`)**:
   ```powershell
   uv venv .venv --python 3.12
   uv pip install --python .venv\Scripts\python.exe -e .\backend pytest httpx ruff mypy pyarrow
   .\.venv\Scripts\python.exe -B -m uvicorn pi_telemetry_sink.api:create_app --factory --host 127.0.0.1 --port 8000
   ```
2. **Build & launch frontend console (`:5173` dev / `:4173` preview)**:
   ```powershell
   cd frontend
   npm install
   npm run build
   npm run preview
   ```
3. **Verify static, test, and benchmark gates**: See [docs/USAGE_GUIDE.md](docs/USAGE_GUIDE.md), [docs/API_CONTRACT.md](docs/API_CONTRACT.md), [datasets/README.md](datasets/README.md), and [docs/AUDIT_AND_TEST_REPORT.md](docs/AUDIT_AND_TEST_REPORT.md).

## License & Upstream Attribution
- Project License: [MIT](LICENSE)
- Upstream Baseline: [`Delgan/loguru`](https://github.com/Delgan/loguru) (`Copyright (c) 2017 Delgan`, [MIT](backend/upstream_baseline/LICENSE)), pinned unmodified under `backend/upstream_baseline/` (`282` files, `925,323` bytes, `0` `.pyc`).
