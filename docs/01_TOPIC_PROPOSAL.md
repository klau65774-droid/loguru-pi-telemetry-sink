# Topic Proposal — Raspberry Pi 4B Embedded AI Workflow Portfolio

## 1. Portfolio Zero-Overlap Audit
Prior repositories and local workspaces audited for strict domain orthogonality:
- Workflow DAG / task queue: `huey-pi-ai-workflow` (`coleifer/huey`)
- Safety-interlocked FSM: `statemachine-pi-safety-fsm` (`fgmacedo/python-statemachine`)
- Retry & circuit-breaker: `tenacity-pi-edge-resilience` (`jd/tenacity`)
- Bounded edge cache: `cachetools-pi-edge-cache` (`tkem/cachetools`)
- Async event bus: `pyee-pi-event-bus` (`jfhbrook/pyee`)
- Embedded document store: `tinydb-pi-edge-store` (`msiemens/tinydb`)
- Policy expression sandbox: `simpleeval-pi-policy-sandbox` (`danthedeckie/simpleeval`)
- Schema contract validation gate: `schema-pi-contract-gate` (`keleshev/schema`)

**Uncovered Critical Pi 4B Gap**: **Structured Edge AI Observability, Telemetry Buffering, Log-Injection Firewall & Crash-Durable Forensic Audit Sink**.

## 2. Indie Candidates Evaluated (`owner.type == "User"`, Pure-Python, `< 3 MB`, Active `>= 2025-01-01`)

| Candidate | Owner Type | Stars | Repo Size (non-`.git`) | License | Last Pushed | Pi 4B Embedded AI Fit & Reproducible Upstream Gaps |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`Delgan/loguru`** *(Selected)* | `User` | 24,190 | `1.55 MB` (`1,585 KB`) | `MIT` | `2026-12-12` | **Highest impact & zero overlap**: pure-Python stdlib-only core (`1,770` passing baseline tests). Upstream `enqueue=True` allocates unbounded `SimpleQueue` (OOM risk on 4 GB RAM), leaks raw API keys/PII, permits CRLF/ANSI log forging & non-RFC-8259 `NaN`/`Infinity` JSON serialization, lacks thermal verbosity shedding (`75C/80C`), and writes unindexed flat files vulnerable to SD-card wear and power-loss corruption. |
| `crdoconnor/strictyaml` | `User` | 1,627 | `1.14 MB` | `MIT` | `2025-05-23` | Strong YAML schema validator, but overlaps partially with `schema-pi-contract-gate` and relies on `ruamel.yaml` + `python-dateutil` runtime dependencies. |
| `sloria/environs` | `User` | 1,368 | `1.07 MB` | `MIT` | `2026-12-10` | Clean env parser, but narrow runtime scope (startup config parsing only) vs continuous runtime AI workflow telemetry & audit persistence. |

## 3. Selected Project: `loguru-pi-telemetry-sink`
- **Upstream Base**: `Delgan/loguru` @ commit `13c146603d470072029c4aa9c70b78bb861e9bcb` (`MIT`).
- **Hardened Pi 4B Enhancements**:
  1. **4 GB Memory & Bounded Ring Buffer**: Enforces `4096 MB` total / `1024 MB` OS reserve / `3072 MB` AI RAM cap with O(1) bounded drop-oldest ring telemetry queue instead of unbounded `SimpleQueue`.
  2. **75C / 80C Thermal-Adaptive Verbosity Governor**: Dynamically sheds `TRACE`/`DEBUG` (at `75C` warn) and non-critical `INFO` (at `80C` critical) while preserving `WARNING`/`ERROR`/`CRITICAL` and critical safety audit events.
  3. **Log-Injection Firewall & Strict RFC-8259 Serialization**: Neutralizes CRLF line-forging and ANSI escape injection, blocks pickle gadgets, and enforces RFC-8259 JSON (`allow_nan=False`, duplicate-key/depth/byte caps).
  4. **15-Class OOD Secret & PII Redactor**: Deterministic full-span redaction (`100%` recall, `0%` benign decoy FPR) before any sink or SQLite WAL persistence.
  5. **Crash-Durable SQLite WAL (`synchronous=FULL`) Hash-Chained Audit Ledger**: Micro-batched WAL persistence reducing microSD commits by `>= 70%` with `100%` committed crash recovery and SHA-256 tamper-evident log chaining.

## 4. Permissive External Public Datasets (Outside-Repo Sealed)
- `honicky/hdfs-logs-encoded-blocks` (`MIT`) — real HDFS system log block sequences (`test-00000-of-00001.parquet`).
- `twinkle-ai/llama-4-eval-logs-and-scores` (`MIT`) — bilingual EN/ZH LLM evaluation logs.
- `HappyLite1/hl-hexcore-benchmark-logs` (`Apache-2.0`) — real LLM/kernel inference runtime logs.
- `deepset/prompt-injections` (`Apache-2.0`) — adversarial prompt injection + benign payloads for Tier 2 log-forging & admission testing.
