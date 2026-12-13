# External Sealed Benchmark Datasets — `loguru-pi-telemetry-sink`

All external benchmark datasets are stored strictly **outside the repository** in a sealed external directory (configured via `PI_LOG_SEALED_DIR`) and verified via `MANIFEST.json` SHA-256 digests before evaluation. No raw dataset files are committed to Git.

## Verified Permissive-Licensed Sources

| Bundle Directory | Upstream Dataset | License | Role in 3-Tier Evaluation |
| :--- | :--- | :--- | :--- |
| `hdfs_logs_mit/` | [`honicky/hdfs-logs-encoded-blocks`](https://huggingface.co/datasets/honicky/hdfs-logs-encoded-blocks) (`test-00000-of-00001.parquet`, 57,507 rows) | `MIT` | **Tier 1**: Real HDFS system log block streaming throughput, bounded ring-queue memory cap (`<= 3072 MB` AI RAM budget), and SQLite WAL micro-batch commit reduction (`>= 70%`). |
| `llama4_eval_logs_mit/` | [`twinkle-ai/llama-4-eval-logs-and-scores`](https://huggingface.co/datasets/twinkle-ai/llama-4-eval-logs-and-scores) (`scout` & `maverick` eval logs) | `MIT` | **Tier 1**: Real bilingual EN/ZH LLM evaluation telemetry JSON ingestion, strict RFC-8259 numeric fidelity, and structured sink audit parity. |
| `hexcore_bench_logs_apache2/` | [`HappyLite1/hl-hexcore-benchmark-logs`](https://huggingface.co/datasets/HappyLite1/hl-hexcore-benchmark-logs) (`t4_kernel_and_vllm_run.log`, `flashinfer_validation_t4_ps1_48of48.log`) | `Apache-2.0` | **Tier 1 & Tier 2**: Real LLM inference engine logs containing raw ANSI color escapes & streamed JSON lines to verify ANSI/CRLF sanitization without corrupting valid telemetry. |
| `prompt_injections_apache2/` | [`deepset/prompt-injections`](https://huggingface.co/datasets/deepset/prompt-injections) (`test-00000-of-00001-701d16158af87368.parquet`, 116 rows) | `Apache-2.0` | **Tier 2**: Real adversarial prompt-injection + benign inputs combined with CRLF/ANSI log-forging wrappers, `NaN`/`Infinity` JSON traps, nesting bombs, and pickle-gadget probes. |

## Tier 3 Synthetic OOD Security & Crash-Recovery Suite
- **15-Class OOD Credential Redaction**: Synthetic keys across 15 credential/PII classes are generated **programmatically at runtime** (zero static token literals stored in source or fixtures) alongside `>= 15` benign decoys (UUID4, SHA-256 hashes, ISO-8601 timestamps, 11-digit order IDs, benign `Bearer` prose, etc.), targeting **100% exact full-span recall** and **0% benign false-positive rate**.
- **SQLite WAL Crash Recovery**: Real subprocess `os._exit(9)` interruption tests on SQLite WAL (`synchronous=FULL`) verifying **100% committed record recovery** and intact SHA-256 hash-chain verification.

The harness consumes exactly the ten named files including each bundle README. It validates the manifest outside the repository and benchmarks the verified bytes. Tiers 1 and 2 use the external inputs. Tier 3 uses locally generated security cases and real temporary SQLite files. The SHA-256 checksum binds the complete saved evidence except the checksum itself. For release provenance, retain a trusted copy of the external manifest independently.

## Reproduction
1. Set `PI_LOG_SEALED_DIR` to your external sealed dataset directory containing the verified files and `MANIFEST.json`.
2. Run:
   ```powershell
   .\.venv\Scripts\python.exe benchmarks\run_sealed_benchmarks.py --sealed-dir "$env:PI_LOG_SEALED_DIR"
   ```
