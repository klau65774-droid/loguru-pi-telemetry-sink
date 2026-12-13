# REST API Contract — loguru-pi-telemetry-sink

All routes are served by FastAPI (`pi_telemetry_sink.api:create_app`) and locked byte-for-byte in `backend/docs/openapi.json`.

## 1. Architecture & Ports
- Backend Base URL: `http://127.0.0.1:8000`
- Frontend Dev URL: `http://127.0.0.1:5173` (proxy `/api` -> `http://127.0.0.1:8000`)
- OpenAPI Schema Export: `backend/docs/openapi.json`
- Health Check: `GET /health` -> `200 OK` `{"status": "ok"}`

## 2. Global Transport Guarantees
- **Request ID**: Every response (including CORS preflight, 4xx, and 5xx) carries `X-Request-Id`.
- **Body Size Cap**: Strict ASGI streaming byte cap (`PI_LOG_MAX_REQUEST_BYTES`, default `262144` bytes). Oversized or malformed `Content-Length` / chunked payloads return `413` or `400` cleanly without stack traces.
- **Strict RFC-8259 JSON**: Rejects `NaN`, `Infinity`, duplicate JSON keys, trailing bytes, non-UTF-8 sequences, and excessive nesting depth (`422` / `400`).
- **Error Envelope**: `{"error": {"code": "<CODE>", "message": "<SAFE_MESSAGE>", "request_id": "<ID>"}}`.

## 3. Locked Routes (8)

| Method | Route | Request Body | Response Schema |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | — | `HealthResponse` (`{"status": "ok"}`) |
| `GET` | `/api/v1/meta` | — | `MetaResponse` (service metadata, 282-file `Delgan/loguru@13c14660` provenance, live `PI_LOG_*` Pi 4B defaults, 15 redaction classes) |
| `GET` | `/api/v1/presets` | — | `PresetListResponse` (`8` deterministic Raspberry Pi 4B AI telemetry presets) |
| `POST` | `/api/v1/inspect/preset` | `{"preset_id": "<id>"}` | `InspectResponse` (unmodified `Delgan/loguru` vs hardened `PiTelemetrySink` side-by-side verdict, CRLF/ANSI sanitization, strict JSON, 15-class redaction, thermal/RAM shedding, trace) |
| `POST` | `/api/v1/inspect/custom` | `CustomInspectRequest` (`level`, `message`, `extra_json`, `ram_used_mb?`, `cpu_temp_c?`, `is_critical_safety_event?`, `title?`, `description?`) | `InspectResponse` |
| `POST` | `/api/v1/lab/simulate` | `LabSimulateRequest` (`stress`, `wal_ledger`) | `LabSimulateResponse` (Axis 1 thermal/RAM/ring-buffer burst sweep + Axis 2 interleaved SQLite WAL `synchronous=FULL` crash recovery, SHA-256 hash-chain audit & micro-batch commit reduction) |
| `POST` | `/api/v1/security/audit` | `SecurityAuditRequest` (`payload_text?`, `log_text`, `idempotency_key?`, `record_replay?`) | `SecurityAuditResponse` (anti-pickle / RFC-8259 gate, CRLF/ANSI log-injection detection, isolated `audit_sandbox` O(1) TTL replay fence, 15-class OOD full-span redaction) |
| `GET` | `/api/v1/benchmarks` | — | `BenchmarksResponse` (fail-closed provenance-verified 3-tier external blind metrics + verbatim 10 `ci_gates`) |

## 4. Non-Sensitive Environment Variables (`.env.example`)
`PI_LOG_TOTAL_RAM_MB`, `PI_LOG_OS_RESERVE_MB`, `PI_LOG_MAX_AI_RAM_MB`, `PI_LOG_THERMAL_WARN_C`, `PI_LOG_THERMAL_CRITICAL_C`, `PI_LOG_RING_CAPACITY`, `PI_LOG_MAX_RECORD_BYTES`, `PI_LOG_MAX_EXTRA_DEPTH`, `PI_LOG_MAX_EXTRA_KEYS`, `PI_LOG_WAL_BATCH_SIZE`, `PI_LOG_SQLITE_BUSY_TIMEOUT_MS`, `PI_LOG_MAX_REQUEST_BYTES`, `PI_LOG_REPLAY_TTL_SECONDS`, `PI_LOG_CORS_ORIGINS`, `PI_LOG_SEALED_DIR`.


## 5. Transport and preview details

- The JSON request envelope always uses strict admission. The custom inspector accepts explicit non-finite demo literals only within the `extra_json` string. Duplicate keys, overflow, trailing content and lone surrogates still fail validation. The published guard record always uses finite JSON values.
- The server replaces unsafe request IDs and returns the same identifier in error bodies and headers. HTTP framing failures use `400`, size violations `413`, invalid JSON or model validation `422`, unexpected errors `500` and unverified benchmark evidence `503`. Blocked serialization formats use `400`. A rejected preflight also returns a JSON envelope.
- `upstream.output_bytes` counts the actual probe output before public preview filtering. The preview removes the server directory and withholds unsafe custom output. The audit preview uses same-length masks in `sanitized_log_text` so span offsets remain usable. `redacted_log_text` uses category labels.
- If `PI_LOG_SEALED_DIR` is set, benchmark responses also require a live match to the sealed files. Otherwise the endpoint checks the saved evidence against the source tree, pinned upstream manifest and all gate computations.
