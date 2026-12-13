# Independent security, API and console audit

## Executive verdict

**CONDITIONAL** · 2026-12-13 · CPU-local Windows x64 verification

The corrected implementation passed the requested engineering checks and all ten recomputed benchmark gates. **Hold unrestricted publication under a literal zero-PII policy.** The immutable upstream package manifest includes one author email, also present in the bundled wheel. No exception was assumed and the baseline was left intact. The existing workspace rules also quote a prohibited proxy-port example. Neither value is reproduced here.

The audit covers the current worktree and built artifacts. It does not certify earlier Git history or deployed copies. Real board thermals, peak process RSS, storage wear, physical power loss and actual GPU hardware execution remain unmeasured.

## Upstream baseline and benchmark provenance

| Check | Evidence |
| --- | --- |
| Pinned upstream | `Delgan/loguru`, MIT, `13c146603d470072029c4aa9c70b78bb861e9bcb` |
| Baseline files | 282/282 files, 925,323 bytes. Byte lengths, SHA-256, Git blob SHA-1 and index entries match. No missing or extra files. |
| Baseline metadata | `c603765e13d19ea113a1a3f589f9eddbe35651805273e52390a014c441b625c9` |
| Cleanliness | Zero `.pyc` and zero `__pycache__`. No staged or unstaged baseline diff. The upstream suite ran on a disposable copy. |
| External data | The initial environment had no configured sealed root. The matching project bundle outside the checkout contained exactly ten required files. Every length and digest matched its manifest and all ten hashes matched the pre-audit report. No raw dataset was copied into the checkout. |
| Evaluated sources | 13 backend modules plus one runner, 14/14 current SHA-256 values matched, zero drift. LF attributes pin the evaluated files and exports. |
| Fresh run | `2026-12-13T06:18:59.276569+00:00` in `docs/test_metrics.json` |
| Evidence digest | `a4a6ad15:36caabf6:0bbab181:959925d5:cb7dade5:b8f6e269:cae186d7:83eaa7c1` |
| API lock | 8/8 Markdown method, path and success-model triples matched. Live sorted JSON equaled `backend/docs/openapi.json` byte for byte, 53,011 bytes, SHA-256 `16f7c346109b1202c496af05b971c4439758ba0fa04fb72c3479bee1961d152b`. Request bodies and success content definitions matched the original lock. |

The runner checks the external manifest before evaluation and consumes those verified bytes. Its checksum now covers source identity, dataset hashes, provenance, time, gates and tiers. The service repeats the external verification when a sealed root is configured. Without that setting it validates saved evidence against local code, upstream and recomputed gates. These unkeyed digests require an independently trusted reference to resist replacement of both data and checksums.

### CI gate results

| Gate | Result | Measured evidence |
| --- | --- | --- |
| `upstream_provenance_verified` | PASS | 282 file matches |
| `tier1_hdfs_stream_bounded_ram` | PASS | 1,500 blocks. Upstream captured 2,305,160 B. Guard peak 256/256 slots, 123,420 serialized B within 8,388,608 B. Upstream and guard p95 were 0.069 and 0.191 ms. Guard p99 was 0.235 ms. |
| `tier1_bilingual_eval_rfc8259_100pct` | PASS | Upstream 6/8, guard 8/8 including two synthetic numeric probes |
| `tier1_vllm_ansi_sanitization_100pct` | PASS | Upstream 663/959, guard 959/959. Log probes use at most 512 characters per line. |
| `tier2_prompt_injection_zero_log_forge` | PASS | 60 injection and 56 benign rows, 60 upstream and zero guarded log-forging or escape failures |
| `tier2_thermal_and_ram_fail_safe` | PASS | Warning shed, critical safety preservation and RAM cap all exercised with supplied sensor values |
| `tier3_wal_crash_recovery_100pct` | PASS | WAL, FULL, 128/128 committed rows, seven pending rows excluded. Recovered chain matched the independent single-commit chain. |
| `tier3_wal_commit_reduction_ge_70pct` | PASS | 128 individual SQLite commits versus four batches, 96.88% fewer commits |
| `tier3_anti_pickle_strict_json_100pct` | PASS | 13/13 invalid inputs blocked, 3/3 valid admitted |
| `tier3_redaction_100pct_recall_0pct_fpr` | PASS | 15/15 exact synthetic secret spans, 0/16 benign false positives |

These percentages apply to the measured cases. The first tier compares a real Loguru in-memory sink with the ring. The stress lab models upstream queue growth. The second tier measures log safety, independent of model behavior. The third tier combines runtime-generated probes with SQLite subprocess exit. Commit counts do not establish physical write amplification.

## Findings and repairs

| Severity | Component | Status | Details |
| --- | --- | --- | --- |
| High | Structured redaction | Fixed | The credential preset retained a secret under a metadata key. The engine now uses field and JWK context, merges partially overlapping spans, checks boundaries after escaped controls, and rejects normalized key collisions. Public audit previews mask spans without changing offsets. |
| High | SQLite ledger | Fixed | Editing the stored message or redaction count previously passed verification. Canonical links bind every data column. Writers reserve the transaction before head selection and roll back failed batches. WAL and FULL are checked on open. |
| High | JSON and serialization | Fixed | Escaped lone surrogates in keys and values, scalar float overflow, excessive integer length, byte-encoded YAML tags and encoded pickle streams after JSON unescaping are covered. The custom inspector previously retried with a permissive parser after a non-finite literal. Only explicit demonstration constants in the inner string retain that exception. Transport and persisted guard JSON stay strict. |
| High | Framing and API errors | Fixed | Signed or ambiguous lengths, contradictory framing and length mismatch now fail. A bounded byte buffer checks all HTTP methods before appending. Unsafe request IDs are replaced. CORS denial, 404, 405, validation and unexpected errors use the JSON envelope. OpenAPI declares the returned ID and error schema. |
| High | Benchmark integrity | Fixed | Incomplete manifests, changed identities, integer-valued flags, internally inconsistent figures, duplicate keys and consistently failed gates now fail closed. Checks include linked inputs, dataset names, sizes, hashes and source changes during a run. |
| High | Public artifacts | Fixed in owned outputs | An inspector screenshot and API preview exposed a server path. Public previews retain only the file name. Seven screenshots were recaptured. Static credential-shaped samples in tests and benchmarks were replaced by generated data. |
| Medium | Replay and controls | Fixed | Every key previously scanned all entries. Lookup now checks one normalized key and at most one FIFO eviction. Invalid payloads cannot reserve keys. C1, next-line and control handling were extended. |
| Medium | Ring and simulator | Fixed | Truncated events retained the full original message in the ring. Slots now retain the bounded serialized message. HDFS peaks are captured before later workloads. The child reports actual commits. The stress loop now exercises its safety flag. |
| Medium | Packaging and import | Fixed | Installed packages now resolve the included upstream tree. Concurrent import is serialized. A failed import cannot leave the partially initialized module registered. |
| Medium | Console and motion | Fixed | Benchmark failure no longer prevents the inspector loading. Superseded responses, stale verdicts and pending custom timers are cleared. Queue risk is neutral or adverse. The glider transitions only transform. Status text and pipeline details wrap, theme shadows resolve and active number animations honor reduced motion. |
| Release | Immutable metadata | Open | One upstream author-contact field conflicts with a zero-PII distribution. Workspace instructions separately contain a prohibited numeric example. Resolve publication scope before release. |

The application is a local unauthenticated workbench. Keep the loopback deployment or supply authentication and request throttling at a trusted boundary. Review covered CORS, input budgets, parameterized SQL, subprocess arguments, React text rendering, unsafe deserialization, errors, package contents and evidence integrity. No external vulnerability-feed or dependency-advisory clearance is claimed.

The revised WAL digest is incompatible with legacy chains. Preserve old ledgers, the old verifier and a trusted terminal digest. Begin a fresh ledger for this format. Without a trusted head, a standalone chain cannot prove the absence of tail truncation or a complete rewrite. Replay state is local to one process and bounded by TTL, capacity and process lifetime.

## Verification commands and observed results

PowerShell commands below use repository-relative paths. The external root was selected for this process after checking its manifest. The first pytest attempt used an inaccessible system temp directory. The isolated scratch directory and disabled pytest cache resolved the permissions issue without skipping tests. The first upstream run had 315 setup errors. Its successful rerun is recorded below.

```powershell
New-Item -ItemType Directory -Path .cache/audit | Out-Null
$env:TMPDIR=$env:TEMP=$env:TMP=(Resolve-Path -LiteralPath .cache/audit).Path
$env:PYTHONDONTWRITEBYTECODE="1"
$env:PYTEST_ADDOPTS="-p no:cacheprovider"
$env:MYPY_CACHE_DIR=".cache/audit/mypy"
$env:RUFF_CACHE_DIR=".cache/audit/ruff"
# PI_LOG_SEALED_DIR points to the verified external bundle.

.venv\Scripts\python.exe -B backend\scripts\export_openapi.py
.venv\Scripts\python.exe -B benchmarks\run_sealed_benchmarks.py --sealed-dir $env:PI_LOG_SEALED_DIR
.venv\Scripts\ruff.exe check --config backend\pyproject.toml backend tests\backend benchmarks
.venv\Scripts\mypy.exe --strict backend\pi_telemetry_sink
.venv\Scripts\python.exe -B -m pytest tests\backend -v
.venv\Scripts\python.exe -B -m build --no-isolation --wheel --outdir .cache/audit/wheel backend

Copy-Item -LiteralPath backend/upstream_baseline -Destination .cache/audit/upstream -Recurse
Push-Location .cache/audit/upstream
..\..\..\.venv\Scripts\python.exe -B -m pytest -q tests --tb=line
Pop-Location

Push-Location frontend
npm.cmd test
npm.cmd run build
Pop-Location
git diff --exit-code -- backend/upstream_baseline
git diff --cached --exit-code -- backend/upstream_baseline
git diff --check
```

| Check | Final observation |
| --- | --- |
| OpenAPI export and sealed runner | 8 routes, 10/10 gates. Recomputed hashes also matched independently after execution. |
| Ruff and strict mypy | Clean, 13 Python modules type-checked |
| Project pytest | 36 passed on Python 3.12.15. One Starlette warning about the HTTP test client dependency. |
| Upstream pytest on disposable copy | 1,754 passed, 71 skipped, zero errors |
| Wheel | 302 archive entries. Extracted distribution loaded the baseline, verified all 282 files and produced probe output. This check covers the bundled upstream path. The benchmark endpoint still requires its source tree and metrics. |
| Vitest | 9 tests in two files passed. The command launcher used the Windows executable shim because script execution was restricted. |
| TypeScript and Vite | `tsc --noEmit && vite build` succeeded, 1,623 modules transformed |
| Git | No protected-tree changes and no whitespace errors. Git warned that the user-wide ignore file was inaccessible. |

### Browser and privacy checks

The existing default API listener was left untouched. A disposable supervisor ran these commands on two available loopback ports with `VITE_API_TARGET` pointing at the isolated backend. `PREVIEW_PORT` selected the same preview in the smoke test. The browser executable and Playwright module search path were supplied by environment variables. The supervisor and browser profiles were temporary.

```powershell
.venv\Scripts\python.exe -B -m uvicorn pi_telemetry_sink.api:create_app --app-dir backend --factory --host 127.0.0.1 --port $apiPort --no-access-log
# Frontend working directory
node node_modules/vite/bin/vite.js preview --host 127.0.0.1 --port $env:PREVIEW_PORT --strictPort
# Repository root
$env:REFRESH_CONSOLE_SCREENSHOTS="1"
node frontend/tests/console-smoke.cjs
```

| Chromium 159 viewport | Motion | Result |
| --- | --- | --- |
| 1440 × 900 | Default | Four views passed, dark and light themes, persisted theme on reload and all three tables |
| 768 × 900 | Default | Four views passed, no page overflow, tab selection and glider alignment checked |
| 375 × 900 | Reduced | Four views passed, zero transition duration. Simulated benchmark 503 left the inspector operational. A failed inspection cleared prior verdicts. |

Browser assertions covered keyboard navigation, both inert drawers, focusable named table regions, tab controls without `aria-controls`, safe tab switches, the rejection probe, and absence of page errors. Source inspection confirmed pre-React theme initialization, `light-dark()`, `translate3d`, `will-change` and reduced-motion handling. Computed transition durations and layout were tested. No photometric first-frame or hardware compositor trace was collected.

The text scan enumerated `git ls-files --cached --others --exclude-standard` plus `frontend/dist` and checked drive and home paths, emails, phone patterns, proxy examples and credential formats. Credential detector matches were reviewed against their source. Generated variables and interpolation templates contain no usable token literal. No local absolute path or static token was found in owned publishable outputs. The immutable upstream email and workspace rule example are the two disclosed exceptions to whole-tree hygiene. The seven regenerated browser captures are in `docs/screenshots/`. All disposable artifacts under `.cache/audit/` were removed after verification. The other durable outputs are `backend/docs/openapi.json`, `docs/test_metrics.json` and `frontend/tests/console-smoke.cjs`.


### Cleanup

After resolving the target against the workspace and checking all descendants for links, `git clean -ndX -- .cache/audit` showed that only the ignored scratch tree and its otherwise empty parent were involved. `git clean -fdX -- .cache/audit` removed them. `Test-Path -LiteralPath .cache/audit` returned `False`.
