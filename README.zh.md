# loguru-pi-telemetry-sink

[English](README.md) | [简体中文](README.zh.md)

**基于未修改上游 [`Delgan/loguru`](https://github.com/Delgan/loguru)（`13c14660`，MIT）构建的树莓派 4B（4 GB RAM，Cortex-A72 ARM64）嵌入式 AI 遥测、日志注入防火墙与 SQLite WAL 断电安全审计引擎。**

## 为什么原生 `Delgan/loguru` 在边缘 AI 工作流中存在风险？
在 4 GB 内存、microSD 存储的树莓派 4B 本地 AI 推理与 Agent 场景中，原生 `loguru` 存在 5 个可复现工程缺陷：
1. **无界 `enqueue=True` 队列**：采用无界 `multiprocessing.SimpleQueue`，在 AI 异常堆栈突发时极易突破 3,072 MB AI 内存上限触发 OOM。
2. **零凭据与 PII 脱敏**：API Key、Bearer/JWT 令牌、WiFi PSK、MQTT 凭据与 PEM/JWK 私钥会明文落盘。
3. **日志注入与非 RFC-8259 JSON**：未经转义的 `\r\n` 与 ANSI 控制序列可伪造 `[CRITICAL]` 审计记录；`serialize=True` 会输出破坏严格 JSON 解析器的 `NaN`/`Infinity`。
4. **缺少 75 C / 80 C 温控降载**：在 Cortex-A72 高温降频期间仍持续全量格式化并刷盘 `TRACE`/`DEBUG` 噪音，加剧 microSD 闪存磨损。
5. **无断电可验证审计链**：普通文本日志在突发掉电时会丢失未刷盘尾数据，且缺乏防篡改 SHA-256 哈希链。

## 架构概览

```mermaid
flowchart LR
    In["边缘 AI 事件 + extra JSON"] --> Gov["温控 (75C/80C) 与 4 GB 内存治理器"]
    Gov -->|"CRITICAL / 安全联锁放行"| Dos["元数据预算守卫 (深度<=16, 键<=512, <=32 KB)"]
    Gov -->|"非关键日志降载"| Drop["受保护降载裁决"]
    Dos --> Fw["CRLF 与 ANSI 日志注入防火墙"]
    Fw --> Red["15 类 OOD 凭据全跨度脱敏器"]
    Red --> Ser["严格 RFC-8259 序列化 (allow_nan=False)"]
    Ser --> Ring["O(1) 有界环形缓冲区 (256 槽位)"]
    Ring -.->|"显式批量写入"| Wal["SQLite WAL (synchronous=FULL) SHA-256 哈希链"]
```

## 3 阶段外部盲测基准结果（100% 本地 CPU）

本次在 Windows 主机上运行。HDFS 比较上游内存输出和加固环形缓冲区保留的序列化字节数。压力实验模拟队列增长，WAL 实验通过子进程立即退出验证 SQLite 恢复。本轮没有测量树莓派实机温度、闪存写入量或物理断电行为。
所有指标均在仓外 SHA-256 校验的许可外部公开数据集上实测通过（`10/10` CI 门禁全绿，`metrics_sha256: a4a6ad15:36caabf6:0bbab181:959925d5:cb7dade5:b8f6e269:cae186d7:83eaa7c1`）：

| 阶段与外部数据集 | 指标 | 原生 `Delgan/loguru` | 加固后 `PiTelemetrySink` |
| :--- | :--- | :--- | :--- |
| **Tier 1**：[`honicky/hdfs-logs-encoded-blocks`](https://huggingface.co/datasets/honicky/hdfs-logs-encoded-blocks)（MIT，1,500 条块日志） | 缓冲事件数 / 序列化字节 | `1,500` 条内存记录 / `2,305,160 B` | **`256 / 256` 上限 / `123,420 B`**（`P95 = 0.191 ms`） |
| **Tier 1**：[`twinkle-ai/llama-4-eval-logs-and-scores`](https://huggingface.co/datasets/twinkle-ai/llama-4-eval-logs-and-scores)（MIT，中英双语评测） | 严格 RFC-8259 JSON 合法率 | `75.0%`（`6 / 8`） | **`100.0%`（`8 / 8`）** |
| **Tier 1**：[`HappyLite1/hl-hexcore-benchmark-logs`](https://huggingface.co/datasets/HappyLite1/hl-hexcore-benchmark-logs)（Apache-2.0，959 行） | ANSI / CRLF 清洗率 | `69.13%`（`663 / 959`） | **`100.0%`（`959 / 959`）** |
| **Tier 2**：[`deepset/prompt-injections`](https://huggingface.co/datasets/deepset/prompt-injections)（Apache-2.0，116 条注入测试） | 日志伪造 / ANSI 逃逸 | `60` 次泄漏 | **`0` 次泄漏**（`75C/80C 温控与 3072 MB 内存保护 = PASS`） |
| **Tier 3**：子进程 `os._exit(9)` 强杀 WAL 恢复 | 已提交恢复率与提交降幅 | SQLite 逐条提交 128 次 | **`100.0%`（`128 / 128`）** · **提交减少 `96.88%`**（`128 -> 4`） |
| **Tier 3**：Anti-Pickle 与严格 RFC-8259 准入门 | 恶意拦截 / 合法放行 | `—` | **`100.0%`（`13 / 13`）** 拦截 · **`100.0%`（`3 / 3`）** 放行 |
| **Tier 3**：15 类 OOD 凭据全跨度脱敏 | 密钥召回率 / 良性诱饵误报率 | 未测量 | **`100.0%`（`15 / 15`）** 召回 · **`0.0%`（`0 / 16`）** 误报 |

## Carbon Telemetry Deck 可观测性控制台（中英双语）

![遥测暗夜主从工位 1440（中文）](docs/screenshots/08_inspector_dark_1440_zh.png)
![温控压测与 SQLite WAL 实验台 1440（浅色中文）](docs/screenshots/09_stress_wal_light_1440_zh.png)

## 锁定 REST API（`8` 个端点）

| 方法 | 路由 | 用途 |
| :--- | :--- | :--- |
| `GET` | `/health` | 存活探针（`{"status": "ok"}`） |
| `GET` | `/api/v1/meta` | 282 文件 `Delgan/loguru` 溯源、Pi 4B 默认阈值与 15 类脱敏规则 |
| `GET` | `/api/v1/presets` | 获取 8 组确定性树莓派 4B 遥测与攻击预设 |
| `POST` | `/api/v1/inspect/preset` | 原生基线与加固引擎的逐预设并排对比裁决 |
| `POST` | `/api/v1/inspect/custom` | 自定义遥测、温控与内存压力实时探针 |
| `POST` | `/api/v1/lab/simulate` | 双轴压测扫描与真实子进程 `os._exit(9)` SQLite WAL 崩溃恢复实验 |
| `POST` | `/api/v1/security/audit` | Anti-Pickle、严格 RFC-8259 JSON、TTL 重放围栏与 15 类脱敏审计 |
| `GET` | `/api/v1/benchmarks` | Fail-Closed 溯源校验的 3 阶段外部盲测指标与 10 项 CI 门禁 |

## 3 步本地 CPU 快速启动

1. **创建 Python 虚拟环境并启动后端（`:8000`）**：
   ```powershell
   uv venv .venv --python 3.12
   uv pip install --python .venv\Scripts\python.exe -e .\backend pytest httpx ruff mypy pyarrow
   .\.venv\Scripts\python.exe -B -m uvicorn pi_telemetry_sink.api:create_app --factory --host 127.0.0.1 --port 8000
   ```
2. **构建并启动前端控制台（`:5173` 开发 / `:4173` 生产预览）**：
   ```powershell
   cd frontend
   npm install
   npm run build
   npm run preview
   ```
3. **运行完整校验与基准复现**：详见 [docs/USAGE_GUIDE.md](docs/USAGE_GUIDE.md)、[docs/API_CONTRACT.md](docs/API_CONTRACT.md)、[datasets/README.md](datasets/README.md) 与 [docs/AUDIT_AND_TEST_REPORT.md](docs/AUDIT_AND_TEST_REPORT.md)。

## 开源许可与上游致谢
- 本项目许可：[MIT](LICENSE)
- 上游基线：[`Delgan/loguru`](https://github.com/Delgan/loguru)（`Copyright (c) 2017 Delgan`，[MIT](backend/upstream_baseline/LICENSE)），以字节级未修改状态固定于 `backend/upstream_baseline/`（`282` 个文件，`925,323` 字节，`0` 个 `.pyc`）。
