export type Lang = "en" | "zh";

export interface PresetCopy {
  title: string;
  category: string;
  description: string;
}

export const PRESET_ZH_MAP: Record<string, PresetCopy> = {
  "nominal-edge-vlm-inference": {
    title: "常规 Cortex-A72 VLM 推理遥测",
    category: "常规",
    description: "健康树莓派 4B 推理遥测（内存 1640 MB，温度 58.2 °C，全部管道放行）。",
  },
  "crlf-ansi-log-forging": {
    title: "CRLF + ANSI 日志注入伪造",
    category: "注入",
    description: "不可信工具输出尝试通过 CRLF 伪造 CRITICAL 审计记录并注入 ANSI 终端重置序列。",
  },
  "oom-secret-leak-openai-aws": {
    title: "异常堆栈凭据泄漏（OpenAI + AWS + WiFi）",
    category: "脱敏",
    description: "详细推理异常将 API Key、AWS 访问密钥与 WiFi PSK 明文泄漏到日志输出。",
  },
  "nan-infinity-sensor-trap": {
    title: "非 RFC-8259 NaN / Infinity 传感器陷阱",
    category: "RFC-8259",
    description: "损坏的 IMU/NPU 传感器遥测输出 NaN 与 Infinity 浮点数，破坏严格 JSON 解析器。",
  },
  "thermal-warn-76c-debug-shed": {
    title: "高温预警（76.5 °C）DEBUG 噪音降载",
    category: "温控",
    description: "Cortex-A72 达到 76.5 °C 预警区间，自动降载非关键 DEBUG 日志以降低 microSD 写入。",
  },
  "thermal-critical-82c-safety-preserve": {
    title: "高温临界（82.0 °C）安全联锁旁路放行",
    category: "温控",
    description: "在 82.0 °C 临界限频下，标记为安全联锁的 CRITICAL 遥测无损旁路保留。",
  },
  "ram-cap-3250mb-ring-guard": {
    title: "4 GB 内存预算守卫（> 3072 MB AI 上限）",
    category: "内存",
    description: "AI 负载达 3250 MB（超 3072 MB 上限），自动降载非关键 INFO 心跳以保护 1 GB OS 预留。",
  },
  "deep-nesting-dos-payload": {
    title: "深层嵌套 DoS 元数据炸弹（深度 > 16）",
    category: "DoS",
    description: "恶意 21 层嵌套 extra 对象在序列化前被 O(1) 深度预算守卫拦截。",
  },
};

export interface Dictionary {
  brandTitle: string;
  brandSubPrefix: string;
  tabs: {
    inspector: string;
    lab: string;
    security: string;
    benchmarks: string;
  };
  chips: {
    ramLabel: string;
    ramCapSuffix: string;
    thermalLabel: string;
    ringLabel: string;
    slotsSuffix: string;
    ciGatesLabel: string;
  };
  nav: {
    ariaTablist: string;
    switchToLight: string;
    switchToDark: string;
    switchLangAria: string;
    langButton: string;
  };
  inspector: {
    railHeader: string;
    filterPlaceholder: string;
    collapseRail: string;
    expandRail: string;
    customProbeBtn: string;
    emptyFilterTitle: string;
    emptyFilterReset: string;
    evaluating: string;
    loadingSkeleton: string;
    retry: string;
    stages: Record<string, string>;
    stageStatus: Record<string, string>;
    upstreamTitle: string;
    guardTitle: string;
    verdictStatus: Record<string, string>;
    tags: {
      crlfInjection: string;
      rawAnsiEscape: string;
      nonRfc8259Nan: string;
      plaintextSecretLeak: string;
      unboundedQueue: string;
      ringPrefix: string;
      redactedPrefix: string;
    };
    copy: string;
    copied: string;
    noOutputEmitted: string;
    forensicDrawerTitle: string;
    bytesUnit: string;
    customForm: {
      level: string;
      ramUsed: string;
      cpuTemp: string;
      message: string;
      extraJson: string;
      safetyBypass: string;
    };
  };
  lab: {
    railHeader: string;
    title: string;
    subtitle: string;
    runBtn: string;
    runningBtn: string;
    eventsPerStep: string;
    peakTemp: string;
    peakRam: string;
    committedWal: string;
    batchSize: string;
    inFlightNote: string;
    axis1Title: string;
    boundedBadge: string;
    exceededBadge: string;
    thermalGovernorTitle: string;
    warnMarker: string;
    critMarker: string;
    ringBufferTitle: string;
    guardRingPrefix: string;
    cappedSuffix: string;
    upstreamQueuePrefix: string;
    unboundedLabel: string;
    shedLabel: string;
    evictedLabel: string;
    axis2Title: string;
    recoveredSuffix: string;
    walModeLabel: string;
    commitReductionLabel: string;
    crashSurvivalLabel: string;
    unbatchedToBatched: (unbatched: number, batched: number) => string;
    inFlightRolledBack: (n: number) => string;
    headShaLabel: string;
    chainVerifiedLabel: string;
    sweepTitle: string;
    totalEventsLabel: string;
    memoryCapLabel: string;
    tableAria: string;
    cols: {
      step: string;
      temp: string;
      ram: string;
      thermalState: string;
      upstreamQueue: string;
      guardRing: string;
      shed: string;
    };
    emptyPrompt: string;
  };
  security: {
    title: string;
    subtitle: string;
    runBtn: string;
    runningBtn: string;
    payloadLabel: string;
    logStreamLabel: string;
    replayKeyLabel: string;
    recordReplayLabel: string;
    nonRfcTrapBtn: string;
    admissionTitle: string;
    admitted: string;
    pickleBlocked: string;
    rejected: string;
    crlfNeutralized: string;
    ansiStripped: string;
    redactedOutputTitle: string;
    maskedSuffix: string;
    classesHeader: string;
  };
  benchmarks: {
    title: string;
    subtitlePrefix: string;
    subtitleSuffix: string;
    gatesPassedSuffix: string;
    loading: string;
    failedPrefix: string;
    comparisonAria: string;
    gatesAria: string;
    cols: {
      tierDataset: string;
      metric: string;
      baseline: string;
      hardened: string;
      ciGate: string;
      status: string;
    };
    rows: {
      hdfs: string;
      hdfsMetric: (n: string) => string;
      bilingual: string;
      bilingualMetric: string;
      vllm: string;
      vllmMetric: string;
      injections: string;
      injectionsMetric: (n: string) => string;
      wal: string;
      walMetric: string;
      redaction: string;
      redactionMetric: string;
      unbounded: string;
      cap: string;
      leaks: string;
      individualCommits: string;
      fewerCommits: string;
      notMeasured: string;
      recall: string;
      fpr: string;
    };
    pass: string;
    fail: string;
    metricsShaLabel: string;
  };
}

export const DICTIONARIES: Record<Lang, Dictionary> = {
  en: {
    brandTitle: "Loguru Pi Telemetry Sink",
    brandSubPrefix: "Pi 4B 4 GB · Delgan/loguru@",
    tabs: {
      inspector: "Inspector",
      lab: "Stress & WAL",
      security: "Security",
      benchmarks: "Benchmarks",
    },
    chips: {
      ramLabel: "RAM",
      ramCapSuffix: "MB CAP",
      thermalLabel: "THERMAL",
      ringLabel: "RING",
      slotsSuffix: "SLOTS",
      ciGatesLabel: "CI GATES",
    },
    nav: {
      ariaTablist: "Telemetry console views",
      switchToLight: "Switch to light theme",
      switchToDark: "Switch to dark theme",
      switchLangAria: "Switch interface language",
      langButton: "中文",
    },
    inspector: {
      railHeader: "PI 4B PRESETS",
      filterPlaceholder: "Filter scenarios...",
      collapseRail: "Collapse preset rail",
      expandRail: "Expand preset rail",
      customProbeBtn: "Custom Event Probe",
      emptyFilterTitle: "No presets match your filter",
      emptyFilterReset: "Reset filter",
      evaluating: "Evaluating...",
      loadingSkeleton: "Inspecting telemetry pipeline...",
      retry: "Retry",
      stages: {
        thermal_and_ram_governor: "Thermal & RAM",
        dos_budget_guard: "DoS Budget",
        injection_firewall: "Log Firewall",
        redaction_15class: "15-Class Redact",
        strict_rfc8259_serialize: "RFC-8259 JSON",
      },
      stageStatus: {
        PASSED: "PASSED",
        SANITIZED: "SANITIZED",
        REDACTED: "REDACTED",
        SHED: "SHED",
        BLOCKED: "BLOCKED",
      },
      upstreamTitle: "Unmodified Delgan/loguru",
      guardTitle: "Hardened PiTelemetrySink",
      verdictStatus: {
        VULNERABLE: "VULNERABLE",
        PASSED: "PASSED",
        SHED_PROTECTED: "SHED_PROTECTED",
        "OUTPUT ONLY": "OUTPUT ONLY",
        FAILED: "FAILED",
      },
      tags: {
        crlfInjection: "CRLF Injection",
        rawAnsiEscape: "Raw ANSI Escape",
        nonRfc8259Nan: "Non-RFC-8259 NaN/Inf",
        plaintextSecretLeak: "Plaintext Secret Leak",
        unboundedQueue: "Unbounded SimpleQueue",
        ringPrefix: "Ring",
        redactedPrefix: "Redacted",
      },
      copy: "Copy",
      copied: "Copied",
      noOutputEmitted: "No serialized output emitted",
      forensicDrawerTitle: "Raw Forensic Metadata & SHA-256 Digest",
      bytesUnit: "bytes",
      customForm: {
        level: "Level",
        ramUsed: "AI RAM Used (MB)",
        cpuTemp: "Cortex-A72 Temp (°C)",
        message: "Telemetry Message",
        extraJson: "Extra JSON Payload",
        safetyBypass: "Critical Safety Event Bypass",
      },
    },
    lab: {
      railHeader: "DUAL-AXIS LAB CONFIG",
      title: "Cortex-A72 Thermal Burst & SQLite WAL Crash Lab",
      subtitle:
        "Axis 1 verifies bounded O(1) ring telemetry under thermal/RAM pressure; Axis 2 runs real subprocess os._exit(9) WAL recovery.",
      runBtn: "Run Dual-Axis Lab",
      runningBtn: "Simulating...",
      eventsPerStep: "Events per Step",
      peakTemp: "Peak Cortex-A72 Temp (°C)",
      peakRam: "Peak AI RAM (MB)",
      committedWal: "Committed WAL Records",
      batchSize: "Micro-Batch Size",
      inFlightNote: "Uncommitted in-flight: 7 · Crash signal: os._exit(9)",
      axis1Title: "Axis 1: Thermal Governor & 256-Slot O(1) Ring Buffer",
      boundedBadge: "BOUNDED O(1)",
      exceededBadge: "EXCEEDED",
      thermalGovernorTitle: "75°C / 80°C Thermal Governor",
      warnMarker: "75°C WARN",
      critMarker: "80°C CRIT",
      ringBufferTitle: "256-Slot O(1) Ring Buffer",
      guardRingPrefix: "Guard Ring:",
      cappedSuffix: "capped",
      upstreamQueuePrefix: "Upstream SimpleQueue:",
      unboundedLabel: "unbounded",
      shedLabel: "Shed:",
      evictedLabel: "Evicted oldest:",
      axis2Title: "Axis 2: Subprocess Crash SQLite WAL Micro-Batch Ledger",
      recoveredSuffix: "Recovered",
      walModeLabel: "WAL Mode",
      commitReductionLabel: "Commit Reduction",
      crashSurvivalLabel: "Crash Survival",
      unbatchedToBatched: (u, b) => `${u} unbatched → ${b} batched`,
      inFlightRolledBack: (n) => `${n} in-flight rolled back`,
      headShaLabel: "Head SHA-256:",
      chainVerifiedLabel: "chain_verified=",
      sweepTitle: "6-Step Thermal & RAM Burst Sweep",
      totalEventsLabel: "Total Events:",
      memoryCapLabel: "Memory Cap: 3072 MB",
      tableAria: "Thermal burst stress sweep table",
      cols: {
        step: "Step",
        temp: "Temp (°C)",
        ram: "RAM (MB)",
        thermalState: "Thermal State",
        upstreamQueue: "Upstream Queue",
        guardRing: "Guard Ring (256 cap)",
        shed: "Shed",
      },
      emptyPrompt: "Parameters changed — click Run Dual-Axis Lab to refresh simulation.",
    },
    security: {
      title: "Anti-Pickle, RFC-8259 & 15-Class OOD Redaction Audit",
      subtitle:
        "Blocks pickle/YAML gadgets, enforces strict RFC-8259 JSON, neutralizes CRLF/ANSI injections, and masks 15 credential classes.",
      runBtn: "Run Security Audit",
      runningBtn: "Auditing...",
      payloadLabel: "Admission Payload (RFC-8259 / Anti-Pickle Probe)",
      logStreamLabel: "Untrusted Log Stream (CRLF / ANSI / Secret Probe)",
      replayKeyLabel: "Idempotency Replay Key",
      recordReplayLabel: "Record key in O(1) TTL Replay Fence",
      nonRfcTrapBtn: "Test Non-RFC-8259 Trap",
      admissionTitle: "Admission & Replay Fence",
      admitted: "ADMITTED",
      pickleBlocked: "PICKLE BLOCKED",
      rejected: "REJECTED",
      crlfNeutralized: "CRLF neutralized:",
      ansiStripped: "ANSI stripped:",
      redactedOutputTitle: "Redacted Output",
      maskedSuffix: "masked",
      classesHeader: "15-Class OOD Credential Coverage Matrix",
    },
    benchmarks: {
      title: "3-Tier Sealed External Blind Benchmarks",
      subtitlePrefix: "Provenance-verified against Delgan/loguru@",
      subtitleSuffix: "and outside-repo SHA-256 manifests.",
      gatesPassedSuffix: "CI Gates Passed",
      loading: "Loading verified 3-tier benchmark provenance...",
      failedPrefix: "Benchmark verification failed.",
      comparisonAria: "Three-tier benchmark comparison table",
      gatesAria: "10 CI acceptance gates",
      cols: {
        tierDataset: "Tier & Dataset",
        metric: "Metric",
        baseline: "Delgan/loguru Baseline",
        hardened: "Hardened PiTelemetrySink",
        ciGate: "CI Gate",
        status: "Status",
      },
      rows: {
        hdfs: "Tier 1: HDFS Log Blocks (MIT)",
        hdfsMetric: (n) => `Peak Buffer Depth (${n} events)`,
        bilingual: "Tier 1: Llama-4 Bilingual Eval (MIT)",
        bilingualMetric: "Strict RFC-8259 JSON Validity",
        vllm: "Tier 1: Hexcore vLLM Logs (Apache-2.0)",
        vllmMetric: "ANSI / Control Clean Rate",
        injections: "Tier 2: Prompt Injections (Apache-2.0)",
        injectionsMetric: (n) => `Log Forge / ANSI Leaks (${n} cases)`,
        wal: "Tier 3: Subprocess Crash WAL",
        walMetric: "Committed Recovery / Commit Reduction",
        redaction: "Tier 3: 15-Class OOD Redaction",
        redactionMetric: "Secret Recall / Benign Decoy FPR",
        unbounded: "unbounded",
        cap: "cap",
        leaks: "leaks",
        individualCommits: "individual SQLite commits",
        fewerCommits: "fewer commits",
        notMeasured: "Not measured",
        recall: "recall",
        fpr: "FPR",
      },
      pass: "PASS",
      fail: "FAIL",
      metricsShaLabel: "Metrics SHA-256:",
    },
  },
  zh: {
    brandTitle: "Loguru Pi 遥测暗夜主从工位",
    brandSubPrefix: "Pi 4B 4 GB · Delgan/loguru@",
    tabs: {
      inspector: "遥测审查",
      lab: "压测与 WAL",
      security: "安全脱敏",
      benchmarks: "基准评测",
    },
    chips: {
      ramLabel: "AI 内存上限",
      ramCapSuffix: "MB",
      thermalLabel: "温控阈值",
      ringLabel: "O(1) 环形槽",
      slotsSuffix: "槽位",
      ciGatesLabel: "CI 门禁",
    },
    nav: {
      ariaTablist: "遥测控制台视图",
      switchToLight: "切换浅色主题",
      switchToDark: "切换暗夜主题",
      switchLangAria: "切换界面语言",
      langButton: "EN",
    },
    inspector: {
      railHeader: "PI 4B 预设场景",
      filterPlaceholder: "筛选遥测场景...",
      collapseRail: "收起预设栏",
      expandRail: "展开预设栏",
      customProbeBtn: "自定义事件探针",
      emptyFilterTitle: "无匹配的遥测预设",
      emptyFilterReset: "重置筛选",
      evaluating: "正在评估...",
      loadingSkeleton: "正在执行五阶段遥测管线检查...",
      retry: "重试",
      stages: {
        thermal_and_ram_governor: "温控与内存",
        dos_budget_guard: "DoS 预算",
        injection_firewall: "日志防火墙",
        redaction_15class: "15 类脱敏",
        strict_rfc8259_serialize: "RFC-8259 JSON",
      },
      stageStatus: {
        PASSED: "通过",
        SANITIZED: "已净化",
        REDACTED: "已脱敏",
        SHED: "已降载",
        BLOCKED: "已拦截",
      },
      upstreamTitle: "未修改 Delgan/loguru",
      guardTitle: "加固版 PiTelemetrySink",
      verdictStatus: {
        VULNERABLE: "存在漏洞",
        PASSED: "已通过",
        SHED_PROTECTED: "降载保护",
        "OUTPUT ONLY": "仅输出",
        FAILED: "失败",
      },
      tags: {
        crlfInjection: "CRLF 注入",
        rawAnsiEscape: "原始 ANSI 转义",
        nonRfc8259Nan: "非 RFC-8259 NaN/Inf",
        plaintextSecretLeak: "明文凭据泄漏",
        unboundedQueue: "无界 SimpleQueue",
        ringPrefix: "环形槽",
        redactedPrefix: "已脱敏",
      },
      copy: "复制",
      copied: "已复制",
      noOutputEmitted: "未输出序列化结果",
      forensicDrawerTitle: "原始取证元数据与 SHA-256 摘要",
      bytesUnit: "字节",
      customForm: {
        level: "日志级别",
        ramUsed: "AI 已用内存 (MB)",
        cpuTemp: "Cortex-A72 温度 (°C)",
        message: "遥测消息内容",
        extraJson: "附加 JSON 载荷",
        safetyBypass: "关键安全联锁事件旁路放行",
      },
    },
    lab: {
      railHeader: "双轴实验参数配置",
      title: "Cortex-A72 热突发与 SQLite WAL 崩溃恢复实验台",
      subtitle:
        "轴 1 验证高温与内存压力下的 O(1) 有界环形缓冲区；轴 2 执行真实子进程 os._exit(9) SQLite WAL 恢复。",
      runBtn: "运行双轴实验",
      runningBtn: "模拟中...",
      eventsPerStep: "每步事件数",
      peakTemp: "峰值 Cortex-A72 温度 (°C)",
      peakRam: "峰值 AI 内存 (MB)",
      committedWal: "已提交 WAL 记录数",
      batchSize: "微批提交大小",
      inFlightNote: "未提交在途事务：7 · 强杀信号：os._exit(9)",
      axis1Title: "轴 1：温控治理器与 256 槽 O(1) 环形缓冲区",
      boundedBadge: "O(1) 有界",
      exceededBadge: "已超限",
      thermalGovernorTitle: "75°C / 80°C 温控治理阶梯",
      warnMarker: "75°C 预警",
      critMarker: "80°C 临界",
      ringBufferTitle: "256 槽 O(1) 环形缓冲区",
      guardRingPrefix: "加固环形槽：",
      cappedSuffix: "封顶",
      upstreamQueuePrefix: "上游 SimpleQueue：",
      unboundedLabel: "无界增长",
      shedLabel: "已降载：",
      evictedLabel: "淘汰最旧：",
      axis2Title: "轴 2：子进程强杀 SQLite WAL 微批审计账本",
      recoveredSuffix: "已恢复",
      walModeLabel: "WAL 模式",
      commitReductionLabel: "提交降幅",
      crashSurvivalLabel: "崩溃存活",
      unbatchedToBatched: (u, b) => `${u} 次单条 → ${b} 次微批`,
      inFlightRolledBack: (n) => `${n} 条未提交在途已回滚`,
      headShaLabel: "链头 SHA-256：",
      chainVerifiedLabel: "链式校验=",
      sweepTitle: "6 步温控与内存突发扫描表",
      totalEventsLabel: "总事件数：",
      memoryCapLabel: "内存上限：3072 MB",
      tableAria: "温控突发压力扫描表",
      cols: {
        step: "步序",
        temp: "温度 (°C)",
        ram: "内存 (MB)",
        thermalState: "温控状态",
        upstreamQueue: "上游无界队列",
        guardRing: "加固环形槽 (256 封顶)",
        shed: "降载数",
      },
      emptyPrompt: "参数已变更，点击左侧「运行双轴实验」重新采样。",
    },
    security: {
      title: "Anti-Pickle、RFC-8259 与 15 类 OOD 凭据脱敏审计",
      subtitle:
        "拦截 pickle/YAML 恶意载荷，强制严格 RFC-8259 JSON，净化 CRLF/ANSI 注入并遮蔽 15 类凭据。",
      runBtn: "执行安全审计",
      runningBtn: "审计中...",
      payloadLabel: "准入载荷（RFC-8259 / Anti-Pickle 探针）",
      logStreamLabel: "不可信日志流（CRLF / ANSI / 凭据探针）",
      replayKeyLabel: "幂等重放键",
      recordReplayLabel: "记录至 O(1) TTL 重放围栏",
      nonRfcTrapBtn: "测试非 RFC-8259 陷阱",
      admissionTitle: "准入与重放围栏",
      admitted: "已准入",
      pickleBlocked: "已拦截 PICKLE",
      rejected: "已拒绝",
      crlfNeutralized: "已净化 CRLF：",
      ansiStripped: "已剥离 ANSI：",
      redactedOutputTitle: "脱敏后输出",
      maskedSuffix: "处已遮蔽",
      classesHeader: "15 类 OOD 凭据覆盖矩阵",
    },
    benchmarks: {
      title: "3 阶段外部盲测基准与溯源门禁",
      subtitlePrefix: "基于未修改 Delgan/loguru@",
      subtitleSuffix: "与仓外 SHA-256 清单验真。",
      gatesPassedSuffix: "项 CI 门禁通过",
      loading: "正在加载已验真的 3 阶段外部盲测溯源数据...",
      failedPrefix: "基准溯源校验失败。",
      comparisonAria: "三阶段基准对比表",
      gatesAria: "10 项 CI 验收门禁表",
      cols: {
        tierDataset: "阶段与外部数据集",
        metric: "核心指标",
        baseline: "原生 Delgan/loguru 基线",
        hardened: "加固 PiTelemetrySink",
        ciGate: "CI 验收门禁",
        status: "状态",
      },
      rows: {
        hdfs: "Tier 1：HDFS 日志块（MIT）",
        hdfsMetric: (n) => `峰值缓冲深度（${n} 条事件）`,
        bilingual: "Tier 1：Llama-4 中英双语评测（MIT）",
        bilingualMetric: "严格 RFC-8259 JSON 合法率",
        vllm: "Tier 1：Hexcore vLLM 日志（Apache-2.0）",
        vllmMetric: "ANSI / 控制字符清洗率",
        injections: "Tier 2：Prompt 注入集（Apache-2.0）",
        injectionsMetric: (n) => `日志伪造 / ANSI 泄漏（${n} 例）`,
        wal: "Tier 3：子进程强杀 SQLite WAL",
        walMetric: "已提交恢复率 / 提交降幅",
        redaction: "Tier 3：15 类 OOD 凭据脱敏",
        redactionMetric: "密钥召回率 / 良性诱饵误报率",
        unbounded: "无界",
        cap: "上限",
        leaks: "次泄漏",
        individualCommits: "次 SQLite 单条提交",
        fewerCommits: "提交降幅",
        notMeasured: "未支持",
        recall: "召回率",
        fpr: "误报率",
      },
      pass: "通过",
      fail: "失败",
      metricsShaLabel: "指标摘要 SHA-256：",
    },
  },
};

export function localizePreset(
  lang: Lang,
  presetId: string,
  fallback: { title: string; category: string; description: string }
): PresetCopy {
  if (lang === "zh" && PRESET_ZH_MAP[presetId]) {
    return PRESET_ZH_MAP[presetId];
  }
  return fallback;
}
