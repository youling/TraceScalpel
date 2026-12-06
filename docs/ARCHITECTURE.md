# 架构与证据流

实线表示已采纳的架构边界与证据流。虚线表示候选接入、对照或实测依赖。以下是设计，当前原型与验收入口见 [README](../README.md)。

```mermaid
flowchart TD
    human["Human 授权窗口"]
    control["薄控制器<br/>发现、READY、触发、排空"]
    etw["基座 ETW / WPR<br/>系统会话、缓冲与计数"]
    oracle["Procmon 对照<br/>有界文件、注册表及进程行为"]
    probe["窄 RuntimeProbeAdapter<br/>DynamoRIO 或 Frida 候选"]
    source["目标专属来源<br/>厂商日志、文件和存储"]
    raw["原件与 manifest<br/>出处、时钟、覆盖与丢失"]
    wpa["WPA 复核 ETL"]
    normalize["离线规范化<br/>事件信封与原始定位"]
    analysis["Perfetto<br/>TrackEvent、SQL、时间线"]
    rec["工头实测回执"]
    decision["生产核心语言待决"]
    reference["Stuttometer<br/>GPL 架构参照"]

    human --> control
    control --> etw
    reference -.-> control
    control -.-> probe
    etw --> raw
    etw --> wpa
    source -.-> raw
    probe -.-> raw
    oracle -.-> raw
    raw --> normalize
    normalize --> analysis
    raw -.-> rec
    rec -.-> decision
```

## 层与接口

| 层 | 裁决与待验证项 |
| --- | --- |
| Windows 基座 | ETW 管理缓冲和会话计数，WPR 提供原生 profile 与录制，WPA 复核 ETL。循环覆盖是保留语义，应从 ETW 丢失、消费者积压和导出错误分别计量。源端过滤要按 provider、OS 和 profile 验证。 [ETW 会话字段](https://learn.microsoft.com/en-us/windows/win32/etw/event-trace-properties) · [WPR 命令手册](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options) |
| 控制面 | 工具驱动、权限/进程闭包、READY、trigger、drain、manifest。现有 Python 属于这类 glue，生产控制面与需要自有热路径的情况分别比较。节点内控制与查询以 [Agent API 合同](AGENT-API.md) 为入口。舰队运行器负责解析节点、校验权限和选择传输。 |
| 架构参照 | Stuttometer 提供环形保留、触发前后窗口和时钟映射设计的参照。GPL 代码及构建物不引入本项目。 [上游许可](https://github.com/xdr0p/stuttometer/blob/1999d3c75d87c24b4b217110dbadcd08d5e38d22/LICENSE) |
| 交叉验证 | Procmon 是文件/注册表/进程线程的 ground-truth oracle，限定其支持的事件和实际捕获配置。保留 PML，CSV 为派生。合成 fixture 的生成序号作为独立分母。 [Sysinternals Procmon](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) |
| 可选运行时探针 | DynamoRIO/Frida 是 RuntimeProbeAdapter 候选。只有系统层和日志无法区分假设时，才按目标/version/覆盖选择一个有界传感器。具名记录附加开销、探针盲区和丢失；默认关闭。 [DynamoRIO 文档](https://dynamorio.org/page_drcachesim.html) · [Frida Stalker](https://frida.re/docs/stalker/) |
| 分析与交换 | 以原始来源引用建立事件信封，保留时钟域与未知值，再派生 Perfetto TrackEvent/ClockSnapshot、SQL 与 UI。Python Trace Processor 客户端可承载离线查询与关联。 [Perfetto TrackEvent](https://perfetto.dev/docs/instrumentation/track-events) · [多时钟同步](https://perfetto.dev/docs/concepts/clock-sync) · [Python API](https://perfetto.dev/docs/analysis/trace-processor-python) |

## 一次录制的状态机

在一次性事件之前验证权限、进程实例、采集配置、噪声、空间和时钟。为每个传感器记录就绪状态与未覆盖原因。START 请求、实际 READY、事件窗口、STOP 请求和 drain 分别记时。

```mermaid
flowchart LR
    discovery["DISCOVERY"] --> preflight["PREFLIGHT"]
    preflight --> arming["ARMING"]
    arming --> baseline["BASELINE"]
    baseline --> ready["READY"]
    ready --> window["EVENT WINDOW"]
    window --> drain["DRAIN"]
    drain --> normalize["NORMALIZING"]
    normalize --> final["COMPLETE / PARTIAL / FAILED"]
    preflight -. 权限或资源不足 .-> final
    baseline -. 必需传感器未就绪 .-> final
```

**证据口径。** 用频率、启动域、校准样本区间与误差保存 QPC 原始 tick。同一数值或不确定区间相交时保留排序不确定。进程身份包含 host/boot/PID/开始证据，基线枚举无法区分 PID 复用时保留未知。文件 IO、页/WAL 变化、逻辑提交和业务含义分级。ETL/PML 或其他原件保留 hash 和稳定 locator，传感器各自记可用区间、计数与空缺，分析导出能反查到原件。 [QPC 时间戳](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps) · [SQLite WAL 格式](https://www.sqlite.org/fileformat2.html#walformat)

**验收。** 按合成 [验证计划](VALIDATION.md) 对账，按 [原生 ETW 基线](https://github.com/youling/TraceScalpel/issues/3) 验证原件、覆盖、时钟和扰动。生产 Recorder 语言由同条件测量决定。

## 采集模块

参考 DSH 将可复用能力与按次组合配置分开的做法，调用方用 API 查询已注册模块，并在每次录制前提交模块和各自配置。现阶段模块随 Windows 构建发布。调用方可独立选择文件打开、模块加载、TCP 和 UDP。 [DSH 的 bundle 与 profile](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/develop/basic/publish.md) · [选择模块的 API](AGENT-API.md#选择采集模块)

```mermaid
flowchart LR
    Caller["用户 / Agent"] --> Plan["模块目录与录制计划"]
    Plan --> Session["ETW 会话控制"]
    Session --> Sources["选中的模块识别、归属和筛选"]
    Sources --> Evidence["既有预算、封存与查询"]
```

- 模块声明稳定 ID、契约版本、配置、事件识别、归属和解码。注册项向目录、计划和回执提供同一份定义。
- 同一 Windows ETW 适配器合并选中模块的原生标志并共用一个会话。启动、确认目标实例、时钟、停止和丢失统计由会话管理。
- 录制生命周期管理 READY、标记及封存。存储读取证据行和来源回执，查询端消费封存。增加 ETW 事件时沿这一边界补注册项和覆盖验证。

UIA 等窗口来源的生命周期和权限可由独立适配器管理。接入时沿用模块目录和录制计划，并向同一次录制返回来源、时钟、实际覆盖和失效状态。外置模块的进程协议在首个外部来源验证时确定。 [插件架构调研与验收里程碑](PLUGIN-RECONNAISSANCE.md)
