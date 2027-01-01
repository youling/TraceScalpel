# 架构与证据流

[English](ARCHITECTURE.en.md) · [项目首页](../README.zh-CN.md) · [使用教程](GUIDE.zh-CN.md)

[0.8 · 观测回执、会话与独立授权服务](V08.md)

TraceScalpel v0.9.0 使用逐行 JSON-RPC。普通权限的 `tracescalpel.exe` 提供发现、规划、离线导入和封存读回。实时目标录制使用获授权的管理员入口 `tracescalpel-capture.exe`。部署方选择节点、校验制品、配置私有证据目录并管理权限和传输。 [Agent API 与舰队调用](AGENT-API.md) · [Windows x64 发行与校验](WINDOWS-DISTRIBUTION.md)

## Windows 实时目标录制

```mermaid
flowchart TD
    plan["发现与规划"] --> start["启动 ETW 并确认 READY"]
    start --> filter["窗口、模块与实例筛选"]
    filter --> mem["默认内存"]
    filter --> queue["可选分段队列"]
    queue --> scratch["写线程与临时帧"]
    mem --> drain["排空并裁剪截止点"]
    scratch --> drain
    drain --> files["写元数据、回执和索引"]
    files --> seal["发布封存清单"]
    seal --> read["普通权限核验与分页"]
```

- **发现与归属。** `camera.capabilities` 列出构建时注册的模块和模式，`camera.plan_capture` 校验选择与预算。文件打开、模块加载、TCP 和 UDP 由同一 ETW 会话按选择启用、解码和筛选。目标实例用 PID 和创建 FILETIME 固定。模块与网络按事件主体 PID 归属，文件打开按启动时核验的线程归属。路径筛选使用目录组件边界。 [模块目录与计划](AGENT-API.md#选择采集模块) · [过滤与归属](FILTERING.md)
- **就绪与截止。** `camera.start_capture` 返回 `observation_id`。状态依次为 `starting → recording → draining → sealing → sealed`，失败进入 `failed`。等待 `recording` 与 `ready_qpc` 后可用 `camera.mark` 打点。首次受理的 `camera.stop_capture` 固定排他截止 tick，未收到停止请求时使用原定截止点。无需录中交互时可用 `camera.record_target`。 [观察会话 API](AGENT-API.md#有标记的观察会话)
- **缓冲与预算。** `capture.buffering` 默认为 `memory`，上限为 8,192 行和 2 MiB 累计详情。显式选 `segmented` 时上限为 24,576 行和 6 MiB 累计详情，使用有界队列、专用写线程和临时帧。两种模式都需要明确 `max_rows`。排空后按最终半开窗裁剪。分段缓冲的临时帧是录制中间产物，最终索引由独立的 `backend` 参数决定，可选 SQLite、二进制段或 redb。 [缓冲模式、计数与磁盘预算](FILTERING.md)
- **封存边界。** 目标录制写入保留的 ETW 元数据 `source.jsonl`、ETW 回执和索引。元数据和索引完成、索引校验及摘要计算完成后，才以 `manifest.json` 发布封存。分段写入、回放或校验失败时，采集以失败结束。独立读者在有权读取证据目录时使用 `capture_id` 调用 `camera.verify_capture` 和 `camera.query_events`。事件定位保留来源摘要和序号。项目自有 fixture 可另行生成含原始私有 ETL 的封存。 [Windows 证据 MVP](WINDOWS-MVP.md) · [动作交接](ACTION-HANDOFF.md)

### 时间与覆盖

ETW 使用原始整数 QPC、频率和 UTC 校准样本。读者可用 `[start, end)` 的显式 QPC 范围，或从同一封存取一对动作标记。也可从一条模块加载事件起步，保留锚点的封存 ID、来源摘要、序号和 QPC，再逐轮缩小前后窗口。摘要提供代表性定位和继续查询的入口。动作标记的 QPC 是请求受理时间。自有夹具将计数器刻度、源记时到采集器可见的延迟、动作到观测的偏差分别量测。跨域或误差区间相交时，事件先后保持未定。 [模块锚点与独立回读](MODULE-ANCHOR.md) · [Windows QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

按回执判断所选实例、模块、实际窗口、筛选和覆盖。系统 ETW 丢失、队列丢弃、行或字节预算丢弃、截止点裁剪分别计数。读者可区分窗外、目标范围外、覆盖不完整和查询零命中。时间邻近与实例归属可以形成待验证的关系，动作因果和业务结果需要独立证据。 [过滤与回执字段](FILTERING.md) · [原生 ETW 验收](https://github.com/youling/TraceScalpel/issues/3)

## 独立离线事件源

```mermaid
flowchart TD
    input["已保存的 v1 事件流"] --> validate["校验完整输入"]
    validate --> source["发布 source_seal_id"]
    source --> query["核验并按来源时钟分页"]
```

`camera.seal_source` 接受 `runtime.events.v1` 和 `frida.events.v1`，在普通权限下校验输入，在私有目录内发布内容寻址的独立封存。封存文件为 `source-<sha256>/source.jsonl`，包含格式与适配器头以及原始输入字节。持有同一封存的读者使用 `camera.verify_source` 和 `camera.query_source`，可在原输入移走后按来源时钟分页并用原输入摘要及物理行号定位。该路径无需 ETW 父封存或实时会话。时钟对齐标为 `unattested`，来源覆盖的完整性为未知。回执分别报告已观察范围、序号缺口和声明的丢失。 [独立离线源](OFFLINE-SOURCE.md) · [v1 事件合同](RUNTIME-EVENT.md)

## 附属于 ETW 的离线时间线

```mermaid
flowchart TD
    parent["已有 ETW 封存"] --> attach["校验父封存与导入输入"]
    saved["已保存的运行时记录"] --> attach
    attach --> timeline["发布 timeline_id"]
    timeline --> placed["merged 合并视图"]
    timeline --> unplaced["unplaced 未放置视图"]
```

`camera.plan_runtime_import` 和 `camera.import_runtime` 读取原 ETW 封存和一份已保存记录，写入单独的派生时间线，并以父清单摘要绑定原封存。父封存保持原样。查询时保留父目录和时间线目录，读回会核验两者。逐事件 QPC 需要已核实的同机同次启动、频率和时钟域声明。同机旧诊断可以在校准条件成立时用 UTC 区间估算。已放置事件由 `camera.query_timeline` 的 `merged` 视图与 ETW 一起分页，未放置的来源行可在 `unplaced` 视图中按输入顺序读回。 [运行时导入、时间对齐与交接](RUNTIME-TIMELINE.md)

## 验证与架构参考

- 当前版本以项目自有夹具做动作和来源对账。WPR、WPA 与 Procmon 可用于独立对照，记录实际配置、覆盖与误差。 [验证计划](VALIDATION.md) · [WPR 命令手册](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options) · [Sysinternals Procmon](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- UIA 等窗口来源及实时 DynamoRIO/Frida 探针仍属调研。离线数据适配器随构建发布。Perfetto 属于后续分析与交换参考。 [插件调研](PLUGIN-RECONNAISSANCE.md) · [DynamoRIO](https://dynamorio.org/page_drcachesim.html) · [Frida Stalker](https://frida.re/docs/stalker/) · [Perfetto 多时钟同步](https://perfetto.dev/docs/concepts/clock-sync)
- 模块目录与按次配置的设计参考 DSH。环形保留和触发窗口的调研参考 Stuttometer，GPL 上游代码和构建物独立保管。 [DSH 的 bundle 与 profile](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/develop/basic/publish.md) · [Stuttometer 上游许可](https://github.com/xdr0p/stuttometer/blob/1999d3c75d87c24b4b217110dbadcd08d5e38d22/LICENSE) · [突发采集与存储调研](BURST-STORAGE.md)

## 自有来源与动作

```mermaid
flowchart LR
  P[规划自有来源] --> R[记录并封存]
  R --> A[动作回执]
  A --> V[独立读者按 action_id 核验]
```

内置 fixture 提供有界来源；封存动作标记可绑定可选离线来源。参见 [动作协议](ACTIONS.md)。
