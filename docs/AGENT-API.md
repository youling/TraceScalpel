# Agent API 与舰队调用

[使用指南](GUIDE.zh-CN.md) · [English](AGENT-API.en.md)

[0.8 · 观测回执、会话与独立授权服务](V08.md)

TraceScalpel 0.9.0 在 Windows x64 上通过本机 JSON-RPC 提供采集、核验与查询。已有 v1 事件文件可以独立封存。目标录制可选择内存或分段缓冲。 [独立离线源](OFFLINE-SOURCE.md) · [过滤、缓冲和回执](FILTERING.md)

## 节点内接口

先调用 `camera.capabilities`，核验 `result.api_contract` 为 `tracescalpel.agent-api.v1`，再检查 `version`、`runtime.os`、`runtime.arch` 和 `methods`。`runtime.mode` 表示启动模式。`runtime.token_elevated` 报告进程令牌状态，`null` 表示查询失败。传感器就绪和覆盖以各次请求的回执为准。

```json
{"jsonrpc":"2.0","id":"discover-1","method":"camera.capabilities"}
```

| 入口 | Windows 权限与用途 |
| --- | --- |
| `tracescalpel.exe` | 以调用者当前令牌启动 `full`。普通权限可做能力发现、规划、自有夹具、离线封存及独立读回。Event Log 读取取决于当前令牌的通道权限。 |
| `tracescalpel-capture.exe` | 以已获授权的管理员令牌启动 `full`。进入 stdio 前检查令牌和证据目录。用于目标 ETW 短窗录制及观察会话。 |
| `tracescalpel-capture.exe --survey` | 以已获授权的管理员令牌启动 `survey_only`。仅提供 `camera.capabilities` 和 `camera.survey_idle`，无需证据目录，结果为 JSON 汇总。 |

需要处理封存的进程将 `TRACESCALPEL_EVIDENCE_DIR` 指向同一个现有私有目录。写入端需要写入权限，独立读者需要读取权限。由调用宿主负责授权并开启管理员采集进程。 [Windows 发行与启动](WINDOWS-DISTRIBUTION.md)

### 方法目录

`full` 模式公开以下 31 个方法。

| 方法 | 用途 |
| --- | --- |
| `camera.capabilities` | 发现契约、版本、令牌和方法预算。 |
| `camera.run_fixture` | 执行项目自有夹具，返回即时自报告。 |
| `camera.record_fixture` | 封存自有夹具的自报告或私有 ETW，返回 `capture_id`。 |
| `camera.verify_capture` | 按 `capture_id` 核验封存清单和证据。 |
| `camera.query_events` | 按 `capture_id` 分页读回，支持 QPC 窗口和进程筛选。 |
| `camera.inspect_storage` | 只读检查证据目录所在卷和当前令牌状态。 |
| `camera.survey_idle` | 提权执行有限时长的整机活动统计。 |
| `camera.record_target` | 提权录制指定进程实例和模块，同步返回 `capture_id`。 |
| `camera.start_capture` | 启动提权观察会话，返回 `observation_id`。 |
| `camera.plan_capture` | 校验目标录制配置，返回选择、预算和当前令牌状态。 |
| `camera.capture_status` | 在原连接查询观察状态及封存或失败回执。 |
| `camera.mark` | 在原连接为就绪的观察会话写入 QPC 标记。 |
| `camera.stop_capture` | 在原连接请求结束录制窗，随后轮询封存状态。 |
| `camera.probe_event_log` | 试读单个本机 Event Log 通道。 |
| `camera.query_event_log` | 按 UTC 窗口查询本机 Event Log 事件头。 |
| `camera.recheck_event_log` | 固定同一 UTC 窗口，比较四轮读取结果。 |
| `camera.plan_runtime_import` | 预检已保存的运行时文件及其与父 ETW 封存的时间关系。 |
| `camera.import_runtime` | 发布绑定父 ETW 封存的派生时间线，返回 `timeline_id`。 |
| `camera.query_timeline` | 按 `timeline_id` 分页读取合并或未对时视图。 |
| `camera.seal_source` | 独立封存已保存的 v1 事件文件，返回 `source_seal_id`。 |
| `camera.verify_source` | 按 `source_seal_id` 核验封存字节和输入格式。 |
| `camera.query_source` | 按 `source_seal_id` 在来源自身的 QPC 域中分页查询。 |
| `camera.pause_capture` | 排空并封存当前段。 |
| `camera.resume_capture` | 重验原实例并开启下一段。 |
| `camera.query_session` | 核验多段快照并分页。 |
| `camera.observation_receipt` | 投影来源覆盖、计数与时钟。 |
| `camera.align_clocks` | 对时并报告误差依据。 |
| `camera.plan_sources` | 规划自有来源及预算。 |
| `camera.record_sources` | 记录自有来源，返回动作和来源标识。 |
| `camera.action_receipt` | 绑定封存动作标记及可选离线来源。 |
| `camera.verify_action` | 按 `action_id` 重放并核验动作证据。 |

自有来源当前仅支持内置 fixture，不支持动态插件或第三方实时交互。参数、标记和独立读回见 [动作协议](ACTIONS.md)。

文件统计档位由 `system_survey.file_activity_profiles` 声明。`camera.survey_idle` 的 `file_activity` 可省略或选 `full`、`initiation`。调用者根据所需的文件起始或结束证据选择档位，并用响应回显和实际 ETW flags 核对。

### RPC 传输与结果

每行发送一个 UTF-8 JSON-RPC 2.0 请求对象，换行前最多 65,536 字节。批量数组不受支持。标准输出承载响应，诊断写入标准错误。每条请求都应带独立的字符串或数值 `id`。它用于配对，重复使用同一个 ID 仍可再次执行方法。需要 ID 的方法收到无 ID 的通知时不会执行，其他通知不会返回结果。 `camera.capabilities`、`camera.run_fixture` 和 `camera.inspect_storage` 的 `params` 可省略或设为 `{}`。

先判断 RPC `error`，再检查对应 `result` 的状态、覆盖和清理回执。常见错误包括参数错误 `-32602`、证据操作失败 `-32010`、实时采集失败 `-32011`。遇到连接中断或超时，将结果标为未知，先核对原调用的回执再决定重试。 [JSON-RPC 2.0](https://www.jsonrpc.org/specification) · [Windows 参数与结果](WINDOWS-MVP.md)

## 安全事件回查

在独立的 `tracescalpel.exe` 连接上读取 `camera.capabilities.result.event_log` 声明的来源与预算。先核对 `result.state` 为 `readable`，再提交查询并检查 `result.coverage.state`。所有日志请求都需要 `id`。直接使用当前令牌，查询不要求证据目录。选择 Defender 时用 `windows.eventlog.defender` 和对应事件编号。

```jsonl
{"jsonrpc":"2.0","id":1,"method":"camera.probe_event_log","params":{"source":"windows.eventlog.security"}}
{"jsonrpc":"2.0","id":2,"method":"camera.query_event_log","params":{"source":"windows.eventlog.security","event_ids":[4688,4689],"window":{"last_seconds":600},"limit":32}}
```

协议 `trace_scalpel.event_log.v1` 只返回本机已保留的元数据。时间为 UTC，不能直接用 QPC 查询。若需复查相同范围，用响应的 `window_unix_ms` 作为后续请求的 `window.unix_ms`。权限拒绝、截断、失败和零命中分别处理。查询不生成封存 ID。

操作刚结束时，可以直接选用 `camera.recheck_event_log`。参数和单次查询相同，绝对窗口须已结束。请求固定一次窗口，按 0、250、1000、3000 ms 回查四轮。每轮使用给定的 `limit`，每个去重事件用 `seen_in` 列出轮号。预留独立连接和等待时间，按 [状态与预算](WINDOWS-EVENT-LOG.md#固定窗口多次回查) 判读。

## 有标记的观察会话

使用同一个管理员采集进程的双向 stdio，保持输入打开到取得封存 ID。已接受的启动返回 `observation_id` 和 `starting`。普通令牌下启动返回 `needs_elevation`，提升确认由调用宿主管理。每个连接同时处理一场观察会话，并提供最近一场会话的状态。

| 方法 | 参数与回执 |
| --- | --- |
| `camera.start_capture` | 参数与 `camera.record_target` 相同。 |
| `camera.plan_capture` | 参数与 `camera.start_capture` 相同。校验模块、作用域、预算并返回计划和当前令牌状态。此方法只规划。 |
| `camera.capture_status` | 参数含 `observation_id`。状态为 `starting`、`recording`、`pausing`、`paused`、`closed`、`draining`、`sealing`、`sealed` 或 `failed`。封存后返回 `capture_id`，失败时给出原因。 |
| `camera.mark` | 参数含 `observation_id`、`marker_id` 和可选 `label`。最多 64 个标记。ID 为 1–64 字节的 ASCII 字母、数字或 `-_.:`，标签最多 128 UTF-8 字节且不得含控制字符。标记用受理时的 QPC。同一 ID 和标签重试返回原标记，持久化状态从 `pending_seal` 到 `sealed`，失败回执为 `unsealed`。 |
| `camera.stop_capture` | 参数含 `observation_id`。录制中首个已受理的停止固定排他截止 tick。截止后仍可轮询排空与封存状态。未收到停止请求时以原定窗口截止。 |

调用方在看到 `recording` 与 `ready_qpc` 后写起点标记，收到回执后执行动作，再写终点标记。就绪表示 ETW 消费者已打开、来源配置有效且目标实例有效，实际投递由来源回执核对。标记保存在带摘要的 ETW 回执中。普通权限读者用封存 ID 与 `marker_range: {"start":"action.start","end":"action.end"}` 查询，窗口为 `[start,end)`，也可继续使用显式 QPC 范围。标记区间和显式 QPC 区间各用一套入参。

目标采集的 `StartTraceW` 返回 Win32 1450 时，在同一个启动期限内用较小的初始 ETW 缓冲预留重试一次。成功后的原生封存回执在 `session.start_attempts` 报告每次请求的缓冲区大小、最小及最大个数和 Win32 结果。启动失败时，`camera.capture_status` 的 `failure.data.native_failure.attempts` 提供同样的尝试记录。回执仍以 Windows 报告的实际池和丢失计数判断覆盖。 [Windows 实现说明](WINDOWS-MVP.md)

0.9.0 的 `capture.buffering` 默认为 `memory`，最多保留 8,192 行或 2 MiB 累计详情。显式选择 `segmented` 后，专用写线程经有界队列写入临时段，最多保留 24,576 行或 6 MiB 累计详情。两者都要求显式 `max_rows`，录制最长 60 秒。`backend` 独立选择最终封存索引。`counts.queue_dropped`、行或字节预算丢失及系统 ETW 丢失应分别检查。提前停止后按排他截止 tick 裁剪，成功封存才发布清单。标记随回执封存，临时段没有中断恢复承诺。 [过滤、缓冲和回执](FILTERING.md)

旧事件选择模式下，模块加载和文件打开分别使用 `module_path_prefixes`、`file_path_prefixes`。模块行保留加载进程实例、模块路径、原始 QPC 和封存定位。采集请求可选 `measure_visibility: true`，在保留候选完成范围匹配后、序列化前另取 QPC，返回 `recorder_visible_qpc`。该时差量化来源记时到采集器该处理点的间隔。 [模块锚点与独立回读](MODULE-ANCHOR.md)

### 选择采集模块

`camera.capabilities` 的 `result.target_recording.modules` 列出随包交付的模块 ID、契约版本、配置、适用权限和作用域。`result.target_recording.buffering` 给出模式和预算。下例用虚构的进程实例规划 UDP 和指定目录的文件打开。实际采集前，将 PID 和十进制字符串 `creation_filetime` 换成已核验的进程实例，再将同样的参数交给 `camera.start_capture` 或 `camera.record_target`。 [Windows 目标录制示例](WINDOWS-MVP.md#目标实例短窗录制)

```json
{
  "jsonrpc": "2.0",
  "id": "plan",
  "method": "camera.plan_capture",
  "params": {
    "backend": "segments",
    "capture": {
      "seconds": 5,
      "max_rows": 128,
      "processes": [{"pid": 1234, "creation_filetime": "134200000000000000"}],
      "modules": [
        {"id": "windows.etw.udp"},
        {"id": "windows.etw.file_open", "options": {"path_prefixes": ["\\??\\C:\\fixture"]}}
      ]
    }
  }
}
```

| 模块 ID | 能力 | 模块选项 |
| --- | --- | --- |
| `windows.etw.file_open` | 文件打开发起 | `path_prefixes` |
| `windows.etw.module_load` | 模块加载 | `path_prefixes` |
| `windows.etw.tcp` | TCP 元数据 | 空对象或省略 |
| `windows.etw.udp` | UDP 元数据 | 空对象或省略 |

模块模式和旧 `event_kinds` 模式任选一种。旧请求继续使用原路径字段。未知模块、重复模块、混合选择、缺失或多余的模块配置会在启动前返回参数错误。`planned` 表示配置有效，`capture_permission` 是当前进程的令牌状态。目标实例是否存活、ETW 能否打开以及是否可报告 READY 在实际启动中检查。TCP 和 UDP 共用 ETW 原生网络标志，只有选中的协议进入保留结果。

原生封存回执的 `capture_modules` 记录每个已选模块的 ID、版本、规范化配置和保留行数。丢失计数沿用会话口径。回执中的旧 `selectors`、事件行类型和查询接口沿用已交付格式。

## 封存读回与时间线

- 按 `capture_id` 先调用 `camera.verify_capture`，再以 `camera.query_events` 读取证据。显式 `qpc_start`、`qpc_end` 使用十进制字符串，范围为 `[start,end)`。使用已观测事件作锚点时，保存封存 ID、原始 QPC 与 `locator`，以两个独立 QPC 窗口查看两侧。`limit` 接受 1 至 128，按相同查询条件传回 `next_cursor`，直到它为 `null`。同时查看 `coverage.status`、来源范围与实际丢失。零命中需结合覆盖状态判读。 [模块锚点与有界摘要](MODULE-ANCHOR.md)
- 运行时补充时间线绑定一个既有 ETW 父封存和一份已保存输入。先预检 `clock_state`、覆盖和丢失，再把 `receipt.input_sha256` 作为导入的 `expected_sha256`。按 `timeline_id` 读取 `merged` 或 `unplaced`。合并视图支持半开 QPC 窗或父封存标记范围，未对时视图按输入顺序读取且不接受时间范围。交接时提供父封存和派生目录。时钟频率、校准误差和采集延迟各有证据口径，时间邻近只是核对线索。 [离线运行时与 ETW 时间线](RUNTIME-TIMELINE.md) · [v1 通用事件流](RUNTIME-EVENT.md)
- 独立 v1 事件流通过 `camera.seal_source` 发布。普通权限读者取得同一封存目录后，按 `source_seal_id` 验证并查询。 `clock_alignment` 为 `unattested`，时间筛选在该来源自身的时钟域内解释。 [独立离线源](OFFLINE-SOURCE.md)

## 舰队适配边界

一次动作可使用试用包内的 `tracescalpel-action.ps1`。它组合本页已有接口，产出绑定封存的交接回执和普通账号复验命令。 [现场动作交接](ACTION-HANDOFF.md)

| 环节 | 责任 |
| --- | --- |
| 选节点 | 舰队运行器按当前节点登记解析 `node_uid`，分别核验兼容能力、调用授权和实际可用传输。 |
| 分发 | 在声明兼容的节点复用同一 Windows 制品。发行回执绑定受信来源、完整源码提交、已锁定构建依赖、目标 OS/CPU、制品 SHA-256 和上游许可。调用节点校验已接收制品的字节与发行回执一致。 [ai-use 软件发行原则](https://github.com/youling/ai-use/blob/44757186d6a7edbd387f383084b6af8ee7f9b80d/30_PROTOCOLS/SOFTWARE_ARCHITECTURE_PRACTICE.md#21-标准化软件发行与跨节点可移植性) |
| 运行 | 舰队运行器在目标节点启动核验好的可执行文件并转接 stdio。节点配置、证据目录、权限和凭据由部署方绑定。权限随操作核验，例如 Windows 采集与普通令牌下的封存查询各走对应入口。 |
| 流转 | 返回有版本的结果和运行回执。回执关联节点、制品摘要、接口版本、调用与实际结果。封存证据按获授权的传输路径移交，接收方校验 manifest 和原件摘要。解释 QPC 时使用来源节点的启动域与校准证据。 |

TraceScalpel 当前提供节点内 API 和 Windows CI 正控。舰队接入通过实际传输和节点执行验证，参照舰队部署方的当前能力发现及授权。GhostFleet 当前主线描述的是原生 SSH 接入、节点纳管及状态回报。跨节点 TraceScalpel 调用和证据交接的验收归发行工单。 [GhostFleet 当前主线](https://github.com/youling/ghostfleet/blob/750b584ae4d3f73b3169efba389f3694b0479df3/README.md) · [TraceScalpel 发行验收](https://github.com/youling/TraceScalpel/issues/11)
