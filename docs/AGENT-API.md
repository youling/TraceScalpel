# Agent API 与舰队调用

0.7.0 新增[独立离线源](OFFLINE-SOURCE.md)的 `camera.seal_source`、`camera.verify_source`、`camera.query_source`。目标录制可在 `capture.buffering` 选择 `memory` 或 `segmented`。通过 `camera.capabilities.target_recording.buffering` 发现模式与上限，通过 `camera.plan_capture` 核对实际选择。参见[过滤、缓冲和回执](FILTERING.md)。


TraceScalpel 以 API 为采集、核验和查询的主入口。后续 CLI、GUI、MCP 或舰队适配器复用同一业务接口。Windows 采集在目标节点执行。其他平台可独立实现各自的采集层，并沿用适合的接口语义。

## 节点内接口

首个接口合同为 `tracescalpel.agent-api.v1`。先调用 `camera.capabilities`，核验 `api_contract`、制品的 `version`、`runtime.os`、`runtime.arch` 和目标方法。`runtime.mode` 为 `full` 或 `survey_only`，对应当前启动模式。`runtime.token_elevated` 表示当前进程令牌状态，`null` 表示查询失败。方法出现在清单中表示该入口识别它。实际传感器就绪和运行结果由对应请求给出。

```json
{"jsonrpc":"2.0","id":"discover-1","method":"camera.capabilities"}
```

| 操作 | 当前方法 |
| --- | --- |
| [离线诊断与 ETW 时间线](RUNTIME-TIMELINE.md) 和 [v1 通用事件流](RUNTIME-EVENT.md) | `camera.plan_runtime_import`、`camera.import_runtime`、`camera.query_timeline` |
| 发现与自检 | `camera.capabilities`、`camera.run_fixture`、`camera.inspect_storage` |
| 回查本机安全审计或 Defender | `camera.probe_event_log` 试读单个通道，`camera.query_event_log` 按 UTC 窗口查看事件头，`camera.recheck_event_log` 比较四轮结果。[权限、事件清单和复查方法](WINDOWS-EVENT-LOG.md) |
| 仅统计 Windows 活动 | `camera.survey_idle`，使用获授权的 Windows 管理员启动 `tracescalpel-capture.exe --survey` |
| 自有负载封存与读取 | `camera.record_fixture`、`camera.verify_capture`、`camera.query_events` |
| 目标实例短窗录制 | `camera.record_target`，使用管理员入口 `tracescalpel-capture.exe`，然后由普通入口按封存 ID 核验和查询 |
| 需要在窗内打点的观察会话 | `camera.start_capture`、`camera.capture_status`、`camera.mark`、`camera.stop_capture` |
| 以已观测的模块加载为锚点 | `module_load` 录制类型，使用已有封存验证和显式 QPC 范围查询 |

文件统计档位由 `system_survey.file_activity_profiles` 声明。`camera.survey_idle` 的 `file_activity` 可省略或选 `full`、`initiation`。调用者根据所需的文件起始或结束证据选择档位，并用响应回显和实际 ETW flags 核对。

短窗录制需要显式指定事件类和进程实例。实例键由 PID 与进程创建 FILETIME 组成。请求成功返回封存清单和 `capture_id`。读取前核验封存摘要，并按查询结果的覆盖与 ETW 回执解释观测。 [Windows 目标录制示例](WINDOWS-MVP.md#目标实例短窗录制)

入口使用逐行 UTF‑8 JSON-RPC 2.0。单个请求在换行前最多 65,536 字节。标准输出承载响应，诊断走标准错误。客户端按请求 ID 读取结果，分别判断 RPC 错误、结果版本和实际的覆盖及清理状态。请求 ID 用于配对，多次提交同一 ID 仍可产生多次调用。统计和录制请求均须带请求 ID。遇到连接中断或超时，调用者将结果标为未知，先核对原调用的运行回执再决定重试。 [JSON-RPC 2.0](https://www.jsonrpc.org/specification) · [Windows 参数与结果](WINDOWS-MVP.md)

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
| `camera.capture_status` | 参数含 `observation_id`。状态为 `starting`、`recording`、`draining`、`sealing`、`sealed` 或 `failed`。封存后返回 `capture_id`，失败时给出原因。 |
| `camera.mark` | 参数含 `observation_id`、`marker_id` 和可选 `label`。最多 64 个标记。ID 为 1–64 字节的 ASCII 字母、数字或 `-_.:`，标签最多 128 UTF-8 字节。标记用受理时的 QPC。同一 ID 和标签重试返回原标记，持久化状态从 `pending_seal` 到 `sealed`，失败回执为 `unsealed`。 |
| `camera.stop_capture` | 参数含 `observation_id`。首个已受理的停止固定排他截止 tick。截止后仍可轮询排空与封存状态。未收到停止请求时以原定窗口截止。 |

调用方在看到 `recording` 与 `ready_qpc` 后写起点标记，收到回执后执行动作，再写终点标记。就绪表示 ETW 消费者已打开、来源配置有效且目标实例有效，实际投递由来源回执核对。标记保存在带摘要的 ETW 回执中。普通权限读者用封存 ID 与 `marker_range: {"start":"action.start","end":"action.end"}` 查询，窗口为 `[start,end)`，也可继续使用显式 QPC 范围。标记区间和显式 QPC 区间各用一套入参。

目标采集的 `StartTraceW` 返回 Win32 1450 时，在同一个启动期限内用较小的初始 ETW 缓冲预留重试一次。成功后的原生封存回执在 `session.start_attempts` 报告每次请求的缓冲区大小、最小及最大个数和 Win32 结果。启动失败时，`camera.capture_status` 的 `failure.data.native_failure.attempts` 提供同样的尝试记录。回执仍以 Windows 报告的实际池和丢失计数判断覆盖。 [Windows 实现说明](WINDOWS-MVP.md)

录中事件和标记由有界内存保留，本切片的持久化边界是封存。窗口内的分段落盘和中断恢复后续验收。 [Windows 能力调研](OBSERVATION-RESEARCH.md)

旧事件选择模式下，模块加载和文件打开分别使用 `module_path_prefixes`、`file_path_prefixes`。模块行保留加载进程实例、模块路径、原始 QPC 和封存定位。采集请求可选 `measure_visibility: true`，在保留候选完成范围匹配后、序列化前另取 QPC，返回 `recorder_visible_qpc`。该时差量化来源记时到采集器该处理点的间隔。 [模块锚点与独立回读](MODULE-ANCHOR.md)

### 选择采集模块

`camera.capabilities` 的 `target_recording.modules` 列出随包交付的模块 ID、契约版本、配置、适用权限和作用域。每次采集显式选择模块。下面的请求只规划 UDP 和指定目录的文件打开。相同参数可交给 `camera.start_capture` 或 `camera.record_target`。调用方可以把选择保存成自己的配置。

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

## 舰队适配边界

一次动作可使用试用包内的 `tracescalpel-action.ps1`。它组合本页已有接口，产出绑定封存的交接回执和普通账号复验命令。 [现场动作交接](ACTION-HANDOFF.md)

| 环节 | 责任 |
| --- | --- |
| 选节点 | 舰队运行器按当前节点登记解析 `node_uid`，分别核验兼容能力、调用授权和实际可用传输。 |
| 分发 | 在声明兼容的节点复用同一 Windows 制品。发行回执绑定受信来源、完整源码提交、已锁定构建依赖、目标 OS/CPU、制品 SHA-256 和上游许可。调用节点校验已接收制品的字节与发行回执一致。 [ai-use 软件发行原则](https://github.com/youling/ai-use/blob/44757186d6a7edbd387f383084b6af8ee7f9b80d/30_PROTOCOLS/SOFTWARE_ARCHITECTURE_PRACTICE.md#21-标准化软件发行与跨节点可移植性) |
| 运行 | 舰队运行器在目标节点启动核验好的可执行文件并转接 stdio。节点配置、证据目录、权限和凭据由部署方绑定。权限随操作核验，例如 Windows 采集与普通令牌下的封存查询各走对应入口。 |
| 流转 | 返回有版本的结果和运行回执。回执关联节点、制品摘要、接口版本、调用与实际结果。封存证据按获授权的传输路径移交，接收方校验 manifest 和原件摘要。解释 QPC 时使用来源节点的启动域与校准证据。 |

TraceScalpel 当前提供节点内 API 和 Windows CI 正控。舰队接入通过实际传输和节点执行验证，参照舰队部署方的当前能力发现及授权。GhostFleet 当前主线描述的是原生 SSH 接入、节点纳管及状态回报。跨节点 TraceScalpel 调用和证据交接的验收归发行工单。 [GhostFleet 当前主线](https://github.com/youling/ghostfleet/blob/750b584ae4d3f73b3169efba389f3694b0479df3/README.md) · [TraceScalpel 发行验收](https://github.com/youling/TraceScalpel/issues/11)
