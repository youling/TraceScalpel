# Windows 安全事件回查

2026-12-20 · Windows x64 预览 · [#29](https://github.com/youling/TraceScalpel/issues/29) · [Agent API](AGENT-API.md)

## 先选来源

有两类常被称作 Windows Security 的日志。要核对进程、登录、对象访问或连接审计，选 `windows.eventlog.security`。要核对防病毒扫描、检测或处置，选 `windows.eventlog.defender`。两者按通道单独试读。一次请求只读一个来源，返回事件头，使用者无需开启采集会话。

| 来源与提供者 | 允许的事件及含义 | 推断边界 |
| --- | --- | --- |
| `Security` · `Microsoft-Windows-Security-Auditing` | [4624 登录成功](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)、[4625 登录失败](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)、[4719 审计策略变化](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719) | Windows 登录事件不能证明某个应用的业务登录。策略变化记录也不能还原全部历史设置。 |
| 同上 | [4688 创建进程](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)、[4689 退出进程](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4689) | 分别依赖对应审计子类。系统头里的执行者 PID 与事件数据内的新进程 PID 语义不同。本版不推断进程实例。 |
| 同上 | [4663 对象访问](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663) | 受对象审计和 SACL 等约束，范围可包括注册表等对象。不能用作全盘文件读写计数。 |
| 同上 | [5156 允许连接](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5156)、[5157 阻止连接](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5157) | Windows 筛选平台的连接裁决。既有连接上收发多少次、多少字节仍看 ETW。 |
| `Microsoft-Windows-Windows Defender/Operational` · `Microsoft-Windows-Windows Defender` | [1000/1001/1002 扫描开始、完成、中止，1116/1117 检测、采取操作，5007 配置变化](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) | 仅限 Defender Antivirus。1117 的具体操作和处置结果要查原记录，不能单凭编号判为清除成功。 |

## 操作与权限

解压发行包后，在当前账号的 PowerShell 中先试读。`tracescalpel.exe` 使用启动者的令牌。`camera.capabilities` 的 `result.event_log.modules` 提供静态目录，发现目录本身不读日志。

```powershell
$probe = '{"jsonrpc":"2.0","id":1,"method":"camera.probe_event_log","params":{"source":"windows.eventlog.security"}}'
$check = ($probe | .\tracescalpel.exe | ConvertFrom-Json).result
if ($check.state -eq 'readable') {
    $query = '{"jsonrpc":"2.0","id":2,"method":"camera.query_event_log","params":{"source":"windows.eventlog.security","event_ids":[4688,4689],"window":{"last_seconds":600},"limit":32}}'
    ($query | .\tracescalpel.exe | ConvertFrom-Json).result.coverage
} else {
    $check
}
```

`access_denied` 说明该令牌无法完成读取。检查是否已有获准的读账号或管理终端，再在该上下文用同一命令试读。管理员标志只作记录。Windows 支持为安全日志单独配置读权限，工具不修改组成员、ACL、特权、审计设置或日志。旧 [Event Logging](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-logging-security) 的特权说明涉及旧接口，当前以[通道访问权限](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/set-event-log-security-locally-or-via-group-policy)和实际试读为准。

也可以只查看 Defender 扫描记录。以下是给 Agent 的两条独立请求，每行一条，先判断试读结果。

```jsonl
{"jsonrpc":"2.0","id":"probe","method":"camera.probe_event_log","params":{"source":"windows.eventlog.defender"}}
{"jsonrpc":"2.0","id":"scan","method":"camera.query_event_log","params":{"source":"windows.eventlog.defender","event_ids":[1000,1001,1002],"window":{"last_seconds":86400},"limit":16}}
```

- `full` 模式支持试读、单查和多次回查。`--survey` 保持原有的纯统计接口。与正在录制的观察会话共用连接会返回 `-32011`，请单开查询进程。无需证据目录、驱动、系统 ETW 槽位或网络访问。
- 选非空、无重复的编号子集，`limit` 为 1–256。`window` 二选一，`{"last_seconds":600}` 为过去 1–86400 秒的相对形式，`{"unix_ms":{"start":1700000000000,"end":1700000600000}}` 为半开 UTC 毫秒区间，左闭右开，最长 24 小时，支持 1970–9999 年。后者也可查询仍在保留期内的更早窗口。禁止任意 XPath、通道、服务器、文件路径或额外字段。无效参数返回 `-32602`。
- 响应含版本、来源、通道、提供者、令牌提升状态和调用耗时。试读仅取得最多一个句柄，不渲染其内容。`result.state=readable` 表示当次可枚举，实际查询仍要检查 `result.coverage.state`。
- 单次查询回显 `window_unix_ms`、`event_ids` 和 `limit`。`coverage.events` 按通道逆序，含 `event_id`、十进制字符串 `record_id` 与 `filetime_100ns_utc`。后两项用字符串保留整数精度。时间原点为 UTC 1601-01-01，换算 Unix 毫秒用整数计算 `(ticks - 116444736000000000) / 10000`。不请求正文、账户、命令行、路径、地址或原始 XML。
- `returned_counts` 仅统计返回行。`query_exhausted=true` 表示本次枚举读到末尾。源端审计配置、历史轮转、清空、迟到和跨线程顺序均有不确定性，`source_completeness` 恒为 `unknown`。日志服务可继续写入，同一窗口再次读取可能有差异。定位时同时核对来源、机器、记录编号、事件编号及时间。回查不会生成可离线验证的封存。

| 查询状态 | 如何处理 |
| --- | --- |
| `ok` / `no_matches` | 本次查询读完，有命中或零命中。零命中只说明当前可读记录中未匹配。 |
| `truncated` | 已发现限额之外的记录。按时间或事件类拆分。若同一毫秒同一事件类仍超限，当前没有完整分页保障。 |
| `partial` | 保留已验证的前缀。检查 `failure.kind`、`stage`、`win32`，不能当作完整窗口。 |
| `access_denied` / `channel_missing` / `timed_out` / `stale` / `unavailable` | 未取得可用行，计数为 `null`。检查权限、通道存在性、超时或结果失效原因。必要时缩窗重查，避免盲重试。 |

## 固定窗口多次回查

刚做完一个动作时，调用一次 `camera.recheck_event_log`，比较同一窗口的四次读取。已经稳定的历史窗口通常用单查即可。以下例子只看创建进程的审计事件，须先确认通道可读。

```jsonl
{"jsonrpc":"2.0","id":3,"method":"camera.recheck_event_log","params":{"source":"windows.eventlog.security","event_ids":[4688],"window":{"last_seconds":60},"limit":32}}
```

- 自 v0.3.0 起，`camera.capabilities.result.event_log.recheck` 提供预算。复用单查参数，相对窗口在开始前只换算一次，绝对窗口的右端不得晚于当前时间。四轮都使用响应的 `window_unix_ms`。窗口右端以后的事件不会因等待而进入结果。
- `schedule.offsets_ms` 为相对同一起点的 0、250、1000、3000 ms。实际开始、结束见 `coverage.passes[].started_us`、`finished_us`，单位为微秒。上一轮慢时，下一轮可能推迟。每轮枚举预算 3 秒，整次含等待共用 6 秒协作式预算。同步系统调用可能更久，这段时间同一连接无法响应其他请求。
- 每轮逆序最多取 `limit` 条，合并最多 `4 × limit` 条，上限 1024。响应 `trace_scalpel.event_log_recheck.v1` 在单次请求的固定来源内，按事件编号、记录编号和 UTC FILETIME 三者去重，按三者数值排序。每条 `seen_in` 是从 0 开始的轮号列表，如 `[1,3]` 表示第二和第四轮看到。此定位只在当前请求内使用。
- `coverage.unique` 为并集大小，`additional_after_first` 为首轮后首次看到的数量，有数据可比较的轮次不足两轮时为 `null`。各轮 `rows` 为原始返回行数，`unique` 为本轮去重数，`new` 和 `repeated` 与全部先前轮次比较。`missing_from_previous` 只对比上一轮，首轮、出现截断后或当前轮未读完时为 `null`。
- 截断后仍继续比较，`any_truncated` 保留记录。发生错误则停止，保留可用前缀，已取得部分结果时总状态为 `partial`。未取得可用结果时，计数为 `null` 且返回错误原因。只有四轮都读完，`all_queries_exhausted` 才为真。
- 新增和消失都是观察差异。截断、轮转、背景事件和记录可见性都可能影响结果。首见轮结束只能给出观察上界。不能据此认定漏采、测出精确写入延迟或认定某个进程产生了记录。

### 怎样验证差异

`validation/event_log.ps1` 先用 .NET 独立枚举已稳定的窗口，再核对每轮前缀、截断和时间边界。`validation/event_log_visibility.ps1` 在同一预热连接上分别关闭查询、单查、多次回查。每组单独启动一个自有进程，记录动作耗时、结束到返回的耗时、Agent 的进程 CPU 时间、进程累计峰值工作集、句柄变化和响应字节数。每组一次，只作冒烟验证，无法据此估算长期性能。

对照程序在测量后通过 [EventLogReader](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventlogreader) 单独查询动作窗口及紧随的一秒，按 [4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) 的 `NewProcessId` 在本地比对自有子进程。只输出汇总。匹配缺失、重复或对照截断时不判成功。Defender 只测读取路径，不触发扫描。详见 [#33](https://github.com/youling/TraceScalpel/issues/33)。

## 架构调研与取舍

基线为 [v0.1.1](https://github.com/youling/TraceScalpel/tree/be57c14c29ff655a67ac5beb8408512be031ff3e)。已有四个可选 ETW 模块围绕进程实例、QPC 和目标封存工作。此次增加内置的历史来源目录，沿用 JSON-RPC 和现有 `windows-sys 0.61.2` 绑定，只启用 EventLog 功能。Windows 自带 `wevtapi.dll`，无新增第三方运行时。与 [#26](https://github.com/youling/TraceScalpel/issues/26) 的外部进程插件试验分开验收。

```mermaid
flowchart TD
    A["Agent"] --> D["能力目录<br/>Capabilities"]
    D --> P["按所选通道试读<br/>Probe one channel"]
    P -->|可读 / readable| Q["指定 UTC 窗口和编号<br/>UTC window and IDs"]
    P -->|拒绝或不可用 / unavailable| F["返回失败阶段和错误码<br/>Failure stage and code"]
    Q --> W["Windows Event Log 过滤<br/>Windows Event Log filter"]
    W --> R["只渲染三个标量<br/>Read three scalar fields"]
    R --> S["范围校验及计数<br/>Check scope and count"]
    S --> H["事件头和覆盖回执<br/>Headers and coverage"]
    W -->|失败 / failed| F
```

| 路线 | 证据和决定 |
| --- | --- |
| 本机按需查询 | [EvtQuery](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery) 在同一线程以固定提供者、编号和绝对时间过滤。采用[受限 XPath](https://learn.microsoft.com/en-us/windows/win32/wes/consuming-events)，单通道、最多八种编号。[逆序](https://learn.microsoft.com/en-us/windows/win32/api/winevt/ne-winevt-evt_query_flags)取最近记录。 |
| 行数和内存 | [EvtNext](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtnext) 每次一个句柄，多取一个作为截断证据。[EvtCreateRenderContext](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtcreaterendercontext) 与 [EvtRender](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtrender) 只取三个定长标量，核对类型、范围与计数。3 秒协作式预算约束枚举，无法抢占同步系统调用，行数上限也不能约束服务端扫描量。硬时限由宿主对独立查询进程设置。 |
| 命令行和对照 | [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)、[wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) 适合人工复核。产品直接调用[现代 Windows API](https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log)，避免子进程与本地化消息解析。验证脚本用 .NET EventLogReader 独立枚举，同一 Windows 服务意味着两者可能有共同盲区。 |
| 实时通知和续读 | [EvtSubscribe](https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events) 有回调和拉取方式。[书签](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events)和[严格续订](https://learn.microsoft.com/en-us/windows/win32/api/winevt/ne-winevt-evt_subscribe_flags)适合后续连续采集。需验证轮转、书签失效、回压、重启重复和最后一次落盘后再推进游标。 |
| 集中采集 | [WEF](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection) 适合已有采集器的舰队，仍受源端策略和转发延迟限制。[OpenTelemetry Receiver](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/receiver/windowseventlogreceiver/README.md) 和 [Winlogbeat](https://www.elastic.co/docs/reference/beats/winlogbeat/configuration-winlogbeat-options) 的分批和进度管理值得复用。单机短查询无需常驻服务，本版不打包这些工具。 |
| 离线分析和更多来源 | 原生查询也能处理存档，[Rust evtx](https://docs.rs/crate/evtx/latest) 可作离线解析对照。需要另定获准文件输入和完整性合同。[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) 是独立来源，需要本机安装和配置。本版均不依赖。 |

## 验收与下一步

1. 本版在普通令牌验证读取和拒绝分支。`cargo test --locked --lib event_log` 覆盖参数、故障、限额和边界。源码目录的 `./validation/event_log.ps1 -Source security` 或 `-Source defender` 需要相应通道有可读的近期样本，缺样本会失败。对照最近四条以内的 ID、记录编号、时间、提供者、通道和额外一条的存在性，并回查单毫秒。Windows CI 对 Security 测试调试版与解压后的发行包，只输出汇总结论。
2. 进行跨来源比对前用自有动作实测写入延迟、UTC 校准及误差带。[QPC 与 UTC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps) 用途不同。FILETIME 的 100 ns 表示单位无法证明实际动作精度。首版 `qpc_alignment=unverified`、`process_attribution=unknown`。目标 PID 和业务归属须另有证据。
3. 连续订阅、按目标实例归属、联合封存待上述验证完成再评估。系统 ETW 启动 [#23](https://github.com/youling/TraceScalpel/issues/23) 的现场退出条件保留。
