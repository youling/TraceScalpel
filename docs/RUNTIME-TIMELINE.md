# Windows 离线运行时记录与 ETW 时间线

从 v0.4.0 开始，普通权限的 `tracescalpel.exe` 可以把一份已保存的诊断记录和同一时间的 ETW 封存放在一条可分页的时间线上。插件是编译时登记的只读数据适配器。导入只写一份独立的派生文件，不会启动传感器、加载第三方代码或改写原封存。

## 先判断能回答什么

| 来源 | 显示与限制 |
|---|---|
| ETW 封存 | 支持 `etw_target` 和 `etw_owned`，事件保留原始 QPC。文件、配置、启用范围与损失沿用父封存 |
| `frida.diagnostics.v1` | 已保存的计数诊断。按 UTC 墙钟及来源分辨率估算时间区间，`qpc` 始终为 null。只有相对时间、没有同机声明或校准不可用时，在未对时视图单独读回 |
| `frida.timing.v1` | 已有逐事件 QPC 的时间投影，须明确声明同机同次启动、计时频率与时钟域。不会从接收时间反推事件发生时刻 |

必须有实际重叠的记录。新采的 ETW 不能补回历史空窗。时间相邻、同一个 PID、累计次数增长均不能证明因果或业务成功。旧记录缺少进程创建时间时，事件保持 `instance: unknown`。令牌权限只需能读父封存并写入所选私有目录。

## Agent 最短流程

在同一个 `TRACESCALPEL_EVIDENCE_DIR` 下放置原有封存目录和一个可读输入文件。使用已完成写入的副本。文件名约定为 `runtime-<input_id>.jsonl`，ID 为 1 至 64 位 ASCII 字母、数字、下划线或连字符。单个多行 JSON 对象可命名为 `runtime-<input_id>.json`，仅旧格式插件支持，须指定 `single_json: true`。

例如把两条合成观测保存到 `runtime-demo.jsonl`。时间值为假值，仅用于说明字段格式。

```jsonl
{"kind":"hook_event","event":"first_hit","t_ms":1000,"epoch_ms":1767240000000,"driver_pid":101,"sample":{"hit_index":1}}
{"written_at_local":"2026-01-01T12:00:05+08:00","driver_pid":101,"target_pid":202,"stats_seq":7,"counts":{"A":34},"disabled":{"A":true}}
```

1. 用 `camera.capabilities` 读取 `runtime_import`。用 `camera.verify_capture` 确认父封存。每个请求为一行 UTF-8 JSON-RPC，并带 ID。
2. 调用预检。替换示例 ID。只有已知原件和 ETW 来自同一台机器时才传 `same_host: true`。省略时仅保留为未对时来源。
3. 查看 `clock_state`、`receipt.coverage` 与 `loss_state`。预检不写文件。将 `receipt.input_sha256` 原样传给导入的 `expected_sha256`，防止文件在两次调用之间变化。
4. 确认 `timeline_id` 与预检的 `planned_timeline_id` 一致。将父封存目录和派生目录一起交给读者。使用 `camera.query_timeline` 读回，后续页将 `next_cursor` 原样填入 `cursor`，直到它为 null。

```jsonl
{"jsonrpc":"2.0","id":1,"method":"camera.plan_runtime_import","params":{"capture_id":"etw-1-2","input_id":"demo","adapter":"frida.diagnostics.v1","same_host":true}}
{"jsonrpc":"2.0","id":2,"method":"camera.import_runtime","params":{"capture_id":"etw-1-2","input_id":"demo","adapter":"frida.diagnostics.v1","same_host":true,"expected_sha256":"<receipt.input_sha256>"}}
{"jsonrpc":"2.0","id":3,"method":"camera.query_timeline","params":{"timeline_id":"<timeline_id>","limit":32}}
{"jsonrpc":"2.0","id":4,"method":"camera.query_timeline","params":{"timeline_id":"<timeline_id>","view":"unplaced","limit":32}}
```

默认 `view` 为 `merged`。可指定十进制字符串 `qpc_start`、`qpc_end`，或对含标记的父封存使用 `marker_range` 对象的 `start` 和 `end`。查询区间左闭右开。每页 1 至 128 行。游标绑定时间线、视图与范围。默认排序采用原始 QPC 或估计区间在封存内的起点，同刻按 ETW 在前、来源内稳定顺序在后显示。以名义排序点筛窗，贴边的时间区间可能跨过边界。窗口计数为零也不能排除边缘相交。不能用它确定同一毫秒内的先后。

`unplaced` 按输入顺序列出缺少时间、时钟不匹配、进程实例冲突和窗外记录，不接收时间范围。原始时间值仅在其来源域内有效。读回 ETW 细节时使用 `camera.query_events` 和 `locator` 核对。

## 插件合同

**计数诊断。** 每行一种已知形态，支持事件、统计快照、就绪、健康及停采后健康记录。仅保存数值、布尔状态和固定分类。额外字段不进入派生数据。输入文件仍由操作者保管。

- 事件 `kind=hook_event` 优先读 `epoch_ms`，也接受 `sample.epoch_ms`。外层与内层时间冲突则拒绝。保留 `t_ms` 为相对毫秒。来源没有逐事件全局序号，使用一基行号，`sequence_scope=input_line`。
- 统计快照使用 `written_epoch_ms` 或带明确时区的 `written_at_local`。保留 `stats_seq`，不将累计命中数跨行相加。只在各项均有有效计数与样本量且总数一致时返回 `inferred_unretained`。它表示估算未保留样本，不能当作传输丢失。限流或异常行单独计数。外部监测的相对秒数、对象内容和自由文本不作为该接口的时钟。
- 停采后健康监测使用带时区的 `at_local`，`elapsed_s` 仅为单独的相对秒数。就绪与健康分别使用 `ready_at_local`、`sampled_at_local`。保留样本上限和有限状态。驱动 PID 不转成目标 PID。只有 `target_pid` 与 `target_creation_filetime` 同时命中父封存选择器才标为匹配。
- 旧格式使用父封存首尾两组 QPC/FILETIME 锚点做整数线性估算。锚点必须包围封存、时钟递增、频率一致。整数 epoch 毫秒保留 1 ms 桶，带时区文本按小数位保留 1 s、100 ms、10 ms 或 1 ms 的时间桶。取样跨度超过 1 ms 或两端名义时长相差超过 2 ms 时停止换算。这两项是拒绝明显异常的工程阈值，无法保证真实误差上限。保留 `epoch_ms` 和 `estimated_bucket_qpc` 的半开区间。区间裁到已录窗口，允许同一毫秒内多条并列。

**逐事件时间投影。** 只接受单行时间对象，或 `{"type":"send","payload":{"seq":1,"qpc":"123"}}`。必需严格递增的 `seq`，可选 `qpc`、`relative_ms`、`pid`、`creation_filetime`、数值 `event_id`。拒绝其他字段。声明 `clock` 时使用 `{"domain":"<qpc_clock_domain>","frequency_hz":"<frequency_hz>","same_boot":true}`。声明方须已独立核实来源时钟。仅复制封存字段不构成同次启动的证明。可选 `uncertainty_ticks` 记录声明误差，查询不扩大区间。可选 `reported_drops` 为来源实际报告的丢失数，缺省未知。

## 交接、故障与预算

- `receipt.coverage` 反映整份输入。已放置、无时间、未对齐、越界、实例冲突互斥。实例未知、限流和异常为独立计数。未提供计数分母时不报告完整采集率。未对时视图不会把来源时间冒充统一时间。
- `window_coverage` 报告当前查询窗及跨页总命中。父封存的 `etw.coverage_complete` 只覆盖原录制窗口，目标会话损失另见 `target_coverage`。导入成功允许零重叠。
- 每份输入最多 8 MiB、65,536 行，每行含换行最多 256 KiB，单 JSON 对象同此预算。派生文件上限 16 MiB。超限、格式错误或输入摘要变化均不发布部分结果。
- `timeline-<SHA256>/timeline.jsonl` 包含版本、父清单摘要、来源摘要及排序后的最小记录。每次查询复核派生文件和父封存，原输入移走后仍可读回。原件定位以导入时的 SHA-256 和行号为准。原始输入、父目录与派生目录须由调用者保持静止。中断留下的 pending 目录不参与读回，原件不变时可再次导入。摘要用于故障检测，不是身份认证。
- 每份时间线绑定一个父封存和一份导入。未提供实时传输、会话控制或 Perfetto 导出。旧封存和既有 Agent API 继续有效。
