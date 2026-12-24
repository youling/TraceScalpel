# Windows 离线运行时记录与 ETW 时间线

只想复验一个 v1 来源而没有 ETW 父封存时，请使用 [0.7.0 独立离线源](OFFLINE-SOURCE.md)。

从 v0.4.0 开始，普通权限的 `tracescalpel.exe` 可以把一份已保存的诊断记录和同一时间的 ETW 封存放在一条可分页的时间线上。插件是编译时登记的只读数据适配器。导入只写一份独立的派生文件，不会启动传感器、加载第三方代码或改写原封存。

0.6.0 新增 [通用事件合同与离线 Frida 消息](RUNTIME-EVENT.md)，提供独立的格式 ID、机读结构和样例。下文两种已有格式保持兼容。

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

- 事件 `kind=hook_event` 优先读 `epoch_ms`，也接受 `sample.epoch_ms`。同名字段的冲突按下表逐项判断。保留 `t_ms` 为相对毫秒。来源没有逐事件全局序号，使用一基行号，`sequence_scope=input_line`。
- 统计快照使用 `written_epoch_ms` 或带明确时区的 `written_at_local`。保留 `stats_seq`，不将累计命中数跨行相加。只在各项均有有效计数与样本量且总数一致时返回 `inferred_unretained`。它表示估算未保留样本，不能当作传输丢失。限流或异常行单独计数。外部监测的相对秒数、对象内容和自由文本不作为该接口的时钟。
- 停采后健康监测使用带时区的 `at_local`，`elapsed_s` 仅为单独的相对秒数。就绪与健康分别使用 `ready_at_local`、`sampled_at_local`。保留样本上限和有限状态。驱动 PID 不转成目标 PID。只有 `target_pid` 与 `target_creation_filetime` 同时命中父封存选择器才标为匹配。
- 旧格式使用父封存首尾两组 QPC/FILETIME 锚点做整数线性估算。锚点必须包围封存、时钟递增、频率一致。整数 epoch 毫秒保留 1 ms 桶，带时区文本按小数位保留 1 s、100 ms、10 ms 或 1 ms 的时间桶。取样跨度超过 1 ms 或两端名义时长之差超过本次锚点容差 时停止换算。这两项是拒绝明显异常的工程阈值，无法保证真实误差上限。保留 `epoch_ms` 和 `estimated_bucket_qpc` 的半开区间。区间裁到已录窗口，允许同一毫秒内多条并列。

### v0.5 诊断选项与回执

仅在 `frida.diagnostics.v1` 的计划和导入参数中使用。两次请求用同一组参数，导入时带上预检返回的原始 `input_sha256` 作为 `expected_sha256`，核对实际 ID 和计划 ID。两个容差均为 0 到 100 的整数毫秒，互相独立。若要复现 0.4 的两个阈值，分别设为 0 和 2。

| 参数 | 默认 | 作用 |
| --- | --- | --- |
| `timestamp_tolerance_ms` | 同主机声明为真时 5，其他情况 0 | 各自比较内外两份 `epoch_ms` 和两份 `t_ms`。容差内保留外层事件时间和内层采样时间。超出即以 `-32602` 返回行、字段、内外值、绝对差、阈值，不发布部分封存。 |
| `anchor_tolerance_ms` | 5 | 只比较两锚点间 UTC 与 QPC 的时长残差。超限记录为 `anchor_residual_exceeds_tolerance`。无同主机声明时始终禁止跨域放置。 |

以下三行演示旧记录的事件、累计快照和健康状态。时间均为假值。

```jsonl
{"kind":"hook_event","event":"first_hit","epoch_ms":1000,"t_ms":9,"sample":{"epoch_ms":1002,"t_ms":10}}
{"stats_seq":1,"written_epoch_ms":1003,"hooks":[{"count":100,"sample_count":30,"disabled":true}]}
{"sampled_at_local":"1970-01-01T00:00:01.004Z","alive":true}
```

- 同机默认下首行采用 1000 和 9。`normalization.count` 按行去重，`lines` 和 `deltas_ms` 展示前 8 个有差异的行号及各行最大差，超出时标明截断。用 `locator.line` 与 `diagnostic.normalization` 逐行复核两个原值和差。策略为 `outer-wins`。源文件保持不变。
- `receipt.calibration` 给出两端读时最大跨度、残差、阈值和 Unix 毫秒半开区间。`time_overlap` 指来源最早至最晚时间范围和父窗是否相交，`window_delta_ms` 为两范围最近距离，相接为零且不相交。时钟不可比时均为 null。`overlapping_buckets` 是名义相交的记录数，在残差与实例判断之前统计。两条记录分处窗口两侧时，范围相交也可能为零命中。
- `estimated_rows` 只统计已放置的 UTC 估计。严格区分 `no_time_overlap`、`no_bucket_in_window`、残差超限和实例冲突。查询保留 `time_quality=utc_ms_estimate`，增加 `time_basis=estimated_utc_from_anchor`、`confidence=low` 和 `uncertainty_ms`。该估计由桶宽、残差、最大读时跨度和内外 UTC 差相加，不含相对毫秒差，也无法界定采集延迟或真实误差上限。
- `source_coverage` 单独报告整份输入的限流、诊断异常、序号缺口和计数。仅 `reported_drops` 提供精确事件丢失值。`samples_dropped` 未知为 null。最近一条输入快照中所有计数有效且一致时，`samples_truncated` 是命中数减保留数的推算值，本例为 70，原因记为 `inferred_unretained`。无法由此证明截断原因。累计快照不能跨行求和。限流意味着 partial，零报告丢失仍不能证明来源完整。旧封存缺少的新字段不追补。

**逐事件时间投影。** 只接受单行时间对象，或 `{"type":"send","payload":{"seq":1,"qpc":"123"}}`。必需严格递增的 `seq`，可选 `qpc`、`relative_ms`、`pid`、`creation_filetime`、数值 `event_id`。拒绝其他字段。声明 `clock` 时使用 `{"domain":"<qpc_clock_domain>","frequency_hz":"<frequency_hz>","same_boot":true}`。声明方须已独立核实来源时钟。仅复制封存字段不构成同次启动的证明。可选 `uncertainty_ticks` 记录声明误差，查询不扩大区间。可选 `reported_drops` 为来源实际报告的丢失数，缺省未知。

## 交接、故障与预算

- `receipt.coverage` 反映整份输入。已放置、无时间、未对齐、越界、实例冲突互斥。实例未知、限流和异常为独立计数。未提供计数分母时不报告完整采集率。未对时视图不会把来源时间冒充统一时间。
- `window_coverage` 报告当前查询窗及跨页总命中。父封存的 `etw.coverage_complete` 只覆盖原录制窗口，目标会话损失另见 `target_coverage`。导入成功允许零重叠。
- 每份输入最多 8 MiB、65,536 行，每行含换行最多 256 KiB，单 JSON 对象同此预算。派生文件上限 16 MiB。超限、格式错误或输入摘要变化均不发布部分结果。
- `timeline-<SHA256>/timeline.jsonl` 包含版本、父清单摘要、来源摘要及排序后的最小记录。每次查询复核派生文件和父封存，原输入移走后仍可读回。原件定位以导入时的 SHA-256 和行号为准。原始输入、父目录与派生目录须由调用者保持静止。中断留下的 pending 目录不参与读回，原件不变时可再次导入。摘要用于故障检测，不是身份认证。
- 每份时间线绑定一个父封存和一份导入。未提供实时传输、会话控制或 Perfetto 导出。旧封存和既有 Agent API 继续有效。
