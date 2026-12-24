# Windows 通用运行时事件 v1

0.7.0 起不依附 ETW 的单独读回请参见[独立离线源](OFFLINE-SOURCE.md)。下文的导入命令用于和已有 ETW 封存对照。

从 0.6.0 起，普通权限进程可以导入已经保存的元数据。运行 `tracescalpel.exe`，在标准输入上逐行提交 JSON-RPC。先查询 `camera.capabilities` 的 `runtime_import.adapters`，检查目标 ID、`stream.schema` 和 `stream.row_definition`。仅导入离线文件。使用两个新入口均无须安装 Frida 或 Python。

| 适配器 | 文件首行 | 后续每行 |
| --- | --- | --- |
| `runtime.events.v1` | 通用头 | 事件对象 |
| `frida.events.v1` | 同一通用头 | 已保存的 send 消息，payload 为事件对象 |

既有投影和旧诊断继续用 [0.4 / 0.5 格式](RUNTIME-TIMELINE.md)。选择依据是文件结构。不要将旧诊断改名后直接交给新入口。无事件 QPC 或实例创建时间时沿用旧格式，禁止从导入时刻、接收时刻或 PID 猜测。

## 文件

在已有私有证据目录下准备 `runtime-demo.jsonl`。一份文件限定一个来源、一个批次、一个进程实例、一个时钟域。以下使用虚构数据。

```jsonl
{"schema":"trace_scalpel.runtime_event.v1","source":"demo","source_id":"run-1","clock_domain":"etw-demo:qpc","frequency_hz":"10000000","pid":777,"target_creation_filetime":"133456789012345678","events_dropped":"0"}
{"seq":"1","qpc":"15000","tid":7,"event_id":9}
{"seq":"2","qpc":"15000","tid":8,"event_id":9}
```

使用 `frida.events.v1` 时保留相同首行，后续两行换为以下格式。

```jsonl
{"type":"send","payload":{"seq":"1","qpc":"15000","tid":7,"event_id":9}}
{"type":"send","payload":{"seq":"2","qpc":"15000","tid":8,"event_id":9}}
```

[机读结构](../schemas/runtime-event.v1.schema.json) 定义单行形状。用 [Python 标准库示例](../examples/runtime_events.py) 的 `write_events` 写入现有的标准元数据。可选命令 `python examples/runtime_events.py` 输出两组模拟线程交替的 100 行事件及一行文件头，加 `--envelope` 切换消息外层。示例仅生成合成数据，不接触进程。输出需保存为 UTF-8。

| 位置 | 必填字段与语义 |
| --- | --- |
| 文件头 | `schema` 固定如上。`source` 为来源，`source_id` 为批次。各 1 至 64 位 ASCII 字母、数字、点、下划线或连字符。只填非敏感标签。 |
| 文件头 | `clock_domain` 为来源记录的时钟域，1 至 110 位 ASCII 字母、数字、冒号或连字符。`frequency_hz` 为 1 至 10,000,000,000 的十进制字符串。 |
| 文件头 | `pid` 是非零 u32，`target_creation_filetime` 是非零 u64 十进制字符串，单位为自 1601 年 UTC 起的 100 ns。 |
| 每个事件 | `seq` 是非零 u64 十进制字符串，跨线程按输入顺序严格递增。`qpc` 是 0 至 2⁶³−1 的十进制字符串，单位为事件发生时的计数器刻度。时间允许相同或乱序。 |
| 每个事件 | `tid` 是非零 u32，`event_id` 是 u32 分类码。分类含义由调用方定义。 |

文件头可选 `count`、`sample_count`、`events_dropped`、`samples_dropped` 为整批总量，取值是 0 至 2⁵³−1 的十进制字符串。`sample_count` 需要 `count` 且不能更大。前两项用于报告推算差额，后两项仅记录来源明确报告的丢失。可选布尔值 `rate_limited` 独立表示限流。未知值省略。整批总量不必等于文件行数。新合同不同时接收请求级 `reported_drops`。

十进制字符串无符号、无前导零。pid、tid、event_id 仅允许无符号 JSON 整数字面量，拒绝带小数点或指数的写法。禁止额外字段、重复键、数组代替对象、二进制附加项和任意消息内容。运行时另外验证数值上限、序号、计数及请求时钟。最多 8 MiB 输入、每行 256 KiB、首行外 0 至 65,536 条事件，补充封存最多 16 MiB。超限时整份拒收。只有文件头时保留零行和丢失声明，空文件则拒收。零行无法证明全程无活动。

## 预检、导入、查询

设置 `TRACESCALPEL_EVIDENCE_DIR` 指向现有证据目录。仍需一份完整可验证的 `etw_owned` 或 `etw_target` 父封存。以下请求使用占位 ID，未声明同次启动，结果应在未放置视图。

```jsonl
{"jsonrpc":"2.0","id":1,"method":"camera.plan_runtime_import","params":{"capture_id":"<父封存 ID>","input_id":"demo","adapter":"runtime.events.v1"}}
{"jsonrpc":"2.0","id":2,"method":"camera.import_runtime","params":{"capture_id":"<父封存 ID>","input_id":"demo","adapter":"runtime.events.v1","expected_sha256":"<预检返回的 receipt.input_sha256>"}}
{"jsonrpc":"2.0","id":3,"method":"camera.query_timeline","params":{"timeline_id":"<导入返回的 timeline_id>","view":"unplaced","limit":32}}
```

1. 只有调用方已核实同机同次启动，才在计划和导入的 params 中同时加入 `"clock":{"domain":"etw-demo:qpc","frequency_hz":"10000000","same_boot":true}`。示例域名为假值。文件头与请求矛盾会被拒绝。声明与父封存不符、未声明或未证明同次启动时，保持未对齐。禁止抄写父时钟来制造对齐。
2. 每条响应先检查 `error`。一次请求失败后仍能继续读取请求，进程退出 0 无法证明该请求成功。预检不发布文件。导入后核对 `planned_timeline_id` 与 `timeline_id`。两个适配器的原文件摘要不同，对应不同 ID。
3. 查询 `merged` 或 `unplaced`，重复原条件并传入 `cursor=next_cursor` 直至空。每页检查 `integrity`。物理行从 2 开始。相同刻度按 ETW 优先、再按来源原行号稳定排列。顺序不代表因果。
4. `receipt.stream` 保留来源声明。逐行 `source` 是适配器 ID，`producer` 和 `source_id` 来自文件头，`locator` 绑定原始摘要和行号。仅 PID 和创建时间均命中目标选择器时标记匹配。无选择器的自有封存保持未知，明确冲突不能放置。线程 ID 仅为来源报告的编号。
5. `receipt.coverage` 说明整份文件如何放置。`source_coverage` 说明计数与限流。事件丢失的 exact 只表示有明确报告，样本差额与序号缺口不能当作确切丢失数累加。`window_coverage` 说明本次查询窗，整批计数不会随着翻页变化。序号缺口只在相邻已知序号间计算。宽整数调用方请读取 source_coverage.counters.sequence_gaps_decimal，兼容字段 receipt.coverage.sequence_gaps 可能超出 JavaScript 安全整数范围。

设计依据见[来源调研](RUNTIME-EVENT-RESEARCH.md)。本版不包含运行时注入、脚本加载或第三方业务适配。
