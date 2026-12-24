# 独立离线事件源封存

[使用指南](GUIDE.zh-CN.md) · [English](OFFLINE-SOURCE.en.md)

TraceScalpel 0.7.0 可以单独封存已保存的 v1 事件流。普通权限进程通过标准输入提交 JSON-RPC，通过同一个封存 ID 验证和分页读回。请求只需访问同一个现有私有证据目录，无需运行采集或先建立 ETW 父封存。

在 `camera.capabilities` 的 `offline_source` 中查看入口、适配器和预算。支持 `runtime.events.v1` 和 `frida.events.v1`。两者沿用 [v1 事件格式](RUNTIME-EVENT.md#文件) 的首行来源头及严格的事件字段，分别接受直接事件对象和已保存的 `send` 外层。使用通用合成数据或已获准留存的非敏感事件元数据。

## 发布与独立读回

将 `TRACESCALPEL_EVIDENCE_DIR` 设置为现有的私有证据目录。把数据保存到该目录下的 `runtime-demo.jsonl` 后，向 `tracescalpel.exe` 标准输入逐行提交以下请求。用第一条响应返回的 `result.source_seal_id` 替换占位 ID。

```jsonl
{"jsonrpc":"2.0","id":1,"method":"camera.seal_source","params":{"adapter":"runtime.events.v1","input_id":"demo"}}
{"jsonrpc":"2.0","id":2,"method":"camera.verify_source","params":{"source_seal_id":"<封存 ID>"}}
{"jsonrpc":"2.0","id":3,"method":"camera.query_source","params":{"source_seal_id":"<封存 ID>","qpc_start":"15000","qpc_end":"18000","event_id":9,"limit":16}}
```

- `camera.seal_source` 校验整份输入后才发布。调用方可传 `expected_sha256` 固定预期的原始字节摘要，摘要不一致时整份拒绝。输入最多 8 MiB、每行最多 256 KiB、首行外最多 65,536 条事件。拒绝重复或倒序的来源序号。
- 封存位于 `source-<sha256>/source.jsonl`。文件以一行封存格式和适配器声明开头，其余是输入原始字节。封存 ID 对整个文件取 SHA-256。内容和适配器相同时，重复或并行提交得到同一个 ID，输入文件名可不同。
- `camera.verify_source` 使用 ID 校验封存摘要，再按同一规则验证保存内容，返回有界回执。独立读进程可在原输入文件移除后执行验证和查询。完整性是对封存字节及格式的校验。来源标签、进程实例、线程编号和账本数值来自输入声明。

## 分页与证据定位

查询的 `qpc_start` 包含端点，`qpc_end` 排除端点，两者均可省略。范围只在该封存的 `receipt.stream.clock_domain` 内有效。边界是和输入事件相同的十进制计数器字符串，省略上界时可以查询到最大合法事件刻度。可再按 `event_id` 精确筛选。默认每页 128 条，允许 1 至 128 条。

结果按输入行号稳定排列。使用同一封存和筛选条件，并把 `next_cursor` 原样作为下一次请求的 `cursor`。最后一页返回空光标。每页保留整份封存的 `receipt`；`events` 只含当前页。事件的 `locator.sha256` 是原输入摘要，`locator.line` 是原输入中的物理行号，文件头算第一行。事件的 `sequence_scope` 为 `stream`，表示序号仅标识该来源流内的顺序。

`receipt.coverage` 记录实际事件行数、已观察刻度的最小值和最大值、以及相邻已知序号的缺口。`coverage_complete` 为未知。仅当来源明确提供 `events_dropped` 时，`loss_state` 才是 `reported`，具体数值随 `receipt.stream` 原样报告。样本丢失、限流和事件序号缺口是不同证据。仅有文件头的输入可以提供来源账本，对应零条已保留事件。

`receipt.stream.frequency_hz` 表示来源时钟刻度。独立封存未声明跨来源时钟可比，`clock_alignment` 为 `unattested`，`uncertainty_ticks` 为未知。该流程没有量测采集延迟、动作到观测的偏差或跨域同步误差。需要与 ETW 放在同一视图时，使用已有的[运行时补充封存](RUNTIME-TIMELINE.md)及其时钟对齐条件。
