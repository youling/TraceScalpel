# 目标过滤与分段缓冲

[使用指南](GUIDE.zh-CN.md) · [English](FILTERING.en.md)

0.7.0 的目标录制适用于 Windows x64 短窗口。先在普通权限下用 `camera.capabilities` 查看 `target_recording.buffering`，再用 `camera.plan_capture` 核对模块、权限和预算。实际采集需要管理员权限。以下请求使用假进程实例，只演示计划。

```json
{"jsonrpc":"2.0","id":1,"method":"camera.plan_capture","params":{"backend":"sqlite","capture":{"seconds":10,"processes":[{"pid":14,"creation_filetime":"134000000000000000"}],"modules":[{"id":"windows.etw.tcp"}],"max_rows":20000,"buffering":"segmented"}}}
```

`camera.record_target` 和 `camera.start_capture` 共用同一请求。内存模式下不创建临时段和写线程。两个模式都要求显式 `max_rows`，均以先达到的预算为准，每条详情最多 4,095 字节。

| capture.buffering | 最多保留行 | 累计详情 | 合适场景 |
|---|---:|---:|---|
| `memory`，省略时默认 | 8,192 | 2 MiB | 小窗口，避免窗口内写文件 |
| `segmented`，显式选择 | 24,576 | 6 MiB | 已知命中量较大，私有证据目录有写入余量 |

行、详情、ETW 缓冲和索引文件有各自的边界。6 MiB 仅指行详情累计值。实际磁盘成本还包括临时帧、JSONL 外层、数据库、日志和清单。redb 索引单文件上限为 32 MiB，其他证据文件沿用至多 16 MiB 的约束。24,576 条、每条 256 字节的乱序夹具裁剪一条后，实测 redb 索引为 17,829,888 字节，超出旧上限。摘要每次只读 16 KiB。更大索引超限时仍会封存失败。录制上限仍为 60 秒。高频观测前建议用同一目标和选择条件的短窗估算行数及字节率，并给突发留出余量。

```mermaid
flowchart TD
  E[ETW 来源开关] --> W[QPC 半开窗口]
  W --> S[所选插件和版本]
  S --> P[进程或线程归属与路径]
  P --> B[保留预算]
  B --> M[默认内存]
  B --> Q[分段模式：有界队列]
  Q --> T[专用写线程与临时帧]
  T --> C[停采排空与最终时间裁剪]
  M --> C
  C --> F[写入 JSONL 和所选索引]
  F --> V[校验并发布清单]
```

## 归属和回执

进程在开窗前用 PID 与创建 FILETIME 固定。单目标在事件回调中直接比较已固定实例的 PID，多目标沿用实例表。文件打开以已固定的初始线程归属，无法覆盖随后创建的所有线程。模块和网络使用事件主体 PID。网络类型共享系统开关，未选择的类型仍可能到达回调。路径按现有 NT 目录与组件边界匹配。按所选插件建立只读查找表，回调复用序列化缓冲，只有保留行拥有详情副本。

- `counts.received` 统计窗内回调。范围外、未选择、路径不符、初始线程不匹配、主体未知和解码缺口各有计数。初始线程不匹配可能含非目标线程和未覆盖线程。
- `counts.row_budget_dropped`、`byte_budget_dropped`、`queue_dropped` 任一非零都标部分覆盖。队列满时保留待写批次，拒收当前新行，后续行可重试入队。队列判定先于本行 JSON 编码与字节检查，原因不重复计数。系统级丢失另看 `session.stop_stats`。
- `buffering.staged_batches`、`staged_rows`、`staged_metadata_bytes` 是分段缓存写入量。提前停采后 `staged_rows = counts.retained + rows_discarded_after_cutoff`。最终只封存半开窗内的记录，保留原回调序号，乱序时间不会截掉后续合法行。
- `buffering.accepted_before_cutoff` 表示事后裁剪前已接受的行数。每批最多 128 行，详情达到 32 KiB 后在下一次命中时交接，故可多出至多 4,094 字节。最多 64 个排队批次，另有回调当前批与正在写入的批次。队列容量并非进程工作集上限。
- 临时段在私有证据目录中独占创建，句柄关闭时删除。每帧校验长度、CRC、序号与时钟边界。写线程失败、截断或校验失败均不发布成功清单。最终校验前的临时段没有断电恢复承诺。阻塞的磁盘会延迟排空和封存，采集回调不等待磁盘。

## 设计调研与取舍

2026-12-23，基线 9cd6a48，试用阶段。关注 #5、#7、#10 和 [#41](https://github.com/youling/TraceScalpel/issues/41)。沿用同一会话生命周期、事件合同和三种后端。临时帧复用现有段格式，无运行时插件装载和新增依赖。独立的已保存事件源走[离线入口](OFFLINE-SOURCE.md)，不经过实时队列。

| 比较 | 结论与资料 |
|---|---|
| 系统来源开关与更细的提供程序过滤 | [System Providers](https://learn.microsoft.com/en-us/windows/win32/etw/system-providers) 和 [EnableTraceEx2](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2) 说明能力随来源而异。[PID 范围过滤](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor) 无法单独证明本项目各类事件的主体归属。保留原生开关和现有正控，避免误删。 |
| 回调与丢失 | [ProcessTrace](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-processtrace) 由消费者分发记录。[会话属性](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties) 单列原生丢失。[Perfetto](https://perfetto.dev/docs/concepts/buffers) 展示写入、覆盖与迟滞风险。本版添加写队列计数，保持可追溯的前缀和可见缺口。 |
| 有界通道与并发队列 | [SyncSender](https://doc.rust-lang.org/std/sync/mpsc/struct.SyncSender.html) 提供 try_send，满足单写者批次交接。[ArrayQueue](https://docs.rs/crossbeam-queue/latest/crossbeam_queue/struct.ArrayQueue.html) 可用于需要多消费者的独立实验，当前未增加依赖。 |
| 数据布局 | 利用 [to_writer](https://docs.rs/serde_json/latest/serde_json/fn.to_writer.html) 复用缓冲，封存用 [RawValue](https://docs.rs/serde_json/latest/serde_json/value/struct.RawValue.html) 校验并借用详情。保留语义，JSON 字段排列可能变化，旧封存按原始字节核验。 |
| 持久化 | 参考 [SQLite WAL](https://www.sqlite.org/wal.html) 的提交和检查点成本。避免在回调内做事务，临时文件不逐帧强制耐久，最终索引仍沿用原提交规则。 |
| SIMD 与 GPU | 现阶段主要是短记录分支和小对象编码。[Rust 架构特化](https://doc.rust-lang.org/std/arch/index.html) 需要提供适配路径，[CUDA 数据传输建议](https://docs.nvidia.com/cuda/cuda-c-best-practices-guide/index.html) 要计入搬运。尚无端到端加速证据，暂缓引入。 |

## 如何复测

在同一 Windows 主机以相同 Rust 工具链依次运行，确认没有其他构建与测试干扰。两项均使用项目自有合成记录，不启动系统 ETW。

```powershell
cargo test --locked --release --lib network_filter_ab -- --ignored --nocapture --test-threads=1
cargo test --locked --release --lib staged_burst -- --ignored --nocapture --test-threads=1
```

第一项在 1 万、10 万、100 万输入下分别测 0%、1%、50%、98% 命中，混入未选择类型和其他进程。每 4,096 条重置，计时含合成分流和回调，排除初始化、校验与释放。复测 0.6.0 时只接入相同的 filter_bench.rs 测试模块。第二项让单个窗口连续收到 24,576 条命中，分别测回调、排空和临时段回放累计耗时。不要把这两组数当成系统吞吐、完整持久化延迟或无损承诺。Windows CI 另用自有既有 TCP 连接做真实分段模式短窗和独立读回。
