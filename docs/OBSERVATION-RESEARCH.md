# Windows 观察会话调研与实施裁决

2026-12-03 · 基线 `5f2997c6d5968ddc7c7e87cf950f0c2fede98b09`。项目已有采集、过滤和封存接缝，观察会话合同正在形成。

## 复用决策

| 问题 | 候选、证据与裁决 |
| --- | --- |
| Windows 实时探测 | 复用当前命名系统 ETW 会话。WPR/WPA 继续用于 profile 与独立 ETL 对照。WPR 有内存环形和顺序文件两种模式，整机 ETL 的保留、读取与区间标记另有成本。普通具名会话的 Kernel-Process 正控只证明该来源的进程投递，网络和文件可用性各需独立验证。 [ETW 系统来源](https://learn.microsoft.com/en-us/windows/win32/etw/system-providers) · [WPR 记录模式](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/logging-mode) |
| 采集就绪和结束 | 复用 ETW 控制、消费者和清理边界。OpenTrace 成功、时钟一致、有效 flags、窗口配置、目标有效与来源实收分别记账。控制端的就绪是允许发出动作的条件。来源实际投递用独立正控验证。停止确认、自然排空和关闭各自核验。主动关闭可中止后续投递，覆盖降级。 [ETW 会话属性](https://learn.microsoft.com/en-us/windows/win32/etw/event-trace-properties) · [ControlTraceW](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-controltracew) · [CloseTrace](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-closetrace) |
| 标记时间与多来源输出 | 在录制端受理 RPC 时取 QPC，与 raw timestamp ETW 放在同一启动域。回执区分调用方标记、内核事件和 UTC 锚点。应用内 EventWriteTransfer 可表达自有组件的 activity ID，适合作为可选来源。Perfetto 适合后置交换与跨时钟域说明。 [Windows QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps) · [ETW 原始时间戳](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew) · [EventWriteTransfer](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/nf-evntprov-eventwritetransfer) · [Perfetto 时钟](https://perfetto.dev/docs/concepts/clock-sync) |
| 连接复用 | 复用经典 TCP v2 收发元数据。已有连接可用有界 TCP 表快照辅助关联。对照证据必须覆盖开窗前建连、窗内收发、方向和端口、窗内无连接建立事件。将 provider 的连接标识作为候选连接键，等 Windows 版本及复用负控证实后再公开稳定连接引用。 [TCP 事件](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip) · [TCP 接收字段](https://learn.microsoft.com/en-us/windows/win32/etw/tcpip-typegroup1) · [TCP 表](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) |
| 进程树和线程 | 复用固定实例句柄和创建 FILETIME。创建、退出、rundown 在事件类别中分开。使用 payload 主体，父 PID 按父实例的有效区间关联。ETW Process Start Key 是候选，需验证当前 provider 确实携带。Sysmon ProcessGuid 供设计参考，Procmon 供有界正负控对照。 [ETW 进程](https://learn.microsoft.com/en-us/windows/win32/etw/process-v2) · [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes) · [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Procmon](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) |
| 文件读与路径 | 开始事件按 TTID、FileObject 和 FileKey 关联线程、文件名与对象生命周期。Create/Close 划定对象身份区间，Name 提供路径参考。相对路径、已开文件、改名、复用和缺失 Name 各有负控。OpEnd 独立启用，通过 IRP 关联并验证完成字节和状态。 [FileIo ReadWrite](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-readwrite) · [FileIo Name](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-name) · [FileIo OpEnd](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend) |
| 中断恢复与磁盘 | 先复用现有 segments 的校验帧与 `sync_all` 写入边界，单独验证片段提交和前缀可读。SQLite WAL FULL 与 redb 保留为已有索引后端。SQLite 已提交事务可能在 WAL 内，迁移与只读恢复需按原库和 WAL 一起验证。ETL flush 有助于原生证据留存，截断恢复另验。断电持久性需要独立验证。 [SQLite WAL](https://sqlite.org/wal.html) · [Windows 磁盘刷新](https://learn.microsoft.com/en-us/windows/win32/fileio/flushing-system-buffered-i-o-data-to-disk) · [ETW 文件头](https://learn.microsoft.com/en-us/windows/win32/etw/trace-logfile-header) |

选择在现有采集控制和证据模块之间加入会话控制。会话拥有运行状态和调用方标记，适配器提供原始范围、数据与耗损统计，证据模块拥有提交与只读索引。标记可与现有记录统一查询，同时保留独立出处。外部工具分别走现有来源或分析接缝。

## 按证据实施

1. 会话就绪、QPC 打点、停止排空、封存后按标记读回。其中控制就绪与来源投递分开。
2. 以自有短命子进程、线程、文件和长连接补齐生存区间及归属。覆盖新建、复用、窗外和范围外的正负控。
3. 测量有界队列和分批持久化，验收主动中断后独立可读的已提交片段、缺口、损坏和空间预算。
4. 在已授权的现场复用相同接口验收多进程和连接复用。应用事件与业务结果分别以平台证据和调用方见证确认。

现有候选在 Windows 托管 CI 验证过文件打开、TCP/UDP 和独立普通入口回读。既存连接、在线标记、子进程文件读和中断恢复是新验收。使用公开仓库的 Windows 托管 CI 运行仅含自有回环与自有临时文件的原生测试。 [候选运行证据](https://github.com/youling/TraceScalpel/actions/runs/46680796984) · [ai-use 调研规范](https://github.com/youling/ai-use/blob/ebb6854d7a22bb54286663702ec810fa817070d8/docs/ARCHITECT_RECONNAISSANCE.md)
