# Windows 事件日志怎样补足一次录制

2026-12-20 · 调研结论，尚未实施 · [#26](https://github.com/youling/TraceScalpel/issues/26) · [v0.2.0 能力边界](WINDOWS-EVENT-LOG.md)

**先验证录制结束后的定窗回查。** 如果 Agent 只需要知道一次动作前后有哪些审计事件，Windows 已经负责写日志，我们已有读者。只有动作必须等待事件才继续、下一次回查前日志可能滚走，或回查在实测中超过时限时，才值得增加实时订阅。跨进程重启续读再单独论证。三者的成本和验收条件不同。

| 使用者要回答的问题 | 优先复用 | 改变选择的证据 |
| --- | --- | --- |
| 刚才那段时间有哪些可见记录 | `camera.query_event_log`，复用同一个绝对 UTC 区间。给迟到写入一次有界复查机会 | 同窗重复查仍缺自有正控、过密截断或时延超预算。先区分未审计、无权限和过载，订阅不能补生缺失事件 |
| 录制中能否及时通知 Agent | Windows 原生拉取订阅，单来源短会话。用系统信号唤醒，另设停止信号 | 以首条可见延迟、尾部漏读、空闲开销和停机时长对照回查。只有业务需要且实测受益才引入 |
| 下次运行能否接着读 | 有可验证持久化边界时，采用原生书签。若只有本次录制，没有跨次恢复需求，省掉持久游标 | 故障重启必须续读、书签和封存可共同复验。旧日志已转档时需要另行授权的存档输入 |
| 某条审计能否归给某个进程 | 原始 UTC、QPC 双保留，先给时间候选区间 | 需有进程实例及事件语义的独立证据。仅靠时间邻近和三个头字段无法裁决 |

## 哪些轮子已经有了

本轮针对本机 Windows x64，按原生 API、组件库、采集器、集中转发、存档分析和对时检索。下文源码链接固定到核查版本及行号。产品手册证明公开能力，工单提供故障样本，静态代码只证明相应分支。没有安装或跑分这些采集器，没有读取现场日志。覆盖截止到能决定上表四个取舍的候选，未审计闭源内部实现或全部版本。

### Windows、Rust 和独立对照

* **保留原生实现。** [EvtQuery](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery) 可读通道和获准的日志文件。[结果集会变化](https://learn.microsoft.com/en-us/windows/win32/wes/consuming-events)，跨线程写入可能乱序。固定查询区间只能固定谓词，无法冻结通道。逆序取最新记录不能直接产生向前消费的进度。
* **需要连续读时优先试一条拉取订阅。** [EvtSubscribe 的三种互斥起点](https://learn.microsoft.com/en-us/windows/win32/api/winevt/ne-winevt-evt_subscribe_flags) 分别是仅未来、从最早保留项开始、从书签之后开始。后两种可连续取得已有和后续匹配记录。单通道有有效起点时，可省掉“先扫历史再切实时”两路拼接的切换盲区。没有书签时必须显式约定是否需要前窗，限制起始时间、工作量和追赶期限。不能把历史查询的固定结束时间带入未来订阅。
* **直接使用现有绑定。** `windows-sys 0.61.2` 已含 [EvtCreateBookmark、EvtNext、EvtRender、EvtSubscribe、EvtUpdateBookmark](https://github.com/microsoft/windows-rs/blob/32c3144490c016fe496a0aed769bce60987a2e9d/crates/libs/sys/src/Windows/Win32/System/EventLog/mod.rs#L11-L50)。依 [微软书签流程](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events) 在事件句柄有效时制备候选位置。书签 XML 是内部进度数据，与事件正文分开，不能拿来充当保存下来的事件。
* **Rust 现成读者。** windows-eventlog-native 0.2.2 的 [16 槽迭代器和提前析构](https://github.com/icedracon/windows-eventlog-native/blob/e532ddcd2ef84d8c0c486a02e41d8e5586e641ca/src/platform.rs#L40-L158)值得作批读参照。其 [XML 渲染](https://github.com/icedracon/windows-eventlog-native/blob/e532ddcd2ef84d8c0c486a02e41d8e5586e641ca/src/platform.rs#L192-L226)和容错查询扩大了当前三标量路径的读取范围，公开的 [接口](https://github.com/icedracon/windows-eventlog-native/blob/e532ddcd2ef84d8c0c486a02e41d8e5586e641ca/src/lib.rs#L26-L37)也未解决续订。保留本仓实现。若逐条读取被测为瓶颈，先对比 1 与 16 槽，尤其验证提前返回时每个句柄只关闭一次。
* **独立复核。** .NET runtime v10.0.16 的 [Reader](https://github.com/dotnet/runtime/blob/e90aefe1c96f1632dd6892fb72fc179ef60d64a6/src/libraries/System.Diagnostics.EventLog/src/System/Diagnostics/Reader/EventLogReader.cs#L103-L145) 展示从书签后读与批取，[Watcher 停止逻辑](https://github.com/dotnet/runtime/blob/e90aefe1c96f1632dd6892fb72fc179ef60d64a6/src/libraries/System.Diagnostics.EventLog/src/System/Diagnostics/Reader/EventLogWatcher.cs#L94-L126)区分回调线程，防止停机等待自己。其 [订阅注册](https://github.com/dotnet/runtime/blob/e90aefe1c96f1632dd6892fb72fc179ef60d64a6/src/libraries/System.Diagnostics.EventLog/src/System/Diagnostics/Reader/EventLogWatcher.cs#L150-L200)可作第二条调用路径。二者与 Rust 最终都依赖 Windows Event Log，检查跨实现差异还要配自有动作清单，才能发现双方都未读到的事件。

### 采集器的关键差别在何时推进进度

| 核查版本 | 可定位的实现 | 对录制的取舍 |
| --- | --- | --- |
| Vector v0.64.0 · Rust · [源状态为 beta](https://vector.dev/docs/reference/configuration/sources/windows_event_log/) | 启用下游确认时，[有序确认分支](https://github.com/vectordotdev/vector/blob/04f88067323e7ebf00239e5d5d95244f33218d26/src/sources/windows_event_log/mod.rs#L105-L130)只在交付成功时提交该批。[拒绝交付测试](https://github.com/vectordotdev/vector/blob/04f88067323e7ebf00239e5d5d95244f33218d26/src/sources/windows_event_log/integration_tests.rs#L1217-L1260)和[临时文件同步与替换](https://github.com/vectordotdev/vector/blob/04f88067323e7ebf00239e5d5d95244f33218d26/src/sources/windows_event_log/checkpoint.rs#L230-L274)分开处理 | 借测试方法。还需验证前批失败、后批成功不能跳过空洞。网络投递成功和本机封存可读分别验收 |
| Winlogbeat v9.6.0 | [按来源归并已确认进度](https://github.com/elastic/beats/blob/65c673ed2474c0d30a862712d7d5289c0f169e9a/winlogbeat/beater/acker.go#L44-L55)后另有[定时刷新](https://github.com/elastic/beats/blob/65c673ed2474c0d30a862712d7d5289c0f169e9a/winlogbeat/checkpoint/checkpoint.go#L117-L155)。[本机严格续订](https://github.com/elastic/beats/blob/65c673ed2474c0d30a862712d7d5289c0f169e9a/winlogbeat/eventlog/wineventlog.go#L319-L355)遇特定失败可退至最早记录 | 借确认与刷盘分层。默认退到最早可能超预算，回补须显式限窗并留下缺口 |
| OpenTelemetry Collector Contrib v0.167.0 · [beta 日志接收器](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/12e6ffebc669eb1ff62351328dc39b0fd1816791/receiver/windowseventlogreceiver/README.md#L7-L44) | [批量越界后减半重开](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/12e6ffebc669eb1ff62351328dc39b0fd1816791/pkg/stanza/operator/input/windows/input.go#L461-L480)，[退避中停止测试](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/12e6ffebc669eb1ff62351328dc39b0fd1816791/pkg/stanza/operator/input/windows/input_reconnect_test.go#L617-L650)。[单条处理报错后仍有批尾更新路径](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/12e6ffebc669eb1ff62351328dc39b0fd1816791/pkg/stanza/operator/input/windows/input.go#L512-L520) | 借可中止退避，缩批到 1 仍失败就结束并报错。批尾位置单独不能证明全批已经落盘 |
| Fluent Bit v5.2.2 · winevtlog | [按书签和首读策略选起点](https://github.com/fluent/fluent-bit/blob/959d430e1bf106ce359efd04da1feb0a394e138c/plugins/in_winevtlog/winevtlog.c#L1209-L1243)。启用 DB 后，[保存通道位置的调用先于输入追加](https://github.com/fluent/fluent-bit/blob/959d430e1bf106ce359efd04da1feb0a394e138c/plugins/in_winevtlog/in_winevtlog.c#L427-L450) | 借首读选项。此调用顺序不满足我们的持久化要求，无需为它新增 SQLite |
| Grafana Alloy v1.23.0 | [送入管道、更新内存书签与定时保存](https://github.com/grafana/alloy/blob/79c9f9a8a312938a5652662fea82b92b7e69f752/internal/component/loki/source/windowsevent/target.go#L101-L151)，[单独替换进度文件](https://github.com/grafana/alloy/blob/79c9f9a8a312938a5652662fea82b92b7e69f752/internal/component/loki/source/windowsevent/bookmark.go#L89-L101) | 借分离观察和持久位置的方法。送入队列只能证明交接，不能证明接收者可独立读回 |

以上比较的是各自的调用顺序和确认边界，不据此推断某款产品在特定部署中丢失了数据。

### 两个可以直接借用测试思路的故障

**最后一条事件可能一直等不到。** Vector [#25194](https://github.com/vectordotdev/vector/issues/25194) 报告空闲后停滞，[修复 #25195](https://github.com/vectordotdev/vector/pull/25195) 解释了原因。读空后、手动清除信号前，最后一条记录恰好到达。信号本来就亮着，清除后再无下一条来唤醒读者。

| 做法 | 源码与复现价值 |
| --- | --- |
| 手动复位 | Vector [先复位再读，达到批限时主动再唤醒](https://github.com/vectordotdev/vector/blob/04f88067323e7ebf00239e5d5d95244f33218d26/src/sources/windows_event_log/subscription.rs#L534-L553)，[排空中注入一次信号的测试](https://github.com/vectordotdev/vector/blob/04f88067323e7ebf00239e5d5d95244f33218d26/src/sources/windows_event_log/subscription.rs#L1535-L1605)把竞态固定在可重复的位置 |
| 自动复位 | Datadog Agent 7.86.3 用[数据和停止两个信号](https://github.com/DataDog/datadog-agent/blob/5ced8f157b399b583c23920a818ff4c670305241/pkg/util/winutil/eventlog/subscription/subscription.go#L95-L118)，[唤醒后循环取批](https://github.com/DataDog/datadog-agent/blob/5ced8f157b399b583c23920a818ff4c670305241/pkg/util/winutil/eventlog/subscription/subscription.go#L415-L456)。短会话优先试这个方案。达到批限时保留待处理标志，停止与数据同时就绪时先检查停止，再限时收尾 |
| 回调对照 | osquery 5.24.1 [只订未来事件并渲染 XML](https://github.com/osquery/osquery/blob/6a1e2c0888b7eae5122cac12ffe174069554c3d3/osquery/events/windows/evtsubscription.cpp#L101-L146)。适合对比推送路径，当前不增加回调生命周期或正文解析。[微软两种模型](https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events) |

**错误分支可能匹配到别的错误。** 对照 Vector [v0.64.0 常量](https://github.com/vectordotdev/vector/blob/04f88067323e7ebf00239e5d5d95244f33218d26/src/sources/windows_event_log/subscription.rs#L66-L74)、[核查时的开发分支快照](https://github.com/vectordotdev/vector/blob/d34b1fc3b6e8f2ed09e462a79f66b34660c9c8c6/src/sources/windows_event_log/subscription.rs#L66-L74)、[微软 WinError.h 表](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--12000-15999-) 和本仓锁定的 [windows-sys 绑定](https://github.com/microsoft/windows-rs/blob/32c3144490c016fe496a0aed769bce60987a2e9d/crates/libs/sys/src/Windows/Win32/Foundation/mod.rs#L2147-L2177)，发现四处数值差异。

| 符号（省略 `ERROR_EVT_`） | 上游这两个快照中的局部常量 | 微软及绑定 |
| --- | ---: | ---: |
| `INVALID_QUERY` | 15007 | 15001 |
| `CHANNEL_NOT_FOUND` | 0x3AA1 | 15007 |
| `QUERY_RESULT_STALE` | 4317 | 15011 |
| `QUERY_RESULT_INVALID_POSITION` | 0x4239 | 15012 |

[该分支](https://github.com/vectordotdev/vector/blob/04f88067323e7ebf00239e5d5d95244f33218d26/src/sources/windows_event_log/subscription.rs#L583-L613)取 HRESULT 低 16 位后比较。本仓现有路径用 `GetLastError` 取 Win32 错误。沿用绑定符号和原始错误域，分别验证配置错误、通道缺失和进度失效。这里核实的是静态差异，没有在 Vector 上复现运行故障。

### 归档、集中采集和时间线

* **本机和舰队分工。** [NXLog 6.15](https://docs.nxlog.com/agent/v6.15/im/msvistalog.html) 用首次起点、是否保存和有无历史位置的组合解释行为。[Splunk Enterprise 10.0.1](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.1-configuration-file-reference/inputs.conf) 分开配置进度保存周期与同步写。借配置矩阵做恢复测试。[WEF/WEC](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection) 在收集器按来源和订阅管理书签与心跳，[投递有批处理延迟](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/configure-eventlog-forwarding-performance)。已有转发可另作延迟对照，当前录制无需部署服务器或采集服务。
* **转档与清除分开。** [Elastic #53655](https://github.com/elastic/beats/issues/53655) 是 9.3.8 的现场报告，日志写满转档后，未读记录可能只在旧文件中。它提供了测试场景，无法据此判断其他版本。实时书签不能保证跨文件找回。获准的不可变 EVTX 优先用原生文件查询，必要时用 Rust evtx v0.17.0 的[校验和与恢复选项](https://github.com/omerbenamram/evtx/blob/397a868cfbf49baddd23c166e5f085c3bca0dcee/src/evtx_parser.rs#L985-L1042)及[记录迭代器](https://github.com/omerbenamram/evtx/blob/397a868cfbf49baddd23c166e5f085c3bca0dcee/src/evtx_parser.rs#L1407-L1441)交叉检查。常规记录和恢复记录分别标明来源。无存档或超预算则保留缺口，禁止自动遍历磁盘。
* **分析展示。** Hayabusa v4.5.2 的[时间线与输出配置](https://github.com/Yamato-Security/hayabusa/blob/53b2985fa269a231bbb7c7019322474dcfb886c4/README.md#L53-L69)、Chainsaw v2.18.1 的[检索和多格式输出](https://github.com/WithSecureOpenSource/chainsaw/blob/a9501263afe05c6ecc7bb9d04e492f9492dfadb4/README.md#L14-L26)适合借鉴查询与展示分层。它们不需要进入录制进程。PerfView v4.0.2 的 [TraceEvent 实时重校准](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/ETWTraceEventSource.cs#L227-L244)说明为何要重复采样。[Perfetto 时钟域](https://perfetto.dev/docs/concepts/clock-sync)和 v60.0 的[实时时钟回拨测试](https://github.com/google/perfetto/blob/94182a3dcb832f85f16f14f5788e9e93e4b5425e/src/trace_processor/importers/common/clock_tracker_unittest.cc#L169-L198)给出关键反例，回拨后同一 UTC 可能对应两处单调时间，不能强行反算唯一 QPC。

## 对照 TraceScalpel 主线

基线为 [v0.2.0 源码](https://github.com/youling/TraceScalpel/tree/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a)，处于 `FORMING`。[已有实测](https://github.com/youling/TraceScalpel/issues/29#issuecomment-7888766973)只证明限定窗口的头字段核对和相应权限路径，尚未测得持续订阅、写入延迟或跨源归属。

| 已有能力 | 可以复用的部分 | 仍然缺少的证据 |
| --- | --- | --- |
| [回查与覆盖回执](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/event_log/mod.rs#L197-L266)和[标量读取](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/event_log/native.rs#L106-L161) | 复用通道、提供者、编号白名单，仅读事件 ID、记录号和 UTC。每次至多 256 行，窗口最长 24 小时，枚举 3 秒协作预算 | 查询耗尽仍保留 `source_completeness=unknown`。同步调用无硬抢占保证。[同连接录制时禁止回查](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/lib.rs#L303-L312)，不能直接把 RPC 放进正在录制的控制循环 |
| [QPC—UTC—QPC 采样](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/timebase.rs#L48-L66)和[首尾校准](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/etw/live_survey/target.rs#L565-L605) | 保存原始频率、夹住 UTC 读取的 QPC 区间和每条日志自己的 FILETIME | 首尾一致仍可能遗漏中途跳变。先做分段时钟检验，记录事件生成、读者首次观察和动作三者的差别。回拨、无锚点或误差区间交叠时保留歧义 |
| [来源类型](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/evidence.rs#L35-L63)、[封存发布](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/evidence.rs#L511-L559)和[读前验证](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/evidence.rs#L609-L650) | 保留一份封存及独立校验。沿用已有 UTC 锚点、来源摘要和读取权限边界 | 现有来源枚举和[QPC 索引](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/src/storage/mod.rs#L11-L25)不能直接代表多来源 UTC 日志。先保留伴随回执的候选设计。禁止伪造 QPC、伪装成 ETW 行或使用离线分页游标当采集书签 |

下图为推导图。实线为现有路径，虚线为互相独立的候选实验。图中没有已上线的联合封存。

```mermaid
flowchart TD
    A["本机日志通道<br/>Local log channel"] --> B["按 UTC 回查<br/>Query by UTC"]
    B --> C["三字段与覆盖回执<br/>Three fields and coverage"]
    E["ETW 录制与校准<br/>ETW capture and calibration"] --> F["封存与独立读回<br/>Seal and replay"]
    C -.-> G["先对照时间区间与迟到记录<br/>Compare windows and late events"]
    F -.-> G
    A -.-> H["必要时试短时拉取订阅<br/>Optional short subscription trial"]
    H -.-> I["每来源连续可复验的位置<br/>Per-source verified position"]
    F -.-> I
    I -.-> J["有跨次需求才保存书签<br/>Optional bookmark for next run"]
```

## 能推翻建议的实验

**第一步只测已有回查。** 自有动作清单记录预期结果和 QPC 区间。先确认所选通道可读且正控确实会产生记录。以同一组预先声明的动作、背景负载和预算，分别测关闭回查、结束即查、同一绝对 UTC 窗延后再查。示例延迟为 0、250、1000、3000 ms，各次从同一起点计时，固定半开窗，记录实际调用时间。这些是实验点，未承诺服务时限。比较记录集合，不能只比总数或把相邻两轮相加。`TimeCreated` 落在窗外时，等待再久也补不回来。另开标注清楚的扩展窗，区分晚生成与晚可见。

沿用 [独立读取和边界断言](https://github.com/youling/TraceScalpel/blob/cd8d00f3c5d3ec3cbf2fb80b53ce2d02eb69341a/validation/event_log.ps1#L49-L88)。每轮报告预期、唯一命中、迟到、重复、缺口、未能唯一匹配和截断，分列首次可见延迟区间、调用耗时、CPU、峰值内存、句柄增量、输出量和对目标耗时的影响。首次命中仅能给观察时间上界，低频样本保留区间。通道正控缺失、权限拒绝和同类背景噪声无法排除时分别标为未验证。独立读者也看不到时，不能把差值全归给采集器。

**若回查满足预先约定的时延与覆盖需求，就到此停止。** 若必须实时响应或确有覆盖风险，才用相同负载对照原生订阅，增加以下故障实验。表中均为预期行为，尚未跑过。

| 故障输入 | 应能观察到的结果 |
| --- | --- |
| 读空瞬间只再来一条，此后空闲。另试批限恰好用完、停止与数据同时到达 | 无须等待下一条来唤醒。有限排空，超预算明确报尾部未覆盖，释放所有句柄 |
| 匹配记录号为 100、105，101–104 被过滤 | 不能推算丢了 4 条。Winlogbeat 的[跳号检测](https://github.com/elastic/beats/blob/65c673ed2474c0d30a862712d7d5289c0f169e9a/winlogbeat/eventlog/wineventlog.go#L190-L200)也区分文件、转发和自定义 XML 查询。按本项目的实际过滤范围判定 |
| 批 A 失败、批 B 成功。或持久数据已写、更新进度前退出 | 只承认按该来源读取顺序连续可验证的前缀。重启允许重放并显式计重，不能越过 A。若唯一可靠边界是最终封存，就只在封存可校验后提交进度 |
| 书签损坏、筛选变更、日志清除、覆盖、转档或位置失效 | 进度绑定到来源实例、通道和过滤版本。用同一记录的标量辅助核验，不能据记录号认定同一代日志。严格续订找不到原条目时保留断点，限窗回补并记录无法证明的区段。若身份不明，避免静默去重 |
| 记录写入延迟，墙钟前跳或回拨，进程号复用 | 用合成时钟样本模拟，保留发生时间和观察时间。可确定先后时才排序，时钟有多解或仅有事件头时保留未知归属 |

[严格续订](https://learn.microsoft.com/en-us/windows/win32/api/winevt/ne-winevt-evt_subscribe_flags)明确了起订书签不存在时的 `ERROR_NOT_FOUND`，还描述了回调的漏项通知。拉取模式运行中有哪些信号必须单独实测。查询的 [EvtSeek](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtseek) 定位与订阅的“从其后开始”也要各测一次边界，防止重复或跳过第一条。负控限于自有样本或模拟错误，不清理系统日志、不变更审计策略。

## 代码借鉴与许可边界

* **直接复用**现有 Windows 绑定、项目内的三字段读取、时钟采样和封存验证。**借鉴实现和测试**时优先看 [.NET](https://github.com/dotnet/runtime/blob/e90aefe1c96f1632dd6892fb72fc179ef60d64a6/LICENSE.TXT)、[PerfView](https://github.com/microsoft/perfview/blob/ea4e78e0e363a0838c963338619221f3e211ddb5/LICENSE.TXT)、[Rust 读者](https://github.com/icedracon/windows-eventlog-native/blob/e532ddcd2ef84d8c0c486a02e41d8e5586e641ca/Cargo.toml#L1-L8)（MIT），[Datadog](https://github.com/DataDog/datadog-agent/blob/5ced8f157b399b583c23920a818ff4c670305241/LICENSE)、[OTel](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/12e6ffebc669eb1ff62351328dc39b0fd1816791/pkg/stanza/operator/input/windows/input.go#L1-L3)、[Fluent Bit](https://github.com/fluent/fluent-bit/blob/959d430e1bf106ce359efd04da1feb0a394e138c/plugins/in_winevtlog/in_winevtlog.c#L1-L14)、[Perfetto](https://github.com/google/perfetto/blob/94182a3dcb832f85f16f14f5788e9e93e4b5425e/LICENSE)（Apache-2.0）及 [evtx 声明](https://github.com/omerbenamram/evtx/blob/397a868cfbf49baddd23c166e5f085c3bca0dcee/Cargo.toml#L1-L9)。
* 逐文件核对。[Beats 根许可](https://github.com/elastic/beats/blob/65c673ed2474c0d30a862712d7d5289c0f169e9a/LICENSE.txt)涵盖多种许可，本次看的 [acker](https://github.com/elastic/beats/blob/65c673ed2474c0d30a862712d7d5289c0f169e9a/winlogbeat/beater/acker.go#L1-L13) 与 [事件读取](https://github.com/elastic/beats/blob/65c673ed2474c0d30a862712d7d5289c0f169e9a/winlogbeat/eventlog/wineventlog.go#L1-L13)标为 Apache-2.0。[Alloy 根许可](https://github.com/grafana/alloy/blob/79c9f9a8a312938a5652662fea82b92b7e69f752/LICENSE)与[子目录声明](https://github.com/grafana/alloy/blob/79c9f9a8a312938a5652662fea82b92b7e69f752/internal/component/loki/source/windowsevent/win_eventlog/LICENSE)不同。[osquery](https://github.com/osquery/osquery/blob/6a1e2c0888b7eae5122cac12ffe174069554c3d3/LICENSE#L1-L9)列出双许可。[Vector](https://github.com/vectordotdev/vector/blob/04f88067323e7ebf00239e5d5d95244f33218d26/LICENSE)（MPL-2.0）、[Hayabusa](https://github.com/Yamato-Security/hayabusa/blob/53b2985fa269a231bbb7c7019322474dcfb886c4/Cargo.toml#L15-L21)（RPL-1.5）、[Chainsaw](https://github.com/WithSecureOpenSource/chainsaw/blob/a9501263afe05c6ecc7bb9d04e492f9492dfadb4/Cargo.toml#L1-L10)（GPL 系列）本轮只借故障模型、算法或表现形式。上述均为所查版本的声明，未做整包分发审查。
* **本轮无外部代码移植或新依赖。** 若将来确需移植具体片段，先标明固定提交、文件、行段、适用许可和通知，比较移植与调用现有 API 的测试、维护和移除成本。保留单一录制生命周期和进度归属。暂缓独立采集服务、第二个进度库、全量 XML、自动扫描归档和统一时间线写入。

本调研补充[插件候选与里程碑](PLUGIN-RECONNAISSANCE.md)，不代替 [#26](https://github.com/youling/TraceScalpel/issues/26) 的外部来源验证、[#7](https://github.com/youling/TraceScalpel/issues/7) 的封存复验、[#10](https://github.com/youling/TraceScalpel/issues/10) 的联采实测或 [#23](https://github.com/youling/TraceScalpel/issues/23) 的同机 ETW 正控。
