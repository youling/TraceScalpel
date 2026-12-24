# Windows 插件架构调研与里程碑

**架构调研（ARCH-0）。** 核验日期为 2026-12-07，验收跟踪在 [#26](https://github.com/youling/TraceScalpel/issues/26)。代码基线为 [`9191adb`](https://github.com/youling/TraceScalpel/tree/9191adbda950c756cb44b040a1bf2ebf05e69318)，工作规范为 [ai-use `ebb6854`](https://github.com/youling/ai-use/blob/ebb6854d7a22bb54286663702ec810fa817070d8/docs/ARCHITECT_RECONNAISSANCE.md)。项目仍在 `FORMING`。Windows Agent API、采集生命周期和证据合同已用于试用，继续以现有接缝复用外部工具。本文给出可逆实验方向，插件传输与发行合同待实测后定案。

## 当前代码和变更范围

2026-12-22 补充了[0.5.0 离线时间线的 DSH 源码对照、性能取舍与分阶段验收](LIGHTWEIGHT-TIMELINES.md)。

2026-12-20 补充了[Windows 事件日志的源码对照与故障实验](EVENT-LOG-RECONNAISSANCE.md)。v0.2.0 已支持按需回查。短时订阅、跨次恢复和联合封存仍是独立候选，原里程碑的验收条件保持不变。

| 领域 | 主线证据 | 本轮裁决 |
| --- | --- | --- |
| 探测、归属与热路径过滤 | #25 已提供 `file_open`、`module_load`、TCP、UDP。`target_modules` 同时持有 ETW provider、opcode、标志及解码回调。四个模块共用一次系统 logger。 | **保留**内置实现和稳定 ID。把通用模块描述与这套 ETW 特有的分派分开，待第一个其他来源证明需要的字段。 [#25](https://github.com/youling/TraceScalpel/pull/25) · [注册表](https://github.com/youling/TraceScalpel/blob/9191adbda950c756cb44b040a1bf2ebf05e69318/src/etw/live_survey/target_modules/mod.rs) |
| 计划、统一时间窗、封存 | `camera.capabilities`、`camera.plan_capture`、启停/标记和离线读回已存在。#21 提供事件锚点，#22 提供动作交接。 | **扩展**同一录制计划和 per-source 回执。已有 Agent 请求、旧封存和普通令牌读回继续作为兼容样本。 [Agent API](AGENT-API.md) · [#21](https://github.com/youling/TraceScalpel/pull/21) · [#22](https://github.com/youling/TraceScalpel/pull/22) |
| 持久化 | 现有存储有统一读回接口，#5 已设突发负载与恢复比较。 | **保留**单一封存写入者。新的来源经过原有配额和写入流程。已有存储候选继续按同一封存输入比较。 [存储调研](BURST-STORAGE.md) · [#5](https://github.com/youling/TraceScalpel/issues/5) |
| 系统 ETW 启动 | #23 的原工作站现场两次在 READY 前失败，Win32 1450。#24 候选已有托管 CI 通过，尚待现场正控。 | **并行保留**故障线。先用可控独立来源验证插件接缝，系统联采的验收继续依赖同机系统 ETW 正控。 [#23](https://github.com/youling/TraceScalpel/issues/23) · [#24](https://github.com/youling/TraceScalpel/pull/24) |

[R0](RESEARCH.md) 的 ETW/WPR/WPA 底座、Procmon 有界对照、Stuttometer GPL 架构参照、Perfetto 分析交换继续有效。DynamoRIO/Frida 的运行时探针是独立候选。当前 Rust 试用实现可以沿用，工具桥接可用各工具已有的语言，生产 Recorder 本体语言仍由性能和现场证据裁决。

## 外部路线与复用裁决

| 问题 | 候选、证据和代价 | 暂定方向 |
| --- | --- | --- |
| 插件的发现与按次组合 | DSH 用 bundle 声明和 profile 装配。OTel Collector 显式装配 receiver、processor、exporter 和 extension。两者的配置思想可复用，完整宿主会再引入生命周期和配置入口。 [DSH](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/develop/basic/publish.md) · [OTel Collector](https://opentelemetry.io/docs/collector/architecture/) | **复用设计**。模块目录描述能力，可复用录制配置选模块、必需性和预算。原 API 仍是唯一可编排入口。 |
| 原生高频采集 | ETW 已有原生时间戳、缓冲与损失计数。进程内 Rust 模块可在解码附近过滤、共享线程与会话，失效也会影响本采集进程。逐条跨进程编码增加 CPU、搬运与排队。 [ETW 缓冲属性](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties) | **保留**内置热路径。适配器声明原生会话依赖，宿主合并已有 ETW 需求。模块可选性与进程划分独立。 |
| 外部工具接缝 | 子进程便于独立升级、停止和记录版本。HashiCorp go-plugin 证明子进程 RPC 的实践。现有 stdio 请求路径可复用序列化经验，外部控制消息和有界数据批可先用显式版本的帧测试。大对象另以原件引用传递。 [go-plugin](https://github.com/hashicorp/go-plugin) · [JSON-RPC](https://www.jsonrpc.org/specification) · [NDJSON](https://github.com/ndjson/ndjson-spec) | **适配**自有外置来源。对带输入输出的工具，比较少量结构化消息与有界文件交接。引入 gRPC、共享内存或二进制协议前先定位实测瓶颈。传输字段与 API 版本在 M1 验证。 |
| DLL、Wasm、受控工作进程 | DLL 加载要维护 ABI 和跨模块所有权，加载进程直接承担故障。Wasm 适合纯过滤、解码等能力可精确授予的插件，访问 UIA/Windows 特权采集仍需宿主实现。普通子进程共享令牌可访问的资源。Job Object 管进程树和资源，AppContainer 可另做权限隔离。 [Rust FFI](https://doc.rust-lang.org/reference/items/external-blocks.html) · [Wasm Component Model](https://component-model.bytecodealliance.org/) · [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) · [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) | **试验**明确配置的可信工作进程和宿主受控写入。把第三方任意加载、C/Rust DLL 插件和 Wasm 宿主延后。量测中断清理。权限隔离需要独立验证。 |
| 网络包与网络元数据 | 原有 ETW 提供 TCP/UDP 活动和进程线索。Windows 自带 Pktmon 提供组件路径、包和丢包视角。转 pcapng 会丢掉一部分 Windows 堆栈/丢包信息。dumpcap/Npcap 有接口级采集、capture filter、snaplen 和文件轮转。TShark 可离线解码 pcapng。 [Pktmon](https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon) · [转换局限](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-etl2pcap) · [dumpcap](https://www.wireshark.org/docs/man-pages/dumpcap.html) · [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) | **保留** ETW 元数据。**适配** Pktmon 原 ETL 和已有 pcapng 的离线导入。原件附摘要与定位。未证明独立生命周期或安全共存前，接入以离线导入优先。现存系统采集会话维持其原归属。 |
| 应用层 HTTP 取证 | mitmproxy 的 addon 有结构化 flow API，mitmdump 可独立运行并重放样本。2026-12-07 核到 v12.3.1、MIT。代理只能证明经过它的流量，协议、路由和信任条件按实际模式验证。代理节奏与客户端原始行为可能不同。 [mitmproxy release](https://github.com/mitmproxy/mitmproxy/releases/tag/v12.3.1) · [模式](https://docs.mitmproxy.org/stable/concepts/modes/) · [事件钩子](https://docs.mitmproxy.org/stable/api/events.html) · [许可](https://github.com/mitmproxy/mitmproxy/blob/v12.3.1/LICENSE) | **适配**已有 flow 文件作为可选来源。主动代理只在自有或明确授权、主动配置的测试应用用例中验证，默认包采集和代理都关闭。Burp 可作为外部专家工具保留，首验优先有开放接口和可重放样本的 mitmdump。 |
| 驱动、过滤和发行 | WFP 和 NDIS 面向过滤和驱动扩展。Windows 自带 Pktmon 已可回答部分组件和丢包问题。现有 ETW 与 TShark 可覆盖元数据与协议解析。Wireshark/TShark 属 GPL，Npcap 有独立安装及再分发许可。 [WFP](https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform) · [NDIS](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/ndis-filter-drivers) · [Wireshark 许可](https://github.com/wireshark/wireshark/blob/master/README.md#license) · [Npcap 条款](https://npcap.com/) | **延后**新驱动、默认第三方抓包安装和打包。复用已有、独立安装的工具及开放文件边界。具体 Windows 制品、传递依赖与分发条款由发行 Work 按实际包复核。 |
| 后台窗口观察和动作 | 应用自己的 API 可提供语义动作和完成读回。UIA 可读限定窗口、调用适用控件。微软文档说明默认会自动设焦点，提供 `AutoSetFocus=false` 和独立 MTA 线程指引。WinApp CLI v0.8.0 可作现成功能对照，其窗口恢复和真实输入命令需与目标合同一起核验。 [UIA 概览](https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-uiautomationoverview) · [自动设焦点](https://learn.microsoft.com/en-us/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomation2-put_autosetfocus) · [线程](https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-threading) · [WinApp CLI](https://learn.microsoft.com/en-us/windows/apps/dev-tools/winapp-cli/ui-automation) | **先适配**普通令牌、定向窗口的只读 UIA。动作插件随后接应用 API 或已验证的 UIA 动作。发现、读和改分别报能力，少量动作和前后状态由同一录制关联。 |
| 专用桌面或会话 | WinSta0 同时只有一个接收物理输入的桌面。`SendInput` 进入键鼠输入流。切换输入桌面会切走操作台。非输入桌面可验证 provider支持的语义动作。需要真实键鼠的用例评估独立交互会话或 VM。 [Windows desktops](https://learn.microsoft.com/en-us/windows/win32/winstation/desktops) · [SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput) | **备用试验**。后台动作遇到需真实输入、模态窗口或无法证实焦点保持时，回执报告需要交互或隔离环境。用户桌面保持原输入路径。 |

第三方工具逐件接入。当前可决定的是 Pktmon/pcapng/flow 的原件边界、以及首个 UIA 来源需要独立的故障和权限报告。长期外置工具可替换性，用同样的封存与读回接口对照两种来源实现来验证。完整的组件宿主、协议解析库链接、自建抓包驱动和新数据库均无本轮接入必要性。

## 责任与依赖

阶段图为 `DERIVED`。实线表示在基线代码可追溯的边，虚线表示候选新增边。来源随每个实验确认。

```mermaid
flowchart TD
    Caller["人 / Agent / Fleet<br/>Operator, agent or fleet"] --> Recorder["计划、会话、时钟与预算<br/>Plan, session, clock and limits"]
    Recorder --> Native["ETW 过滤与归属<br/>Built-in ETW filters and ownership"]
    Native --> Archive["既有封存与查询<br/>Seal and query"]
    Recorder --> Archive
    Recorder -. 必需性、范围与期限 / scope and deadline .-> Sources["候选外部观测：UIA、ETL、pcapng、flow<br/>Candidate external sources"]
    Sources -. 有界事件与原件引用 / events and locators .-> Recorder
    Caller -. 目标与独立动作授权 / action approval .-> Actions["候选动作：应用 API、UIA<br/>Candidate app actions"]
    Actions -. 动作标记与结果引用 / markers and results .-> Recorder
```

- **插件目录**声明稳定 ID、角色、版本、OS/架构、可用性、合法配置、权限和时钟能力。一次计划记录实际选中配置和可执行文件身份。用户和 Agent 走同一只读预检和计划。
- **观测插件**负责源事件、实际时间窗、过滤级别、归属证据和丢失计数。先选目标实例/窗口/事件类型，在最早可靠层过滤。高频内置源在转交前归一和限量，外部高量原件先按配额落盘一次，最终通过摘要和定位引用。
- **动作插件**靠应用 API 或经验证的 UIA 提供少量语义操作。目标重验证绑定进程实例、会话、窗口与唯一控件。提交、提供者返回和实际状态变化各留记录。超时后结果不明时可读回状态，避免自动重复执行。观测会话就绪和动作能力已获授权是独立条件。
- **录制器**拥有 READY、实际全局窗口、预算、关联、封存和回执。必需源起不来时在 READY 前中止。可选源缺失进入覆盖回执。可观察时按源区分零命中、未启用、不可用、未对时、过滤剔除与可计数的丢失。无分母或丢失计数时标明未知。原件的完整性和覆盖完整度分别报告。
- **时钟与归属**保留原时钟域、tick/频率、源时间点含义、接收时间、校准区间和误差。UIA 提供者未提供动作发生时钟时，用调用/可见结果的 QPC 区间。外部来源时间线能否比较取决于匹配误差。重叠时保留顺序未知。网络包与 PID 只在有独立连接实例证据时关联，保留代理两端、回环和端口复用的不确定性。 [QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps) · [Perfetto 时钟](https://perfetto.dev/docs/concepts/clock-sync)
- **封存和发行**沿用持久化 owner。插件输出通过宿主验证后封存，原件可寻址，普通权限独立读者保持稳定分页。外置适配器按确定的路径、架构、版本和摘要选择。未识别版本和执行身份报预检结果，试用构建绑定可核验的制品，站点配置从外部提供。

可证伪条件是替换或禁用一个外部来源会迫使改 ETW 事件映射、索引结构或旧封存读回。M1 用固定旧封存和第二份等价来源对照这个边界。故障试验同时检查是否留下可核验的已完成片段。

## 本地证据与待测问题

- **主线回归。** Windows `10.0.26300`、非提升令牌、已固定 `9191adb`。`cargo test --locked` 通过 40 项，8 项按设计跳过。默认套件含私有 ETW round trip、v1 封存重读和只规划不启动测试。系统 ETW 选跑项及真实客户端未纳入。
- **外置传输区分实验。** 在同机以 Python 3.14.4 运行 `py -3 validation/plugin_pipe_probe.py`，两种格式各三轮，每轮 32,768 条固定小记录，经匿名管道子进程逐条核验原序号和 tick。逐条为 72.58、66.14、71.87 ms，64 条一批为 24.00、20.89、23.85 ms。两组中位数相差约三倍，流量分别为 1,981,200 与 1,982,224 字节。计时从读到子进程 ready 到验证结束和进程退出。六轮读取全部记录，同机子进程时钟点都落入父进程启动包围区间。这个结果支持把**有界批**带入 M1 比较。时延分位、背压、真实 UIA 或 ETW 吞吐仍待测试。Windows 查询的 QPC 频率为 10 MHz，100 ns 是标尺 tick，关联误差另测。
- **依赖与现场范围。** 本机 `PATH` 发现 Windows 自带 `PktMon.exe`。未从 `PATH` 发现 TShark、mitmdump 或 WinApp CLI。该事实只覆盖当前进程环境。这三项仍需固定制品后逐个跑目标用例。模块数据量、缓存预算、外部时钟残差、窗口不同框架的可读性及同时运行时的 ETW 启动压力均待测。

## 阶段验收

| 里程碑 | 本阶段交付 | 退出证据 |
| --- | --- | --- |
| **M0 · 调研与基线** | 上游能力/许可、现仓对账、依赖图、Windows 主线回归和 stdio 对照。产出本记录。 | 锁定来源和主线版本，标明哪些是文档、实测和现场未知。 |
| **M1 · 一个外部观测源贯穿读回** | 在现有 API 增量接一个**自有测试来源**，覆盖目录、范围、预算、状态、版本、规范化事件、普通令牌读回。先比较进程帧和受限原件引用。 | 旧 v1 回执仍可读。同一次合成录制内，独立来源的零命中、不可用、未对时、预算耗尽、崩溃与中断恢复可区分。重复或乱序帧、过大帧、未知版本、停机超时有负控。必需来源迟到不报告 READY。可选来源失败时验证已封存片段。 |
| **M2 · 网络桥接** | 用同一个自有客户端、服务器和本地测试流量验证 ETW、已有 Pktmon ETL、pcapng、mitmdump flow，先离线导入再证实 live 价值。 | 用既有 TCP 连接、UDP、回环、复用端口、背景流量和代理源作对照。逐源验证归属、时钟误差、原件证据、筛选与数量、脱敏/截断、CPU/RAM/写盘和超限停机。现场系统 ETW 的退出条件由 #23 负责。 |
| **M3 · UIA 只读与后台动作** | 两个独立能力。先限定自有窗口的 UIA 快照/事件，再经应用 API 或 UIA 触发可读回的刷新。 | 操作台自有窗口持续处理真实键盘输入，结合前台/焦点事件和采样区间验证输入去向，记录采样盲区。目标读回发生改变。覆盖重复选择、失效元素、授权不足、超时、提供者抢焦点及需真实输入的负控。标记、UIA 结果和同期系统事件能由第二个普通权限 Agent 复核。 [WinEvent 事件类型](https://learn.microsoft.com/en-us/windows/win32/winauto/event-constants) |
| **M4 · 试用包和现场验收** | 按配置装配插件、稳定预检、单份交接回执及旧封存复验。先干净 Windows 自有 fixture，再进行已获授权的真实应用验证。 | 包含版本、执行身份、目标、逐源覆盖与丢失、时钟误差、不确定归属、实际资源、清理结果和可复制复验命令。保留实际限额、许可证清单、纯离线回读和回退证据。 [#7](https://github.com/youling/TraceScalpel/issues/7) · [#10](https://github.com/youling/TraceScalpel/issues/10) · [#11](https://github.com/youling/TraceScalpel/issues/11) |

第一段施工按 M1 控制在目录、计划、工作进程收口和源回执接合处。M2 和 M3 共用这条接缝，观测适配与动作执行保持各自的授权和故障边界。性能用相同输入和等价的保留策略比较直通、批处理和原件引用，分别报告首事件延迟和完整窗口的资源/损失。只有测得热点才考虑额外传输、驱动或存储引擎变更。
