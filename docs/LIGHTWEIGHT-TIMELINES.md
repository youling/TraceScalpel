# 0.5.0 离线时间线架构调研

2026-12-22 · ARCHITECT_RECONNAISSANCE_REPORT · FORMING · [#37](https://github.com/youling/TraceScalpel/issues/37) · [0.4.0 基线](https://github.com/youling/TraceScalpel/tree/e642554a0e08323277b432d69b7840ec611928bb)

本次只解决已有诊断记录的读入、时钟解释与覆盖。延续[插件调研](PLUGIN-RECONNAISSANCE.md)和[观测来源调研](OBSERVATION-RESEARCH.md)。判据是普通权限的 Agent 能仅凭一份封存分清数据有无、时间可比性和来源缺口。性能以 Windows 发布包复测。

## 先看 DSH 的取舍

| 核对的接口或实现 | 本次取舍 | 反例和代价 |
| --- | --- | --- |
| DSH [Cordis 插件树、作用域与可撤销注册](https://github.com/deepseek-ai/deepseek-harness/blob/9e7a0955611d0ce6ad198b8b750cbb90ee1d120b/docs/architecture.zh.md#L9-L23) | ADAPT_BEHIND_SEAM。一次导入选择一个解析器，状态随请求释放。插件只投影允许的元数据，不能写证据库。 | 已发布的证据须跨请求保留。插件卸载并不能撤回已经发布的封存。 |
| [组合层与启用覆盖](https://github.com/deepseek-ai/deepseek-harness/blob/9e7a0955611d0ce6ad198b8b750cbb90ee1d120b/packages/boot/plugin-manager/README.zh.md#L31-L44)和[生效状态](https://github.com/deepseek-ai/deepseek-harness/blob/9e7a0955611d0ce6ad198b8b750cbb90ee1d120b/packages/boot/plugin-manager/src/index.ts#L1420-L1455) | KEEP。静态目录、请求参数、计划和已封存四种事实分开。目录可见不代表本次启用，计划成功不代表已落盘。 | 部署 profile、安装管理和热重载会引入第二份可变配置与生命周期。当前无此需求。 |
| [版本预检](https://github.com/deepseek-ai/deepseek-harness/blob/9e7a0955611d0ce6ad198b8b750cbb90ee1d120b/packages/boot/app-boot/src/compatibility-preflight.ts#L45-L83)、[范围求值](https://github.com/deepseek-ai/deepseek-harness/blob/9e7a0955611d0ce6ad198b8b750cbb90ee1d120b/packages/boot/app-boot/src/plugin-compatibility.ts#L87-L105)、[安装失败恢复范围](https://github.com/deepseek-ai/deepseek-harness/blob/9e7a0955611d0ce6ad198b8b750cbb90ee1d120b/packages/boot/plugin-manager/src/index.ts#L102-L103) | REUSE_KNOWLEDGE_NATIVE_IMPLEMENT。稳定 ID 和版本、导入前拒绝不适用的选项、发布前重算摘要。 | DSH 的文件恢复范围有限。此处以不可变父封存、独立补充封存和原子发布应对失败。没有安装器。 |

DSH 固定到 9e7a0955，[许可证](https://github.com/deepseek-ai/deepseek-harness/blob/9e7a0955611d0ce6ad198b8b750cbb90ee1d120b/LICENSE)为 MIT。本轮只借鉴机制，未引入其代码、Node、Cordis 或插件包。外部软件准入不适用。

## 同类机制的交叉检验

| 来源 | 可以复用的原则 | 约束 |
| --- | --- | --- |
| [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/configuration/) 与 [Logs Data Model](https://opentelemetry.io/docs/specs/otel/logs/data-model/) | 配置与启用分离。事件时间和观察时间同时保留。 | 外层优先只适用于本适配器中的同名字段，不能把相对毫秒与 UTC 互减。 |
| [Perfetto TrackEvent](https://perfetto.dev/docs/instrumentation/track-events) | 未启用的类别跳过参数构造。这里直接让 QPC 分支跳过 UTC 模型。 | 静态编译仍占用二进制空间，需量体积。 |
| [Vector 缓冲](https://vector.dev/docs/architecture/buffering-model/) | 区分背压、主动丢弃与未知计数。限制每行、总行数和摘要大小。 | 快照是累计值，跨行相加会重复计数。单次导入无常驻队列。 |
| [Wireshark extcap](https://www.wireshark.org/docs/wsdg_html_chunked/ChCaptureExtcap.html) 和 [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html) | DEFER。将来有独立部署的大型来源，再比较进程隔离与按构建裁剪。 | 前者需要进程与协议，后者增加分发组合。两种小型格式均不需要。 |
| [Windows QPC 与 UTC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps) | 校准质量、名义时间窗交集、实例匹配分别判断。 | QPC 不自带 UTC。放宽残差不能平移非同窗来源，也不能赋予 PID 创建时间。 |

## 仓内对账与验收

[0.4 读入循环](https://github.com/youling/TraceScalpel/blob/v0.4.0/src/evidence/runtime/mod.rs) 已经按请求选一次适配器，但同时创建旧格式的墙钟映射，[编码器](https://github.com/youling/TraceScalpel/blob/v0.4.0/src/evidence/runtime/archive.rs) 为计划生成整份补充文件。保留 Rust 和静态注册表，拆出共享校准与来源统计，计划仅计算同一字节流的摘要。唯一写入者和单一分页顺序不变。没有动态库扫描、脚本执行、第二个索引服务或新采集器。

1. M1 以相同的自有封存、输入和普通权限交错运行两个版本，核对可执行文件、能力查询、批量 QPC 与 UTC 计划的耗时和内存。性能回退要重跑并解释。单次短进程耗时包含启动时间。
2. M2 用自有数据复现 12 条事件中的 3 次抖动、累计快照、缺失计数、不同窗口和校准残差。抽查逐行原值、失败不落盘、计划与封存 ID、旧版回读。见[接口合同](RUNTIME-TIMELINE.md)。
3. M3 在同一主线提交验收 Windows 包、摘要与跨进程读回。复用已有公开仓库 Windows 标准托管工作流，不增加定时任务。

待实测的问题包括多来源独立部署能否抵消额外进程开销，以及跨封存查询能否复用当前索引。独立来源、新生产端、跨封存归并和新传感器分别评估。当前测试不推断外部工具的采样精度、业务结果或系统级采集速率。
