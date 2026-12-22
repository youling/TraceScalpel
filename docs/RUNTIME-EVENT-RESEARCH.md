# 0.6.0 通用事件与离线 Frida 消息调研

ARCHITECT_RECONNAISSANCE_REPORT · 2026-12-22 · FORMING · [#39](https://github.com/youling/TraceScalpel/issues/39) · [基线 30bd40f](https://github.com/youling/TraceScalpel/tree/30bd40fc1a6588163be825314b9a9793616572c5)

问题是两个独立生产者能否交付类型一致、可核对的时间记录，并保留旧封存的成本和权限边界。普通读者只需要已完成的元数据文件。继续使用 Windows 自有正控。下面按决策列出外部依据和限制。

## 格式和语义

| 一手资料 | 取舍和反例 |
| --- | --- |
| [Frida 消息格式](https://frida.re/docs/messages/) 与 [JavaScript API](https://frida.re/docs/javascript-api/) | ADAPT_BEHIND_SEAM。保存的 send 消息允许多种 JSON 值，二进制另行传递。此处只接受有类型的计时投影。其他消息、二进制、多余内容全部拒收。API 对高频消息有额外成本提示。此次不建立实时通道，离线吞吐不说明实时开销。 |
| [CloudEvents 身份与来源](https://github.com/cloudevents/spec/blob/main/cloudevents/spec.md#required-attributes) | REUSE_KNOWLEDGE_NATIVE_IMPLEMENT。用来源、批次及源内序号区分记录，原件摘要与物理行负责定位。一次只读一个来源和一个实例。这里没有实现 CloudEvents 绑定。 |
| [OTel Logs](https://opentelemetry.io/docs/specs/otel/logs/data-model/)、[进程语义](https://opentelemetry.io/docs/specs/semconv/attributes-registry/process/)、[Metrics](https://opentelemetry.io/docs/specs/otel/metrics/data-model/) | 发生时间、接收时间、进程创建时间各有含义。累计值有作用域。元数据批次只声明一次总量。序号缺口、限流和丢失分别披露，计数缺省不等于零。 |
| [Windows 高分辨率时钟](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps) | KEEP。QPC 值须结合频率和时钟域。文件不能替调用方声明同次启动。未声明时保留原值，拒绝合并。声明与文件矛盾时拒收。 |
| [RFC 8259 §6](https://www.rfc-editor.org/rfc/rfc8259#section-6)、[OTLP JSON](https://opentelemetry.io/docs/specs/otlp/)、[JSON Schema 对象](https://json-schema.org/understanding-json-schema/reference/object) | 64 位字段用十进制字符串避免 JavaScript 舍入，保留小型整数 ID。封闭字段集合，版本不符明确失败。Schema 负责结构，Rust 补充整数上界、顺序和跨字段约束。 |
| [Perfetto TracePacket](https://perfetto.dev/docs/reference/trace-packet-proto)、[Serde 借用原值](https://docs.rs/serde_json/latest/serde_json/value/struct.RawValue.html) | 同一流的上下文复用一个头，避免每条携带 PID、创建时间和域名。消息外层按类型读取，避免逐条构造通用 JSON 树。物理行号从 2 开始，游标须允许末行先返回。 |
| [Protobuf 演进](https://protobuf.dev/programming-guides/proto3/)、[Arrow IPC](https://arrow.apache.org/docs/format/Columnar.html#serialization-and-interprocess-communication-ipc)、[CBOR](https://www.rfc-editor.org/rfc/rfc8949.html) | DEFER。已有 JSONL 的逐行定位、预算与摘要可直接复用。二进制若要引入，先证明节省的读写成本足以覆盖分发、兼容、字典和未知版本处理。 |

## 与仓库现状对账

- [0.5 注册表](https://github.com/youling/TraceScalpel/blob/v0.5.0/src/evidence/runtime/adapter.rs) 已有两个严格格式。旧 timing 缺线程和批次元数据，旧 diagnostics 保留不完整的计数与墙钟记录。向旧 ID 塞入更多字段会让旧版与新版对同一输入产生不同接受判断。保留旧路径，新增一份流合同和两种固定外层。
- 延续 [DSH 源码调研](LIGHTWEIGHT-TIMELINES.md) 和[现有来源调研](OBSERVATION-RESEARCH.md)。按次静态选择，插件只处理格式。时钟、实例、配额、内容摘要、发布与分页由既有代码负责。新增外部软件准入不适用。对未启用格式不做二次探测。没有第二套存储、会话或插件管理器。
- BUILD。发布[合同](RUNTIME-EVENT.md)、机读结构、离线生成样例与自有测试。单批重复常量和输入文件均进入内容标识。原版 ETW 父封存仍是查询基础，文件自报身份不能升级为独立验证。
- M3–M4 以相同的普通令牌和父封存核对两种入口的同刻并发、窗口外、乱序、计数缺失、错误格式、旧封存和包内文件。对比 0.5 相同路径及两种新输入各 3 万行的字节、时间和工作集。可接受的解析成本取决于实际场景。保留原始结果，避免将一次测量视为上限。

暂缓独立无父源、批次间去重、自动身份补记和在线采集。若真实需求需要跨实例、多个时钟或无界流，应重新比较独立封存、分段和列式格式，禁止隐式混用。
