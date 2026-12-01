# Agent API 与舰队调用

TraceScalpel 以 API 为采集、核验和查询的主入口。后续 CLI、GUI、MCP 或舰队适配器复用同一业务接口。Windows 采集在目标节点执行。其他平台可独立实现各自的采集层，并沿用适合的接口语义。

## 节点内接口

首个接口合同为 `tracescalpel.agent-api.v1`。先调用 `camera.capabilities`，核验 `api_contract`、制品的 `version`、`runtime.os`、`runtime.arch` 和目标方法。`runtime.mode` 为 `full` 或 `survey_only`，对应当前启动模式。`runtime.token_elevated` 表示当前进程令牌状态，`null` 表示查询失败。方法出现在清单中表示该入口识别它。实际传感器就绪和运行结果由对应请求给出。

```json
{"jsonrpc":"2.0","id":"discover-1","method":"camera.capabilities"}
```

| 操作 | 当前方法 |
| --- | --- |
| 发现与自检 | `camera.capabilities`、`camera.run_fixture`、`camera.inspect_storage` |
| 仅统计 Windows 活动 | `camera.survey_idle`，使用获授权的 Windows 管理员启动 `tracescalpel-capture.exe --survey` |
| 自有负载封存与读取 | `camera.record_fixture`、`camera.verify_capture`、`camera.query_events` |
| 目标实例短窗录制 | `camera.record_target`，使用管理员入口 `tracescalpel-capture.exe`，然后由普通入口按封存 ID 核验和查询 |

文件统计档位由 `system_survey.file_activity_profiles` 声明。`camera.survey_idle` 的 `file_activity` 可省略或选 `full`、`initiation`。调用者根据所需的文件起始或结束证据选择档位，并用响应回显和实际 ETW flags 核对。

短窗录制需要显式指定事件类和进程实例。实例键由 PID 与进程创建 FILETIME 组成。请求成功返回封存清单和 `capture_id`。读取前核验封存摘要，并按查询结果的覆盖与 ETW 回执解释观测。 [Windows 目标录制示例](WINDOWS-MVP.md#目标实例短窗录制)

入口使用逐行 UTF‑8 JSON-RPC 2.0。单个请求在换行前最多 65,536 字节。标准输出承载响应，诊断走标准错误。客户端按请求 ID 读取结果，分别判断 RPC 错误、结果版本和实际的覆盖及清理状态。请求 ID 用于配对，多次提交同一 ID 仍可产生多次调用。统计和录制请求均须带请求 ID。遇到连接中断或超时，调用者将结果标为未知，先核对原调用的运行回执再决定重试。 [JSON-RPC 2.0](https://www.jsonrpc.org/specification) · [Windows 参数与结果](WINDOWS-MVP.md)

## 舰队适配边界

| 环节 | 责任 |
| --- | --- |
| 选节点 | 舰队运行器按当前节点登记解析 `node_uid`，分别核验兼容能力、调用授权和实际可用传输。 |
| 分发 | 在声明兼容的节点复用同一 Windows 制品。发行回执绑定受信来源、完整源码提交、已锁定构建依赖、目标 OS/CPU、制品 SHA-256 和上游许可。调用节点校验已接收制品的字节与发行回执一致。 [ai-use 软件发行原则](https://github.com/youling/ai-use/blob/44757186d6a7edbd387f383084b6af8ee7f9b80d/30_PROTOCOLS/SOFTWARE_ARCHITECTURE_PRACTICE.md#21-标准化软件发行与跨节点可移植性) |
| 运行 | 舰队运行器在目标节点启动核验好的可执行文件并转接 stdio。节点配置、证据目录、权限和凭据由部署方绑定。权限随操作核验，例如 Windows 采集与普通令牌下的封存查询各走对应入口。 |
| 流转 | 返回有版本的结果和运行回执。回执关联节点、制品摘要、接口版本、调用与实际结果。封存证据按获授权的传输路径移交，接收方校验 manifest 和原件摘要。解释 QPC 时使用来源节点的启动域与校准证据。 |

TraceScalpel 当前提供节点内 API 和 Windows CI 正控。舰队接入通过实际传输和节点执行验证，参照舰队部署方的当前能力发现及授权。GhostFleet 当前主线描述的是原生 SSH 接入、节点纳管及状态回报。跨节点 TraceScalpel 调用和证据交接的验收归发行工单。 [GhostFleet 当前主线](https://github.com/youling/ghostfleet/blob/750b584ae4d3f73b3169efba389f3694b0479df3/README.md) · [TraceScalpel 发行验收](https://github.com/youling/TraceScalpel/issues/11)
