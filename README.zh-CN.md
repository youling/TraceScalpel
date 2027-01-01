# TraceScalpel

**面向 AI Agent 的 Windows 软件高速摄影机。** 在获准的应用中记录一次短时动作，由另一位读者核验封存、回放区间。手里已有事件文件时，也可以直接离线复核。

[0.9 · 自有来源与动作](docs/V09.md) · [动作协议](docs/ACTIONS.md) · [0.8 发行说明](docs/V08.md)

[English](README.md) · **简体中文**　|　[Windows x64 试用版 · v0.9.0](https://github.com/youling/TraceScalpel/releases/tag/v0.9.0) · [上手教程](docs/GUIDE.zh-CN.md) · [31 个 API 方法](docs/AGENT-API.md) · [架构图](docs/ARCHITECTURE.md)

## 从一份文件开始

跟着[五步 PowerShell 教程](docs/GUIDE.zh-CN.md)核验 ZIP，封存三条模拟事件，再让两个独立进程分别读取指定区间的两页结果。只需普通 Windows 账号和 PowerShell 7，无需运行目标应用。你可以看到，文件通过完整性校验时，来源覆盖仍可能未知。

```mermaid
flowchart TD
  A["手里有什么？"] --> B["已保存的 v1 事件流"]
  A --> C["获准观察的现场动作"]
  B --> D["独立封存，按 source_seal_id 查询"]
  C --> E["预检、录制，按 capture_id 核验"]
  D --> F["核对范围、丢失和原始定位"]
  E --> F
  E --> G["可选：运行时输入与 ETW 封存"]
  G --> H["按 timeline_id 查询"]
```

## 按任务选择入口

| 目标 | 从这里开始 | 获得什么 |
|---|---|---|
| 不启动 ETW，读取已有文件 | [独立离线源](docs/OFFLINE-SOURCE.md) | 来源自身时钟上的事件和原始行号 |
| 录制一次动作 | [动作交接](docs/ACTION-HANDOFF.md) | 封存和另一位读者可复验的回执 |
| 选择来源、限定内存 | [过滤与缓冲](docs/FILTERING.md) | 经过校验的计划和分层丢失计数 |
| 对照 ETW 区间与运行时事件 | [API](docs/AGENT-API.md) · [时间线示例](docs/RUNTIME-TIMELINE.md) | 已放置、未放置两类记录及来源定位 |
| 回查本机安全审计或 Defender 事件头 | [事件日志](docs/WINDOWS-EVENT-LOG.md) | 当前账号通道权限范围内的有界结果 |

### 开始录制前

用 `tracescalpel.exe` 发现能力并预检。目标录制使用已获授权、以管理员权限启动的 `tracescalpel-capture.exe`。选定进程实例，按需选择文件打开、模块加载、TCP 或 UDP 元数据。等待 `recording` 和 `ready_qpc` 后再做动作。仅凭系统事件无法判断应用操作是否成功。

两种模式都要指定 `max_rows` 和 1–60 秒窗口。默认 `memory` 最多保留 8,192 行、2 MiB 详情。可选 `segmented` 分批写入临时文件，最多 24,576 行、6 MiB 详情。队列满时可能丢弃新事件。临时段无法用于中断恢复。请分别核查完整性和覆盖情况。[实测与限制](https://github.com/youling/TraceScalpel/issues/41#issuecomment-7959349001)

## 构建与验证

安装 [rustup](https://rustup.rs/) 和 x64 MSVC 构建工具，在仓库根目录用 PowerShell 运行以下命令。自测程序报告自身执行的五项操作，和原生 ETW 观测分别记账。

```powershell
cargo build --locked
'{"jsonrpc":"2.0","id":1,"method":"camera.run_fixture"}' | .\target\debug\tracescalpel.exe
cargo test --locked
```

自测程序会计算可执行文件的 SHA-256、写入应用标记、执行匿名管道与本机 TCP 交换，并临时写入、读取和清理文件。结果以 `fixture_self_report` 标识来源，记录进程 ID、QPC 起止刻度、频率和 UTC 采样区间。宽整数以十进制字符串传输。可用 `TRACESCALPEL_FIXTURE_DIR` 指向已有的可写临时目录。

[发行与校验](docs/WINDOWS-DISTRIBUTION.md) · [工程文档和调研索引](docs/INDEX.md) · [未结工单](https://github.com/youling/TraceScalpel/issues) · [里程碑](https://github.com/youling/TraceScalpel/milestones)

## 许可

项目原创内容采用 [PolyForm Noncommercial License 1.0.0](LICENSE)。商业使用需向相应权利人另行取得书面许可。第三方组件沿用各自的上游许可。

Required Notice: Copyright 2026 youling and the TraceScalpel contributors.
