# 现场动作交接

[English](ACTION-HANDOFF.en.md) · [上手教程](GUIDE.zh-CN.md)

Windows x64 试用包提供 `tracescalpel-action.ps1`。使用 PowerShell 7，从试用包目录运行。它编排已有 Agent API，并输出普通账号可复验的交接回执。

脚本默认在工作目录下使用 `evidence`，可以通过 `-EvidenceDirectory` 选择可写的私有目录。脚本使用 SQLite 和内存模式，保留上限 8,192 行，允许 5–60 秒。需要分段缓冲时请直接使用 [Agent API](AGENT-API.md#选择采集模块)。

## 从预检到封存

先在当前账号查动作能力。示例 PID 需换成获准观察的正在运行的进程。动作 ID 用简短的工作引用。

```powershell
.\tracescalpel-action.ps1 -TargetPid 1234 -ActionRef case-01
```

预检直接给出验证、回放和开始采集的状态。收到 `needs_elevation` 后可在管理员 PowerShell 7 运行 `next_capture.command`。提供目标 PID 和动作引用时，预检会生成这条命令。直接使用普通账号运行 `-Mode Capture` 也会回到预检，不尝试启动管理员采集器。

用 `-ModulesJson` 自选采集模块。预检生成的采集命令会携带同一份选择。模块的配置放在各自的 `options` 中。 [模块目录与计划 API](AGENT-API.md#选择采集模块)

```powershell
.\tracescalpel-action.ps1 -TargetPid 1234 -ActionRef case-01 -ModulesJson '[{"id":"windows.etw.udp"}]'
```

采集入口核实目标创建时间，等原生会话就绪后写入动作起点。看到提示后执行一次动作，按 Enter 结束。工具写终点、停采、等待封存并验证，随后给出 `action-handoff.json` 的路径和摘要。默认窗口 30 秒，采集 TCP 与 UDP。文件打开、模块加载和目录前缀分别由事件选择与对应的路径参数启用。 [事件范围与限制](AGENT-API.md)

Agent 使用 `-Mode Capture -Agent`。收到一行 `action_ready` 后执行自己的动作，向同一进程的 stdin 写入一行 `finish`。返回的最终 JSON 提供封存 ID 与回执路径。动作越过截止或输入中断时，仍可验证已产生的封存。只有起点的回执标为 `incomplete_action`，其回放范围显示为整段录制。

原生采集在就绪前失败时，Agent 收到一行 `state: failed` 并得到非零退出码。该 JSON 保留观测 ID 及采集 API 的 `failure`，包括 Windows 启动返回码和可用的缓冲尝试记录。

## 用普通账号复验

把整个封存目录交给获准的读者，里面包含 `action-handoff.json` 及清单所引用的文件。在同机可运行回执里的 `verify_command`。移动到另一台兼容机器时，使用当地试用包及收到的回执路径。

```powershell
.\tracescalpel-action.ps1 -Mode Verify -ReceiptPath .\evidence\etw-1234-5678\action-handoff.json
```

复验重新核对清单、ETW 回执、范围及标记与动作引用。返回动作半开窗的首屏记录和继续游标。需要翻页时传入相同的回执及上一页 `next_cursor` 的 JSON 字符串作为 `-CursorJson`。

交接包含版本、采集二进制摘要、目标实例、动作窗、覆盖和分层丢失。封存绑定的事实可由普通读者重建。合成或现场分类由操作者声明，预检、采集和封存验证阶段记录各自执行身份及实际令牌，复验另报读者当前身份与令牌。身份声明随回执交接，由提供方的可信来源确认。
