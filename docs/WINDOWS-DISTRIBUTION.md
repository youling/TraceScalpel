# Windows x64 候选发行包

发行包提供 Windows x64 的两个独立入口、Agent API 文档、依赖与许可清单、源码提交及文件摘要。采集入口在启动时申请 Windows 管理员令牌。查询入口使用当前调用者的令牌。宿主决定何时授权采集，并为两个入口分别指定同一份有访问权限的私有证据目录。 [Agent API](AGENT-API.md) · [目标录制与查询](WINDOWS-MVP.md#目标实例短窗录制)

## 构建与核验

由干净的源码提交使用 PowerShell 7、仓库固定的 Rust 工具链和 x64 MSVC 构建工具执行。

```powershell
./release/windows-package.ps1
```

默认输出到 Cargo target 目录下的 `dist`。构建绑定 `Cargo.lock`、`x86_64-pc-windows-msvc` 和源码提交。脚本请求静态 CRT 并检查两个 PE 的依赖。ZIP 包含二进制、`package.json`、`SHA256SUMS.txt`、项目许可及 Rust 标准库和 Cargo 依赖的上游声明。SQLite 版本取自构建依赖携带的头文件。 [Rust CRT 链接](https://doc.rust-lang.org/reference/linkage.html#static-and-dynamic-c-runtimes) · [SQLite 上游声明](https://sqlite.org/copyright.html)

接收方从可信运行回执取得 ZIP 的 SHA-256，与 `Get-FileHash -Algorithm SHA256` 的结果核对。解压到新的本地目录，按 `SHA256SUMS.txt` 验证包内文件，再以普通权限调用 `camera.capabilities` 核验平台、接口版本和令牌状态。定位到同一私有证据目录后，可用 `camera.verify_capture` 复核已有封存。工作站版本和舰队节点兼容性由各自窗口的运行回执确认。

## 故障与恢复

记录进程退回 ETW 错误时，保留原始错误码和启动阶段。会话容量和权限由宿主核查。文件读取只接受拥有完整清单的封存目录。进程异常退出后的未封存目录保留原状，可在确认采集已停止后按现场策略处置。不同版本可安装在独立目录，读取旧证据应先校验其摘要并核对接口兼容性。 [Windows ETW 回执](WINDOWS-MVP.md) · [发行验收](https://github.com/youling/TraceScalpel/issues/11)
