# Windows x64 发行与下载


当前 v0.9.0 的自有来源和动作流程见 [动作协议](ACTIONS.md) 与 [版本说明](V09.md)。
[English](WINDOWS-DISTRIBUTION.en.md) · [上手教程](GUIDE.zh-CN.md)

[0.8 · 观测回执、会话与独立授权服务](V08.md)

发行包提供 Windows x64 的两个独立入口、Agent API 文档、依赖与许可清单、源码提交及文件摘要。采集入口在启动时申请 Windows 管理员令牌。查询入口使用当前调用者的令牌。宿主决定何时授权采集，并为两个入口分别指定同一份有访问权限的私有证据目录。 [Agent API](AGENT-API.md) · [目标录制与查询](WINDOWS-MVP.md#目标实例短窗录制)

## Agent 下载与升级

从 [GitHub Releases](https://github.com/youling/TraceScalpel/releases) 选择工单或交接回执给出的版本，下载同一版本 Assets 下的 Windows x64 ZIP 和对应 `.zip.sha256`。当前项目也提供预发行包。交接应给出明确版本和发行链接，复测沿用同一版本及 SHA-256。

用 `Get-FileHash -Algorithm SHA256` 对照校验文件中的 ZIP SHA-256。解压到新的本地目录，按 `SHA256SUMS.txt` 验证包内文件，并以普通权限调用 `camera.capabilities` 核对版本、接口和目标能力。定位到同一私有证据目录后，可用 `camera.verify_capture` 复核已有封存。运行回执记录版本、平台和 ZIP SHA-256，便于在其他兼容工作站复用同一制品。 [Agent API](AGENT-API.md#节点内接口)

排查自有负载写入失败时，分别检查证据目录及临时文件目录（`TRACESCALPEL_FIXTURE_DIR`，默认使用用户临时目录）的写权限。独立来源用 `camera.verify_source` 核验。

## 修复发行流程

每次影响交付包的变更都随新版本发布。版本统一写作 `X.Y.Z`，Git 标签写作 `vX.Y.Z`。修 bug 递增 `Z`，例如 `0.1.0 → 0.1.1`。小迭代递增 `Y` 并将 `Z` 归零，例如 `0.1.1 → 0.2.0`。大版本递增 `X`，并将 `Y` 和 `Z` 归零。维护者在 PR 更新 `Cargo.toml` 和 `Cargo.lock`。交付包含 GitHub Release 和可下载的制品。 [语义化版本](https://semver.org/lang/zh-CN/)

1. 审查并合入修复后，以对应 `main` 提交的 Windows CI push 为准。核对 `test` 和 `portable` 均通过，并从该次运行取得 `TraceScalpel-windows-x64` 的 ZIP 和 `.zip.sha256`。
2. 核对 ZIP SHA-256、包内清单和 `package.json`，确认版本、完整源码提交与 Windows x64 目标一致。推送指向同一提交的 `v<版本>` 标签，使用 `gh release create --draft --verify-tag` 建立发行草稿，附上这两个 CI 资产。
3. 发行说明列出修复链接、提交、CI 运行、SHA-256 和验证范围。需要工作站继续验证时以预发行身份分发，现场验收结果回写原工单。 [GitHub Release 创建命令](https://cli.github.com/manual/gh_release_create)
4. 发布后验证两个公开资产均可下载，回读发布 ZIP 并比对摘要。在修复工单或 PR 写回版本、Release 链接和验证范围，交接给使用方。后续修复沿用新版本，已发布制品可按旧标签复现。

## 构建与核验

由干净的源码提交使用 PowerShell 7、仓库固定的 Rust 工具链和 x64 MSVC 构建工具执行。

```powershell
./release/windows-package.ps1
```

默认输出到 Cargo target 目录下的 `dist`。构建绑定 `Cargo.lock`、`x86_64-pc-windows-msvc` 和源码提交。脚本请求静态 CRT 并检查两个 PE 的依赖。ZIP 包含二进制、`package.json`、`SHA256SUMS.txt`、项目许可及 Rust 标准库和 Cargo 依赖的上游声明。SQLite 版本取自构建依赖携带的头文件。 [Rust CRT 链接](https://doc.rust-lang.org/reference/linkage.html#static-and-dynamic-c-runtimes) · [SQLite 上游声明](https://sqlite.org/copyright.html)

## 故障与恢复

记录进程退回 ETW 错误时，保留原始错误码和启动阶段。会话容量和权限由宿主核查。文件读取只接受拥有完整清单的封存目录。进程异常退出后的未封存目录保留原状，可在确认采集已停止后按现场策略处置。不同版本可安装在独立目录，读取旧证据应先校验其摘要并核对接口兼容性。 [Windows ETW 回执](WINDOWS-MVP.md) · [发行验收](https://github.com/youling/TraceScalpel/issues/11)
