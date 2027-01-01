# TraceScalpel · 文档与图解 / Manuals and diagrams

[简体中文首页](../README.zh-CN.md) · [English home](../README.md) · [v0.9.0 Windows x64](https://github.com/youling/TraceScalpel/releases/tag/v0.9.0)

[0.9 · Owned sources and actions](V09.md) · [Action protocol / 动作协议](ACTIONS.md) · [0.8 notes](V08.md)

第一次使用请从上手教程开始。它只处理模拟数据，最后一步仅做预检。

Start with the walkthrough. It uses synthetic data and ends with a plan, without starting a capture.

| 简体中文 | English | 适用场景 / Use |
|---|---|---|
| [回执](RECEIPT.md) · [会话](SESSIONS.md) · [服务](SERVICE.md) | [Receipts](RECEIPT.md) · [Sessions](SESSIONS.md) · [Service](SERVICE.md) | 0.8 合同 / Contracts |
| [上手教程](GUIDE.zh-CN.md) | [Walkthrough](GUIDE.md) | 核验包、封存和分页 / Verify, seal and page |
| [发行与校验](WINDOWS-DISTRIBUTION.md) | [Windows distribution](WINDOWS-DISTRIBUTION.en.md) | 升级与故障处理 / Upgrade and recovery |
| [架构图](ARCHITECTURE.md) | [Architecture diagrams](ARCHITECTURE.en.md) | 现场、独立源和附属时间线 / Live, standalone and attached evidence |
| [动作交接](ACTION-HANDOFF.md) | [Action handoff](ACTION-HANDOFF.en.md) | 一次动作，两位读者 / Record once and verify independently |
| [过滤与缓冲](FILTERING.md) | [Filtering and buffering](FILTERING.en.md) | 窗口、容量和丢失 / Bounds and loss |
| [独立离线源](OFFLINE-SOURCE.md) | [Standalone sources](OFFLINE-SOURCE.en.md) | 无 ETW 父封存 / No parent capture required |
| [Agent API](AGENT-API.md) | [Agent API](AGENT-API.en.md) | 31 个方法、权限与交接 / Methods, privileges and handoff |

## 交接标识 / What to keep

| ID | 保存或传递 / Keep or transfer | 读取 / Read |
|---|---|---|
| `observation_id` | 录制期间保持原连接 / Keep the original recording process alive | `camera.capture_status` |
| `capture_id` | 完整封存目录 / Whole capture folder | `camera.verify_capture` → `camera.query_events` |
| `source_seal_id` | 整个 `source-…` 目录 / Whole standalone folder | `camera.verify_source` → `camera.query_source` |
| `action_id` | 动作及所引用的封存 / Action and referenced seals | `camera.verify_action` |
| `timeline_id` | 父封存及派生目录 / Parent capture and derived timeline | `camera.query_timeline` |

## 专题与调研 / Technical notes and research

以下专题正文以中文为主。历史实验和候选方案以当时版本为准，当前能力以所用版本的 `camera.capabilities` 为准。

These detailed notes are primarily in Chinese. They include historical experiments and proposals. Check `camera.capabilities` on your installed build for available operations.

- [Windows 证据与存储实验 / Windows evidence and storage](WINDOWS-MVP.md) · [模块锚点 / Module anchors](MODULE-ANCHOR.md) · [验证计划 / Validation](VALIDATION.md)
- [通用事件格式 / Runtime events](RUNTIME-EVENT.md) · [JSON Schema](../schemas/runtime-event.v1.schema.json) · [Python 示例 / Example](../examples/runtime_events.py) · [ETW 时间线 / Timelines](RUNTIME-TIMELINE.md)
- [事件日志 / Event Log](WINDOWS-EVENT-LOG.md) · [回查调研 / Log research](EVENT-LOG-RECONNAISSANCE.md)
- [工具与许可 / Tools and licensing](RESEARCH.md) · [Windows 能力 / Windows capabilities](WINDOWS-FRONTIER.md) · [观测范围 / Observation scope](OBSERVATION-RESEARCH.md)
- [突发负载 / Bursts](BURST-STORAGE.md) · [插件 / Plugins](PLUGIN-RECONNAISSANCE.md) · [轻量时间线 / Lightweight timelines](LIGHTWEIGHT-TIMELINES.md) · [事件合同调研 / Event design](RUNTIME-EVENT-RESEARCH.md)

[版本验收记录 / Release evidence](https://github.com/youling/TraceScalpel/issues/41#issuecomment-7959349001) · [工单 / Issues](https://github.com/youling/TraceScalpel/issues)
