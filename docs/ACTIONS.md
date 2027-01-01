# 多来源动作回执 / Action receipts

[接口目录](AGENT-API.md) · [English API](AGENT-API.en.md) · [设计依据 / Design](V09.md)

## 一分钟复验 / Quick start

在 Windows x64 上解压便携包。用普通账号从包目录运行以下 PowerShell 7 示例。它创建私有测试目录，启动两个自有计数进程，模拟第三个来源缺失。每条请求使用独立读者。无需启动 ETW、安装服务或接触其他应用。

Run in PowerShell 7 from the portable package under an ordinary Windows account. Each request opens a fresh reader in the same temporary evidence directory. The test uses two owned counter processes and one simulated missing source.

```powershell
$env:TRACESCALPEL_EVIDENCE_DIR = [IO.Directory]::CreateTempSubdirectory('ts09-').FullName
function Invoke-CounterExample($Method, $Parameters) {
    $request = @{jsonrpc='2.0';id=1;method="camera.$Method";params=$Parameters}
    $reply = $request | ConvertTo-Json -Depth 12 -Compress | .\tracescalpel.exe | ConvertFrom-Json
    if ($LASTEXITCODE -or $reply.error) { throw ($reply | ConvertTo-Json -Depth 8) }
    $reply.result
}
$items = @(
    @{id='owned.counter.v1';name='counter';required=$true;rows=20;scenario='normal'}
    @{id='owned.counter.v1';name='quiet';required=$true;rows=0;scenario='normal'}
    @{id='owned.counter.v1';name='optional';required=$false;rows=1;scenario='missing'}
)
Invoke-CounterExample plan_sources @{sources=$items}
$run = Invoke-CounterExample record_sources @{sources=$items;action_ref='demo-1'}
$run.sources | Select-Object name,state,status,coverage
$copy = Invoke-CounterExample verify_action @{action_id=$run.action_id}
if (!$run.ready -or $copy.projection_sha256 -cne $run.projection_sha256) { throw 'Recheck failed' }
$copy.action_id
$env:TRACESCALPEL_EVIDENCE_DIR
```

预期依次为 observed、zero_match、unavailable。保留该目录。第二个读者需要动作目录及其引用的封存，不能只复制 ID。原件、路径筛选和进程信息留在授权范围内。目录内容地址与清单用于检出损坏或混件，无法证明操作者或业务结果。

Expect observed, zero_match and unavailable in order. Retain the action folder and all referenced seals under the same root. The ID alone cannot reconstruct files. Digests help detect damage or mixed runs. They provide no proof of operator identity or business outcome.

## API

| Method | 合同 / Contract |
| --- | --- |
| camera.plan_sources | 计划只读，ready 恒为 false。Discovery under camera.capabilities → owned_sources. Select 1–4 instances, each with the exact versioned id, unique name (optional, defaults by position), required flag, rows 0–256 and scenario. No child is started. |
| camera.record_sources | 同一计划加 action_ref，使用便携读者 tracescalpel.exe。Synchronous owned run. Use 1–96 ASCII letters, digits or _ . : - for a content-free reference. Subprocesses start after validation. All required sources and at least one source must acknowledge readiness. A failed start yields a diagnostic action with ready=false. |
| camera.action_receipt | 为已封存动作建立独立快照。Pass capture_id, action_ref and optionally up to four distinct attachments. Requires a unique ordered action.start and action.end pair, both labelled action:&lt;ref&gt;. Repeating identical inputs is idempotent. |
| camera.verify_action | 普通读者传 action_id 重算并比对投影。Read-only. For an owned run only, include_timing=true adds receive_qpc in original input order. Pair with camera.query_source by sequence starting at 1. Raw events stay in the source seal. |

完整动作脚本的最终结果附带 action_id。旧交接回执仍可单独验证。若索引发布失败，检查 action_index 与原交接回执。旧版缺结束标记的动作不能创建完整动作窗。

The action script returns an additional action_id for completed windows. Its original handoff stays independently usable. An unavailable index leaves that handoff intact. The following request illustrates a previously sealed action with a timeline, a standalone stream and a missing source. Replace all IDs or omit sources entirely.

```json
{"jsonrpc":"2.0","id":1,"method":"camera.action_receipt","params":{"capture_id":"etw-1234-5678","action_ref":"demo-1","sources":[{"timeline_id":"timeline-<digest>"},{"source_seal_id":"source-<digest>"},{"unavailable":"optional"}]}}
```

- 时间线必须绑定相同父封存和摘要。独立来源保留原时钟，窗内行数为 null。来源缺失声明来自调用方。已引用文件在复验时消失会报错。The timeline must match both parent ID and manifest hash. No implicit time binding. A missing referenced seal fails verification.
- status 和 coverage 分开读。observed 表示有记录，仍可能仅部分覆盖。只有完整覆盖的空窗才标记 zero_match。其他情况看 unavailable、outside_scope、unaligned、inconclusive。丢失按原件范围解释。Read status alongside coverage. Only complete scope supports zero_match. No allocation of whole-capture loss to a slice.
- 有效范围左闭右开。自有来源的 qpc_start 在释放计数进程之前，qpc_end 为收尾采样加一格。标记窗为采集端受理时刻。QPC 保存十进制字符串。Child event QPC and parent receipt QPC use the same host boot in this controlled run only. Independent streams remain unattested. The caller's original action time and actual uncertainty may be unknown.
- normal 正常完成，missing 缺失，late 就绪超时，version 握手不兼容，exit 异常退出，interrupt 提前结束（至少一行预算），overflow 多发一行。Each handshake and read phase has a two-second deadline. Fault scenarios are fixture controls. Valid prefixes remain readable with partial coverage. No guarantee for a hard crash of the parent.
- 每份结果上限 64 KiB。动作目录为 action-&lt;sha256&gt;/action.json。Invalid input returns -32602. Evidence read or verification failures return -32010. Query individual seals using provenance and the existing pagination methods. Counts across sources may overlap. Never sum them as distinct actions.

## 验收 / Qualification

`python -B validation/owned_sources.py . --require-ordinary` 在临时目录逐项验证。可附加 `--handoff` 指向项目自有 UDP CI 交接根目录。仅测试副本会被故障注入。The optional handoff check copies the project's owned CI fixture into a new temporary directory and tests exact window endpoints and negative controls there.
