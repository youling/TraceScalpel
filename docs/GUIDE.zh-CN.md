# 第一次封存与复验


当前 v0.9.0 的自有来源和动作流程见 [动作协议](ACTIONS.md) 与 [版本说明](V09.md)。
[English](GUIDE.md) · [项目首页](../README.zh-CN.md) · [Agent API](AGENT-API.md)

[0.8 · 观测回执、会话与独立授权服务](V08.md)

请在 **Windows x64、PowerShell 7、普通账号** 下按顺序执行这五段命令，保持同一个终端。你将解压 v0.9.0 试用版，封存三条模拟事件，用新进程核验和翻页，再检查一份录制计划。样例无需联网、提权、启动 ETW、安装 Python 或运行目标程序。

## 1. 核验下载

从 [0.9.0 发行页](https://github.com/youling/TraceScalpel/releases/tag/v0.9.0) 下载便携 ZIP 和同名 .sha256，放在空目录。准备独立可信的发行摘要，打开 PowerShell。服务包单独提供。

```powershell
$ErrorActionPreference = 'Stop'
$files = @(Get-ChildItem -File -Filter 'TraceScalpel-0.9.0-windows-x64-*.zip')
if ($files.Count -ne 1) { throw 'Expected one portable archive' }
$name = $files[0].Name
$zip = $files[0].FullName
$expected = (Read-Host 'Trusted portable ZIP SHA-256').Trim()
if ($expected -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Invalid digest' }
$pair = (Get-Content -LiteralPath "$zip.sha256" -Raw).Trim() -split '\s+', 2
if ($pair[1] -cne $name -or $pair[0] -ne $expected -or
    (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) {
    throw 'ZIP or checksum mismatch'
}
$work = Join-Path $HOME ('TraceScalpel-' + [guid]::NewGuid().ToString('N'))
$app = Join-Path $work 'app'
Expand-Archive -LiteralPath $zip -DestinationPath $app
foreach ($line in Get-Content -LiteralPath (Join-Path $app 'SHA256SUMS.txt')) {
    $hash, $file = $line -split '  ', 2
    if ((Get-FileHash -LiteralPath (Join-Path $app $file) -Algorithm SHA256).Hash -ne $hash) {
        throw "Mismatch in $file"
    }
}
$exe = Join-Path $app 'tracescalpel.exe'
$evidence = (New-Item -ItemType Directory -Path (Join-Path $work 'evidence')).FullName
$env:TRACESCALPEL_EVIDENCE_DIR = $evidence
$work
```

## 2. 检查当前读者的能力

以下辅助函数每次启动一个进程，发送一条 JSON-RPC 请求，同时检查退出码和响应。它只适合独立请求。交互式录制需要一直使用同一个进程。

```powershell
function Invoke-TraceScalpelExample([string]$Method, [hashtable]$Params = @{}) {
    $request = @{ jsonrpc = '2.0'; id = 1; method = $Method; params = $Params }
    $output = $request | ConvertTo-Json -Depth 20 -Compress | & $exe
    if ($LASTEXITCODE -ne 0 -or @($output).Count -ne 1) { throw 'Reader failed' }
    $reply = $output | ConvertFrom-Json -Depth 32
    if ($reply.error) { throw ($reply.error | ConvertTo-Json -Depth 12) }
    if ($reply.id -ne 1 -or $null -eq $reply.result) { throw 'Unexpected response' }
    $reply.result
}
$cap = Invoke-TraceScalpelExample 'camera.capabilities'
if ($cap.version -ne '0.9.0' -or $cap.runtime.token_elevated -ne $false -or
    $cap.offline_source.adapters -notcontains 'runtime.events.v1') {
    throw 'Check version, reader privileges and adapters'
}
$cap.version
$cap.runtime | Format-List
$cap.methods.Count
```

预期看到 **0.9.0**、**full**、**token_elevated = False** 和 **31** 个方法。能力清单只说明入口识别哪些请求，录制是否就绪还需单独确认。

## 3. 封存三条模拟事件

以下标识和时钟读数都是虚构值。首行描述一个来源，后续序号递增，计时刻度特意递减。输入文件名 `runtime-demo.jsonl` 对应 `input_id = demo`。

```powershell
$inputFile = Join-Path $evidence 'runtime-demo.jsonl'
@(
    '{"schema":"trace_scalpel.runtime_event.v1","source":"demo","source_id":"batch-1","clock_domain":"demo:qpc","frequency_hz":"10000000","pid":777,"target_creation_filetime":"133456789012345678"}'
    '{"seq":"1","qpc":"30","tid":7,"event_id":9}'
    '{"seq":"2","qpc":"20","tid":8,"event_id":9}'
    '{"seq":"3","qpc":"10","tid":7,"event_id":9}'
) | Set-Content -LiteralPath $inputFile -Encoding utf8NoBOM
$raw = (Get-FileHash -LiteralPath $inputFile -Algorithm SHA256).Hash.ToLowerInvariant()
$seal = Invoke-TraceScalpelExample 'camera.seal_source' @{
    adapter = 'runtime.events.v1'; input_id = 'demo'; expected_sha256 = $raw
}
$id = $seal.source_seal_id
$check = Invoke-TraceScalpelExample 'camera.verify_source' @{ source_seal_id = $id }
if ($check.integrity -ne 'verified' -or $check.receipt.input_sha256 -ne $raw) {
    throw 'Source verification failed'
}
$check | Format-List source_seal_id, integrity, clock_alignment
$check.receipt.coverage | Format-List
```

应看到 **verified** 和 **3** 行。输入摘要标识原始字节，返回的 `source_seal_id` 还覆盖适配器封装。交接时保留这个 ID 和同名目录。`unattested` 表示跨源时钟尚未核实。样例省略了丢失计数，丢失情况为未知。`coverage_complete` 空白表示 JSON 的 null。

## 4. 从封存重建两页结果

用来源自身的时钟，查询 **[10, 30)** 内类型为 9 的事件。保持筛选条件不变，把上页游标原样交回。这个例子给循环设了三页上限。

```powershell
$query = @{ source_seal_id = $id; qpc_start = '10'; qpc_end = '30'; event_id = 9; limit = 1 }
$rows = for ($page = 1; $page -le 3; $page++) {
    $result = Invoke-TraceScalpelExample 'camera.query_source' $query
    if ($result.integrity -ne 'verified') { throw 'Page verification failed' }
    foreach ($event in $result.events) {
        [pscustomobject]@{ Page = $page; QPC = $event.qpc; Line = $event.locator.line }
    }
    if ($null -eq $result.next_cursor) { break }
    $query.cursor = $result.next_cursor
}
$rows | Format-Table
if (($rows.QPC -join ',') -ne '20,10' -or ($rows.Line -join ',') -ne '3,4' -or
    $null -ne $result.next_cursor) { throw 'Unexpected pages' }
```

第一页是原始第 **3** 行的刻度 **20**，第二页是第 **4** 行的刻度 **10**。刻度 **30** 落在排除的右边界。分页按输入顺序，因此后页可以出现更早的时间。每一页的回执仍描述整份三行事件。

## 5. 只预检录制预算

使用虚构的进程实例。这个请求只验证计划，不会开始录制，也不能证明该实例存在。

```powershell
$plan = Invoke-TraceScalpelExample 'camera.plan_capture' @{
    backend = 'sqlite'
    capture = @{
        seconds = 10; max_rows = 20000; buffering = 'segmented'
        processes = @(@{ pid = 14; creation_filetime = '134000000000000000' })
        modules = @(@{ id = 'windows.etw.tcp' })
    }
}
$plan | Format-List state, capture_permission, max_rows, max_retained_metadata_bytes
$plan.buffering | Format-List
```

预期为 **planned**、**needs_elevation**，请求上限 **20,000** 行，模式上限 **24,576** 行，详情另限 **6 MiB**。若改用 `memory` 且保留相同行数，请求应失败，因为该模式最多保留 8,192 行。

关闭终端后本次环境变量设置失效，程序和封存保留在 `$work` 下。交接时将整个 `source-…` 目录复制到接收方私有证据根目录下，将 `TRACESCALPEL_EVIDENCE_DIR` 指向该根目录，再用原 ID 调用 `camera.verify_source`。

## 结果与预期不符时

| 现象 | 下一步 |
|---|---|
| 摘要不符 | 暂停运行，从相同版本重新下载两份文件。 |
| 拒绝访问 | 核实当前账号在所选私有目录有新建和读取文件的权限。 |
| 退出码为 0 但 RPC 报错 | 查看 `error.code` 和 `error.data`，核对方法、适配器、文件编码和请求上限。 |
| 查询为空 | 先核对来源、排他的结束刻度及覆盖回执，再判断是否没有活动。 |

[来源限制](OFFLINE-SOURCE.md) · [录制预算](FILTERING.md) · [动作交接](ACTION-HANDOFF.md) · [架构图](ARCHITECTURE.md)
