# Your first verified source


For v0.9.0 owned sources and actions, see the [action protocol](ACTIONS.md) and [version notes](V09.md).
[简体中文](GUIDE.zh-CN.md) · [Home](../README.md) · [Agent API](AGENT-API.en.md)

[0.8 · Receipts, sessions and optional service](V08.md)

Use **Windows x64 and PowerShell 7** in an ordinary session. The five blocks run in order in the same shell. They unpack the v0.9.0 trial, seal three synthetic events, start fresh readers, and check a capture plan. No administrator access, ETW session, network activity from the sample, Python, or running target is required.

## 1. Verify the download

Download the portable ZIP and matching .sha256 from the [0.9.0 release](https://github.com/youling/TraceScalpel/releases/tag/v0.9.0) into a fresh folder. Open PowerShell there with the independently trusted release digest. The service is a separate download.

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

## 2. Check what this reader can do

The helper sends one JSON-RPC request per process. It checks both the exit status and the response. Use it for independent calls only. An interactive recording needs the same running process throughout.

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

Expect **0.9.0**, **full**, **token_elevated = False** and **31** methods. Method discovery alone says nothing about whether a recording is ready.

## 3. Seal three synthetic events

All identifiers and clock readings below are fictional. The header describes one source. Sequence numbers increase while the ticks deliberately decrease. The input name for `input_id = demo` is `runtime-demo.jsonl`.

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

Expect **verified** and **3** rows. The raw input hash identifies the original bytes. The returned `source_seal_id` also covers the adapter framing. Keep that ID and its directory together. `unattested` means there is no cross-source clock alignment. Loss is unknown because the sample omitted its counters. A blank `coverage_complete` is JSON null.

## 4. Rebuild two pages

Query event type 9 in **[10, 30)** using the source clock. Keep the filter fixed and pass the previous cursor unchanged. The loop has a three-page guard for this example.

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

The first page shows tick **20** on input line **3**. The second shows tick **10** on line **4**. Tick **30** falls on the excluded edge. Pages follow input order, so a later page can contain an earlier timestamp. Each receipt still describes all three rows.

## 5. Preview a recording budget

Use a fictional process instance. This request validates a plan only. It creates no recording and cannot prove that the process exists.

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

Expect **planned**, **needs_elevation**, a requested limit of **20,000** and a mode ceiling of **24,576** rows. The separate detail budget is **6 MiB**. Switching to `memory` with the same limit should fail because that mode stops at 8,192 rows.

Closing this shell clears its environment setting. The app and evidence remain under `$work`. To hand off a source, copy the full `source-…` directory into the recipient’s private evidence root. Set `TRACESCALPEL_EVIDENCE_DIR` to that root and use the same ID with `camera.verify_source`.

## If the result is unexpected

| Symptom | Check next |
|---|---|
| Checksum mismatch | Stop before running. Download both files from the same tag. |
| Access denied | Check that your account can create and read files in the selected private directory. |
| RPC error despite exit code 0 | Read `error.code` and `error.data`. Check the method, adapter, file encoding and request limits. |
| Empty page | Check the selected source, the exclusive upper tick and the receipt’s coverage before inferring inactivity. |

[Source limits](OFFLINE-SOURCE.en.md) · [Capture budgets](FILTERING.en.md) · [Action handoff](ACTION-HANDOFF.en.md) · [Architecture](ARCHITECTURE.en.md)
