param([string]$BinaryDirectory = 'target/debug')

$ErrorActionPreference = 'Stop'
$captureExe = (Resolve-Path -LiteralPath (Join-Path $BinaryDirectory 'tracescalpel-capture.exe')).Path
$readerExe = (Resolve-Path -LiteralPath (Join-Path $BinaryDirectory 'tracescalpel.exe')).Path
$root = Join-Path ([IO.Path]::GetTempPath()) "tracescalpel-recording-$([guid]::NewGuid())"
[IO.Directory]::CreateDirectory($root) | Out-Null
$env:TRACESCALPEL_EVIDENCE_DIR = $root

function Read-Evidence($Method, $Params) {
    $request = @{jsonrpc = '2.0'; id = $Method; method = $Method; params = $Params}
    $reply = $request | ConvertTo-Json -Depth 5 -Compress | & $readerExe | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $reply.error -or $reply.id -ne $Method -or -not $reply.result) {
        throw "Reader failed: $($reply | ConvertTo-Json -Depth 6 -Compress)"
    }
    $reply.result
}

$current = Get-Process -Id $PID
$request = @{
    jsonrpc = '2.0'
    id = 'target-recording'
    method = 'camera.record_target'
    params = @{
        backend = 'sqlite'
        capture = @{
            seconds = 4
            processes = @(@{pid = $PID; creation_filetime = $current.StartTime.ToFileTimeUtc().ToString()})
            modules = @(@{id = 'windows.etw.udp'})
            max_rows = 128
        }
    }
}
$start = [Diagnostics.ProcessStartInfo]::new($captureExe)
$start.UseShellExecute = $false
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$capture = $null
$receiver = $null
$sender = $null
try {
    $receiver = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $sender = [Net.Sockets.UdpClient]::new()
    $capture = [Diagnostics.Process]::Start($start)
    $stdout = $capture.StandardOutput.ReadToEndAsync()
    $stderr = $capture.StandardError.ReadToEndAsync()
    $capture.StandardInput.WriteLine(($request | ConvertTo-Json -Depth 8 -Compress))
    $capture.StandardInput.Close()

    $payload = [byte[]]@(1, 2, 3)
    $endpoint = $receiver.Client.LocalEndPoint
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while (-not $capture.HasExited -and $wait.Elapsed.TotalSeconds -lt 20) {
        $null = $sender.Send($payload, $payload.Length, $endpoint)
        Start-Sleep -Milliseconds 250
    }
    if (-not $capture.HasExited) {
        throw 'Capture worker did not exit before the smoke-test deadline'
    }
    if ($capture.ExitCode -ne 0) {
        throw "Capture worker failed: $($stderr.GetAwaiter().GetResult())"
    }
    $reply = $stdout.GetAwaiter().GetResult() | ConvertFrom-Json
    $recorded = $reply.result
    if ($reply.id -ne 'target-recording' -or $reply.error -or
        $recorded.source -ne 'etw_target' -or $recorded.rows -lt 1 -or $recorded.rows -gt 128 -or
        $recorded.retained_metadata.filename -ne 'source.jsonl' -or
        $recorded.PSObject.Properties.Name -contains 'raw') {
        throw "Unexpected target recording result: $($reply | ConvertTo-Json -Depth 7 -Compress)"
    }
    $captureId = $recorded.capture_id
    $verified = Read-Evidence 'camera.verify_capture' @{capture_id = $captureId}
    if ($verified.index.sha256 -ne $recorded.index.sha256 -or
        $verified.retained_metadata.sha256 -ne $recorded.retained_metadata.sha256 -or
        $verified.etw_receipt.sha256 -ne $recorded.etw_receipt.sha256) {
        throw 'Reader verification has different sealed digests'
    }
    $page = Read-Evidence 'camera.query_events' @{capture_id = $captureId; process_id = $PID; limit = 128}
    if (@($page.events).Count -ne $recorded.rows -or
        $page.coverage.etw_receipt.sha256 -ne $recorded.etw_receipt.sha256) {
        throw 'Reader query has different event count or receipt digest'
    }
    $native = Get-Content -LiteralPath (Join-Path $root "$captureId/etw-receipt.json") -Raw | ConvertFrom-Json
    if ($native.capture_modules.Count -ne 1 -or $native.capture_modules[0].id -cne 'windows.etw.udp' -or
        $native.capture_modules[0].retained_rows -ne $recorded.rows) {
        throw 'UDP module provenance does not match the sealed rows.'
    }
    foreach ($event in $page.events) {
        if ($event.kind -ne 'udp' -or $event.process_id -ne $PID -or
            $event.locator.provenance -ne 'native_etw_selected_metadata' -or
            $event.locator.sha256 -ne $recorded.retained_metadata.sha256) {
            throw 'Reader query returned an out-of-scope event'
        }
    }
    Write-Host "Target recording and separate reader round-tripped $($recorded.rows) owned UDP events."
}
finally {
    if ($capture) {
        if (-not $capture.HasExited) {
            $capture.Kill()
            $capture.WaitForExit()
        }
        $capture.Dispose()
    }
    if ($receiver) { $receiver.Dispose() }
    if ($sender) { $sender.Dispose() }
    if ((Resolve-Path -LiteralPath $root).Path -eq $root) {
        [IO.Directory]::Delete($root, $true)
    }
}
