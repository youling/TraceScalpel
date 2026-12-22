param([string]$BinaryDirectory = 'target/debug')

$ErrorActionPreference = 'Stop'
$captureExe = (Resolve-Path -LiteralPath (Join-Path $BinaryDirectory 'tracescalpel-capture.exe')).Path
$readerExe = (Resolve-Path -LiteralPath (Join-Path $BinaryDirectory 'tracescalpel.exe')).Path
$root = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) "tracescalpel-observation-$([guid]::NewGuid())")).FullName
$env:TRACESCALPEL_EVIDENCE_DIR = $root

function Invoke-Control([string]$Method, $Parameters) {
    $message = @{jsonrpc = '2.0'; id = $Method; method = $Method; params = $Parameters} |
        ConvertTo-Json -Depth 8 -Compress
    $worker.StandardInput.WriteLine($message)
    $worker.StandardInput.Flush()
    $pending = $worker.StandardOutput.ReadLineAsync()
    if (!$pending.Wait([TimeSpan]::FromSeconds(10))) { throw "Timed out waiting for $Method." }
    $reply = $pending.Result | ConvertFrom-Json
    if ($reply.error -or $reply.id -ne $Method -or !$reply.result) {
        throw "Failed $Method with $($reply | ConvertTo-Json -Depth 8 -Compress)."
    }
    $reply.result
}

function Wait-State([string]$Wanted) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $status = Invoke-Control 'camera.capture_status' $identity
        if ($status.state -eq $Wanted) { return $status }
        if ($status.state -in @('sealed', 'failed')) {
            throw "Ended before $Wanted with $($status | ConvertTo-Json -Depth 7 -Compress)."
        }
        Start-Sleep -Milliseconds 50
    } while ($deadline.Elapsed.TotalSeconds -lt 12)
    throw "Timed out waiting for $Wanted."
}

function Exchange-OwnedBytes {
    $payload = [byte[]]::new(64)
    $readback = [byte[]]::new($payload.Length)
    $clientStream.Write($payload)
    $serverStream.ReadExactly($readback)
    $serverStream.Write($payload)
    $clientStream.ReadExactly($readback)
}

function Read-Page($Parameters, [string]$Method = 'camera.query_events') {
    $request = @{jsonrpc = '2.0'; id = 1; method = $Method; params = $Parameters}
    $reply = $request | ConvertTo-Json -Depth 9 -Compress | & $readerExe | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $reply.error -or $reply.id -ne 1 -or !$reply.result) {
        throw "Independent reader failed: $($reply | ConvertTo-Json -Depth 8 -Compress)"
    }
    $reply.result
}

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$client = [Net.Sockets.TcpClient]::new()
$server = $null
$udpSender = $null
$udpReceiver = $null
$worker = $null
try {
    # This connection is already established when the capture is requested.
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $client.Connect([Net.IPAddress]::Loopback, $port)
    $server = $listener.AcceptTcpClient()
    $clientPort = $client.Client.LocalEndPoint.Port
    foreach ($socket in @($client, $server)) {
        $socket.NoDelay = $true
        $socket.ReceiveTimeout = 2000
        $socket.SendTimeout = 2000
    }
    $clientStream = $client.GetStream()
    $serverStream = $server.GetStream()
    Exchange-OwnedBytes

    $startup = [Diagnostics.ProcessStartInfo]::new($captureExe)
    $startup.UseShellExecute = $false
    $startup.RedirectStandardInput = $true
    $startup.RedirectStandardOutput = $true
    $startup.RedirectStandardError = $true
    $worker = [Diagnostics.Process]::Start($startup)
    $stderr = $worker.StandardError.ReadToEndAsync()
    $filetime = (Get-Process -Id $PID).StartTime.ToFileTimeUtc()
    $params = @{
        backend = 'sqlite'
        capture = @{
            seconds = 20
            processes = @(@{pid = $PID; creation_filetime = $filetime.ToString()})
            modules = @(@{id = 'windows.etw.tcp'})
            buffering = 'segmented'
            max_rows = 12288
        }
    }
    $plan = Invoke-Control 'camera.plan_capture' $params
    if ($plan.state -cne 'planned' -or $plan.capture_permission -cne 'elevated' -or
        $plan.buffering.mode -cne 'segmented' -or $plan.max_rows -ne 12288 -or
        $plan.modules.Count -ne 1 -or $plan.modules[0].id -cne 'windows.etw.tcp') {
        throw 'The requested module did not produce a valid elevated plan.'
    }
    $opened = Invoke-Control 'camera.start_capture' $params
    if ($opened.state -ne 'starting' -or $opened.ready_qpc -or !$opened.observation_id) {
        throw 'Start did not return a pending observation.'
    }
    $identity = @{observation_id = $opened.observation_id}
    $ready = Wait-State 'recording'
    if (!$ready.ready_qpc -or [long]$ready.ready_qpc -lt [long]$ready.window.start_qpc) {
        throw 'Missing ready receipt in the native observation window.'
    }

    Exchange-OwnedBytes
    Start-Sleep -Milliseconds 100
    $startParams = $identity + @{marker_id = 'action.start'; label = 'owned-work'}
    $start = Invoke-Control 'camera.mark' $startParams
    $retry = Invoke-Control 'camera.mark' $startParams
    if ($start.persistence -ne 'pending_seal' -or $start.marker.qpc -cne $retry.marker.qpc) {
        throw 'Marker retry changed the original QPC or durability.'
    }
    foreach ($iteration in 1..4) { Exchange-OwnedBytes }
    # The native network flag covers both protocols. The selected TCP module must
    # still suppress this owned UDP exchange before retention.
    $udpSender = [Net.Sockets.UdpClient]::new()
    $udpReceiver = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $udpReceiver.Client.ReceiveTimeout = 2000
    $bytes = [byte[]]@(1, 2, 3)
    $null = $udpSender.Send($bytes, $bytes.Length, $udpReceiver.Client.LocalEndPoint)
    $senderAddress = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
    if ($udpReceiver.Receive([ref]$senderAddress).Length -ne $bytes.Length) {
        throw 'The unselected UDP control did not deliver.'
    }
    Start-Sleep -Milliseconds 100
    $end = Invoke-Control 'camera.mark' ($identity + @{marker_id = 'action.end'})
    Exchange-OwnedBytes
    Start-Sleep -Milliseconds 100
    $stopped = Invoke-Control 'camera.stop_capture' $identity
    $stopRetry = Invoke-Control 'camera.stop_capture' $identity
    if ($stopped.state -notin @('draining', 'sealing', 'sealed') -or
        $stopped.stop_qpc -cne $stopRetry.stop_qpc -or
        [long]$stopped.stop_qpc -ge [long]$ready.window.deadline_qpc -or
        [long]$stopped.stop_qpc -le [long]$end.marker.qpc) {
        throw 'The first stop did not latch an early cutoff.'
    }
    $sealed = Wait-State 'sealed'
    $afterSeal = Invoke-Control 'camera.mark' $startParams
    if (!$sealed.capture_id -or $sealed.marker_count -ne 2 -or
        $afterSeal.persistence -ne 'sealed' -or $afterSeal.marker.qpc -cne $start.marker.qpc) {
        throw 'The capture did not seal its original two markers.'
    }

    $range = @{
        capture_id = $sealed.capture_id
        process_id = $PID
        marker_range = @{start = 'action.start'; end = 'action.end'}
        limit = 128
    }
    $page = Read-Page $range
    $whole = Read-Page @{capture_id = $sealed.capture_id; process_id = $PID; limit = 128}
    if ($page.next_cursor -or $whole.next_cursor -or $page.marker_range.start -cne 'action.start') {
        throw 'Unexpected query range or page bounds.'
    }
    $events = @($whole.events | Where-Object {
        $_.kind -eq 'tcp' -and $_.details.opcode -in @(10, 11) -and
        $_.details.source_port -in @($port, $clientPort) -and
        $_.details.destination_port -in @($port, $clientPort) -and
        $_.details.source_port -ne $_.details.destination_port
    })
    $expected = @($events | Where-Object {
        [long]$_.qpc -ge [long]$start.marker.qpc -and [long]$_.qpc -lt [long]$end.marker.qpc
    })
    $actual = @($page.events | Where-Object sequence -in $events.sequence)
    if ($expected.Count -eq 0 -or $expected.Count -ne $actual.Count -or
        ($expected.sequence -join ',') -cne ($actual.sequence -join ',') -or
        10 -notin $actual.details.opcode -or 11 -notin $actual.details.opcode -or
        !($events | Where-Object { [long]$_.qpc -lt [long]$start.marker.qpc }) -or
        !($events | Where-Object { [long]$_.qpc -ge [long]$end.marker.qpc })) {
        throw 'Marker query disagrees with the established TCP connection and the pre/post controls.'
    }
    $controlReceipt = Get-Content -LiteralPath (Join-Path $root "$($sealed.capture_id)/etw-receipt.json") -Raw |
        ConvertFrom-Json
    if ($controlReceipt.session.cleanup -ne 'confirmed' -or
        $controlReceipt.session.complete -ne $true -or
        $controlReceipt.buffering.mode -cne 'segmented' -or
        $controlReceipt.counts.queue_dropped -ne 0 -or
        $controlReceipt.buffering.staged_batches -lt 1 -or
        $controlReceipt.buffering.staged_rows -ne ($whole.events.Count + $controlReceipt.rows_discarded_after_cutoff) -or
        @(Get-ChildItem -LiteralPath $root -Filter '*.pending').Count -ne 0 -or
        $controlReceipt.capture_modules.Count -ne 1 -or
        $controlReceipt.capture_modules[0].id -cne 'windows.etw.tcp' -or
        $controlReceipt.capture_modules[0].retained_rows -ne $whole.events.Count -or
        ($whole.events | Where-Object kind -cne 'tcp')) {
        throw 'Expected a complete native stop, drain and closure for the control.'
    }
    Write-Host "Independent reader confirmed $($actual.Count) marked TCP send/receive events on the established connection."
    Write-Host 'The native TCP selection retained no UDP rows after an owned UDP exchange.'

    # Reuse the sealed owned capture and its two known marker ticks. No new session.
    $demo = Join-Path $root 'runtime-owned.jsonl'
    @(
        @{seq=1; qpc=$start.marker.qpc; pid=$PID; creation_filetime=$filetime.ToString()}
        @{seq=2; qpc=$end.marker.qpc; pid=$PID; creation_filetime=$filetime.ToString()}
        @{seq=4; qpc=$start.marker.qpc; pid=$PID; creation_filetime=($filetime+1).ToString()}
    ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath $demo -Encoding utf8
    $import = Read-Page @{
        capture_id=$sealed.capture_id; adapter='frida.timing.v1'; input_id='owned'
        clock=@{domain=$whole.qpc_clock_domain; frequency_hz=$whole.qpc_frequency_hz; same_boot=$true}
    } 'camera.import_runtime'
    $timeline = Read-Page @{timeline_id=$import.timeline_id; marker_range=$range.marker_range} 'camera.query_timeline'
    $placed = @($timeline.events | Where-Object source -eq 'frida.timing.v1')
    $separate = Read-Page @{timeline_id=$import.timeline_id; view='unplaced'} 'camera.query_timeline'
    if ($timeline.window_coverage.runtime_placed_in_window -ne 1 -or
        $placed.Count -ne 1 -or $placed[0].instance -ne 'matched' -or $placed[0].sequence -ne '1' -or
        $separate.events.Count -ne 1 -or $separate.events[0].placement -ne 'wrong_instance' -or
        $import.receipt.coverage.sequence_gaps -ne 1 -or $import.loss_state -ne 'gaps_or_drops') {
        throw 'Expected one matched start, excluded end and separate mismatched process instance.'
    }
    if ($import.target_coverage.queue_dropped -ne 0 -or $timeline.target_coverage.queue_dropped -ne 0) {
        throw 'Lost the staging counter in the timing attachment or independent replay.'
    }
    Write-Host 'Verified owned ETW and synthetic timing with marker range, PID reuse and gap controls.'

    $params.capture.processes[0].creation_filetime = ($filetime + 1).ToString()
    $rejected = Invoke-Control 'camera.start_capture' $params
    $identity = @{observation_id = $rejected.observation_id}
    $failed = Wait-State 'failed'
    if ($failed.ready_qpc -or $failed.capture_id -or !$failed.failure) {
        throw 'An invalid process instance acquired readiness or sealed.'
    }
    Write-Host 'A stale creation FILETIME produced a failed status without readiness.'
    $worker.StandardInput.Close()
    if (!$worker.WaitForExit(5000) -or $worker.ExitCode -ne 0) {
        throw 'Observation worker exited unsuccessfully.'
    }
}
finally {
    if ($worker) {
        if (!$worker.HasExited) {
            $worker.StandardInput.Close()
            if (!$worker.WaitForExit(7000)) { $worker.Kill(); $worker.WaitForExit() }
        }
        if ($stderr.IsCompleted -and $stderr.Result) { Write-Host $stderr.Result }
        $worker.Dispose()
    }
    if ($server) { $server.Dispose() }
    if ($udpSender) { $udpSender.Dispose() }
    if ($udpReceiver) { $udpReceiver.Dispose() }
    $client.Dispose()
    $listener.Stop()
    if ((Resolve-Path -LiteralPath $root).Path -eq $root) {
        [IO.Directory]::Delete($root, $true)
    }
}
