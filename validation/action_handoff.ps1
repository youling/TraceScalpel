param(
    [Parameter(Mandatory)][string]$ActionScript,
    [Parameter(Mandatory)][string]$BinaryDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$ActionScript = (Resolve-Path -LiteralPath $ActionScript).Path
$BinaryDirectory = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$root = [IO.Directory]::CreateDirectory([IO.Path]::GetFullPath($OutputDirectory)).FullName
if (@(Get-ChildItem -LiteralPath $root -Force).Count -ne 0) { throw 'OutputDirectory must be empty.' }

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HandoffToken {
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool GetTokenInformation(IntPtr token, int cls, out int data, int length, out int returned);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    public static bool Elevated() {
        IntPtr token;
        if (!OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 8, out token)) throw new System.ComponentModel.Win32Exception();
        try { int value, length; if (!GetTokenInformation(token, 20, out value, 4, out length)) throw new System.ComponentModel.Win32Exception(); return value != 0; }
        finally { CloseHandle(token); }
    }
}
'@
$elevated = [HandoffToken]::Elevated()
$pwsh = (Get-Process -Id $PID).Path

function Start-Action([string[]]$Arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new($pwsh)
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($arg in @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $ActionScript) + $Arguments) {
        $info.ArgumentList.Add($arg)
    }
    $process = [Diagnostics.Process]::Start($info)
    return $process
}

function Read-Message($Process, [string]$Expected, [int]$TimeoutSeconds) {
    $pending = $Process.StandardOutput.ReadLineAsync()
    if (!$pending.Wait([TimeSpan]::FromSeconds($TimeoutSeconds))) { throw "Timed out waiting for $Expected." }
    if (!$pending.Result) { throw "Missing $Expected message." }
    $message = $pending.Result | ConvertFrom-Json
    if ($message.state -ne $Expected) { throw "Expected $Expected, received $($pending.Result)." }
    return $message
}

function Finish-Process($Process, $Stderr, [int]$TimeoutSeconds) {
    if (!$Process.WaitForExit($TimeoutSeconds * 1000)) { throw 'Action process timed out.' }
    $rest = $Process.StandardOutput.ReadToEnd()
    $errorText = $Stderr.GetAwaiter().GetResult()
    if ($Process.ExitCode -ne 0) { throw "Action process failed ($($Process.ExitCode)): $errorText $rest" }
    if ($rest.Trim()) { throw "Unexpected extra output: $rest" }
}

function Invoke-Verify([string]$Receipt, [bool]$MustSucceed) {
    $p = Start-Action @('-Mode', 'Verify', '-ReceiptPath', $Receipt, '-BinaryDirectory', $BinaryDirectory)
    try {
        $out = $p.StandardOutput.ReadToEndAsync()
        $err = $p.StandardError.ReadToEndAsync()
        $p.StandardInput.Close()
        if (!$p.WaitForExit(30000)) { throw 'Verify timed out.' }
        $body = $out.GetAwaiter().GetResult()
        $errorText = $err.GetAwaiter().GetResult()
        if ($MustSucceed) {
            if ($p.ExitCode -ne 0) { throw "Verify failed: $errorText $body" }
            return ($body | ConvertFrom-Json)
        }
        if ($p.ExitCode -eq 0) {
            $reply = $body | ConvertFrom-Json
            if ($reply.verified -ne $false) { throw 'Tampered receipt was accepted.' }
        }
    } finally {
        if (!$p.HasExited) { $p.Kill(); $p.WaitForExit() }
        $p.Dispose()
    }
}

$worker = $null
$receiver = $null
$sender = $null
$temporary = $null
try {
    $receiver = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $receiver.Client.ReceiveTimeout = 2000
    $sender = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
    $sourcePort = $sender.Client.LocalEndPoint.Port
    $destination = $receiver.Client.LocalEndPoint
    $worker = Start-Action @('-Mode', 'Capture', '-BinaryDirectory', $BinaryDirectory, '-EvidenceDirectory', $root,
        '-TargetPid', "$PID", '-ActionRef', 'owned-udp', '-Seconds', '12', '-ModulesJson',
        '[{"id":"windows.etw.udp"}]', '-SampleKind', 'synthetic', '-Agent')
    $stderr = $worker.StandardError.ReadToEndAsync()
    $ready = Read-Message $worker 'action_ready' 20
    if (!$ready.observation_id -or !$ready.start_qpc) { throw 'Missing action start identity or QPC.' }
    $payload = [byte[]]@(1, 2, 3, 4)
    foreach ($i in 1..8) {
        $null = $sender.Send($payload, $payload.Length, $destination)
        $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $received = $receiver.Receive([ref]$remote)
        if ($received.Length -ne $payload.Length) { throw 'Loopback payload did not arrive.' }
        Start-Sleep -Milliseconds 40
    }
    $worker.StandardInput.WriteLine('finish')
    $worker.StandardInput.Flush()
    $sealed = Read-Message $worker 'sealed' 30
    $worker.StandardInput.Close()
    Finish-Process $worker $stderr 10
    if (!$sealed.capture_id -or !$sealed.receipt_path -or !$sealed.receipt_sha256) { throw 'Incomplete seal message.' }
    if ($sealed.capture_id -notmatch '^[A-Za-z0-9_-]+$') { throw 'Unsafe capture identifier.' }
    $receiptPath = (Resolve-Path -LiteralPath $sealed.receipt_path).Path
    $separator = [IO.Path]::DirectorySeparatorChar
    if (!$receiptPath.StartsWith($root.TrimEnd($separator) + $separator, [StringComparison]::OrdinalIgnoreCase)) { throw 'Receipt is outside the synthetic root.' }
    if ((Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash -ine $sealed.receipt_sha256) { throw 'Receipt digest differs from seal message.' }
    $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
    if ($receipt.schema_version -ne 'tracescalpel.action_handoff.v1' -or $receipt.action_ref -ne 'owned-udp' -or
        $receipt.sample_kind -ne 'synthetic' -or $receipt.result -ne 'sealed' -or
        $receipt.capture.capture_id -cne $sealed.capture_id -or !$receipt.verify_command -or
        !$receipt.version.product_version -or !$receipt.version.source_commit -or !$receipt.version.collector_sha256 -or
        !$receipt.capture.scope -or !$receipt.capture.window -or !$receipt.capture.coverage) { throw 'Missing or inconsistent handoff binding.' }
    if ((Get-FileHash -LiteralPath (Join-Path $BinaryDirectory 'tracescalpel-capture.exe') -Algorithm SHA256).Hash -ine $receipt.version.collector_sha256 -or
        $receipt.capture.observation_id -cne $ready.observation_id -or
        [long]$receipt.capture.window.action_start_qpc -ne [long]$ready.start_qpc -or
        [long]$receipt.capture.window.action_end_qpc -le [long]$ready.start_qpc -or
        $receipt.capture.window.marker_range.start -cne 'action.start' -or
        $receipt.capture.window.marker_range.end -cne 'action.end') { throw 'Collector or marked window does not match the handoff.' }
    foreach ($phase in @($receipt.phases.preflight, $receipt.phases.capture, $receipt.phases.seal_verification)) {
        if ($null -eq $phase -or $phase.token_elevated -isnot [bool] -or $phase.token_elevated -ne $elevated) { throw 'Phase token elevation is absent or incorrect.' }
    }
    if ($sealed.action_id -cnotmatch '^action-[0-9a-f]{64}$') { throw 'Missing action ID.' }
    $captureDir = Join-Path $root $sealed.capture_id
    if ((Get-FileHash -LiteralPath (Join-Path $captureDir 'manifest.json') -Algorithm SHA256).Hash -ine $receipt.capture.manifest_sha256 -or
        (Get-FileHash -LiteralPath (Join-Path $captureDir 'etw-receipt.json') -Algorithm SHA256).Hash -ine $receipt.capture.etw_receipt_sha256) { throw 'Sealed file digest differs from handoff.' }
    $verified = Invoke-Verify $receiptPath $true
    if ($verified.verified -ne $true -or $verified.capture_id -cne $sealed.capture_id -or
        $verified.phase -ne 'replay' -or $verified.scope -ne 'action_window' -or $verified.sample_kind -ne 'synthetic' -or
        $verified.reader.token_elevated -isnot [bool] -or $verified.reader.token_elevated -ne $elevated) { throw 'Replay identity or reader token differs.' }
    $owned = @($verified.page.events | Where-Object {
        $_.kind -eq 'udp' -and $_.process_id -eq $PID -and
        [long]$_.qpc -ge [long]$receipt.capture.window.action_start_qpc -and
        [long]$_.qpc -lt [long]$receipt.capture.window.action_end_qpc -and
        $_.details.source_port -in @($sourcePort, $destination.Port) -and
        $_.details.destination_port -in @($sourcePort, $destination.Port) -and
        $_.details.source_port -ne $_.details.destination_port
    })
    if (!$owned.Count) { throw 'Replay did not return marked owned loopback UDP events.' }
    # First replay the unchanged copy so rejection cannot be attributed to its location.
    $temporary = Join-Path (Split-Path -Parent $receiptPath) "tampered-$([guid]::NewGuid()).json"
    Copy-Item -LiteralPath $receiptPath -Destination $temporary
    $copyVerified = Invoke-Verify $temporary $true
    if ($copyVerified.verified -ne $true -or $copyVerified.capture_id -cne $sealed.capture_id) { throw 'Unmodified receipt copy did not replay.' }
    $receipt.capture.window.action_start_qpc = ([long]$receipt.capture.window.action_start_qpc + 1).ToString()
    $receipt | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $temporary -Encoding utf8
    Invoke-Verify $temporary $false
    Write-Host "Verified $($owned.Count) owned UDP rows; capture $($sealed.capture_id); receipt $receiptPath; reader elevated: $elevated."
} finally {
    if ($worker) {
        if (!$worker.HasExited) { $worker.Kill(); $worker.WaitForExit() }
        $worker.Dispose()
    }
    if ($sender) { $sender.Dispose() }
    if ($receiver) { $receiver.Dispose() }
    if ($temporary -and (Test-Path -LiteralPath $temporary)) { Remove-Item -LiteralPath $temporary }
}
