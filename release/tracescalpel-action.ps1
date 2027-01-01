#Requires -Version 7.0
param(
    [ValidateSet('Preflight', 'Capture', 'Verify')][string]$Mode = 'Preflight',
    [string]$BinaryDirectory = $PSScriptRoot,
    [string]$EvidenceDirectory = (Join-Path (Get-Location).Path 'evidence'),
    [int[]]$TargetPid,
    [ValidatePattern('^[A-Za-z0-9_.:-]{1,96}$')][string]$ActionRef,
    [ValidateRange(5, 60)][int]$Seconds = 30,
    [ValidateSet('tcp', 'udp', 'file_open', 'module_load')][string[]]$EventKind = @('tcp', 'udp'),
    [string]$ModulesJson,
    [string[]]$FilePathPrefix,
    [string[]]$ModulePathPrefix,
    [ValidateSet('field', 'synthetic')][string]$SampleKind = 'field',
    [string]$ReceiptPath,
    [ValidateRange(1, 128)][int]$Limit = 16,
    [string]$CursorJson,
    [switch]$Agent
)

$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false)
$BinaryDirectory = (Get-Item -LiteralPath $BinaryDirectory).FullName
$readerPath = (Get-Item -LiteralPath (Join-Path $BinaryDirectory 'tracescalpel.exe')).FullName
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$modules = $null
if ($PSBoundParameters.ContainsKey('ModulesJson')) {
    if ($PSBoundParameters.ContainsKey('EventKind') -or $PSBoundParameters.ContainsKey('FilePathPrefix') -or
        $PSBoundParameters.ContainsKey('ModulePathPrefix')) {
        throw '-ModulesJson uses its own per-module options.'
    }
    $modules = ConvertFrom-Json -InputObject $ModulesJson -AsHashtable -NoEnumerate
    if ($modules -isnot [array] -or $modules.Count -eq 0) { throw '-ModulesJson requires a nonempty JSON array.' }
}

function Format-Json($Value) {
    ConvertTo-Json -InputObject $Value -Depth 24 -Compress
}

function Quote-Word([string]$Value) {
    "'" + $Value.Replace("'", "''") + "'"
}

function Start-Endpoint([string]$Executable, [string]$EvidenceRoot) {
    $info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.StandardInputEncoding = $utf8
    $info.StandardOutputEncoding = $utf8
    $info.Environment['TRACESCALPEL_EVIDENCE_DIR'] = $EvidenceRoot
    [Diagnostics.Process]::Start($info)
}

function Close-Endpoint($Process) {
    if ($Process) {
        $Process.StandardInput.Close()
        if (!$Process.WaitForExit(10000)) {
            $Process.Kill()
            $null = $Process.WaitForExit(1000)
        }
        $Process.Dispose()
    }
}

function Invoke-Rpc($Process, [string]$Method, $Parameters = @{}) {
    $message = Format-Json @{jsonrpc = '2.0'; id = $Method; method = $Method; params = $Parameters}
    $Process.StandardInput.WriteLine($message)
    $Process.StandardInput.Flush()
    $response = $Process.StandardOutput.ReadLineAsync()
    if (!$response.Wait(12000)) { throw "Timed out while calling $Method." }
    if (!$response.Result) { throw "The TraceScalpel process ended while calling $Method." }
    $reply = ConvertFrom-Json -InputObject $response.Result -AsHashtable
    if ($reply.id -cne $Method -or $reply.error -or !$reply.result) {
        throw "$Method failed. $(Format-Json $reply.error)"
    }
    $reply.result
}

function Read-Document([string]$Path, [string]$ExpectedSha256) {
    $file = Get-Item -LiteralPath $Path
    if ($file.Length -gt 262144) { throw "Metadata file exceeds 256 KiB." }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    if ($ExpectedSha256 -and [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $ExpectedSha256) {
        throw 'Metadata hash mismatch.'
    }
    ConvertFrom-Json -InputObject ($utf8.GetString($bytes)) -AsHashtable
}

function File-Hash([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function New-Identity($Capabilities) {
    [ordered]@{account = $account; token_elevated = $Capabilities.runtime.token_elevated}
}

function Wait-Observation($Worker, [string]$Id, [string]$Wanted) {
    $limit = [Diagnostics.Stopwatch]::StartNew()
    do {
        $status = Invoke-Rpc $Worker 'camera.capture_status' @{observation_id = $Id}
        if ($status.state -ceq $Wanted) { return $status }
        if ($Wanted -ceq 'recording' -and $status.state -ceq 'failed') { return $status }
        if ($status.state -in @('sealed', 'failed')) {
            throw "Observation ended before $Wanted. $(Format-Json $status)"
        }
        Start-Sleep -Milliseconds 75
    } while ($limit.Elapsed.TotalSeconds -lt 16)
    throw "Observation did not reach $Wanted. ID $Id."
}

function Read-Seal($Reader, [string]$Root, [string]$Id, [string]$Reference) {
    if ($Id -cnotmatch '^etw-[0-9]+-[0-9]+$') { throw 'Invalid ETW capture ID.' }
    $seal = Invoke-Rpc $Reader 'camera.verify_capture' @{capture_id = $Id}
    if ($seal.source -cne 'etw_target' -or $seal.etw_receipt.filename -cne 'etw-receipt.json') {
        throw 'The capture has no target ETW receipt.'
    }
    $directory = Join-Path $Root $Id
    $receiptFile = Join-Path $directory 'etw-receipt.json'
    $native = Read-Document $receiptFile $seal.etw_receipt.sha256
    $start = @($native.observation.markers | Where-Object { $_.marker_id -ceq 'action.start' })
    $end = @($native.observation.markers | Where-Object { $_.marker_id -ceq 'action.end' })
    $label = "action:$Reference"
    if ($start.Count -ne 1 -or $end.Count -gt 1 -or $start[0].label -cne $label -or
        ($end.Count -eq 1 -and ($end[0].label -cne $label -or [long]$start[0].qpc -ge [long]$end[0].qpc))) {
        throw 'The sealed markers do not identify the requested action.'
    }
    $markers = if ($end.Count -eq 1) { [ordered]@{start = 'action.start'; end = 'action.end'} }
    [ordered]@{
        capture_id = $Id
        observation_id = $native.observation.observation_id
        manifest_sha256 = File-Hash (Join-Path $directory 'manifest.json')
        etw_receipt_sha256 = $seal.etw_receipt.sha256
        source_sha256 = $seal.retained_metadata.sha256
        scope = $native.selectors
        window = [ordered]@{
            qpc_domain = $seal.qpc_clock_domain
            frequency_hz = $seal.frequency_hz
            capture_start_qpc = $seal.qpc_start
            capture_end_qpc = $seal.qpc_end
            ready_qpc = $native.observation.ready_qpc
            action_start_qpc = $start[0].qpc
            action_end_qpc = if ($end.Count -eq 1) { $end[0].qpc }
            marker_range = $markers
        }
        coverage = [ordered]@{
            complete = $seal.coverage_complete
            native_complete = $native.session.complete
            cleanup = $native.session.cleanup
            loss_scope = $native.loss_scope
            native_loss = $native.session.stop_stats
            partial_reasons = $native.partial_reasons
            unobserved_event_kinds = $native.unobserved_event_kinds
            counts = $native.counts
        }
    }
}

function Get-CaptureCommand {
    if (!$TargetPid -or !$ActionRef) { return $null }
    $words = @('&', (Quote-Word $PSCommandPath), '-Mode Capture',
        '-BinaryDirectory', (Quote-Word $BinaryDirectory),
        '-EvidenceDirectory', (Quote-Word $root), '-TargetPid', ($TargetPid -join ','),
        '-ActionRef', (Quote-Word $ActionRef), '-Seconds', $Seconds, '-SampleKind', $SampleKind)
    if ($modules) { $words += '-ModulesJson', (Quote-Word (Format-Json $modules)) }
    else { $words += '-EventKind', (($EventKind | ForEach-Object { Quote-Word $_ }) -join ',') }
    if ($FilePathPrefix) { $words += '-FilePathPrefix', (($FilePathPrefix | ForEach-Object { Quote-Word $_ }) -join ',') }
    if ($ModulePathPrefix) { $words += '-ModulePathPrefix', (($ModulePathPrefix | ForEach-Object { Quote-Word $_ }) -join ',') }
    if ($Agent) { $words += '-Agent' }
    $words -join ' '
}

if ($Mode -eq 'Verify') {
    if (!$ReceiptPath) { throw 'Verify requires -ReceiptPath.' }
    $receiptFile = (Get-Item -LiteralPath $ReceiptPath).FullName
    $folder = Split-Path -Parent $receiptFile
    $root = Split-Path -Parent $folder
    $receipt = Read-Document $receiptFile
    if ($receipt.schema_version -cne 'tracescalpel.action_handoff.v1' -or
        $receipt.action_ref -cnotmatch '^[A-Za-z0-9_.:-]{1,96}$' -or
        $receipt.sample_kind -cnotin @('field', 'synthetic') -or
        (Split-Path -Leaf $folder) -cne $receipt.capture.capture_id) {
        throw 'The action receipt must accompany its sealed capture directory.'
    }
} else {
    $root = [IO.Path]::GetFullPath($EvidenceDirectory, (Get-Location).ProviderPath)
}

$reader = $null
$worker = $null
try {
    $reader = Start-Endpoint $readerPath $root
    $readerCapability = Invoke-Rpc $reader 'camera.capabilities'
    $readerIdentity = New-Identity $readerCapability
    if ($Mode -eq 'Verify') {
        $bound = Read-Seal $reader $root $receipt.capture.capture_id $receipt.action_ref
        $expectedResult = if ($bound.window.marker_range) { 'sealed' } else { 'incomplete_action' }
        if ($receipt.result -cne $expectedResult -or (Format-Json $bound) -cne (Format-Json $receipt.capture)) {
            throw 'The action receipt disagrees with sealed evidence.'
        }
        $query = @{capture_id = $bound.capture_id; limit = $Limit}
        if ($bound.window.marker_range) { $query.marker_range = $bound.window.marker_range }
        if ($CursorJson) { $query.cursor = ConvertFrom-Json -InputObject $CursorJson -AsHashtable }
        $page = Invoke-Rpc $reader 'camera.query_events' $query
        Format-Json ([ordered]@{
            verified = $true; phase = 'replay'; capture_id = $bound.capture_id
            sample_kind = $receipt.sample_kind; reader = $readerIdentity
            scope = if ($bound.window.marker_range) { 'action_window' } else { 'whole_capture' }
            page = $page
        })
        return
    }

    $capturePath = Join-Path $BinaryDirectory 'tracescalpel-capture.exe'
    $captureState = if (!($readerCapability.methods -ccontains 'camera.start_capture') -or
        !(Test-Path -LiteralPath $capturePath -PathType Leaf)) { 'unavailable' }
    elseif ($readerIdentity.token_elevated -eq $true) { 'available' }
    else { 'needs_elevation' }
    if ($Mode -eq 'Preflight' -or $captureState -ne 'available') {
        Format-Json ([ordered]@{
            phase = 'preflight'
            reader = $readerIdentity
            operations = @{
                verify = $readerCapability.methods -ccontains 'camera.verify_capture'
                replay = $readerCapability.methods -ccontains 'camera.query_events'
                capture = $captureState
            }
            next_capture = @{
                shell = if ($captureState -eq 'needs_elevation') { 'administrator PowerShell 7' } else { 'PowerShell 7' }
                command = if ($captureState -ne 'unavailable') { Get-CaptureCommand }
            }
        })
        return
    }
    if (!$TargetPid -or !$ActionRef) { throw 'Capture requires -TargetPid and -ActionRef.' }
    $null = [IO.Directory]::CreateDirectory($root)
    $targets = @(foreach ($targetId in $TargetPid) {
        $process = Get-Process -Id $targetId
        @{pid = $process.Id; creation_filetime = $process.StartTime.ToFileTimeUtc().ToString([cultureinfo]::InvariantCulture)}
    })
    $selection = @{seconds = $Seconds; processes = $targets; max_rows = 8192}
    if ($modules) { $selection.modules = $modules }
    else { $selection.event_kinds = $EventKind }
    if ($FilePathPrefix) { $selection.file_path_prefixes = $FilePathPrefix }
    if ($ModulePathPrefix) { $selection.module_path_prefixes = $ModulePathPrefix }
    $worker = Start-Endpoint (Get-Item -LiteralPath $capturePath).FullName $root
    $collector = Invoke-Rpc $worker 'camera.capabilities'
    if ($collector.runtime.token_elevated -ne $true) { throw 'The capture process did not report an elevated token.' }
    $opened = Invoke-Rpc $worker 'camera.start_capture' @{backend = 'sqlite'; capture = $selection}
    $id = $opened.observation_id
    if (!$id) { throw "Capture did not start. $(Format-Json $opened)" }
    $ready = Wait-Observation $worker $id 'recording'
    if ($ready.state -ceq 'failed') {
        if ($Agent) {
            Format-Json $ready
            exit 1
        }
        throw "Capture failed before the action. $(Format-Json $ready)"
    }
    $identity = @{observation_id = $id}
    $label = "action:$ActionRef"
    $first = Invoke-Rpc $worker 'camera.mark' ($identity + @{marker_id = 'action.start'; label = $label})
    if ($Agent) {
        Format-Json @{state = 'action_ready'; observation_id = $id; start_qpc = $first.marker.qpc}
        $standardInput = [IO.StreamReader]::new([Console]::OpenStandardInput(), $utf8)
        $signal = $standardInput.ReadLineAsync()
        $finish = $signal.Wait($Seconds * 1000) -and $signal.Result -ceq 'finish'
    } else {
        $null = Read-Host "Action ready. Perform $ActionRef and press Enter to finish within the capture window"
        $finish = $true
    }
    $status = Invoke-Rpc $worker 'camera.capture_status' $identity
    if ($status.state -ceq 'recording' -and $finish) {
        try {
            $null = Invoke-Rpc $worker 'camera.mark' ($identity + @{marker_id = 'action.end'; label = $label})
        } catch {
            $status = Invoke-Rpc $worker 'camera.capture_status' $identity
            if ($status.state -cnotin @('draining', 'sealing', 'sealed')) { throw }
        }
    }
    if ($status.state -ceq 'recording') { $null = Invoke-Rpc $worker 'camera.stop_capture' $identity }
    $sealed = Wait-Observation $worker $id 'sealed'
    $capture = Read-Seal $reader $root $sealed.capture_id $ActionRef
    $outcome = if ($capture.window.marker_range) { 'sealed' } else { 'incomplete_action' }
    $dest = Join-Path (Join-Path $root $capture.capture_id) 'action-handoff.json'
    $manifestPath = Join-Path $BinaryDirectory 'package.json'
    $collectorHash = File-Hash $capturePath
    $sourceCommit = if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
        $manifest = Read-Document $manifestPath
        if (@($manifest.binaries | Where-Object { $_.file -ceq 'tracescalpel-capture.exe' -and
            $_.sha256 -ceq $collectorHash }).Count -eq 1) { $manifest.source_commit }
    }
    $handoff = [ordered]@{
        schema_version = 'tracescalpel.action_handoff.v1'; action_ref = $ActionRef
        result = $outcome; sample_kind = $SampleKind
        version = @{product_version = $collector.version; source_commit = $sourceCommit; collector_sha256 = $collectorHash}
        phases = @{preflight = $readerIdentity; capture = (New-Identity $collector); seal_verification = $readerIdentity}
        capture = $capture
        verify_command = "& $(Quote-Word $PSCommandPath) -Mode Verify -BinaryDirectory $(Quote-Word $BinaryDirectory) -ReceiptPath $(Quote-Word $dest)"
    }
    $pending = "$dest.$([guid]::NewGuid().ToString('N')).pending"
    try {
        [IO.File]::WriteAllText($pending, (Format-Json $handoff) + [Environment]::NewLine, $utf8)
        [IO.File]::Move($pending, $dest)
    } finally {
        [IO.File]::Delete($pending)
    }
    # Preserve the portable v1 handoff even if a separate action index cannot be published.
    $result = [ordered]@{state = $outcome; capture_id = $capture.capture_id; receipt_path = $dest; receipt_sha256 = (File-Hash $dest)}
    if ($capture.window.marker_range -and $readerCapability.methods -ccontains 'camera.action_receipt') {
        try {
            $action = Invoke-Rpc $reader 'camera.action_receipt' @{capture_id = $capture.capture_id; action_ref = $ActionRef}
            $result.action_id = $action.action_id
        } catch {
            $result.action_index = 'unavailable'
        }
    }
    Format-Json $result
} finally {
    Close-Endpoint $worker
    Close-Endpoint $reader
}
