param(
    [string]$BinaryDirectory = 'target/debug',
    [Parameter(Mandatory)]
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$captureExe = (Resolve-Path -LiteralPath (Join-Path $BinaryDirectory 'tracescalpel-capture.exe')).Path
$outputRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$evidence = Join-Path $outputRoot 'evidence'
$captureIndex = Join-Path $outputRoot 'captures.json'
$oracle = Join-Path $outputRoot 'truth.json'
foreach ($existing in @($evidence, $captureIndex, $oracle)) {
    if (Test-Path -LiteralPath $existing) { throw "Use a fresh output directory. Found $existing." }
}
[IO.Directory]::CreateDirectory($evidence) | Out-Null
$tempParent = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
$scratch = [IO.Directory]::CreateTempSubdirectory('tracescalpel-module-anchor-').FullName
$fixtureExe = Join-Path $scratch 'module-anchor-fixture.exe'
$probeDll = Join-Path $scratch 'module-anchor-probe.dll'
$sampleCount = 30

function Start-OwnedProcess([string]$Executable, [string[]]$Arguments = @()) {
    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    if ($Executable -ceq $captureExe) {
        $start.Environment['TRACESCALPEL_EVIDENCE_DIR'] = $evidence
    }
    $process = [Diagnostics.Process]::Start($start)
    [pscustomobject]@{ Process = $process; ErrorOutput = $process.StandardError.ReadToEndAsync() }
}

function Close-OwnedProcess($Worker) {
    if (!$Worker) { return }
    $process = $Worker.Process
    try {
        $process.StandardInput.Close()
        if (!$process.WaitForExit(8000)) {
            $process.Kill()
            if (!$process.WaitForExit(2000)) {
                Write-Warning "Could not close owned process $($process.Id)."
            }
        }
        if ($Worker.ErrorOutput.IsCompletedSuccessfully -and $Worker.ErrorOutput.Result) {
            Write-Warning $Worker.ErrorOutput.Result
        }
    }
    finally {
        $process.Dispose()
    }
}

function Send-Line($Worker, [string]$Line) {
    $Worker.Process.StandardInput.WriteLine($Line)
    $Worker.Process.StandardInput.Flush()
}

function Receive-Json($Worker, [string]$Operation, [int]$TimeoutMilliseconds = 4000) {
    $pending = $Worker.Process.StandardOutput.ReadLineAsync()
    if (!$pending.Wait($TimeoutMilliseconds)) { throw "Timed out waiting for $Operation." }
    if (!$pending.Result) { throw "The worker closed before replying to $Operation." }
    $pending.Result | ConvertFrom-Json
}

function Invoke-Control($Worker, [string]$Method, $Parameters) {
    $rpc = @{
        jsonrpc = '2.0'
        id = $Method
        method = $Method
        params = $Parameters
    } | ConvertTo-Json -Depth 8 -Compress
    Send-Line $Worker $rpc
    $reply = Receive-Json $Worker $Method
    if ($reply.id -cne $Method -or $reply.error -or !$reply.result) {
        throw "Failed $Method with $($reply | ConvertTo-Json -Depth 8 -Compress)."
    }
    $reply.result
}

function Wait-State($Worker, $Identity, [string]$Wanted) {
    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        $status = Invoke-Control $Worker 'camera.capture_status' $Identity
        if ($status.state -ceq $Wanted) { return $status }
        if ($status.state -in @('sealed', 'failed')) {
            throw "Capture ended before $Wanted with $($status | ConvertTo-Json -Depth 8 -Compress)."
        }
        Start-Sleep -Milliseconds 50
    } while ($wait.Elapsed.TotalSeconds -lt 12)
    throw "Timed out waiting for $Wanted. Last status was $($status | ConvertTo-Json -Depth 8 -Compress)."
}

function Wait-Fixture($Worker) {
    $ready = Receive-Json $Worker 'fixture readiness'
    if ($ready.kind -cne 'ready' -or $ready.process_id -ne $Worker.Process.Id -or !$ready.thread_id) {
        throw 'The fixture readiness reply did not identify the owned process and thread.'
    }
    $ready
}

function Get-ProcessSelector($Worker) {
    @{
        pid = $Worker.Process.Id
        creation_filetime = $Worker.Process.StartTime.ToFileTimeUtc().ToString()
    }
}

function Get-NtPrefixes([string]$Directory) {
    $nt = & $fixtureExe nt-prefix $Directory
    if ($LASTEXITCODE -ne 0 -or $nt -cnotmatch '^\\Device\\HarddiskVolume[0-9]+\\') {
        throw "Could not resolve the fixture directory to its NT volume path: $Directory."
    }
    @($nt, "\??\$Directory")
}

function Invoke-Case([string]$Condition) {
    $caseRoot = [IO.Directory]::CreateDirectory((Join-Path $scratch $Condition)).FullName
    & $fixtureExe prepare $caseRoot $probeDll
    if ($LASTEXITCODE -ne 0) { throw "Could not prepare the $Condition fixture." }
    $modulePrefixes = Get-NtPrefixes (Join-Path $caseRoot 'modules')
    $filePrefixes = Get-NtPrefixes (Join-Path $caseRoot 'files')
    $target = $null
    $background = $null
    $capture = $null
    try {
        $target = Start-OwnedProcess $fixtureExe @('target', $caseRoot)
        $targetReady = Wait-Fixture $target
        $selected = @(Get-ProcessSelector $target)
        $backgroundReady = $null
        if ($Condition -ceq 'parallel') {
            $background = Start-OwnedProcess $fixtureExe @('background', $caseRoot)
            $backgroundReady = Wait-Fixture $background
            $selected += Get-ProcessSelector $background
        }
        $capture = Start-OwnedProcess $captureExe
        $opened = Invoke-Control $capture 'camera.start_capture' @{
            backend = 'sqlite'
            capture = @{
                seconds = 30
                processes = $selected
                modules = @(
                    @{id = 'windows.etw.module_load'; options = @{path_prefixes = $modulePrefixes}}
                    @{id = 'windows.etw.file_open'; options = @{path_prefixes = $filePrefixes}}
                    @{id = 'windows.etw.udp'}
                )
                measure_visibility = $true
                max_rows = 4096
            }
        }
        if ($opened.state -cne 'starting' -or $opened.ready_qpc -or !$opened.observation_id) {
            throw "Capture did not start: $($opened | ConvertTo-Json -Depth 8 -Compress)."
        }
        $identity = @{ observation_id = $opened.observation_id }
        $ready = Wait-State $capture $identity 'recording'
        if (!$ready.ready_qpc -or [long]$ready.ready_qpc -lt [long]$ready.window.start_qpc -or
            $ready.window.frequency_hz -cne $targetReady.frequency_hz) {
            throw 'The fixture and native observation did not report a common QPC scale and ready record.'
        }
        if ($background) {
            Send-Line $background 'start'
            $active = Receive-Json $background 'background activity'
            if ($active.kind -cne 'active' -or [long]$active.qpc -lt [long]$ready.ready_qpc) {
                throw 'The background fixture did not confirm activity after capture readiness.'
            }
        }
        # Keep the endpoints outside the individual probe windows.
        Start-Sleep -Milliseconds 70
        $samples = @(
            foreach ($iteration in 1..$sampleCount) {
                Send-Line $target 'sample'
                $sample = Receive-Json $target "fixture sample $iteration"
                if ($sample.kind -cne 'sample' -or $sample.iteration -ne $iteration -or
                    $sample.process_id -ne $targetReady.process_id -or
                    $sample.thread_id -ne $targetReady.thread_id -or
                    $sample.module_name -cne ('anchor-{0:00}.dll' -f $iteration) -or
                    [long]$sample.action_before_qpc -lt [long]$ready.ready_qpc) {
                    throw "The owned fixture returned an invalid sample for iteration $iteration."
                }
                $sample
                Start-Sleep -Milliseconds 70
            }
        )
        $stopped = Invoke-Control $capture 'camera.stop_capture' $identity
        if (!$stopped.stop_qpc -or [long]$stopped.stop_qpc -ge [long]$ready.window.deadline_qpc -or
            [long]$stopped.stop_qpc -le [long]$samples[-1].after_udp_receive_return_qpc) {
            throw 'The capture did not stop after the fixture controls and before its deadline.'
        }
        $sealed = Wait-State $capture $identity 'sealed'
        if (!$sealed.capture_id -or $sealed.marker_count -ne 0) {
            throw 'The capture did not seal with an ID and zero action markers.'
        }
        $truth = [ordered]@{
            condition = $Condition
            capture_id = $sealed.capture_id
            target_pid = $targetReady.process_id
            clock = @{
                frequency_hz = $targetReady.frequency_hz
                minimum_positive_step_ticks = $targetReady.minimum_positive_step_ticks
                equal_consecutive_reads = $targetReady.equal_consecutive_reads
                consecutive_intervals = $targetReady.consecutive_intervals
            }
            samples = $samples
        }
        if ($backgroundReady) {
            $truth.background_pid = $backgroundReady.process_id
            $truth.background_thread_id = $backgroundReady.thread_id
            $truth.background_source_port = $backgroundReady.source_port
            $truth.background_destination_port = $backgroundReady.destination_port
        }
        $truth
    }
    finally {
        # Keep selected processes alive through capture shutdown, including on a failed run.
        Close-OwnedProcess $capture
        Close-OwnedProcess $background
        Close-OwnedProcess $target
    }
}

try {
    Push-Location -LiteralPath $PSScriptRoot
    try {
        rustc --edition=2024 -D warnings --crate-type cdylib -o $probeDll module_anchor_probe.rs
        if ($LASTEXITCODE -ne 0) { throw 'Fixture DLL compilation failed.' }
        rustc --edition=2024 -D warnings -o $fixtureExe module_anchor_fixture.rs
        if ($LASTEXITCODE -ne 0) { throw 'Fixture process compilation failed.' }
    }
    finally {
        Pop-Location
    }
    $results = @()
    $index = @()
    foreach ($condition in @('quiet', 'parallel')) {
        $result = Invoke-Case $condition
        $results += $result
        $index += @{ condition = $result.condition; capture_id = $result.capture_id }
        @{ cases = $results } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $oracle
        @{ cases = $index } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $captureIndex
        Write-Host "Sealed the $condition Windows fixture capture with $sampleCount repetitions."
    }
}
finally {
    if ((Resolve-Path -LiteralPath $scratch).Path -ceq $scratch -and
        [IO.Path]::GetDirectoryName($scratch) -ieq $tempParent) {
        [IO.Directory]::Delete($scratch, $true)
    }
}
