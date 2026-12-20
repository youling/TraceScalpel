# One owned executable launch per arm. Print only aggregate outcomes, never identifiers.
using namespace System.Diagnostics
using namespace System.Diagnostics.Eventing.Reader
[CmdletBinding()]
param(
    [string] $BinaryDirectory = 'target/debug',
    [ValidateSet('security','defender')] [string] $Source = 'security'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$binary = (Resolve-Path (Join-Path $BinaryDirectory 'tracescalpel.exe')).Path
$module = "windows.eventlog.$Source"
if ($Source -eq 'security') {
    $channel = 'Security'
    $provider = 'Microsoft-Windows-Security-Auditing'
    $eventNumber = 4688
} else {
    # Transport / negative control only. We do not trigger a Defender operation.
    $channel = 'Microsoft-Windows-Windows Defender/Operational'
    $provider = 'Microsoft-Windows-Windows Defender'
    $eventNumber = 1000
}

function Start-LocalAgent {
    $info = [ProcessStartInfo]::new($binary)
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    return [Process]::Start($info)
}

function Invoke-Request([string] $Method, [hashtable] $Parameters) {
    $line = @{jsonrpc='2.0'; id=1; method=$Method; params=$Parameters} | ConvertTo-Json -Compress -Depth 6
    $agent.StandardInput.WriteLine($line)
    $answer = $agent.StandardOutput.ReadLine()
    $reply = $answer | ConvertFrom-Json -Depth 12
    if (!$reply.PSObject.Properties['result']) { throw 'Unexpected agent reply' }
    return @{result=$reply.result; bytes=[Text.Encoding]::UTF8.GetByteCount($answer)}
}

function Measure-Arm([string] $Arm) {
    $agent.Refresh()
    $handles = $agent.HandleCount
    $cpu = $agent.TotalProcessorTime
    $start = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $q0 = [Stopwatch]::GetTimestamp()
    $child = Start-LocalAgent
    try {
        $child.StandardInput.Close()
        if (!$child.WaitForExit(10000) -or $child.ExitCode -ne 0) { throw 'Owned action failed' }
        $owned = $child.Id
    } finally { $child.Dispose() }
    $q1 = [Stopwatch]::GetTimestamp()
    $end = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() + 1
    [Threading.Thread]::Sleep(1)
    if ($end -le $start -or [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -lt $end) {
        throw 'UTC moved or the end of the test window has not elapsed'
    }
    $argsMap = @{source=$module; event_ids=@($eventNumber); limit=64; window=@{unix_ms=@{start=$start; end=$end}}}
    $reply = $null
    $bytes = 0
    if ($Arm -ne 'off') {
        $rpc = Invoke-Request "camera.${Arm}_event_log" $argsMap
        $reply = $rpc.result
        $bytes = $rpc.bytes
        if ($reply.window_unix_ms.start -ne $start -or $reply.window_unix_ms.end -ne $end) {
            throw 'Owned window moved'
        }
    }
    $q2 = [Stopwatch]::GetTimestamp()
    $agent.Refresh()
    $cost = ($agent.TotalProcessorTime - $cpu).TotalMilliseconds
    $actionUs = [math]::Round(($q1-$q0)*1e6/[Stopwatch]::Frequency)
    $waitUs = [math]::Round(($q2-$q1)*1e6/[Stopwatch]::Frequency)
    Write-Host "arm=$Arm expected=1 action_us=$actionUs post_us=$waitUs cpu_ms=$cost peak_bytes=$($agent.PeakWorkingSet64) handles_delta=$($agent.HandleCount-$handles) json_bytes=$bytes"
    return @{arm=$Arm; owned=$owned; start=$start; end=$end; reply=$reply; q0=$q0; q1=$q1}
}

function Read-Control($Trial, [long] $StartMs, [long] $EndMs) {
    $lo = [DateTimeOffset]::FromUnixTimeMilliseconds($StartMs).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture)
    $hi = [DateTimeOffset]::FromUnixTimeMilliseconds($EndMs).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture)
    $filter = "*[System[EventID=$eventNumber and Provider[@Name='$provider'] and TimeCreated[@SystemTime >= '$lo'] and TimeCreated[@SystemTime < '$hi']]]"
    $query = [EventLogQuery]::new($channel, 'LogName', $filter)
    $query.ReverseDirection = $true
    $selector = $null
    $matched = @()
    $keys = @()
    $reader = [EventLogReader]::new($query)
    try {
        $reader.BatchSize = 1
        if ($Source -eq 'security') {
            $selector = [EventLogPropertySelector]::new([string[]]@("Event/EventData/Data[@Name='NewProcessId']"))
        }
        while ($keys.Count -lt 65 -and ($record = $reader.ReadEvent())) {
            try {
                $key = "$($record.Id)/$($record.RecordId)/$($record.TimeCreated.ToFileTimeUtc())"
                $keys += $key
                if ($null -ne $selector) {
                    # Only the comparison stays local. Never render a message, XML or command line.
                    $value = $record.GetPropertyValues($selector)[0]
                    if ($null -ne $value -and [long]$value -eq $Trial.owned) { $matched += $key }
                }
            } finally { $record.Dispose() }
        }
    } finally {
        if ($null -ne $selector) { $selector.Dispose() }
        $reader.Dispose()
    }
    return @{matches=$matched; keys=$keys; truncated=($keys.Count -gt 64)}
}

function Compare-Control($Trial) {
    $control = Read-Control $Trial $Trial.start $Trial.end
    $later = Read-Control $Trial $Trial.end ($Trial.end + 1000)
    $status = if ($Source -ne 'security') { 'transport_only' }
        elseif ($control.truncated -or $later.truncated) { 'reference_truncated' }
        elseif ($control.matches.Count + $later.matches.Count -gt 1) { 'ambiguous' }
        elseif ($control.matches.Count -eq 1) { 'positive' }
        elseif ($later.matches.Count -eq 1) { 'outside_window' }
        else { 'unverified' }
    Write-Host "arm=$($Trial.arm) control=$status reference_rows=$($control.keys.Count)"
    if (!$Trial.reply) { return }
    $coverage = $Trial.reply.coverage
    if ($coverage.state -notin @('ok','truncated','no_matches')) {
        throw "Visibility trial interrupted, state=$($coverage.state)"
    }
    $rows = @($coverage.events)
    $other = 0
    $hits = @()
    foreach ($row in $rows) {
        $key = "$($row.event_id)/$($row.record_id)/$($row.filetime_100ns_utc)"
        if ($key -notin $control.keys) { $other++ }
        if ($status -eq 'positive' -and $key -in $control.matches) {
            if ($Trial.arm -eq 'recheck') { $hits = @($row.seen_in) } else { $hits = @(0) }
        }
    }
    $gap = if ($status -eq 'positive') { [int]($hits.Count -eq 0) } else { 'unknown' }
    Write-Host "arm=$($Trial.arm) state=$($coverage.state) unique=$($rows.Count) unmatched=$other owned_passes=[$($hits -join ',')] owned_gap=$gap elapsed_ms=$($Trial.reply.elapsed_ms)"
    if ($Trial.arm -eq 'recheck') {
        foreach ($pass in $coverage.passes) {
            Write-Host "pass=$($pass.index) start_us=$($pass.started_us) finish_us=$($pass.finished_us) new=$($pass.new) repeat=$($pass.repeated) state=$($pass.state)"
        }
    }
}

$agent = Start-LocalAgent
try {
    $probe = Invoke-Request 'camera.probe_event_log' @{source=$module}
    if ($probe.result.state -ne 'readable') {
        Write-Host "visibility=$($probe.result.state) control=unverified"
        return
    }
    $trials = foreach ($arm in @('off','query','recheck')) { Measure-Arm $arm }
    if ($trials[-1].reply.coverage.passes.Count -ne 4) { throw 'Incomplete schedule' }
    # All references run after the final 3 s sample, outside the measured calls.
    foreach ($trial in $trials) { Compare-Control $trial }
} finally {
    $agent.StandardInput.Close()
    $agent.Dispose()
}
