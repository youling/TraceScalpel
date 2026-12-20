# Compare with the local .NET reader. Never emit event data in CI or create audit events for a test.
[CmdletBinding()]
param(
    [string] $BinaryDirectory = 'target/debug',
    [ValidateSet('security', 'defender')] [string] $Source = 'security'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$binary = Join-Path $BinaryDirectory 'tracescalpel.exe'
$module = "windows.eventlog.$Source"
if ($Source -eq 'security') {
    $channel = 'Security'
    $provider = 'Microsoft-Windows-Security-Auditing'
    $ids = @(4624, 4625, 4663, 4688, 4689, 4719, 5156, 5157)
} else {
    $channel = 'Microsoft-Windows-Windows Defender/Operational'
    $provider = 'Microsoft-Windows-Windows Defender'
    $ids = @(1000, 1001, 1002, 1116, 1117, 5007)
}

function Invoke-LogRpc([string] $Method, [hashtable] $Parameters) {
    $request = @{ jsonrpc = '2.0'; id = 1; method = $Method; params = $Parameters }
    $line = ($request | ConvertTo-Json -Compress -Depth 6) | & $binary
    if ($LASTEXITCODE -ne 0) { throw 'Agent process failed' }
    $reply = $line | ConvertFrom-Json
    if (!$reply.PSObject.Properties['result']) { throw "Agent rejected $Method" }
    return $reply.result
}

$probe = Invoke-LogRpc 'camera.probe_event_log' @{source = $module}
if ($probe.state -ne 'readable') { throw "Probe returned $($probe.state)" }

# Fix both edges before either reader starts. Avoid events written by the validation itself.
$end = [DateTimeOffset]::UtcNow.AddSeconds(-15)
$start = $end.AddDays(-1)
$range = @{start = $start.ToUnixTimeMilliseconds(); end = $end.ToUnixTimeMilliseconds()}
$params = @{source = $module; event_ids = $ids; limit = 4; window = @{unix_ms = $range}}
$result = Invoke-LogRpc 'camera.query_event_log' $params
$coverage = $result.coverage
if ($result.channel -ne $channel -or $result.provider -ne $provider -or
    $result.source -ne $module -or $result.token_elevated -ne $probe.token_elevated -or
    $coverage.state -notin @('ok','truncated') -or !$coverage.events.Count) {
    throw "Expected a live match for $Source, received $($coverage.state)"
}

$conditions = ($ids | ForEach-Object { "EventID=$_" }) -join ' or '
$lo = $start.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture)
$hi = $end.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture)
$xpath = "*[System[($conditions) and Provider[@Name='$provider'] and TimeCreated[@SystemTime >= '$lo'] and TimeCreated[@SystemTime < '$hi']]]"
$query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($channel, 'LogName', $xpath)
$query.ReverseDirection = $true
$reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
try {
    $reader.BatchSize = 1
    foreach ($row in $coverage.events) {
        $record = $reader.ReadEvent()
        if (!$record) { throw 'Reference stream ended early' }
        try {
            if ([string]$record.RecordId -cne $row.record_id -or $record.Id -ne $row.event_id -or
                [string]$record.TimeCreated.ToFileTimeUtc() -cne $row.filetime_100ns_utc -or
                $record.ProviderName -ne $provider -or $record.LogName -ne $channel) {
                throw 'Native metadata differs from the independent reader'
            }
        } finally { $record.Dispose() }
    }
    $extra = $reader.ReadEvent()
    if ($extra) { $extra.Dispose() }
    if (($null -ne $extra) -ne ($coverage.state -eq 'truncated') -or
        ($null -ne $extra -and $coverage.events.Count -ne $params.limit)) {
        throw 'Truncation differs from the independent reader'
    }
} finally { $reader.Dispose() }

# Recheck a settled absolute range. Each pass must match the independently checked prefix.
$again = Invoke-LogRpc 'camera.recheck_event_log' $params
$union = $again.coverage
if ($again.schema_version -cne 'trace_scalpel.event_log_recheck.v1' -or
    $again.window_unix_ms.start -ne $range.start -or $again.window_unix_ms.end -ne $range.end -or
    $union.passes.Count -ne 4 -or $union.state -ne $coverage.state -or
    $union.any_truncated -ne ($coverage.state -eq 'truncated') -or
    $union.all_queries_exhausted -ne $coverage.query_exhausted -or
    $union.unique -ne $coverage.events.Count -or $union.events.Count -ne $union.unique -or
    $union.additional_after_first -ne 0 -or $union.source_completeness -ne 'unknown') {
    throw 'Recheck did not reproduce the settled result'
}
foreach ($row in $coverage.events) {
    $found = @($union.events | Where-Object {
        $_.record_id -ceq $row.record_id -and $_.event_id -eq $row.event_id -and
        $_.filetime_100ns_utc -ceq $row.filetime_100ns_utc
    })
    if ($found.Count -ne 1 -or ($found[0].seen_in -join ',') -cne '0,1,2,3') {
        throw 'Recheck changed a settled header'
    }
}
$previousEnd = 0
foreach ($pass in $union.passes) {
    $offset = @(0,250,1000,3000)[$pass.index]
    if ($pass.scheduled_ms -ne $offset -or $pass.started_us -lt ($offset * 1000) -or
        $pass.started_us -lt $previousEnd -or $pass.finished_us -lt $pass.started_us -or
        $pass.state -ne $coverage.state -or $pass.unique -ne $union.unique -or
        ($pass.index -gt 0 -and $pass.repeated -ne $union.unique)) {
        throw 'Invalid recheck schedule or duplicate accounting'
    }
    $previousEnd = $pass.finished_us
}
Write-Host "Verified four settled $Source reads, unique=$($union.unique), state=$($union.state)."

# Replay the newest match within a single millisecond and exclude that tick with the end edge.
$first = $coverage.events[0]
$tick = [DateTimeOffset]::FromFileTime([long]$first.filetime_100ns_utc).ToUnixTimeMilliseconds()
$params.event_ids = @($first.event_id)
$params.limit = 1
$params.window.unix_ms = @{start = $tick; end = $tick + 1}
$inside = Invoke-LogRpc 'camera.query_event_log' $params
if ($inside.coverage.events.Count -ne 1 -or $inside.coverage.events[0].record_id -cne $first.record_id) {
    throw 'Single millisecond replay failed'
}
$params.window.unix_ms = @{start = $tick - 1; end = $tick}
$before = Invoke-LogRpc 'camera.query_event_log' $params
if ($before.coverage.state -notin @('ok','truncated','no_matches') -or
    ($before.coverage.events.Count -and $before.coverage.events[0].record_id -ceq $first.record_id)) {
    throw 'Exclusive upper edge failed'
}
Write-Host "Verified $Source live headers, limit and UTC edges. Elevated=$($probe.token_elevated), compared=$($coverage.events.Count)."
