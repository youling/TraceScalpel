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
