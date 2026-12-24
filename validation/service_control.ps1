#requires -Version 7.3
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServiceExe,
    [switch]$EphemeralCI
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$EphemeralCI -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Only for a disposable GitHub-hosted Windows runner with explicit opt-in.'
}

# Only this script's process instance is selected. The administrator provisions
# the job, while a disposable local standard user starts it and checks readback.
$created = (Get-Process -Id $PID).StartTime.ToFileTimeUtc().ToString()
$package = Split-Path -Parent (Get-Item -LiteralPath $ServiceExe).FullName
$scripts = Join-Path $package 'service'
foreach ($script in 'Provision.ps1','Remove.ps1') {
    $expected = Get-FileHash -LiteralPath (Join-Path $PSScriptRoot "../release/service/$script")
    if ((Get-FileHash -LiteralPath (Join-Path $scripts $script)).Hash -ne $expected.Hash) {
        throw 'Packaged script differs from this checkout.'
    }
}
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$receipt = Get-Content -LiteralPath (Join-Path $package 'package.json') -Raw | ConvertFrom-Json
if ($receipt.binaries -isnot [array]) { throw 'Binary inventory must be an array.' }
$images = @($receipt.binaries)
if ($images.Count -ne 1 -or $images[0].file -cne 'tracescalpel-service.exe') {
    throw 'Expected the separate service package.'
}
$sha = $images[0].sha256
function Test-StandardCaller([string]$Program, [string[]]$Arguments) {
    $child = Start-Process -FilePath $Program -ArgumentList $Arguments -Credential $caller -WorkingDirectory ([Environment]::SystemDirectory) -WindowStyle Hidden -PassThru
    if (!$child.WaitForExit(20000) -or $child.ExitCode -ne 0) {
        throw "Standard caller check failed for $Program with code $($child.ExitCode)"
    }
}

$account = 'ts' + [guid]::NewGuid().ToString('N').Substring(0,12)
$secret = [Security.SecureString]::new()
foreach ($c in ('aA1!' + [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))).ToCharArray()) {
    $secret.AppendChar($c)
}
$secret.MakeReadOnly()
$testUser = New-LocalUser -Name $account -Password $secret -AccountExpires (Get-Date).AddHours(1)
try {
    $reader = $testUser.SID
    $group = Get-LocalGroup -SID 'S-1-5-32-545'
    if ($reader.Value -notin @(Get-LocalGroupMember -Group $group | ForEach-Object { $_.SID.Value })) {
        Add-LocalGroupMember -Group $group -Member $testUser
    }
    $caller = [pscredential]::new("$env:COMPUTERNAME\$account", $secret)
    $job = & (Join-Path $scripts 'Provision.ps1') -Provision -ServiceExe $ServiceExe -TrustedSha256 $sha `
        -ReaderSid $reader -TargetPid $PID -CreationFiletime $created
    $receiver = $sender = $null
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='TraceScalpelOneShot'"
        if ($service.StartMode -ne 'Manual' -or $service.StartName -ne 'LocalSystem' -or $service.State -ne 'Stopped') {
            throw 'Expected a stopped demand-start LocalSystem service.'
        }
        $registration = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TraceScalpelOneShot'
        if ((($registration.RequiredPrivileges | Sort-Object) -join ',') -ne 'SeChangeNotifyPrivilege,SeSystemProfilePrivilege') {
            throw 'Unexpected service privilege list.'
        }
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new((& $sc sdshow $job.Name | Out-String).Trim())
        $rules = @($descriptor.DiscretionaryAcl | Where-Object { $_.SecurityIdentifier -eq $reader })
        if ($rules.Count -ne 1 -or $rules[0].AccessMask -ne 0x14 -or $rules[0].AceQualifier -ne 'AccessAllowed' -or
            $descriptor.DiscretionaryAcl[0].SecurityIdentifier.Value -ne 'S-1-5-2' -or
            $descriptor.DiscretionaryAcl[0].AceQualifier -ne 'AccessDenied') {
            throw 'Expected network denial followed by start/query-only delegation.'
        }
        foreach ($file in 'policy.json','tracescalpel-service.exe') {
            $acl = Get-Acl -LiteralPath (Join-Path $job.AdminRoot $file)
            if (@($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
                Where-Object { $_.IdentityReference -eq $reader }).Count) { throw 'Private file has reader grant.' }
        }

        $receiver = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        $sender = [Net.Sockets.UdpClient]::new()
        $endpoint = $receiver.Client.LocalEndPoint
        Test-StandardCaller $sc @('start', $job.Name)
        $watch = [Diagnostics.Stopwatch]::StartNew()
        do {
            $null = $sender.Send([byte[]]@(1, 2, 3), 3, $endpoint)
            Start-Sleep -Milliseconds 100
            if ($watch.Elapsed.TotalSeconds -gt 30) { throw 'SCM completion deadline exceeded.' }
        } while ((Get-Service -Name $job.Name).Status -ne 'Stopped')
        $audit = Join-Path $job.AdminRoot 'outcome.json'
        $outcome = Get-Content -Raw -LiteralPath $audit | ConvertFrom-Json
        if ($outcome.status -ne 'sealed') { throw "Service recording failed with audit code $($outcome.code)" }
        $sealed = $outcome.manifest
        if ($sealed.source -ne 'etw_target' -or $sealed.rows -lt 1 -or $sealed.rows -gt 256) {
            throw 'Unexpected seal source or row count.'
        }
        $evidence = Join-Path $job.ResultRoot 'Evidence'
        $source = Join-Path $evidence "$($sealed.capture_id)/source.jsonl"
        $acl = Get-Acl -LiteralPath $source
        $grants = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.IdentityReference -eq $reader })
        if ($grants.Count -ne 1 -or [int]$grants[0].FileSystemRights -ne 0x120089 -or
            $grants[0].AccessControlType -ne 'Allow') { throw 'Expected inherited file read only.' }
        if ((Get-FileHash -LiteralPath $source).Hash -ne $sealed.retained_metadata.sha256) {
            throw 'Sealed metadata digest mismatch.'
        }
        $events = @(Get-Content -LiteralPath $source | ForEach-Object { $_ | ConvertFrom-Json })
        if ($events.Count -ne $sealed.rows -or $events.kind -notcontains 'udp') { throw 'Missing owned UDP rows.' }
        foreach ($event in $events) {
            if ($event.process_id -ne $PID -or $event.details.process_creation_filetime -cne $created -or
                $event.kind -notin 'tcp','udp') { throw 'Out-of-scope row.' }
        }

        Test-StandardCaller $sc @('query', $job.Name)
        $checkPath = Join-Path $job.ResultRoot 'check-reader.ps1'
        $check = {
            param($ExpectedSid, $SourcePath, $ExpectedHash, $AuditPath)
            $ErrorActionPreference = 'Stop'
            $id = [Security.Principal.WindowsIdentity]::GetCurrent()
            if ($id.User.Value -ne $ExpectedSid -or [Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 81 }
            try {
                $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($SourcePath)))
            } catch { exit 84 }
            if ($digest -ne $ExpectedHash) { exit 82 }
            try { [IO.File]::ReadAllBytes($AuditPath) | Out-Null; exit 83 }
            catch [UnauthorizedAccessException] { exit 0 }
            catch { exit 85 }
        }
        $check.ToString() | Set-Content -LiteralPath $checkPath -Encoding utf8NoBOM
        Test-StandardCaller (Join-Path $PSHOME 'pwsh.exe') @(
            '-NoProfile','-NonInteractive','-File',('"' + $checkPath + '"'),$reader.Value,
            ('"' + $source + '"'),$sealed.retained_metadata.sha256,('"' + $audit + '"')
        )
        $prior = (Get-FileHash -LiteralPath $audit).Hash
        & $sc start $job.Name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'SCM restart request failed before claim check.' }
        $watch.Restart()
        do {
            Start-Sleep -Milliseconds 150
            $second = Get-CimInstance Win32_Service -Filter "Name='TraceScalpelOneShot'"
            if ($watch.Elapsed.TotalSeconds -gt 15) { throw 'Replay rejection deadline exceeded.' }
        } while ($second.State -ne 'Stopped')
        if ($second.ExitCode -ne 1066 -or $second.ServiceSpecificExitCode -ne 10 -or
            (Get-FileHash -LiteralPath $audit).Hash -ne $prior -or
            @(Get-ChildItem -LiteralPath $evidence -Directory).Count -ne 1) {
            throw 'Expected a spent claim and an unchanged seal.'
        }
        Write-Host "Service control passed for $($sealed.rows) owned rows. Standard account start, status, digest and private audit denial checked."
    } finally {
        if ($sender) { $sender.Dispose() }
        if ($receiver) { $receiver.Dispose() }
        & (Join-Path $scripts 'Remove.ps1') -Remove -ProvisionId $job.ProvisionId
    }
} finally {
    Remove-LocalUser -SID $testUser.SID
    $secret.Dispose()
}
