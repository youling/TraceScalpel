#requires -Version 7.3
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$ProvisionId,
    [switch]$Remove
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$Remove -or ![Environment]::Is64BitProcess) { throw 'Requires explicit -Remove in x64 PowerShell.' }
$name = 'TraceScalpelOneShot'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) "TraceScalpel-$ProvisionId"
$image = Join-Path $root 'tracescalpel-service.exe'
$service = Get-CimInstance Win32_Service -Filter "Name='$name'"
if (!$service -or $service.PathName -ne ('"' + $image + '"')) {
    throw 'The registered image does not match this provision. No changes made.'
}
Set-Service -Name $name -StartupType Disabled
if ((Get-Service -Name $name).Status -ne 'Stopped') {
    throw 'Disabled. Wait for the bounded recording to finish and run removal again.'
}
& (Join-Path ([Environment]::SystemDirectory) 'sc.exe') delete $name | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'SCM removal failed.' }
Write-Output "Registration marked for deletion. Protected files and existing result read permissions retained at $root"
