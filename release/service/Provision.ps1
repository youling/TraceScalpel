#requires -Version 7.3
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServiceExe,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$TrustedSha256,
    [Parameter(Mandatory)][Security.Principal.SecurityIdentifier]$ReaderSid,
    [Parameter(Mandatory)][ValidateRange(5, 2147483647)][int]$TargetPid,
    [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]{0,19}$')][string]$CreationFiletime,
    [switch]$Provision
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$Provision -or ![Environment]::Is64BitProcess) { throw 'Requires explicit -Provision in x64 PowerShell.' }

$name = 'TraceScalpelOneShot'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$programs = [Environment]::GetFolderPath('ProgramFiles')
$volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot([Environment]::SystemDirectory))
if ($programs -ne (Join-Path $volume.Name 'Program Files') -or $volume.DriveFormat -ne 'NTFS' -or
    $volume.DriveType -ne 'Fixed' -or ((Get-Item -LiteralPath $programs).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Requires the standard protected Program Files directory on the fixed NTFS system drive.'
}
$user = Get-LocalUser -SID $ReaderSid
if (!$user.Enabled -or $user.PrincipalSource -ne 'Local') { throw 'Choose one enabled local user SID.' }
$sid = $user.SID.Value
$target = Get-Process -Id $TargetPid
if ($target.StartTime.ToFileTimeUtc().ToString() -cne $CreationFiletime -or $target.HasExited) {
    throw 'Target process instance changed.'
}

function Set-PrivateDirectory([string]$Path, [string]$ReaderRule) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $access = [Security.AccessControl.AccessControlSections]::Access
    $security.SetSecurityDescriptorSddlForm(
        "D:P(D;OICI;FA;;;NU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)$ReaderRule",
        $access)
    $directory = [IO.DirectoryInfo]::new($Path)
    $expected = $security.GetSecurityDescriptorSddlForm($access)
    [IO.FileSystemAclExtensions]::SetAccessControl($directory, $security)
    $actual = [IO.FileSystemAclExtensions]::GetAccessControl($directory, $access)
    # The filesystem can add auto-inheritance status flags before the ACE list.
    if (!$actual.AreAccessRulesProtected -or
        ($actual.GetSecurityDescriptorSddlForm($access) -replace '^[^(]+','') -cne ($expected -replace '^[^(]+','')) {
        throw "Unexpected directory permissions at $Path"
    }
}

# Fresh admin-owned location. Never reuse a prior claim, binary, policy or evidence.
$id = [guid]::NewGuid().ToString('N')
$root = Join-Path $programs "TraceScalpel-$id"
$null = New-Item -ItemType Directory -Path $root
Set-PrivateDirectory $root "(A;;0x20;;;$sid)"
$result = Join-Path $root 'Result'
$null = New-Item -ItemType Directory -Path $result
Set-PrivateDirectory $result "(A;OICI;FR;;;$sid)(A;CI;0x20;;;$sid)"
$image = Join-Path $root 'tracescalpel-service.exe'
$source = (Get-Item -LiteralPath $ServiceExe).FullName
# Copy only bytes. Verify the protected destination against a separately trusted digest.
$inputStream = [IO.File]::OpenRead($source)
try {
    $outputStream = [IO.File]::Open($image, 'CreateNew', 'Write', 'None')
    try { $inputStream.CopyTo($outputStream) } finally { $outputStream.Dispose() }
} finally { $inputStream.Dispose() }
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $image).Hash -ne $TrustedSha256) {
    throw "Image digest mismatch. Unregistered files remain in $root"
}
@{pid = $TargetPid; creation_filetime = $CreationFiletime} |
    ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $root 'policy.json') -Encoding utf8NoBOM
@{
    provision_id = $id; reader_sid = $sid; image_sha256 = $TrustedSha256
    administrator_sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    provisioned_utc = [DateTime]::UtcNow.ToString('O')
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'provision.json') -Encoding utf8NoBOM

# Disabled until the required privileges and exact service DACL have been applied.
# New-Service fails on name collision. Never update somebody else's registration.
$registration = New-Service -Name $name -BinaryPathName ('"' + $image + '"') -StartupType Disabled
$registration.Dispose()
try {
    & $sc privs $name 'SeChangeNotifyPrivilege/SeSystemProfilePrivilege' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to restrict service privileges.' }
    $registrationInfo = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    if ($registrationInfo.ImagePath -ne ('"' + $image + '"') -or $registrationInfo.Start -ne 4 -or
        $registrationInfo.ObjectName -ne 'LocalSystem' -or
        (($registrationInfo.RequiredPrivileges | Sort-Object) -join ',') -ne 'SeChangeNotifyPrivilege,SeSystemProfilePrivilege') {
        throw 'Unexpected disabled service configuration.'
    }
    $dacl = "D:(D;;0xF01FF;;;NU)(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)(A;;0x14;;;$sid)"
    & $sc sdset $name $dacl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Failed to set service access.' }
    $actual = (& $sc sdshow $name | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Failed to read service access.' }
    $access = [Security.AccessControl.AccessControlSections]::Access
    if ([Security.AccessControl.RawSecurityDescriptor]::new($actual).GetSddlForm($access) -cne
        [Security.AccessControl.RawSecurityDescriptor]::new($dacl).GetSddlForm($access)) {
        throw 'Service DACL verification failed.'
    }
    if ($target.HasExited) { throw 'Target exited during provisioning.' }
    Set-Service -Name $name -StartupType Manual
} catch {
    Write-Warning "Provisioning failed. Inspect registration $name and $root before removal. ID $id"
    throw
}
[pscustomobject]@{Name = $name; ProvisionId = $id; ResultRoot = $result; AdminRoot = $root}
