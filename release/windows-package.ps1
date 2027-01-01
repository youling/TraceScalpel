param(
    [string]$ArtifactDirectory,
    [switch]$ServiceOnly,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$platform = 'x86_64-pc-windows-msvc'
$compilerOptions = "target.$platform.rustflags=['-C','target-feature=+crt-static']"
$cargoOptions = @('--locked')
if ($Offline) { $cargoOptions += '--offline' }

function File-Digest([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

Push-Location -LiteralPath $project
try {
    if (git status --porcelain) { throw 'Build the package from a clean checkout.' }
    $commit = git rev-parse HEAD
    $exeNames = @('tracescalpel.exe','tracescalpel-capture.exe')
    $product = 'TraceScalpel'
    if ($ServiceOnly) {
        $product = 'TraceScalpel-Service'
        $cargoOptions += @('--features','service')
        $exeNames = @('tracescalpel-service.exe')
    }
    $metadata = cargo metadata @cargoOptions --format-version 1 --filter-platform $platform | ConvertFrom-Json
    $workspace = $metadata.packages | Where-Object id -eq $metadata.resolve.root
    if (!$ArtifactDirectory) { $ArtifactDirectory = Join-Path $metadata.target_directory 'dist' }
    $destination = [IO.Directory]::CreateDirectory($ArtifactDirectory).FullName
    $name = "$product-$($workspace.version)-windows-x64-$($commit.Substring(0, 12))"
    $zip = Join-Path $destination "$name.zip"
    $hashFile = "$zip.sha256"
    $stage = Join-Path $destination "$name-stage"
    $extracted = Join-Path $destination "$name-extracted"
    foreach ($path in @($zip, $hashFile, $stage, $extracted)) {
        if (Test-Path -LiteralPath $path) { throw "Package path already exists: $path" }
    }

    $selection = @('--bins')
    if ($ServiceOnly) { $selection = @('--bin','tracescalpel-service') }
    cargo build @cargoOptions --config $compilerOptions --target $platform --release @selection | Out-Host
    $output = Join-Path $metadata.target_directory "$platform/release"
    [IO.Directory]::CreateDirectory($stage) | Out-Null
    $documents = [IO.Directory]::CreateDirectory((Join-Path $stage 'docs')).FullName
    foreach ($file in @('LICENSE', 'Cargo.lock', 'rust-toolchain.toml', 'README.md', 'README.zh-CN.md')) {
        Copy-Item -LiteralPath $file -Destination $stage
    }
    $manuals = @(
        'V08.md', 'V09.md', 'ACTIONS.md', 'SESSIONS.md', 'RECEIPT.md', 'SERVICE.md'
        'ACTION-HANDOFF.en.md', 'ACTION-HANDOFF.md', 'AGENT-API.en.md'
        'AGENT-API.md', 'ARCHITECTURE.en.md', 'ARCHITECTURE.md'
        'BURST-STORAGE.md', 'EVENT-LOG-RECONNAISSANCE.md', 'FILTERING.en.md'
        'FILTERING.md', 'GUIDE.md', 'GUIDE.zh-CN.md'
        'INDEX.md', 'LIGHTWEIGHT-TIMELINES.md', 'MODULE-ANCHOR.md'
        'OBSERVATION-RESEARCH.md', 'OFFLINE-SOURCE.en.md', 'OFFLINE-SOURCE.md'
        'PLUGIN-RECONNAISSANCE.md', 'RESEARCH.md', 'RUNTIME-EVENT-RESEARCH.md'
        'RUNTIME-EVENT.md', 'RUNTIME-TIMELINE.md', 'VALIDATION.md'
        'WINDOWS-DISTRIBUTION.en.md', 'WINDOWS-DISTRIBUTION.md', 'WINDOWS-EVENT-LOG.md'
        'WINDOWS-FRONTIER.md', 'WINDOWS-MVP.md'
    )
    foreach ($file in $manuals) {
        Copy-Item -LiteralPath (Join-Path 'docs' $file) -Destination $documents
    }
    foreach ($asset in @('schemas/runtime-event.v1.schema.json', 'examples/runtime_events.py')) {
        $destination = Join-Path $stage $asset
        [IO.Directory]::CreateDirectory((Split-Path -Parent $destination)) | Out-Null
        Copy-Item -LiteralPath $asset -Destination $destination
    }
    $validation = [IO.Directory]::CreateDirectory((Join-Path $stage 'validation')).FullName
    foreach ($file in @('validation/anchor_report.py', 'validation/owned_sources.py')) {
        Copy-Item -LiteralPath $file -Destination $validation
    }
    if ($ServiceOnly) {
        Copy-Item -LiteralPath 'release/service' -Destination $stage -Recurse
    } else {
        Copy-Item -LiteralPath 'release/tracescalpel-action.ps1' -Destination $stage
    }

    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    $dumpbin = & $vswhere -latest -products '*' -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' |
        Select-Object -First 1
    if (!$dumpbin) { throw 'The MSVC x64 dumpbin tool is required for the import receipt.' }
    $binaries = foreach ($nameOfExe in $exeNames) {
        $source = Join-Path $output $nameOfExe
        $imports = @(& $dumpbin /nologo /dependents $source | ForEach-Object {
            if ($_ -match '^\s{4}([^\s]+\.dll)\s*$') { $Matches[1] }
        })
        if ($imports.Count -eq 0 -or ($imports -match '^(vcruntime|msvcp|concrt|vcomp)')) {
            throw "Unexpected runtime imports for $nameOfExe."
        }
        Copy-Item -LiteralPath $source -Destination $stage
        [ordered]@{file = $nameOfExe; sha256 = File-Digest $source; imports = $imports}
    }

    $notices = [IO.Directory]::CreateDirectory((Join-Path $stage 'third-party')).FullName
    $sqliteRelease = $null
    $dependencies = foreach ($pkg in ($metadata.packages | Where-Object source | Sort-Object name, version)) {
        $pkgDir = Split-Path -Parent $pkg.manifest_path
        $pkgNotices = @(Get-ChildItem -LiteralPath $pkgDir -File |
            Where-Object Name -Match '^(LICENSE|COPYING|NOTICE|UNLICENSE)')
        if ($pkgNotices.Count -eq 0) { throw "Missing notices for $($pkg.name) $($pkg.version)." }
        $group = [IO.Directory]::CreateDirectory((Join-Path $notices "$($pkg.name)-$($pkg.version)")).FullName
        foreach ($file in $pkgNotices) {
            Copy-Item -LiteralPath $file.FullName -Destination $group
        }
        if ($pkg.name -eq 'libsqlite3-sys') {
            $sqliteHeader = Join-Path $pkgDir 'sqlite3/sqlite3.h'
            $line = Select-String -LiteralPath $sqliteHeader -Pattern '^#define SQLITE_VERSION\s+"([^"]+)"$' |
                Select-Object -First 1
            $sqliteRelease = $line.Matches[0].Groups[1].Value
        }
        [ordered]@{name = $pkg.name; version = $pkg.version; license = $pkg.license}
    }
    if (!$sqliteRelease) { throw 'The bundled SQLite version was not resolved.' }
    $rustNoticeDir = [IO.Directory]::CreateDirectory((Join-Path $notices 'rust-standard-library')).FullName
    $rustDocs = Join-Path (rustc --print sysroot) 'share/doc/rust'
    Copy-Item -LiteralPath (Join-Path $rustDocs 'COPYRIGHT-library.html') -Destination $rustNoticeDir
    Copy-Item -LiteralPath (Join-Path $rustDocs 'licenses') -Destination $rustNoticeDir -Recurse

    $receipt = [ordered]@{
        schema_version = 'tracescalpel.windows-package.v1'
        version = $workspace.version
        source_commit = $commit
        target = $platform
        rust = @(rustc --version --verbose)
        cargo_lock_sha256 = File-Digest (Join-Path $stage 'Cargo.lock')
        static_c_runtime_requested = $true
        binaries = @($binaries)
        cargo_dependencies = $dependencies
        sqlite = @{version = $sqliteRelease; upstream_notice = 'https://sqlite.org/copyright.html'}
    }
    $receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $stage 'package.json') -Encoding utf8
    $timestamp = [DateTimeOffset]::FromUnixTimeSeconds([long](git show -s --format=%ct $commit)).UtcDateTime
    $inventory = foreach ($file in (Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName)) {
        $file.LastWriteTimeUtc = $timestamp
        $relative = [IO.Path]::GetRelativePath($stage, $file.FullName).Replace('\', '/')
        "$(File-Digest $file.FullName)  $relative"
    }
    $inventoryPath = Join-Path $stage 'SHA256SUMS.txt'
    $inventory | Set-Content -LiteralPath $inventoryPath -Encoding ascii
    (Get-Item -LiteralPath $inventoryPath).LastWriteTimeUtc = $timestamp
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
    Expand-Archive -LiteralPath $zip -DestinationPath $extracted
    foreach ($entry in $inventory) {
        $expected, $relative = $entry -split '  ', 2
        if ((File-Digest (Join-Path $extracted $relative)) -cne $expected) {
            throw "Extracted digest differs for $relative."
        }
    }
    $zipDigest = File-Digest $zip
    "$zipDigest  $([IO.Path]::GetFileName($zip))" | Set-Content -LiteralPath $hashFile -Encoding ascii
    [ordered]@{zip = $zip; sha256 = $zipDigest; extracted = $extracted; source_commit = $commit} |
        ConvertTo-Json -Compress
}
finally {
    Pop-Location
}
