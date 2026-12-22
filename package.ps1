#requires -Version 5.1
<#
.SYNOPSIS
Builds the distributable TorControl artifacts in dist\.

.DESCRIPTION
1. Builds the release binary (unless -SkipBuild).
2. Assembles a clean portable folder: dist\TorControl-portable
   (tor-control.exe, mihomo.exe, tor\, psiphon\, licenses\, notices, README).
3. Zips it to dist\TorControl-portable.zip.
4. Compiles the per-machine installer installer\TorControl.iss with Inno Setup 6
   (unless -SkipInstaller) to dist\TorControl-Setup-<version>.exe.
5. Writes dist\SHA256SUMS.txt and removes setup files from older versions.

.PARAMETER SkipBuild
Reuse the existing target\release\tor-control.exe instead of running cargo build --release.

.PARAMETER SkipInstaller
Only build the portable folder and zip; do not compile the Setup executable.

.PARAMETER Iscc
Full path to ISCC.exe (Inno Setup 6.3+). When omitted, ISCC_EXE, PATH and the standard
per-machine / per-user Inno Setup 6 install folders are checked.
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipInstaller,
    [string]$Iscc
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
Set-Location -LiteralPath $root

function Invoke-Checked {
    param([string]$File, [string[]]$Arguments)
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$File failed with exit code $LASTEXITCODE"
    }
}

$cargoToml = Get-Content -LiteralPath (Join-Path $root 'Cargo.toml') -Raw
if ($cargoToml -notmatch '(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"') {
    throw 'Could not read the package version from Cargo.toml'
}
$version = $Matches[1]
Write-Host "TorControl version: $version"

if (-not $SkipBuild) {
    Write-Host 'Building release binary...'
    Invoke-Checked 'cargo' @('build', '--release')
}

$release = Join-Path $root 'target\release'
$required = @(
    'tor-control.exe',
    'mihomo.exe',
    'tor\tor.exe',
    'tor\geoip',
    'tor\geoip6',
    'psiphon\psiphon-windows-amd64.exe'
)
foreach ($item in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $release $item))) {
        throw "Missing build output: target\release\$item (run cargo build --release)"
    }
}

# ---------------------------------------------------------------------------------------------
# Portable folder
# ---------------------------------------------------------------------------------------------
$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$stageRoot = Join-Path $dist '.stage'
if (Test-Path -LiteralPath $stageRoot) {
    Remove-Item -LiteralPath $stageRoot -Recurse -Force
}
$stage = Join-Path $stageRoot 'TorControl-portable'
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item -LiteralPath (Join-Path $release 'tor-control.exe') -Destination $stage
Copy-Item -LiteralPath (Join-Path $release 'mihomo.exe') -Destination $stage
Copy-Item -LiteralPath (Join-Path $release 'tor') -Destination $stage -Recurse
Copy-Item -LiteralPath (Join-Path $release 'psiphon') -Destination $stage -Recurse

# Docs and third-party licenses always come straight from the repository so they never lag behind.
Copy-Item -LiteralPath (Join-Path $root 'README-PORTABLE.md') -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'THIRD_PARTY_NOTICES.md') -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $stage
$licenses = Join-Path $stage 'licenses'
$torLicenses = Join-Path $licenses 'tor'
$psiphonLicenses = Join-Path $licenses 'psiphon'
New-Item -ItemType Directory -Force -Path $licenses, $torLicenses, $psiphonLicenses | Out-Null
Copy-Item -Path (Join-Path $root 'vendor\mihomo\licenses\*') -Destination $licenses -Force
Copy-Item -Path (Join-Path $root 'vendor\tor\licenses\*') -Destination $torLicenses -Force
Copy-Item -Path (Join-Path $root 'vendor\psiphon\licenses\*') -Destination $psiphonLicenses -Force

$portable = Join-Path $dist 'TorControl-portable'
$portableForZip = $portable
try {
    if (Test-Path -LiteralPath $portable) {
        Remove-Item -LiteralPath $portable -Recurse -Force
    }
    Move-Item -LiteralPath $stage -Destination $portable
} catch {
    Write-Warning "Could not refresh dist\TorControl-portable (is the portable app still running?): $($_.Exception.Message)"
    Write-Warning 'Packing the zip from the staging folder instead; close the running app and re-run to refresh the folder.'
    $portableForZip = $stage
}

# ---------------------------------------------------------------------------------------------
# Portable zip
# ---------------------------------------------------------------------------------------------
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = Join-Path $dist 'TorControl-portable.zip'
$zipTmp = "$zip.tmp"
if (Test-Path -LiteralPath $zipTmp) {
    Remove-Item -LiteralPath $zipTmp -Force
}
Write-Host 'Creating dist\TorControl-portable.zip...'
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $portableForZip,
    $zipTmp,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false)
Move-Item -LiteralPath $zipTmp -Destination $zip -Force

# ---------------------------------------------------------------------------------------------
# Installer (Inno Setup)
# ---------------------------------------------------------------------------------------------
$setupPath = $null
if (-not $SkipInstaller) {
    $iscc = $Iscc
    if (-not $iscc) {
        $candidates = @()
        if ($env:ISCC_EXE) { $candidates += $env:ISCC_EXE }
        $onPath = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
        if ($onPath) { $candidates += $onPath.Source }
        if (${env:ProgramFiles(x86)}) { $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe') }
        if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe') }
        if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe') }
        $iscc = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    }
    if (-not $iscc) {
        throw 'ISCC.exe (Inno Setup 6.3 or newer) was not found. Install Inno Setup 6, set ISCC_EXE, or pass -Iscc <path>.'
    }
    $iss = Join-Path $root 'installer\TorControl.iss'
    Write-Host "Compiling installer with $iscc ..."
    Invoke-Checked $iscc @("/DMyAppVersion=$version", $iss)
    $setupPath = Join-Path $dist "TorControl-Setup-$version.exe"
    if (-not (Test-Path -LiteralPath $setupPath)) {
        throw "Installer output was not created: $setupPath"
    }
    Get-ChildItem -LiteralPath $dist -Filter 'TorControl-Setup-*.exe' |
        Where-Object { $_.FullName -ne $setupPath } |
        ForEach-Object {
            Write-Host "Removing stale setup: $($_.Name)"
            Remove-Item -LiteralPath $_.FullName -Force
        }
}

if (Test-Path -LiteralPath $stageRoot) {
    Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------------------------
# Checksums
# ---------------------------------------------------------------------------------------------
$sums = New-Object System.Collections.Generic.List[string]
function Add-Checksum {
    param([string]$Path, [string]$Name)
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $script:sums.Add("$hash  $Name")
    Write-Host ("{0}  {1}  ({2:N1} MB)" -f $hash, $Name, ((Get-Item -LiteralPath $Path).Length / 1MB))
}
Add-Checksum $zip 'TorControl-portable.zip'
if ($setupPath) {
    Add-Checksum $setupPath "TorControl-Setup-$version.exe"
}
$sumsPath = Join-Path $dist 'SHA256SUMS.txt'
Set-Content -LiteralPath $sumsPath -Value $sums -Encoding ASCII

Write-Host ''
Write-Host 'Done:'
Get-ChildItem -LiteralPath $dist -Force |
    Where-Object { -not $_.PSIsContainer -or $_.Name -eq 'TorControl-portable' } |
    Select-Object Name, Length |
    Format-Table -AutoSize |
    Out-String |
    Write-Host
