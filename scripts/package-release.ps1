[CmdletBinding()]
param(
    [string]$Version,
    [string]$OutputDirectory = "dist",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$workspace = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $workspace "Cargo.toml"

if (-not $Version) {
    $versionMatch = Select-String -Path $manifest -Pattern '^version\s*=\s*"([^"]+)"$' | Select-Object -First 1
    if (-not $versionMatch) {
        throw "Could not determine the package version from Cargo.toml"
    }
    $Version = $versionMatch.Matches[0].Groups[1].Value
}
if ($Version -notmatch '^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$') {
    throw "Invalid package version: $Version"
}

$resolvedOutput = [System.IO.Path]::GetFullPath((Join-Path $workspace $OutputDirectory))
$resolvedWorkspace = [System.IO.Path]::GetFullPath($workspace)
if (-not $resolvedOutput.StartsWith($resolvedWorkspace, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Output directory must remain inside the workspace"
}

if (-not $SkipBuild) {
    & cargo build --workspace --release --locked
    if ($LASTEXITCODE -ne 0) {
        throw "Release build failed"
    }
}

$binary = Join-Path $workspace "target\release\ce.exe"
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    throw "Release binary was not found at $binary"
}

$packageName = "ce-$Version-windows-x86_64"
$stage = Join-Path $resolvedOutput $packageName
$archive = Join-Path $resolvedOutput "$packageName.zip"
$checksum = "$archive.sha256"

New-Item -ItemType Directory -Force -Path $resolvedOutput | Out-Null
if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
if (Test-Path -LiteralPath $archive) {
    Remove-Item -LiteralPath $archive -Force
}
if (Test-Path -LiteralPath $checksum) {
    Remove-Item -LiteralPath $checksum -Force
}
New-Item -ItemType Directory -Path $stage | Out-Null

Copy-Item -LiteralPath $binary -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace "LICENSE") -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace "README.md") -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace "README_zh.md") -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace "MIGRATION.md") -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace "CHANGELOG.md") -Destination $stage

$screenshots = Join-Path $workspace "screenshot"
if (-not (Test-Path -LiteralPath $screenshots -PathType Container)) {
    throw "Screenshot directory was not found at $screenshots"
}
Copy-Item -LiteralPath $screenshots -Destination $stage -Recurse

$completion = Join-Path $stage "ce-completion.ps1"
& $binary completion powershell | Set-Content -LiteralPath $completion -Encoding UTF8
if ($LASTEXITCODE -ne 0) {
    throw "PowerShell completion generation failed"
}

Compress-Archive -LiteralPath $stage -DestinationPath $archive -CompressionLevel Optimal
$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath $checksum -Value "$hash  $packageName.zip" -Encoding ascii

Write-Output $archive
Write-Output $checksum
