<#
.SYNOPSIS
    Package release artifacts for VeriGuard (Windows).
.DESCRIPTION
    Produces:
      dist\veriguard-<version>-<target>.zip
      dist\veriguard-<version>-<target>.zip.sha256

    The zip contains veriguard.exe, veriguard-setup.exe (when provided),
    README.md, LICENSE, configs\, install.ps1 and the plugin bundles
    (veriguard-dsh-<version>.tgz, veriguard-agent-plugins-<version>.tgz).
.EXAMPLE
    scripts\package-release.ps1 -Version 0.1.0 -Target x86_64-pc-windows-msvc `
        -Bin target\x86_64-pc-windows-msvc\release\veriguard.exe `
        -SetupBin target\x86_64-pc-windows-msvc\release\veriguard-setup.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Target,
    [Parameter(Mandatory = $true)][string]$Bin,
    [string]$SetupBin = "",
    [string]$Out = ""
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
if ([string]::IsNullOrWhiteSpace($Out)) { $Out = Join-Path $RepoRoot "dist" }
# npm is invoked from plugins\dsh-veriguard, so the staging path must be absolute.
if (-not [System.IO.Path]::IsPathRooted($Out)) { $Out = Join-Path $RepoRoot $Out }

if (-not (Test-Path $Bin)) { throw "binary not found: $Bin" }
if ($SetupBin -ne "" -and -not (Test-Path $SetupBin)) { throw "setup binary not found: $SetupBin" }

$Name = "veriguard-$Version-$Target"
$Stage = Join-Path $Out $Name
if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force -Path (Join-Path $Stage "configs") | Out-Null

Copy-Item $Bin (Join-Path $Stage "veriguard.exe")
if ($SetupBin -ne "") { Copy-Item $SetupBin (Join-Path $Stage "veriguard-setup.exe") }
Copy-Item (Join-Path $RepoRoot "README.md") (Join-Path $Stage "README.md")
Copy-Item (Join-Path $RepoRoot "LICENSE") (Join-Path $Stage "LICENSE")
Copy-Item (Join-Path $RepoRoot "configs\veriguard.example.toml") (Join-Path $Stage "configs\veriguard.example.toml")
Copy-Item (Join-Path $RepoRoot "configs\CONTRACT.example.md") (Join-Path $Stage "configs\CONTRACT.example.md")
Copy-Item (Join-Path $RepoRoot "scripts\install.ps1") (Join-Path $Stage "install.ps1")

# Plugin bundles carried by the archive (also published as standalone release
# assets) so install.ps1 can register every platform offline.
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "npm is required to pack the DeepSeek Harness plugin"
}
$pluginDir = Join-Path $RepoRoot "plugins\dsh-veriguard"
Push-Location $pluginDir
try {
    $packed = (& npm pack --pack-destination $Stage 2>$null | Select-Object -Last 1)
} finally {
    Pop-Location
}
$packedFile = Join-Path $Stage ([string]$packed)
if (-not (Test-Path $packedFile)) { throw "npm pack failed for plugins\dsh-veriguard" }
$DshAsset = Join-Path $Stage ("veriguard-dsh-" + $Version + ".tgz")
if ($packedFile -ne $DshAsset) { Move-Item -Force -Path $packedFile -Destination $DshAsset }

$BundleName = "veriguard-agent-plugins-" + $Version
$BundleParent = Join-Path $Out "agent-plugins-stage"
if (Test-Path $BundleParent) { Remove-Item -Recurse -Force $BundleParent }
New-Item -ItemType Directory -Force -Path (Join-Path $BundleParent ($BundleName + "\.claude-plugin")) | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $BundleParent ($BundleName + "\plugins")) | Out-Null
Copy-Item -Force -Path (Join-Path $RepoRoot ".claude-plugin\marketplace.json") `
    -Destination (Join-Path $BundleParent ($BundleName + "\.claude-plugin\marketplace.json"))
Copy-Item -Recurse -Force -Path (Join-Path $RepoRoot "plugins\veriguard") `
    -Destination (Join-Path $BundleParent ($BundleName + "\plugins\veriguard"))
Copy-Item -Recurse -Force -Path (Join-Path $RepoRoot "plugins\agy-veriguard") `
    -Destination (Join-Path $BundleParent ($BundleName + "\plugins\agy-veriguard"))
# Prefer the OS-provided bsdtar: a GNU tar picked up from a Git-Bash PATH fails on
# Windows-style paths.
$TarExe = if (Test-Path (Join-Path $env:SystemRoot "System32\tar.exe")) {
    Join-Path $env:SystemRoot "System32\tar.exe"
} else {
    "tar"
}
& $TarExe -czf (Join-Path $Stage ($BundleName + ".tgz")) -C $BundleParent $BundleName
if ($LASTEXITCODE -ne 0) { throw "tar failed while building $BundleName tgz" }
Remove-Item -Recurse -Force $BundleParent

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Archive = Join-Path $Out ($Name + ".zip")
if (Test-Path $Archive) { Remove-Item -Force $Archive }
Compress-Archive -Path (Join-Path $Stage "*") -DestinationPath $Archive -CompressionLevel Optimal

$Hash = (Get-FileHash -Algorithm SHA256 -Path $Archive).Hash.ToLowerInvariant()
$Line = "$Hash  " + $Name + ".zip"
# End with exactly one LF: the publish workflow concatenates these per-target
# files on Linux, so a missing newline glues two entries onto one line and a
# CRLF (Set-Content's default on Windows) leaves "\r" in the file name, which
# the SHA256SUMS validation rejects.
[System.IO.File]::WriteAllText(($Archive + ".sha256"), "$Line`n", [System.Text.Encoding]::ASCII)

Write-Host "[package] $Archive"
Write-Host $Line
