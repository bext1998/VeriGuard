<#
.SYNOPSIS
    Package release artifacts for VeriGuard (Windows).
.DESCRIPTION
    Produces:
      dist\veriguard-<version>-<target>.zip
      dist\veriguard-<version>-<target>.zip.sha256

    The zip contains veriguard.exe, veriguard-setup.exe (when provided),
    README.md, LICENSE, configs\ and install.ps1.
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

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Archive = Join-Path $Out "$Name.zip"
if (Test-Path $Archive) { Remove-Item -Force $Archive }
Compress-Archive -Path (Join-Path $Stage "*") -DestinationPath $Archive -CompressionLevel Optimal

$Hash = (Get-FileHash -Algorithm SHA256 -Path $Archive).Hash.ToLowerInvariant()
$Line = "$Hash  $Name.zip"
Set-Content -Path "$Archive.sha256" -Value $Line -Encoding ascii -NoNewline

Write-Host "[package] $Archive"
Write-Host $Line
