<#
.SYNOPSIS
    Builds a self-contained Windows installer (`veriguard-setup.exe`) with `veriguard.exe` embedded.
.DESCRIPTION
    1. Builds `target\release\veriguard.exe`
    2. Rebuilds `target\release\veriguard-setup.exe` with `VERIGUARD_EMBED_BIN` pointing to `veriguard.exe`
    The resulting `veriguard-setup.exe` can be double-clicked on any Windows machine without Rust installed.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

Push-Location $RepoRoot
try {
    Write-Host "[veriguard] Step 1/2: Building release veriguard.exe..."
    & cargo build --release --bin veriguard
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release --bin veriguard failed with exit code $LASTEXITCODE"
    }

    $EmbeddedBin = Join-Path $RepoRoot "target\release\veriguard.exe"
    if (-not (Test-Path $EmbeddedBin)) {
        throw "Expected binary not found at $EmbeddedBin"
    }

    Write-Host "[veriguard] Step 2/2: Embedding veriguard.exe into standalone veriguard-setup.exe..."
    $env:VERIGUARD_EMBED_BIN = $EmbeddedBin
    try {
        & cargo build --release --bin veriguard-setup
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release --bin veriguard-setup failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Remove-Item Env:VERIGUARD_EMBED_BIN -ErrorAction SilentlyContinue
    }

    $SetupExe = Join-Path $RepoRoot "target\release\veriguard-setup.exe"
    $Item = Get-Item $SetupExe
    Write-Host ("[veriguard] Ready: {0} ({1:N2} MB)" -f $Item.FullName, ($Item.Length / 1MB))
}
finally {
    Pop-Location
}
