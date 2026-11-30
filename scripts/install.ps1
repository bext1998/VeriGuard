<#
.SYNOPSIS
    VeriGuard installer for Windows (PowerShell).
.DESCRIPTION
    Builds the `veriguard.exe` release binary, installs it into the user's bin directory,
    and installs lifecycle hooks for Claude Code and/or OpenAI Codex CLI.
.PARAMETER Platform
    Target agent platform(s): all, claude, codex, or none. Defaults to 'all'.
.PARAMETER InstallDir
    Destination directory for veriguard.exe. Defaults to "$env:USERPROFILE\.local\bin".
.PARAMETER SkipBuild
    Skip `cargo build --release` and reuse the existing binary in target\release.
.PARAMETER InitProject
    Optional project directory in which to scaffold veriguard.toml and RESEARCH_CONTRACT.md.
#>
[CmdletBinding()]
param(
    [ValidateSet("all", "claude", "codex", "antigravity", "none")]
    [string]$Platform = "all",

    [string]$InstallDir = (Join-Path $env:USERPROFILE ".local\bin"),

    [switch]$SkipBuild,

    [string]$InitProject = ""
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

if (-not $SkipBuild) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo not found. Install Rust from https://rustup.rs first."
    }
    Write-Host "[veriguard] Building release binary..."
    Push-Location $RepoRoot
    try {
        & cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}

$BinSrc = Join-Path $RepoRoot "target\release\veriguard.exe"
if (-not (Test-Path $BinSrc)) {
    throw "Compiled binary not found at $BinSrc"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$BinDst = Join-Path $InstallDir "veriguard.exe"
Copy-Item -Force -Path $BinSrc -Destination $BinDst
Write-Host "[veriguard] Installed binary -> $BinDst"

# Ensure InstallDir is on the user PATH
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$PathEntries = @()
if ($UserPath) {
    $PathEntries = $UserPath -split ";" | Where-Object { $_ -ne "" }
}
if ($PathEntries -notcontains $InstallDir) {
    $NewPath = ($PathEntries + $InstallDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "[veriguard] Added $InstallDir to User PATH (restart your shell to pick it up)."
}

function Install-ClaudePlugin {
    $LegacyDir = Join-Path $env:USERPROFILE ".claude\plugins\veriguard"
    if (Test-Path $LegacyDir) {
        Remove-Item -Recurse -Force $LegacyDir
        Write-Host "[veriguard] Removed legacy unmanaged directory -> $LegacyDir"
    }

    if (-not (Get-Command claude -ErrorAction SilentlyContinue)) {
        Write-Warning "[veriguard] 'claude' CLI not found on PATH. Register manually later with:"
        Write-Warning "  claude plugin marketplace add `"$RepoRoot`""
        Write-Warning "  claude plugin install veriguard@veriguard"
        return
    }

    Write-Host "[veriguard] Registering local marketplace and installing Claude Code plugin..."
    $ErrorActionPreferencePrev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & claude plugin marketplace add $RepoRoot 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            & claude plugin marketplace update veriguard 2>&1 | Out-Null
        }
        & claude plugin install veriguard@veriguard
        if ($LASTEXITCODE -ne 0) {
            throw "claude plugin install veriguard@veriguard failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        $ErrorActionPreference = $ErrorActionPreferencePrev
    }
    Write-Host "[veriguard] Installed Claude Code plugin -> veriguard@veriguard"
}

function Install-CodexPlugin {
    $LegacyDir = Join-Path $env:USERPROFILE ".codex\plugins\veriguard"
    if (Test-Path $LegacyDir) {
        Remove-Item -Recurse -Force $LegacyDir
        Write-Host "[veriguard] Removed legacy unmanaged directory -> $LegacyDir"
    }

    if (-not (Get-Command codex -ErrorAction SilentlyContinue)) {
        Write-Warning "[veriguard] 'codex' CLI not found on PATH. Register manually later with:"
        Write-Warning "  codex plugin marketplace add `"$RepoRoot`""
        Write-Warning "  codex plugin add veriguard@veriguard"
        return
    }

    Write-Host "[veriguard] Registering local marketplace and installing Codex CLI plugin..."
    $ErrorActionPreferencePrev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & codex plugin marketplace add $RepoRoot 2>&1 | Out-Null
        & codex plugin add veriguard@veriguard
        if ($LASTEXITCODE -ne 0) {
            throw "codex plugin add veriguard@veriguard failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        $ErrorActionPreference = $ErrorActionPreferencePrev
    }
    Write-Host "[veriguard] Installed Codex CLI plugin -> veriguard@veriguard"
}

function Install-AntigravityPlugin {
    $AgyPluginDst = Join-Path $env:USERPROFILE ".gemini\config\plugins\veriguard"
    $AgyPluginSrc = Join-Path $RepoRoot "plugins\agy-veriguard"
    New-Item -ItemType Directory -Force -Path $AgyPluginDst | Out-Null
    Copy-Item -Recurse -Force -Path (Join-Path $AgyPluginSrc "*") -Destination $AgyPluginDst
    Write-Host "[veriguard] Installed Antigravity CLI plugin -> $AgyPluginDst"
}

switch ($Platform) {
    "all" {
        Install-ClaudePlugin
        Install-CodexPlugin
        Install-AntigravityPlugin
    }
    "claude" {
        Install-ClaudePlugin
    }
    "codex" {
        Install-CodexPlugin
    }
    "antigravity" {
        Install-AntigravityPlugin
    }
    "none" {
        Write-Host "[veriguard] Skipped agent hook installation (-Platform none)."
    }
}

if ($InitProject -ne "") {
    New-Item -ItemType Directory -Force -Path $InitProject | Out-Null
    $TomlDst = Join-Path $InitProject "veriguard.toml"
    if (-not (Test-Path $TomlDst)) {
        Copy-Item -Path (Join-Path $RepoRoot "configs\veriguard.example.toml") -Destination $TomlDst
        Write-Host "[veriguard] Created $TomlDst"
    }
    else {
        Write-Host "[veriguard] Skipped $TomlDst (already exists)"
    }

    $ContractDst = Join-Path $InitProject "RESEARCH_CONTRACT.md"
    if (-not (Test-Path $ContractDst)) {
        Copy-Item -Path (Join-Path $RepoRoot "configs\CONTRACT.example.md") -Destination $ContractDst
        Write-Host "[veriguard] Created $ContractDst"
    }
    else {
        Write-Host "[veriguard] Skipped $ContractDst (already exists)"
    }
}

Write-Host "[veriguard] Installation complete."
