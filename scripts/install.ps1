<#
.SYNOPSIS
    VeriGuard installer for Windows (PowerShell).
.DESCRIPTION
    Installs the `veriguard.exe` binary and the lifecycle-hook plugins for Claude Code,
    OpenAI Codex CLI, Antigravity CLI/IDE and DeepSeek Harness (`dsh` / dsh-TUI).

    Three ways to run it:
      1. One-liner from GitHub Releases (no repo, no Rust):
           irm https://github.com/bext1998/VeriGuard/releases/latest/download/install.ps1 | iex
         -> downloads the release binary + plugin bundles and verifies SHA256SUMS.txt.
      2. From a source checkout (builds with cargo):
           .\scripts\install.ps1 -Platform all
      3. From an extracted release archive (uses the binary sitting next to this script):
           .\install.ps1 -Platform all

    Every downloaded file is checked against SHA256SUMS.txt; a missing entry or a
    mismatch aborts the installation instead of continuing unverified.
.PARAMETER Platform
    Target agent platform(s): all, claude, codex, antigravity, dsh, or none. Defaults to 'all'.
    "all" installs the dsh bundle only when the `dsh` CLI is present. The binary
    itself is always installed; 'none' only skips the agent integrations.
.PARAMETER InstallDir
    Destination directory for veriguard.exe. Defaults to "$env:USERPROFILE\.local\bin".
.PARAMETER Version
    GitHub Release tag to download (e.g. v0.0.3). Defaults to the latest release.
.PARAMETER FromSource
    Force `cargo build --release` (requires a source checkout).
.PARAMETER SkipBuild
    In a source checkout, reuse the existing target\release binary instead of building.
.PARAMETER NoPathUpdate
    Do not add -InstallDir to the user PATH. Useful for CI, containers, or when
    you manage PATH yourself.
.PARAMETER DshProfile
    DSH profile name(s) to install the bundle into. Default: dsh-tui. The
    installer never creates a profile.
.PARAMETER DshHome
    DSH home directory. Defaults to $env:DSH_HOME, then "$env:USERPROFILE\.dsh".
.PARAMETER InitProject
    Optional project directory in which to scaffold veriguard.toml and RESEARCH_CONTRACT.md.
#>
[CmdletBinding()]
param(
    [ValidateSet("all", "claude", "codex", "antigravity", "dsh", "none")]
    [string]$Platform = "all",

    [string]$InstallDir = "",

    [string]$Version = "",

    [switch]$FromSource,

    [switch]$SkipBuild,
    [switch]$NoPathUpdate,

    [string[]]$DshProfile = @(),

    [string]$DshHome = "",

    [string]$InitProject = ""
)

$ErrorActionPreference = "Stop"

$RepoSlug = "bext1998/VeriGuard"
$GithubApi = "https://api.github.com/repos/$RepoSlug"
$GithubDl = "https://github.com/$RepoSlug/releases/download"
$BinName = "veriguard.exe"

$ScriptDir = ""
$scriptPath = $null
if ($MyInvocation.MyCommand -and $MyInvocation.MyCommand.Path) {
    $scriptPath = $MyInvocation.MyCommand.Path
}
# A piped run ("irm ... | iex") has no script file; auto-detection must never
# fire for it, so piped runs always end up in download mode.
if ($scriptPath -and -not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    $scriptPath = $null
}
if ($scriptPath) { $ScriptDir = Split-Path -Parent $scriptPath }
$ParentDir = ""
if ($ScriptDir) { $ParentDir = Split-Path -Parent $ScriptDir }

if (-not $InstallDir) {
    if ($env:VERIGUARD_INSTALL_DIR) {
        $InstallDir = $env:VERIGUARD_INSTALL_DIR
    } else {
        $InstallDir = Join-Path $env:USERPROFILE ".local\bin"
    }
}

function Write-Log($msg) { Write-Host "[veriguard] $msg" }
function Write-Warn2($msg) { Write-Warning "[veriguard] $msg" }

$WorkDir = ""
$AssetVer = ""           # release version without the leading v (asset names)
$MarketplaceSrc = ""
$DshTgz = ""
$AgentAsset = ""
$SumsFile = ""
$BinSrc = ""
$RepoRoot = ""

function Remove-WorkDir {
    if ($WorkDir -and (Test-Path $WorkDir)) {
        Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------- mode detection

if ($ParentDir -and
    (Test-Path (Join-Path $ParentDir "Cargo.toml")) -and
    (Test-Path (Join-Path $ParentDir "plugins\dsh-veriguard\package.json"))) {
    $RepoRoot = $ParentDir
}

$Mode = "auto"
if ($FromSource) {
    $Mode = "source"
} elseif ($RepoRoot) {
    $Mode = "source"
} elseif ($ScriptDir -and (Test-Path (Join-Path $ScriptDir $BinName))) {
    $Mode = "package"
} else {
    $Mode = "download"
}

if ($Mode -eq "source" -and -not $RepoRoot) {
    throw "-FromSource 需要在 VeriGuard 原始碼 checkout 內執行（找不到 Cargo.toml）"
}

Write-Log "安裝模式：$Mode（Platform=$Platform）"

# ------------------------------------------------------------------- utilities

function New-WorkDir {
    if (-not $script:WorkDir) {
        # $script: is required: a plain assignment would be function-local and leave
        # every caller with an empty work directory.
        $script:WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veriguard-install-" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $script:WorkDir | Out-Null
    }
}

function Get-Sha256($Path) {
    (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

function Normalize-Sums($SumsText) {
    # Repair two known manifest defects so names can be compared exactly:
    #   * per-target checksum files concatenated without a trailing newline, which
    #     glues two "<hash>  <name>" entries onto one line;
    #   * a leading "*" when coreutils runs in binary mode.
    return [regex]::Replace($SumsText, "(\S)([0-9a-fA-F]{64}\s\s)", "`$1`n`$2")
}

function Find-SumEntry($SumsText, $Name) {
    # Exact field comparison, so a shorter asset name can never match a longer one.
    # Conflicting duplicate entries are reported as "no entry" (the caller aborts).
    $hashes = @()
    foreach ($line in (Normalize-Sums $SumsText) -split "`r?`n") {
        $fields = $line.Trim() -split "\s+"
        if ($fields.Count -lt 2) { continue }
        $hash = $fields[0]
        if ($hash.Length -ne 64 -or $hash -notmatch "^[0-9a-fA-F]+$") { continue }
        $file = $fields[1]
        if ($file.StartsWith("*")) { $file = $file.Substring(1) }
        if ($file -eq $Name) { $hashes += $hash.ToLowerInvariant() }
    }
    $hashes = @($hashes | Sort-Object -Unique)
    if ($hashes.Count -gt 1) {
        throw "SHA256SUMS.txt contains conflicting entries for $Name; refusing to install."
    }
    if ($hashes.Count -eq 0) { return $null }
    return $hashes[0]
}

function Assert-Sha256($Path, $Name) {
    if (-not $SumsFile -or -not (Test-Path $SumsFile)) {
        throw "沒有 SHA256SUMS.txt；已中止安裝（不得在未驗證的情況下安裝）"
    }
    $text = Get-Content -Raw -Path $SumsFile
    $want = Find-SumEntry $text $Name
    if (-not $want) {
        throw "SHA256SUMS.txt 沒有 $Name 的條目；已中止安裝（不得略過驗證）"
    }
    $have = Get-Sha256 $Path
    if ($have -ne $want) {
        throw @"
SHA256 校驗失敗：$Name
  預期 $want
  實際 $have
已中止安裝
"@
    }
    Write-Log "SHA256 驗證通過：$Name"
}

function Invoke-Download($Url, $Destination) {
    $prev = $ProgressPreference
    $ProgressPreference = "SilentlyContinue"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destination
    } finally {
        $ProgressPreference = $prev
    }
}

function Resolve-ReleaseVersion {
    if ($Version) {
        if ($Version -notmatch '^v') { $script:Version = "v$Version" }
        $script:AssetVer = $Version.TrimStart("v")
        return
    }
    $tag = ""
    $prev = $ProgressPreference
    $ProgressPreference = "SilentlyContinue"
    try {
        $rel = Invoke-RestMethod -UseBasicParsing -Uri "$GithubApi/releases/latest" -Headers @{ "User-Agent" = "veriguard-installer" }
        if ($rel.tag_name) { $tag = [string]$rel.tag_name }
    } catch {
        Write-Log "無法透過 GitHub API 解析最新版本（改用 releases/latest 重新導向）"
    }
    if (-not $tag) {
        try {
            $resp = Invoke-WebRequest -UseBasicParsing -Method Head `
                -Uri "https://github.com/$RepoSlug/releases/latest" `
                -Headers @{ "User-Agent" = "veriguard-installer" }
            $finalUri = $resp.BaseResponse.RequestMessage.RequestUri.AbsolutePath
            if ($finalUri -match '/tag/([^/]+)$') { $tag = $Matches[1] }
        } catch { }
    }
    $ProgressPreference = $prev
    if (-not $tag) {
        throw "無法解析最新版本號；請用 -Version v<MAJOR.MINOR.PATCH> 指定"
    }
    $script:Version = $tag
    $script:AssetVer = $tag.TrimStart("v")
}

function Skip-OrDie($Msg) {
    # An optional component we could not obtain: an explicitly requested
    # -Platform must not skip silently, -Platform all may continue.
    if ($Platform -eq "all") { Write-Warn2 $Msg; return $false }
    throw $Msg
}

function Get-OptionalAsset($Name) {
    # Returns $true and sets $script:OptionalAssetPath when the asset was
    # downloaded and verified; returns $false when the release's SHA256SUMS.txt
    # does not list the asset (older releases predate the bundles). A listed
    # asset that fails to download or verify throws: it must never be skipped.
    $text = Get-Content -Raw -Path $SumsFile
    if (-not (Find-SumEntry $text $Name)) {
        Write-Warn2 "release $Version 的 SHA256SUMS.txt 未列出 $Name（舊版 release 沒有這個套件）"
        return $false
    }
    $script:OptionalAssetPath = Get-ReleaseAsset $Name
    return $true
}

function Get-ReleaseAsset($Name) {
    $dest = Join-Path $WorkDir $Name
    Write-Log "下載 $Name ($Version) ..."
    try {
        Invoke-Download "$GithubDl/$Version/$Name" $dest
    } catch {
        throw "下載失敗：$GithubDl/$Version/$Name（$($_.Exception.Message)）"
    }
    Assert-Sha256 $dest $Name
    return $dest
}

function Load-Checksums {
    New-WorkDir
    Write-Log "下載 SHA256SUMS.txt ($Version) ..."
    try {
        Invoke-Download "$GithubDl/$Version/SHA256SUMS.txt" (Join-Path $WorkDir "SHA256SUMS.txt")
    } catch {
        throw "無法下載 SHA256SUMS.txt（$($_.Exception.Message)）；已中止（不得在未驗證的情況下安裝）"
    }
    $script:SumsFile = Join-Path $WorkDir "SHA256SUMS.txt"
}

function Get-DetectedTarget {
    if (-not [Environment]::Is64BitOperatingSystem) { throw "VeriGuard 需要 64 位元 Windows" }
    return "x86_64-pc-windows-msvc"
}

function Needs-AgentPlugins {
    return ($Platform -in @("all", "claude", "codex", "antigravity"))
}

function Needs-Dsh {
    return ($Platform -in @("all", "dsh"))
}

function Expand-HomePath([string]$Path) {
    if ($Path -eq "~") { return $env:USERPROFILE }
    if ($Path.StartsWith("~\") -or $Path.StartsWith("~/")) {
        return Join-Path $env:USERPROFILE $Path.Substring(2)
    }
    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    if ($ScriptDir) { return (Join-Path $ScriptDir $Path) }
    return $Path
}

function Get-AgentBundleRoot {
    $base = if ($env:VERIGUARD_DATA_DIR) { $env:VERIGUARD_DATA_DIR }
    elseif ($env:XDG_DATA_HOME) { Join-Path $env:XDG_DATA_HOME "veriguard" }
    else { Join-Path $env:USERPROFILE ".local\share\veriguard" }
    return (Join-Path $base "agent-plugins")
}

function Unpack-AgentBundle($Tgz) {
    # Prefer the OS-provided bsdtar; a GNU tar from a Git-Bash PATH fails on
    # Windows-style paths.
    $systemTar = Join-Path $env:SystemRoot "System32\tar.exe"
    if (Test-Path $systemTar) {
        $tarPath = $systemTar
    } else {
        $tarCmd = Get-Command tar -ErrorAction SilentlyContinue
        if (-not $tarCmd) { throw "需要 tar（Windows 10 內建）才能解開 veriguard-agent-plugins-*.tgz" }
        $tarPath = $tarCmd.Source
    }
    $leaf = Split-Path -Leaf $Tgz
    $stamp = ($leaf -replace '\.tgz$', '') -replace '^veriguard-agent-plugins-', ''
    $target = Join-Path (Get-AgentBundleRoot) $stamp
    if (Test-Path $target) { Remove-Item -Recurse -Force $target }
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    & $tarPath -xzf $Tgz --strip-components=1 -C $target
    if ($LASTEXITCODE -ne 0) { throw "解開 $Tgz 失敗" }
    if (-not (Test-Path (Join-Path $target ".claude-plugin\marketplace.json"))) {
        throw "外掛套件內缺少 .claude-plugin/marketplace.json：$target"
    }
    Write-Log "代理外掛套件已解壓 -> $target"
    return $target
}

# ---------------------------------------------------------------- binary install

function Install-Binary {
    if (-not $BinSrc) { return }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $dst = Join-Path $InstallDir $BinName
    if ((Resolve-Path -Path $BinSrc).Path -ne [System.IO.Path]::GetFullPath($dst)) {
        Copy-Item -Force -Path $BinSrc -Destination $dst
    }
    Write-Log "已安裝執行檔 -> $dst"

    if ($NoPathUpdate) {
        Write-Log "-NoPathUpdate：沒有修改使用者 PATH；請自行把 $InstallDir 加入 PATH。"
        return
    }
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if ($UserPath) { $entries = @($UserPath -split ";" | Where-Object { $_ -ne "" }) }
    if ($entries -notcontains $InstallDir) {
        [Environment]::SetEnvironmentVariable("Path", (($entries + $InstallDir) -join ";"), "User")
        Write-Log "已將 $InstallDir 加入使用者 PATH（重新開啟終端後生效）。"
    }
}

# ------------------------------------------------------------ plugin installs

function Install-ClaudePlugin {
    $LegacyDir = Join-Path $env:USERPROFILE ".claude\plugins\veriguard"
    if (Test-Path $LegacyDir) {
        Remove-Item -Recurse -Force $LegacyDir
        Write-Log "已移除未管理的舊目錄 -> $LegacyDir"
    }
    if (-not (Get-Command claude -ErrorAction SilentlyContinue)) {
        $hint = if ($MarketplaceSrc) { $MarketplaceSrc } else { "<解壓 veriguard-agent-plugins-*.tgz 後的目錄>" }
        Write-Warn2 "找不到 'claude' CLI；稍後可手動註冊："
        Write-Warn2 "  claude plugin marketplace add `"$hint`""
        Write-Warn2 "  claude plugin install veriguard@veriguard"
        return
    }
    if (-not $MarketplaceSrc -or -not (Test-Path (Join-Path $MarketplaceSrc ".claude-plugin\marketplace.json"))) {
        if (-not (Skip-OrDie "沒有可註冊的 marketplace（$MarketplaceSrc）；略過 Claude Code 外掛")) { return }
    }
    Write-Log "註冊本地 marketplace 並安裝 Claude Code 外掛..."
    & claude plugin marketplace add $MarketplaceSrc 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        & claude plugin marketplace update veriguard 2>&1 | Out-Null
    }
    & claude plugin install veriguard@veriguard
    if ($LASTEXITCODE -ne 0) { throw "claude plugin install veriguard@veriguard 失敗（exit $LASTEXITCODE）" }
    Write-Log "已安裝 Claude Code 外掛 -> veriguard@veriguard"
}

function Install-CodexPlugin {
    $LegacyDir = Join-Path $env:USERPROFILE ".codex\plugins\veriguard"
    if (Test-Path $LegacyDir) {
        Remove-Item -Recurse -Force $LegacyDir
        Write-Log "已移除未管理的舊目錄 -> $LegacyDir"
    }
    if (-not (Get-Command codex -ErrorAction SilentlyContinue)) {
        $hint = if ($MarketplaceSrc) { $MarketplaceSrc } else { "<解壓 veriguard-agent-plugins-*.tgz 後的目錄>" }
        Write-Warn2 "找不到 'codex' CLI；稍後可手動註冊："
        Write-Warn2 "  codex plugin marketplace add `"$hint`""
        Write-Warn2 "  codex plugin add veriguard@veriguard"
        return
    }
    if (-not $MarketplaceSrc -or -not (Test-Path (Join-Path $MarketplaceSrc ".claude-plugin\marketplace.json"))) {
        if (-not (Skip-OrDie "沒有可註冊的 marketplace（$MarketplaceSrc）；略過 Codex CLI 外掛")) { return }
    }
    Write-Log "註冊本地 marketplace 並安裝 Codex CLI 外掛..."
    & codex plugin marketplace add $MarketplaceSrc 2>&1 | Out-Null
    & codex plugin add veriguard@veriguard
    if ($LASTEXITCODE -ne 0) { throw "codex plugin add veriguard@veriguard 失敗（exit $LASTEXITCODE）" }
    Write-Log "已安裝 Codex CLI 外掛 -> veriguard@veriguard"
}

function Install-AntigravityPlugin {
    $Dst = Join-Path $env:USERPROFILE ".gemini\config\plugins\veriguard"
    $Src = ""
    if ($RepoRoot -and (Test-Path (Join-Path $RepoRoot "plugins\agy-veriguard"))) {
        $Src = Join-Path $RepoRoot "plugins\agy-veriguard"
    } elseif ($MarketplaceSrc -and (Test-Path (Join-Path $MarketplaceSrc "plugins\agy-veriguard"))) {
        $Src = Join-Path $MarketplaceSrc "plugins\agy-veriguard"
    }
    if (-not $Src) {
        if (-not (Skip-OrDie "找不到 Antigravity 外掛檔案（來源：$MarketplaceSrc）；略過 Antigravity 外掛")) { return }
    }
    New-Item -ItemType Directory -Force -Path $Dst | Out-Null
    Copy-Item -Force -Path (Join-Path $Src "*.json") -Destination $Dst
    Write-Log "已安裝 Antigravity CLI 外掛 -> $Dst"
}

function Get-DshHomeDir {
    if ($DshHome) { return (Expand-HomePath $DshHome) }
    if ($env:DSH_HOME) { return (Expand-HomePath $env:DSH_HOME) }
    return (Join-Path $env:USERPROFILE ".dsh")
}

function Get-DshProfilesInHome($HomeDir) {
    $dir = Join-Path $HomeDir "profiles"
    if (-not (Test-Path $dir)) { return @() }
    return @(Get-ChildItem -Path $dir -Directory | ForEach-Object { $_.Name })
}

function Install-DshProfile($HomeDir, $ProfileName, $Tgz) {
    $ProfileDir = Join-Path $HomeDir "profiles\$ProfileName"
    if (-not (Test-Path $ProfileDir)) {
        $available = @(Get-DshProfilesInHome $HomeDir)
        $list = if ($available.Count) { $available -join ", " } else { "(無 profiles 目錄)" }
        throw @"
DSH profile 不存在：$ProfileDir
  可用 profiles：$list
  安裝器刻意不會自動建立 profile（避免產生沒有 app bundle 的空 profile）。
  請先建立 profile（例如：dsh plugin --profile $ProfileName add <app-package>），或改用 -DshProfile 指定既有 profile。
"@
    }
    if (-not (Test-Path $Tgz)) { throw "找不到 DSH 外掛套件：$Tgz" }

    $VendorDir = Join-Path $ProfileDir "vendor"
    New-Item -ItemType Directory -Force -Path $VendorDir | Out-Null
    $TgzDst = Join-Path $VendorDir (Split-Path -Leaf $Tgz)
    Copy-Item -Force -Path $Tgz -Destination $TgzDst

    $PatchFile = Join-Path $ProfileDir "cordis.patch.yml"
    $PatchBefore = $null
    if (Test-Path $PatchFile) { $PatchBefore = Get-Sha256 $PatchFile }

    $TgzFull = (Resolve-Path -Path $TgzDst).Path -replace '\\', '/'
    $Spec = "file:$TgzFull"
    Write-Log "安裝 DSH 外掛到 profile '$ProfileName'：dsh plugin --profile $ProfileName add $Spec"
    # Pin the CLI to the same home we inspected, so -DshHome cannot end up
    # modifying a profile under the user's default home.
    $prevHome = $env:DSH_HOME
    $env:DSH_HOME = $HomeDir
    try {
        & dsh plugin --profile $ProfileName add $Spec
        if ($LASTEXITCODE -ne 0) { throw "dsh plugin --profile $ProfileName add 失敗（exit $LASTEXITCODE）；已中止（不得靜默略過）" }
    } finally {
        if ($null -ne $prevHome) { $env:DSH_HOME = $prevHome }
        else { Remove-Item Env:DSH_HOME -ErrorAction SilentlyContinue }
    }

    $PkgJson = Join-Path $ProfileDir "package.json"
    if (-not (Test-Path $PkgJson)) { throw "安裝後讀不到 $PkgJson，無法確認外掛是否生效" }
    $pkg = Get-Content -Raw -Path $PkgJson | ConvertFrom-Json
    if (-not $pkg.dependencies.'@local/veriguard-dsh') {
        throw "profile '$ProfileName' 的 package.json 沒有 @local/veriguard-dsh 相依，安裝未生效"
    }
    $bundles = @()
    if ($pkg.dsh -and $pkg.dsh.profile -and $pkg.dsh.profile.bundles) {
        $bundles = @($pkg.dsh.profile.bundles)
    }
    if ($bundles -notcontains "@local/veriguard-dsh") {
        throw @"
profile '$ProfileName' 的 dsh.profile.bundles 沒有 @local/veriguard-dsh；
  dsh 會自行把 bundles 條目寫入 package.json 的 dsh.profile.bundles，請確認 $PkgJson 後重試。
"@
    }

    $PatchAfter = $null
    if (Test-Path $PatchFile) { $PatchAfter = Get-Sha256 $PatchFile }
    if ($PatchBefore -ne $PatchAfter) {
        throw "profile '$ProfileName' 的 cordis.patch.yml 在安裝過程中被改動（安裝器不會寫這個檔案）；請檢查：$PatchFile"
    }

    $stale = @(Get-ChildItem -Path $VendorDir -File |
        Where-Object { $_.Name -match '^(local-)?veriguard-dsh-.*\.tgz$' -and $_.FullName -ne (Resolve-Path -Path $TgzDst).Path })
    if ($stale.Count -gt 0) {
        Write-Warn2 "profile '$ProfileName' 的 vendor/ 有舊外掛套件殘留（不影響載入，可自行移除）："
        foreach ($f in $stale) { Write-Warn2 "  $($f.FullName)" }
    }
    Write-Log "profile '$ProfileName' 已完成安裝（相依與 dsh.profile.bundles 條目皆已確認）"
}

function Pack-DshTgz {
    if (-not $RepoRoot) { throw "此安裝來源沒有 DSH 外掛套件（veriguard-dsh-*.tgz）" }
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        throw "從原始碼安裝 DSH 外掛需要 npm（用來打包 tgz）"
    }
    New-WorkDir
    Write-Log "以 npm pack 打包 plugins\dsh-veriguard ..."
    $pluginDir = Join-Path $RepoRoot "plugins\dsh-veriguard"
    Push-Location $pluginDir
    try {
        $packed = (& npm pack --pack-destination $WorkDir 2>$null | Select-Object -Last 1)
    } finally {
        Pop-Location
    }
    $packedFile = Join-Path $WorkDir ([string]$packed)
    if (-not (Test-Path $packedFile)) { throw "npm pack 打包失敗" }
    $leaf = Split-Path -Leaf $packedFile
    $script:DshTgz = Join-Path $WorkDir ("veriguard-dsh-" + ($leaf -replace '^local-veriguard-dsh-', ''))
    Move-Item -Force -Path $packedFile -Destination $script:DshTgz
}

function Test-DshProfileName([string]$Name) {
    # Same contract as the setup wizard: a single path component of
    # [A-Za-z0-9._-], never "." or "..". Checked BEFORE any profile path is
    # built or any file is copied into it.
    if (-not $Name) { return $false }
    if ($Name.Length -gt 128) { return $false }
    if ($Name -eq "." -or $Name -eq "..") { return $false }
    # \A...\z: the string must consist of allowlisted characters only — $ alone
    # would also accept a trailing line break.
    return ($Name -match '\A[A-Za-z0-9._-]+\z')
}

function Install-DshPlugin {
    if (-not (Get-Command dsh -ErrorAction SilentlyContinue)) {
        Write-Warn2 "找不到 'dsh' CLI；DSH 外掛未安裝。稍後可手動執行："
        Write-Warn2 "  dsh plugin --profile <profile> add file:<veriguard-dsh-*.tgz>"
        return
    }
    if (-not $DshTgz) {
        if ($RepoRoot) {
            Pack-DshTgz
        } elseif (-not (Skip-OrDie "這個安裝來源沒有 DSH 外掛套件（veriguard-dsh-*.tgz）；略過 DSH 外掛")) {
            return
        }
    }

    $HomeDir = Get-DshHomeDir
    if (-not (Test-Path (Join-Path $HomeDir "profiles"))) {
        throw "找不到 DSH profiles 目錄：$(Join-Path $HomeDir 'profiles')（可用 -DshHome 指定）"
    }
    Write-Log "DSH home：$HomeDir"
    $targets = @($DshProfile)
    if ($targets.Count -eq 0) {
        $targets = @("dsh-tui")
        Write-Log "未指定 -DshProfile：使用預設 profile 'dsh-tui'"
    }
    # Boundary check: reject traversal, separators and cmd metacharacters before
    # any vendor dir is created or any tgz is copied.
    $invalid = @($targets | Where-Object { -not (Test-DshProfileName $_) })
    if ($invalid.Count -gt 0) {
        throw "不合法的 DSH profile 名稱（僅允許 A-Z a-z 0-9 . _ -，不得為 . 或 ..）：$($invalid -join '、')"
    }
    foreach ($profile in $targets) {
        Install-DshProfile $HomeDir $profile $DshTgz
    }
}

# ------------------------------------------------------------------ scaffold

function Install-Scaffold {
    if (-not $InitProject) { return }
    $srcDir = ""
    if ($RepoRoot) { $srcDir = Join-Path $RepoRoot "configs" }
    elseif ($ScriptDir -and (Test-Path (Join-Path $ScriptDir "configs"))) { $srcDir = Join-Path $ScriptDir "configs" }
    if (-not $srcDir) {
        Write-Warn2 "找不到 configs 範本，略過專案初始化。"
        return
    }
    New-Item -ItemType Directory -Force -Path $InitProject | Out-Null
    $TomlDst = Join-Path $InitProject "veriguard.toml"
    if (-not (Test-Path $TomlDst)) {
        Copy-Item -Path (Join-Path $srcDir "veriguard.example.toml") -Destination $TomlDst
        Write-Log "已建立 $TomlDst"
    } else { Write-Log "已存在，保留 $TomlDst" }
    $ContractDst = Join-Path $InitProject "RESEARCH_CONTRACT.md"
    if (-not (Test-Path $ContractDst)) {
        Copy-Item -Path (Join-Path $srcDir "CONTRACT.example.md") -Destination $ContractDst
        Write-Log "已建立 $ContractDst"
    } else { Write-Log "已存在，保留 $ContractDst" }
}

# ------------------------------------------------------------------- execute

# Everything from the mode switch on runs inside one cleanup scope: a temp dir
# created for the download must not survive a failed download, hash mismatch or
# extraction error.
try {
    switch ($Mode) {
        "source" {
            if (-not $SkipBuild) {
                if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
                    throw "找不到 cargo；請先安裝 Rust（https://rustup.rs），或改用下載模式"
                }
                Write-Log "編譯 release 版（cargo build --release）..."
                Push-Location $RepoRoot
                try {
                    & cargo build --release
                    if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed with exit code $LASTEXITCODE" }
                } finally {
                    Pop-Location
                }
            }
            $BinSrc = Join-Path $RepoRoot "target\release\$BinName"
            if (-not (Test-Path $BinSrc)) { throw "找不到編譯好的執行檔：$BinSrc（去掉 -SkipBuild 或先編譯）" }
            $MarketplaceSrc = $RepoRoot
        }
        "package" {
            $BinSrc = Join-Path $ScriptDir $BinName
            if (-not (Test-Path $BinSrc)) { throw "此封包目錄內沒有 $BinName：$BinSrc" }
            Write-Log "使用封包內旁的執行檔：$BinSrc（不會呼叫 cargo）"
            $agent = @(Get-ChildItem -Path $ScriptDir -Filter "veriguard-agent-plugins-*.tgz" -ErrorAction SilentlyContinue)
            if ($agent.Count -gt 0) { $AgentAsset = $agent[0].FullName }
            $dshLocal = @(Get-ChildItem -Path $ScriptDir -Filter "veriguard-dsh-*.tgz" -ErrorAction SilentlyContinue)
            if ($dshLocal.Count -gt 0) { $DshTgz = $dshLocal[0].FullName }
            if (Needs-AgentPlugins) {
                if (-not $AgentAsset) {
                    # The archive predates the plugin bundles; try the release. Only
                    # an asset absent from SHA256SUMS.txt may be skipped.
                    Resolve-ReleaseVersion
                    Load-Checksums
                    if (Get-OptionalAsset "veriguard-agent-plugins-$AssetVer.tgz") {
                        $AgentAsset = $OptionalAssetPath
                    }
                }
                if ($AgentAsset) { $MarketplaceSrc = Unpack-AgentBundle $AgentAsset }
            }
        }
        "download" {
            $target = Get-DetectedTarget
            Resolve-ReleaseVersion
            Load-Checksums
            # The binary is installed for every platform; -Platform none only skips
            # the agent integrations.
            $archive = Get-ReleaseAsset "veriguard-$AssetVer-$target.zip"
            $extractDir = Join-Path $WorkDir "extracted"
            New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
            Expand-Archive -Path $archive -DestinationPath $extractDir -Force
            # tar.gz archives wrap their contents in veriguard-<ver>-<target>/, while
            # the Windows zip keeps the files at the archive root. Accept either layout.
            $candidates = @(
                (Join-Path $extractDir "veriguard-$AssetVer-$target\$BinName"),
                (Join-Path $extractDir $BinName)
            )
            $found = $null
            foreach ($c in $candidates) { if (Test-Path $c) { $found = $c; break } }
            if (-not $found) { throw "release 封包內找不到 $BinName（已在封包根目錄與子目錄中尋找）" }
            $BinSrc = $found
            if (Needs-AgentPlugins) {
                if (Get-OptionalAsset "veriguard-agent-plugins-$AssetVer.tgz") {
                    $AgentAsset = $OptionalAssetPath
                    $MarketplaceSrc = Unpack-AgentBundle $AgentAsset
                }
            }
            if (Needs-Dsh) {
                if (Get-OptionalAsset "veriguard-dsh-$AssetVer.tgz") {
                    $DshTgz = $OptionalAssetPath
                }
            }
        }
    }

    Install-Binary
    switch ($Platform) {
        "all" {
            Install-ClaudePlugin
            Install-CodexPlugin
            Install-AntigravityPlugin
            Install-DshPlugin
        }
        "claude" { Install-ClaudePlugin }
        "codex" { Install-CodexPlugin }
        "antigravity" { Install-AntigravityPlugin }
        "dsh" { Install-DshPlugin }
        "none" { Write-Log "已略過代理外掛安裝（-Platform none）；執行檔本身已安裝。" }
    }
    Install-Scaffold
} finally {
    Remove-WorkDir
}

Write-Log "安裝完成。"
