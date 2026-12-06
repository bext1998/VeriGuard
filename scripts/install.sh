#!/usr/bin/env sh
# VeriGuard installer for POSIX systems (macOS / Linux / Git Bash on Windows).
#
# Three ways to run it:
#   1. One-liner from GitHub Releases (no repo, no Rust):
#        curl -fsSL https://github.com/bext1998/VeriGuard/releases/latest/download/install.sh | sh
#      -> downloads the release binary + plugin bundles and verifies SHA256SUMS.txt.
#   2. From a source checkout (builds with cargo):
#        ./scripts/install.sh --platform all
#   3. From an extracted release archive (uses the binary sitting next to this script):
#        ./install.sh --platform all
#
# Every downloaded file is checked against SHA256SUMS.txt; a missing entry or a
# mismatch aborts the installation instead of continuing unverified.
set -eu

REPO_SLUG="bext1998/VeriGuard"
GITHUB_API="https://api.github.com/repos/${REPO_SLUG}"
GITHUB_DL="https://github.com/${REPO_SLUG}/releases/download"

SCRIPT_PATH="$0"
if [ -n "${BASH_SOURCE:-}" ] && [ -f "${BASH_SOURCE:-}" ]; then
  SCRIPT_PATH="$BASH_SOURCE"
fi
# A piped run ("curl ... | sh") has no script file: $0 is just the shell name.
# Auto-detection must never fire for it, so piped runs always download mode.
if [ ! -f "$SCRIPT_PATH" ]; then
  SCRIPT_PATH=""
fi
SCRIPT_DIR=""
if [ -n "$SCRIPT_PATH" ]; then
  SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" 2>/dev/null && pwd || echo "")"
fi
PARENT_DIR=""
if [ -n "$SCRIPT_DIR" ]; then
  PARENT_DIR="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || echo "")"
fi

INSTALL_DIR="${VERIGUARD_INSTALL_DIR:-${HOME}/.local/bin}"
PLATFORM="all"
MODE="auto"            # auto | source | package | download
VERSION=""           # release tag, e.g. v0.0.3
ASSET_VER=""       # same version without the leading v (asset names use it)
SKIP_BUILD=0
INIT_PROJECT=""
DSH_HOME_OVERRIDE=""
DSH_PROFILES=""        # newline separated; empty = the default profile (dsh-tui)
WORK_DIR=""
MARKETPLACE_SRC=""     # directory holding .claude-plugin/marketplace.json
AGENT_ASSET=""         # path to a veriguard-agent-plugins-*.tgz
DSH_TGZ=""
SUMS_FILE=""
BIN_SRC=""

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Options:
  --platform <all|claude|codex|antigravity|dsh|none>
                                  Agent platform(s) to install plugins for (default: all).
                                  "all" installs the dsh bundle only when the dsh CLI is
                                  present. The binary itself is always installed;
                                  --platform none only skips the agent integrations.
  --install-dir <dir>             Binary destination directory (default: ~/.local/bin)
  --version <tag>                 GitHub Release tag to download (default: latest release)
  --from-source                   Force `cargo build --release` (requires a source checkout)
  --skip-build                    Reuse the existing target/release binary in a checkout
  --dsh-profile <name>            DSH profile to install the bundle into (repeatable;
                                  default: dsh-tui). Profiles are never created
                                  automatically.
  --dsh-home <dir>                DSH home directory (default: $DSH_HOME or ~/.dsh)
  --init-project <dir>            Copy veriguard.example.toml and CONTRACT.example.md into <dir>
  -h, --help                      Show this help message
EOF
}

# log() writes to stderr: several helpers return their result on stdout via
# $(...), so anything else on stdout would corrupt the captured value.
log() { printf '[veriguard] %s\n' "$*" >&2; }
warn() { printf '[veriguard] WARN: %s\n' "$*" >&2; }
die() { printf '[veriguard] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT INT TERM

while [ $# -gt 0 ]; do
  case "$1" in
    --platform) PLATFORM="${2:-}"; shift 2 ;;
    --install-dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --from-source) MODE="source"; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --dsh-profile)
      name="${2:-}"
      [ -n "$name" ] || die "--dsh-profile 需要 profile 名稱"
      DSH_PROFILES="${DSH_PROFILES}${DSH_PROFILES:+
}${name}"
      shift 2
      ;;
    --dsh-home) DSH_HOME_OVERRIDE="${2:-}"; shift 2 ;;
    --init-project) INIT_PROJECT="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option '$1'" ;;
  esac
done

case "$PLATFORM" in
  all|claude|codex|antigravity|dsh|none) ;;
  *) die "--platform must be one of: all, claude, codex, antigravity, dsh, none" ;;
esac
[ -n "$INSTALL_DIR" ] || die "--install-dir must not be empty"

# ---------------------------------------------------------------- tool helpers

need_cmd() { command -v "$1" >/dev/null 2>&1; }

posix_path() {
  # posix_path <path> - turn a Windows-style path into the POSIX form the shell
  # needs for globbing and tests (only relevant under Git Bash / MSYS).
  if need_cmd cygpath; then
    cygpath -u "$1" 2>/dev/null || printf "%s" "$1"
  else
    printf "%s" "$1"
  fi
}

native_path() {
  # native_path <path> - Git Bash hands out POSIX paths, but pnpm (behind
  # `dsh plugin`) needs a platform path inside the `file:` spec.
  if need_cmd cygpath; then
    cygpath -w "$1" 2>/dev/null || printf '%s' "$1"
  else
    printf '%s' "$1"
  fi
}

make_work_dir() {
  [ -n "$WORK_DIR" ] && return 0
  WORK_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t veriguard)"
}

fetch() {
  # fetch <url> <dest>
  if need_cmd curl; then
    curl -fsSL --retry 3 --connect-timeout 15 -o "$2" "$1"
  elif need_cmd wget; then
    wget -q -O "$2" "$1"
  else
    die "需要 curl 或 wget 才能下載 release 檔案"
  fi
}

sha256_of() {
  if need_cmd sha256sum; then
    sha256sum "$1" | cut -d' ' -f1
  elif need_cmd shasum; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    die "需要 sha256sum 或 shasum 才能驗證 SHA256SUMS.txt"
  fi
}

normalize_sums() {
  # normalize_sums <sums-file> <out-file> — repair two known manifest defects so the
  # parser can compare names exactly:
  #   * per-target checksum files concatenated without a trailing newline, which glues
  #     two `<hash>  <name>` entries onto one line;
  #   * coreutils in binary mode, which writes `<hash> *<name>`.
  sed -e 's/\([^ \t]\)\([0-9a-f]\{64\}  \)/\1\
\2/g' "$1" > "$2"
}

sum_entry() {
  # sum_entry <sums-file> <asset-name> -> prints the 64-hex hash, or nothing.
  # Exact field comparison (leading `*` tolerated), so a shorter name can never match
  # a longer one. Two conflicting entries for one name are treated as no entry.
  norm_dir="${WORK_DIR:-}"
  [ -n "$norm_dir" ] || norm_dir="$(mktemp -d)"
  norm="${norm_dir}/SHA256SUMS.normalized"
  normalize_sums "$1" "$norm"
  matches="$(awk -v name="$2" '
    NF >= 2 && $1 ~ /^[0-9a-fA-F]+$/ && length($1) == 64 {
      f = $2; sub(/^\*/, "", f)
      if (f == name) print $1
    }' "$norm" | tr 'A-F' 'a-f' | sort -u)"
  count="$(printf '%s\n' "$matches" | grep -c . || true)"
  if [ "$count" -gt 1 ]; then
    die "SHA256SUMS.txt 對 $2 有多個互相衝突的條目；已中止安裝"
  elif [ "$count" -eq 0 ]; then
    return 1
  fi
  printf '%s\n' "$matches"
}

verify_sha256() {
  # verify_sha256 <file> <sums-file> — never continues on a bad or missing entry
  file="$1"
  sums="$2"
  name="$(basename "$file")"
  want="$(sum_entry "$sums" "$name" || true)"
  [ -n "$want" ] || die "SHA256SUMS.txt 沒有 ${name} 的條目；已中止安裝（不得略過驗證）"
  have="$(sha256_of "$file")"
  if [ "$have" != "$want" ]; then
    die "SHA256 校驗失敗：${name}
  預期 ${want}
  實際 ${have}
已中止安裝"
  fi
  log "SHA256 驗證通過：${name}"
}

# ------------------------------------------------------------ mode detection

REPO_ROOT=""
if [ -n "$PARENT_DIR" ] &&
  [ -f "$PARENT_DIR/Cargo.toml" ] &&
  [ -f "$PARENT_DIR/plugins/dsh-veriguard/package.json" ]; then
  REPO_ROOT="$PARENT_DIR"
fi

ARCHIVE_TARGET=""
ARCHIVE_EXT="tar.gz"
detect_target() {
  os="$(uname -s 2>/dev/null || echo unknown)"
  arch="$(uname -m 2>/dev/null || echo unknown)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64 | amd64) ARCHIVE_TARGET="x86_64-unknown-linux-gnu" ;;
        aarch64 | arm64) ARCHIVE_TARGET="aarch64-unknown-linux-gnu" ;;
        *) die "不支援的 Linux 架構：$arch" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64) ARCHIVE_TARGET="x86_64-apple-darwin" ;;
        arm64) ARCHIVE_TARGET="aarch64-apple-darwin" ;;
        *) die "不支援的 macOS 架構：$arch" ;;
      esac
      ;;
    MINGW* | MSYS* | CYGWIN*)
      ARCHIVE_TARGET="x86_64-pc-windows-msvc"
      ARCHIVE_EXT="zip"
      ;;
    *) die "不支援的作業系統：$os（請改用原始碼編譯）" ;;
  esac
}

BIN_NAME="veriguard"
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW* | MSYS* | CYGWIN*) BIN_NAME="veriguard.exe" ;;
esac

if [ "$MODE" = "auto" ]; then
  if [ -n "$REPO_ROOT" ]; then
    MODE="source"
  elif [ -n "$SCRIPT_DIR" ] &&
    { [ -f "$SCRIPT_DIR/$BIN_NAME" ] || [ -f "$SCRIPT_DIR/veriguard" ]; }; then
    MODE="package"
  else
    MODE="download"
  fi
fi

if [ "$MODE" = "source" ] && [ -z "$REPO_ROOT" ]; then
  die "--from-source 需要在 VeriGuard 原始碼 checkout 內執行（找不到 Cargo.toml）"
fi

log "安裝模式：${MODE}（platform=${PLATFORM}）"

# --------------------------------------------------------- release downloading

needs_agent_plugins() {
  case "$PLATFORM" in
    all | claude | codex | antigravity) return 0 ;;
    *) return 1 ;;
  esac
}

needs_dsh() {
  case "$PLATFORM" in
    all | dsh) return 0 ;;
    *) return 1 ;;
  esac
}

resolve_release_version() {
  if [ -n "$VERSION" ]; then
    case "$VERSION" in v*) ;; *) VERSION="v${VERSION}" ;; esac
    ASSET_VER="${VERSION#v}"
    return
  fi
  tag=""
  if need_cmd curl; then
    tag="$(curl -fsSL --connect-timeout 15 "$GITHUB_API/releases/latest" 2>/dev/null |
      sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\(v[^"]*\)".*/\1/p' | head -n 1 || true)"
  fi
  if [ -z "$tag" ] && need_cmd curl; then
    tag="$(curl -fsSI -o /dev/null -w '%{url_effective}' \
      "https://github.com/${REPO_SLUG}/releases/latest" 2>/dev/null |
      sed -n 's#.*/tag/##p' || true)"
  fi
  if [ -z "$tag" ] && need_cmd wget; then
    tag="$(wget -q -O - "$GITHUB_API/releases/latest" 2>/dev/null |
      sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\(v[^"]*\)".*/\1/p' | head -n 1 || true)"
  fi
  [ -n "$tag" ] || die "無法解析最新版本號；請用 --version v<MAJOR.MINOR.PATCH> 指定"
  VERSION="$tag"
  ASSET_VER="${VERSION#v}"
}

download_release_asset() {
  # download_release_asset <asset-name> -> prints local path
  name="$1"
  url="${GITHUB_DL}/${VERSION}/${name}"
  dest="${WORK_DIR}/${name}"
  log "下載 ${name} (${VERSION}) ..."
  fetch "$url" "$dest" || die "下載失敗：${url}"
  verify_sha256 "$dest" "$SUMS_FILE"
  printf '%s' "$dest"
}

download_optional_asset() {
  # download_optional_asset <asset-name>
  #   Sets DL_ASSET_PATH on success (rc 0), or leaves it empty with rc 2 when the
  #   release does not carry the asset (older releases predate the bundles).
  #   A download or SHA-verification failure for an asset that IS listed aborts
  #   the whole install: only a confirmed-absent asset may be skipped.
  name="$1"
  DL_ASSET_PATH=""
  if ! sum_entry "$SUMS_FILE" "$name" >/dev/null; then
    warn "release ${VERSION} 的 SHA256SUMS.txt 未列出 ${name}（舊版 release 沒有這個套件）"
    return 2
  fi
  dest="${WORK_DIR}/${name}"
  log "下載 ${name} (${VERSION}) ..."
  if ! fetch "${GITHUB_DL}/${VERSION}/${name}" "$dest"; then
    die "下載失敗：${GITHUB_DL}/${VERSION}/${name}（資產已列於 SHA256SUMS.txt，不得略過）"
  fi
  verify_sha256 "$dest" "$SUMS_FILE"
  DL_ASSET_PATH="$dest"
}

skip_or_die() {
  # skip_or_die <message> — an optional component we could not obtain:
  # an explicitly requested --platform must not skip silently, --platform all may.
  if [ "$PLATFORM" = "all" ]; then
    warn "$1"
    return 1
  fi
  die "$1"
}

load_checksums() {
  SUMS_FILE="${WORK_DIR}/SHA256SUMS.txt"
  log "下載 SHA256SUMS.txt (${VERSION}) ..."
  fetch "${GITHUB_DL}/${VERSION}/SHA256SUMS.txt" "$SUMS_FILE" ||
    die "無法下載 SHA256SUMS.txt；已中止（不得在未驗證的情況下安裝）"
}

# Persistent copy of the Claude Code / Codex / Antigravity plugin bundle. The
# marketplace registration points here so it survives deleting the download dir.
agent_bundle_root() {
  base="${VERIGUARD_DATA_DIR:-}"
  if [ -z "$base" ]; then
    base="${XDG_DATA_HOME:-${HOME}/.local/share}/veriguard"
  fi
  printf '%s' "${base}/agent-plugins"
}

unpack_agent_bundle() {
  # unpack_agent_bundle <tgz> — extracts into a persistent directory and prints it
  tgz="$1"
  need_cmd tar || die "需要 tar 才能解開 veriguard-agent-plugins-*.tgz"
  stamp="$(basename "$tgz" .tgz)"
  stamp="${stamp#veriguard-agent-plugins-}"
  target="$(agent_bundle_root)/${stamp}"
  rm -rf "$target"
  mkdir -p "$target" || die "無法建立 ${target}"
  tar -xzf "$tgz" --strip-components 1 -C "$target" || die "解開 ${tgz} 失敗"
  [ -f "${target}/.claude-plugin/marketplace.json" ] ||
    die "外掛套件內缺少 .claude-plugin/marketplace.json：${target}"
  log "代理外掛套件已解壓 -> ${target}"
  printf '%s' "$target"
}

# ---------------------------------------------------------------- binary install

install_binary() {
  [ -n "$BIN_SRC" ] || return 0
  mkdir -p "$INSTALL_DIR" || die "無法建立安裝目錄 ${INSTALL_DIR}"
  dst="${INSTALL_DIR}/${BIN_NAME}"
  if [ "$dst" != "$BIN_SRC" ]; then
    if need_cmd install; then
      install -m 0755 "$BIN_SRC" "$dst" || die "無法安裝到 ${dst}"
    else
      cp -f "$BIN_SRC" "$dst" || die "無法安裝到 ${dst}"
      chmod 0755 "$dst"
    fi
  fi
  log "已安裝執行檔 -> ${dst}"
  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      log "NOTE: ${INSTALL_DIR} 不在 PATH 中，請加入："
      log "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
}

# ------------------------------------------------------------ plugin installs

install_claude() {
  legacy_dir="${HOME}/.claude/plugins/veriguard"
  if [ -d "$legacy_dir" ]; then
    rm -rf "$legacy_dir"
    log "已移除未管理的舊目錄 -> ${legacy_dir}"
  fi
  if ! need_cmd claude; then
    hint="${MARKETPLACE_SRC:-<解壓 veriguard-agent-plugins-*.tgz 後的目錄>}"
    warn "找不到 'claude' CLI；稍後可手動註冊："
    warn "  claude plugin marketplace add \"${hint}\""
    warn "  claude plugin install veriguard@veriguard"
    return 0
  fi
  if [ -z "$MARKETPLACE_SRC" ] || [ ! -f "${MARKETPLACE_SRC}/.claude-plugin/marketplace.json" ]; then
    skip_or_die "沒有可註冊的 marketplace（${MARKETPLACE_SRC:-<未設定>}）；略過 Claude Code 外掛" ||
      return 0
  fi
  log "註冊本地 marketplace 並安裝 Claude Code 外掛..."
  claude plugin marketplace add "$MARKETPLACE_SRC" >/dev/null 2>&1 ||
    claude plugin marketplace update veriguard >/dev/null 2>&1 || true
  claude plugin install veriguard@veriguard ||
    die "claude plugin install veriguard@veriguard 失敗"
  log "已安裝 Claude Code 外掛 -> veriguard@veriguard"
}

install_codex() {
  legacy_dir="${HOME}/.codex/plugins/veriguard"
  if [ -d "$legacy_dir" ]; then
    rm -rf "$legacy_dir"
    log "已移除未管理的舊目錄 -> ${legacy_dir}"
  fi
  if ! need_cmd codex; then
    hint="${MARKETPLACE_SRC:-<解壓 veriguard-agent-plugins-*.tgz 後的目錄>}"
    warn "找不到 'codex' CLI；稍後可手動註冊："
    warn "  codex plugin marketplace add \"${hint}\""
    warn "  codex plugin add veriguard@veriguard"
    return 0
  fi
  if [ -z "$MARKETPLACE_SRC" ] || [ ! -f "${MARKETPLACE_SRC}/.claude-plugin/marketplace.json" ]; then
    skip_or_die "沒有可註冊的 marketplace（${MARKETPLACE_SRC:-<未設定>}）；略過 Codex CLI 外掛" ||
      return 0
  fi
  log "註冊本地 marketplace 並安裝 Codex CLI 外掛..."
  codex plugin marketplace add "$MARKETPLACE_SRC" >/dev/null 2>&1 || true
  codex plugin add veriguard@veriguard || die "codex plugin add veriguard@veriguard 失敗"
  log "已安裝 Codex CLI 外掛 -> veriguard@veriguard"
}

install_antigravity() {
  dst="${HOME}/.gemini/config/plugins/veriguard"
  src=""
  if [ -n "$REPO_ROOT" ] && [ -d "$REPO_ROOT/plugins/agy-veriguard" ]; then
    src="$REPO_ROOT/plugins/agy-veriguard"
  elif [ -n "$MARKETPLACE_SRC" ] && [ -d "$MARKETPLACE_SRC/plugins/agy-veriguard" ]; then
    src="$MARKETPLACE_SRC/plugins/agy-veriguard"
  fi
  if [ -z "$src" ]; then
    skip_or_die "找不到 Antigravity 外掛檔案（來源：${MARKETPLACE_SRC:-<未設定>}）；略過 Antigravity 外掛" ||
      return 0
  fi
  mkdir -p "$dst" || die "無法建立 ${dst}"
  cp -f "$src"/*.json "$dst"/ || die "無法複製 Antigravity 外掛到 ${dst}"
  log "已安裝 Antigravity CLI 外掛 -> ${dst}"
}

dsh_home_dir() {
  if [ -n "$DSH_HOME_OVERRIDE" ]; then
    home="$DSH_HOME_OVERRIDE"
  elif [ -n "${DSH_HOME:-}" ]; then
    home="$DSH_HOME"
  else
    home="${HOME}/.dsh"
  fi
  posix_path "$home"
}

list_dsh_profiles() {
  home="$1"
  if [ -d "${home}/profiles" ]; then
    find "${home}/profiles" -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2>/dev/null | sort | tr '\n' ' '
  else
    printf '(無 profiles 目錄)'
  fi
}

verify_dsh_profile() {
  # verify_dsh_profile <package.json> - `dsh plugin add` is a `pnpm add`
  # passthrough; the bundle only loads when it is BOTH a dependency and a
  # dsh.profile.bundles entry.
  pkg="$1"
  [ -f "$pkg" ] || die "Cannot read ${pkg} after install; cannot confirm the plugin loaded"
  if need_cmd node; then
    node -e '
      const fs = require("fs");
      const p = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      const dep = (p.dependencies || {})["@local/veriguard-dsh"];
      const bundles = (((p.dsh || {}).profile || {}).bundles) || [];
      process.exit(dep && bundles.includes("@local/veriguard-dsh") ? 0 : 1);
    ' "$pkg" ||
      die "package.json is missing the @local/veriguard-dsh dependency or its
      dsh.profile.bundles entry; the plugin will not load: ${pkg}"
    return 0
  fi
  # node is on PATH whenever dsh works, so this fallback is only belt-and-braces.
  grep -q '"@local/veriguard-dsh"[[:space:]]*:' "$pkg" ||
    die "package.json is missing the @local/veriguard-dsh dependency: ${pkg}"
  grep -q '@local/veriguard-dsh' "$pkg" ||
    die "package.json is missing the dsh.profile.bundles entry: ${pkg}"
}

install_dsh_profile() {
  # install_dsh_profile <home> <profile> <tgz>
  home="$1"
  profile="$2"
  tgz="$3"
  profile_dir="${home}/profiles/${profile}"

  if [ ! -d "$profile_dir" ]; then
    die "DSH profile 不存在：${profile_dir}
  可用 profiles：$(list_dsh_profiles "$home")
  安裝器刻意不會自動建立 profile（避免產生沒有 app bundle 的空 profile）。
  請先建立 profile（例如：dsh plugin --profile ${profile} add <app-package>），或改用 --dsh-profile 指定既有 profile。"
  fi
  [ -f "$tgz" ] || die "找不到 DSH 外掛套件：${tgz}"

  vendor_dir="${profile_dir}/vendor"
  mkdir -p "$vendor_dir" || die "無法建立 ${vendor_dir}"
  tgz_dst="${vendor_dir}/$(basename "$tgz")"
  cp -f "$tgz" "$tgz_dst" || die "無法複製外掛套件到 ${tgz_dst}"

  # cordis.patch.yml holds the user's plugin config (binary path, timeouts).
  # This installer never writes it; the bundle ships its own defaults.
  patch_file="${profile_dir}/cordis.patch.yml"
  patch_before=""
  if [ -f "$patch_file" ]; then
    patch_before="$(sha256_of "$patch_file")"
  fi

  spec="file:$(native_path "$tgz_dst")"
  log "安裝 DSH 外掛到 profile '${profile}'：dsh plugin --profile ${profile} add ${spec}"
  # Pin the CLI to the same home we inspected, so --dsh-home cannot end up
  # modifying a profile under the user's default home.
  DSH_HOME="$(native_path "$home")" dsh plugin --profile "$profile" add "$spec" ||
    die "dsh plugin --profile ${profile} add 失敗；已中止（不得靜默略過）"

  verify_dsh_profile "${profile_dir}/package.json"

  patch_after=""
  if [ -f "$patch_file" ]; then
    patch_after="$(sha256_of "$patch_file")"
  fi
  if [ "$patch_before" != "$patch_after" ]; then
    die "profile '${profile}' 的 cordis.patch.yml 在安裝過程中被改動（安裝器不會寫這個檔案）；請檢查：${patch_file}"
  fi
  stale=""
  for old in "$vendor_dir"/veriguard-dsh-*.tgz "$vendor_dir"/local-veriguard-dsh-*.tgz; do
    [ -f "$old" ] || continue
    [ "$old" = "$tgz_dst" ] || stale="${stale}${stale:+
}$old"
  done
  if [ -n "$stale" ]; then
    warn "profile '${profile}' 的 vendor/ 有舊外掛套件殘留（不影響載入，可自行移除）："
    printf '%s\n' "$stale" | while IFS= read -r f; do warn "  $f"; done
  fi
  log "profile '${profile}' 已完成安裝（相依與 dsh.profile.bundles 條目皆已確認）"
}

pack_dsh_tgz() {
  # pack_dsh_tgz — npm pack the checkout's plugin into a release-named tgz
  [ -n "$REPO_ROOT" ] || die "此安裝來源沒有 DSH 外掛套件（veriguard-dsh-*.tgz）"
  need_cmd npm || die "從原始碼安裝 DSH 外掛需要 npm（用來打包 tgz）"
  make_work_dir
  log "以 npm pack 打包 plugins/dsh-veriguard ..."
  packed="$( (cd "${REPO_ROOT}/plugins/dsh-veriguard" && npm pack --pack-destination "${WORK_DIR}") 2>/dev/null | tail -n 1 || true)"
  [ -n "$packed" ] && [ -f "${WORK_DIR}/${packed}" ] || die "npm pack 打包失敗"
  DSH_TGZ="${WORK_DIR}/veriguard-dsh-${packed#local-veriguard-dsh-}"
  mv "${WORK_DIR}/${packed}" "$DSH_TGZ"
}

validate_dsh_profile_name() {
  # validate_dsh_profile_name <name> — same contract as the setup wizard: a
  # single path component of [A-Za-z0-9._-], never "." or "..". Checked BEFORE
  # any profile path is built or any file is copied into it.
  case "$1" in
    "" | "." | "..") return 1 ;;
  esac
  case "$1" in
    *[[:space:]]* | *[[:cntrl:]]*) return 1 ;;
  esac
  case "$1" in
    *[!A-Za-z0-9._-]*) return 1 ;;
  esac
  return 0
}

install_dsh() {
  if ! need_cmd dsh; then
    warn "找不到 'dsh' CLI；DSH 外掛未安裝。稍後可手動執行："
    warn "  dsh plugin --profile <profile> add file:<veriguard-dsh-*.tgz>"
    return 0
  fi
  if [ -z "$DSH_TGZ" ]; then
    if [ -n "$REPO_ROOT" ]; then
      pack_dsh_tgz
    else
      skip_or_die "這個安裝來源沒有 DSH 外掛套件（veriguard-dsh-*.tgz）；略過 DSH 外掛" ||
        return 0
    fi
  fi
  home="$(dsh_home_dir)"
  [ -d "${home}/profiles" ] || die "找不到 DSH profiles 目錄：${home}/profiles（可用 --dsh-home 指定）"
  log "DSH home：${home}"
  if [ -z "$DSH_PROFILES" ]; then
    DSH_PROFILES="dsh-tui"
    log "未指定 --dsh-profile：使用預設 profile 'dsh-tui'"
  fi
  # Boundary check: reject traversal, separators and cmd metacharacters before
  # any vendor dir is created or any tgz is copied. Iterate with the same
  # IFS the install loop uses (newline), so a name containing a space is
  # validated as one unit instead of silently splitting into two names.
  invalid=""
  oifs=$IFS
  IFS="
"
  for profile in $DSH_PROFILES; do
    IFS=$oifs
    [ -n "$profile" ] || continue
    validate_dsh_profile_name "$profile" || invalid="$invalid $profile"
    IFS="
"
  done
  IFS=$oifs
  if [ -n "$invalid" ]; then
    die "不合法的 DSH profile 名稱（僅允許 A-Z a-z 0-9 . _ -，不得為 . 或 ..）：${invalid}"
  fi
  saved_ifs=$IFS
  IFS='
'
  for profile in $DSH_PROFILES; do
    IFS=$saved_ifs
    if [ -n "$profile" ]; then
      install_dsh_profile "$home" "$profile" "$DSH_TGZ"
    fi
  done
  IFS=$saved_ifs
}

# ------------------------------------------------------------------ scaffold

scaffold_project() {
  [ -n "$INIT_PROJECT" ] || return 0
  src_dir=""
  if [ -n "$REPO_ROOT" ]; then
    src_dir="$REPO_ROOT/configs"
  elif [ -n "$SCRIPT_DIR" ] && [ -d "$SCRIPT_DIR/configs" ]; then
    src_dir="$SCRIPT_DIR/configs"
  fi
  [ -n "$src_dir" ] || { warn "找不到 configs 範本，略過專案初始化"; return 0; }
  mkdir -p "$INIT_PROJECT"
  if [ ! -f "${INIT_PROJECT}/veriguard.toml" ]; then
    cp "${src_dir}/veriguard.example.toml" "${INIT_PROJECT}/veriguard.toml"
    log "已建立 ${INIT_PROJECT}/veriguard.toml"
  else
    log "已存在，保留 ${INIT_PROJECT}/veriguard.toml"
  fi
  if [ ! -f "${INIT_PROJECT}/RESEARCH_CONTRACT.md" ]; then
    cp "${src_dir}/CONTRACT.example.md" "${INIT_PROJECT}/RESEARCH_CONTRACT.md"
    log "已建立 ${INIT_PROJECT}/RESEARCH_CONTRACT.md"
  else
    log "已存在，保留 ${INIT_PROJECT}/RESEARCH_CONTRACT.md"
  fi
}

# ------------------------------------------------------------------- execute

case "$MODE" in
  source)
    if [ "$SKIP_BUILD" -eq 0 ]; then
      need_cmd cargo || die "找不到 cargo；請先安裝 Rust（https://rustup.rs），或改用下載模式"
      log "編譯 release 版（cargo build --release）..."
      (cd "$REPO_ROOT" && cargo build --release)
    fi
    BIN_SRC="${REPO_ROOT}/target/release/${BIN_NAME}"
    [ -f "$BIN_SRC" ] || die "找不到編譯好的執行檔：${BIN_SRC}（去掉 --skip-build 或先編譯）"
    MARKETPLACE_SRC="$REPO_ROOT"
    ;;
  package)
    if [ -f "${SCRIPT_DIR}/${BIN_NAME}" ]; then
      BIN_SRC="${SCRIPT_DIR}/${BIN_NAME}"
    else
      # An archive built for another shell layout still carries a plain `veriguard`.
      BIN_NAME="veriguard"
      BIN_SRC="${SCRIPT_DIR}/${BIN_NAME}"
    fi
    [ -f "$BIN_SRC" ] || die "此封包目錄內沒有 ${BIN_NAME}：${SCRIPT_DIR}"
    log "使用封包內旁的執行檔：${BIN_SRC}（不會呼叫 cargo）"
    for candidate in "${SCRIPT_DIR}"/veriguard-agent-plugins-*.tgz; do
      if [ -f "$candidate" ]; then
        AGENT_ASSET="$candidate"
        break
      fi
    done
    for candidate in "${SCRIPT_DIR}"/veriguard-dsh-*.tgz; do
      if [ -f "$candidate" ]; then
        DSH_TGZ="$candidate"
        break
      fi
    done
    if needs_agent_plugins "$PLATFORM"; then
      if [ -n "$AGENT_ASSET" ]; then
        MARKETPLACE_SRC="$(unpack_agent_bundle "$AGENT_ASSET")"
      else
        # The archive predates the plugin bundles; fall back to downloading them.
        make_work_dir
        resolve_release_version
        detect_target
        load_checksums
        rc=0
        download_optional_asset "veriguard-agent-plugins-${ASSET_VER}.tgz" || rc=$?
        if [ "$rc" -eq 0 ]; then
          AGENT_ASSET="$DL_ASSET_PATH"
          MARKETPLACE_SRC="$(unpack_agent_bundle "$AGENT_ASSET")"
        elif [ "$rc" -ne 2 ]; then
          exit 1
        fi
      fi
    fi
    ;;
  download)
    detect_target
    resolve_release_version
    make_work_dir
    load_checksums
    # The binary is installed for every platform; --platform none only skips the
    # agent integrations.
    archive="${WORK_DIR}/veriguard-${ASSET_VER}-${ARCHIVE_TARGET}.${ARCHIVE_EXT}"
    log "下載 veriguard-${ASSET_VER}-${ARCHIVE_TARGET}.${ARCHIVE_EXT} ..."
    fetch "${GITHUB_DL}/${VERSION}/veriguard-${ASSET_VER}-${ARCHIVE_TARGET}.${ARCHIVE_EXT}" "$archive" ||
      die "下載 release binary 失敗（偵測平台：${ARCHIVE_TARGET}）"
    verify_sha256 "$archive" "$SUMS_FILE"

    extract_dir="${WORK_DIR}/extracted"
    mkdir -p "$extract_dir"
    if [ "$ARCHIVE_EXT" = "zip" ]; then
      if need_cmd unzip; then
        unzip -q "$archive" -d "$extract_dir"
      elif need_cmd tar; then
        tar -xf "$archive" -C "$extract_dir"
      else
        die "需要 unzip 或 tar 才能解開 release zip"
      fi
    else
      need_cmd tar || die "需要 tar 才能解開 release tar.gz"
      tar -xzf "$archive" -C "$extract_dir"
    fi
    # tar.gz archives wrap their contents in veriguard-<ver>-<target>/, while the
    # Windows zip has the files at the archive root. Accept either layout.
    BIN_SRC=""
    for candidate in "${extract_dir}/veriguard-${ASSET_VER}-${ARCHIVE_TARGET}/${BIN_NAME}" "${extract_dir}/${BIN_NAME}"; do
      if [ -f "$candidate" ]; then
        BIN_SRC="$candidate"
        break
      fi
    done
    [ -n "$BIN_SRC" ] || die "release 封包內找不到 ${BIN_NAME}"
    if needs_agent_plugins "$PLATFORM"; then
      rc=0
      download_optional_asset "veriguard-agent-plugins-${ASSET_VER}.tgz" || rc=$?
      if [ "$rc" -eq 0 ]; then
        AGENT_ASSET="$DL_ASSET_PATH"
        MARKETPLACE_SRC="$(unpack_agent_bundle "$AGENT_ASSET")"
      elif [ "$rc" -ne 2 ]; then
        exit 1
      fi
    fi
    if needs_dsh; then
      rc=0
      download_optional_asset "veriguard-dsh-${ASSET_VER}.tgz" || rc=$?
      if [ "$rc" -eq 0 ]; then
        DSH_TGZ="$DL_ASSET_PATH"
      elif [ "$rc" -ne 2 ]; then
        exit 1
      fi
    fi
    ;;
esac

install_binary

case "$PLATFORM" in
  all)
    install_claude
    install_codex
    install_antigravity
    install_dsh
    ;;
  claude) install_claude ;;
  codex) install_codex ;;
  antigravity) install_antigravity ;;
  dsh) install_dsh ;;
  none) log "已略過代理外掛安裝（--platform none）；執行檔本身已安裝。" ;;
esac

scaffold_project

log "安裝完成。"
