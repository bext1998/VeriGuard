#!/usr/bin/env bash
# VeriGuard installer for POSIX systems (macOS / Linux).
# Builds the `veriguard` release binary and installs Claude Code and/or Codex CLI hooks.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

INSTALL_DIR="${VERIGUARD_INSTALL_DIR:-${HOME}/.local/bin}"
PLATFORM="all"
SKIP_BUILD=0
INIT_PROJECT=""

usage() {
  cat <<'EOF'
Usage: scripts/install.sh [OPTIONS]

Options:
  --platform <all|claude|codex|none>  Target agent platform(s) for hook installation (default: all)
  --install-dir <dir>                 Binary destination directory (default: ~/.local/bin)
  --skip-build                        Skip `cargo build --release` and reuse existing binary
  --init-project <dir>                Copy veriguard.example.toml and CONTRACT.example.md into <dir>
  -h, --help                          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --platform)
      PLATFORM="${2:-}"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --init-project)
      INIT_PROJECT="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "${PLATFORM}" in
  all|claude|codex|none) ;;
  *)
    echo "Error: --platform must be one of: all, claude, codex, none" >&2
    exit 1
    ;;
esac

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: cargo not found. Install Rust (https://rustup.rs) first." >&2
    exit 1
  fi
  echo "[veriguard] Building release binary..."
  (cd "${REPO_ROOT}" && cargo build --release)
fi

BIN_SRC="${REPO_ROOT}/target/release/veriguard"
if [[ ! -f "${BIN_SRC}" ]]; then
  echo "Error: compiled binary not found at ${BIN_SRC}" >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
install -m 0755 "${BIN_SRC}" "${INSTALL_DIR}/veriguard"
echo "[veriguard] Installed binary -> ${INSTALL_DIR}/veriguard"

if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
  echo "[veriguard] NOTE: ${INSTALL_DIR} is not in your PATH. Add:"
  echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
fi

install_claude() {
  local legacy_dir="${HOME}/.claude/plugins/veriguard"
  if [[ -d "${legacy_dir}" ]]; then
    rm -rf "${legacy_dir}"
    echo "[veriguard] Removed legacy unmanaged directory -> ${legacy_dir}"
  fi

  if ! command -v claude >/dev/null 2>&1; then
    echo "[veriguard] WARN: 'claude' CLI not found on PATH. Register manually later with:" >&2
    echo "  claude plugin marketplace add \"${REPO_ROOT}\"" >&2
    echo "  claude plugin install veriguard@veriguard" >&2
    return
  fi

  echo "[veriguard] Registering local marketplace and installing Claude Code plugin..."
  claude plugin marketplace add "${REPO_ROOT}" >/dev/null 2>&1 || \
    claude plugin marketplace update veriguard >/dev/null 2>&1 || true
  claude plugin install veriguard@veriguard
  echo "[veriguard] Installed Claude Code plugin -> veriguard@veriguard"
}

install_codex() {
  local legacy_dir="${HOME}/.codex/plugins/veriguard"
  if [[ -d "${legacy_dir}" ]]; then
    rm -rf "${legacy_dir}"
    echo "[veriguard] Removed legacy unmanaged directory -> ${legacy_dir}"
  fi

  if ! command -v codex >/dev/null 2>&1; then
    echo "[veriguard] WARN: 'codex' CLI not found on PATH. Register manually later with:" >&2
    echo "  codex plugin marketplace add \"${REPO_ROOT}\"" >&2
    echo "  codex plugin add veriguard@veriguard" >&2
    return
  fi

  echo "[veriguard] Registering local marketplace and installing Codex CLI plugin..."
  codex plugin marketplace add "${REPO_ROOT}" >/dev/null 2>&1 || true
  codex plugin add veriguard@veriguard
  echo "[veriguard] Installed Codex CLI plugin -> veriguard@veriguard"
  echo "[veriguard] For system-wide Codex enforcement, run scripts/harden.sh to install /etc/codex/hooks.json (root-owned 0444)."
}

case "${PLATFORM}" in
  all)
    install_claude
    install_codex
    ;;
  claude)
    install_claude
    ;;
  codex)
    install_codex
    ;;
  none)
    echo "[veriguard] Skipped agent hook installation (--platform none)."
    ;;
esac

if [[ -n "${INIT_PROJECT}" ]]; then
  mkdir -p "${INIT_PROJECT}"
  if [[ ! -f "${INIT_PROJECT}/veriguard.toml" ]]; then
    cp "${REPO_ROOT}/configs/veriguard.example.toml" "${INIT_PROJECT}/veriguard.toml"
    echo "[veriguard] Created ${INIT_PROJECT}/veriguard.toml"
  else
    echo "[veriguard] Skipped ${INIT_PROJECT}/veriguard.toml (already exists)"
  fi
  if [[ ! -f "${INIT_PROJECT}/RESEARCH_CONTRACT.md" ]]; then
    cp "${REPO_ROOT}/configs/CONTRACT.example.md" "${INIT_PROJECT}/RESEARCH_CONTRACT.md"
    echo "[veriguard] Created ${INIT_PROJECT}/RESEARCH_CONTRACT.md"
  else
    echo "[veriguard] Skipped ${INIT_PROJECT}/RESEARCH_CONTRACT.md (already exists)"
  fi
fi

echo "[veriguard] Installation complete."
