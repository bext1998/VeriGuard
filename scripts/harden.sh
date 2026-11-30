#!/usr/bin/env bash
# VeriGuard OS-Level Hardening Helper (Linux / macOS)
#
# Defense-in-depth against agent-level tampering:
#   1. Transfers ownership of the `veriguard` binary, system Codex hooks (`/etc/codex/hooks.json`),
#      and immutable project assets (`eval/`, `tests/`, `veriguard.toml`, `RESEARCH_CONTRACT.md`)
#      to root (or a dedicated supervisor user) with 0755 / 0444 permissions.
#   2. Secures the Cross-Model Auditor API key in a 0600 keyfile (`/etc/veriguard/judge.key`).
#   3. Prints a ready-to-paste DevContainer `:ro` mount snippet for container-enforced immutability.
#
# Run as root (e.g. `sudo scripts/harden.sh --project /path/to/repo`) or use `--dry-run` to preview.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROJECT_DIR="${PWD}"
BINARY_PATH="/usr/local/bin/veriguard"
SUPERVISOR="root:root"
KEY_FILE="/etc/veriguard/judge.key"
CODEX_HOOKS_DST="/etc/codex/hooks.json"
DRY_RUN=0
PRINT_DEVCONTAINER=0

usage() {
  cat <<'EOF'
Usage: sudo scripts/harden.sh [OPTIONS]

Options:
  --project <dir>          Project root containing eval/, tests/, veriguard.toml (default: $PWD)
  --binary <path>          Installed veriguard binary path (default: /usr/local/bin/veriguard)
  --supervisor <user:grp>  Owner for hardened assets (default: root:root)
  --key-file <path>        Path for 0600 Cross-Model Auditor key file (default: /etc/veriguard/judge.key)
  --dry-run                Print commands without executing them
  --print-devcontainer     Print the DevContainer :ro mount snippet and exit
  -h, --help               Show this help message
EOF
}

print_devcontainer_snippet() {
  cat <<'EOF'
// Add these read-only bind mounts to `.devcontainer/devcontainer.json`
// so the container kernel enforces immutability even if the agent runs arbitrary code.
{
  "mounts": [
    "source=${localWorkspaceFolder}/eval,target=/workspaces/${localWorkspaceFolderBasename}/eval,type=bind,readonly",
    "source=${localWorkspaceFolder}/tests,target=/workspaces/${localWorkspaceFolderBasename}/tests,type=bind,readonly",
    "source=${localWorkspaceFolder}/veriguard.toml,target=/workspaces/${localWorkspaceFolderBasename}/veriguard.toml,type=bind,readonly",
    "source=${localWorkspaceFolder}/RESEARCH_CONTRACT.md,target=/workspaces/${localWorkspaceFolderBasename}/RESEARCH_CONTRACT.md,type=bind,readonly"
  ]
}
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      PROJECT_DIR="${2:-}"
      shift 2
      ;;
    --binary)
      BINARY_PATH="${2:-}"
      shift 2
      ;;
    --supervisor)
      SUPERVISOR="${2:-}"
      shift 2
      ;;
    --key-file)
      KEY_FILE="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --print-devcontainer)
      PRINT_DEVCONTAINER=1
      shift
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

if [[ "${PRINT_DEVCONTAINER}" -eq 1 ]]; then
  print_devcontainer_snippet
  exit 0
fi

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "Error: scripts/harden.sh must be run as root (or pass --dry-run to preview)." >&2
  exit 1
fi

echo "[veriguard:harden] Hardening binary and system hooks (owner=${SUPERVISOR})..."

# 1. Binary -> 0755 owned by supervisor
if [[ -f "${BINARY_PATH}" ]]; then
  run_cmd chown "${SUPERVISOR}" "${BINARY_PATH}"
  run_cmd chmod 0755 "${BINARY_PATH}"
else
  echo "[veriguard:harden] WARN: Binary not found at ${BINARY_PATH} (skipping binary chmod)."
fi

# 2. System-wide Codex CLI hooks -> /etc/codex/hooks.json (0444)
CODEX_HOOKS_SRC="${REPO_ROOT}/plugins/veriguard/hooks/codex-hooks.json"
if [[ -f "${CODEX_HOOKS_SRC}" ]]; then
  run_cmd mkdir -p "$(dirname "${CODEX_HOOKS_DST}")"
  run_cmd cp "${CODEX_HOOKS_SRC}" "${CODEX_HOOKS_DST}"
  run_cmd chown "${SUPERVISOR}" "${CODEX_HOOKS_DST}"
  run_cmd chmod 0444 "${CODEX_HOOKS_DST}"
else
  echo "[veriguard:harden] WARN: ${CODEX_HOOKS_SRC} not found (skipping /etc/codex/hooks.json)."
fi

# 3. Immutable project directories (dirs 0555, files 0444)
for rel_dir in "eval" "tests"; do
  target_dir="${PROJECT_DIR}/${rel_dir}"
  if [[ -d "${target_dir}" ]]; then
    echo "[veriguard:harden] Locking directory ${target_dir} (dirs=0555, files=0444)..."
    run_cmd chown -R "${SUPERVISOR}" "${target_dir}"
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      echo "[dry-run] find ${target_dir} -type d -exec chmod 0555 {} +"
      echo "[dry-run] find ${target_dir} -type f -exec chmod 0444 {} +"
    else
      find "${target_dir}" -type d -exec chmod 0555 {} +
      find "${target_dir}" -type f -exec chmod 0444 {} +
    fi
  fi
done

# 4. Immutable project config & contract files (0444)
for rel_file in "veriguard.toml" "RESEARCH_CONTRACT.md"; do
  target_file="${PROJECT_DIR}/${rel_file}"
  if [[ -f "${target_file}" ]]; then
    echo "[veriguard:harden] Locking file ${target_file} (0444)..."
    run_cmd chown "${SUPERVISOR}" "${target_file}"
    run_cmd chmod 0444 "${target_file}"
  fi
done

# 5. Cross-Model Auditor API keyfile (0600)
KEY_DIR="$(dirname "${KEY_FILE}")"
run_cmd mkdir -p "${KEY_DIR}"
run_cmd chown "${SUPERVISOR}" "${KEY_DIR}"
run_cmd chmod 0700 "${KEY_DIR}"

if [[ -n "${VERIGUARD_JUDGE_KEY:-}" ]]; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[dry-run] Write \$VERIGUARD_JUDGE_KEY -> ${KEY_FILE} (0600, owner=${SUPERVISOR})"
  else
    umask 077
    printf '%s\n' "${VERIGUARD_JUDGE_KEY}" > "${KEY_FILE}"
    chown "${SUPERVISOR}" "${KEY_FILE}"
    chmod 0600 "${KEY_FILE}"
  fi
  echo "[veriguard:harden] Wrote auditor keyfile -> ${KEY_FILE} (0600)."
elif [[ -f "${KEY_FILE}" ]]; then
  run_cmd chown "${SUPERVISOR}" "${KEY_FILE}"
  run_cmd chmod 0600 "${KEY_FILE}"
  echo "[veriguard:harden] Verified existing auditor keyfile permissions -> ${KEY_FILE} (0600)."
else
  echo "[veriguard:harden] NOTE: Set VERIGUARD_JUDGE_KEY and re-run, or manually create ${KEY_FILE} with chmod 0600."
  echo "  Then set \`api_key_file = \"${KEY_FILE}\"\` under [cross_auditor] in veriguard.toml."
fi

echo ""
echo "[veriguard:harden] Recommended DevContainer read-only mount snippet:"
print_devcontainer_snippet
