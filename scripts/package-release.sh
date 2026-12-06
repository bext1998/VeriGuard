#!/usr/bin/env bash
# Package release artifacts for VeriGuard (POSIX: Linux / macOS).
#
# Produces:
#   dist/veriguard-<version>-<target>.tar.gz
#   dist/veriguard-<version>-<target>.tar.gz.sha256
#
# Usage:
#   scripts/package-release.sh \
#     --version 0.1.0 \
#     --target x86_64-unknown-linux-gnu \
#     --bin target/x86_64-unknown-linux-gnu/release/veriguard \
#     [--setup-bin target/x86_64-unknown-linux-gnu/release/veriguard-setup] \
#     [--out dist]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VERSION=""
TARGET=""
BIN=""
SETUP_BIN=""
OUT_DIR="${REPO_ROOT}/dist"

usage() {
  sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --target) TARGET="${2:-}"; shift 2 ;;
    --bin) BIN="${2:-}"; shift 2 ;;
    --setup-bin) SETUP_BIN="${2:-}"; shift 2 ;;
    --out) OUT_DIR="${2:-}"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "error: unknown option '$1'" >&2; usage 1 >&2 ;;
  esac
done

if [[ -z "${VERSION}" || -z "${TARGET}" || -z "${BIN}" ]]; then
  echo "error: --version, --target and --bin are required" >&2
  usage 1 >&2
fi

if [[ ! -f "${BIN}" ]]; then
  echo "error: binary not found: ${BIN}" >&2
  exit 1
fi
if [[ -n "${SETUP_BIN}" && ! -f "${SETUP_BIN}" ]]; then
  echo "error: setup binary not found: ${SETUP_BIN}" >&2
  exit 1
fi

# npm is invoked from plugins/dsh-veriguard, so the staging path must be absolute.
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
STAGE="${OUT_DIR}/veriguard-${VERSION}-${TARGET}"
rm -rf "${STAGE}"
mkdir -p "${STAGE}/configs"

install -m 0755 "${BIN}" "${STAGE}/veriguard"
if [[ -n "${SETUP_BIN}" ]]; then
  install -m 0755 "${SETUP_BIN}" "${STAGE}/veriguard-setup"
fi

cp "${REPO_ROOT}/README.md" "${STAGE}/README.md"
cp "${REPO_ROOT}/LICENSE" "${STAGE}/LICENSE"
cp "${REPO_ROOT}/configs/veriguard.example.toml" "${STAGE}/configs/veriguard.example.toml"
cp "${REPO_ROOT}/configs/CONTRACT.example.md" "${STAGE}/configs/CONTRACT.example.md"
cp "${REPO_ROOT}/scripts/install.sh" "${STAGE}/install.sh"
chmod 0755 "${STAGE}/install.sh"

# Plugin bundles carried by the archive (also published as standalone release
# assets) so `scripts/install.sh` can install every platform offline.
if ! command -v npm >/dev/null 2>&1; then
  echo "error: npm is required to pack the DeepSeek Harness plugin" >&2
  exit 1
fi
packed="$( (cd "${REPO_ROOT}/plugins/dsh-veriguard" && npm pack --pack-destination "${STAGE}") 2>/dev/null | tail -n1 || true)"
if [[ -z "${packed}" || ! -f "${STAGE}/${packed}" ]]; then
  echo "error: npm pack failed for plugins/dsh-veriguard" >&2
  exit 1
fi
if [[ "${packed}" != "veriguard-dsh-${VERSION}.tgz" ]]; then
  mv "${STAGE}/${packed}" "${STAGE}/veriguard-dsh-${VERSION}.tgz"
fi

BUNDLE_NAME="veriguard-agent-plugins-${VERSION}"
BUNDLE_PARENT="${OUT_DIR}/agent-plugins-stage"
rm -rf "${BUNDLE_PARENT}"
mkdir -p "${BUNDLE_PARENT}/${BUNDLE_NAME}/.claude-plugin" "${BUNDLE_PARENT}/${BUNDLE_NAME}/plugins"
cp "${REPO_ROOT}/.claude-plugin/marketplace.json" "${BUNDLE_PARENT}/${BUNDLE_NAME}/.claude-plugin/marketplace.json"
cp -R "${REPO_ROOT}/plugins/veriguard" "${BUNDLE_PARENT}/${BUNDLE_NAME}/plugins/veriguard"
cp -R "${REPO_ROOT}/plugins/agy-veriguard" "${BUNDLE_PARENT}/${BUNDLE_NAME}/plugins/agy-veriguard"
tar -czf "${STAGE}/${BUNDLE_NAME}.tgz" -C "${BUNDLE_PARENT}" "${BUNDLE_NAME}"
rm -rf "${BUNDLE_PARENT}"

ARCHIVE="veriguard-${VERSION}-${TARGET}.tar.gz"
mkdir -p "${OUT_DIR}"
tar -czf "${OUT_DIR}/${ARCHIVE}" -C "${OUT_DIR}" "veriguard-${VERSION}-${TARGET}"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && sha256sum "${ARCHIVE}" > "${ARCHIVE}.sha256")
else
  (cd "${OUT_DIR}" && shasum -a 256 "${ARCHIVE}" > "${ARCHIVE}.sha256")
fi

echo "[package] ${OUT_DIR}/${ARCHIVE}"
cat "${OUT_DIR}/${ARCHIVE}.sha256"
