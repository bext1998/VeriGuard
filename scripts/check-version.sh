#!/usr/bin/env bash
set -euo pipefail

# Verify that all plugin manifests, hook descriptions, and config templates
# match the single source of truth version declared in Cargo.toml (see Issue #8).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CARGO_VER="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
if [[ -z "$CARGO_VER" ]]; then
  echo "ERROR: could not extract version from Cargo.toml" >&2
  exit 1
fi

FAIL=0

check_json_version() {
  local file="$1"
  local actual
  actual="$(sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$file" | head -n 1)"
  if [[ "$actual" != "$CARGO_VER" ]]; then
    echo "MISMATCH: $file has version '$actual' (expected '$CARGO_VER')" >&2
    FAIL=1
  fi
}

check_contains() {
  local file="$1"
  local expected="v${CARGO_VER}"
  if ! grep -Fq "$expected" "$file"; then
    echo "MISMATCH: $file does not contain '$expected'" >&2
    FAIL=1
  fi
}

check_json_version "plugins/veriguard/.claude-plugin/plugin.json"
check_json_version "plugins/veriguard/.codex-plugin/plugin.json"
check_json_version "plugins/agy-veriguard/plugin.json"
check_json_version "plugins/dsh-veriguard/package.json"

check_contains "plugins/veriguard/hooks/hooks.json"
check_contains "plugins/veriguard/hooks/codex-hooks.json"
check_contains "configs/veriguard.example.toml"
check_contains "configs/CONTRACT.example.md"

if [[ "$FAIL" -ne 0 ]]; then
  echo "Version check failed (Cargo.toml = $CARGO_VER)." >&2
  exit 1
fi

echo "OK: all VeriGuard manifests and templates match version $CARGO_VER"
