# AGENTS.md

Guidance for AI coding agents (and humans) working **inside the VeriGuard repository**. VeriGuard is a security tool: correctness of the guardrails matters more than feature velocity. Read [SPEC.md](SPEC.md) for the behavioral contract and [README.md](README.md) for user-facing docs.

## Project overview

- Single static Rust binary (`veriguard`) + a Windows setup wizard (`veriguard-setup`), wired into agent lifecycle hooks. DeepSeek Harness integration is a self-contained JS plugin (`plugins/dsh-veriguard`).
- Core invariant: **fail-closed** — any policy violation, error, or panic exits with code `2`, never `1` (see SPEC.md §1). Do not introduce code paths that swallow errors into "allow".

## Build & test

```bash
cargo build                 # debug binary -> target/debug/veriguard(.exe)
cargo test                  # unit tests (in src/*) + integration/red-team (tests/redteam_suite.rs)
cargo build --release       # release binary
cargo fmt && cargo clippy --all-targets --locked -- -D warnings   # CI gates (see .github/workflows/ci.yml)

# dsh-veriguard plugin tests (node >= 20; same command CI uses)
cd plugins/dsh-veriguard
VERIGUARD_TEST_BIN="/abs/path/to/target/debug/veriguard" node --test test/*.test.mjs
```

Notes:

- Tests are self-contained: they create temp projects/vaults and invoke the real binary via `CARGO_BIN_EXE_veriguard` (Rust) or `VERIGUARD_TEST_BIN` (JS). Never run them against an installed binary.
- **Windows quirk (local dev machines):** `~/.cargo/bin/cargo.exe` is a rustup symlink that Git Bash may fail to execute (os error 448). If so, use the toolchain binary directly: `export PATH=~/.rustup/toolchains/stable-x86_64-pc-windows-msvc/bin:$PATH`. CI is unaffected.
- **Keep Rust build output off the system drive (local dev machines).** Build artifacts belong in the repo's own `target/` (or another directory on the repo's drive). Do not point `CARGO_TARGET_DIR` at `C:\`, `%TEMP%`, `%LOCALAPPDATA%`, or an agent scratch/temp directory, and create every git worktree (builds, reviews, experiments) under the centralized directory `D:\AgentCoding\.codex\worktrees\VeriGuard\<name>`, not next to the repo and not under a temp directory. `CARGO_HOME` already lives on `D:` (`D:\DevCache\cargo`); do not override it. CI is unaffected.
- Bash heredocs in this environment mangle backslashes; prefer writing files with the editor tool or Python scripts when appending Rust code containing `\` sequences.

## Repo layout

| Path | Contents |
| --- | --- |
| `src/` | Rust library + binaries (`policy`, `bash_guard`, `grants`, `baseline`, `auditlog`, `scanner`, `vault`, `ml_linter`, `auditor`, `ui_server`, `setup_server`, `config`, `protocol`) |
| `tests/redteam_suite.rs` | Black-box red-team contract (RT-01 … RT-10) — the behavioral source of truth |
| `src/ui_assets/`, `src/setup_assets/` | Embedded Web UI / wizard frontends (no bundler; plain HTML/CSS/JS served by the Rust servers) |
| `configs/` | `veriguard.example.toml`, `CONTRACT.example.md` |
| `plugins/veriguard/` | Claude Code / Codex CLI hook JSON + plugin manifests + `skills/veriguard/SKILL.md` |
| `plugins/dsh-veriguard/` | DeepSeek Harness bridge (ESM, zero runtime deps) |
| `docs/agent-playbook.md` | Canonical agent playbook (mirrored to the plugin skill; checked by `tests/agent_docs.rs`) |

## Rules of thumb

1. **Never weaken tests to make them pass.** If a test asserts old wording, update the assertion only when the new wording is intentional and documented (e.g. block messages became structured in v1.1).
2. **Preserve the exit-code contract.** `Block` → 2, `Warn`/`Allow` → 0; infrastructure failures under `fail_closed = true` → 2. New failure paths must fail closed (treat unreadable state as "no permission"), never fail open.
3. **Keep best-effort side effects best-effort.** Grant recording, baseline commits, audit-log writes must never change a guard decision (see `grants::record_pending`, `auditlog::try_append_event`). Errors surface as warnings or audit events, not blocks — except where the spec says otherwise (e.g. approve-time content verification).
4. **Spec/code sync.** Behavior changes (tiers, grant lifecycle, bash classification, audit events, TOML schema, CLI subcommands/flags) must update: `SPEC.md`, `README.md` (if user-visible), `configs/veriguard.example.toml`, and at least one red-team or unit test. CLI/help changes must also keep `docs/agent-playbook.md`, `plugins/veriguard/skills/veriguard/SKILL.md`, and `veriguard help --json` in sync (`tests/agent_docs.rs`).
5. **Backward compatibility.** Existing `veriguard.toml` files and hook/CLI names keep working: `[immutable].paths` stays valid (mapped to locked rules), `post-ml-lint` remains an alias of `post-tool`. Bump behavior notes in the docs instead of breaking schemas.
6. **Heredoc/JSON hygiene in hooks.** `plugins/veriguard/hooks/*.json` and `plugins/dsh-veriguard/**` are plain JSON/ESM with no build step; run `node --check` after edits and the plugin test suite before committing.
7. **Unit tests must be hermetic.** Tests that trigger grants/audit writes set `cfg.general.vault_dir` to a temp dir (and often `audit_log = false`); do not let tests write into the real `~/.local/share/veriguard` vault.
8. **`project_hash` is single-sourced.** All per-project storage (vault, grants, baseline, audit, activity markers) must use `vault::project_hash` (via `ml_linter::project_hash`). Do not reintroduce divergent hashing — it splits one project into two vault directories.

## Versioning & CI

- Versions are kept in lockstep across `Cargo.toml`, plugin manifests, and templates (`scripts/check-version.sh` runs in CI). Check `plugins/*/plugin.json` and `configs/veriguard.example.toml` headers when bumping.
- CI runs `cargo fmt --all -- --check` (blocking) and `cargo clippy --all-targets --locked -- -D warnings` (blocking), `cargo build/test --all-targets --locked` on Linux/macOS/Windows, plus the plugin suite (`node --test test/*.test.mjs` with `VERIGUARD_TEST_BIN`) and the Windows installer build. Keep both gates green locally before pushing; do not add new clippy warnings.

## Security-sensitive areas

- `src/policy.rs` (tier precedence & mandatory floor), `src/grants.rs` (single-use, content binding, request-id shape validation), `src/bash_guard.rs` (read-only allowlist & AST proof), `src/ui_server.rs` / `src/setup_server.rs` (localhost-only + token + CSP). Changes here require a red-team test or a documented unit test, and a note in the PR describing the threat model.
