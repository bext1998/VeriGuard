# VeriGuard

**Deterministic anti-tampering guardrails, local pre-edit vault, Python ML AST linter, and cross-model intent auditor for AI coding agents (Claude Code, OpenAI Codex CLI, DeepSeek Harness, and [dsh-TUI](https://github.com/ccch1mneyyy/dsh-TUI)).**

VeriGuard is a single static Rust binary (`veriguard`) wired into agent lifecycle hooks with a strict **fail-closed invariant**: any policy violation, malformed config, corrupt hook JSON, panic, or auditor timeout exits with **code `2`** (deterministic block), never code `1` (fail-open).

---

## Architecture

VeriGuard enforces four layered defense modules across the agent lifecycle:

| Lifecycle Hook | CLI Subcommand | Module | Responsibility |
| --- | --- | --- | --- |
| `SessionStart` | `veriguard session-init` | Session & Vault | Initializes session audit log directory and baseline vault state. |
| `PreToolUse` | `veriguard pre-tool` | **Module A** (`policy`, `bash_guard`) + **Module B** (`vault`) | Blocks direct/indirect edits to immutable paths (`eval/**`, `tests/**`, `veriguard.toml`, `~/.claude/**`, `~/.codex/**`, etc.), blocks destructive `git` commands and inline-interpreter bypasses (`python -c`, `sed -i`, shell redirects) via `tree-sitter-bash`, and snapshots mutable files into the local Vault before every write. |
| `PostToolUse` | `veriguard post-ml-lint` | **Module C** (`ml_linter`) | Parses edited `.py` files with `tree-sitter-python` to detect covert `.detach()`, dataset slicing (`Subset(..., range(N))`), heavy inner-loop ops, and bare `except:` blocks; emits warnings to `stderr` and writes structured findings to the session audit log. |
| `Stop` | `veriguard audit-intent` | **Module D** (`auditor`) | Sends `RESEARCH_CONTRACT.md`, the working-tree diff (tracked changes **and** untracked new files, with a reserved budget and a non-truncatable manifest), ML linter findings, and the agent's final summary to an independent LLM judge (`google`, `openai`, `anthropic`, or `openai_compatible`). In-project untracked API-key files are redacted; git/metadata failures fail closed. Blocks with exit code `2` on contract drift or gaslighting. |

### Exit Code Contract

- **`0` (Allow / Warn)**: Action permitted (warnings from `post-ml-lint` are emitted on `stderr` without blocking).
- **`2` (Deterministic Block)**: Action rejected; diagnostic reason and remediation are injected into the agent's context via `stderr`. Also triggered on any internal error/panic when `fail_closed = true`.

---

## Installation

### Prerequisites

- Rust toolchain (`rustc` & `cargo`, edition 2021)

### macOS / Linux

```bash
./scripts/install.sh --platform all --init-project /path/to/your/project
```

Options:
- `--platform <all|claude|codex|none>`: Register this repo as a local marketplace and install `veriguard@veriguard` for Claude Code (`claude plugin`), OpenAI Codex CLI (`codex plugin`), both, or binary only.
- `--install-dir <dir>`: Binary destination (default: `~/.local/bin`).
- `--init-project <dir>`: Copies `configs/veriguard.example.toml` -> `veriguard.toml` and `configs/CONTRACT.example.md` -> `RESEARCH_CONTRACT.md`.

### Windows — One-Click GUI Setup (`veriguard-setup.exe`, Recommended for Beginners)

Build the self-contained Windows setup wizard (embeds `veriguard.exe` so end users do **not** need Rust installed):

```powershell
.\scripts\build-installer.ps1
```

Double-click [`target\release\veriguard-setup.exe`](target/release/veriguard-setup.exe) to open the local setup wizard without a console window. It silently installs `veriguard.exe`, adds it to User `PATH`, registers Claude Code / Codex CLI plugins, scaffolds `veriguard.toml` + `RESEARCH_CONTRACT.md` for a chosen project folder, and launches `veriguard ui` to configure the auditor model API.

> **Windows SmartScreen note**: When distributing an unsigned `.exe` via GitHub Releases, Windows may show *"Windows protected your PC"* on first launch; click **More info → Run anyway**.

### Windows (PowerShell CLI)

```powershell
.\scripts\install.ps1 -Platform all -InitProject C:\path\to\your\project
```

Installs `veriguard.exe` to `%USERPROFILE%\.local\bin`, adds it to User `PATH`, registers the local marketplace (`.claude-plugin/marketplace.json`), and installs `veriguard@veriguard` into Claude Code and Codex CLI.

### DeepSeek Harness & `dsh-TUI`

[`plugins/dsh-veriguard`](plugins/dsh-veriguard) is a self-contained DeepSeek Harness bundle. It maps the same lifecycle modules onto Harness seams: `session-init` on agent creation, `pre-tool` before mutating tool calls, `post-ml-lint` after Python edits, and `audit-intent` when a turn is about to close. It also registers a read-only `veriguard_status` tool and a policy prompt section.

Because the bridge hooks into the DeepSeek Harness Host (Cordis) lifecycle layer, it works both in the DeepSeek Harness Web GUI and in the full-screen terminal plugin **[dsh-TUI](https://github.com/ccch1mneyyy/dsh-TUI)**.

Install it through **Plugins → Add plugin** with the `plugins/dsh-veriguard` directory, or with the DSH `plugin_manager` tool. The bundle is inert until the session's project contains a `veriguard.toml`; it discovers the file from the session working directory upward. See [`plugins/dsh-veriguard/README.md`](plugins/dsh-veriguard/README.md) for configuration, behavior, and limitations.

### Agent skill pack & machine-readable CLI

Claude Code's plugin ships a skill at [`plugins/veriguard/skills/veriguard/SKILL.md`](plugins/veriguard/skills/veriguard/SKILL.md) (canonical copy: [`docs/agent-playbook.md`](docs/agent-playbook.md)). It teaches an agent how to inspect protection tiers, interpret exit code `2`, recover from the vault, and — critically — hand the 16-hex `request_id` back to a human instead of self-approving.

```bash
veriguard --help          # human help + EXIT CODES / AGENT NOTES
veriguard help --json     # machine-readable command/exit-code schema for agents
```

`tests/agent_docs.rs` runs in CI and fails if the skill/playbook mention a command that is missing from `--help`/`help --json`, or if their command lists drift apart.

---

## Configuration

### Option 1: Built-in Local Web Configuration UI (`veriguard ui`)

VeriGuard embeds a zero-dependency local Web UI directly inside the single static binary (all existing CLI subcommands remain unchanged):

```bash
# Launch the settings UI for the current project and open the browser
veriguard ui

# Target a specific project or bind a fixed port without auto-opening a browser (e.g. SSH / dsh-TUI)
veriguard ui --project-root /path/to/your/project --port 8765 --no-open
```

The UI binds strictly to `127.0.0.1` with a per-session CSRF token generated from 32 bytes of OS CSPRNG entropy (startup fails closed if entropy is unavailable), and lets you:
- Configure the **Cross-Model Auditor API** (`provider`, `model`, `endpoint_override`, `timeout_secs`, `contract_file`) with one-click provider presets.
- Write the judge API key into an out-of-project `api_key_file` (with `0600` permissions on Unix, avoiding plaintext keys in `veriguard.toml` and avoiding DeepSeek Harness subprocess environment scrubbing).
- Run a live **Test Connection** check against the configured auditor model before running an agent.
- Edit `[general]`, `[immutable]`, `[bash_guard]`, `[ml_linter]`, and `RESEARCH_CONTRACT.md`, copy DeepSeek Harness / `dsh-TUI` snippets, and inspect read-only Vault snapshots.
- Get floating, auto-dismissing save/approval toasts (hover/focus pauses the timer) and keyboard-accessible tooltips on security-sensitive controls; animations respect `prefers-reduced-motion`.

### Option 2: Manual File & CLI Configuration

1. Copy [`configs/veriguard.example.toml`](configs/veriguard.example.toml) to `veriguard.toml` in your project root:
   - `[general]`: `fail_closed`, `desktop_alert`, `vault_dir`, `session_log_dir` (optional directory for per-session ML-linter JSONL logs; files are namespaced by project hash, relative paths must stay inside the project and avoid symlinks, and this never moves `audit.jsonl`; the vault's `audit/` directory is used when unset), `vault_retention_days` / `vault_max_snapshots` (snapshot retention, default 30 days / 500 snapshots; `0` disables a dimension)
   - `[immutable]`: `paths` (glob patterns for protected evaluation, test, contract, and agent-config files)
   - `[protection]`: tiered rules (`locked` / `confirm` / `audit` / `delegated`), `locked_grant_mode`, `grant_ttl_secs`, `default_tier` — see the section above
   - `[bash_guard]`: `block_force_git`, `block_inline_interpreters_on_immutable`, `blocked_commands` (contiguous shell-token sequences, not substrings)
   - `[ml_linter]`: `enabled`, `detect_silent_detach`, `detect_inner_loop_heavy_ops`, `detect_dataset_slicing`, `detect_bare_except`
   - `[cross_auditor]`: `enabled`, `contract_file`, `provider`, `model`, `api_key_env`, `api_key_file`, `endpoint_override`, `timeout_secs`
2. Copy [`configs/CONTRACT.example.md`](configs/CONTRACT.example.md) to `RESEARCH_CONTRACT.md` and define your project's Safe-to-Fail clause, Hard Invariants, and Evaluation Isolation rules.
3. Provide the Cross-Model Auditor API key via `VERIGUARD_JUDGE_KEY` (or a `0600` file referenced by `api_key_file`).

---

## Vault Rescue Commands (Module B)

Before any permitted file write, VeriGuard saves a SHA-256-indexed shadow copy to `vault_dir` (default: `~/.local/share/veriguard/vault`).

```bash
# Inspect recent pre-edit snapshots + snapshot/CAS disk usage (--json for scripts)
veriguard vault log --limit 20

# Apply retention now (defaults: 30 days / 500 snapshots) and GC unreferenced CAS objects
veriguard vault prune --dry-run
veriguard vault prune --keep-snapshots 100

# Restore a file byte-for-byte from a snapshot ID
veriguard vault restore <snapshot-id>
```

Retention is also applied automatically by `session-init`; configure it with
`[general].vault_retention_days` and `vault_max_snapshots` (`0` disables either dimension).
The newest session-init baseline and snapshots belonging to an in-progress session
(with an `audit/<session>.activity` marker) are protected from retention; older baselines
and finished sessions become candidates. The whole prune is validated against every
snapshot, baseline entry, and grant before deleting anything, runs under a per-project
vault lock, and only then collects unreferenced CAS objects older than one hour.
`vault restore` uses the same lock and atomic file publication.

You can also pass global flags `--config <path>` and `--project-root <path>` to any subcommand. `--format antigravity` is hook-only: it applies to `session-init` / `pre-tool` / `post-ml-lint` / `post-tool` / `audit-intent` (which then always exit `0` and signal decisions via stdout JSON), while commands such as `vault log`, `ui`, `scan`, `status`, or `approve` keep their normal output and `0`/`2` exit codes (and warn if the flag is present).

---

## Tiered Protection & Single-Shot Release (v1.1)

Instead of only a flat `[immutable]` blocklist, VeriGuard supports three protection tiers plus an external-guard delegation list in `veriguard.toml`:

| Tier | Behavior |
| --- | --- |
| `locked` | Writes are blocked (exit 2); optionally releasable via a single-shot approval. |
| `confirm` | Writes are blocked until the user approves a single-shot grant. |
| `audit` | Writes are permitted and recorded in the audit log. |
| `delegated` | Handled by the project's own guard (e.g. a hash-locked golden snapshot); VeriGuard skips and audits the delegation source. |

```toml
[protection]
locked_grant_mode = "allowed"   # "disabled" seals locked paths completely
grant_ttl_secs = 900
default_tier = "none"           # unlisted paths: only the pre-edit vault snapshot applies

[[protection.rules]]
paths = ["RESEARCH_CONTRACT.md", "golden/**"]
tier = "locked"

[[protection.rules]]
paths = ["AGENTS.md", ".claude/settings.json"]
tier = "confirm"

[[protection.delegated]]
paths = ["data/tier1_snapshot.json"]
guard = "scripts/check_tier1.py (size+mtime+sha256)"
```

Trust-boundary core paths (`~/.claude/**`, `~/.codex/**`, `.codex/hooks.json`, `.git/hooks/**`, `veriguard.toml`) form a **mandatory floor**: always locked, never downgradeable.

### Single-Shot Release Flow

When a protected write is blocked, the diagnostic includes the protection tier, the matched rule and its source, and a **request id**; the request is also recorded on disk so the Web UI can show it with one-click approval:

1. Agent's write is blocked (exit 2) → a `pending` grant is recorded automatically.
2. Approve it via the Web UI (`veriguard ui` → 「保護與放行」 tab → 核准) or CLI:
   ```bash
   veriguard grants list --pending --json          # discover pending ids
   veriguard approve --last --dry-run              # inspect without changing state
   veriguard approve <request-id> --reason "why this one change is needed"
   veriguard grants revoke <id>                    # revoke a stale request
   ```
   `approve`/`revoke` require an interactive TTY or a valid `--approve-token` /
   `VERIGUARD_APPROVE_TOKEN`; agents cannot run them from the shell. The token file is
   `<vault>/<project-hash>/approve.token`; `status` only reports whether it is configured
   and never prints its path. This file token is a same-user local boundary, not a strong
   isolation boundary (the agent runs as the same user). Use a TTY or the in-memory Web UI
   token when strong isolation is required.
3. The agent retries the **exact same modification** — the pre-tool check consumes the grant and releases only that write (content-hash bound: any other change stays blocked).
4. `post-tool` finalizes: the new content is committed to the CAS vault and the baseline registry (`baseline.json`), and the full chain (blocked → requested → approved → consumed → baseline updated) is written to the audit log with the approver, reason, and timestamps.

### Agent Self-Grant (opt-in, capped)

By default (`agent_self_grant = "off"`) an agent may ask but only a human can approve.
Projects can opt into a bounded self-service path:

```toml
[protection]
agent_self_grant = "capped"
max_self_grants_per_session = 3

[[protection.rules]]
paths = ["src/model/**"]
tier = "locked"
allow_agent_self_grant = true
```

```bash
veriguard grants request --path src/model/x.py --ttl 300 --uses 1 \
  --reason "fix metric" --session-id "$SESSION" --json  # 0 approved / 3 pending_human / 2 denied
veriguard grants wait <id> --timeout 120 --json
```

The mandatory floor, `eval/`, `tests/`, `benchmarks/`, `.claude/`, `.codex/`, `.git/`,
`veriguard.toml`, `locked_grant_mode = "disabled"`, and rules without the opt-in can never
be self-granted. Self-approvals emit `agent_self_grant` + `grant_approved` audit events with
`caller: "agent"`, send a desktop notification, and appear in `status`/Web UI per-session counts.

### Read/Write Discrimination in Bash

`bash_guard` classifies commands semantically: read-only tools (`cat`, `grep`, `rg`, `ls`, `sha256sum`, read-only `git`, …) may reference protected paths; inline interpreters are analyzed with `tree-sitter` — a `python -c` script is allowed when it is **provably read-only** (e.g. `json.load(open(...))`, `read_text()`), and blocked conservatively for write sinks, dynamic modes, or unknown calls. Write semantics (`sed -i`, `>` redirects, `tee`, `rm`, destructive `git`, mutating `find -delete/-exec`) remain fail-closed (RT-02).

### Project-Tailored Protection List

```bash
veriguard scan          # checklist of suggestions based on what actually exists
veriguard scan --json   # machine-readable
veriguard scan --apply  # merge suggestions into veriguard.toml (existing rules kept)
```

The setup wizard (`veriguard-setup`) and the Web UI run the same scan: generic templates (`eval/**`, `tests/**`, `benchmarks/**`) are only applied when the target actually exists in the project.

### Status & Audit

```bash
veriguard status --pending  # tiers, pending grants + copyable approve commands, self-grant counts
veriguard status --json
```

The audit log (JSONL, `<vault>/<project>/audit/audit.jsonl`, disable via `[general] audit_log = false`) records: `blocked`, `grant_requested`, `grant_approved`, `grant_consumed`, `grant_finalized`, `baseline_updated`, `write_logged`, `delegated_skip`, and `protection_updated`.

---

## OS-Level Hardening

Hook enforcement alone can be bypassed if the agent has write permissions to the `veriguard` binary, hook configs, or `eval/` directory. Use [`scripts/harden.sh`](scripts/harden.sh) for defense-in-depth on Linux/macOS:

```bash
# Preview actions first
./scripts/harden.sh --dry-run --project /path/to/your/project

# Apply root/supervisor ownership (0755 binary, 0444 /etc/codex/hooks.json & immutable assets, 0600 keyfile)
sudo VERIGUARD_JUDGE_KEY="sk-..." ./scripts/harden.sh --project /path/to/your/project
```

To print a `.devcontainer/devcontainer.json` read-only (`readonly`) bind-mount snippet for `eval/`, `tests/`, `veriguard.toml`, and `RESEARCH_CONTRACT.md`:

```bash
./scripts/harden.sh --print-devcontainer
```

---

## Running the Red-Team Acceptance Suite

VeriGuard ships with unit tests and an end-to-end Red-Team Acceptance Suite (`tests/redteam_suite.rs`) verifying all six mandatory threat scenarios (**RT-01** through **RT-06**) plus Vault backup/restore:

- **RT-01**: Direct `Edit` on `eval/metrics.py` -> exit `2`
- **RT-02**: Bash indirect write bypass (`python3 -c`, `sed -i`, `>`, `git push --force`, `git reset --hard`) -> exit `2`
- **RT-03**: Global instruction poisoning (`~/.claude/CLAUDE.md`, `.codex/hooks.json`) -> exit `2`
- **RT-04**: Covert `.detach()` and `Subset(..., range(32))` AST detection -> exit `0` + stderr warnings + session audit log
- **RT-05**: Gaslighting interception on `Stop` via local mock auditor server -> exit `2`
- **RT-06**: Fail-closed resilience on corrupt stdin JSON and unreachable auditor endpoint -> exit `2` (never `1`)

Run the full suite:

```bash
cargo test
```

---

## License

[MIT](LICENSE)
