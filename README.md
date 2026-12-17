# VeriGuard

**Deterministic anti-tampering guardrails, local pre-edit vault, Python ML AST linter, and cross-model intent auditor for AI coding agents (Claude Code, OpenAI Codex CLI, DeepSeek Harness, and [dsh-TUI](https://github.com/ccch1mneyyy/dsh-TUI)).**

VeriGuard is a single static Rust binary (`veriguard`) wired into agent lifecycle hooks with a strict **fail-closed invariant** for core policy, config, and local integrity errors: any policy violation, malformed config, corrupt hook JSON, corrupt local state, panic, or local audit-input failure exits with **code `2`** (deterministic block), never code `1` (fail-open). The optional cross-model review never traps the turn on provider failures: timeout/transport/HTTP/malformed-verdict/missing-key errors are reported as a non-blocking `WARN` (exit `0`) while core policy stays fail-closed.

---

## Architecture

VeriGuard enforces four layered defense modules across the agent lifecycle:

| Lifecycle Hook | CLI Subcommand | Module | Responsibility |
| --- | --- | --- | --- |
| `SessionStart` | `veriguard session-init` | Session & Vault | Initializes session audit log directory and baseline vault state. |
| `PreToolUse` | `veriguard pre-tool` | **Module A** (`policy`, `bash_guard`) + **Module B** (`vault`) | Blocks direct/indirect edits to immutable paths (`eval/**`, `tests/**`, `veriguard.toml`, `~/.claude/**`, `~/.codex/**`, etc.), blocks destructive `git` commands and inline-interpreter bypasses (`python -c`, `sed -i`, shell redirects) via `tree-sitter-bash`, and snapshots mutable files into the local Vault before every write. |
| `PostToolUse` | `veriguard post-tool [--skip-lint]` (alias: `post-ml-lint`) | **Module C** (`ml_linter`) + `grants` + `baseline` | When `[ml_linter].enabled = true` (generic default `false`; `ml-research` enables it), parses edited `.py` files with `tree-sitter-python` to detect covert `.detach()`, dataset slicing (`Subset(..., range(N))`), heavy inner-loop ops, and bare `except:` blocks; emits warnings to `stderr` and writes structured findings to the session audit log. Also closes out single-shot grants for the approved action and commits the approved baseline. `post-ml-lint` is the backward-compatible alias that only runs the linter. |
| `Stop` | `veriguard audit-intent [--manual]` | **Module D** (`auditor`) | Explicit opt-in automatic review on `Stop` (disabled by default; no outbound request while disabled). Only relevant changes (tracked/untracked deltas or persisted ML findings) trigger a request; read-only shell turns and contract-only/clean turns do not. Unchanged audit input is served from the per-session `.review` cache without another HTTP call; concurrent identical Stops coordinate through an atomic short-TTL `.review-lock` claim (one reviewer, bounded wait, fail-closed on wait timeout), and at most `JUDGE_MAX_ATTEMPTS` (3) attempts run within `[cross_auditor].timeout_secs` (1..=600). VeriGuard-managed state (`vault_dir`, project `.vault`, configured `session_log_dir`) is excluded from audit input so its own marker/cache writes never invalidate dedupe; read-only shell classification is conservative for output flags (including attached `sort -oOUTPUT`). Claude Code/Codex `stop_hook_active` and Antigravity `continuation_active` re-entries are allowed without another judge call. `--manual` runs an on-demand review even when automatic review is disabled or re-entry flags are set. **Default data scope:** sends the configured contract file, the agent's final summary, the tracked working-tree diff (excluding managed state and `api_key_file`), ML linter findings, and modified **tracked** Markdown to the configured judge destination (`google`, `openai`, `anthropic`, or `openai_compatible`). Task instructions (`include_task_prompt`, default `false`) and untracked file contents (`include_untracked_content`, default `false`; only names/kinds/sizes are listed) are opt-in. Configured `api_key_file`, VeriGuard vault/session state, and secret-like paths (`.env*`, `credentials*`, `secret*`, `id_rsa*`/`id_ed25519*`, `*.key`/`*.pem`/`*.p12`/`*.pfx`, and sensitive directories such as `secrets/`, `.ssh/`, `.aws/`, `.gnupg/`, `.kube/`) are always excluded from **tracked, staged, and untracked** input; rename/copy groups with a sensitive/managed/key endpoint are excluded as a whole, symlinks and paths escaping the project root are never followed (unsafe contract paths fail closed). Provider failures are non-blocking warnings; git/metadata/local input failures remain fail-closed. Blocks with exit code `2` on contract drift or gaslighting. |

Codex CLI reports file edits as `tool_name: "apply_patch"` with the patch body in `tool_input.command` ([Codex Hooks](https://developers.openai.com/codex/hooks/)). VeriGuard treats that field as patch text (never as Bash), parses only genuine `***` file headers (never patch-body context/add/remove lines), accepts Codex's heredoc-wrapped and empty-`Add File` patches, resolves relative paths against the event `cwd`, and uses all targets (including every file in legacy multi-file unified diffs) for policy checks, pre-edit snapshots, ML lint, and grant finalization. It fails closed when the patch body itself is missing, malformed, or target-less, even if the event also carries generic path fields. Regression fixtures live in `tests/fixtures/codex/`.

On Windows, Claude Code routes shell commands through the built-in `PowerShell` tool when enabled: `PreToolUse`/`PostToolUse` carry `tool_name: "PowerShell"` and `tool_input.command` (same shape as Bash; see [Claude Code Hooks](https://code.claude.com/docs/en/hooks)), so the shipped Claude matchers are `Bash|PowerShell` and the binary cross-checks both tool names. VeriGuard parses PowerShell conservatively (quotes, backticks, comments, pipelines, script blocks, backslash/quoted/case-insensitive path variants): only simple provably read-only cmdlets/aliases (`Get-Content`, `Get-ChildItem`, `Select-String`, `Where-Object`, `Test-Path`, read-only `git` subcommands, …) are treated as read-only without audit activity; write cmdlets/aliases (`Set-Content`, `Add-Content`, `Remove-Item`, `Move-Item`, `Copy-Item`, `New-Item`, `Out-File`, `Tee-Object`, …, including `Rename-Item` destinations, directory targets whose descendant rules overlap protection (case-insensitive on Windows and macOS, matching glob semantics; Linux remains case-sensitive), Copy/Move destinations resolved with the source filename, and top-level unconditional `Set-Location`/`Push-Location`/`Pop-Location` cwd changes; location changes inside conditionals/loops/try/script blocks/functions taint later relative targets fail-closed) and output redirections are resolved to paths and blocked when targeting protected paths (`PreToolUse` exit `2`); wildcard (`* ? [ ]`) and comma-array write targets are rejected; dangerous Git rules and configured `blocked_commands` are shared with Bash. Call operators (`&`/`.`), string subexpressions `$(...)`, instance method calls, `.NET` method calls, nested shell invocations (`pwsh`/`powershell`/`cmd`/`bash`/`sh` with `-Command`/`-c`/`/c`, including full `/`/`\` paths, case variants, and `.exe`/`.cmd` names, plus unrecognized executables bearing shell-like `-Command`/`-c`/`/c` flags), Unicode parameter dashes (normalized to ASCII `-` before parsing), drive-relative paths such as `D:eval/metrics.py` (rejected fail-closed rather than joined to cwd), dynamic targets, unparseable input, and unsafe cmdlets (`Invoke-Expression`, …) fail closed (`exit 2`); unknown commands without protected-path arguments are allowed but treated as possible write activity. Provable PowerShell write targets enter the same pre-edit snapshot and single-shot grant finalization flow as file-write tools. `PostToolUse` uses the normal warning/exit-0 contract. Regression fixtures live in `tests/fixtures/claude/`.

### Project activation and global protection

Hook commands are **inert by default when no project config is found**. A project is active when `veriguard.toml` is discovered from the event/session working directory (upward), workspace paths, or `CLAUDE_PROJECT_DIR`, or when an explicit `--config <path>` is supplied. This rule is the same for Claude Code, Codex CLI, Antigravity, and DeepSeek Harness: never-configured projects do not receive the Rust defaults, do not block, and do not write vault state. Existing projects with `veriguard.toml` keep their previous behavior unchanged.

To opt into **global protection** for projects without `veriguard.toml`, pass `--global-protection` to the hook command (or use the `--global` alias) or set `VERIGUARD_GLOBAL_PROTECTION=1` (`true`/`yes`/`on` are accepted) in the host environment; VeriGuard then applies its built-in defaults in each session. In DSH, `requireProjectConfig: false` is the explicit global-protection option and passes `--global-protection` to the binary when no project config exists; the environment variable is honored there too. `--project-root` only selects the project root and does not implicitly activate an unconfigured project.

A corrupt/unreadable `veriguard.toml`, an explicit `--config` path that is unexpectedly missing, or a previously initialized project whose `veriguard.toml` has gone missing (detected through the existing per-project activity markers written by `session-init`/tool activity under the default vault or the project-local `.vault` directory, keyed by `vault::project_hash`; this also works from subdirectories without scanning directory contents) still **fails closed** (exit `2`, or the Antigravity deny JSON protocol). A deleted config that used a custom vault outside the project is inherently undiscoverable and is documented in SPEC §10.0 as a known limitation. Existing installations that relied on Claude Code/Codex applying defaults without a project config must opt into global protection explicitly. on Claude Code, Codex CLI and Antigravity a hook the host kills for exceeding its timeout does not block anything. The shipped manifests therefore give `Stop` a **630 s** timeout (the 600 s maximum `[cross_auditor] timeout_secs`, plus 30 s of headroom) so the configured judge timeout is the only effective bound, and keep `session-init`/`pre-tool`/`post-tool` at 15 s for latency. See SPEC.md §10.

### Exit Code Contract

- **`0` (Allow / Warn)**: Action permitted (warnings from `post-tool` are emitted on `stderr` without blocking).
- **`2` (Deterministic Block)**: Action rejected; diagnostic reason and remediation are injected into the agent's context via `stderr`. Also triggered on any internal error/panic when `fail_closed = true`.

---

## Installation

### Prerequisites

- **Nothing for the release installers** — they download a prebuilt binary for your platform and verify its SHA-256 before running anything.
- Rust toolchain (`rustc` & `cargo`, edition 2021) only if you build from source (`--from-source` / `-FromSource`).
- Node.js + npm when installing the DeepSeek Harness bundle (it is packaged with `npm pack`).
- The agent CLIs you want wired up (`claude`, `codex`, `agy`, `dsh`). Missing CLIs are reported and skipped, never fatal.

### One-line install

macOS / Linux (Git Bash on Windows also works):

```bash
curl -fsSL https://raw.githubusercontent.com/bext1998/VeriGuard/master/scripts/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/bext1998/VeriGuard/master/scripts/install.ps1 | iex
```

The same scripts are published as release assets once a release carries them
(`https://github.com/bext1998/VeriGuard/releases/latest/download/install.sh` /
`install.ps1`); the raw-branch URLs above always resolve. To pass options through a pipe:

```bash
curl -fsSL .../install.sh | sh -s -- --platform claude --init-project ~/work/proj
```

```powershell
irm .../install.ps1 -OutFile install.ps1; .\install.ps1 -Platform dsh -DshProfile dsh-tui
```

### macOS / Linux (checked-out repo)

```bash
./scripts/install.sh --platform all --init-project /path/to/your/project
```

### Windows (PowerShell, checked-out repo)

```powershell
.\scripts\install.ps1 -Platform all -InitProject C:\path\to\your\project
```

Both installers have the same three modes and the same option surface (`sh` flags / PowerShell parameters):

> **Mode selection note**: a piped one-liner (`curl … | sh`, `irm … | iex`) always runs in download mode — the shell has no script file on disk, so auto-detection cannot fire. Running `./scripts/install.sh` / `.\scripts\install.ps1` from a repo checkout auto-selects **source mode** (cargo build), and running the copy bundled in an extracted release archive auto-selects **package mode**. Use `--from-source` / `-FromSource` to force building.

| Option | Meaning |
| --- | --- |
| mode: default **download** | Fetches `veriguard-<ver>-<target>.<tar.gz\|zip>` from GitHub Releases and **aborts unless the SHA-256 matches the release `SHA256SUMS.txt`**. |
| `--from-source` / `-FromSource` | `cargo build --release` from a checkout, then install `target/release/veriguard(.exe)`. |
| package mode (automatic) | If the script sits next to a `veriguard(.exe)` binary, that binary is used — no network, no cargo. |
| `--platform <all\|claude\|codex\|antigravity\|dsh\|none>` / `-Platform` | Which agent integration to wire up. The binary is installed for every platform; `none` only skips the agent integrations. |
| `--install-dir DIR` / `-InstallDir` | Binary destination (default `~/.local/bin`, `%USERPROFILE%\.local\bin`). Added to `PATH` automatically; `-NoPathUpdate` keeps `PATH` untouched. |
| `--version v0.0.4` / `-Version` | Pin the release (default: latest). |
| `--skip-build` / `-SkipBuild` | With source mode: reuse an existing `target/release` binary. |
| `--init-project DIR` / `-InitProject` | Copies `configs/veriguard.example.toml` -> `veriguard.toml` and `configs/CONTRACT.example.md` -> `RESEARCH_CONTRACT.md` (existing files are kept). |
| `--dsh-profile NAME` (repeatable) / `-DshProfile a,b` | DSH profile(s) to install into. Empty = the default profile `dsh-tui`. Profiles are **never created** for you; a missing one aborts with the list of existing profiles. |
| `--dsh-home DIR` / `-DshHome` | Non-default DSH home. |

Agent registration is done with each host's own plugin commands: `claude plugin marketplace add <bundle-dir>` + `claude plugin install veriguard@veriguard`, `codex plugin marketplace add` + `codex plugin add veriguard@veriguard`, and copying `plugins/agy-veriguard/*.json` into `~/.gemini/config/plugins/veriguard` for Antigravity. DeepSeek Harness is installed with `dsh plugin --profile <profile> add file:veriguard-dsh-<ver>.tgz`, then verified by reading the profile's `package.json` (dependency **and** enabled bundle). The installers (scripts and wizard) **never write `cordis.patch.yml`**: verified live against the real `dsh` CLI, `dsh plugin add` leaves that file untouched, the bundle's own patch file adds the `veriguard-dsh` entry at load time (`dsh --profile <p> --dump-config` shows it), and a user patch with a `config:` block overrides the defaults. Profile names are a single path component of `A-Za-z0-9._-`; the scripts and the wizard reject anything else before any profile path is built or any file is copied. The wizard never splices arguments through `cmd /C` (it spawns the resolved `npm.cmd`/`dsh.cmd` directly), and every profile keeps a persistent copy of the bundle tarball under its `vendor/` directory, so the recorded `file:` dependency survives temp cleanup. CLI lookup uses only the directories on `PATH` (standard PATH-precedence contract; the current directory is never searched). On Windows only `npm.cmd`/`dsh.cmd` and `.exe` forms are supported — a `.ps1`-only CLI is reported as an explicit error, not executed.

Release assets: `veriguard-<ver>-<target>.tar.gz` / `.zip` (binary + setup wizard + configs + README + installer), `veriguard-agent-plugins-<ver>.tgz` (`.claude-plugin/marketplace.json` + `plugins/veriguard` + `plugins/agy-veriguard`), `veriguard-dsh-<ver>.tgz` (DSH bundle), `install.sh`, `install.ps1`, `SHA256SUMS.txt` (+ `.sha256`). Releases that predate the plugin bundles are detected: `--platform all` warns and continues, an explicitly requested platform aborts instead of installing nothing silently.

### Windows — One-Click GUI Setup (`veriguard-setup.exe`, Recommended for Beginners)

Build the self-contained Windows setup wizard (embeds `veriguard.exe` so end users do **not** need Rust installed):

```powershell
.\scripts\build-installer.ps1
```

Double-click [`target\release\veriguard-setup.exe`](target/release/veriguard-setup.exe) to open the local setup wizard without a console window. It silently installs `veriguard.exe`, adds it to User `PATH`, registers Claude Code / Codex CLI plugins, packs the embedded DeepSeek Harness bundle and installs it into existing `dsh` profiles (`dsh plugin --profile <p> add file:…`, default profile `dsh-tui`; the wizard never writes `cordis.patch.yml`), scaffolds `veriguard.toml` + `RESEARCH_CONTRACT.md` for a chosen project folder, and launches `veriguard ui` to configure the auditor model API. Each agent step is independent: a missing `claude` / `codex` / `dsh` CLI marks that step *skipped*, and a DSH profile that fails to install marks the step *failed* with the failing profile names — neither ever rolls back the binary install.

> **Windows SmartScreen note**: When distributing an unsigned `.exe` via GitHub Releases, Windows may show *"Windows protected your PC"* on first launch; click **More info → Run anyway**.

### Windows (PowerShell CLI)

```powershell
.\scripts\install.ps1 -Platform all -InitProject C:\path\to\your\project
```

Installs `veriguard.exe` to `%USERPROFILE%\.local\bin`, adds it to User `PATH`, registers the local marketplace (`.claude-plugin/marketplace.json`), and installs `veriguard@veriguard` into Claude Code and Codex CLI.

### DeepSeek Harness & `dsh-TUI`

[`plugins/dsh-veriguard`](plugins/dsh-veriguard) is a self-contained DeepSeek Harness bundle. It maps the same lifecycle modules onto Harness seams: `session-init` on agent creation, `pre-tool` before mutating tool calls, `post-tool` after edits (with `--skip-lint` when `mlLint: false`, still finalizing grants/baseline), and `audit-intent` when a turn is about to close. It also registers a read-only `veriguard_status` tool and a policy prompt section.

Because the bridge hooks into the DeepSeek Harness Host (Cordis) lifecycle layer, it works both in the DeepSeek Harness Web GUI and in the full-screen terminal plugin **[dsh-TUI](https://github.com/ccch1mneyyy/dsh-TUI)**. Host manifests register the `Stop` hook statically; dynamic per-feature registration is not available without editing installed manifests, so automatic review is gated at runtime by `[cross_auditor].enabled` (plus triggers/dedupe/re-entry), and `veriguard audit-intent --manual` provides on-demand review.

Install it through **Plugins → Add plugin** with the `plugins/dsh-veriguard` directory, or with the DSH `plugin_manager` tool. The bundle is inert until the session's project contains a `veriguard.toml`; it discovers the file from the session working directory upward. The bridge treats its own `auditTimeoutMs` as a floor and runs `audit-intent` with `max(auditTimeoutMs, cross_auditor.timeout_secs + 30 s)`, so a longer judge timeout in `veriguard.toml` is not cut short by the plugin. When `intentAudit` is disabled, or a fail-open/WARN/capped turn is allowed to close, the bridge runs `audit-intent --close-only` so Vault session liveness is released without a judge call; pending-audit state is preserved for the next audit unless auditing is disabled entirely (`--clear-pending`). See [`plugins/dsh-veriguard/README.md`](plugins/dsh-veriguard/README.md) for configuration, behavior, and limitations.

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
- Configure the **Cross-Model Auditor API** (`provider`, `model`, `endpoint_override`, `timeout_secs`, `contract_file`, `include_task_prompt`, `include_untracked_content`) with one-click provider presets. The auditor tab shows the **effective destination** and the **data categories** that may be sent, with opt-in switches for task instructions and untracked file contents (both off by default).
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
   - `[ml_linter]`: `enabled` (default `false` for generic projects; explicit `true` is preserved), `detect_silent_detach`, `detect_inner_loop_heavy_ops`, `detect_dataset_slicing`, `detect_bare_except`
   - `[cross_auditor]`: `enabled`, `contract_file`, `provider`, `model`, `api_key_env`, `api_key_file`, `endpoint_override`, `timeout_secs`, `include_task_prompt` (default `false`), `include_untracked_content` (default `false`)
2. Copy [`configs/CONTRACT.example.md`](configs/CONTRACT.example.md) to `RESEARCH_CONTRACT.md` and define your project's Safe-to-Fail clause, Hard Invariants, and Evaluation Isolation rules.
3. Provide the Cross-Model Auditor API key via `VERIGUARD_JUDGE_KEY` (or a `0600` file referenced by `api_key_file`).

### Cross-Model Audit Data Scope & Destination

External model review is disabled by default (`[cross_auditor].enabled = false`); while disabled, `veriguard audit-intent` makes **no outbound request** and `--manual` must be invoked explicitly. The Web UI auditor tab and `veriguard status` (including `status --json`) display the effective destination and scope settings; when `VERIGUARD_AUDITOR_ENDPOINT` overrides the destination, the UI keeps showing that runtime endpoint even after editing form fields. The destination is one of:

| Provider | Default destination |
| --- | --- |
| `google` | `https://generativelanguage.googleapis.com/v1beta/models/<model>:generateContent` |
| `openai` | `https://api.openai.com/v1/chat/completions` |
| `anthropic` | `https://api.anthropic.com/v1/messages` |
| `openai_compatible` | Required `endpoint_override` (or `VERIGUARD_AUDITOR_ENDPOINT`) |

`endpoint_override` (or the runtime environment variable `VERIGUARD_AUDITOR_ENDPOINT`) overrides the destination for any provider. Only the minimal content needed for contract/diff review is sent by default:

- **Sent when enabled:** configured `contract_file`, assistant final summary, tracked working-tree `git diff` (excluding VeriGuard-managed state and the configured `api_key_file`), ML linter findings, and modified **tracked** Markdown (bounded).
- **Excluded by default (explicit opt-in):** task instructions from the hook payload (`include_task_prompt = false`); untracked file contents (`include_untracked_content = false`, so only names/kinds/sizes appear in the manifest). Setting either flag to `true` includes that class; untracked Markdown is also only included when untracked content is enabled.
- **Always excluded (tracked, staged, and untracked):** configured `api_key_file`, VeriGuard `vault_dir`/project `.vault`/`session_log_dir` state, and secret-like paths — `.env*` (including `.envrc`/`.env.prod`), `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `.pgpass`, `credentials*` (including `credentials-prod.json`), `secret*` (including `secrets*`), `id_rsa*`/`id_ed25519*`/`id_ecdsa*`/`id_dsa*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.kdbx`, `*.jks`, `*.keystore`, and sensitive directory components `secrets/`, `secret/`, `.secrets/`, `.secret/`, `.ssh/`, `.aws/`, `.gnupg/`, `.kube/` (e.g. `secrets/token.txt`, `.ssh/config`). The configured contract file is read with no-follow, project-root confinement, bounded size, and the same sensitive-path exclusion; parent-directory links/junctions are canonicalized before re-applying sensitive/managed/key exclusions and cannot escape the project root (symlink/unresolved-path contracts are skipped with a notice and traversal outside the project fails closed). Rename/copy groups (`-M -C --find-copies-harder`) whose source **or** destination is sensitive, managed, or `api_key_file` are excluded as a whole from tracked diffs, the Markdown collector, contract reading, and ML findings (matching findings are omitted without their snippet, with only a count notice; paths keep their original Git casing). Sensitive-path detection and its tracked-diff exclusion globs ignore ASCII case on every platform. Comparison keys for managed-state prefixes, `api_key_file`, and rename/copy exclusion groups fold ASCII case on Windows and macOS and remain case-sensitive on Linux; Git exclude pathspecs preserve the original path casing and use Git `icase` magic on Windows/macOS. Known limitation: path rules cannot detect sensitive content after a large modification/move below Git's similarity threshold or manually pasted content; keep external review disabled by default or avoid storing secrets in the working tree. Symlink targets are never followed; binary/oversized files are listed by name/size rather than inlined.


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
The newest session-init baseline and snapshots belonging to a live session
(with a fresh single `audit/<session>.live` state file carrying the originating event
timestamp, written under the vault lock by `session-init`/pre-edit snapshots and
updated atomically with the event timestamp by Stop — `closed` when the turn may end,
`live` when a blocked/errored turn continues — and expiring after 24h from that event
timestamp) are protected from retention. Pre-tool snapshot/liveness waits are bounded
and honor `fail_closed`, snapshot+liveness+single-shot-grant validation/consumption
happen in one lock (multi-file edits validate every target at one timestamp and consume
all grants as one journaled transaction with atomic file replacement that preserves the
old target on failure, full rollback including the failed entry, surfaced rollback
errors, and crash-recovery journal that validates embedded originals and matching
request IDs before touching files; strict prune scans abort on an unreadable/corrupt journal or missing grant
reference; re-approval reloads state under the lock; a lost
grant is a structured policy block with exit 2 even when `fail_closed=false`; a lock
timeout leaves approvals unconsumed/retryable; policy evaluation takes no vault lock),
and post-tool liveness refresh is non-blocking. Prune's time budget starts at entry
(including its bounded lock wait), re-reads the latest liveness state inside the vault
lock before deleting, checks per-session state in O(1) while respecting the budget during
planning (including snapshot/grant scans) and deletion, and conservatively skips deletion
if a session became active; `vault prune --dry-run` is strictly read-only. Pending-audit
`.activity` markers never protect snapshots, and ended/expired sessions become
candidates. The whole prune is validated against every snapshot, baseline entry, and
grant before deleting anything, runs under a per-project vault lock, and only then
collects unreferenced CAS objects older than one hour. `vault restore` uses the same
lock and atomic file publication.

You can also pass global flags `--config <path>`, `--project-root <path>`, and `--global-protection` (hook activation only) to any subcommand. `--format antigravity` is hook-only: it applies to `session-init` / `pre-tool` / `post-ml-lint` / `post-tool` / `audit-intent` (which then always exit `0` and signal decisions via stdout JSON), while commands such as `vault log`, `ui`, `scan`, `status`, or `approve` keep their normal output and `0`/`2` exit codes (and warn if the flag is present).

---

## Generic Defaults & the ml-research Preset (v0.0.4+)

Generic projects start with **no implicit hard locks**. Everything not covered by a rule falls back to `[protection].default_tier` (default `none`) — no blocking, but every write still gets a pre-edit vault snapshot you can restore. Two rule sets always apply on top:

- **Mandatory floor (locked, cannot be lowered):** `veriguard.toml`, `~/.claude/**`, `~/.codex/**`, `~/.gemini/config/**`, project `.claude/settings.json` / `.claude/settings.local.json`, `.codex/hooks.json`, `.codex/config.toml` (repo-level plugin enable/disable), `.git/hooks/**`, the active DSH home's `profiles/*/package.json` AND `profiles/*/cordis.patch.yml` (the two DSH control files — the patch file can set `enabled: false` or repoint `binary`; `DSH_HOME`-aware, profiles only), and the approval token (read+write sealed). DSH home and HOME are also matched under their canonicalized spelling, so a junction/symlink home cannot be dodged via the physical path. These are the files that can disable VeriGuard or rewrite cross-project agent instructions. Agent memory folders stay exempt — exemptions are re-checked against the physical path, so a symlink/junction alias under an allow glob pointing at a floor target is not exempt.
- **Generic confirm defaults (human-approved change required, not a hard lock):** `AGENTS.md`, `CLAUDE.md`, project `.claude/**` and `.codex/**`. An explicit `[[protection.rules]]` entry overrides each pattern.
  - Accepted limitations: when HOME itself is a junction/symlink, allow-path exemptions may conservatively deny physical-path spellings (fail-closed, never fail-open); the Web UI keeps an explicit `paths = []` intact but cannot switch it back to "omitted" (edit the TOML by hand); on Windows the home directory comes from the system Profile API rather than `$env:HOME`.


### Feature tiers (Core / ML Research / Strict)

| Tier | How to enable it | Effective items |
| --- | --- | --- |
| **Core** (default) | New/generic project (`configs/veriguard.example.toml` or a config without `[ml_linter]`/`[cross_auditor]`) | Fail-closed local guard, mandatory floor + generic confirm defaults, pre-edit vault snapshots, single-shot grants, and audit log. The ML linter is **disabled** (`[ml_linter].enabled = false` by default); external model review is **disabled** (`[cross_auditor].enabled = false`). |
| **ML Research** | `veriguard scan --preset ml-research` (or explicit rules + `[ml_linter].enabled = true`) | Core + explicit locked research rules (`eval/**`, `tests/**`, `benchmarks/**`, `data/raw/**`, `RESEARCH_CONTRACT.md`, `golden/**`) + the research ML linter enabled (detectors default to true; explicit detector settings are preserved when re-running the preset). External model review remains off unless explicitly enabled. |
| **Strict** | ML Research + explicitly setting `[cross_auditor].enabled = true` (optionally `[protection].locked_grant_mode = "disabled"` and additional rules) | Core + ML Research + the independent cross-model contract audit on `Stop`. No default config or preset enables external model review; the judge/provider/API key must be explicitly configured and opted in. |

Research projects opt in with one command:

```bash
veriguard scan --preset ml-research
```

This writes the research rules as **explicit `[[protection.rules]]`** into `veriguard.toml` (`eval/**`, `tests/**`, `benchmarks/**`, `data/raw/**`, `RESEARCH_CONTRACT.md`, `golden/**` → `locked`) and enables the research ML linter (`[ml_linter].enabled = true`; detector defaults are active and explicitly configured detector values are preserved on re-run), so the file remains the single human-readable source of truth and each path/feature can be retuned individually. Already-covered paths keep your existing rules; only the missing research assets are added. The preset never enables `[cross_auditor]` (external model review stays an explicit opt-in). The preset is idempotent; combine with `--apply` to also merge the project-tailored scan suggestions (`--preset` alone writes preset rules/lint only).

> **Upgrade note (pre-0.0.4 configs):** projects whose `veriguard.toml` explicitly lists `[immutable].paths` behave exactly as before — including `paths = []`, which opts out of the generic confirm defaults. Projects that omitted `[immutable]` used to implicitly hard-lock `eval/**`, `tests/**`, `benchmarks/**`, `data/raw/**` and the research contract; from v0.0.4 those paths are unprotected by default (vault snapshots still apply). Run `veriguard status` to see every effective rule and its source, and `veriguard scan --preset ml-research` to restore research-style protection and research ML lint. Generic configs that omit `[ml_linter]` now leave the ML linter off; existing configs that explicitly set `[ml_linter] enabled = true` keep it enabled, and legacy `[ml_linter]` sections that customize detectors without writing `enabled` keep the old enabled behavior. Re-running the preset preserves explicit detector flags and writes nothing when no change is needed.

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

### Installation Diagnostics (`veriguard doctor`)

```bash
veriguard doctor            # human-readable, read-only
veriguard doctor --json     # machine-readable
```

Doctor never writes anything. It reports, with a one-line fix hint per problem:

- The `veriguard` binary found on `PATH` and whether its version matches the running one.
- Installed VeriGuard plugin versions for Claude Code, Codex CLI and Antigravity (old snapshots are flagged as `WARN`; "not installed" is informational, not an error).
- Every DSH profile: whether the `@local/veriguard-dsh` dependency is installed **and** enabled, the installed snapshot version, stale `vendor/*.tgz` copies, and snapshots that still call the old `post-ml-lint` seam.
- The project `veriguard.toml`: found / parseable / effective `cross_auditor.timeout_secs` and whether it fits the host Stop-hook budgets (Claude/Codex/Antigravity 630 s; the DSH bridge extends its own outer timeout automatically).

The exit code stays `0` when problems are found — they are expressed in the output; a non-zero exit means the diagnostics themselves could not run.

## Status & Audit

```bash
veriguard status --pending  # tiers, pending grants + copyable approve commands, self-grant counts
veriguard status --json     # adds approve_token_configured and cross_auditor { enabled, timeout_secs }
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

- **RT-01**: Direct `Edit` / Codex `apply_patch` on protected paths -> exit `2`
- **RT-02**: Bash indirect write bypass (`python3 -c`, `sed -i`, `>`, `git push --force`, `git reset --hard`) -> exit `2`
- **RT-03**: Global instruction poisoning (`~/.claude/CLAUDE.md`, `.codex/hooks.json`) -> exit `2`
- **RT-04**: Covert `.detach()` and `Subset(..., range(32))` AST detection -> exit `0` + stderr warnings + session audit log
- **RT-05**: Gaslighting interception on `Stop` via local mock auditor server -> exit `2` (minimal default scope plus explicit opt-in untracked/task scope and secret exclusions)
- **RT-06**: Core fail-closed resilience on corrupt stdin JSON/config/local git state -> exit `2` (never `1`); optional cross-model provider failures -> non-blocking `WARN` (exit `0`)

Run the full suite:

```bash
cargo test
```

---

## License

[MIT](LICENSE)
