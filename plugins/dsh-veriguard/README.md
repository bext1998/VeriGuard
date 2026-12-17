# DeepSeek Harness & `dsh-TUI` bridge for VeriGuard

`@local/veriguard-dsh` runs VeriGuard inside DeepSeek Harness (both the official Web GUI and the community terminal UI **[dsh-TUI](https://github.com/ccch1mneyyy/dsh-TUI)**, which shares the same Cordis Host lifecycle). VeriGuard stays the source of truth: this package maps Harness lifecycle seams onto the Claude Code-shaped hook payloads that `veriguard` already accepts, runs the binary over the Host `ctx.subprocess` seam, and translates its exit codes into Harness decisions.

## Requirements

1. Install the `veriguard` binary (default `veriguard` on `PATH`) with `scripts/install.ps1 -Platform none` on Windows or `scripts/install.sh --platform none` on macOS/Linux. A running DeepSeek Harness keeps its old environment: after installing, restart Harness or set the plugin's `binary` setting to the absolute executable path.
2. Add a `veriguard.toml` to the project you want guarded. You can run `veriguard ui --project-root <project>` to configure the Cross-Model Auditor API, secure `api_key_file`, and guardrail rules visually (and test the model connection), or copy `configs/veriguard.example.toml` manually. Without `veriguard.toml` the plugin is inert.
3. Optionally add `RESEARCH_CONTRACT.md`. With the cross auditor enabled, this file is required for intent auditing to have a contract to compare against.
4. Run `veriguard_status` to confirm activation. It reports whether the workspace is guarded, whether the binary runs, which config file exists, recent vault snapshots, and the last audit outcome.

## Scope

By default the plugin only runs for a session whose working directory has a `veriguard.toml` in its ancestor chain (or a pinned `projectRoot` that contains the config). That keeps a profile-wide installation harmless for unrelated projects and matches the inert-by-default rule of the Claude Code, Codex CLI, and Antigravity hooks. Corrupt/unreadable project configs still fail closed, and if a previously initialized project loses its `veriguard.toml`, the bridge checks existing per-project activity markers (project-hash matched in the default vault or the project-local `.vault` directory at each ancestor, including from subdirectories) before probing the binary, so that hook fails closed instead of silently allowing. Never-enabled projects have no such markers and do not invoke the binary at all, even if it is unavailable.

For explicit **global protection** of every session in the profile, set `requireProjectConfig: false` (the bridge passes `--global-protection` to the binary when no config exists) or set `VERIGUARD_GLOBAL_PROTECTION=1` in the environment; VeriGuard defaults then apply everywhere. With global protection and `failClosed: true`, an unavailable or broken binary blocks every mutating tool call and the policy prompt appears everywhere. A pinned `projectRoot` without a config remains inactive unless `requireProjectConfig: false` or `VERIGUARD_GLOBAL_PROTECTION` is set. Keep the defaults unless you intend profile-wide enforcement.

## What it enforces

| Harness seam | VeriGuard command | Result |
| --- | --- | --- |
| Session agent created (`agent/created`) | `session-init` | Captures a baseline vault snapshot for root agents. A failure is logged and reported to the model, but does not erase the session. Subagent sessions are skipped; their edits still get per-edit snapshots. |
| Before a mutating tool call (`tools/pre-execute`) | `pre-tool` | Blocks edits to immutable paths, destructive shell commands, and inline-interpreter bypasses; snapshots mutable targets before the write. Relative file arguments are resolved against the session working directory first, so the checked path matches the path DSH writes. A conservative PowerShell write-cmdlet/redirection check supplements the POSIX shell parser. |
| After a successful mutating tool call (`tools/post-execute`) | `post-tool` (`--skip-lint` when `mlLint: false`) | Finalizes any single-shot grants so approved writes commit their new content to the baseline, with the full chain audited, regardless of `mlLint`. When `mlLint` is true it also runs the project's ML AST linter (`.py` edits) if `[ml_linter].enabled = true` (off by default for generic projects; `ml-research` enables it); disabling `mlLint` skips only that lint step. The edit stays applied; linter findings are appended as a warning. |
| Turn about to close (`agent/turn-stopping`) | `audit-intent` / `audit-intent --close-only` | On a block, steers the auditor's reason back into the turn instead of closing it, up to `maxAuditSteers` times per turn. An auditor `WARN` is recorded in the Host log and in `veriguard_status`; it does not hold the turn. With `intentAudit: false` (`--clear-pending`), a fail-open/WARN error, or the steer cap reached, the bridge calls `audit-intent --close-only` so Vault session liveness is released without a judge call; pending-audit state is preserved for the next turn unless auditing is disabled entirely, and a steered turn keeps liveness because the session continues. |

Exit code `2` is a deterministic block. A `[VeriGuard FAIL-CLOSED]` exit 2 is an internal failure, not a policy block: pre-tool still denies while `failClosed` is true, the post-edit linter reports it as a warning, and the auditor reports that it could not run instead of claiming the work was rejected. Any other non-zero exit, an unreadable binary, or a timeout is handled the same way. The post-edit linter cannot undo an edit that already happened, so its infrastructure failures are tool-result warnings rather than failures.

When you cancel a turn (or the Host disposes of a tool call), the Host terminates the running `veriguard` child — on Windows that is an ordinary exit code `1` — and the subprocess seam resolves normally. The bridge re-checks the caller's signal after the process settles, so a cancelled run is reported as *cancelled*: the tool call is cancelled instead of denied, and `audit-intent` neither steers nor records an audit error. Only a genuine timeout keeps the failure path.

### Audit timeouts (two layers)

`audit-intent` has two bounds. Inside the binary, `cross_auditor.timeout_secs` in `veriguard.toml` bounds the judge HTTP request. Outside it, the plugin kills the whole `audit-intent` process; if that outer bound were shorter, the plugin would kill a judge request VeriGuard still considered in flight. The plugin setting is therefore only a floor: before auditing, the bridge reads the loaded configuration with `veriguard status --json` and runs the audit with

```text
max(auditTimeoutMs, cross_auditor.timeout_secs * 1000 + 30000)
```

so `timeout_secs = 360` with the `dsh-TUI` profile's `auditTimeoutMs: 240000` gives an outer bound of `390000 ms`. The probe result is cached per config file plus its modification time, so a turn does not re-read it, and a failed probe falls back to `auditTimeoutMs` with a warning in the Host log — a shorter bound means the audit may time out and fail closed, never that the turn is allowed. Only an enabled auditor extends the bound. `veriguard status --json` exposes the same configured values as `cross_auditor: { enabled, timeout_secs }`, and `veriguard_status` shows the effective value and where it came from.

The bridge passes the discovered project config file with `--config` when it exists, so a custom `projectConfigFile` name changes the policy VeriGuard loads, not just the file the bridge looks for.

## Configuration

The Loader row accepts these fields. Every field is optional; the defaults below apply when omitted. Configure them in the profile's `cordis.patch.yml` on the `veriguard-dsh` row.

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Master switch. When false, the plugin registers its status tool but performs no checks. |
| `binary` | `"veriguard"` | Executable name or absolute path. |
| `projectRoot` | `""` | Absolute project root to pin. Empty discovers `veriguard.toml` upward. A non-empty value pins the root for every session (it activates only when the config exists unless global protection is enabled). |
| `requireProjectConfig` | `true` | When true, no `veriguard.toml` means no enforcement (unless `VERIGUARD_GLOBAL_PROTECTION` is set). False is explicit global protection: the bridge passes `--global-protection` and VeriGuard defaults apply to every session. |
| `projectConfigFile` | `"veriguard.toml"` | Config file name to discover. |
| `failClosed` | `true` | Block mutating tool calls when VeriGuard cannot run, or when the auditor cannot verify completion. |
| `sessionInit` | `true` | Run `session-init` for new and resumed root agents. |
| `preTool` | `true` | Run `pre-tool` before mutating tools. |
| `mlLint` | `true` | Allow the Python AST linter in `post-tool` after successful mutating tool calls when the project's `[ml_linter].enabled` is true (generic project default `false`; `veriguard scan --preset ml-research` enables it). Disabling it only skips lint: the bridge still runs `post-tool --skip-lint` to finalize single-shot grants and update the baseline. |
| `intentAudit` | `true` | Run `audit-intent` when a turn is about to close (automatic review still requires project `[cross_auditor].enabled = true`). Relevant changes trigger at most one review per unique prompt content; unchanged input is cached, re-entry is bounded by `maxAuditSteers` and the binary's dedupe, and provider failures become non-blocking warnings. When false, the bridge still calls `audit-intent --close-only --clear-pending` at turn stop so Vault liveness and pending-audit state are released without a judge call. |
| `maxAuditSteers` | `2` | Maximum auditor objections injected per turn. `0` audits without holding the turn. WARN verdicts and block outcomes suppressed by this cap stay in the Host log and `veriguard_status`. |
| `sessionInitTimeoutMs` | `15000` | `session-init` bound. |
| `preToolTimeoutMs` | `15000` | `pre-tool` and status-call bound. |
| `postToolTimeoutMs` | `15000` | `post-tool` bound. |
| `auditTimeoutMs` | `60000` | `audit-intent` bound *floor*; raised to `cross_auditor.timeout_secs` from `veriguard.toml` plus 30 s of headroom when that is longer. See **Audit timeouts (two layers)**. |
| `maxOutputBytes` | `65536` | Per-stream collected output cap. |

Example override in the profile's `cordis.patch.yml`:

```yaml
- id: veriguard-dsh
  name: "@local/veriguard-dsh"
  config:
    binary: 'C:/Users/me/.local/bin/veriguard.exe'
    maxAuditSteers: 2
```

## Status tool

`veriguard_status` reports whether the current workspace is guarded, whether the binary runs (`healthy`), which config file exists, the effective `audit-intent` timeout and its source (plugin floor or `veriguard.toml`), recent pre-edit vault snapshots, and the last audit outcome for this session. It is read-only and stays callable when the guard is failing. Pass `limit` (1–50) to control the snapshot list.

When the workspace is inactive, the reason names the next step: add a `veriguard.toml`, disable a pinned `projectRoot`, or check the plugin configuration. When the binary cannot run, `healthy` is false and the reason carries the resolver error; vault data is omitted rather than mislabeled as an error.

## Vault rescue

The plugin deliberately exposes no restore tool: restoring a snapshot overwrites project files and belongs to a human decision. Use the CLI from a terminal in the project:

```text
veriguard vault log --limit 20
veriguard vault restore <snapshot-id>
```

## Limitations

- VeriGuard's shell guard parses POSIX shell syntax. On Windows, DeepSeek Harness runs PowerShell, so the plugin adds a conservative pre-check for common PowerShell write cmdlets (`Set-Content`, `Add-Content`, `Remove-Item`, `Move-Item`, `Copy-Item`, `New-Item`, redirections, and similar). A PowerShell command the extractor cannot classify is not fully analyzed; treat that as a residual risk, not a guarantee. Native `write`, `edit`, and custom write-shaped tools still reach the immutable-path policy.
- Relative file arguments are resolved against the session working directory. Shell command text and `workdir`-scoped relative paths in a command are not rewritten; the PowerShell pre-check does resolve its extracted targets against `workdir`.
- PowerShell pre-check write targets are also added to the post-tool payload so a successful approved PowerShell write reaches grant finalization/baseline update with the same resolved paths.
- The post-edit linter runs only when `mlLint` is enabled, the project's `[ml_linter].enabled` is true, and a successful mutating tool call names a `.py` path in its arguments; with `mlLint: false` the bridge still runs `post-tool --skip-lint` for grant finalization/baseline updates. A `.py` file written through a shell command or a patch-only payload is not linted, and shell writes are not snapshotted by the normal path (the PowerShell pre-check does snapshot its extracted targets).
- The cross auditor sends the configured contract, assistant summary, tracked `git diff` (excluding VeriGuard state and `api_key_file`), linter findings, and modified tracked Markdown to the configured provider destination. Task instructions and untracked file contents are opt-in via `[cross_auditor].include_task_prompt` / `include_untracked_content` (both default `false`; untracked names/kinds/sizes are still listed without content). Secret-like paths (tracked, staged, or untracked: `.env*`, `credentials*`, `secret*`/`secrets*`, `id_rsa*`, `*.key`/`*.pem`, and sensitive directories like `secrets/` or `.ssh/`) are always excluded; the contract file is read with no-follow/project-root confinement and symlinks/traversal are never sent. Use `api_key_file` in `veriguard.toml` for the judge credential; the Host subprocess environment may scrub credentials.
- `audit-intent` is invoked on every turn stop while `intentAudit` is enabled, but automatic review only calls the judge when `[cross_auditor].enabled = true`, the session performed non-read-only activity, and relevant changes exist; unchanged content is cached per session and re-entry/repeated stops do not resubmit it. Read-only shell turns, clean trees, and contract-only turns make no judge request. Provider failures are non-blocking warnings, not turn blockers; on-demand review is available via `veriguard audit-intent --manual`.
- Auditor `WARN` verdicts, and blocks suppressed by `maxAuditSteers` or `0`, are not shown in the Chat transcript. They stay in the Host log and appear as the last audit outcome in `veriguard_status`.
- Session baseline snapshots are bounded by VeriGuard's own scan limits (2000 files, 64 MiB, 5 seconds), and subagent sessions are skipped for baseline capture; their edits still get per-edit snapshots. Baseline capture runs inside agent creation and can delay a new or resumed root agent by up to `sessionInitTimeoutMs`; disable `sessionInit` if that delay is unacceptable.
- The plugin does not render a custom Chat surface. Blocks appear as normal denied tool calls, linter findings as tool-result content, and audit objections as steered user messages owned by `veriguard`.

## Files

| Path | Role |
| --- | --- |
| `index.js` | Host plugin: event seams, status tool, policy prompt section. |
| `lib/config.js` | Standard Schema config with defaults, validation, and a projection-compatible native graph for Plugin Manager. |
| `lib/veriguard.js` | Payload shaping, path normalization, PowerShell write-target extraction, project discovery, decision parsing, bounded subprocess runner. |
| `test/` | Unit, binary-integration, and fake-Host tests. |
| `icon.svg` | Original shield-and-keyhole icon. |

## Development

```powershell
node --check plugins/dsh-veriguard/index.js
node --test plugins/dsh-veriguard/test/*.test.mjs
```

The integration tests spawn the real `veriguard` binary. Point `VERIGUARD_TEST_BIN` at a built binary when it is not on `PATH`:

```powershell
$env:VERIGUARD_TEST_BIN = "D:\AgentCoding\VeriGuard\target\release\veriguard.exe"
node --test plugins/dsh-veriguard/test/*.test.mjs
```

The tests were written before the implementation; they initially failed because the bridge modules did not exist, then passed after the implementation (34 tests at the time of writing).

## Install into a profile

The bundle has no runtime dependencies. From a DSH session with the plugin manager tool:

```text
plugin_manager action=install_bundle target=<absolute path to plugins/dsh-veriguard>
```

or use **Plugins → Add plugin** in the Web GUI and select this directory. The plugin appears as **VeriGuard guardrails**.

## Design notes

- **No reimplementation of policy.** Immutable globs, shell parsing, vault layout, ML rules, and auditor prompts remain in Rust. The bridge supplies session facts, resolves relative paths the way DSH does, and routes decisions. The one supplement, a PowerShell write-cmdlet target extractor, still asks VeriGuard's `pre-tool` policy before denying.
- **Weakest sufficient seams.** `tools/pre-execute` is used instead of a global guard because it can await the binary and report a specific reason; `agent/turn-stopping` steering is the documented way to object to a closing turn.
- **Exit 2 is not one thing.** A `[VeriGuard BLOCK]` abort is a policy denial; a `[VeriGuard FAIL-CLOSED]` abort is an infrastructure failure. Pre-tool denies the latter while `failClosed` is true, post-lint reports it as a warning, and the auditor says it could not run rather than claiming the work was rejected.
- **Bounded concurrency.** Every invocation listens to the tool/turn signal, has its own timeout, and terminates the process it started. Lossy collected output becomes a warning instead of silently looking like an allow. A child the Host killed because the caller was cancelled is classified as cancelled, so a cancellation never becomes a policy decision in either direction.
- **No restore tool.** Vault restore is destructive and remains a human CLI action. `veriguard_status` exposes activation, binary health, vault snapshots, and the last audit outcome read-only.
