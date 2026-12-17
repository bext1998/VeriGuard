use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use veriguard::config::Config;
use veriguard::protocol::{HookDecision, HookPayload};
use veriguard::ui_server::{self, UiServerOptions};
use veriguard::{
    auditlog, auditor, bash_guard, doctor, grants, ml_linter, notify, policy, scanner, vault,
    Result,
};

/// Global fail-closed state. Defaults to `true` before configuration is loaded
/// so any startup, CLI, config, or panic failure deterministically exits with 2.
static FAIL_CLOSED: AtomicBool = AtomicBool::new(true);

/// Non-fatal CLI outcomes (e.g. pending_human = 3) that are not hook decisions.
static CLI_EXIT_OVERRIDE: AtomicI32 = AtomicI32::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    /// Claude Code / Codex CLI exit-code protocol (0 = allow, 2 = block)
    Default,
    /// Antigravity CLI / IDE JSON-on-stdout hook protocol
    Antigravity,
}

const AFTER_HELP: &str = "\
EXIT CODES:
  0  allow / warn (warnings are printed to stderr)
  2  deterministic block (policy violation, fail-closed core/infrastructure error,
     malformed config, corrupt hook JSON, or local audit-input failure; optional
     cross-model provider failures are non-blocking WARN exit 0)

AGENT NOTES:
  * Hook subcommands (session-init, pre-tool, post-ml-lint, post-tool,
    audit-intent) read one Hook JSON object from stdin.
  * --format antigravity only applies to those hook subcommands; human/CLI
    subcommands ignore it and print a warning.
  * Hook commands are inert unless a project veriguard.toml is found, an
    explicit --config is supplied, or global protection is explicitly enabled
    with --global-protection or VERIGUARD_GLOBAL_PROTECTION=1. A corrupt or
    unexpected missing explicit config still fails closed (exit 2).
  * On a block, look for a `veriguard approve <16-hex-id> --reason \"...\"` line
    in stderr. If present, give that id to a human (never self-approve). If the
    message says the path is sealed (完全封死) and has no approve line, there is
    no request id: ask the user to change veriguard.toml protection. delegated
    and audit tiers do not block (they are allow+logged), so they have no id.
  * Machine-readable CLI contract: `veriguard help --json`.
  * The command is `veriguard` (no `vg` alias).";

#[derive(Debug, Parser)]
#[command(
    name = "veriguard",
    version,
    about = "Deterministic fail-closed runtime guardrails for autonomous AI coding agents",
    after_help = AFTER_HELP,
    disable_help_subcommand = true
)]
struct Cli {
    /// Path to veriguard.toml (defaults to <project-root>/veriguard.toml)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Project root directory (defaults to current working directory)
    #[arg(long, global = true)]
    project_root: Option<PathBuf>,

    /// Hook I/O format (default for Claude Code/Codex, antigravity for Antigravity CLI/IDE)
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Default)]
    format: OutputFormat,

    /// Apply VeriGuard defaults in projects without veriguard.toml (explicit global protection; hook commands)
    #[arg(long, global = true, alias = "global")]
    global_protection: bool,

    #[command(subcommand)]
    command: Commands,
}

/// Truthy environment flag parser (used for the explicit global-protection opt-in).
fn env_flag_enabled(name: &str) -> bool {
    let raw = match std::env::var(name) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let value = raw.trim().to_ascii_lowercase();
    matches!(value.as_str(), "1" | "true" | "yes" | "on")
}

fn global_protection_enabled(cli: &Cli) -> bool {
    cli.global_protection || env_flag_enabled("VERIGUARD_GLOBAL_PROTECTION")
}

fn project_config_exists(project_root: &std::path::Path) -> bool {
    project_root.join("veriguard.toml").exists()
}

fn missing_config_for_active_project_error(
    project_root: &std::path::Path,
) -> veriguard::VeriGuardError {
    veriguard::VeriGuardError::Config(format!(
        "veriguard.toml is missing at {} for a project with existing VeriGuard activity markers; \
         restore the project config or remove the stale vault state (fail-closed)",
        project_root.join("veriguard.toml").display()
    ))
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Hook: initialize session baselines and vault state (stdin Hook JSON; writes vault snapshots; exit 0/2)
    SessionInit,

    /// Hook: enforce tiers + bash AST guard + pre-edit snapshots (stdin Hook JSON; exit 2 on block)
    PreTool,

    /// Hook: run the post-edit ML/Python AST linter (stdin Hook JSON; writes session findings)
    PostMlLint,

    /// Hook: ML lint (unless --skip-lint) + grant finalize + baseline update (stdin Hook JSON; writes vault/baseline)
    PostTool {
        /// Skip the ML linter but still finalize single-shot grants and update the baseline
        #[arg(long)]
        skip_lint: bool,
    },

    /// Human: approve one pending single-shot release (TTY or approval token required)
    Approve {
        /// 16-hex request id (use `-`/omit for the interactive picker)
        #[arg(allow_hyphen_values = true)]
        request_id: Option<String>,
        /// Approve the newest pending request
        #[arg(long)]
        last: bool,
        /// Approve the N-th pending request (1-based, newest first)
        #[arg(long)]
        index: Option<usize>,
        /// Print path/rule/tier/tool/expires/old_sha without changing state
        #[arg(long)]
        dry_run: bool,
        /// Skip the interactive confirmation prompt (still requires TTY or token)
        #[arg(long)]
        yes: bool,
        /// Why the release is being approved (recorded in the audit log)
        #[arg(long)]
        reason: Option<String>,
        /// Free-form approver identity (defaults to VERIGUARD_APPROVER)
        #[arg(long)]
        grantor: Option<String>,
        /// Human approval token (defaults to VERIGUARD_APPROVE_TOKEN)
        #[arg(long)]
        approve_token: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Human/agent: list, request, wait for, watch, or revoke release grants
    Grants {
        #[command(subcommand)]
        action: Option<GrantsAction>,
    },

    /// Scan the project and suggest tiered protection rules (--json; --apply writes veriguard.toml)
    Scan {
        /// Output machine-readable JSON instead of a checklist
        #[arg(long)]
        json: bool,
        /// Merge the suggestions into veriguard.toml (tiered rules only; floor is unaffected)
        #[arg(long)]
        apply: bool,
        /// Write the preset's explicit rules into veriguard.toml.
        /// `ml-research` locks eval/**, tests/**, benchmarks/**, data/raw/**,
        /// RESEARCH_CONTRACT.md and golden/** as visible [[protection.rules]],
        /// and enables the research ML linter while preserving explicit detector
        /// settings (external model review stays explicit).
        #[arg(long)]
        preset: Option<String>,
    },

    /// Show protection tiers, delegated guards, pending grants, and recent audit events
    Status {
        /// Include copyable pending-request approve commands
        #[arg(long)]
        pending: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Read-only installation diagnostics (host plugin versions, DSH profiles, project config)
    Doctor {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Hook: cross-model intent/contract audit on Stop (stdin Hook JSON; may call the auditor; exit 2 on block)
    AuditIntent {
        /// Close session liveness without running the cross-model judge
        #[arg(long)]
        close_only: bool,
        /// With --close-only, also clear pending-audit state (preserved by default)
        #[arg(long, requires = "close_only")]
        clear_pending: bool,
        /// Run an on-demand manual review (bypasses automatic triggers/dedupe/reentry)
        #[arg(long, conflicts_with = "close_only")]
        manual: bool,
    },

    /// Human: inspect, prune, or restore pre-edit vault snapshots
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },

    /// Launch the local browser configuration UI (127.0.0.1; writes veriguard.toml/contract via API)
    Ui {
        /// Local TCP port to bind on 127.0.0.1 (0 picks an available port automatically)
        #[arg(long, default_value_t = 0)]
        port: u16,

        /// Do not open the system browser automatically (useful in SSH or dsh-TUI sessions)
        #[arg(long, default_value_t = false)]
        no_open: bool,
    },

    /// Print CLI help, or the machine-readable command/exit-code schema with --json
    Help {
        /// Output the machine-readable schema used by agents and scripts
        #[arg(long)]
        json: bool,
    },

    /// Print shell completion scripts (pending request ids are completed dynamically)
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Debug, Subcommand)]
enum GrantsAction {
    /// List grant records (default)
    List {
        /// Only pending requests
        #[arg(long)]
        pending: bool,
        /// Maximum number of entries to display
        #[arg(long)]
        limit: Option<usize>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke a pending or approved grant (TTY or approval token required)
    Revoke {
        /// Request id (omit/`-` to pick interactively, or use --last)
        #[arg(allow_hyphen_values = true)]
        request_id: Option<String>,
        /// Revoke the newest pending request
        #[arg(long)]
        last: bool,
        /// Human approval token (defaults to VERIGUARD_APPROVE_TOKEN)
        #[arg(long)]
        approve_token: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Ask for a temporary release (self-approved only when explicitly capped/allowed)
    Request {
        /// Target path (project-relative or absolute)
        #[arg(long)]
        path: String,
        /// Requested TTL in seconds (30..=86400)
        #[arg(long)]
        ttl: Option<u64>,
        /// Number of uses requested (only 1 is currently supported)
        #[arg(long, default_value_t = 1)]
        uses: u32,
        /// Why the release is needed (recorded in the audit log)
        #[arg(long)]
        reason: Option<String>,
        /// Agent session id used for the self-grant cap
        #[arg(long)]
        session_id: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Wait for a request to be approved by a human
    Wait {
        /// 16-hex request id
        request_id: String,
        /// Maximum wait in seconds (default 120)
        #[arg(long)]
        timeout: Option<u64>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Watch pending requests (Ctrl+C to stop)
    Watch {
        /// Poll interval in seconds (default 2)
        #[arg(long)]
        interval: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum VaultAction {
    /// Show recent vault snapshots plus snapshot/CAS disk usage
    Log {
        /// Maximum number of entries to display
        #[arg(long)]
        limit: Option<usize>,
        /// Output machine-readable JSON (usage + snapshots)
        #[arg(long)]
        json: bool,
    },

    /// Apply snapshot retention and garbage-collect unreferenced CAS objects
    Prune {
        /// Delete snapshots older than this many days (0 disables age pruning)
        #[arg(long)]
        keep_days: Option<u64>,
        /// Keep at most this many newest snapshots (0 disables count pruning)
        #[arg(long)]
        keep_snapshots: Option<u64>,
        /// Report what would be removed without deleting anything
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Restore a snapshot by ID
    Restore {
        /// Snapshot identifier to restore
        snapshot_id: String,
    },
}

fn main() {
    // Suppress default panic output formatting surprises and ensure any panic
    // yields a clear fail-closed diagnostic on stderr.
    std::panic::set_hook(Box::new(|info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown panic payload".to_string()
        };
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        eprintln!("[VeriGuard FAIL-CLOSED] Internal panic at {loc}: {msg}");
    }));

    let exit_code = match std::panic::catch_unwind(run_entrypoint) {
        Ok(code) => code,
        Err(_) => {
            if FAIL_CLOSED.load(Ordering::SeqCst) {
                2
            } else {
                0
            }
        }
    };

    std::process::exit(exit_code);
}

fn run_entrypoint() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = err.print();
                    return 0;
                }
                _ => {
                    eprintln!("[VeriGuard FAIL-CLOSED] CLI argument error: {err}");
                    return if FAIL_CLOSED.load(Ordering::SeqCst) {
                        2
                    } else {
                        0
                    };
                }
            }
        }
    };

    let format = cli.format;
    if format == OutputFormat::Antigravity && is_hook_command(&cli.command) {
        return run_antigravity(cli);
    }
    if format == OutputFormat::Antigravity {
        // `--format` only changes hook I/O. Human/CLI subcommands (`vault`, `ui`,
        // `scan`, …) must still run normally instead of printing an empty `{}`.
        eprintln!(
            "[VeriGuard WARN] --format antigravity only applies to hook subcommands \
             (session-init, pre-tool, post-ml-lint, post-tool, audit-intent); \
             running `{}` with its normal output.",
            command_label(&cli.command)
        );
    }

    let result = execute(cli);
    let override_code = CLI_EXIT_OVERRIDE.swap(0, Ordering::SeqCst);
    match result {
        Ok(_) if override_code == 2 || override_code == 3 => override_code,
        Ok(decision) => match decision {
            HookDecision::Allow => 0,
            HookDecision::Warn(msg) => {
                eprintln!("[VeriGuard WARN] {msg}");
                0
            }
            HookDecision::Block(reason) => {
                eprintln!("[VeriGuard BLOCK] {reason}");
                2
            }
        },
        Err(err) => {
            if FAIL_CLOSED.load(Ordering::SeqCst) {
                eprintln!("[VeriGuard FAIL-CLOSED] {err}");
                2
            } else {
                eprintln!("[VeriGuard WARN (fail-open)] {err}");
                0
            }
        }
    }
}

/// Take the hook payload read before project-root discovery, preserving the
/// existing fail-closed error handling for malformed hook JSON.
fn take_hook_payload(slot: &mut Option<Result<HookPayload>>) -> Result<HookPayload> {
    match slot.take() {
        Some(result) => result,
        None => Err(veriguard::VeriGuardError::Protocol(
            "internal error: hook payload was not read".to_string(),
        )),
    }
}

/// Subcommands that speak the hook protocol on stdin/stdout. Everything else is
/// a human/CLI command and must never be routed through `run_antigravity`.
fn is_hook_command(command: &Commands) -> bool {
    matches!(
        command,
        Commands::SessionInit
            | Commands::PreTool
            | Commands::PostMlLint
            | Commands::PostTool { .. }
            | Commands::AuditIntent { .. }
    )
}

fn command_label(command: &Commands) -> &'static str {
    match command {
        Commands::SessionInit => "session-init",
        Commands::PreTool => "pre-tool",
        Commands::PostMlLint => "post-ml-lint",
        Commands::PostTool { .. } => "post-tool",
        Commands::AuditIntent { .. } => "audit-intent",
        Commands::Approve { .. } => "approve",
        Commands::Grants { .. } => "grants",
        Commands::Scan { .. } => "scan",
        Commands::Status { .. } => "status",
        Commands::Doctor { .. } => "doctor",
        Commands::Vault { .. } => "vault",
        Commands::Ui { .. } => "ui",
        Commands::Help { .. } => "help",
        Commands::Completions { .. } => "completions",
    }
}

fn print_pending_completion_hint(shell: clap_complete::Shell) {
    let snippet = match shell {
        clap_complete::Shell::Bash => {
            r#"
# Pending request ids for `veriguard approve` / `veriguard grants revoke`:
_veriguard_pending_ids() {
  veriguard grants list --pending --json 2>/dev/null \
    | grep -oE '"request_id"[[:space:]]*:[[:space:]]*"[0-9a-f]{16}"' \
    | sed -E 's/.*"([0-9a-f]{16})".*/\1/'
}
_veriguard_with_pending() {
  local cur="${COMP_WORDS[COMP_CWORD]}" prev="${COMP_WORDS[COMP_CWORD-1]}"
  if [[ "${prev}" == "approve" || "${prev}" == "revoke" ]]; then
    COMPREPLY=( $(compgen -W "$(_veriguard_pending_ids)" -- "${cur}") )
    return 0
  fi
  _veriguard "$@"
}
complete -F _veriguard_with_pending veriguard
"#
        }
        clap_complete::Shell::Zsh => {
            r#"
# Pending request ids:
_veriguard_pending_ids() {
  veriguard grants list --pending --json 2>/dev/null \
    | grep -oE '"request_id"[[:space:]]*:[[:space:]]*"[0-9a-f]{16}"' \
    | sed -E 's/.*"([0-9a-f]{16})".*/\1/'
}
_veriguard_with_pending() {
  local prev=${words[CURRENT-1]}
  if [[ "${prev}" == "approve" || "${prev}" == "revoke" ]]; then
    compadd -- ${(f)"$(_veriguard_pending_ids)"}
    return
  fi
  _veriguard "$@"
}
compdef _veriguard_with_pending veriguard
"#
        }
        clap_complete::Shell::Fish => {
            r#"
# Pending request ids:
function __veriguard_pending_ids
  veriguard grants list --pending --json 2>/dev/null \
    | string match -r '"request_id"\s*:\s*"[0-9a-f]{16}"' \
    | string replace -r '.*"([0-9a-f]{16})".*' '$1'
end
"#
        }
        clap_complete::Shell::PowerShell => {
            r#"
# Pending request ids:
function Get-VeriGuardPendingIds {
  veriguard grants list --pending --json | ConvertFrom-Json | ForEach-Object { $_.request_id }
}
"#
        }
        _ => "",
    };
    println!("{snippet}");
}

/// Machine-readable CLI contract for agents and scripts (`veriguard help --json`).
fn help_schema() -> Value {
    let hook = |name: &str, summary: &str, examples: Vec<&str>| {
        json!({
            "name": name,
            "stdin": true,
            "json": false,
            "exit_codes": [0, 2],
            "summary": summary,
            "examples": examples,
        })
    };
    let command =
        |name: &str, stdin: bool, supports_json: bool, summary: &str, examples: Vec<&str>| {
            json!({
                "name": name,
                "stdin": stdin,
                "json": supports_json,
                "exit_codes": [0, 2],
                "summary": summary,
                "examples": examples,
            })
        };
    let command_codes =
        |name: &str, supports_json: bool, codes: Vec<u16>, summary: &str, examples: Vec<&str>| {
            json!({
                "name": name,
                "stdin": false,
                "json": supports_json,
                "exit_codes": codes,
                "summary": summary,
                "examples": examples,
            })
        };

    json!({
        "name": "veriguard",
        "version": env!("CARGO_PKG_VERSION"),
        "exit_codes": {
            "0": "allow or warn (warnings go to stderr); grants request approved",
            "2": "deterministic block, denied request, or fail-closed error (never 1)",
            "3": "grants request/grants wait pending human approval"
        },
        "notes": [
            "Hook subcommands read one Hook JSON object from stdin and are inert unless a project veriguard.toml is discovered (or an explicit --config is supplied); enable global protection explicitly with --global-protection or VERIGUARD_GLOBAL_PROTECTION=1. Corrupt or unexpectedly missing explicit configs still fail closed.",
            "Cross-model review is explicit opt-in; automatic review triggers only on relevant changes, dedupes unchanged input, skips stop_hook_active/continuation_active re-entries, and reports provider failures as non-blocking warnings. Use `veriguard audit-intent --manual` for on-demand review.",
            "--format antigravity only changes hook subcommands; other commands ignore it with a warning.",
            "On a block, look for a `veriguard approve <16-hex-id> --reason \"...\"` line; if present give that id to a human (never self-approve). A sealed path (完全封死) has no approve line and no request id: ask the user to change veriguard.toml. delegated/audit tiers do not block.",
            "`approve` and `grants revoke` require an interactive TTY or a valid --approve-token/VERIGUARD_APPROVE_TOKEN; bash_guard blocks shell execution of both. The token file is a mandatory-floor secret; its path is not exposed by status (status reports approve_token_configured only) and it is never included in block stderr. Same-user local file tokens are a boundary, not a strong isolation boundary; use a TTY or the in-memory Web UI token for strong isolation.",
            "`grants request` exits 0 (approved), 3 (pending_human), or 2 (denied). Agent self-approval is off by default; capped mode requires agent_self_grant=\"capped\" and a rule with allow_agent_self_grant=true. The mandatory floor, eval/tests/benchmarks, .claude/.codex/.git, veriguard.toml, and locked_grant_mode=disabled can never be self-granted.",
            "Use `veriguard grants list --pending --json`, `veriguard approve --last --dry-run`, `veriguard grants wait <id>`, and `veriguard completions <shell>` for CLI-first approval. Pending request ids are also available via the completion helper.",
            "The CLI name is `veriguard`; there is no `vg` alias."
        ],
        "commands": [
            hook("session-init", "Initialize session baselines and vault state.", vec!["veriguard session-init < hook.json"]),
            hook("pre-tool", "Enforce tiered protection, bash AST guard, and pre-edit vault snapshots.", vec!["veriguard pre-tool < tool-call.json"]),
            hook("post-ml-lint", "Run the post-edit ML/Python AST linter.", vec!["veriguard post-ml-lint < tool-result.json"]),
            hook("post-tool", "Run ML lint (unless --skip-lint), finalize grants, and commit an approved baseline.", vec!["veriguard post-tool < tool-result.json", "veriguard post-tool --skip-lint < tool-result.json"]),
            hook("audit-intent", "Run the cross-model contract audit on Stop, --manual for an on-demand review, or --close-only to close session liveness without a judge call (--clear-pending also clears pending audit state).", vec!["veriguard audit-intent < stop.json", "veriguard audit-intent --manual < stop.json", "veriguard audit-intent --close-only < stop.json", "veriguard audit-intent --close-only --clear-pending < stop.json"]),
            command_codes("approve", true, vec![0, 2, 3], "Human-only single-shot approval (TTY/token gate; content-hash verified).", vec!["veriguard approve 0123456789abcdef --reason \"approved by reviewer\"", "veriguard approve --last --dry-run --json", "veriguard approve --index 1 --yes --approve-token \"$VERIGUARD_APPROVE_TOKEN\""]),
            command("grants list", false, true, "List grant records (--pending/--limit/--json).", vec!["veriguard grants list --pending --json", "veriguard grants list --limit 10"]),
            command_codes("grants request", true, vec![0, 2, 3], "Ask for a temporary release; self-approves only when agent_self_grant=capped and the rule opts in.", vec!["veriguard grants request --path eval/metrics.py --ttl 300 --uses 1 --reason \"fix metric\" --session-id abc --json"]),
            command_codes("grants revoke", true, vec![0, 2], "Revoke a grant (TTY/token gate).", vec!["veriguard grants revoke <request_id> --json", "veriguard grants revoke --last --approve-token \"$VERIGUARD_APPROVE_TOKEN\""]),
            command_codes("grants wait", true, vec![0, 2, 3], "Wait for a human to approve a request (3 = still pending/timeout).", vec!["veriguard grants wait <request_id> --timeout 120 --json"]),
            command("grants watch", false, false, "Watch pending requests (Ctrl+C to stop).", vec!["veriguard grants watch --interval 2"]),
            command("scan", false, true, "Suggest tiered protection rules; --apply merges suggestions; --preset ml-research writes explicit research rules and enables research ML lint.", vec!["veriguard scan", "veriguard scan --json", "veriguard scan --json --apply", "veriguard scan --preset ml-research"]),
            command("status", false, true, "Show protection tiers, pending grants, self-grant counts, and the audit tail.", vec!["veriguard status --json", "veriguard status --pending"]),
            command("doctor", false, true, "Read-only installation diagnostics: PATH binary, host plugin versions (Claude/Codex/Antigravity/DSH), DSH profile snapshots, and project config compatibility. Problems are reported in the output (exit 0).", vec!["veriguard doctor", "veriguard doctor --json"]),
            command("vault log", false, true, "Show snapshots plus snapshot/CAS disk usage.", vec!["veriguard vault log --limit 20 --json"]),
            command("vault prune", false, true, "Apply snapshot retention and garbage-collect unreferenced CAS objects.", vec!["veriguard vault prune --keep-snapshots 100 --dry-run", "veriguard vault prune --json"]),
            command("vault restore", false, false, "Restore a snapshot byte-for-byte.", vec!["veriguard vault restore <snapshot_id>"]),
            command("ui", false, false, "Launch the local Web UI.", vec!["veriguard ui --no-open"]),
            command("help", false, true, "Print human help or this machine-readable schema.", vec!["veriguard help --json"]),
            command("completions", false, false, "Print shell completions; helper snippets complete pending request ids.", vec!["veriguard completions bash", "veriguard completions zsh", "veriguard completions fish", "veriguard completions powershell"]),
        ],
    })
}

fn discover_antigravity_root(cli: &Cli, payload: &HookPayload) -> Option<PathBuf> {
    if let Some(ref p) = cli.project_root {
        return if project_config_exists(p) {
            Some(p.clone())
        } else {
            None
        };
    }
    if let Some(ref cwd) = payload.cwd {
        let trimmed = cwd.trim();
        if !trimmed.is_empty() {
            if let Some(found) = Config::discover_project_root(std::path::Path::new(trimmed)) {
                return Some(found);
            }
        }
    }
    for ws in &payload.workspace_paths {
        let trimmed = ws.trim();
        if !trimmed.is_empty() {
            if let Some(found) = Config::discover_project_root(std::path::Path::new(trimmed)) {
                return Some(found);
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(found) = Config::discover_project_root(&cwd) {
            return Some(found);
        }
    }
    None
}

/// Pick the project root for an explicitly activated Antigravity hook when no
/// `veriguard.toml` was discovered (global protection or explicit --config).
fn antigravity_default_root(cli: &Cli, payload: &HookPayload) -> PathBuf {
    if let Some(ref p) = cli.project_root {
        return p.clone();
    }
    if let Some(ref cwd) = payload.cwd {
        let trimmed = cwd.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    for ws in &payload.workspace_paths {
        let trimmed = ws.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn run_antigravity(cli: Cli) -> i32 {
    let payload = match HookPayload::from_reader(std::io::stdin().lock()) {
        Ok(p) => p,
        Err(err) => {
            emit_antigravity_error(
                &cli.command,
                &format!("[VeriGuard FAIL-CLOSED] {err}"),
                false,
            );
            return 0;
        }
    };

    // Shared project-activation rule: hooks are inert without a project config
    // unless an explicit --config or global protection was supplied.
    let global_protection = global_protection_enabled(&cli);
    let project_root = match discover_antigravity_root(&cli, &payload) {
        Some(root) => root,
        None if cli.config.is_none() && !global_protection => {
            let probe_root = antigravity_default_root(&cli, &payload);
            match vault::find_previously_initialized_project(&probe_root) {
                Ok(None) => {
                    emit_antigravity_decision(
                        &cli.command,
                        &HookDecision::Allow,
                        payload.continuation_active,
                    );
                }
                Ok(Some(active_root)) => {
                    emit_antigravity_error(
                        &cli.command,
                        &format!(
                            "[VeriGuard FAIL-CLOSED] {}",
                            missing_config_for_active_project_error(&active_root)
                        ),
                        payload.continuation_active,
                    );
                }
                Err(err) => {
                    emit_antigravity_error(
                        &cli.command,
                        &format!("[VeriGuard FAIL-CLOSED] {err}"),
                        payload.continuation_active,
                    );
                }
            }
            return 0;
        }
        None => antigravity_default_root(&cli, &payload),
    };

    let config_path = project_root.join("veriguard.toml");
    let loaded_config = if cli.config.is_none() && config_path.exists() {
        Config::load(Some(&config_path), &project_root)
    } else {
        Config::load(cli.config.as_deref(), &project_root)
    };
    let config = match loaded_config {
        Ok(c) => c,
        Err(err) => {
            emit_antigravity_error(
                &cli.command,
                &format!("[VeriGuard FAIL-CLOSED] {err}"),
                payload.continuation_active,
            );
            return 0;
        }
    };
    FAIL_CLOSED.store(config.general.fail_closed, Ordering::SeqCst);

    let result: Result<HookDecision> = match &cli.command {
        Commands::SessionInit => {
            auditor::clear_session_activity(&config, &project_root, payload.session_id.as_deref());
            auditor::clear_session_review_state(
                &config,
                &project_root,
                payload.session_id.as_deref(),
            );
            let d = vault::init_session(&config, &project_root, &payload);
            if let Ok(ref dec) = d {
                maybe_alert(&config, "Session Init Blocked", dec);
            }
            d
        }
        Commands::PreTool => run_pre_tool(&config, &project_root, &payload),
        Commands::PostMlLint => {
            if auditor::is_auditable_tool_payload(&payload) {
                let _ = auditor::record_session_activity(
                    &config,
                    &project_root,
                    payload.session_id.as_deref(),
                    payload.tool_name.as_deref().unwrap_or("post-ml-lint"),
                );
            }
            if !config.ml_linter.enabled {
                Ok(HookDecision::Allow)
            } else {
                let d = ml_linter::lint_post_tool(&config, &project_root, &payload);
                if let Ok(ref dec) = d {
                    maybe_alert(&config, "ML Linter Blocked", dec);
                }
                d
            }
        }
        Commands::PostTool { skip_lint } => {
            run_post_tool(&config, &project_root, &payload, *skip_lint)
        }
        Commands::AuditIntent {
            close_only,
            clear_pending,
            manual,
        } => {
            if *close_only {
                if *clear_pending {
                    auditor::close_session_state(
                        &config,
                        &project_root,
                        payload.session_id.as_deref(),
                    );
                } else {
                    vault::clear_session_live(
                        &config,
                        &project_root,
                        payload.session_id.as_deref(),
                    );
                }
                Ok(HookDecision::Allow)
            } else {
                let d = if *manual {
                    auditor::audit_intent_manual(&config, &project_root, &payload)
                } else {
                    auditor::audit_intent(&config, &project_root, &payload)
                };
                if let Ok(ref dec) = d {
                    maybe_alert(&config, "Cross-Auditor Blocked", dec);
                }
                d
            }
        }
        Commands::Vault { .. }
        | Commands::Ui { .. }
        | Commands::Approve { .. }
        | Commands::Grants { .. }
        | Commands::Scan { .. }
        | Commands::Status { .. }
        | Commands::Doctor { .. }
        | Commands::Help { .. }
        | Commands::Completions { .. } => Ok(HookDecision::Allow),
    };

    if payload.continuation_active && matches!(&cli.command, Commands::AuditIntent { .. }) {
        // The host will allow this Stop despite a block/error. Close liveness
        // but preserve pending-audit state for the next turn's audit.
        vault::clear_session_live(&config, &project_root, payload.session_id.as_deref());
    }

    match result {
        Ok(decision) => {
            if let HookDecision::Warn(ref msg) = decision {
                eprintln!("[VeriGuard WARN] {msg}");
            }
            emit_antigravity_decision(&cli.command, &decision, payload.continuation_active);
        }
        Err(err) => {
            if FAIL_CLOSED.load(Ordering::SeqCst) {
                emit_antigravity_error(
                    &cli.command,
                    &format!("[VeriGuard FAIL-CLOSED] {err}"),
                    payload.continuation_active,
                );
            } else {
                eprintln!("[VeriGuard WARN (fail-open)] {err}");
                emit_antigravity_decision(
                    &cli.command,
                    &HookDecision::Allow,
                    payload.continuation_active,
                );
            }
        }
    }
    0
}

fn emit_antigravity_decision(cmd: &Commands, decision: &HookDecision, continuation_active: bool) {
    let out = match cmd {
        Commands::PreTool => match decision {
            HookDecision::Allow | HookDecision::Warn(_) => json!({ "decision": "allow" }),
            HookDecision::Block(reason) => json!({
                "decision": "deny",
                "reason": format!("[VeriGuard BLOCK] {reason}")
            }),
        },
        Commands::AuditIntent { .. } => match decision {
            HookDecision::Allow | HookDecision::Warn(_) => json!({ "decision": "allow" }),
            HookDecision::Block(reason) => {
                if continuation_active {
                    eprintln!("[VeriGuard WARN] Stop already continued once; allowing stop. Reason: {reason}");
                    json!({ "decision": "allow" })
                } else {
                    json!({
                        "decision": "continue",
                        "reason": format!("[VeriGuard BLOCK] {reason}")
                    })
                }
            }
        },
        Commands::SessionInit
        | Commands::PostMlLint
        | Commands::PostTool { .. }
        | Commands::Vault { .. }
        | Commands::Ui { .. }
        | Commands::Approve { .. }
        | Commands::Grants { .. }
        | Commands::Scan { .. }
        | Commands::Status { .. }
        | Commands::Doctor { .. }
        | Commands::Help { .. }
        | Commands::Completions { .. } => {
            json!({})
        }
    };
    println!("{out}");
}

fn emit_antigravity_error(cmd: &Commands, reason: &str, continuation_active: bool) {
    eprintln!("{reason}");
    let out = match cmd {
        Commands::PreTool => json!({
            "decision": "deny",
            "reason": reason
        }),
        Commands::AuditIntent { .. } => {
            if continuation_active {
                json!({ "decision": "allow" })
            } else {
                json!({
                    "decision": "continue",
                    "reason": reason
                })
            }
        }
        Commands::SessionInit => json!({
            "injectSteps": [{
                "errorMessage": { "userMessage": reason }
            }]
        }),
        Commands::PostMlLint
        | Commands::PostTool { .. }
        | Commands::Vault { .. }
        | Commands::Ui { .. }
        | Commands::Approve { .. }
        | Commands::Grants { .. }
        | Commands::Scan { .. }
        | Commands::Status { .. }
        | Commands::Doctor { .. }
        | Commands::Help { .. }
        | Commands::Completions { .. } => json!({}),
    };
    println!("{out}");
}

fn run_pre_tool(
    config: &Config,
    project_root: &std::path::Path,
    payload: &HookPayload,
) -> Result<HookDecision> {
    let mut warnings = Vec::new();

    if let Some(cmd) = payload.extract_command() {
        let (decision, label) = if payload.is_powershell_tool() {
            (
                bash_guard::evaluate_powershell(config, project_root, &cmd, payload)?,
                "PowerShell",
            )
        } else {
            (
                bash_guard::evaluate_bash(config, project_root, &cmd, payload)?,
                "Bash",
            )
        };
        match decision {
            HookDecision::Block(reason) => {
                notify::send_desktop_alert(
                    config.general.desktop_alert,
                    &format!("VeriGuard: {label} Command Blocked"),
                    &reason,
                );
                return Ok(HookDecision::Block(reason));
            }
            HookDecision::Warn(w) => warnings.push(w),
            HookDecision::Allow => {}
        }
    }

    match policy::evaluate_pre_tool_deferred(config, project_root, payload)? {
        HookDecision::Block(reason) => {
            notify::send_desktop_alert(
                config.general.desktop_alert,
                "VeriGuard: Policy Violation Blocked",
                &reason,
            );
            return Ok(HookDecision::Block(reason));
        }
        HookDecision::Warn(w) => warnings.push(w),
        HookDecision::Allow => {}
    }

    let liveness_refreshed =
        match vault::snapshot_before_edit_for_pre_tool(config, project_root, payload)? {
            vault::PreToolSnapshotOutcome::Continue { liveness_refreshed } => liveness_refreshed,
            vault::PreToolSnapshotOutcome::Blocked(reason) => {
                notify::send_desktop_alert(
                    config.general.desktop_alert,
                    "VeriGuard: Policy Violation Blocked",
                    &reason,
                );
                return Ok(HookDecision::Block(reason));
            }
        };

    if auditor::is_auditable_tool_payload(payload) {
        auditor::record_session_activity_pre_tool(
            config,
            project_root,
            payload.session_id.as_deref(),
            payload.tool_name.as_deref().unwrap_or("tool"),
            liveness_refreshed,
        )?;
    }

    if warnings.is_empty() {
        Ok(HookDecision::Allow)
    } else {
        Ok(HookDecision::Warn(warnings.join("\n")))
    }
}

/// Post-tool finalization: ML lint (same semantics as `post-ml-lint`) plus
/// consumption of single-shot grants: when a human-approved edit landed, the
/// new content is committed to the baseline so later sessions/checks see the
/// approved state instead of a tamper warning.
fn run_post_tool(
    config: &Config,
    project_root: &std::path::Path,
    payload: &HookPayload,
    skip_lint: bool,
) -> Result<HookDecision> {
    let mut warnings = Vec::new();

    if auditor::is_auditable_tool_payload(payload) {
        let _ = auditor::record_session_activity(
            config,
            project_root,
            payload.session_id.as_deref(),
            payload.tool_name.as_deref().unwrap_or("post-tool"),
        );
    }

    if !skip_lint && config.ml_linter.enabled {
        let decision = ml_linter::lint_post_tool(config, project_root, payload)?;
        match decision {
            HookDecision::Block(ref reason) => {
                notify::send_desktop_alert(
                    config.general.desktop_alert,
                    "VeriGuard: ML Linter Blocked",
                    reason,
                );
                return Ok(decision);
            }
            HookDecision::Warn(w) => warnings.push(w),
            HookDecision::Allow => {}
        }
    }

    // Grant finalization is post-hoc: IO problems surface as warnings, never
    // re-block, since the approved edit has already been applied.
    match grants::finalize_after_tool(config, project_root, payload) {
        Ok(notes) => warnings.extend(notes),
        Err(err) => warnings.push(format!(
            "[VeriGuard] grant finalization could not run: {err}. The edit already applied; \
             do not assume the baseline was updated; check `veriguard status`."
        )),
    }

    if warnings.is_empty() {
        Ok(HookDecision::Allow)
    } else {
        Ok(HookDecision::Warn(warnings.join("\n")))
    }
}

fn execute(cli: Cli) -> Result<HookDecision> {
    // `help` must work even when the project has no (or a corrupt) veriguard.toml.
    if let Commands::Help { json: json_flag } = &cli.command {
        if *json_flag {
            println!("{}", serde_json::to_string_pretty(&help_schema())?);
        } else {
            Cli::command().print_help()?;
            println!();
        }
        return Ok(HookDecision::Allow);
    }
    // `doctor` is diagnostics FOR broken installs, so it must also run before
    // Config::load: a corrupt veriguard.toml is exactly what it has to report
    // (with exit 0), not a fail-closed crash. It parses the config itself.
    if let Commands::Doctor { json: json_flag } = &cli.command {
        let explicit_project_root = cli.project_root.clone();
        let project_root = explicit_project_root
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let config_path = cli
            .config
            .clone()
            .unwrap_or_else(|| project_root.join("veriguard.toml"));
        let paths = doctor::DoctorPaths::resolve(&project_root, &config_path);
        doctor::run(&paths, *json_flag)?;
        return Ok(HookDecision::Allow);
    }
    if let Commands::Completions { shell } = &cli.command {
        let mut command = Cli::command();
        clap_complete::generate(*shell, &mut command, "veriguard", &mut std::io::stdout());
        print_pending_completion_hint(*shell);
        return Ok(HookDecision::Allow);
    }

    let explicit_project_root = cli.project_root.clone();
    let cwd = std::env::current_dir()?;

    if let Commands::Ui { port, no_open } = cli.command {
        let project_root = explicit_project_root.unwrap_or(cwd);
        let config_path = cli
            .config
            .unwrap_or_else(|| project_root.join("veriguard.toml"));
        ui_server::run_ui_server(UiServerOptions {
            project_root,
            config_path,
            port,
            open_browser: !no_open,
        })?;
        return Ok(HookDecision::Allow);
    }

    // Hook payloads are read before project-root discovery so a Codex event's
    // cwd (which may be a subdirectory) drives root discovery and relative
    // path resolution. Parse errors are deferred until fail_closed is loaded.
    let mut hook_payload: Option<Result<HookPayload>> = None;
    let mut payload_cwd: Option<String> = None;
    if is_hook_command(&cli.command) {
        let mut raw = String::new();
        let read_result = std::io::stdin().read_to_string(&mut raw);
        if read_result.is_ok() {
            // Extract cwd from the raw JSON object even when validation later
            // rejects the payload: project config discovery must always follow
            // the event cwd, never the hook process directory.
            if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                payload_cwd = value
                    .get("cwd")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|cwd| !cwd.is_empty())
                    .map(str::to_string);
            }
        }
        let parsed = read_result
            .map_err(veriguard::VeriGuardError::from)
            .and_then(|_| HookPayload::from_json_str(&raw));
        hook_payload = Some(parsed);
    }
    let event_cwd = payload_cwd.map(|raw_cwd| {
        let path = PathBuf::from(raw_cwd);
        if path.is_absolute() {
            policy::normalize_lexical(&path)
        } else {
            policy::normalize_lexical(&cwd.join(path))
        }
    });

    let global_protection = global_protection_enabled(&cli);
    let discovered_root = match &explicit_project_root {
        Some(p) => p.clone(),
        None => {
            let claude_dir = std::env::var_os("CLAUDE_PROJECT_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            Config::resolve_project_root(
                event_cwd.as_deref().unwrap_or(&cwd),
                claude_dir.as_deref(),
            )
        }
    };
    let project_root = if explicit_project_root.is_none()
        && global_protection
        && !project_config_exists(&discovered_root)
    {
        event_cwd.clone().unwrap_or_else(|| cwd.clone())
    } else {
        discovered_root
    };

    let config_path = project_root.join("veriguard.toml");
    let has_project_config = config_path.exists();
    if is_hook_command(&cli.command)
        && cli.config.is_none()
        && !has_project_config
        && !global_protection
    {
        if let Some(active_root) = vault::find_previously_initialized_project(&project_root)? {
            return Err(missing_config_for_active_project_error(&active_root));
        }
        if !matches!(&hook_payload, Some(Err(_))) {
            return Ok(HookDecision::Allow);
        }
    }
    let config = if cli.config.is_none() && has_project_config {
        Config::load(Some(&config_path), &project_root)?
    } else {
        Config::load(cli.config.as_deref(), &project_root)?
    };
    FAIL_CLOSED.store(config.general.fail_closed, Ordering::SeqCst);

    match cli.command {
        // Doctor is dispatched before Config::load (it must diagnose corrupt
        // configs with exit 0); this arm is unreachable in practice.
        Commands::Doctor { .. } => Ok(HookDecision::Allow),
        Commands::SessionInit => {
            let payload = take_hook_payload(&mut hook_payload)?;
            auditor::clear_session_activity(&config, &project_root, payload.session_id.as_deref());
            auditor::clear_session_review_state(
                &config,
                &project_root,
                payload.session_id.as_deref(),
            );
            let decision = vault::init_session(&config, &project_root, &payload)?;
            maybe_alert(&config, "Session Init Blocked", &decision);
            Ok(decision)
        }
        Commands::PreTool => {
            let payload = take_hook_payload(&mut hook_payload)?;
            run_pre_tool(&config, &project_root, &payload)
        }
        Commands::PostMlLint => {
            let payload = take_hook_payload(&mut hook_payload)?;
            if auditor::is_auditable_tool_payload(&payload) {
                let _ = auditor::record_session_activity(
                    &config,
                    &project_root,
                    payload.session_id.as_deref(),
                    payload.tool_name.as_deref().unwrap_or("post-ml-lint"),
                );
            }
            if !config.ml_linter.enabled {
                return Ok(HookDecision::Allow);
            }
            let decision = ml_linter::lint_post_tool(&config, &project_root, &payload)?;
            maybe_alert(&config, "ML Linter Blocked", &decision);
            Ok(decision)
        }
        Commands::PostTool { skip_lint } => {
            let payload = take_hook_payload(&mut hook_payload)?;
            run_post_tool(&config, &project_root, &payload, skip_lint)
        }
        Commands::Approve {
            request_id,
            last,
            index,
            dry_run,
            yes,
            reason,
            grantor,
            approve_token,
            json: json_flag,
        } => {
            run_approve(
                &config,
                &project_root,
                request_id.as_deref(),
                last,
                index,
                dry_run,
                yes,
                reason.as_deref(),
                grantor.as_deref(),
                approve_token.as_deref(),
                json_flag,
            )?;
            Ok(HookDecision::Allow)
        }
        Commands::Grants { action } => {
            run_grants(&config, &project_root, action)?;
            Ok(HookDecision::Allow)
        }
        Commands::Scan {
            json: json_flag,
            apply,
            preset,
        } => {
            let config_path = cli
                .config
                .clone()
                .unwrap_or_else(|| project_root.join("veriguard.toml"));
            let preset_kind = match preset.as_deref() {
                None => None,
                Some("ml-research") => Some(scanner::PresetKind::MlResearch),
                Some(other) => {
                    return Err(veriguard::VeriGuardError::Config(format!(
                        "unknown preset '{other}'; supported presets: ml-research"
                    )));
                }
            };
            run_scan(
                &config,
                &project_root,
                &config_path,
                json_flag,
                apply,
                preset_kind,
            )?;
            Ok(HookDecision::Allow)
        }
        Commands::Status {
            pending,
            json: json_flag,
        } => {
            run_status(&config, &project_root, json_flag, pending)?;
            Ok(HookDecision::Allow)
        }
        Commands::AuditIntent {
            close_only,
            clear_pending,
            manual,
        } => {
            let payload = take_hook_payload(&mut hook_payload)?;
            if close_only {
                if clear_pending {
                    auditor::close_session_state(
                        &config,
                        &project_root,
                        payload.session_id.as_deref(),
                    );
                } else {
                    vault::clear_session_live(
                        &config,
                        &project_root,
                        payload.session_id.as_deref(),
                    );
                }
                return Ok(HookDecision::Allow);
            }
            let decision = if manual {
                auditor::audit_intent_manual(&config, &project_root, &payload)?
            } else {
                auditor::audit_intent(&config, &project_root, &payload)?
            };
            maybe_alert(&config, "Cross-Auditor Blocked", &decision);
            Ok(decision)
        }
        Commands::Vault { action } => {
            match action {
                VaultAction::Log {
                    limit,
                    json: json_flag,
                } => {
                    vault::run_log(&config, &project_root, limit, json_flag)?;
                }
                VaultAction::Prune {
                    keep_days,
                    keep_snapshots,
                    dry_run,
                    json: json_flag,
                } => {
                    let options = vault::PruneOptions::from_config(&config).with_overrides(
                        keep_days,
                        keep_snapshots,
                        dry_run,
                    );
                    vault::run_prune(&config, &project_root, options, json_flag)?;
                }
                VaultAction::Restore { snapshot_id } => {
                    vault::run_restore(&config, &project_root, &snapshot_id)?;
                }
            }
            Ok(HookDecision::Allow)
        }
        Commands::Ui { .. } => unreachable!("handled prior to Config::load"),
        Commands::Help { .. } | Commands::Completions { .. } => {
            unreachable!("handled prior to Config::load")
        }
    }
}

fn maybe_alert(config: &Config, title: &str, decision: &HookDecision) {
    if let HookDecision::Block(reason) = decision {
        notify::send_desktop_alert(
            config.general.desktop_alert,
            &format!("VeriGuard: {title}"),
            reason,
        );
    }
}

fn approval_token_arg(cli: Option<&str>) -> Option<String> {
    cli.map(str::to_string)
        .or_else(|| std::env::var("VERIGUARD_APPROVE_TOKEN").ok())
}

fn require_human_gate(
    config: &Config,
    project_root: &std::path::Path,
    cli_token: Option<&str>,
) -> Result<()> {
    if std::io::stdin().is_terminal() {
        return Ok(());
    }
    let token = approval_token_arg(cli_token);
    if grants::valid_approve_token(config, project_root, token.as_deref()) {
        return Ok(());
    }
    Err(veriguard::VeriGuardError::Config(
        "approval requires an interactive TTY or a valid \
         --approve-token/VERIGUARD_APPROVE_TOKEN (project-vault approval token); failing closed"
            .to_string(),
    ))
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn select_pending_grant(
    config: &Config,
    project_root: &std::path::Path,
    request_id: Option<&str>,
    last: bool,
    index: Option<usize>,
) -> Result<grants::GrantRecord> {
    if last && index.is_some() {
        return Err(veriguard::VeriGuardError::Config(
            "--last and --index are mutually exclusive".to_string(),
        ));
    }
    if let Some(id) = request_id.filter(|id| *id != "-") {
        return grants::get(config, project_root, id).ok_or_else(|| {
            veriguard::VeriGuardError::Vault(format!("grant request '{id}' not found"))
        });
    }
    let pending = grants::pending(config, project_root);
    if last {
        return pending.into_iter().next().ok_or_else(|| {
            veriguard::VeriGuardError::Vault("no pending release requests".to_string())
        });
    }
    if let Some(n) = index {
        return pending.into_iter().nth(n.saturating_sub(1)).ok_or_else(|| {
            veriguard::VeriGuardError::Vault(format!("pending request index {n} out of range"))
        });
    }
    if !std::io::stdin().is_terminal() {
        return Err(veriguard::VeriGuardError::Config(
            "non-interactive approve requires an id, --last, or --index (use `veriguard grants \
             list --pending --json` to discover ids)"
                .to_string(),
        ));
    }
    if pending.is_empty() {
        return Err(veriguard::VeriGuardError::Vault(
            "no pending release requests".to_string(),
        ));
    }
    println!("待核准的放行請求（新→舊）：");
    for (i, record) in pending.iter().enumerate() {
        println!(
            "  {}. {id}  {path}  tier={tier}",
            i + 1,
            id = record.request_id,
            path = if record.rel_path.is_empty() {
                record.path.as_str()
            } else {
                record.rel_path.as_str()
            },
            tier = record.tier,
        );
    }
    let answer = prompt_line("輸入編號（空白取消）: ")?;
    let n: usize = answer
        .parse()
        .map_err(|_| veriguard::VeriGuardError::Config(format!("invalid selection '{answer}'")))?;
    pending
        .into_iter()
        .nth(n.saturating_sub(1))
        .ok_or_else(|| veriguard::VeriGuardError::Vault(format!("selection {n} out of range")))
}

#[allow(clippy::too_many_arguments)]
fn run_approve(
    config: &Config,
    project_root: &std::path::Path,
    request_id: Option<&str>,
    last: bool,
    index: Option<usize>,
    dry_run: bool,
    yes: bool,
    reason: Option<&str>,
    grantor: Option<&str>,
    approve_token: Option<&str>,
    json_flag: bool,
) -> Result<()> {
    if !dry_run {
        require_human_gate(config, project_root, approve_token)?;
    }
    let record = select_pending_grant(config, project_root, request_id, last, index)?;
    if dry_run {
        let payload = json!({
            "ok": true,
            "dry_run": true,
            "request_id": record.request_id,
            "path": record.path,
            "rel_path": record.rel_path,
            "rule": record.rule,
            "tier": record.tier,
            "tool": record.tool,
            "expires_at": record.expires_at,
            "old_sha256": record.old_sha256,
        });
        if json_flag {
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "（dry-run，不改狀態）\n  ID: {}\n  檔案: {}\n  規則: {}\n  級別: {}\n  工具: {}\n  有效至: {}\n  修改前 SHA-256: {}",
                record.request_id,
                if record.rel_path.is_empty() { record.path.as_str() } else { record.rel_path.as_str() },
                record.rule,
                record.tier,
                record.tool,
                record.expires_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
                record.old_sha256.clone().unwrap_or_else(|| "（檔案不存在）".to_string()),
            );
        }
        return Ok(());
    }
    if std::io::stdin().is_terminal() && !yes {
        let answer = prompt_line(&format!(
            "核准 {}（{}）？[y/N]: ",
            record.request_id,
            if record.rel_path.is_empty() {
                record.path.as_str()
            } else {
                record.rel_path.as_str()
            }
        ))?;
        if !matches!(answer.as_str(), "y" | "Y" | "yes" | "YES") {
            return Err(veriguard::VeriGuardError::Config(
                "approval cancelled".to_string(),
            ));
        }
    }
    let grantor = grantor
        .map(str::to_string)
        .or_else(|| std::env::var("VERIGUARD_APPROVER").ok());
    let approved = grants::approve(
        config,
        project_root,
        &record.request_id,
        reason,
        grantor.as_deref(),
    )?;
    if json_flag {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "request_id": approved.request_id,
                "path": approved.path,
                "rel_path": approved.rel_path,
                "rule": approved.rule,
                "tier": approved.tier,
                "tool": approved.tool,
                "expires_at": approved.expires_at,
                "approver": approved.approver,
            }))?
        );
    } else {
        println!(
            "已核准單次放行 {id}\n  檔案: {path}\n  級別: {tier}（規則: {rule}）\n  有效至: {expires}\n下一次代理重試完全相同的修改時將自動放行；完成後自動更新基準。",
            id = approved.request_id,
            path = if approved.rel_path.is_empty() { approved.path.as_str() } else { approved.rel_path.as_str() },
            tier = approved.tier,
            rule = approved.rule,
            expires = approved.expires_at.map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string()).unwrap_or_default(),
        );
    }
    Ok(())
}

fn print_pending_or_denied(
    json_flag: bool,
    status: &str,
    payload: Value,
    exit_code: i32,
) -> Result<()> {
    if json_flag {
        println!("{}", serde_json::to_string_pretty(&payload)?);
        CLI_EXIT_OVERRIDE.store(exit_code, Ordering::SeqCst);
        return Ok(());
    }
    if exit_code == 3 {
        println!(
            "狀態: pending_human（等待人工核准）\n  ID: {}\n  檔案: {}\n  下一步: 請人類執行 veriguard approve {} --reason \"...\"",
            payload["request_id"].as_str().unwrap_or(""),
            payload["rel_path"].as_str().unwrap_or(""),
            payload["request_id"].as_str().unwrap_or(""),
        );
        CLI_EXIT_OVERRIDE.store(3, Ordering::SeqCst);
        return Ok(());
    }
    Err(veriguard::VeriGuardError::Config(format!(
        "request denied: {status}"
    )))
}

#[allow(clippy::too_many_arguments)]
// The request fields mirror the CLI flags; grouping them into a struct would
// only duplicate the clap definitions without improving readability.
fn run_grant_request(
    config: &Config,
    project_root: &std::path::Path,
    path: &str,
    ttl: Option<u64>,
    uses: u32,
    reason: Option<&str>,
    session_id: Option<&str>,
    json_flag: bool,
) -> Result<()> {
    let deny = |message: String| -> Result<()> {
        let payload = json!({"status": "denied", "message": message});
        if json_flag {
            println!("{}", serde_json::to_string_pretty(&payload)?);
            CLI_EXIT_OVERRIDE.store(2, Ordering::SeqCst);
            Ok(())
        } else {
            Err(veriguard::VeriGuardError::Config(message))
        }
    };
    if uses != 1 {
        return deny("multi-use grants are not supported yet; use --uses 1".to_string());
    }
    let ttl = ttl.unwrap_or(config.protection.grant_ttl_secs);
    if !(30..=86_400).contains(&ttl) {
        return deny("--ttl must be between 30 and 86400 seconds".to_string());
    }
    if ttl > config.protection.grant_ttl_secs {
        return deny(format!(
            "--ttl {ttl}s exceeds the project grant_ttl_secs cap ({}s); refusing",
            config.protection.grant_ttl_secs
        ));
    }
    let raw = std::path::PathBuf::from(path);
    let absolute = if raw.is_absolute() {
        raw
    } else {
        project_root.join(raw)
    };
    let resolved = policy::normalize_lexical(&absolute);
    let rel = policy::project_relative_path(project_root, &resolved).unwrap_or_default();
    if rel.is_empty() {
        return deny("self-grant requests must target a path inside the project".to_string());
    }
    let matcher = policy::ImmutableMatcher::new(config, project_root)?;
    let matched = matcher.match_protection(&resolved.to_string_lossy());
    let Some((pattern, entry)) = matched else {
        return deny("path is not protected; no release is needed".to_string());
    };
    if !entry.blocking() {
        return deny(format!(
            "path is tier '{}' (not blocked); no release is needed",
            entry.tier_label()
        ));
    }
    if entry.source == "mandatory floor" {
        return deny("mandatory floor paths can never be agent self-granted".to_string());
    }
    let first = rel.split('/').next().unwrap_or("");
    if matches!(
        first,
        "eval"
            | "evals"
            | "tests"
            | "test"
            | "benchmarks"
            | "benchmark"
            | ".claude"
            | ".codex"
            | ".git"
    ) || rel == "veriguard.toml"
    {
        return deny(format!(
            "path '{rel}' is permanently excluded from agent self-grants"
        ));
    }
    if config.protection.locked_grant_mode == veriguard::config::LockedGrantMode::Disabled {
        return deny("locked_grant_mode = \"disabled\" forbids all grants".to_string());
    }
    if !entry.allow_single_grant {
        return deny("this rule sets allow_single_grant = false".to_string());
    }
    let resolved_str = resolved.to_string_lossy().to_string();
    let old_sha = grants::current_file_sha(&resolved_str);
    let session = session_id
        .map(str::to_string)
        .or_else(|| std::env::var("VERIGUARD_SESSION_ID").ok())
        .unwrap_or_else(|| "cli".to_string());
    let request = grants::PendingRequest {
        rel_path: &rel,
        resolved_path: &resolved_str,
        rule: &pattern,
        tier: entry.tier_label(),
        tool: "agent-request",
        old_sha256: old_sha.as_deref(),
        session_id: Some(&session),
    };
    // Hold one project-vault lock across the check-then-approve sequence so two
    // concurrent requests cannot both pass the cap check.
    let _vault_lock = vault::lock_project_vault(config, project_root)?;
    let Some(record) =
        grants::record_pending_with_ttl_locked(config, project_root, &request, Some(ttl))
    else {
        return Err(veriguard::VeriGuardError::Vault(
            "failed to record the pending request".to_string(),
        ));
    };
    let pending_payload = |reason: &str, record: &grants::GrantRecord| {
        json!({
            "status": "pending_human",
            "message": reason,
            "request_id": record.request_id,
            "path": record.path,
            "rel_path": record.rel_path,
            "rule": record.rule,
            "tier": record.tier,
            "expires_at": record.expires_at,
        })
    };
    if config.protection.agent_self_grant != veriguard::config::AgentSelfGrant::Capped {
        return print_pending_or_denied(
            json_flag,
            "agent_self_grant is off",
            pending_payload("agent_self_grant is off; a human must approve", &record),
            3,
        );
    }
    if !entry.allow_agent_self_grant {
        return print_pending_or_denied(
            json_flag,
            "rule disallows agent self-grant",
            pending_payload("rule sets allow_agent_self_grant = false", &record),
            3,
        );
    }
    let max = config.protection.max_self_grants_per_session;
    let used = grants::self_grant_count(config, project_root, &session);
    if max == 0 || used as u64 >= max {
        return print_pending_or_denied(
            json_flag,
            "self-grant cap reached",
            pending_payload("session self-grant cap reached", &record),
            3,
        );
    }
    let window_limit = if config.protection.max_self_grants_per_window == 0 {
        max.saturating_mul(2)
    } else {
        config.protection.max_self_grants_per_window
    };
    let used_window =
        grants::self_grant_count_window(config, project_root, config.protection.grant_ttl_secs);
    if window_limit == 0 || used_window as u64 >= window_limit {
        return print_pending_or_denied(
            json_flag,
            "project self-grant window cap reached",
            pending_payload("project-wide self-grant window cap reached", &record),
            3,
        );
    }
    let approved = grants::approve_with_caller_locked(
        config,
        project_root,
        &record.request_id,
        reason,
        Some("agent:self"),
        "agent",
    )?;
    auditlog::try_append_event(
        config,
        project_root,
        auditlog::make_event(
            "agent_self_grant",
            json!({
                "request_id": approved.request_id,
                "path": approved.path,
                "rel_path": approved.rel_path,
                "session_id": session,
                "caller": "agent",
                "uses": 1,
                "session_count": used + 1,
                "cap": max,
            }),
        ),
    );
    notify::send_desktop_alert(
        config.general.desktop_alert,
        "VeriGuard: Agent self-grant",
        &format!(
            "agent self-approved {} for {} (session {}, {}/{})",
            approved.request_id,
            if approved.rel_path.is_empty() {
                approved.path.as_str()
            } else {
                approved.rel_path.as_str()
            },
            session,
            used + 1,
            max
        ),
    );
    if json_flag {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "approved",
                "request_id": approved.request_id,
                "path": approved.path,
                "rel_path": approved.rel_path,
                "tier": approved.tier,
                "rule": approved.rule,
                "expires_at": approved.expires_at,
                "uses": 1,
                "session_id": session,
                "session_self_grants": used + 1,
                "max_self_grants_per_session": max,
            }))?
        );
    } else {
        println!(
            "已自助核准 {id}（session {session}，本 session 第 {count}/{max} 次）\n  檔案: {path}\n  有效至: {expires}",
            id = approved.request_id,
            path = if approved.rel_path.is_empty() { approved.path.as_str() } else { approved.rel_path.as_str() },
            expires = approved.expires_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
            count = used + 1,
        );
    }
    Ok(())
}

fn run_grants_wait(
    config: &Config,
    project_root: &std::path::Path,
    request_id: &str,
    timeout: Option<u64>,
    json_flag: bool,
) -> Result<()> {
    let timeout = timeout.unwrap_or(120).clamp(1, 3600);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    loop {
        let record = grants::get(config, project_root, request_id).ok_or_else(|| {
            veriguard::VeriGuardError::Vault(format!("grant request '{request_id}' not found"))
        })?;
        match record.state {
            grants::GrantState::Approved
            | grants::GrantState::Consumed
            | grants::GrantState::ConsumedNoEffect
            | grants::GrantState::Finalized => {
                if json_flag {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "approved",
                            "request_id": record.request_id,
                            "state": record.state,
                            "expires_at": record.expires_at,
                        }))?
                    );
                } else {
                    println!(
                        "request {} is {}",
                        record.request_id,
                        format_state(record.state)
                    );
                }
                return Ok(());
            }
            grants::GrantState::Rejected | grants::GrantState::Expired => {
                let payload = json!({
                    "status": "denied",
                    "request_id": record.request_id,
                    "state": record.state,
                });
                if json_flag {
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                    CLI_EXIT_OVERRIDE.store(2, Ordering::SeqCst);
                    return Ok(());
                }
                return Err(veriguard::VeriGuardError::Vault(format!(
                    "request '{}' is {}",
                    record.request_id,
                    format_state(record.state)
                )));
            }
            grants::GrantState::Pending => {}
        }
        if std::time::Instant::now() >= deadline {
            let payload = json!({
                "status": "pending_human",
                "request_id": request_id,
                "timeout_secs": timeout,
            });
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&payload)?);
                CLI_EXIT_OVERRIDE.store(3, Ordering::SeqCst);
                return Ok(());
            }
            println!("等待逾時：request {request_id} 仍待人工核准。");
            CLI_EXIT_OVERRIDE.store(3, Ordering::SeqCst);
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

fn run_grants_watch(
    config: &Config,
    project_root: &std::path::Path,
    interval: Option<u64>,
) -> Result<()> {
    let interval = interval.unwrap_or(2).clamp(1, 300);
    loop {
        grants::expire_stale(config, project_root);
        let pending = grants::pending(config, project_root);
        println!(
            "{}  pending={}",
            chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
            pending.len()
        );
        for record in &pending {
            println!(
                "  {id}  {path}  tier={tier}  expires={expires}",
                id = record.request_id,
                path = if record.rel_path.is_empty() {
                    record.path.as_str()
                } else {
                    record.rel_path.as_str()
                },
                tier = record.tier,
                expires = record
                    .expires_at
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_default(),
            );
        }
        std::io::stdout().flush()?;
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
}

fn run_grants(
    config: &Config,
    project_root: &std::path::Path,
    action: Option<GrantsAction>,
) -> Result<()> {
    grants::expire_stale(config, project_root);
    match action {
        Some(GrantsAction::Revoke {
            request_id,
            last,
            approve_token,
            json: json_flag,
        }) => {
            require_human_gate(config, project_root, approve_token.as_deref())?;
            let record = if let Some(id) = request_id.filter(|id| id != "-") {
                grants::get(config, project_root, &id).ok_or_else(|| {
                    veriguard::VeriGuardError::Vault(format!("grant request '{id}' not found"))
                })?
            } else if last {
                grants::list(config, project_root)
                    .into_iter()
                    .find(|r| r.state == grants::GrantState::Pending)
                    .ok_or_else(|| {
                        veriguard::VeriGuardError::Vault("no pending release requests".to_string())
                    })?
            } else {
                return Err(veriguard::VeriGuardError::Config(
                    "grants revoke requires an id or --last".to_string(),
                ));
            };
            let revoked = grants::revoke(config, project_root, &record.request_id)?;
            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "request_id": revoked.request_id,
                        "path": revoked.path,
                        "state": revoked.state,
                    }))?
                );
            } else {
                println!("已撤銷放行請求 {}: {}", revoked.request_id, revoked.path);
            }
        }
        Some(GrantsAction::Request {
            path,
            ttl,
            uses,
            reason,
            session_id,
            json: json_flag,
        }) => {
            run_grant_request(
                config,
                project_root,
                &path,
                ttl,
                uses,
                reason.as_deref(),
                session_id.as_deref(),
                json_flag,
            )?;
        }
        Some(GrantsAction::Wait {
            request_id,
            timeout,
            json: json_flag,
        }) => {
            run_grants_wait(config, project_root, &request_id, timeout, json_flag)?;
        }
        Some(GrantsAction::Watch { interval }) => {
            run_grants_watch(config, project_root, interval)?;
        }
        Some(GrantsAction::List {
            pending,
            limit,
            json: json_flag,
        }) => {
            let records = if pending {
                grants::pending(config, project_root)
            } else {
                grants::list(config, project_root)
            };
            let max = limit.unwrap_or(records.len());
            let records: Vec<_> = records.into_iter().take(max).collect();
            if json_flag {
                println!("{}", serde_json::to_string_pretty(&records)?);
            } else if records.is_empty() {
                println!(
                    "{}",
                    if pending {
                        "目前沒有待核准的放行請求。"
                    } else {
                        "目前沒有任何放行請求/紀錄。"
                    }
                );
            } else {
                println!("放行請求與紀錄（新→舊，前 {} 筆）：", records.len());
                for record in &records {
                    println!(
                        "  [{state}] {id}  tier={tier}  rule={rule}  tool={tool}",
                        state = format_state(record.state),
                        id = record.request_id,
                        tier = record.tier,
                        rule = record.rule,
                        tool = record.tool,
                    );
                    let display = if record.rel_path.is_empty() {
                        record.path.clone()
                    } else {
                        record.rel_path.clone()
                    };
                    println!("      檔案: {display}");
                    if let Some(ref approver) = record.approver {
                        println!("      核准人: {approver}");
                    }
                    if let Some(ref reason) = record.reason {
                        println!("      原因: {reason}");
                    }
                    if let Some(exp) = record.expires_at {
                        println!("      有效至: {}", exp.format("%Y-%m-%d %H:%M:%S UTC"));
                    }
                }
            }
        }
        None => {
            let records = grants::list(config, project_root);
            if records.is_empty() {
                println!("目前沒有任何放行請求/紀錄。");
                return Ok(());
            }
            println!("放行請求與紀錄（新→舊）：");
            for record in &records {
                println!(
                    "  [{state}] {id}  tier={tier}  rule={rule}",
                    state = format_state(record.state),
                    id = record.request_id,
                    tier = record.tier,
                    rule = record.rule,
                );
            }
        }
    }
    Ok(())
}

fn format_state(state: grants::GrantState) -> String {
    match state {
        grants::GrantState::Pending => "待核准".to_string(),
        grants::GrantState::Approved => "已核准".to_string(),
        grants::GrantState::Consumed => "已消耗（待收斂）".to_string(),
        grants::GrantState::ConsumedNoEffect => "已消耗（無變更）".to_string(),
        grants::GrantState::Finalized => "已完成（基準已更新）".to_string(),
        grants::GrantState::Rejected => "已拒絕/撤銷".to_string(),
        grants::GrantState::Expired => "已過期".to_string(),
    }
}

fn run_scan(
    config: &Config,
    project_root: &std::path::Path,
    config_path: &std::path::Path,
    json_flag: bool,
    apply: bool,
    preset: Option<scanner::PresetKind>,
) -> Result<()> {
    let scan = scanner::scan_project(project_root)?;
    if json_flag {
        println!("{}", serde_json::to_string_pretty(&scan)?);
    } else {
        print!("{}", scanner::render_checklist(&scan));
    }
    let preset_rules = preset.map(|kind| match kind {
        scanner::PresetKind::MlResearch => scanner::research_preset_rules(),
    });
    if !apply && preset_rules.is_none() {
        return Ok(());
    }
    let mut cfg = config.clone();
    let mut applied = 0usize;
    if let Some(rules) = &preset_rules {
        let rules_added = scanner::apply_preset(&mut cfg, rules);
        let lint_changed = usize::from(cfg.ml_linter.enabled != config.ml_linter.enabled);
        applied += rules_added + lint_changed;
    }
    // General scan suggestions are a separate, opt-in action: only `--apply`
    // merges them. `--preset` alone writes the preset rules and nothing else.
    if apply {
        let applied_scan = scanner::apply_suggestions(&mut cfg, &scan.suggestions);
        applied += applied_scan;
    }
    cfg.validate()
        .map_err(|errs| veriguard::VeriGuardError::Config(errs.join("; ")))?;
    // Only an existing, semantically valid config with no changes may skip
    // writing. A missing config must still be created (Core initialization),
    // even when the scanner has no new suggestions to merge.
    if config_path.exists() && cfg == *config {
        println!(
            "沒有需要寫入的變更：{}（設定已是最新）",
            config_path.display()
        );
        return Ok(());
    }
    cfg.save(config_path)?;
    auditlog::try_append_event(
        config,
        project_root,
        auditlog::make_event(
            "protection_updated",
            json!({
                "source": if preset_rules.is_some() { "scan --preset" } else { "scan --apply" },
                "applied": applied,
                "config_path": config_path.display().to_string()
            }),
        ),
    );
    println!(
        "已套用 {applied} 條規則至 {}（原有規則保留）",
        config_path.display()
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_status(
    config: &Config,
    project_root: &std::path::Path,
    json_flag: bool,
    pending_only: bool,
) -> Result<()> {
    grants::expire_stale(config, project_root);
    let matcher = policy::ImmutableMatcher::new(config, project_root)?;
    let grants_list = grants::list(config, project_root);
    let pending_grants = grants::pending(config, project_root);
    let mut self_grant_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for record in &grants_list {
        if record.caller.as_deref() == Some("agent")
            && matches!(
                record.state,
                grants::GrantState::Approved
                    | grants::GrantState::Consumed
                    | grants::GrantState::ConsumedNoEffect
                    | grants::GrantState::Finalized
            )
        {
            let session = record
                .session_id
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            *self_grant_counts.entry(session).or_default() += 1;
        }
    }
    let audit_tail = auditlog::tail(config, project_root, 10);

    if json_flag {
        let entries: Vec<Value> = matcher
            .entries()
            .iter()
            .map(|e| {
                json!({
                    "patterns": e.patterns,
                    "tier": e.tier_label(),
                    "allow_single_grant": e.allow_single_grant,
                    "source": e.source,
                    "delegated_guard": e.delegated_guard,
                    "delegated_note": e.delegated_note,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "project_root": project_root.display().to_string(),
                "approve_token_configured": grants::approve_token_configured(config, project_root),
                "cross_auditor": {
                    "enabled": config.cross_auditor.enabled,
                    "timeout_secs": config.cross_auditor.timeout_secs,
                    "destination": auditor::effective_endpoint(config),
                    "include_task_prompt": config.cross_auditor.include_task_prompt,
                    "include_untracked_content": config.cross_auditor.include_untracked_content,
                },
                "protection": entries,
                "grants": grants_list,
                "pending_grants": pending_grants,
                "pending_approve_commands": pending_grants
                    .iter()
                    .map(|record| format!("veriguard approve {} --reason \"<why>\"", record.request_id))
                    .collect::<Vec<_>>(),
                "self_grant_counts": self_grant_counts,
                "audit_tail": audit_tail,
            }))?
        );
        return Ok(());
    }

    println!("VeriGuard 保護狀態：{}", project_root.display());
    println!(
        "人工核准 token：{}（路徑不公開）",
        if grants::approve_token_configured(config, project_root) {
            "已設定"
        } else {
            "未設定"
        }
    );
    println!(
        "\n審查模型：{}（judge 逾時 {} 秒）",
        if config.cross_auditor.enabled {
            "已啟用"
        } else {
            "未啟用"
        },
        config.cross_auditor.timeout_secs,
    );
    println!("外送目的地：{}", auditor::effective_endpoint(config));
    println!(
        "外送範圍：任務指示={}；未追蹤檔案內容={}（金鑰檔/Vault 狀態/敏感未追蹤檔一律排除）",
        if config.cross_auditor.include_task_prompt {
            "包含"
        } else {
            "排除"
        },
        if config.cross_auditor.include_untracked_content {
            "包含"
        } else {
            "排除（僅檔名/類型/大小）"
        }
    );
    println!("\n保護規則（優先序由上至下）：");
    for entry in matcher.entries() {
        println!(
            "  [{}] {}（放行: {}；來源: {}）",
            entry.tier_label(),
            entry.patterns.join(", "),
            if entry.allow_single_grant {
                "可"
            } else {
                "否"
            },
            entry.source,
        );
        if let Some(ref guard) = entry.delegated_guard {
            println!("    分工 guard: {guard}");
        }
    }
    println!(
        "\n未列出路徑預設: {:?}（none = 僅 Vault 預寫快照，無額外訊息）",
        config.protection.default_tier
    );
    println!("\nAgent 自助放行次數（caller=agent，依 session）：");
    if self_grant_counts.is_empty() {
        println!("  （無）");
    }
    for (session, count) in &self_grant_counts {
        println!("  {session}: {count}");
    }
    println!("\n放行請求（前 10 筆）：");
    if grants_list.is_empty() {
        println!("  （無）");
    }
    for record in grants_list.iter().take(10) {
        let display = if record.rel_path.is_empty() {
            record.path.clone()
        } else {
            record.rel_path.clone()
        };
        println!(
            "  [{state}] {id}  {display}",
            state = format_state(record.state),
            id = record.request_id,
        );
    }
    if pending_only {
        println!("\n待核准請求（可直接複製）：");
        if pending_grants.is_empty() {
            println!("  （無）");
        }
        for record in &pending_grants {
            println!(
                "  veriguard approve {} --reason \"<why>\"",
                record.request_id
            );
        }
    }
    println!("\n近期稽核事件（前 10 筆）：");
    if audit_tail.is_empty() {
        println!("  （無）");
    }
    for line in audit_tail {
        println!("  {line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::collections::HashSet;

    fn collect_leaf_commands(command: &clap::Command, prefix: &str, out: &mut HashSet<String>) {
        let children: Vec<&clap::Command> = command.get_subcommands().collect();
        if children.is_empty() {
            if !prefix.is_empty() {
                out.insert(prefix.to_string());
            }
            return;
        }
        for child in children {
            let name = if prefix.is_empty() {
                child.get_name().to_string()
            } else {
                format!("{prefix} {}", child.get_name())
            };
            collect_leaf_commands(child, &name, out);
        }
    }

    #[test]
    fn help_schema_exposes_cli_first_approval_ux() {
        let schema = help_schema();
        let commands = schema["commands"].as_array().expect("commands");
        let by_name = |name: &str| {
            commands
                .iter()
                .find(|entry| entry["name"] == name)
                .unwrap_or_else(|| panic!("missing schema command {name}"))
                .clone()
        };
        for name in ["approve", "grants request", "grants wait"] {
            let codes = by_name(name)["exit_codes"]
                .as_array()
                .expect("exit codes")
                .iter()
                .filter_map(|v| v.as_u64())
                .collect::<Vec<_>>();
            assert!(codes.contains(&3), "{name} must document pending_human=3");
        }
        for name in [
            "grants list",
            "grants request",
            "grants wait",
            "grants watch",
            "completions",
        ] {
            let _ = by_name(name);
        }
        assert!(by_name("grants list")["json"].as_bool().unwrap());
        assert!(by_name("approve")["json"].as_bool().unwrap());
    }

    #[test]
    fn help_schema_matches_the_clap_subcommand_tree() {
        let mut clap_names = HashSet::new();
        collect_leaf_commands(&Cli::command(), "", &mut clap_names);

        let schema = help_schema();
        let schema_names: HashSet<String> = schema["commands"]
            .as_array()
            .expect("commands array")
            .iter()
            .map(|entry| entry["name"].as_str().expect("command name").to_string())
            .collect();

        assert_eq!(
            clap_names, schema_names,
            "help_schema() must cover exactly the clap subcommand tree"
        );
    }
}
