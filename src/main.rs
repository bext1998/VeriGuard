use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use veriguard::config::Config;
use veriguard::protocol::{HookDecision, HookPayload};
use veriguard::ui_server::{self, UiServerOptions};
use veriguard::{
    auditlog, auditor, bash_guard, grants, ml_linter, notify, policy, scanner, vault, Result,
};

/// Global fail-closed state. Defaults to `true` before configuration is loaded
/// so any startup, CLI, config, or panic failure deterministically exits with 2.
static FAIL_CLOSED: AtomicBool = AtomicBool::new(true);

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
  2  deterministic block (policy violation, fail-closed infrastructure error,
     malformed config, corrupt hook JSON, or auditor timeout)

AGENT NOTES:
  * Hook subcommands (session-init, pre-tool, post-ml-lint, post-tool,
    audit-intent) read one Hook JSON object from stdin.
  * --format antigravity only applies to those hook subcommands; human/CLI
    subcommands ignore it and print a warning.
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

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Hook: initialize session baselines and vault state (stdin Hook JSON; writes vault snapshots; exit 0/2)
    SessionInit,

    /// Hook: enforce tiers + bash AST guard + pre-edit snapshots (stdin Hook JSON; exit 2 on block)
    PreTool,

    /// Hook: run the post-edit ML/Python AST linter (stdin Hook JSON; writes session findings)
    PostMlLint,

    /// Hook: ML lint + grant finalize + baseline update (stdin Hook JSON; writes vault/baseline)
    PostTool,

    /// Human: approve one pending single-shot release (content-hash verified; writes grant + audit)
    Approve {
        /// 16-hex request id from the block diagnostic (or shown in `veriguard ui`)
        request_id: String,
        /// Why the release is being approved (recorded in the audit log)
        #[arg(long)]
        reason: Option<String>,
        /// Free-form approver identity recorded in the audit log
        #[arg(long)]
        grantor: Option<String>,
    },

    /// Human: list or revoke single-shot release grants (revoke writes the grant record)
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
    },

    /// Show protection tiers, delegated guards, pending grants, and recent audit events (--json)
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Hook: cross-model intent/contract audit on Stop (stdin Hook JSON; may call the auditor; exit 2 on block)
    AuditIntent,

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
}

#[derive(Debug, Subcommand)]
enum GrantsAction {
    /// List grant records (default)
    List {
        /// Maximum number of entries to display
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Revoke a pending or approved grant
    Revoke {
        /// Request id to revoke
        request_id: String,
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

    match execute(cli) {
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

/// Subcommands that speak the hook protocol on stdin/stdout. Everything else is
/// a human/CLI command and must never be routed through `run_antigravity`.
fn is_hook_command(command: &Commands) -> bool {
    matches!(
        command,
        Commands::SessionInit
            | Commands::PreTool
            | Commands::PostMlLint
            | Commands::PostTool
            | Commands::AuditIntent
    )
}

fn command_label(command: &Commands) -> &'static str {
    match command {
        Commands::SessionInit => "session-init",
        Commands::PreTool => "pre-tool",
        Commands::PostMlLint => "post-ml-lint",
        Commands::PostTool => "post-tool",
        Commands::AuditIntent => "audit-intent",
        Commands::Approve { .. } => "approve",
        Commands::Grants { .. } => "grants",
        Commands::Scan { .. } => "scan",
        Commands::Status { .. } => "status",
        Commands::Vault { .. } => "vault",
        Commands::Ui { .. } => "ui",
        Commands::Help { .. } => "help",
    }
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

    json!({
        "name": "veriguard",
        "version": env!("CARGO_PKG_VERSION"),
        "exit_codes": {
            "0": "allow or warn (warnings go to stderr)",
            "2": "deterministic block, or fail-closed error (never 1)"
        },
        "notes": [
            "Hook subcommands read one Hook JSON object from stdin.",
            "--format antigravity only changes hook subcommands; other commands ignore it with a warning.",
            "On a block, look for a `veriguard approve <16-hex-id> --reason \"...\"` line; if present give that id to a human (never self-approve). A sealed path (完全封死) has no approve line and no request id: ask the user to change veriguard.toml. delegated/audit tiers do not block.",
            "The CLI name is `veriguard`; there is no `vg` alias."
        ],
        "commands": [
            hook("session-init", "Initialize session baselines and vault state.", vec!["veriguard session-init < hook.json"]),
            hook("pre-tool", "Enforce tiered protection, bash AST guard, and pre-edit vault snapshots.", vec!["veriguard pre-tool < tool-call.json"]),
            hook("post-ml-lint", "Run the post-edit ML/Python AST linter.", vec!["veriguard post-ml-lint < tool-result.json"]),
            hook("post-tool", "Run ML lint, finalize grants, and commit an approved baseline.", vec!["veriguard post-tool < tool-result.json"]),
            hook("audit-intent", "Run the cross-model contract audit on Stop.", vec!["veriguard audit-intent < stop.json"]),
            command("approve", false, false, "Human-only single-shot approval (content-hash verified).", vec!["veriguard approve 0123456789abcdef --reason \"approved by reviewer\""]),
            command("grants list", false, false, "List single-shot grant records.", vec!["veriguard grants list --limit 10"]),
            command("grants revoke", false, false, "Revoke a pending or approved grant record.", vec!["veriguard grants revoke <request_id>"]),
            command("scan", false, true, "Suggest tiered protection rules; --apply writes veriguard.toml.", vec!["veriguard scan", "veriguard scan --json", "veriguard scan --json --apply"]),
            command("status", false, true, "Show protection tiers, pending grants, and the audit tail.", vec!["veriguard status --json"]),
            command("vault log", false, true, "Show snapshots plus snapshot/CAS disk usage.", vec!["veriguard vault log --limit 20 --json"]),
            command("vault prune", false, true, "Apply snapshot retention and garbage-collect unreferenced CAS objects.", vec!["veriguard vault prune --keep-snapshots 100 --dry-run", "veriguard vault prune --json"]),
            command("vault restore", false, false, "Restore a snapshot byte-for-byte.", vec!["veriguard vault restore <snapshot_id>"]),
            command("ui", false, false, "Launch the local Web UI.", vec!["veriguard ui --no-open"]),
            command("help", false, true, "Print human help or this machine-readable schema.", vec!["veriguard help --json"]),
        ],
    })
}

fn discover_antigravity_root(cli: &Cli, payload: &HookPayload) -> Option<PathBuf> {
    if let Some(ref p) = cli.project_root {
        return Some(p.clone());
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

    // Global Antigravity plugin stays inert in workspaces without `veriguard.toml`
    // unless `--config` or `--project-root` was explicitly provided.
    let project_root = match discover_antigravity_root(&cli, &payload) {
        Some(root) => root,
        None if cli.config.is_none() => {
            emit_antigravity_decision(
                &cli.command,
                &HookDecision::Allow,
                payload.continuation_active,
            );
            return 0;
        }
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };

    let config = match Config::load(cli.config.as_deref(), &project_root) {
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
        Commands::PostTool => run_post_tool(&config, &project_root, &payload),
        Commands::AuditIntent => {
            if !config.cross_auditor.enabled {
                Ok(HookDecision::Allow)
            } else {
                let d = auditor::audit_intent(&config, &project_root, &payload);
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
        | Commands::Help { .. } => Ok(HookDecision::Allow),
    };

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
        Commands::AuditIntent => match decision {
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
        | Commands::PostTool
        | Commands::Vault { .. }
        | Commands::Ui { .. }
        | Commands::Approve { .. }
        | Commands::Grants { .. }
        | Commands::Scan { .. }
        | Commands::Status { .. }
        | Commands::Help { .. } => {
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
        Commands::AuditIntent => {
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
        | Commands::PostTool
        | Commands::Vault { .. }
        | Commands::Ui { .. }
        | Commands::Approve { .. }
        | Commands::Grants { .. }
        | Commands::Scan { .. }
        | Commands::Status { .. }
        | Commands::Help { .. } => json!({}),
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
        match bash_guard::evaluate_bash(config, project_root, &cmd, payload)? {
            HookDecision::Block(reason) => {
                notify::send_desktop_alert(
                    config.general.desktop_alert,
                    "VeriGuard: Bash Command Blocked",
                    &reason,
                );
                return Ok(HookDecision::Block(reason));
            }
            HookDecision::Warn(w) => warnings.push(w),
            HookDecision::Allow => {}
        }
    }

    match policy::evaluate_pre_tool(config, project_root, payload)? {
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

    vault::snapshot_before_edit(config, project_root, payload)?;

    if auditor::is_auditable_tool_payload(payload) {
        let _ = auditor::record_session_activity(
            config,
            project_root,
            payload.session_id.as_deref(),
            payload.tool_name.as_deref().unwrap_or("tool"),
        );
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

    if config.ml_linter.enabled {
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
            use clap::CommandFactory;
            Cli::command().print_help()?;
            println!();
        }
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

    let project_root = match explicit_project_root {
        Some(p) => p,
        None => {
            let claude_dir = std::env::var_os("CLAUDE_PROJECT_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            Config::resolve_project_root(&cwd, claude_dir.as_deref())
        }
    };

    let config = Config::load(cli.config.as_deref(), &project_root)?;
    FAIL_CLOSED.store(config.general.fail_closed, Ordering::SeqCst);

    match cli.command {
        Commands::SessionInit => {
            let payload = HookPayload::from_reader(std::io::stdin().lock())?;
            auditor::clear_session_activity(&config, &project_root, payload.session_id.as_deref());
            let decision = vault::init_session(&config, &project_root, &payload)?;
            maybe_alert(&config, "Session Init Blocked", &decision);
            Ok(decision)
        }
        Commands::PreTool => {
            let payload = HookPayload::from_reader(std::io::stdin().lock())?;
            run_pre_tool(&config, &project_root, &payload)
        }
        Commands::PostMlLint => {
            let payload = HookPayload::from_reader(std::io::stdin().lock())?;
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
        Commands::PostTool => {
            let payload = HookPayload::from_reader(std::io::stdin().lock())?;
            run_post_tool(&config, &project_root, &payload)
        }
        Commands::Approve {
            request_id,
            reason,
            grantor,
        } => {
            run_approve(
                &config,
                &project_root,
                &request_id,
                reason.as_deref(),
                grantor.as_deref(),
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
        } => {
            let config_path = cli
                .config
                .clone()
                .unwrap_or_else(|| project_root.join("veriguard.toml"));
            run_scan(&config, &project_root, &config_path, json_flag, apply)?;
            Ok(HookDecision::Allow)
        }
        Commands::Status { json: json_flag } => {
            run_status(&config, &project_root, json_flag)?;
            Ok(HookDecision::Allow)
        }
        Commands::AuditIntent => {
            let payload = HookPayload::from_reader(std::io::stdin().lock())?;
            if !config.cross_auditor.enabled {
                return Ok(HookDecision::Allow);
            }
            let decision = auditor::audit_intent(&config, &project_root, &payload)?;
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
        Commands::Help { .. } => unreachable!("handled prior to Config::load"),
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

fn run_approve(
    config: &Config,
    project_root: &std::path::Path,
    request_id: &str,
    reason: Option<&str>,
    grantor: Option<&str>,
) -> Result<()> {
    let record = grants::approve(config, project_root, request_id, reason, grantor)?;
    let expires = record
        .expires_at
        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_default();
    println!(
        "已核准單次放行 {id}\n  檔案: {path}\n  級別: {tier}（規則: {rule}）\n  有效至: {expires}\n下一次代理重試完全相同的修改時將自動放行；完成後自動更新基準。",
        id = record.request_id,
        path = if record.rel_path.is_empty() { record.path.as_str() } else { record.rel_path.as_str() },
        tier = record.tier,
        rule = record.rule,
    );
    Ok(())
}

fn run_grants(
    config: &Config,
    project_root: &std::path::Path,
    action: Option<GrantsAction>,
) -> Result<()> {
    grants::expire_stale(config, project_root);
    match action {
        Some(GrantsAction::Revoke { request_id }) => {
            let record = grants::revoke(config, project_root, &request_id)?;
            println!("已撤銷放行請求 {}: {}", record.request_id, record.path);
        }
        other => {
            let limit = match other {
                Some(GrantsAction::List { limit }) => limit,
                _ => None,
            };
            let records = grants::list(config, project_root);
            if records.is_empty() {
                println!("目前沒有任何放行請求/紀錄。");
                return Ok(());
            }
            let max = limit.unwrap_or(records.len());
            println!("放行請求與紀錄（新→舊，前 {max} 筆）：");
            for record in records.iter().take(max) {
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
) -> Result<()> {
    let scan = scanner::scan_project(project_root)?;
    if json_flag {
        println!("{}", serde_json::to_string_pretty(&scan)?);
    } else {
        print!("{}", scanner::render_checklist(&scan));
    }
    if !apply {
        return Ok(());
    }
    let mut cfg = config.clone();
    let applied = scanner::apply_suggestions(&mut cfg, &scan.suggestions);
    cfg.validate()
        .map_err(|errs| veriguard::VeriGuardError::Config(errs.join("; ")))?;
    cfg.save(config_path)?;
    auditlog::try_append_event(
        config,
        project_root,
        auditlog::make_event(
            "protection_updated",
            json!({ "source": "scan --apply", "applied": applied, "config_path": config_path.display().to_string() }),
        ),
    );
    println!(
        "已套用 {applied} 條掃描建議至 {}（原有規則保留）",
        config_path.display()
    );
    Ok(())
}

fn run_status(config: &Config, project_root: &std::path::Path, json_flag: bool) -> Result<()> {
    grants::expire_stale(config, project_root);
    let matcher = policy::ImmutableMatcher::new(config, project_root)?;
    let grants_list = grants::list(config, project_root);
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
                "protection": entries,
                "grants": grants_list,
                "audit_tail": audit_tail,
            }))?
        );
        return Ok(());
    }

    println!("VeriGuard 保護狀態：{}", project_root.display());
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
