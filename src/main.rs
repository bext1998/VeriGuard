use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use veriguard::config::Config;
use veriguard::protocol::{HookDecision, HookPayload};
use veriguard::ui_server::{self, UiServerOptions};
use veriguard::{auditor, bash_guard, ml_linter, notify, policy, vault, Result};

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

#[derive(Debug, Parser)]
#[command(
    name = "veriguard",
    version,
    about = "Deterministic fail-closed runtime guardrails for autonomous AI coding agents"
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
    /// Initialize session baselines and vault state (reads Hook JSON from stdin)
    SessionInit,

    /// Enforce immutable paths, bash AST guard, and pre-edit vault snapshots (reads Hook JSON from stdin)
    PreTool,

    /// Run post-edit ML/Python AST linter (reads Hook JSON from stdin)
    PostMlLint,

    /// Run cross-model intent/contract auditor (reads Hook JSON from stdin)
    AuditIntent,

    /// Inspect or restore pre-edit snapshots from the VeriGuard vault
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },

    /// Launch a local browser-based configuration UI for auditor API and guardrails settings
    Ui {
        /// Local TCP port to bind on 127.0.0.1 (0 picks an available port automatically)
        #[arg(long, default_value_t = 0)]
        port: u16,

        /// Do not open the system browser automatically (useful in SSH or dsh-TUI sessions)
        #[arg(long, default_value_t = false)]
        no_open: bool,
    },
}

#[derive(Debug, Subcommand)]
enum VaultAction {
    /// Show recent vault snapshots
    Log {
        /// Maximum number of entries to display
        #[arg(long)]
        limit: Option<usize>,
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
    if format == OutputFormat::Antigravity {
        return run_antigravity(cli);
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
            emit_antigravity_error(&cli.command, &format!("[VeriGuard FAIL-CLOSED] {err}"), false);
            return 0;
        }
    };

    // Global Antigravity plugin stays inert in workspaces without `veriguard.toml`
    // unless `--config` or `--project-root` was explicitly provided.
    let project_root = match discover_antigravity_root(&cli, &payload) {
        Some(root) => root,
        None if cli.config.is_none() => {
            emit_antigravity_decision(&cli.command, &HookDecision::Allow, payload.continuation_active);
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
            auditor::clear_session_activity(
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
        Commands::Vault { .. } | Commands::Ui { .. } => Ok(HookDecision::Allow),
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
        Commands::SessionInit | Commands::PostMlLint | Commands::Vault { .. } | Commands::Ui { .. } => {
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
        Commands::PostMlLint | Commands::Vault { .. } | Commands::Ui { .. } => json!({}),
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

fn execute(cli: Cli) -> Result<HookDecision> {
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
            auditor::clear_session_activity(
                &config,
                &project_root,
                payload.session_id.as_deref(),
            );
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
                VaultAction::Log { limit } => {
                    vault::run_log(&config, &project_root, limit)?;
                }
                VaultAction::Restore { snapshot_id } => {
                    vault::run_restore(&config, &project_root, &snapshot_id)?;
                }
            }
            Ok(HookDecision::Allow)
        }
        Commands::Ui { .. } => unreachable!("handled prior to Config::load"),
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
