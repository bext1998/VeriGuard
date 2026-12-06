pub mod auditlog;
pub mod auditor;
pub mod baseline;
pub mod bash_guard;
pub mod config;
pub mod doctor;
pub mod grants;
pub mod ml_linter;
pub mod notify;
pub mod policy;
pub mod protocol;
pub mod scanner;
pub mod setup_server;
pub mod ui_server;
pub mod vault;

use thiserror::Error;

/// Unified error type for VeriGuard.
///
/// Any `VeriGuardError` returned to `main()` causes a deterministic fail-closed
/// exit (`exit(2)`) whenever `general.fail_closed` is `true` (the default).
#[derive(Debug, Error)]
pub enum VeriGuardError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("hook protocol error: {0}")]
    Protocol(String),

    #[error("policy evaluation error: {0}")]
    Policy(String),

    #[error("bash guard error: {0}")]
    BashGuard(String),

    #[error("vault error: {0}")]
    Vault(String),

    #[error("ML linter error: {0}")]
    MlLinter(String),

    #[error("cross-auditor error: {0}")]
    Auditor(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
}

pub type Result<T> = std::result::Result<T, VeriGuardError>;
