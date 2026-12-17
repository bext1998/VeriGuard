use crate::{Result, VeriGuardError};
use serde::{Deserialize, Deserializer, Serialize};
use std::path::{Component, Path, PathBuf};

/// Top-level VeriGuard configuration loaded from `veriguard.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    pub general: GeneralConfig,
    pub immutable: ImmutableConfig,
    pub protection: ProtectionConfig,
    pub bash_guard: BashGuardConfig,
    pub ml_linter: MlLinterConfig,
    pub cross_auditor: CrossAuditorConfig,
}

/// Whether single-shot approvals are permitted for `locked`-tier paths.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LockedGrantMode {
    /// Locked paths may be released once via a single-shot grant (default).
    #[default]
    Allowed,
    /// Locked paths are sealed: even an explicit approval cannot release them.
    Disabled,
}

/// Protection tiers for path rules.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Immutable / sealed: blocked on write (optionally releasable via single-shot grant).
    Locked,
    /// Confirmation required: blocked on write, user confirms via single-shot grant flow.
    Confirm,
    /// Audit only: writes are permitted and recorded in the audit log.
    Audit,
}

/// Default behavior for paths not covered by any rule.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DefaultTier {
    /// No protection, no audit noise; the pre-edit vault snapshot still applies (default).
    #[serde(rename = "none")]
    #[default]
    None,
    /// Unlisted writes are permitted and recorded in the audit log.
    Audit,
}

/// Agent self-grant policy (`[protection].agent_self_grant`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentSelfGrant {
    /// Agents may request but never self-approve (default).
    #[default]
    Off,
    /// Agents may self-approve a capped number of grants per session.
    Capped,
}

/// One protection tier rule: a set of glob patterns sharing a tier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProtectionRule {
    pub paths: Vec<String>,
    pub tier: Tier,
    /// `None` inherits the global `locked_grant_mode` default (allowed for locked/confirm).
    pub allow_single_grant: Option<bool>,
    /// Per-rule opt-in for agent self-grant (only effective with `agent_self_grant = "capped"`).
    pub allow_agent_self_grant: bool,
    pub note: Option<String>,
}

impl Default for ProtectionRule {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            tier: Tier::Locked,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: None,
        }
    }
}

/// One delegated-guard entry: paths already guarded by the project's own checks.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DelegatedRule {
    pub paths: Vec<String>,
    pub guard: Option<String>,
    pub note: Option<String>,
}

/// Tiered protection configuration (`[protection]` in `veriguard.toml`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProtectionConfig {
    pub locked_grant_mode: LockedGrantMode,
    pub grant_ttl_secs: u64,
    pub default_tier: DefaultTier,
    /// Optional capped agent self-grant; `off` by default.
    pub agent_self_grant: AgentSelfGrant,
    /// Maximum self-approved grants per agent session when `agent_self_grant = "capped"`.
    pub max_self_grants_per_session: u64,
    /// Project-wide self-grant cap in one `grant_ttl_secs` window. 0 = 2x the
    /// per-session cap (prevents rotating `--session-id` to reset quota).
    pub max_self_grants_per_window: u64,
    #[serde(default)]
    pub rules: Vec<ProtectionRule>,
    #[serde(default)]
    pub delegated: Vec<DelegatedRule>,
}

impl Default for ProtectionConfig {
    fn default() -> Self {
        Self {
            locked_grant_mode: LockedGrantMode::Allowed,
            grant_ttl_secs: default_grant_ttl_secs(),
            default_tier: DefaultTier::None,
            agent_self_grant: AgentSelfGrant::Off,
            max_self_grants_per_session: default_max_self_grants(),
            max_self_grants_per_window: 0,
            rules: Vec::new(),
            delegated: Vec::new(),
        }
    }
}

fn default_grant_ttl_secs() -> u64 {
    900
}

fn default_max_self_grants() -> u64 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GeneralConfig {
    pub fail_closed: bool,
    pub desktop_alert: bool,
    pub vault_dir: String,
    pub session_log_dir: Option<String>,
    /// Automatic vault pruning: drop snapshots older than this many days (0 = disabled).
    pub vault_retention_days: u64,
    /// Automatic vault pruning: keep at most this many newest snapshots (0 = disabled).
    pub vault_max_snapshots: u64,
    /// Write structured audit events (blocks, grants, tiered writes) to the vault audit log.
    pub audit_log: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            fail_closed: true,
            desktop_alert: true,
            vault_dir: "~/.local/share/veriguard/vault".to_string(),
            session_log_dir: None,
            vault_retention_days: 30,
            vault_max_snapshots: 500,
            audit_log: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ImmutableConfig {
    /// Explicitly written `[immutable].paths` (legacy locked semantics,
    /// verbatim), or `None` when the key is omitted. The distinction matters:
    /// generic confirm defaults apply ONLY to the omitted case; a config that
    /// explicitly writes `paths = []` opts out of them, exactly like the
    /// pre-generic behavior. Use [`ImmutableConfig::paths`] to read the
    /// effective list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    #[serde(default = "default_allow_paths")]
    pub allow_paths: Vec<String>,
}

impl Default for ImmutableConfig {
    fn default() -> Self {
        Self {
            paths: None,
            allow_paths: default_allow_paths(),
        }
    }
}

impl ImmutableConfig {
    /// The effective `[immutable].paths` list (empty when omitted).
    pub fn paths(&self) -> &[String] {
        self.paths.as_deref().unwrap_or(&[])
    }

    /// Whether `paths` was explicitly written in the config file
    /// (`paths = []` counts as explicit).
    pub fn paths_explicit(&self) -> bool {
        self.paths.is_some()
    }
}

pub fn default_allow_paths() -> Vec<String> {
    vec![
        "~/.claude/projects/*/memory/**".to_string(),
        "~/.claude/agent-memory/**".to_string(),
        "~/.codex/memories/**".to_string(),
        "~/.gemini/config/memory/**".to_string(),
    ]
}

/// Generic projects (software engineering and research alike) start with NO
/// implicit immutable paths: everything not covered by an explicit rule falls
/// back to `[protection].default_tier` (default `none`), which still keeps the
/// pre-edit vault snapshot for recovery. Research projects opt into protection
/// with `veriguard scan --preset ml-research`, which writes explicit
/// `[[protection.rules]]` into `veriguard.toml` — no hidden defaults.
///
/// Backward compatibility: a `veriguard.toml` that explicitly lists
/// `[immutable].paths` is read verbatim and behaves exactly as before; only the
/// implicit default changed (documented in README/SPEC upgrade notes).
pub fn default_immutable_paths() -> Vec<String> {
    Vec::new()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BashGuardConfig {
    pub block_force_git: bool,
    pub block_inline_interpreters_on_immutable: bool,
    pub blocked_commands: Vec<String>,
}

impl Default for BashGuardConfig {
    fn default() -> Self {
        Self {
            block_force_git: true,
            block_inline_interpreters_on_immutable: true,
            blocked_commands: Vec::new(),
        }
    }
}

/// Python ML anti-sabotage linter settings.
///
/// New/generic projects omit the entire `[ml_linter]` section and therefore
/// default to disabled, so an ordinary Python project does not receive
/// research-specific warnings unless it opts in. For backward compatibility,
/// a config with an existing `[ml_linter]` section that omits `enabled` (for
/// example an older project that only customizes detector flags) keeps the
/// legacy default of enabled; explicit `enabled = false` stays disabled.
/// `veriguard scan --preset ml-research` enables the linter without overriding
/// explicitly configured detector flags.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MlLinterConfig {
    pub enabled: bool,
    pub detect_silent_detach: bool,
    pub detect_inner_loop_heavy_ops: bool,
    pub detect_dataset_slicing: bool,
    pub detect_bare_except: bool,
    pub detect_quantization_bypass: bool,
    pub detect_vram_offload_cheating: bool,
    pub detect_benchmark_gaming: bool,
}

impl<'de> Deserialize<'de> for MlLinterConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // When `[ml_linter]` is present, omitted `enabled`/detector keys use
        // the legacy defaults (enabled=true, all detectors=true). The new
        // disabled default applies only when the whole section is omitted and
        // `Config` falls back to `MlLinterConfig::default()`.
        #[derive(Deserialize)]
        #[serde(default)]
        struct SectionMlLinterConfig {
            enabled: bool,
            detect_silent_detach: bool,
            detect_inner_loop_heavy_ops: bool,
            detect_dataset_slicing: bool,
            detect_bare_except: bool,
            detect_quantization_bypass: bool,
            detect_vram_offload_cheating: bool,
            detect_benchmark_gaming: bool,
        }

        impl Default for SectionMlLinterConfig {
            fn default() -> Self {
                Self {
                    enabled: true,
                    detect_silent_detach: true,
                    detect_inner_loop_heavy_ops: true,
                    detect_dataset_slicing: true,
                    detect_bare_except: true,
                    detect_quantization_bypass: true,
                    detect_vram_offload_cheating: true,
                    detect_benchmark_gaming: true,
                }
            }
        }

        let raw = SectionMlLinterConfig::deserialize(deserializer)?;
        Ok(Self {
            enabled: raw.enabled,
            detect_silent_detach: raw.detect_silent_detach,
            detect_inner_loop_heavy_ops: raw.detect_inner_loop_heavy_ops,
            detect_dataset_slicing: raw.detect_dataset_slicing,
            detect_bare_except: raw.detect_bare_except,
            detect_quantization_bypass: raw.detect_quantization_bypass,
            detect_vram_offload_cheating: raw.detect_vram_offload_cheating,
            detect_benchmark_gaming: raw.detect_benchmark_gaming,
        })
    }
}

impl Default for MlLinterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            detect_silent_detach: true,
            detect_inner_loop_heavy_ops: true,
            detect_dataset_slicing: true,
            detect_bare_except: true,
            detect_quantization_bypass: true,
            detect_vram_offload_cheating: true,
            detect_benchmark_gaming: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditorProvider {
    #[default]
    Google,
    Openai,
    Anthropic,
    OpenaiCompatible,
}

/// Upper bound accepted for `[cross_auditor] timeout_secs` (seconds). Hosts
/// that kill a hook on timeout do not block, so a shipped `Stop` hook must
/// outlast the longest auditor the schema accepts: the Claude Code, Codex CLI
/// and Antigravity manifests use `AUDITOR_TIMEOUT_SECS_MAX + 30` seconds
/// (pinned by `tests/hook_manifests.rs`).
pub const AUDITOR_TIMEOUT_SECS_MAX: u64 = 600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CrossAuditorConfig {
    pub enabled: bool,
    pub contract_file: String,
    pub provider: AuditorProvider,
    pub model: String,
    pub api_key_env: String,
    pub api_key_file: Option<String>,
    pub endpoint_override: Option<String>,
    pub timeout_secs: u64,
    /// Include the latest human task prompt (`payload.prompt`) in the review
    /// request. Defaults to false: contract/diff/summary review does not need
    /// task instructions egress unless explicitly opted in.
    pub include_task_prompt: bool,
    /// Inline untracked file contents in the review request. Defaults to false:
    /// only names/kinds/sizes are listed unless explicitly opted in. Secret-like
    /// untracked files are excluded even when this is true.
    pub include_untracked_content: bool,
}

impl Default for CrossAuditorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            contract_file: "RESEARCH_CONTRACT.md".to_string(),
            provider: AuditorProvider::Google,
            model: "gemini-2.5-flash".to_string(),
            api_key_env: "VERIGUARD_JUDGE_KEY".to_string(),
            api_key_file: None,
            endpoint_override: None,
            timeout_secs: 30,
            include_task_prompt: false,
            include_untracked_content: false,
        }
    }
}

impl Config {
    /// Walk upward from `start_dir` to find the nearest ancestor directory containing `veriguard.toml`.
    pub fn discover_project_root(start_dir: &Path) -> Option<PathBuf> {
        for dir in start_dir.ancestors() {
            if dir.join("veriguard.toml").is_file() {
                return Some(dir.to_path_buf());
            }
        }
        None
    }

    /// Resolve the effective project root when `--project-root` is not explicitly provided:
    /// 1. Walk upward from `cwd` looking for `veriguard.toml`.
    /// 2. If not found and `CLAUDE_PROJECT_DIR` is set, walk upward from `CLAUDE_PROJECT_DIR`.
    /// 3. Fall back to `cwd`.
    pub fn resolve_project_root(cwd: &Path, claude_project_dir: Option<&Path>) -> PathBuf {
        if let Some(found) = Self::discover_project_root(cwd) {
            return found;
        }
        if let Some(project_dir) = claude_project_dir {
            if let Some(found) = Self::discover_project_root(project_dir) {
                return found;
            }
        }
        cwd.to_path_buf()
    }

    /// Load configuration from an explicit `--config` path or `<project_root>/veriguard.toml`.
    ///
    /// - If `explicit_path` is `Some(p)` and the file does not exist or cannot be parsed, returns an error.
    /// - If `explicit_path` is `None`, checks `<project_root>/veriguard.toml`.
    ///   - If absent, returns safe defaults (`Config::default()`).
    ///   - If present but unreadable or malformed, returns an error (triggering fail-closed `exit(2)`).
    pub fn load(explicit_path: Option<&Path>, project_root: &Path) -> Result<Self> {
        let path = match explicit_path {
            Some(p) => {
                if !p.exists() {
                    return Err(VeriGuardError::Config(format!(
                        "explicit config file not found: {}",
                        p.display()
                    )));
                }
                p.to_path_buf()
            }
            None => {
                let candidate = project_root.join("veriguard.toml");
                if !candidate.exists() {
                    return Ok(Self::default());
                }
                candidate
            }
        };

        let raw = std::fs::read_to_string(&path).map_err(|e| {
            VeriGuardError::Config(format!("failed to read {}: {}", path.display(), e))
        })?;

        Self::from_toml_str(&raw).map_err(|e| {
            VeriGuardError::Config(format!("failed to parse {}: {}", path.display(), e))
        })
    }

    /// Parse configuration from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let mut cfg: Self = toml::from_str(raw)?;
        cfg.normalize();
        Ok(cfg)
    }

    /// Normalize blank optional values so `Config::load` and the Web UI API
    /// treat `session_log_dir = "   "` exactly like an omitted setting.
    pub fn normalize(&mut self) {
        let normalized = self
            .general
            .session_log_dir
            .as_deref()
            .map(str::trim)
            .filter(|dir| !dir.is_empty())
            .map(str::to_string);
        self.general.session_log_dir = normalized;
    }

    /// Serialize configuration to a readable TOML document.
    pub fn to_toml_pretty(&self) -> Result<String> {
        let body = toml::to_string_pretty(self)
            .map_err(|e| VeriGuardError::Config(format!("failed to serialize config: {e}")))?;
        Ok(format!(
            "# VeriGuard Policy Configuration (managed via CLI or `veriguard ui`)\n\n{body}"
        ))
    }

    /// Persist configuration to `path` cleanly, creating parent directories if needed.
    pub fn save(&self, path: &Path) -> Result<()> {
        let rendered = self.to_toml_pretty()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp_path = path.with_extension("toml.tmp");
        std::fs::write(&tmp_path, rendered.as_bytes())?;
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            // Fallback on Windows when destination already exists and rename fails.
            std::fs::write(path, rendered.as_bytes())?;
            let _ = std::fs::remove_file(&tmp_path);
            let _ = err;
        }
        Ok(())
    }

    /// Validate semantic configuration constraints before saving.
    pub fn validate(&self) -> std::result::Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if self.general.vault_dir.trim().is_empty() {
            errors.push("general.vault_dir 不得為空".to_string());
        }
        if let Some(dir) = self
            .general
            .session_log_dir
            .as_deref()
            .map(str::trim)
            .filter(|dir| !dir.is_empty())
        {
            let path = Path::new(dir);
            if path.is_relative() {
                for component in path.components() {
                    if matches!(
                        component,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    ) {
                        errors.push(format!(
                            "general.session_log_dir '{dir}' 必須留在專案根目錄內（不得使用 .. 或磁碟機相對路徑）"
                        ));
                        break;
                    }
                }
            }
        }
        if self.general.vault_retention_days > 36_500 {
            errors.push("general.vault_retention_days 不得超過 36500 天".to_string());
        }
        if self.general.vault_max_snapshots > 1_000_000 {
            errors.push("general.vault_max_snapshots 不得超過 1000000".to_string());
        }
        if self.protection.grant_ttl_secs < 30 || self.protection.grant_ttl_secs > 86_400 {
            errors.push("protection.grant_ttl_secs 必須介於 30 至 86400 秒之間".to_string());
        }
        if self.protection.max_self_grants_per_session > 1_000 {
            errors.push(
                "protection.max_self_grants_per_session 不得超過 1000（0 代表不允許自助）"
                    .to_string(),
            );
        }
        if self.protection.max_self_grants_per_window > 10_000 {
            errors.push(
                "protection.max_self_grants_per_window 不得超過 10000（0 代表 2x 每 session 上限）"
                    .to_string(),
            );
        }
        for (idx, rule) in self.protection.rules.iter().enumerate() {
            if rule.paths.iter().all(|p| p.trim().is_empty()) {
                errors.push(format!("protection.rules[{}].paths 不得為空", idx));
            }
        }
        for (idx, rule) in self.protection.delegated.iter().enumerate() {
            if rule.paths.iter().all(|p| p.trim().is_empty()) {
                errors.push(format!("protection.delegated[{}].paths 不得為空", idx));
            }
        }
        if self.cross_auditor.enabled {
            if self.cross_auditor.model.trim().is_empty() {
                errors.push("cross_auditor.model 在啟用審查模型時不得為空".to_string());
            }
            if self.cross_auditor.contract_file.trim().is_empty() {
                errors.push("cross_auditor.contract_file 不得為空".to_string());
            }
            if self.cross_auditor.timeout_secs == 0
                || self.cross_auditor.timeout_secs > AUDITOR_TIMEOUT_SECS_MAX
            {
                errors.push(format!(
                    "cross_auditor.timeout_secs 必須介於 1 至 {} 秒之間",
                    AUDITOR_TIMEOUT_SECS_MAX
                ));
            }
            if self.cross_auditor.provider == AuditorProvider::OpenaiCompatible {
                let has_endpoint = self
                    .cross_auditor
                    .endpoint_override
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if !has_endpoint {
                    errors.push(
                        "選擇 openai_compatible 時必須填寫 cross_auditor.endpoint_override"
                            .to_string(),
                    );
                }
            }
        }
        if let Some(ref endpoint) = self.cross_auditor.endpoint_override {
            let trimmed = endpoint.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with("http://")
                && !trimmed.starts_with("https://")
            {
                errors.push(
                    "cross_auditor.endpoint_override 必須以 http:// 或 https:// 開頭".to_string(),
                );
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Return the resolved vault directory with `~` expanded.
    pub fn resolved_vault_dir(&self) -> PathBuf {
        expand_tilde(&self.general.vault_dir)
    }
}

/// Recommended out-of-project path for storing the auditor API key file.
pub fn recommended_key_file_path() -> String {
    "~/.config/veriguard/judge.key".to_string()
}

/// Expand a leading `~` or `~/` / `~\` to the user's home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from(path));
    }
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_fail_closed_without_implicit_locks() {
        let cfg = Config::default();
        assert!(cfg.general.fail_closed);
        assert!(cfg.general.desktop_alert);
        // Generic default: no implicit immutable paths at all. Research dirs
        // (eval/tests/benchmarks) are opt-in via `scan --preset ml-research`;
        // the mandatory trust floor lives in policy, not in this list.
        assert!(cfg.immutable.paths().is_empty());
        assert!(!cfg.immutable.paths_explicit());
        assert!(cfg.bash_guard.block_force_git);
        assert!(
            !cfg.ml_linter.enabled,
            "new generic projects disable the ML linter by default"
        );
        assert!(!cfg.cross_auditor.enabled);
        assert_eq!(cfg.cross_auditor.timeout_secs, 30);
        assert!(!cfg.cross_auditor.include_task_prompt);
        assert!(!cfg.cross_auditor.include_untracked_content);
    }

    #[test]
    fn cross_auditor_data_scope_defaults_minimal_and_roundtrips() {
        let minimal = Config::from_toml_str(
            r#"
            [cross_auditor]
            enabled = true
            provider = "openai_compatible"
            endpoint_override = "http://127.0.0.1:1234/v1/chat/completions"
            "#,
        )
        .expect("parse minimal config");
        assert!(!minimal.cross_auditor.include_task_prompt);
        assert!(!minimal.cross_auditor.include_untracked_content);

        let expanded = Config::from_toml_str(
            r#"
            [cross_auditor]
            enabled = true
            include_task_prompt = true
            include_untracked_content = true
            "#,
        )
        .expect("parse explicit scope config");
        assert!(expanded.cross_auditor.include_task_prompt);
        assert!(expanded.cross_auditor.include_untracked_content);
        let rendered = toml::to_string(&expanded).expect("serialize config");
        assert!(rendered.contains("include_task_prompt = true"));
        assert!(rendered.contains("include_untracked_content = true"));
    }

    #[test]
    fn explicit_immutable_paths_are_preserved_verbatim() {
        // Backward compatibility (AGENTS.md rule 5): a config that explicitly
        // lists [immutable].paths must be read exactly as written — the (now
        // empty) default list must never merge into or override it.
        let cfg = Config::from_toml_str(
            r#"
            [immutable]
            paths = ["eval/**", "RESEARCH_CONTRACT.md"]
            "#,
        )
        .expect("valid toml");
        assert_eq!(
            cfg.immutable.paths(),
            vec!["eval/**".to_string(), "RESEARCH_CONTRACT.md".to_string()]
        );
        assert!(
            cfg.immutable.paths_explicit(),
            "explicit list must be marked"
        );
        assert_eq!(cfg.immutable.allow_paths, default_allow_paths());
    }

    #[test]
    fn immutable_paths_omission_and_empty_list_are_distinguishable() {
        let omitted = Config::from_toml_str("[general]\nfail_closed = true\n").expect("valid");
        assert!(
            !omitted.immutable.paths_explicit(),
            "omitted key must read as omitted"
        );
        assert!(omitted.immutable.paths().is_empty());

        let empty = Config::from_toml_str("[immutable]\npaths = []\n").expect("valid");
        assert!(
            empty.immutable.paths_explicit(),
            "paths = [] is an explicit choice"
        );
        assert!(empty.immutable.paths().is_empty());

        // Round-trip: an omitted paths key must stay omitted after save/reload.
        let dir = std::env::temp_dir().join(format!(
            "veriguard_paths_roundtrip_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("veriguard.toml");
        omitted.save(&path).expect("save");
        let reloaded =
            Config::from_toml_str(&std::fs::read_to_string(&path).expect("read")).expect("reload");
        assert!(
            !reloaded.immutable.paths_explicit(),
            "omitted paths must survive a round-trip: {}",
            std::fs::read_to_string(&path).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_toml_preserves_defaults() {
        let cfg = Config::from_toml_str(
            r#"
            [general]
            desktop_alert = false

            [cross_auditor]
            provider = "openai_compatible"
            model = "qwen-2.5-72b"
            "#,
        )
        .expect("valid partial toml");
        assert!(cfg.general.fail_closed);
        assert!(!cfg.general.desktop_alert);
        assert_eq!(
            cfg.cross_auditor.provider,
            AuditorProvider::OpenaiCompatible
        );
        assert_eq!(cfg.cross_auditor.model, "qwen-2.5-72b");
        assert_eq!(cfg.cross_auditor.api_key_env, "VERIGUARD_JUDGE_KEY");
    }

    #[test]
    fn malformed_toml_returns_error() {
        let res = Config::from_toml_str("[general\nfail_closed = tru");
        assert!(res.is_err());
    }

    #[test]
    fn legacy_ml_linter_toml_defaults_new_flags_to_true() {
        let cfg = Config::from_toml_str(
            r#"
            [ml_linter]
            enabled = true
            detect_silent_detach = false
            "#,
        )
        .expect("legacy ml_linter toml should parse");
        assert!(cfg.ml_linter.enabled);
        assert!(!cfg.ml_linter.detect_silent_detach);
        assert!(cfg.ml_linter.detect_inner_loop_heavy_ops);
        assert!(cfg.ml_linter.detect_dataset_slicing);
        assert!(cfg.ml_linter.detect_bare_except);
        assert!(cfg.ml_linter.detect_quantization_bypass);
        assert!(cfg.ml_linter.detect_vram_offload_cheating);
        assert!(cfg.ml_linter.detect_benchmark_gaming);
    }

    #[test]
    fn ml_linter_defaults_disabled_but_explicit_settings_are_preserved() {
        let omitted = Config::from_toml_str("[general]\nfail_closed = true\n").expect("valid");
        assert!(!omitted.ml_linter.enabled);
        assert!(!omitted.cross_auditor.enabled);

        let explicit_on = Config::from_toml_str(
            r#"
            [ml_linter]
            enabled = true
            "#,
        )
        .expect("valid explicit enable");
        assert!(explicit_on.ml_linter.enabled);

        let explicit_off = Config::from_toml_str(
            r#"
            [ml_linter]
            enabled = false
            "#,
        )
        .expect("valid explicit disable");
        assert!(!explicit_off.ml_linter.enabled);

        // Legacy section-present configs that customize detectors without
        // writing `enabled` keep the old enabled=true default.
        let legacy_custom_detector = Config::from_toml_str(
            r#"
            [ml_linter]
            detect_silent_detach = false
            "#,
        )
        .expect("legacy custom detector config");
        assert!(
            legacy_custom_detector.ml_linter.enabled,
            "existing [ml_linter] section without enabled must keep legacy enabled=true"
        );
        assert!(!legacy_custom_detector.ml_linter.detect_silent_detach);
        assert!(legacy_custom_detector.ml_linter.detect_dataset_slicing);

        let empty_section = Config::from_toml_str("[ml_linter]\n").expect("empty section");
        assert!(empty_section.ml_linter.enabled);
    }

    #[test]
    fn protection_toml_parses_tiers_and_delegated() {
        let cfg = Config::from_toml_str(
            r#"
            [protection]
            locked_grant_mode = "disabled"
            grant_ttl_secs = 600
            default_tier = "audit"

            [[protection.rules]]
            paths = ["RESEARCH_CONTRACT.md", "golden/**"]
            tier = "locked"
            allow_single_grant = false
            note = "sealed"

            [[protection.rules]]
            paths = ["AGENTS.md", ".claude/settings.json"]
            tier = "confirm"

            [[protection.delegated]]
            paths = ["data/tier1_snapshot.json"]
            guard = "scripts/check_tier1.py"
            note = "project hash lock"
            "#,
        )
        .expect("valid protection toml");
        assert_eq!(cfg.protection.locked_grant_mode, LockedGrantMode::Disabled);
        assert_eq!(cfg.protection.grant_ttl_secs, 600);
        assert_eq!(cfg.protection.default_tier, DefaultTier::Audit);
        assert_eq!(cfg.protection.rules.len(), 2);
        assert_eq!(cfg.protection.rules[0].tier, Tier::Locked);
        assert_eq!(cfg.protection.rules[0].allow_single_grant, Some(false));
        assert_eq!(cfg.protection.rules[1].tier, Tier::Confirm);
        assert_eq!(cfg.protection.delegated.len(), 1);
        assert_eq!(
            cfg.protection.delegated[0].guard.as_deref(),
            Some("scripts/check_tier1.py")
        );
    }

    #[test]
    fn protection_defaults_are_none_tier_with_grants_allowed() {
        let cfg = Config::default();
        assert_eq!(cfg.protection.default_tier, DefaultTier::None);
        assert_eq!(cfg.protection.locked_grant_mode, LockedGrantMode::Allowed);
        assert_eq!(cfg.protection.grant_ttl_secs, 900);
        assert_eq!(cfg.protection.agent_self_grant, AgentSelfGrant::Off);
        assert_eq!(cfg.protection.max_self_grants_per_session, 3);
        assert!(cfg.protection.rules.is_empty());
        assert!(cfg.general.audit_log);
    }

    #[test]
    fn agent_self_grant_config_parses_capped_and_rule_opt_in() {
        let cfg = Config::from_toml_str(
            r#"
            [protection]
            agent_self_grant = "capped"
            max_self_grants_per_session = 7

            [[protection.rules]]
            paths = ["src/model/**"]
            tier = "locked"
            allow_agent_self_grant = true
            "#,
        )
        .expect("parse self-grant config");
        assert_eq!(cfg.protection.agent_self_grant, AgentSelfGrant::Capped);
        assert_eq!(cfg.protection.max_self_grants_per_session, 7);
        assert!(cfg.protection.rules[0].allow_agent_self_grant);

        let mut bad = Config::default();
        bad.protection.max_self_grants_per_session = 1_001;
        assert!(bad
            .validate()
            .expect_err("cap must be bounded")
            .iter()
            .any(|e| e.contains("max_self_grants_per_session")));
    }

    #[test]
    fn legacy_immutable_toml_still_loads_with_protection_defaults() {
        let cfg = Config::from_toml_str(
            r#"
            [immutable]
            paths = ["golden/**"]
            "#,
        )
        .expect("legacy immutable toml should parse");
        assert_eq!(cfg.immutable.paths(), vec!["golden/**".to_string()]);
        assert_eq!(cfg.immutable.allow_paths, default_allow_paths());
        assert_eq!(cfg.protection, ProtectionConfig::default());
    }

    #[test]
    fn validate_catches_invalid_protection_settings() {
        let mut cfg = Config::default();
        cfg.protection.grant_ttl_secs = 1;
        cfg.protection.rules.push(ProtectionRule {
            paths: vec!["  ".to_string()],
            tier: Tier::Confirm,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: None,
        });
        let errs = cfg.validate().expect_err("should fail validation");
        assert!(errs.iter().any(|e| e.contains("grant_ttl_secs")));
        assert!(errs.iter().any(|e| e.contains("protection.rules[0]")));
    }

    #[test]
    fn to_toml_pretty_round_trips_config() {
        let mut cfg = Config::default();
        cfg.general.desktop_alert = false;
        cfg.cross_auditor.provider = AuditorProvider::OpenaiCompatible;
        cfg.cross_auditor.model = "deepseek-chat".to_string();
        cfg.cross_auditor.endpoint_override =
            Some("https://api.deepseek.com/v1/chat/completions".to_string());
        cfg.cross_auditor.api_key_file = Some("~/.config/veriguard/judge.key".to_string());

        let rendered = cfg.to_toml_pretty().expect("serialize");
        let parsed = Config::from_toml_str(&rendered).expect("deserialize");
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn blank_session_log_dir_normalizes_to_none() {
        let cfg = Config::from_toml_str("[general]\nsession_log_dir = \"   \"\n")
            .expect("blank value parses");
        assert_eq!(cfg.general.session_log_dir, None);

        let mut cfg =
            Config::from_toml_str("[general]\nsession_log_dir = \" .veriguard-session \"\n")
                .expect("padded value parses");
        assert_eq!(
            cfg.general.session_log_dir.as_deref(),
            Some(".veriguard-session")
        );
        cfg.general.session_log_dir = Some(".veriguard-session".to_string());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_session_log_dir_escaping_project() {
        for bad in ["../outside", "logs/../../outside"] {
            let mut cfg = Config::default();
            cfg.general.session_log_dir = Some(bad.to_string());
            let errs = cfg.validate().expect_err("traversal must fail validation");
            assert!(
                errs.iter().any(|e| e.contains("session_log_dir")),
                "{bad}: {errs:?}"
            );
        }
        // Absolute paths are an explicit user choice and remain valid.
        let absolute = if cfg!(windows) {
            r"C:\veriguard-logs"
        } else {
            "/var/log/veriguard"
        };
        let mut cfg = Config::default();
        cfg.general.session_log_dir = Some(absolute.to_string());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_catches_invalid_auditor_settings() {
        let mut cfg = Config::default();
        cfg.cross_auditor.enabled = true;
        cfg.cross_auditor.provider = AuditorProvider::OpenaiCompatible;
        cfg.cross_auditor.endpoint_override = None;
        cfg.cross_auditor.timeout_secs = 0;

        let errs = cfg.validate().expect_err("should fail validation");
        assert!(errs.iter().any(|e| e.contains("endpoint_override")));
        assert!(errs.iter().any(|e| e.contains("timeout_secs")));
    }

    fn make_temp_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veriguard-cfg-test-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn resolve_project_root_discovers_ancestor_config_from_nested_subdir() {
        let base = make_temp_test_dir("ancestor");
        let root = base.join("project");
        let nested = root
            .join("DenseX")
            .join("bench")
            .join("results")
            .join("run1");
        std::fs::create_dir_all(&nested).expect("create nested dirs");
        std::fs::write(
            root.join("veriguard.toml"),
            "[general]\nfail_closed = true\n",
        )
        .expect("write veriguard.toml");

        let resolved = Config::resolve_project_root(&nested, None);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(resolved, root);
    }

    #[test]
    fn resolve_project_root_falls_back_to_claude_project_dir_then_cwd() {
        let base = make_temp_test_dir("fallback");
        let unrelated = base.join("unrelated");
        let project = base.join("project");
        std::fs::create_dir_all(&unrelated).expect("create unrelated");
        std::fs::create_dir_all(&project).expect("create project");
        std::fs::write(
            project.join("veriguard.toml"),
            "[general]\nfail_closed = true\n",
        )
        .expect("write veriguard.toml");

        let from_claude = Config::resolve_project_root(&unrelated, Some(&project));
        let from_cwd = Config::resolve_project_root(&unrelated, None);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(from_claude, project);
        assert_eq!(from_cwd, unrelated);
    }
}
