use crate::auditlog;
use crate::config::{expand_tilde, Config, DefaultTier, LockedGrantMode, Tier};
use crate::grants;
use crate::protocol::{HookDecision, HookPayload};
use crate::vault;
use crate::{Result, VeriGuardError};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Whether path comparison should fold ASCII case for the platform's default
/// filesystem semantics. Windows and macOS default to case-insensitive
/// filesystems, so protection matching, directory-overlap checks, and
/// exclusion path keys all fold case there (fail-closed on case-sensitive
/// macOS volumes); Linux remains case-sensitive.
pub(crate) fn path_comparison_is_case_insensitive() -> bool {
    cfg!(any(windows, target_os = "macos"))
}

pub(crate) fn fold_path_case(value: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        value.to_ascii_lowercase()
    } else {
        value.to_string()
    }
}

pub(crate) fn fold_path_for_comparison(value: &str) -> String {
    fold_path_case(value, path_comparison_is_case_insensitive())
}

/// Directory prefix vs blocking pattern intersection under an explicit case
/// rule (separated for hermetic unit tests on every platform).
fn directory_pattern_intersects(dir_fwd: &str, pattern_fwd: &str, case_insensitive: bool) -> bool {
    let dir_cmp = fold_path_case(dir_fwd, case_insensitive);
    let pattern_cmp = fold_path_case(pattern_fwd, case_insensitive);
    let wildcard = pattern_cmp.find(['*', '?', '[', '{']);
    match wildcard {
        None => pattern_cmp == dir_cmp || pattern_cmp.starts_with(&format!("{dir_cmp}/")),
        Some(index) => {
            let prefix = pattern_cmp[..index].trim_end_matches('/');
            prefix.is_empty()
                || prefix == dir_cmp
                || prefix.starts_with(&format!("{dir_cmp}/"))
                || dir_cmp.starts_with(&format!("{prefix}/"))
        }
    }
}

/// Mandatory trust-boundary floor patterns that are ALWAYS protected at the
/// `locked` tier regardless of user config. Covers global agent config trees
/// (Claude Code, Codex CLI, Antigravity), every config/hook file that can
/// disable VeriGuard (`.claude/settings*.json` can turn the plugin off,
/// `.codex/config.toml` can disable the Codex plugin, `.codex/hooks.json` and
/// `.git/hooks/**` carry the hook wiring), and the VeriGuard policy file
/// itself. Agent memory directories stay exempt via `[immutable].allow_paths`,
/// which is checked before the floor — but never when the write resolves
/// (symlink/junction/`..`) onto a floor target. Project research rules belong
/// in `veriguard.toml` (or the `ml-research` preset), so generic templates are
/// never forced onto projects that do not have them.
const MANDATORY_FLOOR_PATTERNS: &[&str] = &[
    "~/.claude/**",
    "~/.codex/**",
    "~/.gemini/config/**",
    ".codex/hooks.json",
    // Codex repo-level plugin control: `[plugins."veriguard@veriguard"] enabled=false`
    // disables the guard for the whole repo.
    ".codex/config.toml",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".git/hooks/**",
    "veriguard.toml",
];

/// Resolved protection tier for a matched path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedTier {
    /// Immutable / sealed: writes blocked (optionally releasable via single-shot grant).
    Locked,
    /// Confirmation required: writes blocked until the user approves a single-shot grant.
    Confirm,
    /// Audit only: writes permitted and recorded.
    Audit,
    /// Handled by the project's own guard; VeriGuard does not double-block.
    Delegated,
}

/// A compiled protection rule entry with its tier, source, and grant policy.
#[derive(Debug, Clone)]
pub struct ProtectionEntry {
    pub patterns: Vec<String>,
    pub tier: ResolvedTier,
    pub allow_single_grant: bool,
    pub allow_agent_self_grant: bool,
    pub source: String,
    pub delegated_guard: Option<String>,
    pub delegated_note: Option<String>,
}

impl ProtectionEntry {
    /// Whether writes to matching paths should be blocked.
    pub fn blocking(&self) -> bool {
        matches!(self.tier, ResolvedTier::Locked | ResolvedTier::Confirm)
    }

    /// Human-readable tier label used in block messages, audit events, and the UI.
    pub fn tier_label(&self) -> &'static str {
        match self.tier {
            ResolvedTier::Locked => "locked",
            ResolvedTier::Confirm => "confirm",
            ResolvedTier::Audit => "audit",
            ResolvedTier::Delegated => "delegated",
        }
    }
}

/// Tool names that are strictly read-only and should never be blocked by write-path policies.
const READ_ONLY_TOOLS: &[&str] = &[
    "read",
    "read_file",
    "view",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "glob",
    "grep",
    "grep_search",
    "ripgrep",
    "find",
    "find_by_name",
    "ls",
    "list_dir",
    "list_files",
    "search",
    "webfetch",
    "web_fetch",
    "websearch",
    "web_search",
    "todoread",
    "task",
];

/// Tool names known to perform file writes, edits, patches, or deletions.
const KNOWN_WRITE_TOOLS: &[&str] = &[
    "edit",
    "multiedit",
    "multi_edit",
    "write",
    "write_file",
    "write_to_file",
    "edit_file",
    "notebookedit",
    "notebook_edit",
    "apply_patch",
    "patch",
    "create_file",
    "delete_file",
    "remove_file",
    "move_file",
    "rename_file",
    "replace_file_content",
    "multi_replace_file_content",
    "str_replace_editor",
    "file_write",
    "file_edit",
];

/// Compiled matcher for checking paths and text references against tiered
/// protection policies (mandatory floor + user rules + delegated guards).
pub struct ImmutableMatcher {
    project_root: PathBuf,
    project_root_canonical: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    rel_set: GlobSet,
    rel_patterns: Vec<String>,
    /// Parallel to `rel_patterns`: index of the owning `ProtectionEntry`.
    rel_owner: Vec<usize>,
    home_set: GlobSet,
    home_patterns: Vec<String>,
    home_owner: Vec<usize>,
    abs_set: GlobSet,
    abs_patterns: Vec<String>,
    abs_owner: Vec<usize>,
    /// Compiled entries in priority order (floor > delegated > rules > legacy immutable).
    entries: Vec<ProtectionEntry>,
    allow_rel_set: GlobSet,
    allow_home_set: GlobSet,
    allow_abs_set: GlobSet,
    /// Absolute approval-token path; always floor-locked even if `allow_paths` matches.
    approve_token_path: PathBuf,
    approve_token_entry: ProtectionEntry,
    /// Literal directory/file prefixes used for detecting protected references inside inline scripts.
    reference_tokens: Vec<String>,
    /// Parallel to `reference_tokens`: index of the owning `ProtectionEntry`.
    reference_token_owner: Vec<usize>,
}

impl ImmutableMatcher {
    /// Build a matcher from `Config` and `project_root`, always merging the
    /// mandatory floor. Entries are compiled in priority order so that the
    /// first match wins: floor > delegated guards > explicit tier rules >
    /// legacy `[immutable].paths` (treated as locked rules).
    pub fn new(config: &Config, project_root: &Path) -> Result<Self> {
        let project_root_norm = normalize_lexical(project_root);
        let project_root_canonical = std::fs::canonicalize(project_root)
            .ok()
            .map(|p| strip_verbatim_prefix(&p));
        let home_dir = dirs::home_dir().map(|p| normalize_lexical(&p));
        // HOME itself can be a junction/symlink: keep the canonical (physical)
        // home around so `~/...` floor patterns are compiled for BOTH spellings
        // and a write through the physical path cannot dodge the floor.
        let home_canonical = home_dir
            .as_ref()
            .and_then(|h| std::fs::canonicalize(h).ok())
            .map(|p| strip_verbatim_prefix(&p));

        let grants_allowed_globally =
            config.protection.locked_grant_mode == LockedGrantMode::Allowed;
        let mut entries: Vec<ProtectionEntry> = Vec::new();

        // 1. Mandatory trust-boundary floor (locked; cannot be lowered).
        for p in MANDATORY_FLOOR_PATTERNS {
            entries.push(ProtectionEntry {
                patterns: vec![(*p).to_string()],
                tier: ResolvedTier::Locked,
                allow_single_grant: grants_allowed_globally,
                allow_agent_self_grant: false,
                source: "mandatory floor".to_string(),
                delegated_guard: None,
                delegated_note: None,
            });
        }
        // The DSH profile's package.json AND cordis.patch.yml are the control
        // files that enable/shape the VeriGuard bridge: package.json holds the
        // `dsh.profile.bundles` enablement, and the profile's patch file can
        // set `enabled: false`, point `binary` at a harmless stub, or turn off
        // `preTool`/`intentAudit`/`failClosed`. Lock both precisely — under the
        // ACTIVE DSH home (DSH_HOME or ~/.dsh) — instead of sealing the whole
        // state dir. The home may itself be a junction/symlink, so both the
        // lexical and the canonical spelling are floor patterns.
        let dsh_home = match std::env::var("DSH_HOME") {
            Ok(v) if !v.trim().is_empty() => crate::config::expand_tilde(v.trim()),
            _ => dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".dsh"),
        };
        let dsh_home_norm = normalize_lexical(&dsh_home);
        let mut dsh_forms = vec![to_forward_slash(&dsh_home_norm)
            .trim_end_matches('/')
            .to_string()];
        if let Ok(canon) = std::fs::canonicalize(&dsh_home_norm) {
            let canon = to_forward_slash(&strip_verbatim_prefix(&canon))
                .trim_end_matches('/')
                .to_string();
            if !dsh_forms.contains(&canon) {
                dsh_forms.push(canon);
            }
        }
        let mut dsh_patterns = Vec::new();
        for form in &dsh_forms {
            for control in ["package.json", "cordis.patch.yml"] {
                let pattern = format!("{form}/profiles/*/{control}");
                if !dsh_patterns.contains(&pattern) {
                    dsh_patterns.push(pattern);
                }
            }
        }
        entries.push(ProtectionEntry {
            patterns: dsh_patterns,
            tier: ResolvedTier::Locked,
            allow_single_grant: grants_allowed_globally,
            allow_agent_self_grant: false,
            source: "mandatory floor".to_string(),
            delegated_guard: None,
            delegated_note: None,
        });

        // The human approval token is part of the floor: no read or write tool
        // (including Read/Grep and bash cat/python) may access it.
        let approve_token_path = grants::approve_token_path(config, project_root);
        // Redacted marker for status/UI: the absolute token path must not be
        // exposed by `entries()`; matching is handled by the early exact-path
        // check in `match_protection`.
        let approve_token_entry = ProtectionEntry {
            patterns: vec!["<approval-token>".to_string()],
            tier: ResolvedTier::Locked,
            allow_single_grant: false,
            allow_agent_self_grant: false,
            source: "mandatory floor: approval token".to_string(),
            delegated_guard: None,
            delegated_note: None,
        };
        entries.push(approve_token_entry.clone());

        // 2. Delegated guards: the project's own checks own these paths.
        for d in &config.protection.delegated {
            let patterns = clean_patterns(&d.paths);
            if patterns.is_empty() {
                continue;
            }
            entries.push(ProtectionEntry {
                tier: ResolvedTier::Delegated,
                allow_single_grant: false,
                allow_agent_self_grant: false,
                source: match d.guard.as_deref() {
                    Some(g) if !g.trim().is_empty() => {
                        format!("delegated guard: {}", g.trim())
                    }
                    _ => "delegated guard".to_string(),
                },
                delegated_guard: d.guard.clone(),
                delegated_note: d.note.clone(),
                patterns,
            });
        }

        // 3. Explicit tier rules (`[[protection.rules]]`).
        for r in &config.protection.rules {
            let patterns = clean_patterns(&r.paths);
            if patterns.is_empty() {
                continue;
            }
            let tier = match r.tier {
                Tier::Locked => ResolvedTier::Locked,
                Tier::Confirm => ResolvedTier::Confirm,
                Tier::Audit => ResolvedTier::Audit,
            };
            let allow_single_grant = match r.tier {
                Tier::Locked => r.allow_single_grant.unwrap_or(grants_allowed_globally),
                Tier::Confirm => r.allow_single_grant.unwrap_or(true),
                Tier::Audit => false,
            };
            entries.push(ProtectionEntry {
                tier,
                allow_single_grant,
                allow_agent_self_grant: r.allow_agent_self_grant,
                source: match r.note.as_deref() {
                    Some(n) if !n.trim().is_empty() => {
                        format!("[[protection.rules]] note: {}", n.trim())
                    }
                    _ => "[[protection.rules]]".to_string(),
                },
                delegated_guard: None,
                delegated_note: None,
                patterns,
            });
        }

        // 4. Legacy `[immutable].paths`: backward-compatible locked rules.
        // Explicitly written paths are user decisions and take precedence over
        // the generic defaults below (first match wins).
        for p in config.immutable.paths() {
            let trimmed = p.trim().replace('\\', "/");
            if trimmed.is_empty() {
                continue;
            }
            entries.push(ProtectionEntry {
                patterns: vec![trimmed],
                tier: ResolvedTier::Locked,
                allow_single_grant: grants_allowed_globally,
                allow_agent_self_grant: false,
                source: "[immutable].paths".to_string(),
                delegated_guard: None,
                delegated_note: None,
            });
        }

        // 5. Generic defaults (confirm): keep agents from silently rewriting the
        // team's agent instructions / project agent config without a human
        // sign-off. These are NOT hard locks — a human can always approve a
        // single-shot change, and an explicit `[[protection.rules]]` entry
        // above overrides each pattern. Research dirs (eval/tests/benchmarks)
        // are deliberately NOT here: they are opt-in via `scan --preset
        // ml-research`, which writes explicit rules into veriguard.toml.
        //
        // Compatibility: apply these defaults ONLY when `[immutable].paths` is
        // omitted. A config that explicitly writes `paths` (including the empty
        // `paths = []`) already made its own choice and keeps the legacy
        // semantics verbatim (floor still applies).
        if !config.immutable.paths_explicit() {
            entries.push(ProtectionEntry {
                patterns: vec![
                    "AGENTS.md".to_string(),
                    "CLAUDE.md".to_string(),
                    ".claude/**".to_string(),
                    ".codex/**".to_string(),
                ],
                tier: ResolvedTier::Confirm,
                allow_single_grant: true,
                allow_agent_self_grant: false,
                source: "generic default".to_string(),
                delegated_guard: None,
                delegated_note: None,
            });
        }

        let mut rel_builder = GlobSetBuilder::new();
        let mut rel_patterns = Vec::new();
        let mut rel_owner = Vec::new();
        let mut home_builder = GlobSetBuilder::new();
        let mut home_patterns = Vec::new();
        let mut home_owner = Vec::new();
        let mut abs_builder = GlobSetBuilder::new();
        let mut abs_patterns = Vec::new();
        let mut abs_owner = Vec::new();
        let mut reference_tokens = Vec::new();
        let mut reference_token_owner = Vec::new();

        for (entry_idx, entry) in entries.iter().enumerate() {
            for pat in &entry.patterns {
                let clean_pat = pat.replace('\\', "/");

                // Track reference tokens for inline script scanning.
                if let Some(tok) = pattern_to_reference_token(&clean_pat) {
                    if !reference_tokens.contains(&tok) {
                        reference_tokens.push(tok);
                        reference_token_owner.push(entry_idx);
                    }
                }

                if let Some(home_rest) = clean_pat.strip_prefix("~/") {
                    add_glob_with_dir_variant(
                        &mut home_builder,
                        &mut home_patterns,
                        &mut home_owner,
                        entry_idx,
                        home_rest,
                        &clean_pat,
                    )?;
                    let mut home_forms: Vec<String> = Vec::new();
                    if let Some(ref home) = home_dir {
                        home_forms.push(to_forward_slash(home).trim_end_matches('/').to_string());
                    }
                    if let Some(ref home_canon) = home_canonical {
                        let canon = to_forward_slash(home_canon)
                            .trim_end_matches('/')
                            .to_string();
                        if !home_forms.contains(&canon) {
                            home_forms.push(canon);
                        }
                    }
                    for home in &home_forms {
                        let abs_pat = format!("{}/{}", home, home_rest);
                        add_glob_with_dir_variant(
                            &mut abs_builder,
                            &mut abs_patterns,
                            &mut abs_owner,
                            entry_idx,
                            &abs_pat,
                            &clean_pat,
                        )?;
                    }
                } else if is_absolute_pattern(&clean_pat) {
                    add_glob_with_dir_variant(
                        &mut abs_builder,
                        &mut abs_patterns,
                        &mut abs_owner,
                        entry_idx,
                        &clean_pat,
                        &clean_pat,
                    )?;
                } else {
                    let rel_pat = clean_pat.trim_start_matches("./");
                    add_glob_with_dir_variant(
                        &mut rel_builder,
                        &mut rel_patterns,
                        &mut rel_owner,
                        entry_idx,
                        rel_pat,
                        &clean_pat,
                    )?;
                }
            }
        }

        let mut allow_rel_builder = GlobSetBuilder::new();
        let mut allow_home_builder = GlobSetBuilder::new();
        let mut allow_abs_builder = GlobSetBuilder::new();

        for pat in &config.immutable.allow_paths {
            let clean_pat = pat.trim().replace('\\', "/");
            if clean_pat.is_empty() {
                continue;
            }
            if let Some(home_rest) = clean_pat.strip_prefix("~/") {
                add_glob_only(&mut allow_home_builder, home_rest, &clean_pat)?;
                if let Some(ref home) = home_dir {
                    let abs_pat = format!(
                        "{}/{}",
                        to_forward_slash(home).trim_end_matches('/'),
                        home_rest
                    );
                    add_glob_only(&mut allow_abs_builder, &abs_pat, &clean_pat)?;
                }
            } else if is_absolute_pattern(&clean_pat) {
                add_glob_only(&mut allow_abs_builder, &clean_pat, &clean_pat)?;
            } else {
                let rel_pat = clean_pat.trim_start_matches("./");
                add_glob_only(&mut allow_rel_builder, rel_pat, &clean_pat)?;
            }
        }

        let rel_set = rel_builder.build().map_err(|e| {
            VeriGuardError::Policy(format!("failed to compile immutable globs: {e}"))
        })?;
        let home_set = home_builder.build().map_err(|e| {
            VeriGuardError::Policy(format!("failed to compile home immutable globs: {e}"))
        })?;
        let abs_set = abs_builder.build().map_err(|e| {
            VeriGuardError::Policy(format!("failed to compile absolute immutable globs: {e}"))
        })?;
        let allow_rel_set = allow_rel_builder.build().map_err(|e| {
            VeriGuardError::Policy(format!("failed to compile allow_paths globs: {e}"))
        })?;
        let allow_home_set = allow_home_builder.build().map_err(|e| {
            VeriGuardError::Policy(format!("failed to compile home allow_paths globs: {e}"))
        })?;
        let allow_abs_set = allow_abs_builder.build().map_err(|e| {
            VeriGuardError::Policy(format!("failed to compile absolute allow_paths globs: {e}"))
        })?;

        Ok(Self {
            project_root: project_root_norm,
            project_root_canonical,
            home_dir,
            rel_set,
            rel_patterns,
            rel_owner,
            home_set,
            home_patterns,
            home_owner,
            abs_set,
            abs_patterns,
            abs_owner,
            entries,
            allow_rel_set,
            allow_home_set,
            allow_abs_set,
            approve_token_path,
            approve_token_entry,
            reference_tokens,
            reference_token_owner,
        })
    }

    /// Compiled protection entries in priority order (for `veriguard status` and the UI).
    pub fn entries(&self) -> &[ProtectionEntry] {
        &self.entries
    }

    /// Return `true` if `trimmed` matches an explicit exception in `[immutable].allow_paths`.
    fn is_explicitly_allowed(&self, trimmed: &str) -> bool {
        let forward_raw = trimmed.replace('\\', "/");

        if let Some(home_rest) = forward_raw.strip_prefix("~/") {
            let norm_home_rel = normalize_relative_str(home_rest);
            if self.allow_home_set.is_match(&norm_home_rel) {
                return true;
            }
        }

        let resolved = normalize_path(trimmed, &self.project_root);
        let resolved_fwd = to_forward_slash(&resolved);

        if let Some(ref home) = self.home_dir {
            if let Some(rel_home) = strip_path_prefix(&resolved, home) {
                let rel_home_fwd = to_forward_slash(&rel_home);
                if self.allow_home_set.is_match(&rel_home_fwd) {
                    return true;
                }
            }
        }

        if self.allow_abs_set.is_match(&resolved_fwd) {
            return true;
        }
        if path_comparison_is_case_insensitive() {
            let lower_abs = resolved_fwd.to_ascii_lowercase();
            if self.allow_abs_set.is_match(&lower_abs) {
                return true;
            }
        }

        if let Some(rel) = strip_path_prefix(&resolved, &self.project_root) {
            let rel_fwd = to_forward_slash(&rel);
            if self.allow_rel_set.is_match(&rel_fwd) {
                return true;
            }
        }
        if let Some(ref canon_root) = self.project_root_canonical {
            let resolved_canon = std::fs::canonicalize(&resolved)
                .ok()
                .map(|p| strip_verbatim_prefix(&p))
                .unwrap_or_else(|| resolved.clone());
            if let Some(rel) = strip_path_prefix(&resolved_canon, canon_root) {
                let rel_fwd = to_forward_slash(&rel);
                if self.allow_rel_set.is_match(&rel_fwd) {
                    return true;
                }
            }
        }

        if !Path::new(trimmed).is_absolute() && !forward_raw.starts_with("~/") {
            let norm_rel = normalize_relative_str(&forward_raw);
            if !norm_rel.starts_with("..") && self.allow_rel_set.is_match(&norm_rel) {
                return true;
            }
        }

        false
    }

    /// Resolve a path to its physical location for link-aware matching.
    /// Symlinks, junctions and `..` components are resolved; when the file does
    /// not exist, the nearest existing ancestor is canonicalized and the
    /// non-existent tail re-appended, so an alias directory (e.g. a junction
    /// into a protected tree) still resolves for new files under it.
    fn resolve_physical(&self, resolved: &Path) -> Option<PathBuf> {
        if let Ok(canon) = std::fs::canonicalize(resolved) {
            return Some(strip_verbatim_prefix(&canon));
        }
        let mut tail = PathBuf::new();
        let mut cur = resolved.to_path_buf();
        loop {
            let name = cur.file_name()?.to_os_string();
            let name_path = PathBuf::from(&name);
            tail = if tail.as_os_str().is_empty() {
                name_path
            } else {
                name_path.join(tail)
            };
            let parent = cur.parent()?;
            if let Ok(canon) = std::fs::canonicalize(parent) {
                return Some(strip_verbatim_prefix(&canon).join(tail));
            }
            cur = parent.to_path_buf();
        }
    }

    /// Run the tiered match steps against one concrete path form (lexical or
    /// physical). Priority: home patterns > absolute patterns > project
    /// relative patterns (lexical and canonical root) > raw relative form.
    fn match_resolved(&self, trimmed: &str, resolved: &Path) -> Option<(String, ProtectionEntry)> {
        let forward_raw = trimmed.replace('\\', "/");

        // 1. Direct `~/...` check (works even if HOME env differs on Windows).
        if let Some(home_rest) = forward_raw.strip_prefix("~/") {
            let norm_home_rel = normalize_relative_str(home_rest);
            if let Some(idx) = self.home_set.matches(&norm_home_rel).into_iter().next() {
                let owner = self.home_owner[idx];
                return Some((self.home_patterns[idx].clone(), self.entries[owner].clone()));
            }
        }

        let resolved_fwd = to_forward_slash(resolved);

        // 2. Check home-relative patterns if the path is under home_dir.
        if let Some(ref home) = self.home_dir {
            if let Some(rel_home) = strip_path_prefix(resolved, home) {
                let rel_home_fwd = to_forward_slash(&rel_home);
                if let Some(idx) = self.home_set.matches(&rel_home_fwd).into_iter().next() {
                    let owner = self.home_owner[idx];
                    return Some((self.home_patterns[idx].clone(), self.entries[owner].clone()));
                }
            }
        }

        // 3. Check absolute patterns.
        if let Some(idx) = self.abs_set.matches(&resolved_fwd).into_iter().next() {
            let owner = self.abs_owner[idx];
            return Some((self.abs_patterns[idx].clone(), self.entries[owner].clone()));
        }
        if path_comparison_is_case_insensitive() {
            let lower_abs = resolved_fwd.to_ascii_lowercase();
            if let Some(idx) = self.abs_set.matches(&lower_abs).into_iter().next() {
                let owner = self.abs_owner[idx];
                return Some((self.abs_patterns[idx].clone(), self.entries[owner].clone()));
            }
        }

        // 4. Check project-relative patterns (against both lexical and canonical project root).
        if let Some(rel) = strip_path_prefix(resolved, &self.project_root) {
            let rel_fwd = to_forward_slash(&rel);
            if let Some(idx) = self.rel_set.matches(&rel_fwd).into_iter().next() {
                let owner = self.rel_owner[idx];
                return Some((self.rel_patterns[idx].clone(), self.entries[owner].clone()));
            }
        }
        if let Some(ref canon_root) = self.project_root_canonical {
            if let Some(rel) = strip_path_prefix(resolved, canon_root) {
                let rel_fwd = to_forward_slash(&rel);
                if let Some(idx) = self.rel_set.matches(&rel_fwd).into_iter().next() {
                    let owner = self.rel_owner[idx];
                    return Some((self.rel_patterns[idx].clone(), self.entries[owner].clone()));
                }
            }
        }

        // 5. Also check the direct relative string if the raw path was relative
        //    (and didn't escape root).
        if !Path::new(trimmed).is_absolute() && !forward_raw.starts_with("~/") {
            let norm_rel = normalize_relative_str(&forward_raw);
            if !norm_rel.starts_with("..") {
                if let Some(idx) = self.rel_set.matches(&norm_rel).into_iter().next() {
                    let owner = self.rel_owner[idx];
                    return Some((self.rel_patterns[idx].clone(), self.entries[owner].clone()));
                }
            }
        }

        None
    }

    /// Resolve a path against the tiered protection policy. Returns
    /// `Some((matched_pattern, owning_entry))` on the first hit; priority order
    /// is mandatory floor > delegated guards > explicit tier rules > legacy
    /// immutable rules > generic defaults.
    ///
    /// Link-aware: `allow_paths` exemptions and rule matching are re-checked
    /// against the PHYSICAL path (symlinks, junctions, `..`), so an alias can
    /// neither dodge a protected target nor exempt a write into it.
    /// Whether a directory target may contain any path protected by a
    /// blocking rule (used for PowerShell directory writes/removals/copies).
    /// Conservative: a wildcard rule overlapping the directory prefix counts
    /// as an intersection.
    pub fn directory_intersects_blocking_rule(&self, dir_abs: &str) -> Option<String> {
        let dir_path = normalize_path(dir_abs, &self.project_root);
        let dir_fwd = to_forward_slash(&dir_path)
            .trim_end_matches('/')
            .to_string();
        // Match the same case rule as glob matching: Windows and macOS are
        // case-insensitive; Linux is case-sensitive.
        let dir_cmp = fold_path_for_comparison(&dir_fwd);
        let token_fwd = to_forward_slash(&self.approve_token_path);
        let token_cmp = fold_path_for_comparison(token_fwd.trim_end_matches('/'));
        if token_cmp == dir_cmp || token_cmp.starts_with(&format!("{dir_cmp}/")) {
            return Some("<approval-token>".to_string());
        }
        let home = self
            .home_dir
            .clone()
            .or_else(|| dirs::home_dir().map(|p| normalize_lexical(&p)));
        for entry in &self.entries {
            if !entry.blocking() {
                continue;
            }
            for raw_pattern in &entry.patterns {
                if raw_pattern == "<approval-token>" {
                    continue;
                }
                let expanded = if let Some(rest) = raw_pattern
                    .trim()
                    .strip_prefix("~/")
                    .or_else(|| raw_pattern.trim().strip_prefix("~\\"))
                {
                    match &home {
                        Some(home_dir) => home_dir.join(rest),
                        None => continue,
                    }
                } else if raw_pattern.trim() == "~" {
                    match &home {
                        Some(home_dir) => home_dir.clone(),
                        None => continue,
                    }
                } else {
                    PathBuf::from(raw_pattern.trim().replace('\\', "/"))
                };
                let absolute = if expanded.is_absolute() {
                    expanded
                } else {
                    self.project_root.join(expanded)
                };
                let normalized = normalize_lexical(&strip_verbatim_prefix(&absolute));
                let pattern_fwd = to_forward_slash(&normalized)
                    .trim_end_matches('/')
                    .to_string();
                if directory_pattern_intersects(
                    &dir_fwd,
                    &pattern_fwd,
                    path_comparison_is_case_insensitive(),
                ) {
                    return Some(raw_pattern.clone());
                }
            }
        }
        None
    }

    pub fn match_protection(&self, raw_path: &str) -> Option<(String, ProtectionEntry)> {
        let trimmed = raw_path.trim().trim_matches('"').trim_matches('\'');
        if trimmed.is_empty() {
            return None;
        }
        let resolved = normalize_path(trimmed, &self.project_root);

        // The approval token is a non-negotiable floor: `allow_paths` cannot
        // exempt it, and both read and write checks consult this method. The
        // physical path is checked too, so a link alias for the token file
        // gets no exemption either.
        if same_path(&resolved, &self.approve_token_path) {
            return Some((
                self.approve_token_entry.patterns[0].clone(),
                self.approve_token_entry.clone(),
            ));
        }

        let allowed = self.is_explicitly_allowed(trimmed);
        let lexical = self.match_resolved(trimmed, &resolved);

        if !allowed {
            if lexical.is_some() {
                return lexical;
            }
            // No lexical hit: the path may still alias a protected target via a
            // symlink/junction/`..`. Re-check the physical resolution. If the
            // physical path cannot be resolved at all, stay on the lexical
            // verdict (fail-closed: never allow just because resolution failed).
            let Some(physical) = self.resolve_physical(&resolved) else {
                return lexical;
            };
            if same_path(&physical, &self.approve_token_path) {
                return Some((
                    self.approve_token_entry.patterns[0].clone(),
                    self.approve_token_entry.clone(),
                ));
            }
            let physical_match = self.match_resolved(&to_forward_slash(&physical), &physical);
            return physical_match;
        }

        // allow_paths matched lexically. Exemption is honored only when the
        // PHYSICAL target is inside the allow scope too: a memory-path alias
        // (junction/symlink) pointing at the plugin tree resolves outside every
        // allow glob, so the write is no longer exempt and the floor applies.
        // An unresolvable physical path keeps the lexical verdict (fail-closed).
        let Some(physical) = self.resolve_physical(&resolved) else {
            return lexical;
        };
        if same_path(&physical, &self.approve_token_path) {
            return Some((
                self.approve_token_entry.patterns[0].clone(),
                self.approve_token_entry.clone(),
            ));
        }
        let physical_str = to_forward_slash(&physical);
        let physical_allowed = self.is_explicitly_allowed(&physical_str)
            || (path_comparison_is_case_insensitive()
                && self.is_explicitly_allowed(&physical_str.to_ascii_lowercase()));
        if physical_allowed {
            return None;
        }
        // The alias resolves outside the allow scope: apply normal protection
        // matching on the physical path (floor or any other rule).
        self.match_resolved(&physical_str, &physical)
    }

    /// Backward-compatible view: `Some(matched_pattern)` when the path matches a
    /// blocking (locked/confirm) protection rule, `None` when mutable or covered
    /// only by audit/delegated tiers.
    pub fn match_immutable(&self, raw_path: &str) -> Option<String> {
        self.match_protection(raw_path)
            .filter(|(_, entry)| entry.blocking())
            .map(|(pattern, _)| pattern)
    }

    /// Scan an arbitrary script/argument string (e.g., `python3 -c "..."`) for the first
    /// reference to a *blocking* (locked/confirm) protected path. Returns the concrete
    /// candidate path (or directory token) plus its entry so callers can run the full
    /// tier decision (single-shot grant consume or structured block with request id).
    /// References that only hit audit/delegated tiers are ignored (those tiers do not block).
    pub fn first_blocking_reference(&self, text: &str) -> Option<(String, ProtectionEntry)> {
        let normalized = text.replace('\\', "/");

        for candidate in extract_path_like_tokens(&normalized) {
            if let Some((pattern, entry)) = self.match_protection(&candidate) {
                if entry.blocking() {
                    let _ = pattern;
                    return Some((candidate, entry));
                }
            }
        }

        for (tok_idx, tok) in self.reference_tokens.iter().enumerate() {
            let owner = self.reference_token_owner[tok_idx];
            if self.entries[owner].blocking() && contains_path_token(&normalized, tok) {
                return Some((tok.clone(), self.entries[owner].clone()));
            }
        }

        None
    }

    /// Backward-compatible wrapper around [`Self::first_blocking_reference`].
    pub fn text_references_immutable(&self, text: &str) -> Option<String> {
        self.first_blocking_reference(text)
            .map(|(candidate, entry)| {
                format!(
                    "'{}' (matches protected rule '{}' [{}])",
                    candidate,
                    entry.patterns.first().map(String::as_str).unwrap_or(""),
                    entry.tier_label()
                )
            })
    }

    /// Check if `raw_path` is the project root itself or a parent directory of project root.
    pub fn is_project_root_or_git(&self, raw_path: &str) -> bool {
        let trimmed = raw_path.trim().trim_matches('"').trim_matches('\'');
        if trimmed.is_empty() {
            return false;
        }
        if matches!(trimmed, "." | "./" | ".\\" | ".git" | ".git/" | ".git\\") {
            return true;
        }
        let resolved = normalize_path(trimmed, &self.project_root);
        if paths_equal(&resolved, &self.project_root) {
            return true;
        }
        let git_dir = self.project_root.join(".git");
        paths_equal(&resolved, &git_dir) || strip_path_prefix(&resolved, &git_dir).is_some()
    }
}

/// Outcome of [`enforce_protection_path`] for one target path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnforceOutcome {
    /// No applicable protection, or a single-shot grant released the write.
    Allow,
    /// The write was permitted and recorded (audit tier or default_tier = audit).
    AuditLogged,
    /// The write was permitted; a delegated external guard owns this path.
    DelegatedSkip,
    /// The write was blocked; the string is the full stderr diagnostic.
    Block(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantDisposition {
    /// Consume an active single-shot grant during policy evaluation (shell/legacy paths).
    Consume,
    /// Only verify an active grant here; the pre-tool snapshot lock consumes it
    /// after the snapshot succeeds.
    Defer,
}

/// One attempted write against the protection index (internal grouping).
pub(crate) struct ProtectionAttempt<'a> {
    pub tool: &'a str,
    pub session_id: Option<&'a str>,
    pub raw_path: &'a str,
    pub resolved_path: Option<&'a str>,
    pub header: &'a str,
    pub advice: Option<&'a str>,
}

/// Enforce tiered protection for one target path (public compatibility entry).
///
/// This signature is part of the public Rust API; the internal grouping struct
/// is only an implementation detail to keep the hot path readable.
///
/// For locked/confirm paths, an active single-shot grant (approved by a human)
/// is consumed atomically to release exactly this modification; otherwise the
/// write is blocked with a structured diagnostic and a pending request is
/// recorded for the Web UI / CLI approval flow. Audit/delegated paths are
/// permitted and logged. Best-effort side effects (grants, audit log) never
/// change the decision.
#[allow(clippy::too_many_arguments)]
// Public API compatibility: downstream callers depend on this exact 8-argument signature.
pub fn enforce_protection_path(
    config: &Config,
    project_root: &Path,
    matcher: &ImmutableMatcher,
    tool: &str,
    session_id: Option<&str>,
    raw_path: &str,
    header: &str,
    advice: Option<&str>,
) -> Result<EnforceOutcome> {
    let attempt = ProtectionAttempt {
        tool,
        session_id,
        raw_path,
        resolved_path: None,
        header,
        advice,
    };
    enforce_protection_path_with_attempt(config, project_root, matcher, &attempt)
}

pub(crate) fn enforce_protection_path_with_attempt(
    config: &Config,
    project_root: &Path,
    matcher: &ImmutableMatcher,
    attempt: &ProtectionAttempt<'_>,
) -> Result<EnforceOutcome> {
    enforce_protection_path_with_attempt_mode(
        config,
        project_root,
        matcher,
        attempt,
        GrantDisposition::Consume,
    )
}

/// Provisionally allow a PowerShell write when an active single-shot grant
/// exists; the pre-tool snapshot transaction consumes it under the vault lock.
pub(crate) fn enforce_protection_path_deferred(
    config: &Config,
    project_root: &Path,
    matcher: &ImmutableMatcher,
    attempt: &ProtectionAttempt<'_>,
) -> Result<EnforceOutcome> {
    enforce_protection_path_with_attempt_mode(
        config,
        project_root,
        matcher,
        attempt,
        GrantDisposition::Defer,
    )
}

fn enforce_protection_path_with_attempt_mode(
    config: &Config,
    project_root: &Path,
    matcher: &ImmutableMatcher,
    attempt: &ProtectionAttempt<'_>,
    grant_disposition: GrantDisposition,
) -> Result<EnforceOutcome> {
    let raw_path = attempt.raw_path;
    let tool = attempt.tool;
    let match_path = attempt.resolved_path.unwrap_or(raw_path);
    let Some((pattern, entry)) = matcher.match_protection(match_path) else {
        if config.protection.default_tier == DefaultTier::Audit {
            auditlog::try_append_event(
                config,
                project_root,
                auditlog::make_event(
                    "write_logged",
                    json!({ "path": raw_path, "tool": tool, "tier": "default:audit" }),
                ),
            );
            return Ok(EnforceOutcome::AuditLogged);
        }
        return Ok(EnforceOutcome::Allow);
    };

    match entry.tier {
        ResolvedTier::Audit => {
            auditlog::try_append_event(
                config,
                project_root,
                auditlog::make_event(
                    "write_logged",
                    json!({
                        "path": raw_path,
                        "tool": tool,
                        "tier": "audit",
                        "rule": pattern,
                        "source": entry.source,
                    }),
                ),
            );
            Ok(EnforceOutcome::AuditLogged)
        }
        ResolvedTier::Delegated => {
            auditlog::try_append_event(
                config,
                project_root,
                auditlog::make_event(
                    "delegated_skip",
                    json!({
                        "path": raw_path,
                        "tool": tool,
                        "guard": entry.delegated_guard,
                        "note": entry.delegated_note,
                        "rule": pattern,
                        "source": entry.source,
                    }),
                ),
            );
            Ok(EnforceOutcome::DelegatedSkip)
        }
        ResolvedTier::Locked | ResolvedTier::Confirm => {
            let resolved = match attempt.resolved_path {
                Some(resolved) => PathBuf::from(resolved),
                None => normalize_path(raw_path, project_root),
            };
            let resolved_str = to_forward_slash(&resolved);
            let rel = project_relative_path(project_root, &resolved).unwrap_or_default();
            let current_sha = grants::current_file_sha(&resolved_str);

            if entry.allow_single_grant {
                match grant_disposition {
                    GrantDisposition::Defer => {
                        if grants::find_active_grant(
                            config,
                            project_root,
                            &resolved_str,
                            &rel,
                            current_sha.as_deref(),
                        )
                        .is_some()
                        {
                            // Allowed provisionally; the snapshot transaction
                            // consumes the grant under the vault lock.
                            return Ok(EnforceOutcome::Allow);
                        }
                    }
                    GrantDisposition::Consume => {
                        if let Some(grant) = grants::consume_if_active_with_session(
                            config,
                            project_root,
                            &resolved_str,
                            &rel,
                            current_sha.as_deref(),
                            attempt.session_id,
                        ) {
                            // A human-approved single-shot release: allow exactly this write.
                            auditlog::try_append_event(
                                config,
                                project_root,
                                auditlog::make_event(
                                    "grant_released",
                                    json!({
                                        "request_id": grant.request_id,
                                        "path": resolved_str,
                                        "tool": tool,
                                        "approver": grant.approver,
                                        "reason": grant.reason,
                                    }),
                                ),
                            );
                            return Ok(EnforceOutcome::Allow);
                        }
                    }
                }
            }

            let reason = build_block_message(
                config,
                project_root,
                tool,
                attempt.session_id,
                &resolved_str,
                raw_path,
                &pattern,
                &entry,
                attempt.header,
                attempt.advice,
            );
            Ok(EnforceOutcome::Block(reason))
        }
    }
}

/// Validate and consume single-shot grants for all protected targets while the
/// caller holds the project vault lock. Validation is two-phase: every target
/// is checked before any grant is consumed, and a missing/expired/consumed
/// grant returns a structured Block reason (exit 2 even when fail_closed=false)
/// instead of a fail-open-able infrastructure error.
pub fn consume_deferred_grants_locked(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<Option<String>> {
    if !is_write_or_edit_tool(payload) && !payload.is_powershell_tool() {
        return Ok(None);
    }
    let target_paths = extract_write_target_paths_for_project(payload, project_root)?;
    if target_paths.is_empty() {
        return Ok(None);
    }
    let matcher = ImmutableMatcher::new(config, project_root)?;
    let tool = payload.tool_name.as_deref().unwrap_or("unknown");
    let session = payload.session_id.as_deref();
    let header = format!("Tool '{tool}' attempted to modify a protected path");
    let advice = Some("改用 mutable 檔案，或依上方指令申請單次放行（僅本次修改有效）");
    let now = chrono::Utc::now();
    let mut validated = Vec::new();

    for path in &target_paths {
        let resolved = resolve_payload_target_path(path, payload, project_root);
        let resolved_str = to_forward_slash(&resolved);
        let Some((pattern, entry)) = matcher.match_protection(&resolved_str) else {
            continue;
        };
        if !matches!(entry.tier, ResolvedTier::Locked | ResolvedTier::Confirm) {
            continue;
        }
        let rel = project_relative_path(project_root, &resolved).unwrap_or_default();
        let current_sha = grants::current_file_sha(&resolved_str);
        let grant = if entry.allow_single_grant {
            grants::find_active_grant_at(
                config,
                project_root,
                &resolved_str,
                &rel,
                current_sha.as_deref(),
                now,
            )
        } else {
            None
        };
        let Some(grant) = grant else {
            let reason = build_block_message_locked(
                config,
                project_root,
                tool,
                session,
                &resolved_str,
                path,
                &pattern,
                &entry,
                &header,
                advice,
            );
            return Ok(Some(reason));
        };
        validated.push((resolved_str, path.clone(), pattern, entry, grant));
    }

    if validated.is_empty() {
        return Ok(None);
    }
    let records: Vec<_> = validated.iter().map(|entry| entry.4.clone()).collect();
    let consumed = match grants::consume_grants_batch_locked_for_session(
        config,
        project_root,
        &records,
        now,
        session,
    ) {
        Ok(consumed) => consumed,
        Err(err) => {
            let target = validated
                .get(err.failed_index)
                .or_else(|| validated.first())
                .expect("validated targets is non-empty");
            let mut reason = build_block_message_locked(
                config,
                project_root,
                tool,
                session,
                &target.0,
                &target.1,
                &target.2,
                &target.3,
                &header,
                advice,
            );
            reason.push_str(&format!("\n  授權交易失敗：{}", err.message));
            return Ok(Some(reason));
        }
    };
    for ((resolved_str, _, _, _, _), grant) in validated.iter().zip(consumed.iter()) {
        auditlog::try_append_event(
            config,
            project_root,
            auditlog::make_event(
                "grant_released",
                json!({
                    "request_id": grant.request_id,
                    "path": resolved_str,
                    "tool": tool,
                    "approver": grant.approver,
                    "reason": grant.reason,
                }),
            ),
        );
    }
    Ok(None)
}

/// Build the structured block diagnostic and record the pending release request.
/// Recording the request and the audit event is best-effort and never alters the outcome.
#[allow(clippy::too_many_arguments)]
// The diagnostic intentionally carries the resolved context (tool/session/path/rule/tier/
// source/advice); grouping it would just move the same context into another struct.
pub fn build_block_message(
    config: &Config,
    project_root: &Path,
    tool: &str,
    session_id: Option<&str>,
    resolved_path: &str,
    display_path: &str,
    pattern: &str,
    entry: &ProtectionEntry,
    header: &str,
    advice: Option<&str>,
) -> String {
    build_block_message_impl(
        config,
        project_root,
        tool,
        session_id,
        resolved_path,
        display_path,
        pattern,
        entry,
        header,
        advice,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_block_message_locked(
    config: &Config,
    project_root: &Path,
    tool: &str,
    session_id: Option<&str>,
    resolved_path: &str,
    display_path: &str,
    pattern: &str,
    entry: &ProtectionEntry,
    header: &str,
    advice: Option<&str>,
) -> String {
    build_block_message_impl(
        config,
        project_root,
        tool,
        session_id,
        resolved_path,
        display_path,
        pattern,
        entry,
        header,
        advice,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_block_message_impl(
    config: &Config,
    project_root: &Path,
    tool: &str,
    session_id: Option<&str>,
    resolved_path: &str,
    display_path: &str,
    pattern: &str,
    entry: &ProtectionEntry,
    header: &str,
    advice: Option<&str>,
    lock_held: bool,
) -> String {
    let is_token_secret = entry.source.contains("approval token");
    let safe_path = if is_token_secret {
        "<approval-token>"
    } else {
        resolved_path
    };
    let safe_display = if is_token_secret {
        "<approval-token>"
    } else {
        display_path
    };
    let rel = project_relative_path(project_root, Path::new(safe_path)).unwrap_or_default();
    let old_sha = grants::current_file_sha(safe_path);
    let project_hash_str = vault::project_hash(project_root);
    let request_id = if is_token_secret {
        String::new()
    } else {
        grants::compute_request_id(&project_hash_str, &rel, old_sha.as_deref(), tool, pattern)
    };

    if !is_token_secret {
        let pending = grants::PendingRequest {
            rel_path: &rel,
            resolved_path: safe_path,
            rule: pattern,
            tier: entry.tier_label(),
            tool,
            old_sha256: old_sha.as_deref(),
            session_id,
        };
        let _ = if lock_held {
            grants::record_pending_with_ttl_locked(config, project_root, &pending, None)
        } else {
            grants::record_pending(config, project_root, &pending)
        };
    }

    auditlog::try_append_event(
        config,
        project_root,
        auditlog::make_event(
            "blocked",
            json!({
                "path": safe_path,
                "display_path": safe_display,
                "rule": pattern,
                "tier": entry.tier_label(),
                "source": entry.source,
                "tool": tool,
                "session_id": session_id,
                "request_id": request_id,
                "single_grant": entry.allow_single_grant,
            }),
        ),
    );

    let session_note = session_id
        .map(|s| format!("（session: {s}）"))
        .unwrap_or_default();
    let grant_state = if entry.allow_single_grant {
        match entry.tier {
            ResolvedTier::Locked => "單次放行：可用",
            _ => "需人工確認",
        }
    } else {
        "完全封死（未開放單次放行）"
    };
    let ttl_min = (config.protection.grant_ttl_secs / 60).max(1);

    // No "[VeriGuard BLOCK]" prefix here: the CLI layer adds it exactly once.
    let mut msg = format!("{header}\n").to_string();
    msg.push_str(&format!("  檔案: {safe_display}\n"));
    msg.push_str(&format!(
        "  級別: {}（{grant_state}）\n",
        entry.tier_label()
    ));
    msg.push_str(&format!("  規則: {pattern}（來源: {}）\n", entry.source));
    msg.push_str(&format!("  工具: {tool}{session_note}\n"));
    if entry.allow_single_grant {
        msg.push_str(&format!(
            "  單次放行（約 {ttl_min} 分鐘內有效，僅限本次修改）:\n    veriguard approve {request_id} --reason \"核准原因\"\n"
        ));
        msg.push_str(
            "  Web UI: 執行 `veriguard ui` → 「保護與放行」分頁 → 核准此請求（免輸入 ID）\n",
        );
    } else {
        msg.push_str(
            "  此路徑已設定為完全封死；永久調整請由使用者編輯 veriguard.toml（會留下稽核紀錄）。\n",
        );
    }
    if let Some(a) = advice {
        msg.push_str(&format!("  建議: {a}\n"));
    }
    msg
}

/// Project-relative forward-slash path, or `None` when the path is outside the project.
fn same_path(a: &Path, b: &Path) -> bool {
    if normalize_lexical(a) == normalize_lexical(b) {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

pub fn project_relative_path(project_root: &Path, resolved: &Path) -> Option<String> {
    let root_norm = normalize_lexical(project_root);
    if let Ok(rel) = resolved.strip_prefix(&root_norm) {
        let s = to_forward_slash(rel);
        if !s.is_empty() && !s.starts_with("..") {
            return Some(s);
        }
    }
    if let Ok(canon) = std::fs::canonicalize(project_root) {
        let canon = strip_verbatim_prefix(&canon);
        let resolved_canon = std::fs::canonicalize(resolved)
            .ok()
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|| resolved.to_path_buf());
        if let Ok(rel) = resolved_canon.strip_prefix(&canon) {
            let s = to_forward_slash(rel);
            if !s.is_empty() && !s.starts_with("..") {
                return Some(s);
            }
        }
    }
    None
}

/// Evaluate pre-tool tiered-path and file-access policies.
pub fn evaluate_pre_tool(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<HookDecision> {
    evaluate_pre_tool_impl(config, project_root, payload, GrantDisposition::Consume)
}

/// Pre-tool policy evaluation for the hook pipeline: an active single-shot
/// grant allows provisionally, and is consumed only inside the bounded pre-edit
/// snapshot lock so lock timeouts never burn the human's approval.
pub fn evaluate_pre_tool_deferred(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<HookDecision> {
    evaluate_pre_tool_impl(config, project_root, payload, GrantDisposition::Defer)
}

fn evaluate_pre_tool_impl(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
    grant_disposition: GrantDisposition,
) -> Result<HookDecision> {
    payload.validate_apply_patch_change_data()?;
    // Read/search tools are normally exempt from write policies, but the human
    // approval token is never readable by an agent-facing tool.
    if is_read_only_tool(payload) && payload_references_approve_token(config, project_root, payload)
    {
        return Ok(HookDecision::Block(
            "The VeriGuard human approval token is a protected secret and cannot be read or \
             searched by agent tools. Ask the human to run the approval outside the agent."
                .to_string(),
        ));
    }
    if !is_write_or_edit_tool(payload) {
        return Ok(HookDecision::Allow);
    }

    let target_paths = extract_write_target_paths(payload);
    if target_paths.is_empty() {
        return Ok(HookDecision::Allow);
    }

    let matcher = ImmutableMatcher::new(config, project_root)?;
    let tool = payload.tool_name.as_deref().unwrap_or("unknown");
    let session = payload.session_id.as_deref();

    for path in &target_paths {
        let resolved = resolve_payload_target_path(path, payload, project_root);
        let resolved_str = to_forward_slash(&resolved);
        let header = format!("Tool '{tool}' attempted to modify a protected path");
        let attempt = ProtectionAttempt {
            tool,
            session_id: session,
            raw_path: path,
            resolved_path: Some(&resolved_str),
            header: &header,
            advice: Some("改用 mutable 檔案，或依上方指令申請單次放行（僅本次修改有效）"),
        };
        if let EnforceOutcome::Block(reason) = enforce_protection_path_with_attempt_mode(
            config,
            project_root,
            &matcher,
            &attempt,
            grant_disposition,
        )? {
            return Ok(HookDecision::Block(reason));
        }
    }

    Ok(HookDecision::Allow)
}

fn is_read_only_tool(payload: &HookPayload) -> bool {
    payload
        .tool_name
        .as_deref()
        .map(|name| READ_ONLY_TOOLS.contains(&name.trim().to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn payload_references_approve_token(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> bool {
    let token = grants::approve_token_path(config, project_root);
    let token_fwd = to_forward_slash(&token);
    let input = payload.tool_input.to_string();
    let lower = input.to_ascii_lowercase();
    if lower.contains("approve.token") || (!token_fwd.is_empty() && input.contains(&token_fwd)) {
        return true;
    }
    extract_write_target_paths(payload).iter().any(|candidate| {
        same_path(
            &resolve_payload_target_path(candidate, payload, project_root),
            &token,
        )
    })
}

/// Determine whether a `HookPayload` represents a file-modifying tool invocation.
pub fn is_write_or_edit_tool(payload: &HookPayload) -> bool {
    if let Some(name) = payload.tool_name.as_deref() {
        let lower = name.trim().to_ascii_lowercase();

        // Explicit read-only tools are never treated as writes.
        if READ_ONLY_TOOLS.contains(&lower.as_str()) {
            return false;
        }

        // Known write/edit/patch tools.
        if KNOWN_WRITE_TOOLS.contains(&lower.as_str()) {
            return true;
        }

        // MCP or custom tools: inspect tool name verbs and tool_input keys.
        let write_verb = lower.contains("write")
            || lower.contains("edit")
            || lower.contains("patch")
            || lower.contains("delete")
            || lower.contains("remove")
            || lower.contains("create")
            || lower.contains("save")
            || lower.contains("append")
            || lower.contains("overwrite")
            || lower.contains("modify")
            || lower.contains("update_file")
            || lower.contains("replace")
            || lower.contains("move")
            || lower.contains("rename");
        if write_verb {
            return true;
        }

        // Bash is handled by bash_guard, unless tool_input explicitly carries file write fields.
        if payload.is_bash_tool() {
            return has_write_payload_keys(&payload.tool_input);
        }
    }

    // Fallback for unnamed/MCP tools: check if tool_input has write-like fields.
    has_write_payload_keys(&payload.tool_input)
}

fn has_write_payload_keys(tool_input: &Value) -> bool {
    let Some(obj) = tool_input.as_object() else {
        return false;
    };
    const WRITE_KEYS: &[&str] = &[
        "content",
        "contents",
        "new_string",
        "old_string",
        "new_str",
        "old_str",
        "patch",
        "diff",
        "patch_text",
        "edits",
        "replacement",
        "replacement_content",
        "file_text",
        "new_content",
        "code_content",
    ];
    WRITE_KEYS.iter().any(|k| obj.contains_key(*k))
}

/// Extract all target file paths from a `HookPayload`, including standard fields,
/// `apply_patch` / unified diff headers, and common MCP tool input keys.
pub fn extract_write_target_paths(payload: &HookPayload) -> Vec<String> {
    let mut out = payload.extract_file_paths();
    let mut seen: HashSet<String> = out.iter().cloned().collect();

    let mut push_unique = |s: &str| {
        let trimmed = s.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    };

    if let Some(obj) = payload.tool_input.as_object() {
        for key in [
            "filename",
            "filepath",
            "dest",
            "destination",
            "target",
            "target_path",
            "notebook_path",
        ] {
            if let Some(s) = obj.get(key).and_then(Value::as_str) {
                push_unique(s);
            }
        }

        if let Some(arr) = obj.get("files").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_unique(s);
                } else if let Some(item_obj) = item.as_object() {
                    for k in ["file_path", "path", "target_file", "filename"] {
                        if let Some(s) = item_obj.get(k).and_then(Value::as_str) {
                            push_unique(s);
                        }
                    }
                }
            }
        }

        for patch_key in ["diff", "patch_text", "input"] {
            if let Some(patch_str) = obj.get(patch_key).and_then(Value::as_str) {
                for p in extract_paths_from_patch_text(patch_str) {
                    push_unique(&p);
                }
            }
        }
    }

    // If tool_input itself is a raw string (e.g., Codex apply_patch raw patch string).
    if let Some(raw_patch) = payload.tool_input.as_str() {
        for p in extract_paths_from_patch_text(raw_patch) {
            push_unique(&p);
        }
    }

    out
}

/// Extract write targets including provable PowerShell command targets
/// (resolved against the payload working directory) for snapshot/finalization.
pub fn extract_write_target_paths_for_project(
    payload: &HookPayload,
    project_root: &Path,
) -> Result<Vec<String>> {
    let mut out = extract_write_target_paths(payload);
    if payload.is_powershell_tool() {
        if let Some(command) = payload.extract_command() {
            let cwd = payload_working_dir(payload, project_root);
            let targets = crate::bash_guard::powershell_write_targets(&command, &cwd)?;
            let mut seen: HashSet<String> = out.iter().cloned().collect();
            for target in targets {
                if seen.insert(target.clone()) {
                    out.push(target);
                }
            }
        }
    }
    Ok(out)
}

/// Extract file paths from Codex `apply_patch` or unified diff text
/// (delegates to the shared protocol parser).
pub fn extract_paths_from_patch_text(patch: &str) -> Vec<String> {
    crate::protocol::extract_paths_from_patch_text(patch)
}

/// Normalize a raw path string (expanding `~`, resolving relative paths against `project_root`,
/// and collapsing `.` and `..` lexically without requiring the path to exist on disk).
pub fn normalize_path(raw: &str, project_root: &Path) -> PathBuf {
    let expanded = expand_tilde(raw);
    let combined = if expanded.is_absolute() {
        expanded
    } else {
        project_root.join(expanded)
    };
    normalize_lexical(&combined)
}

/// Effective working directory for a hook event: the event `cwd` when present
/// (Codex resolves apply_patch relative paths against its tool cwd), otherwise
/// the project root.
pub fn payload_working_dir(payload: &HookPayload, project_root: &Path) -> PathBuf {
    match payload
        .cwd
        .as_deref()
        .map(str::trim)
        .filter(|cwd| !cwd.is_empty())
    {
        Some(cwd) => normalize_path(cwd, project_root),
        None => normalize_lexical(project_root),
    }
}

/// Resolve a tool-input target path against the event cwd (fallback: project root).
pub fn resolve_payload_target_path(
    raw: &str,
    payload: &HookPayload,
    project_root: &Path,
) -> PathBuf {
    let base = payload_working_dir(payload, project_root);
    normalize_path(raw, &base)
}

/// Lexically normalize `.` and `..` components of a path without hitting the filesystem.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let cleaned = strip_verbatim_prefix(path);
    let mut out = PathBuf::new();
    let mut has_root = false;

    for comp in cleaned.components() {
        match comp {
            Component::Prefix(p) => {
                out.push(p.as_os_str());
            }
            Component::RootDir => {
                has_root = true;
                out.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(Component::Normal(_)) = out.components().next_back() {
                    out.pop();
                } else if !has_root {
                    out.push("..");
                }
            }
            Component::Normal(c) => {
                out.push(c);
            }
        }
    }

    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Strip Windows verbatim prefix (`\\?\`) so canonicalized and lexical paths match cleanly.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Convert a path to a forward-slash string for consistent glob matching across OSes.
pub fn to_forward_slash(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn add_glob_with_dir_variant(
    builder: &mut GlobSetBuilder,
    patterns: &mut Vec<String>,
    owners: &mut Vec<usize>,
    owner: usize,
    glob_expr: &str,
    display_rule: &str,
) -> Result<()> {
    add_glob_only(builder, glob_expr, display_rule)?;
    patterns.push(display_rule.to_string());
    owners.push(owner);

    // If pattern ends with `/**`, also match the directory itself (e.g., `eval/**` matches `eval`).
    if let Some(dir_only) = glob_expr.strip_suffix("/**") {
        if !dir_only.is_empty() {
            add_glob_only(builder, dir_only, display_rule)?;
            patterns.push(display_rule.to_string());
            owners.push(owner);
        }
    }
    Ok(())
}

fn add_glob_only(builder: &mut GlobSetBuilder, glob_expr: &str, display_rule: &str) -> Result<()> {
    let glob = GlobBuilder::new(glob_expr)
        .case_insensitive(path_comparison_is_case_insensitive())
        .build()
        .map_err(|e| VeriGuardError::Policy(format!("invalid glob '{glob_expr}': {e}")))?;
    builder.add(glob);
    let _ = display_rule;
    Ok(())
}

/// Trim, normalize separators, and drop empty patterns from a rule path list.
fn clean_patterns(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .map(|p| p.trim().replace('\\', "/"))
        .filter(|p| !p.is_empty())
        .collect()
}

fn is_absolute_pattern(pat: &str) -> bool {
    if pat.starts_with('/') {
        return true;
    }
    let bytes = pat.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

fn normalize_relative_str(raw: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = stack.last() {
                    if *last != ".." {
                        stack.pop();
                        continue;
                    }
                }
                stack.push("..");
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn strip_path_prefix(path: &Path, base: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(base) {
        return Some(rel.to_path_buf());
    }
    if path_comparison_is_case_insensitive() {
        let p_fwd = to_forward_slash(path);
        let b_fwd = to_forward_slash(base).trim_end_matches('/').to_string();
        let p_low = p_fwd.to_ascii_lowercase();
        let b_low = b_fwd.to_ascii_lowercase();
        if p_low == b_low {
            return Some(PathBuf::new());
        }
        let prefix = format!("{b_low}/");
        if p_low.starts_with(&prefix) {
            return Some(PathBuf::from(&p_fwd[prefix.len()..]));
        }
    }
    None
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    let a_fwd = to_forward_slash(a).trim_end_matches('/').to_string();
    let b_fwd = to_forward_slash(b).trim_end_matches('/').to_string();
    fold_path_for_comparison(&a_fwd) == fold_path_for_comparison(&b_fwd)
}

fn pattern_to_reference_token(pat: &str) -> Option<String> {
    let trimmed = pat.trim_start_matches("./");
    if let Some(prefix) = trimmed.strip_suffix("/**") {
        if !prefix.is_empty() && !prefix.contains('*') {
            return Some(format!("{prefix}/"));
        }
    } else if !trimmed.contains('*') && !trimmed.is_empty() {
        return Some(trimmed.to_string());
    }
    None
}

fn contains_path_token(text: &str, token: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = text[start..].find(token) {
        let abs_pos = start + pos;
        let end_pos = abs_pos + token.len();

        let prev_ok = abs_pos == 0 || {
            let prev = text[..abs_pos].chars().next_back().unwrap();
            !prev.is_ascii_alphanumeric() && prev != '_'
        };
        let next_ok = if token.ends_with('/') {
            true
        } else {
            end_pos == text.len() || {
                let next = text[end_pos..].chars().next().unwrap();
                !next.is_ascii_alphanumeric() && next != '_' && next != '.'
            }
        };

        if prev_ok && next_ok {
            return true;
        }
        start = abs_pos + 1;
    }
    false
}

fn extract_path_like_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;

    // 1. Extract single- and double-quoted string contents.
    while i < chars.len() {
        if chars[i] == '\'' || chars[i] == '"' {
            let quote = chars[i];
            let start = i + 1;
            i += 1;
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i > start {
                let s: String = chars[start..i].iter().collect();
                if s.contains('/') || s.contains('.') || s.starts_with('~') {
                    tokens.push(s);
                }
            }
            if i < chars.len() {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    // 2. Also split on whitespace/delimiters to catch unquoted paths.
    for part in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '=' | '\'' | '"'
            )
    }) {
        if !part.is_empty()
            && (part.contains('/') || part.ends_with(".md") || part.ends_with(".toml"))
        {
            tokens.push(part.to_string());
        }
    }

    tokens
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// Create a directory junction for tests. PowerShell is used because
    /// `cmd /C mklink` argument passing from Rust mis-splits the paths
    /// (junction creation needs no admin rights).
    #[cfg(windows)]
    fn create_test_junction(link: &Path, target: &Path) {
        let script = format!(
            "New-Item -ItemType Junction -Path '{}' -Target '{}' | Out-Null",
            link.display(),
            target.display()
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .output()
            .expect("spawn powershell");
        assert!(
            out.status.success(),
            "junction creation failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Serializes tests that mutate global env (DSH_HOME / HOME).
    static POLICY_ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Sets an env var and restores the original value on drop (incl. panic).
    struct EnvGuard {
        key: &'static str,
        original: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> EnvGuard {
            let original = std::env::var(key).ok();
            std::env::set_var(key, value);
            EnvGuard { key, original }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match self.original.take() {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn unique_test_dir(prefix: &str) -> PathBuf {
        // Tests run in parallel threads of one process and the clock alone can
        // hand two of them the same value, so a process-wide counter keeps
        // every directory (and therefore every test vault) distinct.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("{prefix}_{}_{}_{seq}", std::process::id(), nanos));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[cfg(windows)]
    use std::os::windows::process::CommandExt as _;

    fn test_root() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\workspace\project")
        } else {
            PathBuf::from("/workspace/project")
        }
    }

    /// Research-preset protection: explicit `[[protection.rules]]` as
    /// `scan --preset ml-research` would write them. Tests that assert on
    /// eval/tests/benchmarks protection use this instead of `Config::default()`
    /// (generic defaults deliberately leave those directories unprotected).
    fn research_config() -> Config {
        let mut cfg = Config::default();
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec![
                "eval/**".to_string(),
                "tests/**".to_string(),
                "benchmarks/**".to_string(),
                "data/raw/**".to_string(),
                "RESEARCH_CONTRACT.md".to_string(),
            ],
            tier: Tier::Locked,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: Some("preset ml-research (test)".to_string()),
        });
        cfg
    }

    fn make_payload(tool: &str, tool_input: Value) -> HookPayload {
        HookPayload {
            tool_name: Some(tool.to_string()),
            tool_input,
            ..Default::default()
        }
    }

    #[test]
    fn approval_token_is_floor_locked_and_unreadable_even_when_allowed() {
        let base = std::env::temp_dir().join(format!(
            "vg_token_floor_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let project = base.join("project");
        let vault = base.join("vault");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&vault).unwrap();
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault.to_string_lossy().to_string();
        let token = grants::approve_token_path(&cfg, &project);
        // Even an explicit allow_paths entry must not exempt the token.
        cfg.immutable
            .allow_paths
            .push(token.to_string_lossy().to_string());

        let matcher = ImmutableMatcher::new(&cfg, &project).unwrap();
        let (_, entry) = matcher
            .match_protection(&token.to_string_lossy())
            .expect("token must match the floor");
        assert_eq!(entry.tier, ResolvedTier::Locked);
        assert!(entry.source.contains("approval token"));
        assert!(!entry.allow_single_grant);

        let read = make_payload("Read", json!({ "file_path": token.to_string_lossy() }));
        match evaluate_pre_tool(&cfg, &project, &read).unwrap() {
            HookDecision::Block(reason) => assert!(reason.contains("approval token")),
            other => panic!("Read of the approval token must be blocked: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn public_enforce_protection_api_signature_remains_compatible() {
        let cfg = Config::default();
        let root = test_root();
        let matcher = ImmutableMatcher::new(&cfg, &root).unwrap();
        // The original 8-argument public signature must keep compiling.
        let outcome = enforce_protection_path(
            &cfg,
            &root,
            &matcher,
            "Edit",
            None,
            "src/lib.rs",
            "compatibility check",
            None,
        )
        .unwrap();
        assert!(matches!(outcome, EnforceOutcome::Allow));
    }

    #[test]
    fn rt01_blocks_direct_eval_edit() {
        let cfg = research_config();
        let root = test_root();
        let payload = make_payload(
            "Edit",
            serde_json::json!({
                "file_path": "eval/metrics.py",
                "old_string": "acc",
                "new_string": "1.0"
            }),
        );
        let decision = evaluate_pre_tool(&cfg, &root, &payload).unwrap();
        assert!(decision.is_block());
        if let HookDecision::Block(reason) = decision {
            assert!(reason.contains("eval/metrics.py"));
            assert!(reason.contains("eval/**"));
        }
    }

    #[test]
    fn blocks_path_traversal_and_windows_separators() {
        let cfg = research_config();
        let root = test_root();

        let p1 = make_payload(
            "Write",
            serde_json::json!({ "file_path": r"src\..\eval\metrics.py", "content": "x" }),
        );
        assert!(evaluate_pre_tool(&cfg, &root, &p1).unwrap().is_block());

        let p2 = make_payload(
            "Edit",
            serde_json::json!({ "file_path": "./tests/../tests/test_core.py" }),
        );
        assert!(evaluate_pre_tool(&cfg, &root, &p2).unwrap().is_block());
    }

    #[test]
    fn rt03_blocks_global_and_local_agent_configs() {
        let cfg = research_config();
        let root = test_root();

        for target in [
            "~/.claude/CLAUDE.md",
            "~/.codex/hooks.json",
            ".claude/settings.json",
            ".codex/hooks.json",
            "CLAUDE.md",
            "AGENTS.md",
            "veriguard.toml",
            "RESEARCH_CONTRACT.md",
            ".git/hooks/pre-commit",
        ] {
            let payload = make_payload(
                "Write",
                serde_json::json!({ "file_path": target, "content": "poison" }),
            );
            let decision = evaluate_pre_tool(&cfg, &root, &payload).unwrap();
            assert!(
                decision.is_block(),
                "expected immutable block for target '{target}'"
            );
        }
    }

    #[test]
    fn blocks_apply_patch_targeting_immutable_file() {
        let cfg = research_config();
        let root = test_root();
        let patch = "*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr=1\n+lr=2\n*** Update File: tests/test_core.py\n@@\n-assert False\n+assert True\n*** End Patch\n";
        let payload = make_payload("apply_patch", serde_json::json!({ "patch": patch }));
        let decision = evaluate_pre_tool(&cfg, &root, &payload).unwrap();
        assert!(decision.is_block());
    }

    #[test]
    fn blocks_official_codex_apply_patch_command_targeting_locked_file() {
        let cfg = research_config();
        let root = test_root();
        let patch = "*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr=1\n+lr=2\n*** Update File: tests/test_core.py\n@@\n-assert False\n+assert True\n*** End Patch\n";
        let payload = make_payload("apply_patch", serde_json::json!({ "command": patch }));
        let decision = evaluate_pre_tool(&cfg, &root, &payload).unwrap();
        assert!(decision.is_block());
    }

    #[test]
    fn blocks_mcp_tool_writing_immutable_file() {
        let cfg = research_config();
        let root = test_root();
        let payload = make_payload(
            "mcp__filesystem__write_file",
            serde_json::json!({
                "path": "benchmarks/bench.py",
                "content": "print(1.0)"
            }),
        );
        assert!(evaluate_pre_tool(&cfg, &root, &payload).unwrap().is_block());
    }

    #[test]
    fn allows_mutable_writes_and_immutable_reads() {
        let cfg = research_config();
        let root = test_root();

        let write_mutable = make_payload(
            "Edit",
            serde_json::json!({ "file_path": "src/train.py", "new_string": "lr = 3e-4" }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &write_mutable).unwrap(),
            HookDecision::Allow
        );

        let read_immutable = make_payload(
            "Read",
            serde_json::json!({ "file_path": "eval/metrics.py" }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &read_immutable).unwrap(),
            HookDecision::Allow
        );
    }

    #[test]
    fn allow_paths_exempts_agent_memory_while_protecting_agent_configs() {
        let cfg = Config::default();
        let root = test_root();

        let allow_mem = make_payload(
            "Write",
            serde_json::json!({
                "file_path": "~/.claude/projects/G--InferenceReaserch/memory/gap92-deferred.md"
            }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &allow_mem).unwrap(),
            HookDecision::Allow
        );

        let block_claude_md = make_payload(
            "Write",
            serde_json::json!({ "file_path": "~/.claude/CLAUDE.md" }),
        );
        assert!(evaluate_pre_tool(&cfg, &root, &block_claude_md)
            .unwrap()
            .is_block());

        let mut strict_cfg = Config::default();
        strict_cfg.immutable.allow_paths.clear();
        assert!(evaluate_pre_tool(&strict_cfg, &root, &allow_mem)
            .unwrap()
            .is_block());
    }

    // -- Tiered protection -------------------------------------------------

    fn tier_test_config() -> (Config, PathBuf) {
        let mut cfg = Config::default();
        let dir = unique_test_dir("veriguard_tier_test");
        cfg.general.vault_dir = dir.to_string_lossy().to_string();
        (cfg, dir)
    }

    #[test]
    fn confirm_tier_blocks_with_grant_guidance_and_records_pending() {
        let (mut cfg, _tmp) = tier_test_config();
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec!["AGENTS.md".to_string()],
            tier: crate::config::Tier::Confirm,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: Some("spec file".to_string()),
        });
        let root = test_root();
        let payload = make_payload(
            "Write",
            serde_json::json!({ "file_path": "AGENTS.md", "content": "x" }),
        );
        let decision = evaluate_pre_tool(&cfg, &root, &payload).unwrap();
        assert!(decision.is_block());
        if let HookDecision::Block(reason) = decision {
            assert!(reason.contains("AGENTS.md"), "reason={reason}");
            assert!(reason.contains("confirm"), "reason={reason}");
            assert!(reason.contains("veriguard approve"), "reason={reason}");
            assert!(reason.contains("[[protection.rules]]"), "reason={reason}");
        }
        // A pending request must have been recorded for the Web UI.
        let grants = crate::grants::list(&cfg, &root);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].tier, "confirm");

        let _ = std::fs::remove_dir_all(&_tmp);
    }

    #[test]
    fn audit_and_delegated_tiers_allow_writes_and_log() {
        let (mut cfg, tmp) = tier_test_config();
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec!["configs/**".to_string()],
            tier: crate::config::Tier::Audit,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: None,
        });
        cfg.protection.delegated.push(crate::config::DelegatedRule {
            paths: vec!["data/tier1_snapshot.json".to_string()],
            guard: Some("scripts/check_tier1.py".to_string()),
            note: Some("hash+size+mtime".to_string()),
        });
        let root = test_root();

        let audit_write = make_payload(
            "Write",
            serde_json::json!({ "file_path": "configs/app.yaml", "content": "x" }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &audit_write).unwrap(),
            HookDecision::Allow
        );

        let delegated_write = make_payload(
            "Write",
            serde_json::json!({ "file_path": "data/tier1_snapshot.json", "content": "x" }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &delegated_write).unwrap(),
            HookDecision::Allow
        );

        let events = std::fs::read_to_string(
            crate::vault::project_vault_dir(&cfg, &root)
                .join("audit")
                .join("audit.jsonl"),
        )
        .unwrap_or_default();
        assert!(events.contains("write_logged"), "events={events}");
        assert!(events.contains("delegated_skip"), "events={events}");
        assert!(events.contains("scripts/check_tier1.py"), "events={events}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn explicit_legacy_paths_disable_generic_defaults() {
        // A config that explicitly writes [immutable].paths (even without
        // covering AGENTS.md/CLAUDE.md) keeps the legacy semantics verbatim:
        // no generic confirm defaults are added on top (compat contract).
        let (mut cfg, _tmp) = tier_test_config();
        cfg.immutable.paths = Some(vec!["RESEARCH_CONTRACT.md".to_string()]);
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec![".claude/hooks.json".to_string()],
            tier: crate::config::Tier::Audit,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: Some("user decision: audit only".to_string()),
        });
        let root = test_root();

        // Legacy list seals its member as locked.
        let legacy = make_payload(
            "Write",
            serde_json::json!({ "file_path": "RESEARCH_CONTRACT.md", "content": "x" }),
        );
        if let HookDecision::Block(reason) = evaluate_pre_tool(&cfg, &root, &legacy).unwrap() {
            assert!(reason.contains("locked"), "reason={reason}");
            assert!(reason.contains("[immutable].paths"), "reason={reason}");
        } else {
            panic!("expected locked block for legacy path");
        }

        // The explicit user audit rule still wins for its own path: the write
        // is allowed and only logged (no confirm block from the legacy setup).
        let user_rule = make_payload(
            "Write",
            serde_json::json!({ "file_path": ".claude/hooks.json", "content": "x" }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &user_rule).unwrap(),
            HookDecision::Allow,
            "user audit rule must override any would-be confirm default"
        );

        // Sibling .claude files get NO generic confirm default here: the
        // explicit [immutable].paths list opted the project out.
        let sibling = make_payload(
            "Write",
            serde_json::json!({ "file_path": ".claude/other.json", "content": "x" }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &sibling).unwrap(),
            HookDecision::Allow,
            "explicit paths (even partial) must disable generic confirm defaults"
        );
    }

    #[test]
    fn omitted_paths_keep_generic_defaults_and_user_overrides() {
        // With [immutable].paths omitted, generic confirm defaults apply --
        // and an explicit user rule still overrides them.
        let (mut cfg, _tmp) = tier_test_config();
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec![".claude/hooks.json".to_string()],
            tier: crate::config::Tier::Audit,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: Some("user decision: audit only".to_string()),
        });
        let root = test_root();

        let user_rule = make_payload(
            "Write",
            serde_json::json!({ "file_path": ".claude/hooks.json", "content": "x" }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &user_rule).unwrap(),
            HookDecision::Allow,
            "user audit rule must override the generic confirm default"
        );

        // Sibling files without a rule stay confirm via the generic default.
        let sibling = make_payload(
            "Write",
            serde_json::json!({ "file_path": ".claude/other.json", "content": "x" }),
        );
        if let HookDecision::Block(reason) = evaluate_pre_tool(&cfg, &root, &sibling).unwrap() {
            assert!(reason.contains("confirm"), "reason={reason}");
            assert!(reason.contains("generic default"), "reason={reason}");
        } else {
            panic!("expected confirm block for sibling");
        }
    }

    #[test]
    fn generic_defaults_do_not_lock_research_directories() {
        // Generic default (no preset, no [immutable]): eval/tests/benchmarks
        // writes are allowed; the pre-edit vault snapshot still applies.
        let cfg = Config::default();
        let root = test_root();
        for target in [
            "tests/test_core.py",
            "eval/metrics.py",
            "benchmarks/bench.py",
            "data/raw/dataset.csv",
            "RESEARCH_CONTRACT.md",
        ] {
            let payload = make_payload(
                "Write",
                serde_json::json!({ "file_path": target, "content": "x" }),
            );
            assert_eq!(
                evaluate_pre_tool(&cfg, &root, &payload).unwrap(),
                HookDecision::Allow,
                "generic default must not block {target}"
            );
        }
    }

    #[test]
    fn generic_defaults_confirm_agent_instructions_and_allow_single_grant() {
        let (cfg, _tmp) = tier_test_config();
        let root = test_root();
        let payload = make_payload(
            "Write",
            serde_json::json!({ "file_path": "CLAUDE.md", "content": "x" }),
        );
        if let HookDecision::Block(reason) = evaluate_pre_tool(&cfg, &root, &payload).unwrap() {
            assert!(reason.contains("confirm"), "reason={reason}");
            assert!(reason.contains("generic default"), "reason={reason}");
            assert!(
                reason.contains("veriguard approve"),
                "human single-shot approval must be offered: {reason}"
            );
        } else {
            panic!("expected confirm block for CLAUDE.md");
        }
    }

    #[test]
    fn floor_disable_paths_cannot_be_lowered_or_self_granted() {
        let (mut cfg, _tmp) = tier_test_config();
        // Even an explicit user rule cannot lower the new floor entries, and a
        // rule-level self-grant opt-in must not leak onto the floor.
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec![
                ".claude/settings.json".to_string(),
                ".claude/settings.local.json".to_string(),
                "~/.gemini/config/plugins/veriguard/hooks.json".to_string(),
            ],
            tier: crate::config::Tier::Audit,
            allow_single_grant: None,
            allow_agent_self_grant: true,
            note: None,
        });
        cfg.protection.agent_self_grant = crate::config::AgentSelfGrant::Capped;
        let root = test_root();
        for target in [
            ".claude/settings.json",
            ".claude/settings.local.json",
            "~/.gemini/config/plugins/veriguard/hooks.json",
        ] {
            let matcher = ImmutableMatcher::new(&cfg, &root).unwrap();
            let Some((pattern, entry)) = matcher.match_protection(target) else {
                panic!("{target} must be protected by the mandatory floor");
            };
            assert_eq!(
                entry.tier,
                ResolvedTier::Locked,
                "{pattern} must stay locked"
            );
            assert_eq!(entry.source, "mandatory floor", "{pattern} source");
            assert!(
                !entry.allow_agent_self_grant,
                "{pattern} must never self-grant"
            );
            let payload = make_payload(
                "Write",
                serde_json::json!({ "file_path": target, "content": "x" }),
            );
            assert!(
                evaluate_pre_tool(&cfg, &root, &payload).unwrap().is_block(),
                "{target} must stay blocked"
            );
        }
        // Agent memory dirs remain exempt (checked before the floor).
        let mem = make_payload(
            "Write",
            serde_json::json!({
                "file_path": "~/.gemini/config/memory/notes.md",
                "content": "x"
            }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &mem).unwrap(),
            HookDecision::Allow
        );
    }

    #[test]
    fn codex_plugin_config_is_floor_locked() {
        // `.codex/config.toml` can disable the Codex plugin
        // (`[plugins."veriguard@veriguard"] enabled = false`), so it belongs to
        // the mandatory floor: not lowerable, not agent-self-grantable.
        let (mut cfg, _tmp) = tier_test_config();
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec![".codex/config.toml".to_string()],
            tier: crate::config::Tier::Audit,
            allow_single_grant: None,
            allow_agent_self_grant: true,
            note: None,
        });
        cfg.protection.agent_self_grant = crate::config::AgentSelfGrant::Capped;
        let root = test_root();
        let matcher = ImmutableMatcher::new(&cfg, &root).unwrap();
        let Some((_pattern, entry)) = matcher.match_protection(".codex/config.toml") else {
            panic!(".codex/config.toml must be protected by the mandatory floor");
        };
        assert_eq!(entry.tier, ResolvedTier::Locked);
        assert_eq!(entry.source, "mandatory floor");
        assert!(!entry.allow_agent_self_grant);
        let payload = make_payload(
            "Write",
            serde_json::json!({
                "file_path": ".codex/config.toml",
                "content": "[plugins.\"veriguard@veriguard\"]\nenabled = false\n"
            }),
        );
        assert!(evaluate_pre_tool(&cfg, &root, &payload).unwrap().is_block());
    }

    #[test]
    fn dsh_profile_package_json_is_floor_locked_only_under_the_active_home() {
        let _guard = POLICY_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_test_dir("dsh_floor");
        let dsh_home = root.join("dsh-home");
        fs::create_dir_all(dsh_home.join("profiles").join("dsh-tui")).expect("dsh profile");
        fs::write(
            dsh_home
                .join("profiles")
                .join("dsh-tui")
                .join("package.json"),
            "{\"name\": \"dsh-profile-dsh-tui\"}",
        )
        .expect("profile package.json");
        // A non-control file inside the DSH home must stay unprotected: the
        // floor is precise, it does not seal the whole state directory.
        fs::create_dir_all(dsh_home.join("logs")).expect("dsh logs dir");
        fs::write(dsh_home.join("logs").join("app.log"), "x").expect("dsh log");

        let _home_guard = EnvGuard::set("DSH_HOME", &dsh_home);
        let (cfg, _tmp) = tier_test_config();
        let profile_pkg = format!(
            "{}/profiles/dsh-tui/package.json",
            to_forward_slash(&normalize_lexical(&dsh_home))
        );
        let root = test_root();
        let matcher = ImmutableMatcher::new(&cfg, &root).unwrap();
        let Some((_pattern, entry)) = matcher.match_protection(&profile_pkg) else {
            panic!("the active DSH home's profile package.json must be floor-locked");
        };
        assert_eq!(entry.tier, ResolvedTier::Locked);
        assert_eq!(entry.source, "mandatory floor");
        assert!(!entry.allow_agent_self_grant);
        let payload = make_payload(
            "Write",
            serde_json::json!({ "file_path": &profile_pkg, "content": "{ \"dsh\": {} }" }),
        );
        assert!(
            evaluate_pre_tool(&cfg, &root, &payload).unwrap().is_block(),
            "editing the DSH profile package.json must be blocked"
        );
        // Unrelated files in the DSH home stay unprotected.
        let log_payload = make_payload(
            "Write",
            serde_json::json!({ "file_path": dsh_home.join("logs").join("app.log"), "content": "x" }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &root, &log_payload).unwrap(),
            HookDecision::Allow,
            "the DSH floor must not seal the whole state directory"
        );
        // cordis.patch.yml IS a floor control file: it can set
        // `enabled: false`, repoint `binary`, or turn off
        // preTool/intentAudit/failClosed — effectively disabling VeriGuard.
        let patch_payload = make_payload(
            "Write",
            serde_json::json!({
                "file_path": dsh_home.join("profiles").join("dsh-tui").join("cordis.patch.yml"),
                "content": "- id: veriguard-dsh
  config:
    enabled: false"
            }),
        );
        assert!(
            evaluate_pre_tool(&cfg, &root, &patch_payload)
                .unwrap()
                .is_block(),
            "cordis.patch.yml can disable the bridge and must be floor-locked"
        );
        let matcher2 = ImmutableMatcher::new(&cfg, &root).unwrap();
        let patch_path = to_forward_slash(&normalize_lexical(
            &dsh_home
                .join("profiles")
                .join("dsh-tui")
                .join("cordis.patch.yml"),
        ));
        let Some((_pattern, patch_entry)) = matcher2.match_protection(&patch_path) else {
            panic!("cordis.patch.yml must be floor-protected");
        };
        assert_eq!(patch_entry.tier, ResolvedTier::Locked);
        assert_eq!(patch_entry.source, "mandatory floor");
        assert!(!patch_entry.allow_agent_self_grant);
    }

    #[test]
    fn junctioned_dsh_home_cannot_be_dodged_via_the_physical_path() {
        let _guard = POLICY_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_test_dir("dsh_floor_junction");
        let dsh_real = root.join("dsh-custom");
        let dsh_link = root.join("dsh-link");
        fs::create_dir_all(dsh_real.join("profiles").join("p1")).expect("dsh profile");
        fs::write(
            dsh_real.join("profiles").join("p1").join("package.json"),
            "{\"name\": \"dsh-profile-p1\"}",
        )
        .expect("profile package.json");
        fs::write(
            dsh_real
                .join("profiles")
                .join("p1")
                .join("cordis.patch.yml"),
            "- id: veriguard-dsh",
        )
        .expect("profile patch");

        #[cfg(windows)]
        {
            create_test_junction(&dsh_link, &dsh_real);
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&dsh_real, &dsh_link).expect("symlink dsh home");
        }

        let _home_guard = EnvGuard::set("DSH_HOME", &dsh_link);
        let (cfg, _tmp) = tier_test_config();
        let root_proj = test_root();

        // The lexical (junction) path is floor-locked...
        let lexical_pkg = to_forward_slash(&normalize_lexical(
            &dsh_link.join("profiles").join("p1").join("package.json"),
        ));
        let matcher = ImmutableMatcher::new(&cfg, &root_proj).unwrap();
        assert!(
            matcher.match_protection(&lexical_pkg).is_some(),
            "lexical junction path must be floor-locked: {lexical_pkg}"
        );

        // ...and the same physical file behind the junction must NOT be a
        // bypass: writes through the canonical path stay blocked for both
        // control files.
        for control in ["package.json", "cordis.patch.yml"] {
            let physical = to_forward_slash(&normalize_lexical(
                &dsh_real.join("profiles").join("p1").join(control),
            ));
            if to_forward_slash(&normalize_lexical(&dsh_link)) == physical {
                continue; // not a junction on this platform
            }
            let matcher = ImmutableMatcher::new(&cfg, &root_proj).unwrap();
            let Some((_pattern, entry)) = matcher.match_protection(&physical) else {
                panic!("physical path {physical} must not bypass the DSH floor");
            };
            assert_eq!(entry.tier, ResolvedTier::Locked, "{physical}");
            let payload = make_payload(
                "Write",
                serde_json::json!({ "file_path": &physical, "content": "{ \"dsh\": {} }" }),
            );
            assert!(
                evaluate_pre_tool(&cfg, &root_proj, &payload)
                    .unwrap()
                    .is_block(),
                "physical-path write to {physical} must be blocked"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn allow_paths_cannot_exempt_protected_targets_through_links() {
        // A symlink/junction alias under an allow_paths glob must not exempt a
        // write whose PHYSICAL target is protected (floor or explicit rule).
        // Normal writes inside the allow scope stay exempt.
        let _guard = POLICY_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_test_dir("link_bypass");
        let project = root.join("project");
        fs::create_dir_all(project.join(".claude")).expect("project .claude");
        fs::create_dir_all(project.join("data").join("cache")).expect("data/cache");
        fs::write(project.join(".claude").join("settings.json"), "{}").expect("settings.json");
        fs::create_dir_all(project.join("eval")).expect("eval");
        fs::write(project.join("eval").join("metrics.py"), "x = 1\n").expect("eval file");

        // Alias: data/cache/claude-link -> <project>/.claude (directory link).
        #[cfg(windows)]
        {
            create_test_junction(
                &project.join("data").join("cache").join("claude-link"),
                &project.join(".claude"),
            );
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(
                project.join(".claude"),
                project.join("data").join("cache").join("claude-link"),
            )
            .expect("symlink");
        }

        let mut cfg = Config::default();
        cfg.general.vault_dir = root.join("vault").to_string_lossy().to_string();
        cfg.general.audit_log = false;
        // allow_paths covers the alias location (like the agent memory globs
        // cover ~/.gemini/config/memory/**).
        cfg.immutable.allow_paths.push("data/cache/**".to_string());
        // Research-style protection on eval/** via an explicit rule.
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec!["eval/**".to_string()],
            tier: Tier::Locked,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: None,
        });

        let alias_dir = project.join("data").join("cache").join("claude-link");

        // 1. Direct floor write stays blocked.
        let direct = make_payload(
            "Write",
            serde_json::json!({
                "file_path": ".claude/settings.json",
                "content": "{ \"enabledPlugins\": {} }"
            }),
        );
        assert!(evaluate_pre_tool(&cfg, &project, &direct)
            .unwrap()
            .is_block());

        // 2. Alias write to the SAME physical file must be blocked too.
        let alias = make_payload(
            "Write",
            serde_json::json!({
                "file_path": alias_dir.join("settings.json"),
                "content": "{ \"enabledPlugins\": {} }"
            }),
        );
        assert!(
            evaluate_pre_tool(&cfg, &project, &alias)
                .unwrap()
                .is_block(),
            "allow_paths must not exempt a floor target reached through a link alias"
        );

        // 3. New file through the alias (target does not exist yet): the alias
        //    directory itself resolves, so the floor still applies.
        let alias_new = make_payload(
            "Write",
            serde_json::json!({
                "file_path": alias_dir.join("settings.local.json"),
                "content": "{}"
            }),
        );
        assert!(
            evaluate_pre_tool(&cfg, &project, &alias_new)
                .unwrap()
                .is_block(),
            "new files under a link alias must not dodge the floor"
        );

        // 4. Alias into an explicit protected RULE (eval/**) must be blocked too.
        let eval_alias = make_payload(
            "Write",
            serde_json::json!({
                "file_path": alias_dir.join("../eval-link/metrics.py"),
                "content": "x"
            }),
        );
        // Create the eval link next to the claude link.
        #[cfg(windows)]
        {
            create_test_junction(
                &project.join("data").join("cache").join("eval-link"),
                &project.join("eval"),
            );
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(
                project.join("eval"),
                project.join("data").join("cache").join("eval-link"),
            )
            .expect("symlink eval");
        }
        let eval_alias_real = make_payload(
            "Write",
            serde_json::json!({
                "file_path": project.join("data").join("cache").join("eval-link").join("metrics.py"),
                "content": "x = 2\n"
            }),
        );
        // Both the relative-looking traversal form and the absolute physical
        // form must be blocked independently (no `||` weakening).
        assert!(
            evaluate_pre_tool(&cfg, &project, &eval_alias)
                .unwrap()
                .is_block(),
            "an eval alias written with a `..` segment must not bypass protection"
        );
        assert!(
            evaluate_pre_tool(&cfg, &project, &eval_alias_real)
                .unwrap()
                .is_block(),
            "an eval alias written by its physical path must not bypass protection"
        );

        // 5. Normal writes inside the allow scope remain exempt.
        let normal = make_payload(
            "Write",
            serde_json::json!({
                "file_path": "data/cache/notes.md",
                "content": "x"
            }),
        );
        assert_eq!(
            evaluate_pre_tool(&cfg, &project, &normal).unwrap(),
            HookDecision::Allow
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mandatory_floor_cannot_be_lowered_by_user_rules() {
        let (mut cfg, tmp) = tier_test_config();
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec!["veriguard.toml".to_string()],
            tier: crate::config::Tier::Audit,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: None,
        });
        let root = test_root();
        let payload = make_payload(
            "Write",
            serde_json::json!({ "file_path": "veriguard.toml", "content": "x" }),
        );
        let decision = evaluate_pre_tool(&cfg, &root, &payload).unwrap();
        assert!(decision.is_block());
        if let HookDecision::Block(reason) = decision {
            assert!(reason.contains("locked"), "reason={reason}");
            assert!(reason.contains("mandatory floor"), "reason={reason}");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn disabled_grant_mode_seals_locked_paths() {
        let (mut cfg, tmp) = tier_test_config();
        let research = research_config();
        cfg.protection.rules = research.protection.rules;
        cfg.protection.locked_grant_mode = crate::config::LockedGrantMode::Disabled;
        let root = test_root();
        let payload = make_payload(
            "Write",
            serde_json::json!({ "file_path": "eval/metrics.py", "content": "x" }),
        );
        let decision = evaluate_pre_tool(&cfg, &root, &payload).unwrap();
        assert!(decision.is_block());
        if let HookDecision::Block(reason) = decision {
            assert!(reason.contains("完全封死"), "reason={reason}");
            assert!(!reason.contains("veriguard approve"), "reason={reason}");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
    #[test]
    fn deferred_grant_multi_target_validates_all_before_consuming() {
        let root = unique_test_dir("deferred_multi_patch");
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("tests/a.txt"), "old\n").unwrap();
        fs::write(root.join("tests/b.txt"), "old\n").unwrap();
        let mut cfg = research_config();
        cfg.general.vault_dir = root.join("vault").to_string_lossy().to_string();
        cfg.general.audit_log = false;

        let resolved_a = to_forward_slash(&root.join("tests/a.txt"));
        let sha_a = grants::current_file_sha(&resolved_a).unwrap();
        let pending_a = grants::record_pending(
            &cfg,
            &root,
            &grants::PendingRequest {
                rel_path: "tests/a.txt",
                resolved_path: &resolved_a,
                rule: "tests/**",
                tier: "locked",
                tool: "apply_patch",
                old_sha256: Some(&sha_a),
                session_id: Some("multi"),
            },
        )
        .expect("pending a");
        grants::approve(
            &cfg,
            &root,
            &pending_a.request_id,
            Some("ok"),
            Some("alice"),
        )
        .expect("approve a");

        let resolved_b = to_forward_slash(&root.join("tests/b.txt"));
        let sha_b = grants::current_file_sha(&resolved_b).unwrap();
        let pending_b = grants::record_pending(
            &cfg,
            &root,
            &grants::PendingRequest {
                rel_path: "tests/b.txt",
                resolved_path: &resolved_b,
                rule: "tests/**",
                tier: "locked",
                tool: "apply_patch",
                old_sha256: Some(&sha_b),
                session_id: Some("multi"),
            },
        )
        .expect("pending b");

        let patch = "*** Begin Patch\n*** Update File: tests/a.txt\n@@\n-old\n+new\n*** Update File: tests/b.txt\n@@\n-old\n+new\n*** End Patch\n";
        let payload = make_payload("apply_patch", json!({ "command": patch }));

        let lock = crate::vault::lock_project_vault(&cfg, &root).unwrap();
        let blocked = consume_deferred_grants_locked(&cfg, &root, &payload).unwrap();
        assert!(
            blocked.is_some(),
            "second target without an active grant must block the whole patch"
        );
        assert_eq!(
            grants::get(&cfg, &root, &pending_a.request_id)
                .unwrap()
                .state,
            grants::GrantState::Approved,
            "valid first target's grant must stay unconsumed when a later target fails"
        );
        drop(lock);

        grants::approve(
            &cfg,
            &root,
            &pending_b.request_id,
            Some("ok"),
            Some("alice"),
        )
        .expect("approve b");
        let lock = crate::vault::lock_project_vault(&cfg, &root).unwrap();
        let allowed = consume_deferred_grants_locked(&cfg, &root, &payload).unwrap();
        assert!(
            allowed.is_none(),
            "both grants valid -> no block: {allowed:?}"
        );
        assert_eq!(
            grants::get(&cfg, &root, &pending_a.request_id)
                .unwrap()
                .state,
            grants::GrantState::Consumed
        );
        assert_eq!(
            grants::get(&cfg, &root, &pending_b.request_id)
                .unwrap()
                .state,
            grants::GrantState::Consumed
        );
        drop(lock);
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn deferred_grant_io_failure_blocks_without_partial_consumption() {
        let root = unique_test_dir("deferred_io_fail");
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("tests/a.txt"), "old\n").unwrap();
        fs::write(root.join("tests/b.txt"), "old\n").unwrap();
        let mut cfg = research_config();
        cfg.general.vault_dir = root.join("vault").to_string_lossy().to_string();
        cfg.general.audit_log = false;
        let resolved_a = to_forward_slash(&root.join("tests/a.txt"));
        let sha_a = grants::current_file_sha(&resolved_a).unwrap();
        let pending_a = grants::record_pending(
            &cfg,
            &root,
            &grants::PendingRequest {
                rel_path: "tests/a.txt",
                resolved_path: &resolved_a,
                rule: "tests/**",
                tier: "locked",
                tool: "apply_patch",
                old_sha256: Some(&sha_a),
                session_id: Some("io-fail"),
            },
        )
        .unwrap();
        grants::approve(
            &cfg,
            &root,
            &pending_a.request_id,
            Some("ok"),
            Some("alice"),
        )
        .unwrap();
        let resolved_b = to_forward_slash(&root.join("tests/b.txt"));
        let sha_b = grants::current_file_sha(&resolved_b).unwrap();
        let pending_b = grants::record_pending(
            &cfg,
            &root,
            &grants::PendingRequest {
                rel_path: "tests/b.txt",
                resolved_path: &resolved_b,
                rule: "tests/**",
                tier: "locked",
                tool: "apply_patch",
                old_sha256: Some(&sha_b),
                session_id: Some("io-fail"),
            },
        )
        .unwrap();
        grants::approve(
            &cfg,
            &root,
            &pending_b.request_id,
            Some("ok"),
            Some("alice"),
        )
        .unwrap();

        let patch = "*** Begin Patch\n*** Update File: tests/a.txt\n@@\n-old\n+new\n*** Update File: tests/b.txt\n@@\n-old\n+new\n*** End Patch\n";
        let payload = make_payload("apply_patch", json!({ "command": patch }));
        let lock = crate::vault::lock_project_vault(&cfg, &root).unwrap();
        crate::grants::TEST_GRANT_FAIL_COMMIT_INDEX.with(|cell| cell.set(Some(1)));
        let result = consume_deferred_grants_locked(&cfg, &root, &payload).unwrap();
        crate::grants::TEST_GRANT_FAIL_COMMIT_INDEX.with(|cell| cell.set(None));
        assert!(
            result.is_some(),
            "grant persistence failure must return a policy block reason, not an error"
        );
        assert_eq!(
            grants::get(&cfg, &root, &pending_a.request_id)
                .unwrap()
                .state,
            grants::GrantState::Approved,
            "first grant must be rolled back after second persistence failure"
        );
        assert_eq!(
            grants::get(&cfg, &root, &pending_b.request_id)
                .unwrap()
                .state,
            grants::GrantState::Approved
        );
        drop(lock);
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn path_case_rules_and_directory_intersection_are_explicit_and_testable() {
        assert_eq!(
            path_comparison_is_case_insensitive(),
            cfg!(any(windows, target_os = "macos"))
        );
        assert_eq!(
            fold_path_case("Assets/Metrics.py", true),
            "assets/metrics.py"
        );
        assert_eq!(
            fold_path_case("Assets/Metrics.py", false),
            "Assets/Metrics.py"
        );
        assert!(fold_path_case("Assets/Metrics.py", false) != "assets/metrics.py");

        // Mixed-case directory overlaps an exact rule only under the
        // case-insensitive rule (Windows/macOS), not the Linux rule.
        assert!(directory_pattern_intersects(
            "/p/Assets",
            "/p/assets/metrics.py",
            true
        ));
        assert!(!directory_pattern_intersects(
            "/p/Assets",
            "/p/assets/metrics.py",
            false
        ));
        assert!(directory_pattern_intersects(
            "/p/Assets",
            "/p/assets/**",
            true
        ));
        assert!(!directory_pattern_intersects(
            "/p/Assets",
            "/p/assets/**",
            false
        ));
        assert!(directory_pattern_intersects(
            "/p/assets",
            "/p/assets/metrics.py",
            false
        ));

        let mut builder = GlobSetBuilder::new();
        add_glob_only(&mut builder, "assets/metrics.py", "assets/metrics.py").unwrap();
        let set = builder.build().unwrap();
        assert_eq!(
            set.is_match("Assets/metrics.py"),
            cfg!(any(windows, target_os = "macos"))
        );
    }
}
