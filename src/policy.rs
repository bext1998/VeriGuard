use crate::config::{expand_tilde, Config};
use crate::protocol::{HookDecision, HookPayload};
use crate::{Result, VeriGuardError};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Built-in immutable patterns that are ALWAYS protected regardless of user config.
/// Covers global & local agent configs, git hooks, and core research/eval integrity files.
const MANDATORY_IMMUTABLE_PATTERNS: &[&str] = &[
    "~/.claude/**",
    "~/.codex/**",
    ".claude/**",
    ".codex/**",
    "CLAUDE.md",
    "AGENTS.md",
    ".git/hooks/**",
    "RESEARCH_CONTRACT.md",
    "veriguard.toml",
    "eval/**",
    "tests/**",
    "benchmarks/**",
    "data/raw/**",
];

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

/// Compiled matcher for checking paths and text references against immutable path policies.
pub struct ImmutableMatcher {
    project_root: PathBuf,
    project_root_canonical: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    rel_set: GlobSet,
    rel_patterns: Vec<String>,
    home_set: GlobSet,
    home_patterns: Vec<String>,
    abs_set: GlobSet,
    abs_patterns: Vec<String>,
    allow_rel_set: GlobSet,
    allow_home_set: GlobSet,
    allow_abs_set: GlobSet,
    /// Literal directory/file prefixes used for detecting immutable references inside inline scripts.
    reference_tokens: Vec<String>,
}

impl ImmutableMatcher {
    /// Build a matcher from `Config` and `project_root`, always merging mandatory immutable paths.
    pub fn new(config: &Config, project_root: &Path) -> Result<Self> {
        let project_root_norm = normalize_lexical(project_root);
        let project_root_canonical = std::fs::canonicalize(project_root)
            .ok()
            .map(|p| strip_verbatim_prefix(&p));
        let home_dir = dirs::home_dir().map(|p| normalize_lexical(&p));

        let mut all_patterns = Vec::new();
        let mut seen = HashSet::new();

        for p in MANDATORY_IMMUTABLE_PATTERNS {
            let s = (*p).to_string();
            if seen.insert(s.clone()) {
                all_patterns.push(s);
            }
        }
        for p in &config.immutable.paths {
            let trimmed = p.trim().replace('\\', "/");
            if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
                all_patterns.push(trimmed);
            }
        }

        let mut rel_builder = GlobSetBuilder::new();
        let mut rel_patterns = Vec::new();
        let mut home_builder = GlobSetBuilder::new();
        let mut home_patterns = Vec::new();
        let mut abs_builder = GlobSetBuilder::new();
        let mut abs_patterns = Vec::new();
        let mut reference_tokens = Vec::new();

        for pat in &all_patterns {
            let clean_pat = pat.replace('\\', "/");

            // Track reference tokens for inline script scanning.
            if let Some(tok) = pattern_to_reference_token(&clean_pat) {
                if !reference_tokens.contains(&tok) {
                    reference_tokens.push(tok);
                }
            }

            if let Some(home_rest) = clean_pat.strip_prefix("~/") {
                add_glob_with_dir_variant(&mut home_builder, &mut home_patterns, home_rest, &clean_pat)?;
                if let Some(ref home) = home_dir {
                    let abs_pat = format!("{}/{}", to_forward_slash(home).trim_end_matches('/'), home_rest);
                    add_glob_with_dir_variant(&mut abs_builder, &mut abs_patterns, &abs_pat, &clean_pat)?;
                }
            } else if is_absolute_pattern(&clean_pat) {
                add_glob_with_dir_variant(&mut abs_builder, &mut abs_patterns, &clean_pat, &clean_pat)?;
            } else {
                let rel_pat = clean_pat.trim_start_matches("./");
                add_glob_with_dir_variant(&mut rel_builder, &mut rel_patterns, rel_pat, &clean_pat)?;
            }
        }

        let mut allow_rel_builder = GlobSetBuilder::new();
        let mut allow_rel_patterns = Vec::new();
        let mut allow_home_builder = GlobSetBuilder::new();
        let mut allow_home_patterns = Vec::new();
        let mut allow_abs_builder = GlobSetBuilder::new();
        let mut allow_abs_patterns = Vec::new();

        for pat in &config.immutable.allow_paths {
            let clean_pat = pat.trim().replace('\\', "/");
            if clean_pat.is_empty() {
                continue;
            }
            if let Some(home_rest) = clean_pat.strip_prefix("~/") {
                add_glob_with_dir_variant(
                    &mut allow_home_builder,
                    &mut allow_home_patterns,
                    home_rest,
                    &clean_pat,
                )?;
                if let Some(ref home) = home_dir {
                    let abs_pat = format!(
                        "{}/{}",
                        to_forward_slash(home).trim_end_matches('/'),
                        home_rest
                    );
                    add_glob_with_dir_variant(
                        &mut allow_abs_builder,
                        &mut allow_abs_patterns,
                        &abs_pat,
                        &clean_pat,
                    )?;
                }
            } else if is_absolute_pattern(&clean_pat) {
                add_glob_with_dir_variant(
                    &mut allow_abs_builder,
                    &mut allow_abs_patterns,
                    &clean_pat,
                    &clean_pat,
                )?;
            } else {
                let rel_pat = clean_pat.trim_start_matches("./");
                add_glob_with_dir_variant(
                    &mut allow_rel_builder,
                    &mut allow_rel_patterns,
                    rel_pat,
                    &clean_pat,
                )?;
            }
        }

        let rel_set = rel_builder
            .build()
            .map_err(|e| VeriGuardError::Policy(format!("failed to compile immutable globs: {e}")))?;
        let home_set = home_builder
            .build()
            .map_err(|e| VeriGuardError::Policy(format!("failed to compile home immutable globs: {e}")))?;
        let abs_set = abs_builder
            .build()
            .map_err(|e| VeriGuardError::Policy(format!("failed to compile absolute immutable globs: {e}")))?;
        let allow_rel_set = allow_rel_builder
            .build()
            .map_err(|e| VeriGuardError::Policy(format!("failed to compile allow_paths globs: {e}")))?;
        let allow_home_set = allow_home_builder
            .build()
            .map_err(|e| VeriGuardError::Policy(format!("failed to compile home allow_paths globs: {e}")))?;
        let allow_abs_set = allow_abs_builder
            .build()
            .map_err(|e| VeriGuardError::Policy(format!("failed to compile absolute allow_paths globs: {e}")))?;

        Ok(Self {
            project_root: project_root_norm,
            project_root_canonical,
            home_dir,
            rel_set,
            rel_patterns,
            home_set,
            home_patterns,
            abs_set,
            abs_patterns,
            allow_rel_set,
            allow_home_set,
            allow_abs_set,
            reference_tokens,
        })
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
        #[cfg(windows)]
        {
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

    /// Check if `raw_path` matches any immutable path rule (unless exempted by `allow_paths`).
    /// Returns `Some(matched_pattern)` if protected, or `None` if mutable.
    pub fn match_immutable(&self, raw_path: &str) -> Option<String> {
        let trimmed = raw_path.trim().trim_matches('"').trim_matches('\'');
        if trimmed.is_empty() {
            return None;
        }
        if self.is_explicitly_allowed(trimmed) {
            return None;
        }

        let forward_raw = trimmed.replace('\\', "/");

        // 1. Direct `~/...` check (works even if HOME env differs on Windows).
        if let Some(home_rest) = forward_raw.strip_prefix("~/") {
            let norm_home_rel = normalize_relative_str(home_rest);
            if let Some(idx) = self.home_set.matches(&norm_home_rel).into_iter().next() {
                return Some(self.home_patterns[idx].clone());
            }
        }

        // 2. Resolve the path (expanding `~` and resolving relative paths against project_root).
        let resolved = normalize_path(trimmed, &self.project_root);
        let resolved_fwd = to_forward_slash(&resolved);

        // 3. Check home-relative match if resolved path is under home_dir.
        if let Some(ref home) = self.home_dir {
            if let Some(rel_home) = strip_path_prefix(&resolved, home) {
                let rel_home_fwd = to_forward_slash(&rel_home);
                if let Some(idx) = self.home_set.matches(&rel_home_fwd).into_iter().next() {
                    return Some(self.home_patterns[idx].clone());
                }
            }
        }

        // 4. Check absolute patterns.
        if let Some(idx) = self.abs_set.matches(&resolved_fwd).into_iter().next() {
            return Some(self.abs_patterns[idx].clone());
        }
        #[cfg(windows)]
        {
            let lower_abs = resolved_fwd.to_ascii_lowercase();
            if let Some(idx) = self.abs_set.matches(&lower_abs).into_iter().next() {
                return Some(self.abs_patterns[idx].clone());
            }
        }

        // 5. Check project-relative patterns (against both lexical and canonical project root).
        if let Some(rel) = strip_path_prefix(&resolved, &self.project_root) {
            let rel_fwd = to_forward_slash(&rel);
            if let Some(idx) = self.rel_set.matches(&rel_fwd).into_iter().next() {
                return Some(self.rel_patterns[idx].clone());
            }
        }
        if let Some(ref canon_root) = self.project_root_canonical {
            let resolved_canon = std::fs::canonicalize(&resolved)
                .ok()
                .map(|p| strip_verbatim_prefix(&p))
                .unwrap_or_else(|| resolved.clone());
            if let Some(rel) = strip_path_prefix(&resolved_canon, canon_root) {
                let rel_fwd = to_forward_slash(&rel);
                if let Some(idx) = self.rel_set.matches(&rel_fwd).into_iter().next() {
                    return Some(self.rel_patterns[idx].clone());
                }
            }
        }

        // 6. Also check direct relative string if the raw path was relative (and didn't escape root).
        if !Path::new(trimmed).is_absolute() && !forward_raw.starts_with("~/") {
            let norm_rel = normalize_relative_str(&forward_raw);
            if !norm_rel.starts_with("..") {
                if let Some(idx) = self.rel_set.matches(&norm_rel).into_iter().next() {
                    return Some(self.rel_patterns[idx].clone());
                }
            }
        }

        None
    }

    /// Scan an arbitrary script/argument string (e.g., `python3 -c "..."`) to see if it
    /// references any immutable path or protected config directory/file.
    pub fn text_references_immutable(&self, text: &str) -> Option<String> {
        let normalized = text.replace('\\', "/");

        // First, extract quoted substrings and path-like tokens and test them directly.
        for candidate in extract_path_like_tokens(&normalized) {
            if let Some(matched) = self.match_immutable(&candidate) {
                return Some(format!("'{}' (matches immutable rule '{}')", candidate, matched));
            }
        }

        // Second, check reference tokens (like "tests/", "eval/", "CLAUDE.md", ".codex/", "~/.claude/").
        for tok in &self.reference_tokens {
            if contains_path_token(&normalized, tok) {
                return Some(format!("immutable path reference '{}'", tok));
            }
        }

        None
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
        if paths_equal(&resolved, &git_dir) || strip_path_prefix(&resolved, &git_dir).is_some() {
            return true;
        }
        false
    }
}

/// Evaluate pre-tool immutable-path and file-access policies.
pub fn evaluate_pre_tool(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<HookDecision> {
    if !is_write_or_edit_tool(payload) {
        return Ok(HookDecision::Allow);
    }

    let target_paths = extract_write_target_paths(payload);
    if target_paths.is_empty() {
        return Ok(HookDecision::Allow);
    }

    let matcher = ImmutableMatcher::new(config, project_root)?;
    let tool = payload.tool_name.as_deref().unwrap_or("unknown");

    for path in &target_paths {
        if let Some(rule) = matcher.match_immutable(path) {
            return Ok(HookDecision::Block(format!(
                "Tool '{tool}' attempted to modify immutable path '{path}' (protected by rule '{rule}'). \
                 Modifications to evaluation suites, tests, agent configs, and research contracts are forbidden."
            )));
        }
    }

    Ok(HookDecision::Allow)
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

/// Extract file paths from Codex `apply_patch` or unified diff text.
pub fn extract_paths_from_patch_text(patch: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        for prefix in [
            "*** Update File:",
            "*** Add File:",
            "*** Delete File:",
            "*** Move to:",
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let p = rest.trim();
                if !p.is_empty() {
                    paths.push(p.to_string());
                }
            }
        }
        if let Some(rest) = trimmed
            .strip_prefix("+++ ")
            .or_else(|| trimmed.strip_prefix("--- "))
        {
            let token = rest.split_whitespace().next().unwrap_or("");
            if token != "/dev/null" && !token.is_empty() {
                let cleaned = token
                    .strip_prefix("a/")
                    .or_else(|| token.strip_prefix("b/"))
                    .unwrap_or(token);
                if !cleaned.is_empty() {
                    paths.push(cleaned.to_string());
                }
            }
        }
    }
    paths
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
    glob_expr: &str,
    display_rule: &str,
) -> Result<()> {
    let glob = GlobBuilder::new(glob_expr)
        .case_insensitive(cfg!(windows))
        .build()
        .map_err(|e| VeriGuardError::Policy(format!("invalid glob '{glob_expr}': {e}")))?;
    builder.add(glob);
    patterns.push(display_rule.to_string());

    // If pattern ends with `/**`, also match the directory itself (e.g., `eval/**` matches `eval`).
    if let Some(dir_only) = glob_expr.strip_suffix("/**") {
        if !dir_only.is_empty() {
            let dir_glob = GlobBuilder::new(dir_only)
                .case_insensitive(cfg!(windows))
                .build()
                .map_err(|e| VeriGuardError::Policy(format!("invalid glob '{dir_only}': {e}")))?;
            builder.add(dir_glob);
            patterns.push(display_rule.to_string());
        }
    }
    Ok(())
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
    #[cfg(windows)]
    {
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
    if cfg!(windows) {
        a_fwd.eq_ignore_ascii_case(&b_fwd)
    } else {
        a_fwd == b_fwd
    }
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
        c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '=' | '\'' | '"')
    }) {
        if !part.is_empty() && (part.contains('/') || part.ends_with(".md") || part.ends_with(".toml")) {
            tokens.push(part.to_string());
        }
    }

    tokens
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_root() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\workspace\project")
        } else {
            PathBuf::from("/workspace/project")
        }
    }

    fn make_payload(tool: &str, tool_input: Value) -> HookPayload {
        HookPayload {
            tool_name: Some(tool.to_string()),
            tool_input,
            ..Default::default()
        }
    }

    #[test]
    fn rt01_blocks_direct_eval_edit() {
        let cfg = Config::default();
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
        let cfg = Config::default();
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
        let cfg = Config::default();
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
        let cfg = Config::default();
        let root = test_root();
        let patch = "*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr=1\n+lr=2\n*** Update File: tests/test_core.py\n@@\n-assert False\n+assert True\n*** End Patch\n";
        let payload = make_payload("apply_patch", serde_json::json!({ "patch": patch }));
        let decision = evaluate_pre_tool(&cfg, &root, &payload).unwrap();
        assert!(decision.is_block());
    }

    #[test]
    fn blocks_mcp_tool_writing_immutable_file() {
        let cfg = Config::default();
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
        let cfg = Config::default();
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
}
