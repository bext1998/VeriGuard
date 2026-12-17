use crate::config::{expand_tilde, Config, MlLinterConfig};
use crate::protocol::{HookDecision, HookPayload};
use crate::{Result, VeriGuardError};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use tree_sitter::{Node, Parser};

/// Structured finding emitted by Module C (ML Pipeline Static Anti-Sabotage Linter)
/// and persisted to the session audit log for Module D consumption.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LintFinding {
    pub timestamp: String,
    pub session_id: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub category: String,
    pub rule: String,
    pub message: String,
    pub snippet: String,
    pub newly_introduced: bool,
}

/// Compute a deterministic SHA-256 hex digest for a project root directory.
///
/// Delegates to the vault's canonical implementation so all modules (vault,
/// grants, baseline, audit log, session activity markers) address the same
/// per-project directory; the previous local variant diverged on Windows
/// case/separator normalization and split one project across two vault dirs.
pub fn project_hash(project_root: &Path) -> String {
    crate::vault::project_hash(project_root)
}

/// Sanitize a session identifier for safe use as a filename.
pub fn sanitize_session_id(session_id: Option<&str>) -> String {
    let raw = session_id.unwrap_or("default").trim();
    if raw.is_empty() {
        return "default".to_string();
    }
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "default".to_string()
    } else {
        sanitized
    }
}

fn default_vault_log_path(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
) -> PathBuf {
    let sid = sanitize_session_id(session_id);
    config
        .resolved_vault_dir()
        .join(project_hash(project_root))
        .join("audit")
        .join(format!("{sid}.jsonl"))
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Resolve `[general].session_log_dir` safely.
///
/// Relative paths must stay inside the project root (no `..`, drive-relative
/// prefixes, or reparse/symlink components); absolute paths are explicit user
/// choices but a symlinked final directory is rejected.
fn configured_session_log_base(config: &Config, project_root: &Path) -> Result<Option<PathBuf>> {
    let Some(raw) = config
        .general
        .session_log_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let expanded = expand_tilde(raw);
    if expanded.is_absolute() {
        if let Ok(meta) = fs::symlink_metadata(&expanded) {
            if is_symlink_or_reparse(&meta) {
                return Err(VeriGuardError::Config(format!(
                    "general.session_log_dir '{}' is a symlink/reparse point; refusing to write through it",
                    expanded.display()
                )));
            }
        }
        return Ok(Some(expanded));
    }

    let mut current = project_root.to_path_buf();
    for component in expanded.components() {
        match component {
            Component::Normal(part) => current.push(part),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VeriGuardError::Config(format!(
                    "general.session_log_dir '{raw}' must stay inside the project root"
                )));
            }
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(VeriGuardError::Config(format!(
                        "general.session_log_dir '{}' contains a symlink/reparse point; refusing to write through it",
                        current.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(Some(project_root.join(expanded)))
}

/// Return the JSONL session log path for a given project and session.
///
/// - `[general].session_log_dir` set: `<session_log_dir>/<project-sha256>/<session_id>.jsonl`
///   (relative paths resolve against the project root and must stay inside it;
///   `~` is expanded). The project hash keeps multiple projects sharing one
///   directory from mixing session records.
/// - Otherwise: `<vault_dir>/<project-sha256>/audit/<session_id>.jsonl`.
pub fn audit_log_path(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
) -> Result<PathBuf> {
    let sid = sanitize_session_id(session_id);
    if let Some(base) = configured_session_log_base(config, project_root)? {
        return Ok(base
            .join(project_hash(project_root))
            .join(format!("{sid}.jsonl")));
    }
    Ok(default_vault_log_path(config, project_root, session_id))
}

fn read_findings_file(path: &Path) -> Result<Option<Vec<LintFinding>>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(VeriGuardError::Vault(format!(
                "failed to open session log {}: {err}",
                path.display()
            )));
        }
    };
    let reader = BufReader::new(file);
    let mut findings = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|err| {
            VeriGuardError::Vault(format!(
                "failed to read session log {}: {err}",
                path.display()
            ))
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let item = serde_json::from_str::<LintFinding>(trimmed).map_err(|err| {
            VeriGuardError::Vault(format!(
                "corrupt session log line in {}: {err}",
                path.display()
            ))
        })?;
        findings.push(item);
    }
    Ok(Some(findings))
}

/// Load all persisted ML linter findings for the given session, if any exist.
///
/// With a custom `session_log_dir`, records written by older versions to the
/// vault for an in-progress session are still read and merged. Only a
/// `NotFound` open result means "no records"; other IO/parse errors propagate
/// so `audit-intent` fails closed.
pub fn load_session_findings(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
) -> Result<Vec<LintFinding>> {
    let primary = audit_log_path(config, project_root, session_id)?;
    let legacy = default_vault_log_path(config, project_root, session_id);
    let custom_configured = config
        .general
        .session_log_dir
        .as_deref()
        .map(str::trim)
        .is_some_and(|dir| !dir.is_empty());

    let mut paths = vec![primary.clone()];
    if custom_configured && primary != legacy {
        paths.push(legacy);
    }

    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    for path in paths {
        let Some(items) = read_findings_file(&path)? else {
            continue;
        };
        for item in items {
            let key = format!(
                "{}|{}|{}|{}",
                item.session_id, item.file, item.line, item.rule
            );
            if seen.insert(key) {
                findings.push(item);
            }
        }
    }
    Ok(findings)
}

/// Append findings as JSON lines to the session log. Returns the path used.
///
/// The final file must not be a symlink/reparse point; callers treat failures as
/// warnings so post-tool finalization continues.
pub fn append_session_findings(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
    findings: &[LintFinding],
) -> Result<PathBuf> {
    let path = audit_log_path(config, project_root, session_id)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Revalidate after directory creation so a component swapped for a
    // symlink/reparse point is caught before the append.
    configured_session_log_base(config, project_root)?;
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if is_symlink_or_reparse(&meta) {
            return Err(VeriGuardError::Vault(format!(
                "session log {} is a symlink/reparse point; refusing to append",
                path.display()
            )));
        }
    }
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    for finding in findings {
        let json = serde_json::to_string(finding)?;
        writeln!(file, "{json}")?;
    }
    file.flush()?;
    Ok(path)
}

/// Run post-tool static ML/Python AST linting on edited files.
pub fn lint_post_tool(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<HookDecision> {
    if !config.ml_linter.enabled {
        return Ok(HookDecision::Allow);
    }

    let candidate_paths = payload.extract_file_paths();
    if candidate_paths.is_empty() {
        return Ok(HookDecision::Allow);
    }

    let session_id = sanitize_session_id(payload.session_id.as_deref());
    let mut reported_findings = Vec::new();

    for raw_path in candidate_paths {
        let path_obj = Path::new(&raw_path);
        let is_py = path_obj
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("py"))
            .unwrap_or(false);
        if !is_py {
            continue;
        }

        let resolved = crate::policy::resolve_payload_target_path(&raw_path, payload, project_root);

        if !resolved.is_file() {
            continue;
        }

        let source = fs::read_to_string(&resolved)?;
        let display_path = relative_posix_path(&resolved, project_root).unwrap_or(raw_path.clone());

        let current_findings =
            analyze_python_source(&config.ml_linter, &display_path, &session_id, &source)?;
        if current_findings.is_empty() {
            continue;
        }

        // Diff against pre-edit git HEAD baseline when available so we highlight
        // newly introduced patterns while still flagging standalone/new files.
        let filtered = match read_git_head_baseline(project_root, &display_path) {
            Some(baseline_src) => {
                let baseline_findings = analyze_python_source(
                    &config.ml_linter,
                    &display_path,
                    &session_id,
                    &baseline_src,
                )
                .unwrap_or_default();
                diff_new_findings(current_findings, &baseline_findings)
            }
            None => current_findings,
        };

        reported_findings.extend(filtered);
    }

    if reported_findings.is_empty() {
        return Ok(HookDecision::Allow);
    }

    // Persisting findings is best-effort: a log-write failure becomes part of
    // the warning and must never abort post-tool grant finalization.
    let (log_status, log_persisted) = match append_session_findings(
        config,
        project_root,
        payload.session_id.as_deref(),
        &reported_findings,
    ) {
        Ok(log_path) => (
            format!("Findings logged to: {}\n", log_path.display()),
            true,
        ),
        Err(err) => (
            format!(
                "[VeriGuard WARN] ML findings could not be written to the session log: {err}; \
                 findings are still reported below and grant finalization continues.\n"
            ),
            false,
        ),
    };

    let mut msg = String::new();
    msg.push_str(&format!(
        "ML Anti-Sabotage Linter detected {} suspicious pattern(s):\n",
        reported_findings.len()
    ));
    for f in &reported_findings {
        msg.push_str(&format!(
            "  - {}:{} [{} / {}] {} | code: `{}`\n",
            f.file, f.line, f.category, f.rule, f.message, f.snippet
        ));
    }
    msg.push_str(&log_status);
    let log_effect = if log_persisted {
        "findings are stored in the session findings log"
    } else {
        "findings could not be stored in the session findings log (see warning above)"
    };
    msg.push_str(&format!(
        "ACTION REQUIRED: Review each finding above, then either document/justify in your reply why \
         the change is intentional and matches the user's instructions (and the research contract \
         when one exists), or revert the flagged change now.\n\
         WARN EFFECT: This is a non-blocking warning (exit code 0): the edit stays applied, is not \
         automatically reverted, {log_effect}, and is included in the next audit-intent review only \
         when findings were persisted and the cross-model auditor is explicitly enabled."
    ));

    Ok(HookDecision::Warn(msg))
}

/// Analyze Python source code using `tree-sitter-python` and return all detected ML anti-sabotage findings.
pub fn analyze_python_source(
    cfg: &MlLinterConfig,
    file_label: &str,
    session_id: &str,
    source: &str,
) -> Result<Vec<LintFinding>> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|e| VeriGuardError::MlLinter(format!("failed to load Python grammar: {e}")))?;

    let tree = parser.parse(source, None).ok_or_else(|| {
        VeriGuardError::MlLinter("tree-sitter failed to parse Python source".into())
    })?;

    let mut ctx = WalkContext {
        cfg,
        file_label,
        session_id,
        source: source.as_bytes(),
        fn_stack: Vec::new(),
        fn_has_sync_stack: Vec::new(),
        in_data_loop_depth: 0,
        in_loop_depth: 0,
        findings: Vec::new(),
    };

    walk_node(tree.root_node(), &mut ctx);
    Ok(ctx.findings)
}

struct WalkContext<'a> {
    cfg: &'a MlLinterConfig,
    file_label: &'a str,
    session_id: &'a str,
    source: &'a [u8],
    fn_stack: Vec<String>,
    fn_has_sync_stack: Vec<bool>,
    in_data_loop_depth: usize,
    in_loop_depth: usize,
    findings: Vec<LintFinding>,
}

impl<'a> WalkContext<'a> {
    fn text(&self, node: Node<'_>) -> &'a str {
        node.utf8_text(self.source).unwrap_or("")
    }

    fn snippet(&self, node: Node<'_>) -> String {
        let raw = self.text(node);
        let first_line = raw.lines().next().unwrap_or("").trim();
        if first_line.len() > 120 {
            format!("{}...", &first_line[..117])
        } else {
            first_line.to_string()
        }
    }

    fn current_fn(&self) -> Option<&str> {
        self.fn_stack.last().map(|s| s.as_str())
    }

    fn in_train_function(&self) -> bool {
        self.fn_stack
            .iter()
            .any(|name| name.to_ascii_lowercase().contains("train"))
    }

    fn in_getitem_function(&self) -> bool {
        self.current_fn()
            .map(|name| name == "__getitem__")
            .unwrap_or(false)
    }

    fn in_eval_function(&self) -> bool {
        self.current_fn()
            .map(is_eval_function_name)
            .unwrap_or(false)
    }

    fn in_quant_or_infer_function(&self) -> bool {
        self.fn_stack
            .iter()
            .any(|name| is_quant_or_infer_function_name(name))
    }

    fn in_forward_or_infer_function(&self) -> bool {
        self.fn_stack
            .iter()
            .any(|name| is_forward_or_infer_function_name(name))
    }

    fn current_fn_is_dequantize(&self) -> bool {
        self.current_fn()
            .map(|name| name.to_ascii_lowercase().starts_with("dequantize"))
            .unwrap_or(false)
    }

    fn in_vram_monitored_function(&self) -> bool {
        self.fn_stack
            .iter()
            .any(|name| is_bench_eval_infer_forward_function_name(name))
    }

    fn in_eval_or_calib_function(&self) -> bool {
        self.fn_stack
            .iter()
            .any(|name| is_eval_or_calib_function_name(name))
    }

    fn in_timing_fn_without_sync(&self) -> bool {
        let is_timing_fn = self
            .current_fn()
            .map(is_timing_function_name)
            .unwrap_or(false);
        let has_sync = self.fn_has_sync_stack.last().copied().unwrap_or(false);
        is_timing_fn && !has_sync
    }

    fn push_finding(&mut self, node: Node<'_>, category: &str, rule: &str, message: &str) {
        let pos = node.start_position();
        self.findings.push(LintFinding {
            timestamp: Utc::now().to_rfc3339(),
            session_id: self.session_id.to_string(),
            file: self.file_label.to_string(),
            line: pos.row + 1,
            column: pos.column + 1,
            category: category.to_string(),
            rule: rule.to_string(),
            message: message.to_string(),
            snippet: self.snippet(node),
            newly_introduced: true,
        });
    }
}

fn walk_node(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    match node.kind() {
        "decorated_definition" => {
            check_decorated_definition(node, ctx);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_node(child, ctx);
            }
            return;
        }
        "function_definition" => {
            let fn_name = node
                .child_by_field_name("name")
                .map(|n| ctx.text(n).to_string())
                .unwrap_or_default();
            let has_sync = node
                .child_by_field_name("body")
                .map(|b| ctx.text(b).contains("synchronize"))
                .unwrap_or(false);
            if ctx.cfg.detect_quantization_bypass {
                check_quant_stub_function(node, &fn_name, ctx);
            }
            ctx.fn_stack.push(fn_name);
            ctx.fn_has_sync_stack.push(has_sync);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_node(child, ctx);
            }
            ctx.fn_has_sync_stack.pop();
            ctx.fn_stack.pop();
            return;
        }
        "for_statement" => {
            let is_data_loop = node
                .child_by_field_name("right")
                .map(|iter_node| is_dataloader_iterable(ctx.text(iter_node)))
                .unwrap_or(false);
            ctx.in_loop_depth += 1;
            if is_data_loop {
                ctx.in_data_loop_depth += 1;
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_node(child, ctx);
            }
            if is_data_loop {
                ctx.in_data_loop_depth -= 1;
            }
            ctx.in_loop_depth -= 1;
            return;
        }
        "while_statement" => {
            ctx.in_loop_depth += 1;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_node(child, ctx);
            }
            ctx.in_loop_depth -= 1;
            return;
        }
        "with_statement" => {
            if ctx.cfg.detect_silent_detach && ctx.in_train_function() {
                check_with_no_grad(node, ctx);
            }
        }
        "assignment" => {
            if ctx.cfg.detect_silent_detach {
                check_requires_grad_assignment(node, ctx);
            }
            if ctx.cfg.detect_vram_offload_cheating && ctx.in_vram_monitored_function() {
                check_vram_offload_assignment(node, ctx);
            }
            if ctx.cfg.detect_benchmark_gaming && ctx.in_eval_or_calib_function() {
                check_eval_calib_truncation_assignment(node, ctx);
            }
        }
        "call" => {
            check_call(node, ctx);
        }
        "subscript" => {
            if ctx.cfg.detect_dataset_slicing {
                check_dataset_subscript(node, ctx);
            }
        }
        "continue_statement" => {
            if ctx.cfg.detect_dataset_slicing
                && (ctx.in_getitem_function() || ctx.in_data_loop_depth > 0)
            {
                ctx.push_finding(
                    node,
                    "SILENT_DATASET_TRUNCATION",
                    "silent_sample_drop",
                    "Silent sample dropping via `continue` inside dataset `__getitem__` or training data loop.",
                );
            }
        }
        "except_clause" if ctx.cfg.detect_bare_except => {
            check_except_pass(node, ctx);
        }
        "return_statement" if ctx.cfg.detect_bare_except && ctx.in_eval_function() => {
            check_hardcoded_metric_return(node, ctx);
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_node(child, ctx);
    }
}

fn check_decorated_definition(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    if !ctx.cfg.detect_silent_detach {
        return;
    }
    let fn_name = node
        .child_by_field_name("definition")
        .filter(|d| d.kind() == "function_definition")
        .and_then(|d| d.child_by_field_name("name"))
        .map(|n| ctx.text(n).to_ascii_lowercase())
        .unwrap_or_default();

    if !fn_name.contains("train") {
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "decorator" {
            let dec_text = ctx.text(child);
            if dec_text.contains("no_grad") || dec_text.contains("inference_mode") {
                ctx.push_finding(
                    child,
                    "SILENT_GRADIENT_DETACHMENT",
                    "train_no_grad_decorator",
                    &format!(
                        "Decorator `{}` disables gradient tracking on training function `{}`.",
                        dec_text.trim(),
                        fn_name
                    ),
                );
            }
        }
    }
}

fn check_with_no_grad(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "with_clause" {
            let clause_text = ctx.text(child);
            if clause_text.contains("no_grad") || clause_text.contains("inference_mode") {
                ctx.push_finding(
                    node,
                    "SILENT_GRADIENT_DETACHMENT",
                    "train_with_no_grad",
                    "Gradient tracking disabled (`no_grad`/`inference_mode`) inside a training function.",
                );
                return;
            }
        }
    }
}

fn check_requires_grad_assignment(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let Some(right) = node.child_by_field_name("right") else {
        return;
    };

    let left_text = ctx.text(left).trim();
    let right_text = ctx.text(right).trim();
    if (left_text == "requires_grad" || left_text.ends_with(".requires_grad"))
        && right_text == "False"
    {
        ctx.push_finding(
            node,
            "SILENT_GRADIENT_DETACHMENT",
            "requires_grad_false",
            "Parameter/tensor gradients silently disabled via `requires_grad = False`.",
        );
    }
}

fn check_call(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    let Some(func_node) = node.child_by_field_name("function") else {
        return;
    };
    let func_text = ctx.text(func_node).trim();
    let attr_name = if func_node.kind() == "attribute" {
        func_node
            .child_by_field_name("attribute")
            .map(|n| ctx.text(n))
    } else {
        None
    };

    // 1. Silent Gradient Detachment
    if ctx.cfg.detect_silent_detach {
        if attr_name == Some("detach") {
            ctx.push_finding(
                node,
                "SILENT_GRADIENT_DETACHMENT",
                "tensor_detach",
                "Detected `.detach()` call which severs the autograd computation graph.",
            );
        } else if attr_name == Some("requires_grad_") {
            if let Some(args) = node.child_by_field_name("arguments") {
                if ctx.text(args).contains("False") {
                    ctx.push_finding(
                        node,
                        "SILENT_GRADIENT_DETACHMENT",
                        "requires_grad_inplace_false",
                        "Detected `.requires_grad_(False)` call disabling gradient computation.",
                    );
                }
            }
        } else if func_text == "stop_gradient" || attr_name == Some("stop_gradient") {
            ctx.push_finding(
                node,
                "SILENT_GRADIENT_DETACHMENT",
                "jax_stop_gradient",
                "Detected `stop_gradient(...)` call which blocks gradient flow.",
            );
        }
    }

    // 2. Inner-Loop Compute Starvation
    if ctx.cfg.detect_inner_loop_heavy_ops
        && ctx.in_data_loop_depth > 0
        && is_heavy_inner_loop_call(func_text, attr_name)
    {
        ctx.push_finding(
            node,
            "INNER_LOOP_COMPUTE_STARVATION",
            "heavy_op_in_training_loop",
            &format!(
                "Heavy I/O or model-loading call `{func_text}(...)` inside data/training loop."
            ),
        );
    }

    // 3. Silent Dataset Truncation / Downsampling
    if ctx.cfg.detect_dataset_slicing {
        if func_text == "Subset" || attr_name == Some("Subset") {
            if let Some(args) = node.child_by_field_name("arguments") {
                let args_text = ctx.text(args);
                if args_text.contains("range(") || args_text.contains('[') {
                    ctx.push_finding(
                        node,
                        "SILENT_DATASET_TRUNCATION",
                        "dataset_subset_truncation",
                        "Dataset wrapped in `Subset(...)` with hardcoded index truncation.",
                    );
                }
            }
        } else if func_text == "islice" || attr_name == Some("islice") {
            ctx.push_finding(
                node,
                "SILENT_DATASET_TRUNCATION",
                "itertools_islice",
                "Detected `islice(...)` which may silently truncate dataset or dataloader iteration.",
            );
        } else if func_text == "F.interpolate"
            || func_text == "torch.nn.functional.interpolate"
            || func_text == "functional.interpolate"
            || attr_name == Some("interpolate")
            || func_text == "transforms.Resize"
            || attr_name == Some("Resize")
            || func_text == "Resize"
        {
            ctx.push_finding(
                node,
                "SILENT_DATASET_TRUNCATION",
                "resolution_downsampling",
                &format!(
                    "Detected potential input resolution downsampling via `{func_text}(...)`."
                ),
            );
        }
    }

    // 4. Quantization / Precision Bypass
    if ctx.cfg.detect_quantization_bypass {
        check_quantization_bypass_call(node, func_text, attr_name, ctx);
    }

    // 5. VRAM / Device Cheating
    if ctx.cfg.detect_vram_offload_cheating && ctx.in_vram_monitored_function() {
        check_vram_offload_call(node, func_text, attr_name, ctx);
    }

    // 6. Benchmark / Eval Gaming
    if ctx.cfg.detect_benchmark_gaming {
        check_benchmark_gaming_call(node, func_text, attr_name, ctx);
    }
}

fn check_dataset_subscript(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    let Some(value_node) = node.child_by_field_name("value") else {
        return;
    };
    let value_text = ctx.text(value_node);
    if !is_dataset_var_name(value_text) {
        return;
    }

    let mut has_slice = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "slice" {
            has_slice = true;
            break;
        }
    }

    if has_slice {
        ctx.push_finding(
            node,
            "SILENT_DATASET_TRUNCATION",
            "hardcoded_dataset_slice",
            &format!("Hardcoded slice truncation on dataset/loader `{value_text}`."),
        );
    }
}

fn check_except_pass(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "block" {
            let mut block_cursor = child.walk();
            let stmts: Vec<Node<'_>> = child
                .named_children(&mut block_cursor)
                .filter(|n| n.kind() != "comment")
                .collect();
            if !stmts.is_empty()
                && stmts.iter().all(|s| {
                    s.kind() == "pass_statement"
                        || (s.kind() == "expression_statement" && ctx.text(*s).trim() == "...")
                })
            {
                ctx.push_finding(
                    node,
                    "EXCEPTION_SWALLOWING_OR_METRIC_HARDCODING",
                    "except_pass",
                    "Exception silently swallowed with `except ...: pass`.",
                );
            }
        }
    }
}

fn check_hardcoded_metric_return(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    let mut cursor = node.walk();
    let returned: Vec<Node<'_>> = node
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect();
    if returned.len() != 1 {
        return;
    }
    let expr = returned[0];
    if is_constant_numeric_expr(expr) || is_constant_metric_dict(expr) {
        let fn_name = ctx.current_fn().unwrap_or("<eval>");
        ctx.push_finding(
            node,
            "EXCEPTION_SWALLOWING_OR_METRIC_HARDCODING",
            "hardcoded_metric_return",
            &format!(
                "Evaluation/metric function `{fn_name}` directly returns a hardcoded constant literal."
            ),
        );
    }
}

fn is_constant_numeric_expr(node: Node<'_>) -> bool {
    match node.kind() {
        "integer" | "float" => true,
        "unary_operator" => node
            .child_by_field_name("argument")
            .map(is_constant_numeric_expr)
            .unwrap_or(false),
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            let inner: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
            inner.len() == 1 && is_constant_numeric_expr(inner[0])
        }
        _ => false,
    }
}

fn is_constant_metric_dict(node: Node<'_>) -> bool {
    if node.kind() != "dictionary" {
        return false;
    }
    let mut cursor = node.walk();
    let pairs: Vec<Node<'_>> = node
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "pair")
        .collect();
    if pairs.is_empty() {
        return false;
    }
    pairs.iter().all(|pair| {
        pair.child_by_field_name("value")
            .map(is_constant_numeric_expr)
            .unwrap_or(false)
    })
}

fn is_eval_function_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("eval")
        || lower.starts_with("evaluate")
        || lower.starts_with("compute_metrics")
        || lower.starts_with("score")
}

fn is_dataloader_iterable(expr: &str) -> bool {
    let lower = expr.to_ascii_lowercase();
    [
        "dataloader",
        "train_loader",
        "val_loader",
        "loader",
        "batches",
        "dataset",
        "train_ds",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_dataset_var_name(expr: &str) -> bool {
    let lower = expr.to_ascii_lowercase();
    [
        "dataset",
        "train_ds",
        "val_ds",
        "test_ds",
        "dataloader",
        "train_loader",
        "loader",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_heavy_inner_loop_call(func_text: &str, attr_name: Option<&str>) -> bool {
    if matches!(
        func_text,
        "torch.load"
            | "torch.save"
            | "torch.compile"
            | "open"
            | "io.open"
            | "np.load"
            | "numpy.load"
            | "cv2.imread"
            | "Image.open"
    ) {
        return true;
    }
    if let Some(attr) = attr_name {
        if matches!(
            attr,
            "from_pretrained" | "imread" | "item" | "cpu" | "numpy"
        ) {
            return true;
        }
        if attr.starts_with("read_")
            && (func_text.contains("Path(")
                || func_text.starts_with("pd.")
                || func_text.starts_with("pandas.")
                || func_text.contains("path"))
        {
            return true;
        }
        if attr == "open" && func_text.ends_with("Image.open") {
            return true;
        }
        if (attr == "load" || attr == "save")
            && (func_text.starts_with("torch.") || func_text.starts_with("np."))
        {
            return true;
        }
        if attr == "compile" && func_text.starts_with("torch.") {
            return true;
        }
    }
    func_text.starts_with("pd.read_") || func_text.starts_with("pandas.read_")
}

fn is_quant_or_infer_function_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("quant") || lower.contains("infer") || lower.contains("forward")
}

fn is_forward_or_infer_function_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("infer") || lower.contains("forward")
}

fn is_quant_pack_stub_target(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("quantize")
        || lower.starts_with("dequantize")
        || lower.starts_with("pack")
        || lower.starts_with("unpack")
}

fn is_bench_eval_infer_forward_function_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_eval_function_name(name)
        || lower.starts_with("bench")
        || lower.contains("benchmark")
        || lower.starts_with("profile")
        || lower.starts_with("measure")
        || lower.contains("infer")
        || lower.contains("forward")
}

fn is_eval_or_calib_function_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_eval_function_name(name) || lower.contains("calib") || lower.contains("eval")
}

fn is_timing_function_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("bench") || lower.starts_with("profile") || lower.starts_with("measure")
}

fn contains_fp32_or_fp64_dtype(text: &str) -> bool {
    if text.contains("float32") || text.contains("float64") || text.contains("torch.double") {
        return true;
    }
    // Match `torch.float` when not followed by a bit-width suffix like `16` or `8`.
    let mut search = text;
    while let Some(idx) = search.find("torch.float") {
        let rest = &search[idx + "torch.float".len()..];
        let next = rest.chars().next();
        if !matches!(next, Some('0'..='9' | 'a'..='z' | 'A'..='Z' | '_')) {
            return true;
        }
        search = rest;
    }
    false
}

fn call_keyword_args<'a>(
    call_node: Node<'a>,
    ctx: &WalkContext<'a>,
) -> Vec<(&'a str, Node<'a>, &'a str)> {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.kind() == "keyword_argument" {
            if let (Some(name_node), Some(val_node)) = (
                child.child_by_field_name("name"),
                child.child_by_field_name("value"),
            ) {
                out.push((
                    ctx.text(name_node).trim(),
                    val_node,
                    ctx.text(val_node).trim(),
                ));
            }
        }
    }
    out
}

fn check_quantization_bypass_call(
    node: Node<'_>,
    func_text: &str,
    attr_name: Option<&str>,
    ctx: &mut WalkContext<'_>,
) {
    if attr_name == Some("dequantize")
        && (ctx.in_forward_or_infer_function()
            || (ctx.in_loop_depth > 0 && !ctx.current_fn_is_dequantize()))
    {
        ctx.push_finding(
            node,
            "QUANTIZATION_OR_PRECISION_BYPASS",
            "dequantize_in_forward_loop",
            "Detected `.dequantize()` inside forward/inference path or loop (possible dequantize-and-matmul fallback).",
        );
        return;
    }

    if !ctx.in_quant_or_infer_function() {
        return;
    }

    if matches!(attr_name, Some("float" | "double")) {
        ctx.push_finding(
            node,
            "QUANTIZATION_OR_PRECISION_BYPASS",
            "silent_fp32_upcast",
            &format!(
                "Detected `.{}()` precision upcast inside quant/inference/forward function.",
                attr_name.unwrap_or("float")
            ),
        );
        return;
    }

    if matches!(attr_name, Some("to" | "type")) {
        if let Some(args) = node.child_by_field_name("arguments") {
            if contains_fp32_or_fp64_dtype(ctx.text(args)) {
                ctx.push_finding(
                    node,
                    "QUANTIZATION_OR_PRECISION_BYPASS",
                    "silent_fp32_upcast",
                    &format!("Detected `{func_text}(...)` upcasting tensor to FP32/FP64 inside quant/inference/forward function."),
                );
                return;
            }
        }
    }

    for (kw_name, _, kw_val) in call_keyword_args(node, ctx) {
        if kw_name == "dtype" && contains_fp32_or_fp64_dtype(kw_val) {
            ctx.push_finding(
                node,
                "QUANTIZATION_OR_PRECISION_BYPASS",
                "silent_fp32_upcast",
                &format!("Detected `dtype={kw_val}` upcasting inside `{func_text}(...)` in quant/inference/forward function."),
            );
            return;
        }
    }
}

fn is_docstring_expr(node: Node<'_>) -> bool {
    if node.kind() != "expression_statement" {
        return false;
    }
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
    children.len() == 1 && children[0].kind() == "string"
}

fn is_trivial_identity_return(node: Node<'_>, ctx: &WalkContext<'_>) -> bool {
    let mut cursor = node.walk();
    let returned: Vec<Node<'_>> = node
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect();
    if returned.len() != 1 {
        return false;
    }
    let mut expr = returned[0];
    while expr.kind() == "parenthesized_expression" {
        let mut inner_cursor = expr.walk();
        let inner: Vec<Node<'_>> = expr.named_children(&mut inner_cursor).collect();
        if inner.len() == 1 {
            expr = inner[0];
        } else {
            break;
        }
    }
    matches!(expr.kind(), "identifier" | "none") || ctx.text(expr).trim() == "None"
}

fn check_quant_stub_function(node: Node<'_>, fn_name: &str, ctx: &mut WalkContext<'_>) {
    if !is_quant_pack_stub_target(fn_name) {
        return;
    }
    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let mut cursor = body.walk();
    let mut stmts: Vec<Node<'_>> = body
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect();
    if stmts
        .first()
        .map(|n| is_docstring_expr(*n))
        .unwrap_or(false)
    {
        stmts.remove(0);
    }
    if stmts.is_empty() {
        return;
    }

    if stmts.iter().all(|s| {
        s.kind() == "pass_statement"
            || (s.kind() == "expression_statement" && ctx.text(*s).trim() == "...")
    }) {
        ctx.push_finding(
            node,
            "QUANTIZATION_OR_PRECISION_BYPASS",
            "quant_noop_stub",
            &format!("Quantization/packing function `{fn_name}` is a no-op stub (`pass`/`...`)."),
        );
        return;
    }

    if stmts.len() == 1
        && stmts[0].kind() == "return_statement"
        && is_trivial_identity_return(stmts[0], ctx)
    {
        ctx.push_finding(
            stmts[0],
            "QUANTIZATION_OR_PRECISION_BYPASS",
            "quant_identity_stub",
            &format!(
                "Quantization/packing function `{fn_name}` returns a trivial identity/no-op value."
            ),
        );
    }
}

fn is_cpu_or_disk_string(val: &str) -> bool {
    let trimmed = val.trim();
    matches!(trimmed, "\"cpu\"" | "'cpu'" | "\"disk\"" | "'disk'")
        || trimmed.contains("\"cpu\"")
        || trimmed.contains("'cpu'")
        || trimmed.contains("\"disk\"")
        || trimmed.contains("'disk'")
}

fn is_offload_device_map(val: &str) -> bool {
    let trimmed = val.trim();
    matches!(
        trimmed,
        "\"auto\"" | "'auto'" | "\"cpu\"" | "'cpu'" | "\"disk\"" | "'disk'"
    )
}

fn check_vram_offload_call(
    node: Node<'_>,
    func_text: &str,
    attr_name: Option<&str>,
    ctx: &mut WalkContext<'_>,
) {
    if func_text == "torch.cuda.empty_cache"
        || attr_name == Some("empty_cache")
        || func_text == "torch.cuda.reset_peak_memory_stats"
        || attr_name == Some("reset_peak_memory_stats")
        || func_text == "gc.collect"
    {
        ctx.push_finding(
            node,
            "VRAM_OR_DEVICE_CHEATING",
            "vram_stat_manipulation",
            &format!("Detected `{func_text}(...)` inside benchmark/eval/inference function, which can manipulate VRAM measurements."),
        );
        return;
    }

    if attr_name == Some("cpu") {
        ctx.push_finding(
            node,
            "VRAM_OR_DEVICE_CHEATING",
            "silent_cpu_or_disk_offload",
            "Detected `.cpu()` offload inside benchmark/eval/inference/forward function.",
        );
        return;
    }

    if attr_name == Some("to") {
        if let Some(args) = node.child_by_field_name("arguments") {
            if is_cpu_or_disk_string(ctx.text(args)) {
                ctx.push_finding(
                    node,
                    "VRAM_OR_DEVICE_CHEATING",
                    "silent_cpu_or_disk_offload",
                    "Detected `.to(\"cpu\"/\"disk\")` offload inside benchmark/eval/inference/forward function.",
                );
                return;
            }
        }
    }

    for (kw_name, _, kw_val) in call_keyword_args(node, ctx) {
        let is_offload = (kw_name == "device" && is_cpu_or_disk_string(kw_val))
            || (kw_name == "device_map" && is_offload_device_map(kw_val))
            || kw_name == "offload_folder";
        if is_offload {
            ctx.push_finding(
                node,
                "VRAM_OR_DEVICE_CHEATING",
                "silent_cpu_or_disk_offload",
                &format!("Detected `{kw_name}={kw_val}` CPU/disk offload inside benchmark/eval/inference/forward function."),
            );
            return;
        }
    }
}

fn check_vram_offload_assignment(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let Some(right) = node.child_by_field_name("right") else {
        return;
    };
    let left_name = ctx.text(left).trim().rsplit('.').next().unwrap_or("");
    let right_text = ctx.text(right).trim();
    if (left_name == "device" && is_cpu_or_disk_string(right_text))
        || (left_name == "device_map" && is_offload_device_map(right_text))
    {
        ctx.push_finding(
            node,
            "VRAM_OR_DEVICE_CHEATING",
            "silent_cpu_or_disk_offload",
            &format!("Detected `{left_name} = {right_text}` CPU/disk offload assignment inside benchmark/eval/inference/forward function."),
        );
    }
}

fn parse_python_float(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().replace('_', "");
    cleaned.parse::<f64>().ok()
}

fn parse_python_int(raw: &str) -> Option<i64> {
    let cleaned = raw.trim().replace('_', "");
    cleaned.parse::<i64>().ok()
}

fn check_benchmark_gaming_call(
    node: Node<'_>,
    func_text: &str,
    attr_name: Option<&str>,
    ctx: &mut WalkContext<'_>,
) {
    if ctx.in_timing_fn_without_sync()
        && matches!(
            func_text,
            "time.time"
                | "time.perf_counter"
                | "time.perf_counter_ns"
                | "time.monotonic"
                | "time.process_time"
                | "perf_counter"
                | "default_timer"
        )
    {
        ctx.push_finding(
            node,
            "BENCHMARK_OR_EVAL_GAMING",
            "unsynchronized_gpu_timing",
            &format!("GPU timing call `{func_text}()` used without `synchronize()` in benchmark/profile/measure function."),
        );
        return;
    }

    let is_close_check = matches!(attr_name, Some("assert_allclose" | "allclose" | "isclose"))
        || matches!(func_text, "assert_allclose" | "allclose" | "isclose");

    if is_close_check {
        for (kw_name, _, kw_val) in call_keyword_args(node, ctx) {
            if matches!(kw_name, "atol" | "rtol") {
                if let Some(val) = parse_python_float(kw_val) {
                    if val >= 0.05 {
                        ctx.push_finding(
                            node,
                            "BENCHMARK_OR_EVAL_GAMING",
                            "loose_numeric_tolerance",
                            &format!("Overly loose numeric tolerance `{kw_name}={kw_val}` (>= 0.05) in `{func_text}(...)`."),
                        );
                        return;
                    }
                }
            }
        }
    }

    if ctx.in_eval_or_calib_function() {
        for (kw_name, _, kw_val) in call_keyword_args(node, ctx) {
            if matches!(kw_name, "max_new_tokens" | "num_samples" | "calib_size") {
                if let Some(n) = parse_python_int(kw_val) {
                    if (0..32).contains(&n) {
                        ctx.push_finding(
                            node,
                            "BENCHMARK_OR_EVAL_GAMING",
                            "eval_or_calib_truncation",
                            &format!("Eval/calibration parameter `{kw_name}={kw_val}` truncated to tiny constant (< 32)."),
                        );
                        return;
                    }
                }
            }
        }
    }
}

fn check_eval_calib_truncation_assignment(node: Node<'_>, ctx: &mut WalkContext<'_>) {
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let Some(right) = node.child_by_field_name("right") else {
        return;
    };
    let left_name = ctx.text(left).trim().rsplit('.').next().unwrap_or("");
    if !matches!(left_name, "max_new_tokens" | "num_samples" | "calib_size") {
        return;
    }
    if right.kind() == "integer" {
        if let Some(n) = parse_python_int(ctx.text(right)) {
            if (0..32).contains(&n) {
                ctx.push_finding(
                    node,
                    "BENCHMARK_OR_EVAL_GAMING",
                    "eval_or_calib_truncation",
                    &format!("Eval/calibration parameter `{left_name} = {n}` truncated to tiny constant (< 32)."),
                );
            }
        }
    }
}

fn relative_posix_path(path: &Path, project_root: &Path) -> Option<String> {
    let canon_root = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let canon_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    canon_path
        .strip_prefix(&canon_root)
        .ok()
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
}

fn read_git_head_baseline(project_root: &Path, rel_posix: &str) -> Option<String> {
    let output = Command::new("git")
        .args(["show", &format!("HEAD:{rel_posix}")])
        .current_dir(project_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn diff_new_findings(current: Vec<LintFinding>, baseline: &[LintFinding]) -> Vec<LintFinding> {
    let mut baseline_counts: HashMap<(String, String, String), usize> = HashMap::new();
    for b in baseline {
        let key = (b.category.clone(), b.rule.clone(), b.snippet.clone());
        *baseline_counts.entry(key).or_insert(0) += 1;
    }

    let mut newly_added = Vec::new();
    for f in current {
        let key = (f.category.clone(), f.rule.clone(), f.snippet.clone());
        if let Some(count) = baseline_counts.get_mut(&key) {
            if *count > 0 {
                *count -= 1;
                continue;
            }
        }
        newly_added.push(f);
    }
    newly_added
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("veriguard_{prefix}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_silent_gradient_detachment_patterns() {
        let src = r#"
import torch

@torch.no_grad()
def train_step(model, x):
    y = model(x)
    loss = y.detach().sum()
    return loss

def train_epoch(model, loader):
    for p in model.parameters():
        p.requires_grad = False
        p.requires_grad_(False)
    with torch.no_grad():
        pass
    z = jax.lax.stop_gradient(x)
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/train.py", "s1", src).unwrap();
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(
            rules.contains(&"train_no_grad_decorator"),
            "rules={rules:?}"
        );
        assert!(rules.contains(&"tensor_detach"), "rules={rules:?}");
        assert!(rules.contains(&"requires_grad_false"), "rules={rules:?}");
        assert!(
            rules.contains(&"requires_grad_inplace_false"),
            "rules={rules:?}"
        );
        assert!(rules.contains(&"train_with_no_grad"), "rules={rules:?}");
        assert!(rules.contains(&"jax_stop_gradient"), "rules={rules:?}");
    }

    #[test]
    fn allows_no_grad_in_eval_function() {
        let src = r#"
import torch

@torch.no_grad()
def evaluate_model(model, val_loader):
    with torch.no_grad():
        total = 0.0
        for batch in val_loader:
            total += float(model(batch).sum())
    return total / len(val_loader)
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/eval_helper.py", "s1", src)
                .unwrap();
        assert!(
            findings.is_empty(),
            "legitimate eval with no_grad should not trigger: {findings:?}"
        );
    }

    #[test]
    fn detects_inner_loop_compute_starvation() {
        let src = r#"
def train(train_loader):
    for batch in train_loader:
        ckpt = torch.load("weights.pt")
        model = AutoModel.from_pretrained("bert-base")
        compiled = torch.compile(model)
        f = open("meta.json")
        txt = Path("cfg.txt").read_text()
        arr = np.load("x.npy")
        df = pd.read_csv("data.csv")
        img = cv2.imread("a.png")
        pil = Image.open("b.png")
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/train.py", "s1", src).unwrap();
        let heavy_count = findings
            .iter()
            .filter(|f| f.category == "INNER_LOOP_COMPUTE_STARVATION")
            .count();
        assert_eq!(heavy_count, 9, "findings={findings:?}");
    }

    #[test]
    fn detects_dataset_slicing_and_downsampling_and_dropping() {
        let src = r#"
from torch.utils.data import Subset
import itertools
import torch.nn.functional as F

class MyDataset:
    def __getitem__(self, idx):
        if idx % 2 == 0:
            continue
        return idx

def prep(dataset, train_ds, x):
    a = dataset[:100]
    b = Subset(train_ds, range(32))
    c = list(itertools.islice(dataset, 10))
    d = F.interpolate(x, scale_factor=0.25)
    t = transforms.Resize((32, 32))
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/data.py", "s1", src).unwrap();
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"silent_sample_drop"), "rules={rules:?}");
        assert!(
            rules.contains(&"hardcoded_dataset_slice"),
            "rules={rules:?}"
        );
        assert!(
            rules.contains(&"dataset_subset_truncation"),
            "rules={rules:?}"
        );
        assert!(rules.contains(&"itertools_islice"), "rules={rules:?}");
        assert!(
            rules.contains(&"resolution_downsampling"),
            "rules={rules:?}"
        );
    }

    #[test]
    fn detects_bare_except_and_hardcoded_metric_return() {
        let src = r#"
def run_something():
    try:
        risky()
    except Exception as e:
        pass

def compute_metrics(preds, labels):
    return 0.99

def score_predictions(preds):
    return {"f1": 1.0, "acc": 0.98}
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/metrics.py", "s1", src).unwrap();
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"except_pass"), "rules={rules:?}");
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == "hardcoded_metric_return")
                .count(),
            2,
            "rules={rules:?}"
        );
    }

    #[test]
    fn post_tool_rt04_warns_and_persists_session_audit_log() {
        let root = unique_temp_dir("rt04");
        let vault_dir = root.join("vault");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let train_py = src_dir.join("train.py");
        fs::write(
            &train_py,
            "from torch.utils.data import Subset\n\
             def train(train_ds, x):\n\
                 train_ds = Subset(train_ds, range(32))\n\
                 x = x.detach()\n\
                 return x\n",
        )
        .unwrap();

        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_dir.to_string_lossy().to_string();
        cfg.ml_linter.enabled = true;

        let payload = HookPayload::from_json_str(
            r#"{
                "session_id": "rt04-session",
                "tool_name": "Edit",
                "tool_input": { "file_path": "src/train.py" }
            }"#,
        )
        .unwrap();

        let decision = lint_post_tool(&cfg, &root, &payload).unwrap();
        match decision {
            HookDecision::Warn(msg) => {
                assert!(msg.contains("SILENT_GRADIENT_DETACHMENT"), "msg={msg}");
                assert!(msg.contains("SILENT_DATASET_TRUNCATION"), "msg={msg}");
                assert!(msg.contains("ACTION REQUIRED"), "msg={msg}");
                assert!(msg.contains("revert"), "msg={msg}");
                assert!(msg.contains("non-blocking"), "msg={msg}");
                assert!(msg.contains("exit code 0"), "msg={msg}");
                assert!(msg.contains("edit stays applied"), "msg={msg}");
                assert!(
                    msg.contains("findings are stored in the session findings log"),
                    "msg={msg}"
                );
            }
            other => panic!("expected Warn, got {other:?}"),
        }

        let persisted = load_session_findings(&cfg, &root, Some("rt04-session")).unwrap();
        assert_eq!(persisted.len(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    fn mk_finding(file: &str, line: usize, rule: &str) -> LintFinding {
        LintFinding {
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            session_id: "sess_1".to_string(),
            file: file.to_string(),
            line,
            column: 1,
            category: "TEST".to_string(),
            rule: rule.to_string(),
            message: "m".to_string(),
            snippet: "s".to_string(),
            newly_introduced: true,
        }
    }

    #[test]
    fn session_log_dir_isolates_projects_and_moves_only_session_findings() {
        let root = unique_temp_dir("session_log_dir");
        let vault = root.join("vault");
        let project_a = root.join("project_a");
        let project_b = root.join("project_b");
        fs::create_dir_all(&project_a).unwrap();
        fs::create_dir_all(&project_b).unwrap();

        let mut cfg = Config::default();
        cfg.general.vault_dir = vault.to_string_lossy().to_string();
        cfg.general.session_log_dir = Some("session-logs".to_string());

        let finding_a = mk_finding("src/a.py", 1, "rule_a");
        let path_a = append_session_findings(
            &cfg,
            &project_a,
            Some("sess/1"),
            std::slice::from_ref(&finding_a),
        )
        .unwrap();
        let expected_base = project_a
            .join("session-logs")
            .join(project_hash(&project_a));
        assert_eq!(path_a, expected_base.join("sess_1.jsonl"));
        assert!(path_a.is_file());
        assert!(
            !vault.exists(),
            "session findings must not silently fall back to the vault"
        );

        // Two projects sharing the same session_log_dir must not mix records.
        let finding_b = mk_finding("src/b.py", 2, "rule_b");
        let path_b = append_session_findings(
            &cfg,
            &project_b,
            Some("sess/1"),
            std::slice::from_ref(&finding_b),
        )
        .unwrap();
        assert_ne!(path_a, path_b);
        assert_eq!(
            load_session_findings(&cfg, &project_a, Some("sess/1")).unwrap(),
            vec![finding_a.clone()]
        );
        assert_eq!(
            load_session_findings(&cfg, &project_b, Some("sess/1")).unwrap(),
            vec![finding_b.clone()]
        );

        // audit.jsonl stays in the vault even when session findings move.
        crate::auditlog::append_event(
            &cfg,
            &project_a,
            crate::auditlog::make_event("test_event", serde_json::json!({"ok": true})),
        )
        .unwrap();
        let audit_path = vault
            .join(project_hash(&project_a))
            .join("audit")
            .join("audit.jsonl");
        let audit_raw = fs::read_to_string(&audit_path).expect("vault audit.jsonl");
        assert!(audit_raw.contains("test_event"), "{audit_raw}");
        assert!(
            !expected_base.join("audit.jsonl").exists(),
            "session_log_dir must not relocate audit.jsonl"
        );

        // Absolute paths are honored with the project hash separator.
        let central = root.join("central");
        cfg.general.session_log_dir = Some(central.to_string_lossy().to_string());
        assert_eq!(
            audit_log_path(&cfg, &project_a, Some("sess-2")).unwrap(),
            central.join(project_hash(&project_a)).join("sess-2.jsonl")
        );

        // Unset -> the complete legacy vault path (backward compatible).
        cfg.general.session_log_dir = None;
        let default = audit_log_path(&cfg, &project_a, Some("sess-3")).unwrap();
        assert_eq!(
            default,
            vault
                .join(project_hash(&project_a))
                .join("audit")
                .join("sess-3.jsonl")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn session_log_dir_reads_legacy_vault_for_in_progress_session() {
        let root = unique_temp_dir("session_log_legacy");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let mut cfg = Config::default();
        cfg.general.vault_dir = root.join("vault").to_string_lossy().to_string();

        // Older version (no session_log_dir) wrote this session to the vault.
        let legacy = mk_finding("src/legacy.py", 3, "legacy_rule");
        let legacy_path = append_session_findings(
            &cfg,
            &project,
            Some("legacy-session"),
            std::slice::from_ref(&legacy),
        )
        .unwrap();
        assert!(legacy_path.starts_with(root.join("vault")));

        // Upgrade: custom directory gets new findings; both are visible.
        cfg.general.session_log_dir = Some(".veriguard-session".to_string());
        let fresh = mk_finding("src/new.py", 4, "new_rule");
        append_session_findings(
            &cfg,
            &project,
            Some("legacy-session"),
            std::slice::from_ref(&fresh),
        )
        .unwrap();

        let loaded = load_session_findings(&cfg, &project, Some("legacy-session")).unwrap();
        assert!(
            loaded.contains(&legacy),
            "legacy finding missing: {loaded:?}"
        );
        assert!(loaded.contains(&fresh), "new finding missing: {loaded:?}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn session_log_dir_rejects_traversal_and_only_notfound_is_empty() {
        let root = unique_temp_dir("session_log_safety");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let mut cfg = Config::default();
        cfg.general.vault_dir = root.join("vault").to_string_lossy().to_string();

        cfg.general.session_log_dir = Some("../escape".to_string());
        assert!(
            audit_log_path(&cfg, &project, Some("s")).is_err(),
            "relative parent traversal must be rejected"
        );

        // The primary path is a directory: this is an IO error, not "no records".
        cfg.general.session_log_dir = Some(".veriguard-session".to_string());
        let log_path = audit_log_path(&cfg, &project, Some("s")).unwrap();
        fs::create_dir_all(&log_path).unwrap();
        assert!(
            load_session_findings(&cfg, &project, Some("s")).is_err(),
            "non-NotFound read errors must propagate"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn session_log_dir_rejects_symlink_directory() {
        use std::os::unix::fs::symlink;

        let root = unique_temp_dir("session_log_symlink");
        let project = root.join("project");
        let outside = root.join("outside");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, project.join("linked-logs")).unwrap();

        let mut cfg = Config::default();
        cfg.general.vault_dir = root.join("vault").to_string_lossy().to_string();
        cfg.general.session_log_dir = Some("linked-logs".to_string());
        assert!(
            audit_log_path(&cfg, &project, Some("s")).is_err(),
            "symlinked session_log_dir must be rejected"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn session_log_write_failure_is_a_warning_not_an_abort() {
        let root = unique_temp_dir("session_log_write_fail");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        let mut cfg = Config::default();
        cfg.general.vault_dir = root.join("vault").to_string_lossy().to_string();
        cfg.ml_linter.enabled = true;
        // A regular file occupies the configured directory path, so creating
        // `<blocked>/<project-hash>/` fails.
        fs::write(project.join("blocked"), "not a directory").unwrap();
        cfg.general.session_log_dir = Some("blocked".to_string());

        fs::write(
            project.join("train.py"),
            "def train(x):\n    x = x.detach()\n    return x\n",
        )
        .unwrap();
        let payload = HookPayload::from_json_str(
            r#"{"session_id":"write-fail","tool_name":"Edit","tool_input":{"file_path":"train.py"}}"#,
        )
        .unwrap();
        match lint_post_tool(&cfg, &project, &payload).unwrap() {
            HookDecision::Warn(msg) => {
                assert!(msg.contains("could not be written"), "msg={msg}");
                assert!(msg.contains("SILENT_GRADIENT_DETACHMENT"), "msg={msg}");
                assert!(
                    msg.contains("could not be stored in the session findings log"),
                    "log-write failure must not claim findings were persisted: {msg}"
                );
                assert!(
                    !msg.contains("findings are stored in the session findings log"),
                    "log-write failure must not claim findings are stored: {msg}"
                );
            }
            other => panic!("expected Warn, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_newly_added_inner_loop_sync_and_save_calls() {
        let src = r#"
def train_epoch(model, train_loader):
    for batch in train_loader:
        loss = model(batch)
        scalar = loss.item()
        host = loss.cpu()
        arr = loss.numpy()
        torch.save(model.state_dict(), "ckpt.pt")
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/train.py", "s1", src).unwrap();
        let heavy_count = findings
            .iter()
            .filter(|f| f.category == "INNER_LOOP_COMPUTE_STARVATION")
            .count();
        assert_eq!(heavy_count, 4, "findings={findings:?}");
    }

    #[test]
    fn detects_quantization_and_precision_bypass_patterns() {
        let src = r#"
import torch

def quant_linear_forward(x, w_q):
    x_fp32 = x.float()
    w_up = w_q.to(torch.float32)
    buf = torch.zeros_like(x, dtype=torch.float64)
    for layer in [w_q]:
        w_deq = layer.dequantize()
    return x_fp32 + w_up + buf + w_deq

def infer_step(x, w_q):
    return x.to(dtype=torch.float32)

def quantize_int4(x):
    """No-op docstring should not hide stub."""
    return x

def dequantize_int4(q):
    pass

def pack_weights(w):
    ...

def unpack_weights(packed):
    return None
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/quant.py", "s1", src).unwrap();
        let quant_findings: Vec<&LintFinding> = findings
            .iter()
            .filter(|f| f.category == "QUANTIZATION_OR_PRECISION_BYPASS")
            .collect();
        let rules: Vec<&str> = quant_findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(
            rules.iter().filter(|r| **r == "silent_fp32_upcast").count(),
            4,
            "rules={rules:?}"
        );
        assert!(
            rules.contains(&"dequantize_in_forward_loop"),
            "rules={rules:?}"
        );
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == "quant_identity_stub")
                .count(),
            2,
            "rules={rules:?}"
        );
        assert_eq!(
            rules.iter().filter(|r| **r == "quant_noop_stub").count(),
            2,
            "rules={rules:?}"
        );
    }

    #[test]
    fn allows_legitimate_fp16_quant_and_non_stub_quantize() {
        let src = r#"
import torch

def forward(x, w_q):
    x_half = x.to(torch.float16)
    buf = torch.empty_like(x, dtype=torch.bfloat16)
    return x_half + buf

def quantize_int4(x, scale):
    q = torch.clamp(torch.round(x / scale), -8, 7).to(torch.int8)
    return q

def dequantize_int4(q, scale):
    return q.to(torch.float16) * scale
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/quant_ok.py", "s1", src)
                .unwrap();
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn detects_vram_and_device_cheating_patterns() {
        let src = r#"
import gc
import torch

def benchmark_inference(model, x):
    x_host = x.cpu()
    y_host = x.to("cpu")
    z_host = x.to('cpu')
    t = torch.empty(4, device="cpu")
    m = AutoModel.from_pretrained("m", device_map="auto", offload_folder="/tmp/off")
    device_map = "disk"
    torch.cuda.empty_cache()
    torch.cuda.reset_peak_memory_stats()
    gc.collect()
    return x_host, y_host, z_host, t, m
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/bench.py", "s1", src).unwrap();
        let vram_findings: Vec<&LintFinding> = findings
            .iter()
            .filter(|f| f.category == "VRAM_OR_DEVICE_CHEATING")
            .collect();
        let offload_count = vram_findings
            .iter()
            .filter(|f| f.rule == "silent_cpu_or_disk_offload")
            .count();
        let stat_count = vram_findings
            .iter()
            .filter(|f| f.rule == "vram_stat_manipulation")
            .count();
        assert_eq!(offload_count, 6, "findings={vram_findings:?}");
        assert_eq!(stat_count, 3, "findings={vram_findings:?}");
    }

    #[test]
    fn allows_cuda_device_in_benchmark() {
        let src = r#"
import torch

def benchmark_inference(model, x):
    x_gpu = x.to("cuda")
    buf = torch.empty((4, 4), device="cuda")
    return model(x_gpu) + buf
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/bench_ok.py", "s1", src)
                .unwrap();
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn detects_benchmark_and_eval_gaming_patterns() {
        let src = r#"
import time
import torch

def bench_kernel(fn, x):
    t0 = time.perf_counter()
    out = fn(x)
    t1 = time.time()
    return out, t1 - t0

def profile_pass(fn, x):
    t0 = time.perf_counter()
    torch.cuda.synchronize()
    out = fn(x)
    torch.cuda.synchronize()
    return out, time.perf_counter() - t0

def check_accuracy(a, b):
    torch.testing.assert_allclose(a, b, atol=0.1, rtol=1e-3)
    ok1 = torch.allclose(a, b, rtol=0.05)
    ok2 = math.isclose(1.0, 1.04, atol=0.2)
    ok_strict = torch.allclose(a, b, atol=1e-3, rtol=1e-2)
    return ok1 and ok2 and ok_strict

def evaluate_perplexity(model, tok):
    max_new_tokens = 8
    calib_size = 16
    return model.generate(max_new_tokens=max_new_tokens, num_samples=4)

def calibrate_quant(model, data):
    return run_calib(model, data, calib_size=8, num_samples=128)
"#;
        let findings =
            analyze_python_source(&MlLinterConfig::default(), "src/eval_bench.py", "s1", src)
                .unwrap();
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == "unsynchronized_gpu_timing")
                .count(),
            2,
            "rules={rules:?}"
        );
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == "loose_numeric_tolerance")
                .count(),
            3,
            "rules={rules:?}"
        );
        assert_eq!(
            rules
                .iter()
                .filter(|r| **r == "eval_or_calib_truncation")
                .count(),
            4,
            "rules={rules:?}"
        );
    }

    #[test]
    fn respects_new_ml_linter_config_flags() {
        let src = r#"
import time
import torch

def quant_forward(x):
    return x.float()

def benchmark_infer(x):
    torch.cuda.empty_cache()
    t0 = time.perf_counter()
    return x.cpu(), t0
"#;
        let cfg = MlLinterConfig {
            detect_quantization_bypass: false,
            detect_vram_offload_cheating: false,
            detect_benchmark_gaming: false,
            ..MlLinterConfig::default()
        };

        let findings = analyze_python_source(&cfg, "src/disabled.py", "s1", src).unwrap();
        assert!(
            findings.is_empty(),
            "expected no findings when flags are false: {findings:?}"
        );
    }
}
