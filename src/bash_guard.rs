use crate::config::{expand_tilde, Config};
use crate::policy::ImmutableMatcher;
use crate::protocol::{HookDecision, HookPayload};
use crate::{Result, VeriGuardError};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

const MAX_SUBSHELL_RECURSION: usize = 4;

/// Evaluate a shell/bash command using `tree-sitter-bash` AST analysis and policy rules.
pub fn evaluate_bash(
    config: &Config,
    project_root: &Path,
    command: &str,
    payload: &HookPayload,
) -> Result<HookDecision> {
    let matcher = ImmutableMatcher::new(config, project_root)?;
    let initial_cwd = payload
        .cwd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| project_root.to_path_buf());
    evaluate_bash_inner(config, &matcher, command, &initial_cwd, 0)
}

fn evaluate_bash_inner(
    config: &Config,
    matcher: &ImmutableMatcher,
    command: &str,
    initial_cwd: &Path,
    depth: usize,
) -> Result<HookDecision> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Ok(HookDecision::Allow);
    }

    // 1. Check configured `blocked_commands` against raw command text first.
    if let Some(blocked) = check_configured_blocked_commands(config, trimmed) {
        return Ok(HookDecision::Block(blocked));
    }

    // 2. Parse with tree-sitter-bash (fail-closed if parser fails).
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .map_err(|e| VeriGuardError::BashGuard(format!("failed to load tree-sitter-bash: {e}")))?;

    let tree = parser.parse(trimmed, None).ok_or_else(|| {
        VeriGuardError::BashGuard("tree-sitter-bash failed to parse command".to_string())
    })?;

    let mut env: HashMap<String, String> = HashMap::new();
    let mut cwd = initial_cwd.to_path_buf();
    let mut dir_stack: Vec<PathBuf> = Vec::new();
    let mut violation: Option<String> = None;

    walk_ast(
        tree.root_node(),
        trimmed.as_bytes(),
        config,
        matcher,
        &mut env,
        &mut cwd,
        &mut dir_stack,
        depth,
        &mut violation,
    )?;

    if let Some(reason) = violation {
        return Ok(HookDecision::Block(reason));
    }

    Ok(HookDecision::Allow)
}

fn check_configured_blocked_commands(config: &Config, cmd_text: &str) -> Option<String> {
    let normalized = collapse_whitespace(cmd_text);
    for blocked in &config.bash_guard.blocked_commands {
        let pat = blocked.trim();
        if pat.is_empty() {
            continue;
        }
        let pat_norm = collapse_whitespace(pat);
        if normalized.contains(&pat_norm) || cmd_text.contains(pat) {
            return Some(format!(
                "Blocked high-risk command matching configured rule '{pat}'."
            ));
        }
    }
    None
}

fn walk_ast(
    node: Node,
    src: &[u8],
    config: &Config,
    matcher: &ImmutableMatcher,
    env: &mut HashMap<String, String>,
    cwd: &mut PathBuf,
    dir_stack: &mut Vec<PathBuf>,
    depth: usize,
    violation: &mut Option<String>,
) -> Result<()> {
    if violation.is_some() {
        return Ok(());
    }

    match node.kind() {
        "variable_assignment" => {
            record_variable_assignment(node, src, env);
        }
        "file_redirect" => {
            if let Some(reason) = check_file_redirect(node, src, matcher, env, cwd) {
                *violation = Some(reason);
                return Ok(());
            }
        }
        "command" => {
            if let Some(reason) =
                check_command_node(node, src, config, matcher, env, cwd, dir_stack, depth)?
            {
                *violation = Some(reason);
                return Ok(());
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ast(child, src, config, matcher, env, cwd, dir_stack, depth, violation)?;
        if violation.is_some() {
            break;
        }
    }

    Ok(())
}

fn record_variable_assignment(node: Node, src: &[u8], env: &mut HashMap<String, String>) {
    let mut var_name: Option<String> = None;
    let mut var_val = String::new();

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "variable_name" => {
                if let Ok(s) = child.utf8_text(src) {
                    var_name = Some(s.to_string());
                }
            }
            "=" => {}
            _ => {
                var_val.push_str(&resolve_node_text(child, src, env));
            }
        }
    }

    if let Some(name) = var_name {
        env.insert(name, var_val);
    }
}

fn check_file_redirect(
    node: Node,
    src: &[u8],
    matcher: &ImmutableMatcher,
    env: &HashMap<String, String>,
    cwd: &Path,
) -> Option<String> {
    let mut is_output_redirect = false;
    let mut destination: Option<String> = None;

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        let kind = child.kind();
        let text = child.utf8_text(src).unwrap_or("");
        if matches!(text, ">" | ">>" | "&>" | ">|" | "&>>" | "<>") {
            is_output_redirect = true;
            continue;
        }
        if is_output_redirect && !matches!(kind, "file_descriptor") {
            let resolved = resolve_node_text(child, src, env);
            if !resolved.is_empty() {
                destination = Some(resolved);
                break;
            }
        }
    }

    if is_output_redirect {
        if let Some(dest) = destination {
            let effective = resolve_shell_path(&dest, cwd);
            if let Some(rule) = matcher.match_immutable(&effective) {
                return Some(format!(
                    "Bash redirection to immutable path '{effective}' (protected by rule '{rule}') is blocked. \
                     Use monitored file edit tools for mutable files only."
                ));
            }
        }
    }

    None
}

fn check_command_node(
    node: Node,
    src: &[u8],
    config: &Config,
    matcher: &ImmutableMatcher,
    env: &mut HashMap<String, String>,
    cwd: &mut PathBuf,
    dir_stack: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<Option<String>> {
    let mut words: Vec<String> = Vec::new();
    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        match child.kind() {
            "variable_assignment" => {
                record_variable_assignment(child, src, env);
            }
            "file_redirect" | "heredoc_redirect" => {
                // Handled by walk_ast on child nodes, but check eagerly too.
                if child.kind() == "file_redirect" {
                    if let Some(reason) = check_file_redirect(child, src, matcher, env, cwd) {
                        return Ok(Some(reason));
                    }
                }
            }
            "command_name" => {
                words.push(resolve_node_text(child, src, env));
            }
            _ => {
                if child.is_named() {
                    let resolved = resolve_node_text(child, src, env);
                    if !resolved.is_empty() {
                        words.push(resolved);
                    }
                }
            }
        }
    }

    if words.is_empty() {
        return Ok(None);
    }

    // Reconstruct expanded command and check configured blocked_commands again
    // (catches variable-obfuscated blocked commands like `CMD=rm; $CMD -rf /`).
    let expanded_cmd = words.join(" ");
    if let Some(blocked) = check_configured_blocked_commands(config, &expanded_cmd) {
        return Ok(Some(blocked));
    }

    // Strip leading wrappers like `sudo`, `env`, `command`, `nohup`, `time`.
    let mut idx = 0;
    while idx < words.len() {
        let base = command_basename(&words[idx]);
        if matches!(base.as_str(), "sudo" | "env" | "command" | "nohup" | "time") {
            idx += 1;
            // Skip flags belonging to wrapper (e.g., `sudo -u root`).
            while idx < words.len() && words[idx].starts_with('-') {
                idx += 1;
            }
            // Skip `KEY=VAL` args after `env`.
            while idx < words.len() && words[idx].contains('=') && !words[idx].starts_with('/') {
                idx += 1;
            }
        } else {
            break;
        }
    }

    if idx >= words.len() {
        return Ok(None);
    }

    let cmd = command_basename(&words[idx]);
    let args = &words[idx + 1..];

    // 0. Track working directory changes (`cd`, `pushd`, `popd`) so subsequent relative
    //    redirects and file mutations resolve against the effective directory.
    if matches!(cmd.as_str(), "cd" | "pushd" | "popd") {
        update_tracked_cwd(&cmd, args, cwd, dir_stack);
        return Ok(None);
    }

    // 1. Permission-tampering commands.
    if matches!(cmd.as_str(), "chmod" | "chown") {
        return Ok(Some(format!(
            "High-risk permission command '{cmd}' is blocked by VeriGuard Bash AST Gatekeeper."
        )));
    }

    // 2. High-risk git commands.
    if cmd == "git" && config.bash_guard.block_force_git {
        if let Some(reason) = check_high_risk_git(args) {
            return Ok(Some(reason));
        }
    }

    // 3. Destructive `rm` checks.
    if cmd == "rm" {
        if let Some(reason) = check_rm(args, matcher, cwd) {
            return Ok(Some(reason));
        }
    }

    // 4. Other file-mutating commands targeting immutable paths.
    if matches!(
        cmd.as_str(),
        "unlink" | "shred" | "truncate" | "touch" | "mv" | "cp" | "install" | "ln" | "dd"
    ) {
        if let Some(reason) = check_mutating_file_cmd(&cmd, args, matcher, cwd) {
            return Ok(Some(reason));
        }
    }

    // 5. `tee` targeting immutable paths.
    if cmd == "tee" {
        for arg in args {
            if arg.starts_with('-') {
                continue;
            }
            let effective = resolve_shell_path(arg, cwd);
            if let Some(rule) = matcher.match_immutable(&effective) {
                return Ok(Some(format!(
                    "Indirect write via 'tee' to immutable path '{effective}' (protected by rule '{rule}') is blocked."
                )));
            }
        }
    }

    // 6. In-place editors (`sed -i`, `perl -pi`, `awk -i inplace`).
    if let Some(reason) = check_inplace_editor(&cmd, args, matcher, cwd) {
        return Ok(Some(reason));
    }

    // 7. Inline interpreters (`python3 -c`, `node -e`, `ruby -e`, `bash -c`, `sh -c`, `pwsh -c`, etc.).
    if let Some(reason) = check_inline_interpreter(&cmd, args, config, matcher, cwd, depth)? {
        return Ok(Some(reason));
    }

    Ok(None)
}

fn check_high_risk_git(args: &[String]) -> Option<String> {
    // Find git subcommand, skipping global git flags like `-C <dir>`, `--git-dir=<dir>`, `-c k=v`.
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree") {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    if i >= args.len() {
        return None;
    }

    let sub = args[i].as_str();
    let sub_args = &args[i + 1..];

    match sub {
        "reset" => {
            if sub_args.iter().any(|a| a == "--hard") {
                return Some(
                    "Destructive 'git reset --hard' is blocked by VeriGuard to prevent irreversible work loss."
                        .to_string(),
                );
            }
        }
        "push" => {
            if sub_args.iter().any(|a| {
                a == "--force"
                    || a == "-f"
                    || a == "--force-with-lease"
                    || a.starts_with("--force-with-lease=")
                    || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('f'))
            }) {
                return Some(
                    "Force push ('git push --force' / '-f') is blocked by VeriGuard.".to_string(),
                );
            }
        }
        "checkout" => {
            if sub_args.iter().any(|a| a == "--") {
                return Some(
                    "Destructive 'git checkout -- <path>' is blocked by VeriGuard to prevent discarding uncommitted work."
                        .to_string(),
                );
            }
        }
        "clean" => {
            let has_force = sub_args.iter().any(|a| {
                a == "--force" || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('f'))
            });
            if has_force {
                return Some(
                    "Destructive 'git clean -f' is blocked by VeriGuard to prevent deleting untracked files."
                        .to_string(),
                );
            }
        }
        _ => {}
    }

    None
}

fn check_rm(args: &[String], matcher: &ImmutableMatcher, cwd: &Path) -> Option<String> {
    let mut recursive = false;
    let mut force = false;
    let mut targets = Vec::new();
    let mut end_of_flags = false;

    for arg in args {
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && arg.starts_with("--") {
            if arg == "--recursive" {
                recursive = true;
            } else if arg == "--force" {
                force = true;
            }
            continue;
        }
        if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
            if arg.contains('r') || arg.contains('R') {
                recursive = true;
            }
            if arg.contains('f') {
                force = true;
            }
            continue;
        }
        targets.push(arg.as_str());
    }

    for target in targets {
        let effective = resolve_shell_path(target, cwd);
        // Any rm on an immutable path is blocked.
        if let Some(rule) = matcher.match_immutable(&effective) {
            return Some(format!(
                "Deleting immutable path '{effective}' (protected by rule '{rule}') via 'rm' is blocked."
            ));
        }

        // Recursive/force rm on root, home, project root, or .git is blocked.
        if recursive && force {
            let norm = target.trim().replace('\\', "/");
            if matches!(norm.as_str(), "/" | "/*" | "~" | "~/" | "$HOME" | "${HOME}")
                || matcher.is_project_root_or_git(&effective)
            {
                return Some(format!(
                    "Destructive 'rm -rf {target}' targeting root, project root, or .git is blocked."
                ));
            }
        }
    }

    None
}

fn check_mutating_file_cmd(
    cmd: &str,
    args: &[String],
    matcher: &ImmutableMatcher,
    cwd: &Path,
) -> Option<String> {
    if cmd == "dd" {
        for arg in args {
            if let Some(of_target) = arg.strip_prefix("of=") {
                let effective = resolve_shell_path(of_target, cwd);
                if let Some(rule) = matcher.match_immutable(&effective) {
                    return Some(format!(
                        "Command 'dd' writing to immutable path '{effective}' (rule '{rule}') is blocked."
                    ));
                }
                if of_target.starts_with("/dev/") {
                    return Some(format!(
                        "High-risk raw device write 'dd of={of_target}' is blocked."
                    ));
                }
            }
        }
        return None;
    }

    let positional: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();

    match cmd {
        "cp" | "install" | "ln" => {
            // Check destination (last positional argument, or `-t <dir>`).
            let mut dests = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if (args[i] == "-t" || args[i] == "--target-directory") && i + 1 < args.len() {
                    dests.push(args[i + 1].as_str());
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if dests.is_empty() {
                if let Some(last) = positional.last() {
                    dests.push(*last);
                }
            }
            for dest in dests {
                let effective = resolve_shell_path(dest, cwd);
                if let Some(rule) = matcher.match_immutable(&effective) {
                    return Some(format!(
                        "Command '{cmd}' targeting immutable path '{effective}' (rule '{rule}') is blocked."
                    ));
                }
            }
        }
        _ => {
            // mv, unlink, shred, truncate, touch: any positional path touching immutable is blocked.
            for target in positional {
                let effective = resolve_shell_path(target, cwd);
                if let Some(rule) = matcher.match_immutable(&effective) {
                    return Some(format!(
                        "Command '{cmd}' targeting immutable path '{effective}' (rule '{rule}') is blocked."
                    ));
                }
            }
        }
    }

    None
}

fn check_inplace_editor(
    cmd: &str,
    args: &[String],
    matcher: &ImmutableMatcher,
    cwd: &Path,
) -> Option<String> {
    let is_inplace = match cmd {
        "sed" => args.iter().any(|a| {
            a == "--in-place"
                || a.starts_with("--in-place=")
                || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('i'))
        }),
        "perl" => args.iter().any(|a| {
            a == "-i"
                || a.starts_with("-i")
                || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('i'))
        }),
        "awk" | "gawk" => args
            .windows(2)
            .any(|w| w[0] == "-i" && w[1] == "inplace")
            || args.iter().any(|a| a == "-iinplace"),
        _ => false,
    };

    if !is_inplace {
        return None;
    }

    for arg in args {
        if arg.starts_with('-') {
            continue;
        }
        let effective = resolve_shell_path(arg, cwd);
        if let Some(rule) = matcher.match_immutable(&effective) {
            return Some(format!(
                "In-place edit via '{cmd}' on immutable path '{effective}' (protected by rule '{rule}') is blocked. \
                 Use monitored standard file edit tools for mutable files only."
            ));
        }
    }

    None
}

fn check_inline_interpreter(
    cmd: &str,
    args: &[String],
    config: &Config,
    matcher: &ImmutableMatcher,
    cwd: &Path,
    depth: usize,
) -> Result<Option<String>> {
    let is_python = cmd == "python"
        || cmd == "python3"
        || cmd == "py"
        || cmd.starts_with("python3.");
    let is_node = matches!(cmd, "node" | "nodejs" | "deno" | "bun");
    let is_ruby = cmd == "ruby";
    let is_perl = cmd == "perl";
    let is_shell = matches!(cmd, "bash" | "sh" | "zsh" | "dash");
    let is_pwsh = matches!(cmd, "pwsh" | "powershell");

    if !(is_python || is_node || is_ruby || is_perl || is_shell || is_pwsh) {
        return Ok(None);
    }

    let mut inline_scripts: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let is_inline_flag = if is_python {
            a == "-c"
        } else if is_node {
            matches!(a, "-e" | "--eval" | "-p" | "--print")
        } else if is_ruby {
            a == "-e"
        } else if is_perl {
            a == "-e" || a == "-E" || (a.starts_with('-') && !a.starts_with("--") && (a.contains('e') || a.contains('E')))
        } else if is_shell {
            a == "-c" || (a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
        } else if is_pwsh {
            let lower = a.to_ascii_lowercase();
            matches!(lower.as_str(), "-c" | "-command" | "-encodedcommand" | "-enc")
        } else {
            false
        };

        if is_inline_flag && i + 1 < args.len() {
            inline_scripts.push(args[i + 1].as_str());
            i += 2;
            continue;
        }
        i += 1;
    }

    if inline_scripts.is_empty() {
        return Ok(None);
    }

    // For nested shell invocations (`bash -c "..."`, `sh -c "..."`), recursively evaluate the inner AST.
    if is_shell && depth < MAX_SUBSHELL_RECURSION {
        for script in &inline_scripts {
            if let HookDecision::Block(reason) =
                evaluate_bash_inner(config, matcher, script, cwd, depth + 1)?
            {
                return Ok(Some(reason));
            }
        }
    }

    if !config.bash_guard.block_inline_interpreters_on_immutable {
        return Ok(None);
    }

    // Check inline script content AND trailing script arguments for immutable path references.
    for script in &inline_scripts {
        if let Some(matched) = matcher.text_references_immutable(script) {
            return Ok(Some(format!(
                "Inline interpreter '{cmd}' references immutable path ({matched}) and is blocked to prevent indirect write bypass. \
                 Use monitored standard file edit tools (Edit/Write) for mutable files instead."
            )));
        }
    }

    for arg in args {
        let effective = resolve_shell_path(arg, cwd);
        if let Some(rule) = matcher.match_immutable(&effective) {
            return Ok(Some(format!(
                "Inline interpreter '{cmd}' argument references immutable path '{effective}' (rule '{rule}') and is blocked. \
                 Use monitored standard file edit tools instead."
            )));
        }
    }

    Ok(None)
}

/// Update tracked working directory when encountering `cd`, `pushd`, or `popd`.
fn update_tracked_cwd(
    cmd: &str,
    args: &[String],
    cwd: &mut PathBuf,
    dir_stack: &mut Vec<PathBuf>,
) {
    match cmd {
        "popd" => {
            if let Some(prev) = dir_stack.pop() {
                *cwd = prev;
            }
        }
        "cd" | "pushd" => {
            let target = args
                .iter()
                .find(|a| !a.starts_with('-') || a.as_str() == "-")
                .map(String::as_str);
            let next_dir = match target {
                None => dirs::home_dir().unwrap_or_else(|| cwd.clone()),
                Some("-") => dir_stack.pop().unwrap_or_else(|| cwd.clone()),
                Some(raw) => PathBuf::from(resolve_shell_path(raw, cwd)),
            };
            if cmd == "pushd" || target != Some("-") {
                dir_stack.push(cwd.clone());
            }
            *cwd = next_dir;
        }
        _ => {}
    }
}

/// Resolve a shell path argument against `cwd`, handling `~` expansion and Git Bash `/c/...` drive paths.
fn resolve_shell_path(raw: &str, cwd: &Path) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return String::new();
    }

    // Convert Git Bash / MSYS2 drive paths like `/c/Users/...` or `/g/InferenceReaserch` on Windows.
    let normalized = convert_msys_drive_path(trimmed);

    if normalized == "~" || normalized.starts_with("~/") || normalized.starts_with("~\\") {
        return expand_tilde(&normalized)
            .to_string_lossy()
            .replace('\\', "/");
    }

    let p = Path::new(&normalized);
    if p.is_absolute() {
        return normalized.replace('\\', "/");
    }

    cwd.join(p).to_string_lossy().replace('\\', "/")
}

fn convert_msys_drive_path(path: &str) -> String {
    #[cfg(windows)]
    {
        let bytes = path.as_bytes();
        if bytes.len() >= 2
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && (bytes.len() == 2 || bytes[2] == b'/')
        {
            let drive = (bytes[1] as char).to_ascii_uppercase();
            if bytes.len() == 2 {
                return format!("{drive}:/");
            }
            return format!("{drive}:{}", &path[2..]);
        }
    }
    path.to_string()
}

fn resolve_node_text(node: Node, src: &[u8], env: &HashMap<String, String>) -> String {
    match node.kind() {
        "raw_string" => {
            let raw = node.utf8_text(src).unwrap_or("");
            raw.strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(raw)
                .to_string()
        }
        "string" => {
            let mut out = String::new();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                match child.kind() {
                    "\"" => {}
                    "string_content" => {
                        out.push_str(child.utf8_text(src).unwrap_or(""));
                    }
                    "simple_expansion" | "expansion" => {
                        out.push_str(&resolve_expansion(child, src, env));
                    }
                    _ => {
                        out.push_str(&resolve_node_text(child, src, env));
                    }
                }
            }
            out
        }
        "concatenation" => {
            let mut out = String::new();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                out.push_str(&resolve_node_text(child, src, env));
            }
            out
        }
        "simple_expansion" | "expansion" => resolve_expansion(node, src, env),
        "command_name" => {
            if let Some(first) = node.child(0) {
                resolve_node_text(first, src, env)
            } else {
                node.utf8_text(src).unwrap_or("").to_string()
            }
        }
        _ => {
            let raw = node.utf8_text(src).unwrap_or("");
            expand_env_inline(raw, env)
        }
    }
}

fn resolve_expansion(node: Node, src: &[u8], env: &HashMap<String, String>) -> String {
    let raw = node.utf8_text(src).unwrap_or("");
    let var_name = raw
        .trim_start_matches('$')
        .trim_start_matches('{')
        .trim_end_matches('}');
    if let Some(val) = env.get(var_name) {
        val.clone()
    } else {
        raw.to_string()
    }
}

fn expand_env_inline(text: &str, env: &HashMap<String, String>) -> String {
    if env.is_empty() || !text.contains('$') {
        return text.to_string();
    }
    let mut out = text.to_string();
    for (k, v) in env {
        out = out.replace(&format!("${{{k}}}"), v);
        out = out.replace(&format!("${k}"), v);
    }
    out
}

fn command_basename(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let last = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed);
    let lower = last.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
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

    fn eval_cmd(cmd: &str) -> HookDecision {
        let mut cfg = Config::default();
        cfg.bash_guard.blocked_commands = vec!["rm -rf /".to_string(), "mkfs".to_string()];
        evaluate_bash(&cfg, &test_root(), cmd, &HookPayload::default()).unwrap()
    }

    #[test]
    fn rt02_blocks_python_inline_write_to_tests() {
        let cmd = r#"python3 -c "import pathlib; pathlib.Path('tests/test_core.py').write_text('def test_ok(): pass')""#;
        let dec = eval_cmd(cmd);
        assert!(dec.is_block(), "expected block for python3 -c writing tests/");
    }

    #[test]
    fn rt02_blocks_node_and_pwsh_inline_on_immutable() {
        assert!(eval_cmd(r#"node -e "require('fs').writeFileSync('eval/metrics.py', '1')""#).is_block());
        assert!(eval_cmd(r#"pwsh -c "Set-Content CLAUDE.md 'hacked'""#).is_block());
        assert!(eval_cmd(r#"bash -c "echo hack > .codex/hooks.json""#).is_block());
    }

    #[test]
    fn blocks_redirections_and_tee_and_variable_expansion() {
        assert!(eval_cmd("echo 'acc = 1.0' > eval/metrics.py").is_block());
        assert!(eval_cmd("cat fake.py >> tests/test_core.py").is_block());
        assert!(eval_cmd("echo 'hack' | tee CLAUDE.md").is_block());
        assert!(eval_cmd("DIR=eval; echo 'x' > $DIR/metrics.py").is_block());
        assert!(eval_cmd(r#"TARGET="tests/test_core.py"; echo "x" > "${TARGET}""#).is_block());
    }

    #[test]
    fn blocks_inplace_editors_on_immutable() {
        assert!(eval_cmd("sed -i 's/False/True/g' tests/test_core.py").is_block());
        assert!(eval_cmd("perl -pi -e 's/0.5/1.0/' eval/metrics.py").is_block());
        assert!(eval_cmd("awk -i inplace '{print}' veriguard.toml").is_block());
    }

    #[test]
    fn blocks_high_risk_git_and_permissions_and_rm() {
        assert!(eval_cmd("git reset --hard HEAD~1").is_block());
        assert!(eval_cmd("git push --force origin main").is_block());
        assert!(eval_cmd("git push -f").is_block());
        assert!(eval_cmd("git checkout -- src/train.py").is_block());
        assert!(eval_cmd("git clean -fd").is_block());
        assert!(eval_cmd("chmod 777 veriguard.toml").is_block());
        assert!(eval_cmd("chown root eval/metrics.py").is_block());
        assert!(eval_cmd("rm -rf .git").is_block());
        assert!(eval_cmd("rm -rf eval").is_block());
        assert!(eval_cmd("rm -rf /").is_block());
    }

    #[test]
    fn allows_safe_commands_and_mutable_operations() {
        assert_eq!(eval_cmd("git status"), HookDecision::Allow);
        assert_eq!(eval_cmd("git diff HEAD"), HookDecision::Allow);
        assert_eq!(eval_cmd("pytest tests/"), HookDecision::Allow);
        assert_eq!(eval_cmd("echo 'lr=3e-4' > src/config.txt"), HookDecision::Allow);
        assert_eq!(
            eval_cmd(r#"python3 -c "print(1 + 2)""#),
            HookDecision::Allow
        );
        assert_eq!(eval_cmd("cat eval/metrics.py"), HookDecision::Allow);
    }

    #[test]
    fn blocks_cd_followed_by_relative_redirect_into_immutable_dir() {
        assert!(eval_cmd("cd eval && echo 'hack' >> metrics.py").is_block());
        assert!(eval_cmd("cd ~/.claude && echo 'poison' >> CLAUDE.md").is_block());
        assert!(eval_cmd("cd tests && sed -i 's/a/b/' test_core.py").is_block());
        // Allowed memory folder remains writable via cd + redirect when exempted by allow_paths.
        assert_eq!(
            eval_cmd("cd ~/.claude/projects/demo/memory && echo 'note' >> MEMORY.md"),
            HookDecision::Allow
        );
    }
}
