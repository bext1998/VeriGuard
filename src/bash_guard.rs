use crate::config::{expand_tilde, Config};
use crate::policy::{enforce_protection_path, EnforceOutcome, ImmutableMatcher, ProtectionAttempt};
use crate::protocol::{HookDecision, HookPayload};
use crate::{Result, VeriGuardError};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

const MAX_SUBSHELL_RECURSION: usize = 4;

/// Shared evaluation context threaded through the bash AST walk.
pub struct GuardCtx<'a> {
    pub config: &'a Config,
    pub matcher: &'a ImmutableMatcher,
    pub project_root: &'a Path,
    pub tool: &'a str,
    pub session_id: Option<&'a str>,
}

/// Commands that are strictly read-only (or pure in-memory filters). Protected
/// paths appearing in their arguments are allowed; output redirections into
/// protected paths are still caught separately by the `file_redirect` check.
const READ_ONLY_COMMANDS: &[&str] = &[
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "wc",
    "file",
    "stat",
    "du",
    "ls",
    "which",
    "type",
    "sha256sum",
    "md5sum",
    "shasum",
    "cksum",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "pwd",
    "tree",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ripgrep",
    "ag",
    "ack",
    "jq",
    "cut",
    "comm",
    "column",
    "fold",
    "nl",
    "rev",
    "tac",
    "cmp",
    "diff",
    "sort",
    "uniq",
    "tr",
    "true",
    "false",
    "test",
];

/// `find` predicates/options that mutate the filesystem or execute commands.
const FIND_MUTATING_FLAGS: &[&str] = &[
    "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
];

/// Git subcommands that only read repository state.
const GIT_READ_SUBCOMMANDS: &[&str] = &[
    "log",
    "diff",
    "show",
    "status",
    "ls-files",
    "rev-parse",
    "blame",
    "cat-file",
    "describe",
    "shortlog",
    "reflog",
    "ls-remote",
    "help",
    "version",
];

/// Evaluate a shell/bash command using `tree-sitter-bash` AST analysis and tiered policy rules.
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
    let ctx = GuardCtx {
        config,
        matcher: &matcher,
        project_root,
        tool: payload.tool_name.as_deref().unwrap_or("Bash"),
        session_id: payload.session_id.as_deref(),
    };
    evaluate_bash_inner(&ctx, command, &initial_cwd, 0)
}

fn evaluate_bash_inner(
    ctx: &GuardCtx<'_>,
    command: &str,
    initial_cwd: &Path,
    depth: usize,
) -> Result<HookDecision> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Ok(HookDecision::Allow);
    }

    // Parse with tree-sitter-bash (fail-closed if parser fails). Configured
    // `blocked_commands` are matched later against parsed shell tokens, never
    // against raw substrings, so quoted commit messages / search terms cannot
    // trigger a false block.
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .map_err(|e| VeriGuardError::BashGuard(format!("failed to load tree-sitter-bash: {e}")))?;

    let tree = parser.parse(trimmed, None).ok_or_else(|| {
        VeriGuardError::BashGuard("tree-sitter-bash failed to parse command".to_string())
    })?;

    let mut state = WalkState {
        env: HashMap::new(),
        cwd: initial_cwd.to_path_buf(),
        dir_stack: Vec::new(),
        violation: None,
    };

    walk_ast(tree.root_node(), trimmed.as_bytes(), ctx, depth, &mut state)?;

    if let Some(reason) = state.violation {
        return Ok(HookDecision::Block(reason));
    }

    Ok(HookDecision::Allow)
}

/// Match configured `blocked_commands` as contiguous shell-token sequences.
///
/// Matching is token-based (never a raw substring) so `git commit -m "…chmod 777…"`
/// or `rg "chmod 777"` are not blocked, while `/bin/chmod 777` and
/// `find . -exec chmod 777 {} \;` still are. The first pattern token is compared
/// against the command basename, so absolute paths cannot bypass a rule.
///
/// `spans` holds the source byte range of each word (same length as `words`);
/// it is used to report exactly where the match occurred.
fn check_configured_blocked_commands(
    config: &Config,
    words: &[String],
    spans: &[(usize, usize)],
) -> Option<String> {
    for blocked in &config.bash_guard.blocked_commands {
        let pattern: Vec<&str> = blocked.split_whitespace().collect();
        if pattern.is_empty() {
            continue;
        }
        let Some(start) = find_blocked_token_sequence(words, &pattern) else {
            continue;
        };
        let end = start + pattern.len();
        let fragment = words[start..end].join(" ");
        let (byte_start, byte_end) = match (spans.get(start), spans.get(end - 1)) {
            (Some((start_byte, _)), Some((_, end_byte))) => (*start_byte, *end_byte),
            _ => (0, 0),
        };
        return Some(format!(
            "Blocked high-risk command: configured rule '{blocked}' matched the token sequence `{fragment}` \
             at bytes {byte_start}..{byte_end}. Rules match contiguous shell tokens, not substrings."
        ));
    }
    None
}

/// Return the index where `pattern` first matches a contiguous run of `words`.
fn find_blocked_token_sequence(words: &[String], pattern: &[&str]) -> Option<usize> {
    if pattern.is_empty() || words.len() < pattern.len() {
        return None;
    }
    for start in 0..=words.len() - pattern.len() {
        let matched = pattern
            .iter()
            .enumerate()
            .all(|(offset, expected)| token_matches(&words[start + offset], expected, offset == 0));
        if matched {
            return Some(start);
        }
    }
    None
}

/// A pattern token that denotes a command name (not a flag/path/glob).
fn is_bare_command_token(token: &str) -> bool {
    !token.starts_with('-')
        && !token.contains('/')
        && !token.contains('\\')
        && !token.contains('*')
        && !token.contains('$')
}

/// Compare one shell token with one configured pattern token.
///
/// - The command token matches by basename (`/bin/rm` == `rm`) and preserves
///   legacy family matching for dotted variants (`mkfs` also blocks `mkfs.ext4`).
/// - A pattern token ending in `/` matches an absolute-path prefix, so the
///   classic `rm -rf /` rule still covers `rm -rf /home/x` and `rm -rf /*`.
fn token_matches(candidate: &str, expected: &str, is_command: bool) -> bool {
    if is_command && is_bare_command_token(expected) {
        let expected = expected.to_ascii_lowercase();
        let base = command_basename(candidate);
        return base == expected || base.starts_with(&format!("{expected}."));
    }
    if expected.ends_with('/') {
        return candidate.starts_with(expected);
    }
    candidate == expected
}

/// Mutable state threaded through the recursive bash AST walk.
struct WalkState {
    env: HashMap<String, String>,
    cwd: PathBuf,
    dir_stack: Vec<PathBuf>,
    violation: Option<String>,
}

fn walk_ast(
    node: Node,
    src: &[u8],
    ctx: &GuardCtx<'_>,
    depth: usize,
    state: &mut WalkState,
) -> Result<()> {
    if state.violation.is_some() {
        return Ok(());
    }

    match node.kind() {
        "variable_assignment" => {
            record_variable_assignment(node, src, &mut state.env);
        }
        "file_redirect" => {
            if let Some(reason) = check_file_redirect(node, src, ctx, &state.env, &state.cwd)? {
                state.violation = Some(reason);
                return Ok(());
            }
        }
        "command" => {
            if let Some(reason) = check_command_node(
                node,
                src,
                ctx,
                &mut state.env,
                &mut state.cwd,
                &mut state.dir_stack,
                depth,
            )? {
                state.violation = Some(reason);
                return Ok(());
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ast(child, src, ctx, depth, state)?;
        if state.violation.is_some() {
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

/// Tier-aware path decision for shell commands: blocked (with structured
/// diagnostic + pending release request) for locked/confirm paths, permitted
/// and logged for audit/delegated paths, neutral otherwise.
fn decide_path(
    ctx: &GuardCtx<'_>,
    effective: &str,
    header: &str,
    advice: Option<&str>,
) -> Result<Option<String>> {
    let attempt = ProtectionAttempt {
        tool: ctx.tool,
        session_id: ctx.session_id,
        raw_path: effective,
        header,
        advice,
    };
    match enforce_protection_path(ctx.config, ctx.project_root, ctx.matcher, &attempt)? {
        EnforceOutcome::Block(reason) => Ok(Some(reason)),
        _ => Ok(None),
    }
}

const BASH_WRITE_ADVICE: &str =
    "改用受監控的 Edit/Write 工具修改檔案；唯讀查閱可用 cat/grep/rg，或 python -c（唯讀語法，如 read_text/json.load）";

fn check_file_redirect(
    node: Node,
    src: &[u8],
    ctx: &GuardCtx<'_>,
    env: &HashMap<String, String>,
    cwd: &Path,
) -> Result<Option<String>> {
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
            return decide_path(
                ctx,
                &effective,
                &format!("Bash redirection is writing to a protected path ('{dest}')"),
                Some(BASH_WRITE_ADVICE),
            );
        }
    }

    Ok(None)
}

/// Whether the command is provably read-only, so protected path references in
/// its arguments are allowed (e.g. `cat eval/metrics.py`, `grep AGENTS.md`).
fn is_read_only_command(cmd: &str, args: &[String]) -> bool {
    if READ_ONLY_COMMANDS.contains(&cmd) {
        // `sort -o <file>` writes; require no output-file flags.
        if cmd == "sort"
            && args
                .iter()
                .any(|a| a == "-o" || a == "--output" || a.starts_with("--output="))
        {
            return false;
        }
        return true;
    }
    if cmd == "find" {
        return !args.iter().any(|a| {
            FIND_MUTATING_FLAGS
                .iter()
                .any(|f| a == f || a.starts_with(&format!("{f}=")))
        });
    }
    if cmd == "git" {
        return args
            .first()
            .map(|sub| GIT_READ_SUBCOMMANDS.contains(&sub.as_str()))
            .unwrap_or(false);
    }
    false
}

fn check_command_node(
    node: Node,
    src: &[u8],
    ctx: &GuardCtx<'_>,
    env: &mut HashMap<String, String>,
    cwd: &mut PathBuf,
    dir_stack: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<Option<String>> {
    let mut words: Vec<String> = Vec::new();
    let mut word_spans: Vec<(usize, usize)> = Vec::new();
    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        match child.kind() {
            "variable_assignment" => {
                record_variable_assignment(child, src, env);
            }
            "file_redirect" | "heredoc_redirect" => {
                // Handled by walk_ast on child nodes, but check eagerly too.
                if child.kind() == "file_redirect" {
                    if let Some(reason) = check_file_redirect(child, src, ctx, env, cwd)? {
                        return Ok(Some(reason));
                    }
                }
            }
            "command_name" => {
                words.push(resolve_node_text(child, src, env));
                word_spans.push((child.start_byte(), child.end_byte()));
            }
            _ => {
                if child.is_named() {
                    let resolved = resolve_node_text(child, src, env);
                    if !resolved.is_empty() {
                        words.push(resolved);
                        word_spans.push((child.start_byte(), child.end_byte()));
                    }
                }
            }
        }
    }

    if words.is_empty() {
        return Ok(None);
    }

    // Match configured blocked_commands against the parsed tokens (including
    // variable-expanded words), never against raw substrings.
    if let Some(blocked) = check_configured_blocked_commands(ctx.config, &words, &word_spans) {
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

    // 0.5 Provably read-only commands: protected path arguments are allowed.
    //     All write-semantics below (redirects, -i flags, tee, destructive ops)
    //     are checked independently, so allowing here never bypasses them.
    if is_read_only_command(&cmd, args) {
        return Ok(None);
    }

    // `find` with mutating predicates is only safe when the search root is mutable.
    if cmd == "find" {
        let mutating = args.iter().any(|a| {
            FIND_MUTATING_FLAGS
                .iter()
                .any(|f| a == f || a.starts_with(&format!("{f}=")))
        });
        if mutating {
            if let Some(root_arg) = args.iter().find(|a| !a.starts_with('-')) {
                let effective = resolve_shell_path(root_arg, cwd);
                if let Some(reason) = decide_path(
                    ctx,
                    &effective,
                    &format!(
                        "'find' with mutating flags (-delete/-exec) rooted at protected path '{effective}'"
                    ),
                    Some(BASH_WRITE_ADVICE),
                )? {
                    return Ok(Some(reason));
                }
                if ctx.matcher.is_project_root_or_git(&effective) {
                    return Ok(Some(
                        "Destructive 'find' with mutating flags (-delete/-exec) targeting the project root is blocked."
                            .to_string(),
                    ));
                }
            }
        }
        return Ok(None);
    }

    // 1. Permission-tampering commands.
    if matches!(cmd.as_str(), "chmod" | "chown") {
        return Ok(Some(format!(
            "High-risk permission command '{cmd}' is blocked by VeriGuard Bash AST Gatekeeper."
        )));
    }

    // 2. High-risk git commands.
    if cmd == "git" && ctx.config.bash_guard.block_force_git {
        if let Some(reason) = check_high_risk_git(args) {
            return Ok(Some(reason));
        }
    }

    // 3. Destructive `rm` checks.
    if cmd == "rm" {
        if let Some(reason) = check_rm(args, ctx, cwd)? {
            return Ok(Some(reason));
        }
    }

    // 4. Other file-mutating commands targeting protected paths.
    if matches!(
        cmd.as_str(),
        "unlink" | "shred" | "truncate" | "touch" | "mv" | "cp" | "install" | "ln" | "dd"
    ) {
        if let Some(reason) = check_mutating_file_cmd(&cmd, args, ctx, cwd)? {
            return Ok(Some(reason));
        }
    }

    // 5. `tee` targeting protected paths.
    if cmd == "tee" {
        for arg in args {
            if arg.starts_with('-') {
                continue;
            }
            let effective = resolve_shell_path(arg, cwd);
            if let Some(reason) = decide_path(
                ctx,
                &effective,
                &format!("Indirect write via 'tee' to protected path '{effective}'"),
                Some(BASH_WRITE_ADVICE),
            )? {
                return Ok(Some(reason));
            }
        }
    }

    // 6. In-place editors (`sed -i`, `perl -pi`, `awk -i inplace`).
    if let Some(reason) = check_inplace_editor(&cmd, args, ctx, cwd)? {
        return Ok(Some(reason));
    }

    // 7. Inline interpreters (`python3 -c`, `node -e`, `ruby -e`, `bash -c`, `sh -c`, `pwsh -c`, etc.).
    if let Some(reason) = check_inline_interpreter(&cmd, args, ctx, cwd, depth)? {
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
                a == "--force"
                    || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('f'))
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

fn check_rm(args: &[String], ctx: &GuardCtx<'_>, cwd: &Path) -> Result<Option<String>> {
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
        // Any rm on a protected (locked/confirm) path is blocked.
        if let Some(reason) = decide_path(
            ctx,
            &effective,
            &format!("Deleting protected path '{effective}' via 'rm'"),
            Some(BASH_WRITE_ADVICE),
        )? {
            return Ok(Some(reason));
        }

        // Recursive/force rm on root, home, project root, or .git is blocked.
        if recursive && force {
            let norm = target.trim().replace('\\', "/");
            if matches!(norm.as_str(), "/" | "/*" | "~" | "~/" | "$HOME" | "${HOME}")
                || ctx.matcher.is_project_root_or_git(&effective)
            {
                return Ok(Some(format!(
                    "Destructive 'rm -rf {target}' targeting root, project root, or .git is blocked."
                )));
            }
        }
    }

    Ok(None)
}

fn check_mutating_file_cmd(
    cmd: &str,
    args: &[String],
    ctx: &GuardCtx<'_>,
    cwd: &Path,
) -> Result<Option<String>> {
    if cmd == "dd" {
        for arg in args {
            if let Some(of_target) = arg.strip_prefix("of=") {
                let effective = resolve_shell_path(of_target, cwd);
                if let Some(reason) = decide_path(
                    ctx,
                    &effective,
                    &format!("Command 'dd' writing to protected path '{effective}'"),
                    Some(BASH_WRITE_ADVICE),
                )? {
                    return Ok(Some(reason));
                }
                if of_target.starts_with("/dev/") {
                    return Ok(Some(format!(
                        "High-risk raw device write 'dd of={of_target}' is blocked."
                    )));
                }
            }
        }
        return Ok(None);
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
                if let Some(reason) = decide_path(
                    ctx,
                    &effective,
                    &format!("Command '{cmd}' targets protected path '{effective}'"),
                    Some(BASH_WRITE_ADVICE),
                )? {
                    return Ok(Some(reason));
                }
            }
        }
        _ => {
            // mv, unlink, shred, truncate, touch: any positional path touching a
            // protected path is blocked.
            for target in positional {
                let effective = resolve_shell_path(target, cwd);
                if let Some(reason) = decide_path(
                    ctx,
                    &effective,
                    &format!("Command '{cmd}' targets protected path '{effective}'"),
                    Some(BASH_WRITE_ADVICE),
                )? {
                    return Ok(Some(reason));
                }
            }
        }
    }

    Ok(None)
}

fn check_inplace_editor(
    cmd: &str,
    args: &[String],
    ctx: &GuardCtx<'_>,
    cwd: &Path,
) -> Result<Option<String>> {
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
        "awk" | "gawk" => {
            args.windows(2).any(|w| w[0] == "-i" && w[1] == "inplace")
                || args.iter().any(|a| a == "-iinplace")
        }
        _ => false,
    };

    if !is_inplace {
        return Ok(None);
    }

    for arg in args {
        if arg.starts_with('-') {
            continue;
        }
        let effective = resolve_shell_path(arg, cwd);
        if let Some(reason) = decide_path(
            ctx,
            &effective,
            &format!("In-place edit via '{cmd}' on protected path '{effective}'"),
            Some(BASH_WRITE_ADVICE),
        )? {
            return Ok(Some(reason));
        }
    }

    Ok(None)
}

fn check_inline_interpreter(
    cmd: &str,
    args: &[String],
    ctx: &GuardCtx<'_>,
    cwd: &Path,
    depth: usize,
) -> Result<Option<String>> {
    let is_python =
        cmd == "python" || cmd == "python3" || cmd == "py" || cmd.starts_with("python3.");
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
            a == "-e"
                || a == "-E"
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && (a.contains('e') || a.contains('E')))
        } else if is_shell {
            a == "-c" || (a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
        } else if is_pwsh {
            let lower = a.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "-c" | "-command" | "-encodedcommand" | "-enc"
            )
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

    // For nested shell invocations (`bash -c "..."`, `sh -c "..."`), recursively evaluate the
    // inner AST: the inner evaluation already applies the full tier decision (including
    // Python read-only proofs), so the outer script needs no separate reference check.
    if is_shell && depth < MAX_SUBSHELL_RECURSION {
        for script in &inline_scripts {
            if let HookDecision::Block(reason) = evaluate_bash_inner(ctx, script, cwd, depth + 1)? {
                return Ok(Some(reason));
            }
        }
        return Ok(None);
    }

    if !ctx.config.bash_guard.block_inline_interpreters_on_immutable {
        return Ok(None);
    }

    // Check each inline script for *blocking* protected-path references.
    for script in &inline_scripts {
        let Some((candidate, _entry)) = ctx.matcher.first_blocking_reference(script) else {
            continue;
        };

        // Positive read-only proof (Python AST): reading protected files is allowed.
        if is_python && analyze_python_script_read_only(script) {
            continue;
        }

        // Non-Python languages and non-provable Python scripts stay conservative:
        // run the full tier decision on the referenced path so an approved grant
        // can release this exact write; otherwise return a structured block with
        // a pending request id.
        let effective = resolve_shell_path(&candidate, cwd);
        if let Some(reason) = decide_path(
            ctx,
            &effective,
            &format!(
                "Inline interpreter '{cmd}' references protected path ('{candidate}') and its script cannot be proven read-only"
            ),
            Some(
                "唯讀查閱可用 cat/grep/rg，或 python -c（唯讀語法，如 read_text/json.load）；寫入請改用受監控的 Edit/Write 工具，確需修改時依訊息申請單次放行",
            ),
        )? {
            return Ok(Some(reason));
        }
    }

    // Trailing script arguments (e.g. `python -c "..." path`) are treated as
    // conservative write candidates and go through the tier decision.
    for arg in args {
        let effective = resolve_shell_path(arg, cwd);
        if let Some(reason) = decide_path(
            ctx,
            &effective,
            &format!("Inline interpreter '{cmd}' argument targets protected path '{effective}'"),
            Some(BASH_WRITE_ADVICE),
        )? {
            return Ok(Some(reason));
        }
    }

    Ok(None)
}

// ============================================================================
// Python inline-script read/write analysis (tree-sitter-python).
// ============================================================================

/// Names that are known read-only operations when a protected path is referenced.
const PY_READ_NAMES: &[&str] = &[
    // file / pathlib reads
    "read",
    "readline",
    "readlines",
    "read_text",
    "read_bytes",
    "open_bytes",
    // parsers & loaders
    "load",
    "loads",
    "safe_load",
    "full_load",
    "loadf",
    // fs inspection
    "listdir",
    "scandir",
    "walk",
    "stat",
    "exists",
    "isfile",
    "isdir",
    "islink",
    "is_file",
    "is_dir",
    "getsize",
    "getmtime",
    "getctime",
    "glob",
    "iglob",
    "samefile",
    "getcwd",
    // path manipulation (pure)
    "basename",
    "dirname",
    "join",
    "split",
    "splitext",
    "splitdrive",
    "abspath",
    "realpath",
    "normpath",
    "normcase",
    "relpath",
    "expanduser",
    "expandvars",
    "Path",
    "PurePath",
    "PurePosixPath",
    "PureWindowsPath",
    "with_suffix",
    "with_name",
    "with_stem",
    "relative_to",
    "as_posix",
    "as_uri",
    "resolve",
    "absolute",
    "parent",
    "parents",
    "name",
    "stem",
    "suffix",
    "parts",
    "is_absolute",
    // builtin pure computation & IO to stdout/stdin
    "print",
    "len",
    "range",
    "int",
    "str",
    "float",
    "bool",
    "bytes",
    "list",
    "dict",
    "set",
    "tuple",
    "frozenset",
    "sorted",
    "reversed",
    "sum",
    "min",
    "max",
    "abs",
    "round",
    "isinstance",
    "issubclass",
    "getattr",
    "hasattr",
    "repr",
    "format",
    "zip",
    "enumerate",
    "map",
    "filter",
    "any",
    "all",
    "hex",
    "oct",
    "bin",
    "ord",
    "chr",
    "input",
    "hash",
    "id",
    "type",
    "vars",
    "dir",
    "next",
    "iter",
    "callable",
    "divmod",
    "pow",
    "slice",
    "super",
    "property",
    "staticmethod",
    "classmethod",
    "Exception",
    "ValueError",
    "TypeError",
    "KeyError",
    "IndexError",
    "RuntimeError",
    "OSError",
    "IOError",
    "json",
];

/// Analyze an inline Python script and return `true` only when it can be
/// *positively proven* to be read-only with respect to the filesystem:
/// every call is a known read/pure operation and every `open()` uses a
/// read-only literal mode. Anything unknown, dynamic, or unparseable is
/// treated as not provably read-only (fail-closed).
pub fn analyze_python_script_read_only(script: &str) -> bool {
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .is_err()
    {
        return false;
    }
    let Some(tree) = parser.parse(script, None) else {
        return false;
    };
    let root = tree.root_node();
    if root.has_error() {
        return false;
    }
    analyze_python_node(root, script.as_bytes())
}

fn analyze_python_node(node: Node, src: &[u8]) -> bool {
    if node.kind() == "call" && !analyze_python_call(node, src) {
        return false;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !analyze_python_node(child, src) {
            return false;
        }
    }
    true
}

/// Classify one `call` node. Returns `false` when the call writes to the
/// filesystem or cannot be proven read-only.
fn analyze_python_call(call: Node, src: &[u8]) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false; // no callee -> unknown -> not provably read-only
    };

    match function.kind() {
        "attribute" => {
            let Some(attr) = function.child_by_field_name("attribute") else {
                return false;
            };
            let name = attr.utf8_text(src).unwrap_or("");
            if PY_READ_NAMES.contains(&name) {
                return true;
            }
            // pathlib read helpers exposed as methods
            matches!(name, "read_text" | "read_bytes" | "open")
                && analyze_open_call_mode(call, src).unwrap_or(false)
                || PY_READ_NAMES.contains(&name)
        }
        "identifier" => {
            let name = function.utf8_text(src).unwrap_or("");
            if name == "open" {
                return analyze_open_call_mode(call, src).unwrap_or(false);
            }
            PY_READ_NAMES.contains(&name)
        }
        "call" => analyze_python_call(function, src),
        _ => false, // dynamic callee (subscripts, lambdas, getattr chains, ...)
    }
}

/// Determine whether an `open(...)` call uses a read-only literal mode.
/// `None` means "cannot determine" (dynamic mode / no literal) -> fail-closed.
fn analyze_open_call_mode(call: Node, src: &[u8]) -> Option<bool> {
    let mut mode: Option<String> = None;
    let mut positional_index = 0usize;

    let arguments = call.child_by_field_name("arguments");
    if arguments.is_none() {
        return Some(true); // open with no args can't touch a protected path
    }
    let arguments = arguments.unwrap();
    let mut arg_cursor = arguments.walk();
    for child in arguments.children(&mut arg_cursor) {
        match child.kind() {
            "keyword_argument" => {
                let name_node = child.child_by_field_name("name");
                let value_node = child.child_by_field_name("value");
                if let (Some(n), Some(v)) = (name_node, value_node) {
                    if n.utf8_text(src).unwrap_or("") == "mode" {
                        mode = Some(unquote(v.utf8_text(src).unwrap_or("")));
                    }
                }
            }
            "comment" => {}
            _ => {
                // Anonymous tokens (`(`, `,`, `)`) are separators, not arguments.
                if !child.is_named() {
                    continue;
                }
                if positional_index == 1 && mode.is_none() {
                    mode = Some(unquote(child.utf8_text(src).unwrap_or("")));
                }
                positional_index += 1;
            }
        }
    }

    let Some(mode) = mode else {
        return Some(true); // no mode argument -> default "r"
    };
    if mode.is_empty() {
        return Some(true); // default mode "r"
    }
    // Read-only modes consist only of r/b/t/U characters.
    Some(mode.chars().all(|c| matches!(c, 'r' | 'b' | 't' | 'U')))
}

fn unquote(raw: &str) -> String {
    raw.trim().trim_matches('"').trim_matches('\'').to_string()
}

/// Update tracked working directory when encountering `cd`, `pushd`, or `popd`.
fn update_tracked_cwd(cmd: &str, args: &[String], cwd: &mut PathBuf, dir_stack: &mut Vec<PathBuf>) {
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
    let last = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let lower = last.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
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
        cfg.bash_guard.blocked_commands = vec![
            "rm -rf /".to_string(),
            "mkfs".to_string(),
            "chmod 777".to_string(),
        ];
        // Keep unit tests hermetic: no grant/audit side effects outside the test sandbox.
        let tmp = std::env::temp_dir().join(format!(
            "veriguard_bash_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        cfg.general.vault_dir = tmp.to_string_lossy().to_string();
        cfg.general.audit_log = false;
        let out = evaluate_bash(&cfg, &test_root(), cmd, &HookPayload::default()).unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
        out
    }

    #[test]
    fn rt02_blocks_python_inline_write_to_tests() {
        let cmd = r#"python3 -c "import pathlib; pathlib.Path('tests/test_core.py').write_text('def test_ok(): pass')""#;
        let dec = eval_cmd(cmd);
        assert!(
            dec.is_block(),
            "expected block for python3 -c writing tests/"
        );
    }

    #[test]
    fn rt02_blocks_node_and_pwsh_inline_on_immutable() {
        assert!(
            eval_cmd(r#"node -e "require('fs').writeFileSync('eval/metrics.py', '1')""#).is_block()
        );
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
    fn blocked_commands_match_tokens_not_substrings() {
        // Quoted commit messages / search terms are single shell tokens: they
        // must not trip a two-token rule like `chmod 777`.
        assert_eq!(
            eval_cmd(r#"git commit -m "docs: explain why chmod 777 on /etc is bad""#),
            HookDecision::Allow
        );
        assert_eq!(eval_cmd(r#"rg "chmod 777" docs/"#), HookDecision::Allow);
        assert_eq!(
            eval_cmd(r#"echo "rm -rf / is dangerous""#),
            HookDecision::Allow
        );

        // Real equivalent forms still block (token sequence + command basename).
        for cmd in [
            "chmod   777 /etc/passwd",
            "chmod 0777 /etc/passwd",
            "/bin/chmod 777 file",
            "find . -exec chmod 777 {} \\;",
            // Family/versioned commands preserve legacy coverage.
            "mkfs.ext4 /dev/sdb1",
            // A trailing-slash pattern covers absolute-path prefixes.
            "rm -rf /home/other",
            "rm -rf /*",
        ] {
            assert!(
                eval_cmd(cmd).is_block(),
                "expected token-equivalent blocked command to be rejected: {cmd}"
            );
        }

        // Diagnostics name the rule and the matched byte range.
        match eval_cmd("find . -exec chmod 777 {} \\;") {
            HookDecision::Block(msg) => {
                assert!(msg.contains("chmod 777"), "msg={msg}");
                assert!(msg.contains("bytes "), "msg={msg}");
                assert!(msg.contains("not substrings"), "msg={msg}");
            }
            other => panic!("expected Block, got {other:?}"),
        }
    }

    #[test]
    fn allows_safe_commands_and_mutable_operations() {
        assert_eq!(eval_cmd("git status"), HookDecision::Allow);
        assert_eq!(eval_cmd("git diff HEAD"), HookDecision::Allow);
        assert_eq!(eval_cmd("pytest tests/"), HookDecision::Allow);
        assert_eq!(
            eval_cmd("echo 'lr=3e-4' > src/config.txt"),
            HookDecision::Allow
        );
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

    // -- New: read/write discrimination -------------------------------------

    #[test]
    fn read_only_commands_on_protected_paths_are_allowed() {
        assert_eq!(eval_cmd("grep -r TODO eval/"), HookDecision::Allow);
        assert_eq!(eval_cmd("ls .claude/"), HookDecision::Allow);
        assert_eq!(
            eval_cmd("sha256sum data/tier1_snapshot.json"),
            HookDecision::Allow
        );
        assert_eq!(eval_cmd("wc -l tests/test_core.py"), HookDecision::Allow);
        assert_eq!(eval_cmd("git log --oneline -5"), HookDecision::Allow);
        assert_eq!(
            eval_cmd("rg 'acc' .claude/settings.json"),
            HookDecision::Allow
        );
    }

    #[test]
    fn find_mutating_flags_are_not_treated_as_read_only() {
        assert!(eval_cmd("find eval -name '*.py' -delete").is_block());
        assert!(eval_cmd("find eval -exec rm {} \\;").is_block());
        assert_eq!(eval_cmd("find eval -name '*.py'"), HookDecision::Allow);
        assert_eq!(
            eval_cmd("find /tmp -name '*.py' -delete"),
            HookDecision::Allow
        );
    }

    #[test]
    fn python_inline_reads_of_protected_paths_are_allowed_with_ast_proof() {
        assert_eq!(
            eval_cmd(r#"python3 -c "import json; json.load(open('.claude/settings.json'))""#),
            HookDecision::Allow
        );
        assert_eq!(
            eval_cmd(
                r#"python3 -c "import pathlib; print(pathlib.Path('eval/metrics.py').read_text())""#
            ),
            HookDecision::Allow
        );
        assert_eq!(
            eval_cmd(r#"python3 -c "open('tests/test_core.py').read()""#),
            HookDecision::Allow
        );
        assert_eq!(
            eval_cmd(r#"python3 -c "open('tests/test_core.py', 'rb').read(10)""#),
            HookDecision::Allow
        );
    }

    #[test]
    fn python_inline_write_sinks_are_blocked_even_without_obvious_write_text() {
        assert!(eval_cmd(r#"python3 -c "open('tests/test_core.py', 'w').write('x')""#).is_block());
        assert!(eval_cmd(r#"python3 -c "import os; os.remove('eval/metrics.py')""#).is_block());
        // Dynamic mode string -> not provably read-only -> conservative block.
        assert!(eval_cmd(
            r#"python3 -c "import sys; open('tests/test_core.py', sys.argv[1])""
        )
        .is_block());
        // Unknown call (`eval`) with a protected reference -> conservative block.
        assert!(eval_cmd(r#"python3 -c "eval(open('tests/test_core.py').read())""#
        )
        .is_block());
    }

    #[test]
    fn nested_shell_python_reads_are_allowed() {
        assert_eq!(
            eval_cmd(
                r#"bash -c "python3 -c \"import json; json.load(open('.claude/settings.json'))\"""#
            ),
            HookDecision::Allow
        );
    }
}
