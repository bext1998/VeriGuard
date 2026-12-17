use crate::config::{expand_tilde, Config};
use crate::policy::{
    enforce_protection_path_with_attempt, EnforceOutcome, ImmutableMatcher, ProtectionAttempt,
};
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
    if tree.root_node().has_error() {
        // ERROR/missing nodes mean the AST cannot be trusted for read/write
        // discrimination; fail closed instead of guessing.
        return Ok(HookDecision::Block(
            "VeriGuard could not reliably parse the bash command (tree-sitter ERROR or missing node); \
             failing closed. Rewrite the command with simpler, literal syntax."
                .to_string(),
        ));
    }

    let mut env: HashMap<String, String> = HashMap::new();
    // Seed the common path variables so `"$HOME/..."`/`"$PWD/..."` are
    // resolvable; any other unknown expansion is treated as dynamic/fail-closed.
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            env.insert("HOME".to_string(), home);
        }
    }
    #[cfg(windows)]
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            env.insert("USERPROFILE".to_string(), profile);
        }
    }
    env.insert(
        "PWD".to_string(),
        initial_cwd.to_string_lossy().into_owned(),
    );

    let mut state = WalkState {
        env,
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
/// Matching is token-based (never a raw substring) and only starts at
/// recognized command positions (`command_starts`), so text in arguments such
/// as `echo rm -rf /` cannot satisfy a rule. The first pattern token is
/// compared against the command basename with the same `.exe` normalization on
/// both sides, so absolute paths cannot bypass a rule.
///
/// `spans` holds the source byte range of each word (same length as `words`);
/// `depth` identifies whether those offsets belong to the top-level command or
/// a recursively analyzed nested shell script.
fn check_configured_blocked_commands(
    config: &Config,
    words: &[String],
    spans: &[(usize, usize)],
    command_starts: &[usize],
    depth: usize,
) -> Option<String> {
    let script_origin = if depth == 0 {
        "top-level script".to_string()
    } else {
        format!("nested inline script (depth {depth})")
    };
    for blocked in &config.bash_guard.blocked_commands {
        let pattern: Vec<&str> = blocked.split_whitespace().collect();
        if pattern.is_empty() {
            continue;
        }
        let Some(start) = find_blocked_token_sequence(words, &pattern, command_starts) else {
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
             at bytes {byte_start}..{byte_end} of the {script_origin}. Rules match contiguous shell tokens, not substrings."
        ));
    }
    None
}

/// Return the command-position index where `pattern` first matches.
fn find_blocked_token_sequence(
    words: &[String],
    pattern: &[&str],
    command_starts: &[usize],
) -> Option<usize> {
    if pattern.is_empty() {
        return None;
    }
    for &start in command_starts {
        if start + pattern.len() > words.len() {
            continue;
        }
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
        let expected = command_basename(expected);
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
        resolved_path: None,
        header,
        advice,
    };
    match enforce_protection_path_with_attempt(ctx.config, ctx.project_root, ctx.matcher, &attempt)?
    {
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
            if node_has_dynamic_semantics(child, src, env) {
                return Ok(Some(
                    "Bash redirection destination contains a shell expansion or ANSI-C quoting \
                     that VeriGuard cannot resolve statically; failing closed. Use a literal path."
                        .to_string(),
                ));
            }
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
/// Tools with output-file flags/operands must prove no write flag is present,
/// including attached short arguments such as GNU `sort -oOUTPUT`.
fn is_read_only_command(cmd: &str, args: &[String]) -> bool {
    if READ_ONLY_COMMANDS.contains(&cmd) {
        if cmd == "sort" && !sort_args_are_read_only(args) {
            return false;
        }
        if cmd == "tree" && tree_args_write_output(args) {
            return false;
        }
        if cmd == "uniq" && !uniq_args_are_read_only(args) {
            return false;
        }
        if cmd == "diff" && args.iter().any(|a| is_output_option(a)) {
            return false;
        }
        if matches!(cmd, "rg" | "ripgrep" | "ag" | "ack")
            && args.iter().any(|a| a == "--pre" || a.starts_with("--pre="))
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

fn is_output_option(arg: &str) -> bool {
    arg == "--output"
        || arg.starts_with("--output=")
        // GNU getopt_long accepts unambiguous abbreviations such as `--out=`.
        || arg.starts_with("--out=")
}

/// GNU sort writes to a file with `-o FILE`, attached `-oFILE`, bundled short
/// flags containing `o`, or `--output[=FILE]`. Anything that looks like an
/// output flag or an option that executes a program is not provably read-only.
fn sort_args_are_read_only(args: &[String]) -> bool {
    let mut options = true;
    for arg in args {
        if options && arg == "--" {
            options = false;
            continue;
        }
        if !options || !arg.starts_with('-') || arg == "-" {
            continue;
        }
        if arg.starts_with("--") {
            let name = arg.split('=').next().unwrap_or(arg);
            if is_output_option(arg) || name.starts_with("--out") || name == "--compress-program" {
                return false;
            }
            continue;
        }
        // Short-option cluster, e.g. `-uoFILE` can carry output attached to o.
        if arg[1..].contains('o') {
            return false;
        }
    }
    true
}

fn tree_args_write_output(args: &[String]) -> bool {
    let mut options = true;
    for arg in args {
        if options && arg == "--" {
            options = false;
            continue;
        }
        if !options || !arg.starts_with('-') || arg == "-" {
            continue;
        }
        if arg.starts_with("--") {
            if arg == "--output" || arg.starts_with("--output=") || arg.starts_with("--out=") {
                return true;
            }
            continue;
        }
        if arg[1..].contains('o') {
            return true;
        }
    }
    false
}

/// GNU uniq accepts `[INPUT [OUTPUT]]`; more than one positional operand writes
/// the second one. Options taking a value (`-f/-s/-w` and long equivalents) are
/// skipped so their values are not miscounted as operands.
fn uniq_args_are_read_only(args: &[String]) -> bool {
    let mut positional = 0usize;
    let mut options = true;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if options && arg == "--" {
            options = false;
            i += 1;
            continue;
        }
        if options && arg.starts_with('-') && arg != "-" {
            if arg.starts_with("--") {
                let name = arg.split('=').next().unwrap_or(arg);
                if matches!(name, "--skip-fields" | "--skip-chars" | "--check-chars")
                    && !arg.contains('=')
                {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            let cluster = &arg[1..];
            // Short options f/s/w consume an argument (attached or next token).
            let takes_next = cluster
                .chars()
                .last()
                .map(|c| matches!(c, 'f' | 's' | 'w'))
                .unwrap_or(false);
            i += if takes_next { 2 } else { 1 };
            continue;
        }
        positional += 1;
        if positional > 1 {
            return false;
        }
        i += 1;
    }
    true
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
    let mut dynamic: Vec<bool> = Vec::new();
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
            _ => {
                if child.is_named() {
                    // Preserve empty quoted arguments: dropping them changes the
                    // argument positions of every following token.
                    words.push(resolve_node_text(child, src, env));
                    word_spans.push((child.start_byte(), child.end_byte()));
                    dynamic.push(node_has_dynamic_semantics(child, src, env));
                }
            }
        }
    }

    if words.is_empty() {
        return Ok(None);
    }

    check_command_words(
        CommandTokens {
            words: &words,
            spans: &word_spans,
            dynamic: &dynamic,
        },
        ctx,
        cwd,
        dir_stack,
        depth,
        0,
    )
}

/// Whether a shell command is *provably* read-only at the top level: every
/// resolved command must be on the read-only allowlist with non-mutating
/// flags, with no output redirection, heredoc, or unknown/dynamic command.
/// Used only to avoid recording audit activity for read-only shell turns; an
/// unparseable/unknown command conservatively returns false (auditable).
pub fn command_is_provably_read_only(command: &str) -> bool {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return true;
    }
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        return false;
    }
    let Some(tree) = parser.parse(trimmed, None) else {
        return false;
    };
    if tree.root_node().has_error() {
        return false;
    }
    let mut env: HashMap<String, String> = HashMap::new();
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            env.insert("HOME".to_string(), home);
        }
    }
    #[cfg(windows)]
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            env.insert("USERPROFILE".to_string(), profile);
        }
    }
    node_is_provably_read_only(tree.root_node(), trimmed.as_bytes(), &mut env)
}

fn node_is_provably_read_only(node: Node, src: &[u8], env: &mut HashMap<String, String>) -> bool {
    match node.kind() {
        "heredoc_redirect" => return false,
        "file_redirect" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                let text = child.utf8_text(src).unwrap_or("");
                if matches!(text, ">" | ">>" | "&>" | ">|" | "&>>" | "<>") {
                    return false;
                }
            }
        }
        "command" => {
            let mut words: Vec<String> = Vec::new();
            let mut dynamic: Vec<bool> = Vec::new();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                match child.kind() {
                    "variable_assignment" => record_variable_assignment(child, src, env),
                    "file_redirect" | "heredoc_redirect" => {}
                    _ => {
                        if child.is_named() {
                            words.push(resolve_node_text(child, src, env));
                            dynamic.push(node_has_dynamic_semantics(child, src, env));
                        }
                    }
                }
            }
            if !words.is_empty() {
                let wrapped = find_wrapped_command(&words);
                if wrapped.error.is_some() || wrapped.env_split_string {
                    return false;
                }
                if !wrapped.query_only && wrapped.index < words.len() {
                    if dynamic.get(wrapped.index).copied().unwrap_or(false) {
                        return false;
                    }
                    let cmd = command_basename(&words[wrapped.index]);
                    let args = &words[wrapped.index + 1..];
                    if !is_read_only_command(&cmd, args) {
                        return false;
                    }
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !node_is_provably_read_only(child, src, env) {
            return false;
        }
    }
    true
}

// ============================================================================
// Windows PowerShell tool semantics (conservative, fail-closed analysis)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum PsToken {
    Word {
        text: String,
        dynamic: bool,
        quoted: bool,
    },
    Op(String),
}

impl PsToken {
    fn is_op(&self, expected: &str) -> bool {
        matches!(self, PsToken::Op(op) if op == expected)
    }

    fn word(&self) -> Option<(&str, bool, bool)> {
        match self {
            PsToken::Word {
                text,
                dynamic,
                quoted,
            } => Some((text.as_str(), *dynamic, *quoted)),
            PsToken::Op(_) => None,
        }
    }
}

fn ps_flush_word(
    tokens: &mut Vec<PsToken>,
    word: &mut String,
    dynamic: &mut bool,
    quoted: &mut bool,
    has_word: &mut bool,
) {
    if *has_word {
        tokens.push(PsToken::Word {
            text: std::mem::take(word),
            dynamic: *dynamic,
            quoted: *quoted,
        });
    }
    *dynamic = false;
    *quoted = false;
    *has_word = false;
}

fn tokenize_powershell(command: &str) -> std::result::Result<Vec<PsToken>, String> {
    // PowerShell accepts en-dash / em-dash / horizontal-bar as parameter
    // dashes; normalize them to ASCII '-' before parsing.
    let normalized_command: String = command
        .chars()
        .map(|c| {
            if matches!(c, '\u{2013}' | '\u{2014}' | '\u{2015}') {
                '-'
            } else {
                c
            }
        })
        .collect();
    let chars: Vec<char> = normalized_command.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut dynamic = false;
    let mut quoted = false;
    let mut has_word = false;

    while i < n {
        let c = chars[i];
        if c == '\r' {
            i += 1;
            continue;
        }
        if c == '\n' {
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            tokens.push(PsToken::Op(";".to_string()));
            i += 1;
            continue;
        }
        if c == ' ' || c == '\t' {
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            i += 1;
            continue;
        }
        if c == '#' && !has_word {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '\'' {
            has_word = true;
            quoted = true;
            i += 1;
            let mut closed = false;
            while i < n {
                let d = chars[i];
                if d == '\'' {
                    if i + 1 < n && chars[i + 1] == '\'' {
                        word.push('\'');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    word.push(d);
                    i += 1;
                }
            }
            if !closed {
                return Err("unterminated single-quoted string".to_string());
            }
            continue;
        }
        if c == '"' {
            has_word = true;
            quoted = true;
            i += 1;
            let mut closed = false;
            while i < n {
                let d = chars[i];
                if d == '`' {
                    if i + 1 < n {
                        let next = chars[i + 1];
                        if next == '\n' {
                            i += 2;
                            continue;
                        }
                        if next == '\r' {
                            i += 2;
                            if i < n && chars[i] == '\n' {
                                i += 1;
                            }
                            continue;
                        }
                        word.push(next);
                        i += 2;
                    } else {
                        return Err("dangling backtick escape in double-quoted string".to_string());
                    }
                    continue;
                }
                if d == '$' {
                    dynamic = true;
                    word.push(d);
                    i += 1;
                    continue;
                }
                if d == '"' {
                    if i + 1 < n && chars[i + 1] == '"' {
                        word.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    word.push(d);
                    i += 1;
                }
            }
            if !closed {
                return Err("unterminated double-quoted string".to_string());
            }
            continue;
        }
        if c == '`' {
            if i + 1 < n {
                let next = chars[i + 1];
                if next == '\n' {
                    i += 2;
                    continue;
                }
                if next == '\r' {
                    i += 2;
                    if i < n && chars[i] == '\n' {
                        i += 1;
                    }
                    continue;
                }
                has_word = true;
                word.push(next);
                i += 2;
                continue;
            }
            return Err("dangling backtick escape".to_string());
        }
        if c == '@'
            && i + 1 < n
            && (chars[i + 1] == '\'' || chars[i + 1] == '"')
            && i + 2 < n
            && (chars[i + 2] == '\n' || chars[i + 2] == '\r')
        {
            let quote = chars[i + 1];
            let mut j = i + 3;
            if chars[i + 2] == '\r' && j < n && chars[j] == '\n' {
                j += 1;
            }
            let mut content = String::new();
            let mut closed = false;
            let mut at_line_start = true;
            while j < n {
                if at_line_start && chars[j] == quote && j + 1 < n && chars[j + 1] == '@' {
                    j += 2;
                    closed = true;
                    break;
                }
                if chars[j] == '\n' {
                    at_line_start = true;
                } else {
                    at_line_start = false;
                    if quote == '"' && chars[j] == '$' {
                        dynamic = true;
                    }
                }
                content.push(chars[j]);
                j += 1;
            }
            if !closed {
                return Err("unterminated PowerShell here-string".to_string());
            }
            has_word = true;
            quoted = true;
            word.push_str(&content);
            i = j;
            continue;
        }
        if c == ';' {
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            tokens.push(PsToken::Op(";".to_string()));
            i += 1;
            continue;
        }
        if c == ',' {
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            tokens.push(PsToken::Op(",".to_string()));
            i += 1;
            continue;
        }
        if c == '|' {
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            if i + 1 < n && chars[i + 1] == '|' {
                tokens.push(PsToken::Op("||".to_string()));
                i += 2;
            } else {
                tokens.push(PsToken::Op("|".to_string()));
                i += 1;
            }
            continue;
        }
        if c == '&' {
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            if i + 1 < n && chars[i + 1] == '&' {
                tokens.push(PsToken::Op("&&".to_string()));
                i += 2;
            } else {
                tokens.push(PsToken::Op("&".to_string()));
                i += 1;
            }
            continue;
        }
        if matches!(c, '{' | '}' | '(' | ')') {
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            tokens.push(PsToken::Op(c.to_string()));
            i += 1;
            continue;
        }
        if c == '=' {
            if has_word && word.starts_with('-') {
                word.push('=');
                i += 1;
                continue;
            }
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            tokens.push(PsToken::Op("=".to_string()));
            i += 1;
            continue;
        }
        if !has_word
            && matches!(c, '*' | '1' | '2' | '3' | '4' | '5' | '6')
            && i + 1 < n
            && chars[i + 1] == '>'
        {
            i += 1;
            if i + 1 < n && chars[i + 1] == '&' {
                i += 2;
                if i < n && (chars[i].is_ascii_digit() || chars[i] == '*') {
                    i += 1;
                }
                tokens.push(PsToken::Op(">&".to_string()));
                continue;
            }
            if i + 1 < n && chars[i + 1] == '>' {
                tokens.push(PsToken::Op(">>".to_string()));
                i += 2;
            } else {
                tokens.push(PsToken::Op(">".to_string()));
                i += 1;
            }
            continue;
        }
        if c == '>' {
            ps_flush_word(
                &mut tokens,
                &mut word,
                &mut dynamic,
                &mut quoted,
                &mut has_word,
            );
            if i + 1 < n && chars[i + 1] == '&' {
                i += 2;
                if i < n && (chars[i].is_ascii_digit() || chars[i] == '*') {
                    i += 1;
                }
                tokens.push(PsToken::Op(">&".to_string()));
                continue;
            }
            if i + 1 < n && chars[i + 1] == '>' {
                tokens.push(PsToken::Op(">>".to_string()));
                i += 2;
            } else {
                tokens.push(PsToken::Op(">".to_string()));
                i += 1;
            }
            continue;
        }
        if c == '<' {
            return Err("unsupported PowerShell input-redirection operator '<'".to_string());
        }
        if c == '$' || c == '@' {
            dynamic = true;
        }
        has_word = true;
        word.push(c);
        i += 1;
    }
    ps_flush_word(
        &mut tokens,
        &mut word,
        &mut dynamic,
        &mut quoted,
        &mut has_word,
    );
    Ok(tokens)
}

fn ps_cmdlet_key(word: &str) -> String {
    let lower = word
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    // PowerShell accepts both / and \ in executable paths. Normalize the
    // basename (case-insensitively) and strip common executable extensions so
    // full-path nested shells cannot evade detection.
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(lower.as_str());
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stripped) = base.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    base.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PsWriteKind {
    Remove,
    Move,
    Copy,
    Rename,
    Other,
}

fn ps_write_cmdlet(key: &str) -> Option<(&'static str, PsWriteKind)> {
    Some(match key {
        "set-content" | "sc" => ("set-content", PsWriteKind::Other),
        "add-content" | "ac" => ("add-content", PsWriteKind::Other),
        "clear-content" | "clc" => ("clear-content", PsWriteKind::Other),
        "out-file" => ("out-file", PsWriteKind::Other),
        "remove-item" | "ri" | "rm" | "del" | "erase" | "rd" | "rmdir" => {
            ("remove-item", PsWriteKind::Remove)
        }
        "move-item" | "mi" | "mv" | "move" => ("move-item", PsWriteKind::Move),
        "copy-item" | "cpi" | "cp" | "copy" => ("copy-item", PsWriteKind::Copy),
        "new-item" | "ni" => ("new-item", PsWriteKind::Other),
        "rename-item" | "rni" | "ren" => ("rename-item", PsWriteKind::Rename),
        "set-item" | "si" => ("set-item", PsWriteKind::Other),
        "export-csv" => ("export-csv", PsWriteKind::Other),
        "tee-object" | "tee" => ("tee-object", PsWriteKind::Other),
        _ => return None,
    })
}

fn ps_unsafe_cmdlet(key: &str) -> bool {
    matches!(
        key,
        "invoke-expression"
            | "iex"
            | "invoke-command"
            | "icm"
            | "start-process"
            | "saps"
            | "start-job"
            | "sajb"
            | "set-alias"
            | "sal"
            | "new-alias"
            | "nal"
            | "add-type"
    )
}

fn ps_is_location_cmdlet(key: &str) -> bool {
    matches!(
        key,
        "set-location"
            | "cd"
            | "chdir"
            | "sl"
            | "push-location"
            | "pushd"
            | "pop-location"
            | "popd"
    )
}

fn ps_is_control_keyword(key: &str) -> bool {
    matches!(
        key,
        "if" | "else"
            | "elseif"
            | "for"
            | "foreach"
            | "while"
            | "do"
            | "switch"
            | "try"
            | "catch"
            | "finally"
            | "function"
            | "param"
            | "return"
            | "break"
            | "continue"
            | "throw"
            | "begin"
            | "process"
            | "end"
    )
}

fn ps_is_read_only_cmdlet(key: &str) -> bool {
    matches!(
        key,
        "get-content"
            | "gc"
            | "cat"
            | "type"
            | "get-childitem"
            | "gci"
            | "ls"
            | "dir"
            | "get-item"
            | "gi"
            | "get-itemproperty"
            | "gp"
            | "get-location"
            | "gl"
            | "pwd"
            | "get-filehash"
            | "get-help"
            | "help"
            | "get-command"
            | "gcm"
            | "get-member"
            | "gm"
            | "get-variable"
            | "gv"
            | "get-process"
            | "gps"
            | "ps"
            | "get-service"
            | "gsv"
            | "get-date"
            | "get-module"
            | "gmo"
            | "get-psdrive"
            | "get-acl"
            | "get-host"
            | "get-culture"
            | "get-uiculture"
            | "get-executionpolicy"
            | "get-random"
            | "test-path"
            | "resolve-path"
            | "rvpa"
            | "join-path"
            | "split-path"
            | "convertfrom-json"
            | "convertto-json"
            | "select-object"
            | "select"
            | "select-string"
            | "sls"
            | "where-object"
            | "where"
            | "?"
            | "measure-object"
            | "measure"
            | "sort-object"
            | "sort"
            | "group-object"
            | "group"
            | "compare-object"
            | "compare"
            | "diff"
            | "foreach-object"
            | "%"
            | "foreach"
            | "format-table"
            | "ft"
            | "format-list"
            | "fl"
            | "format-wide"
            | "fw"
            | "format-custom"
            | "out-string"
            | "out-null"
            | "write-output"
            | "write"
            | "echo"
            | "write-host"
            | "write-verbose"
            | "write-debug"
            | "write-warning"
            | "write-information"
            | "get-unique"
            | "gu"
    ) || ps_is_control_keyword(key)
}

fn ps_git_args_read_only(args: &[PsToken]) -> bool {
    let mut skip_next = false;
    for token in args {
        let Some((text, _, _)) = token.word() else {
            continue;
        };
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(text, "-C" | "-c" | "--git-dir" | "--work-tree") {
            skip_next = true;
            continue;
        }
        if text.starts_with('-') {
            if text == "--version" || text == "--help" {
                return true;
            }
            continue;
        }
        return GIT_READ_SUBCOMMANDS.contains(&text.to_ascii_lowercase().as_str());
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PsParamKind {
    TargetPath,
    TargetDestination,
    TargetName,
    Value,
    Switch,
}

fn ps_param_kind(given: &str) -> std::result::Result<PsParamKind, String> {
    let given = given.trim().to_ascii_lowercase();
    if given.is_empty() {
        return Err("empty PowerShell parameter name".to_string());
    }
    const TABLE: &[(&str, PsParamKind)] = &[
        ("path", PsParamKind::TargetPath),
        ("literalpath", PsParamKind::TargetPath),
        ("filepath", PsParamKind::TargetPath),
        ("destination", PsParamKind::TargetDestination),
        ("name", PsParamKind::TargetName),
        ("newname", PsParamKind::TargetName),
        ("value", PsParamKind::Value),
        ("encoding", PsParamKind::Value),
        ("itemtype", PsParamKind::Value),
        ("type", PsParamKind::Value),
        ("filter", PsParamKind::Value),
        ("include", PsParamKind::Value),
        ("exclude", PsParamKind::Value),
        ("credential", PsParamKind::Value),
        ("stream", PsParamKind::Value),
        ("delimiter", PsParamKind::Value),
        ("width", PsParamKind::Value),
        ("inputobject", PsParamKind::Value),
        ("property", PsParamKind::Value),
        ("algorithm", PsParamKind::Value),
        ("erroraction", PsParamKind::Value),
        ("warningaction", PsParamKind::Value),
        ("informationaction", PsParamKind::Value),
        ("errorvariable", PsParamKind::Value),
        ("warningvariable", PsParamKind::Value),
        ("outvariable", PsParamKind::Value),
        ("pipelinevariable", PsParamKind::Value),
        ("force", PsParamKind::Switch),
        ("recurse", PsParamKind::Switch),
        ("append", PsParamKind::Switch),
        ("passthru", PsParamKind::Switch),
        ("confirm", PsParamKind::Switch),
        ("whatif", PsParamKind::Switch),
        ("verbose", PsParamKind::Switch),
        ("debug", PsParamKind::Switch),
        ("nonewline", PsParamKind::Switch),
        ("noclobber", PsParamKind::Switch),
        ("notypeinformation", PsParamKind::Switch),
        ("container", PsParamKind::Switch),
        ("leaf", PsParamKind::Switch),
    ];
    if let Some((_, kind)) = TABLE.iter().find(|(name, _)| *name == given) {
        return Ok(*kind);
    }
    let matches: Vec<PsParamKind> = TABLE
        .iter()
        .filter(|(name, _)| given.len() >= 2 && name.starts_with(&given))
        .map(|(_, kind)| *kind)
        .collect();
    if matches.len() == 1 {
        return Ok(matches[0]);
    }
    Err(format!(
        "unsupported or ambiguous PowerShell parameter '-{given}'"
    ))
}

#[derive(Debug, Clone)]
struct PsWriteOp {
    cmdlet: String,
    kind: PsWriteKind,
    /// Targets are resolved absolute forward-slash paths against the tracked cwd.
    targets: Vec<String>,
    recursive: bool,
}

#[derive(Debug, Clone)]
struct PsAnalysis {
    writes: Vec<PsWriteOp>,
    unknown_invocations: Vec<(String, PathBuf, bool, Vec<PsToken>)>,
    /// Word sequence of every command at a command position, for shared
    /// configured blocked_commands / dangerous Git checks.
    invocations: Vec<Vec<String>>,
    read_only: bool,
}

fn ps_collect_args(tokens: &[PsToken], start: usize) -> Vec<PsToken> {
    let mut args = Vec::new();
    let mut depth = 0i32;
    let mut i = start;
    while i < tokens.len() {
        match &tokens[i] {
            PsToken::Op(op)
                if depth == 0 && matches!(op.as_str(), "|" | ";" | "||" | "&&" | "}" | ")") =>
            {
                break;
            }
            PsToken::Op(op) if op == "{" || op == "(" => {
                depth += 1;
                args.push(tokens[i].clone());
            }
            PsToken::Op(op) if op == "}" || op == ")" => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                args.push(tokens[i].clone());
            }
            _ => args.push(tokens[i].clone()),
        }
        i += 1;
    }
    args
}

fn ps_invocation_words(cmd: &str, args: &[PsToken]) -> Vec<String> {
    let mut words = vec![cmd.to_string()];
    for token in args {
        if let PsToken::Word { text, .. } = token {
            words.push(text.clone());
        }
    }
    words
}

fn ps_is_drive_relative(raw: &str) -> bool {
    let mut text = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    let lower = text.to_ascii_lowercase();
    if let Some(idx) = lower.find("filesystem::") {
        text = text[idx + "filesystem::".len()..].to_string();
    }
    let bytes = text.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || !matches!(bytes[2], b'/' | b'\\'))
}

fn ps_validate_write_target(raw: &str) -> std::result::Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("PowerShell write target is empty".to_string());
    }
    if ps_is_drive_relative(trimmed) {
        return Err(format!(
            "PowerShell drive-relative path `{trimmed}` cannot be resolved statically; failing closed"
        ));
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | ','))
    {
        return Err(format!(
            "PowerShell write target `{trimmed}` contains wildcard/array syntax and cannot be verified statically; failing closed"
        ));
    }
    if trimmed.contains('$') || trimmed.contains('`') || trimmed.starts_with('@') {
        return Err(format!(
            "PowerShell write target `{trimmed}` contains a variable/expression and cannot be resolved statically"
        ));
    }
    Ok(())
}

fn ps_location_target(args: &[PsToken]) -> std::result::Result<String, String> {
    let mut target: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match &args[i] {
            PsToken::Op(op) if op == "," => {
                return Err(
                    "PowerShell Set-Location array targets are not supported statically"
                        .to_string(),
                );
            }
            PsToken::Op(op) if op == "{" || op == "(" => {
                return Err(
                    "PowerShell Set-Location expression target cannot be verified statically"
                        .to_string(),
                );
            }
            PsToken::Op(_) => {
                i += 1;
                continue;
            }
            PsToken::Word {
                text,
                dynamic,
                quoted: _,
            } => {
                if text.starts_with('-') && text != "-" {
                    let raw = &text[1..];
                    let (given, inline) = match raw.split_once(':').or_else(|| raw.split_once('='))
                    {
                        Some((name, value)) => (name, Some(value.to_string())),
                        None => (raw, None),
                    };
                    let lname = given.to_ascii_lowercase();
                    match lname.as_str() {
                        "path" | "literalpath" | "lp" | "pspath" => {
                            let mut value = inline;
                            if value.is_none() {
                                i += 1;
                                if i >= args.len() {
                                    return Err(format!(
                                        "PowerShell parameter -{given} is missing its value"
                                    ));
                                }
                                match &args[i] {
                                    PsToken::Word {
                                        text: val,
                                        dynamic: dyn_flag,
                                        ..
                                    } => {
                                        if *dyn_flag {
                                            return Err(
                                                "PowerShell Set-Location target is dynamic and cannot be resolved statically"
                                                    .to_string(),
                                            );
                                        }
                                        value = Some(val.clone());
                                    }
                                    _ => {
                                        return Err(format!(
                                            "PowerShell parameter -{given} has an unsupported value"
                                        ));
                                    }
                                }
                            }
                            if target.is_some() {
                                return Err(
                                    "multiple PowerShell Set-Location targets are not supported"
                                        .to_string(),
                                );
                            }
                            let value = value.unwrap_or_default();
                            ps_validate_write_target(&value)?;
                            target = Some(value);
                        }
                        "passthru" | "usetransaction" => {}
                        _ => {
                            return Err(format!(
                                "unsupported PowerShell Set-Location parameter '-{given}'"
                            ));
                        }
                    }
                } else {
                    if target.is_some() {
                        return Err("multiple PowerShell Set-Location targets are not supported"
                            .to_string());
                    }
                    if *dynamic {
                        return Err(
                            "PowerShell Set-Location target is dynamic and cannot be resolved statically"
                                .to_string(),
                        );
                    }
                    ps_validate_write_target(text)?;
                    target = Some(text.clone());
                }
            }
        }
        i += 1;
    }
    target
        .ok_or_else(|| "PowerShell Set-Location is missing a literal target directory".to_string())
}

fn ps_target_is_absolute(raw: &str) -> bool {
    let mut text = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    let lower = text.to_ascii_lowercase();
    if let Some(idx) = lower.find("filesystem::") {
        text = text[idx + "filesystem::".len()..].to_string();
    }
    if text.starts_with('/') || text.starts_with("\\\\") {
        return true;
    }
    let bytes = text.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

fn ps_is_nested_shell(key: &str) -> bool {
    matches!(
        key,
        "pwsh" | "powershell" | "cmd" | "bash" | "sh" | "zsh" | "dash" | "ksh" | "csh" | "fish"
    )
}

fn ps_has_shell_exec_flag(args: &[PsToken]) -> bool {
    args.iter().any(|token| {
        token.word().is_some_and(|(word, _, _)| {
            let lower = word
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            let bare = lower.trim_start_matches(['-', '/']);
            let key = bare.split([':', '=']).next().unwrap_or(bare);
            matches!(key, "command" | "c")
        })
    })
}

fn ps_resolve_target(
    raw: &str,
    cwd: &Path,
    cwd_uncertain: bool,
) -> std::result::Result<String, String> {
    ps_validate_write_target(raw)?;
    if cwd_uncertain && !ps_target_is_absolute(raw) {
        return Err(format!(
            "PowerShell cwd cannot be proven after a conditional/script-block location change; relative target `{raw}` cannot be resolved statically"
        ));
    }
    normalize_powershell_target(raw, cwd)
}

fn ps_write_targets(
    canonical: &str,
    args: &[PsToken],
) -> std::result::Result<(Vec<String>, Vec<String>, bool), String> {
    let mut path_values: Vec<String> = Vec::new();
    let mut destination_values: Vec<(String, bool)> = Vec::new();
    let mut name_values: Vec<String> = Vec::new();
    let mut positionals: Vec<(String, bool)> = Vec::new();
    let mut recursive = false;
    let mut i = 0usize;

    while i < args.len() {
        match &args[i] {
            PsToken::Op(op) if op == "," => {
                return Err(
                    "PowerShell comma-separated array write arguments cannot be verified statically; failing closed"
                        .to_string(),
                );
            }
            PsToken::Op(op) if op == "=" => {
                i += 1;
            }
            PsToken::Op(op) if op == "{" || op == "(" => {
                return Err(
                    "PowerShell write argument contains an expression/script block that cannot be verified statically"
                        .to_string(),
                );
            }
            PsToken::Word {
                text,
                dynamic,
                quoted: _,
            } => {
                if text.starts_with('-') && text != "-" {
                    let raw = &text[1..];
                    let (given, inline) = match raw.split_once(':').or_else(|| raw.split_once('='))
                    {
                        Some((name, value)) => (name, Some(value.to_string())),
                        None => (raw, None),
                    };
                    let kind = ps_param_kind(given)?;
                    let mut value: Option<(String, bool)> = inline.map(|v| {
                        (
                            v.clone(),
                            v.contains('$') || v.contains('`') || v.starts_with('@'),
                        )
                    });
                    if kind == PsParamKind::Switch {
                        let lname = given.to_ascii_lowercase();
                        if lname.len() >= 2 && "recurse".starts_with(&lname) {
                            recursive = true;
                        }
                    } else if value.is_none() {
                        i += 1;
                        if i >= args.len() {
                            return Err(format!(
                                "PowerShell parameter -{given} is missing its value"
                            ));
                        }
                        match &args[i] {
                            PsToken::Word {
                                text: val,
                                dynamic: dyn_flag,
                                ..
                            } => {
                                value = Some((val.clone(), *dyn_flag));
                            }
                            PsToken::Op(op) if op == "{" || op == "(" => {
                                return Err(
                                    "PowerShell parameter value is an expression/script block that cannot be verified statically"
                                        .to_string(),
                                );
                            }
                            _ => {
                                return Err(format!(
                                    "PowerShell parameter -{given} has an unsupported value"
                                ));
                            }
                        }
                    }
                    if let Some((val, dyn_flag)) = value {
                        match kind {
                            PsParamKind::TargetPath => {
                                if dyn_flag {
                                    return Err(
                                        "PowerShell write target cannot be resolved statically"
                                            .to_string(),
                                    );
                                }
                                ps_validate_write_target(&val)?;
                                path_values.push(val);
                            }
                            PsParamKind::TargetDestination => {
                                destination_values.push((val, dyn_flag));
                            }
                            PsParamKind::TargetName => {
                                if dyn_flag {
                                    return Err(
                                        "PowerShell write target cannot be resolved statically"
                                            .to_string(),
                                    );
                                }
                                ps_validate_write_target(&val)?;
                                name_values.push(val);
                            }
                            PsParamKind::Value => {}
                            PsParamKind::Switch => {}
                        }
                    }
                    i += 1;
                } else {
                    positionals.push((text.clone(), *dynamic));
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    let mut targets: Vec<String> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    let mut add_target = |raw: &str, dyn_flag: bool| -> std::result::Result<(), String> {
        if dyn_flag || raw.contains('$') || raw.contains('`') || raw.starts_with('@') {
            return Err(
                "PowerShell write target contains a variable/expression and cannot be resolved statically"
                    .to_string(),
            );
        }
        ps_validate_write_target(raw)?;
        targets.push(raw.to_string());
        Ok(())
    };
    let push_source = |sources: &mut Vec<String>,
                       raw: &str,
                       dyn_flag: bool|
     -> std::result::Result<(), String> {
        if dyn_flag || raw.contains('$') || raw.contains('`') || raw.starts_with('@') {
            return Err(
                "PowerShell source path contains a variable/expression and cannot be resolved statically"
                    .to_string(),
            );
        }
        ps_validate_write_target(raw)?;
        sources.push(raw.to_string());
        Ok(())
    };

    match canonical {
        "remove-item" => {
            for value in &path_values {
                add_target(value, false)?;
            }
            for (value, dyn_flag) in &positionals {
                add_target(value, *dyn_flag)?;
            }
        }
        "move-item" => {
            for value in &path_values {
                add_target(value, false)?;
                push_source(&mut sources, value, false)?;
            }
            for (value, dyn_flag) in &destination_values {
                add_target(value, *dyn_flag)?;
            }
            for (value, dyn_flag) in &positionals {
                add_target(value, *dyn_flag)?;
            }
            if destination_values.is_empty() {
                if positionals.len() >= 2 {
                    for (value, dyn_flag) in &positionals[..positionals.len() - 1] {
                        push_source(&mut sources, value, *dyn_flag)?;
                    }
                } else if positionals.len() == 1 && path_values.is_empty() {
                    return Err(
                        "PowerShell Move-Item source/destination cannot be resolved statically"
                            .to_string(),
                    );
                }
            } else {
                for (value, dyn_flag) in &positionals {
                    push_source(&mut sources, value, *dyn_flag)?;
                }
            }
        }
        "copy-item" => {
            for value in &path_values {
                push_source(&mut sources, value, false)?;
            }
            for (value, dyn_flag) in &destination_values {
                add_target(value, *dyn_flag)?;
            }
            if destination_values.is_empty() {
                if let Some((value, dyn_flag)) = positionals.last() {
                    if positionals.len() >= 2 || !path_values.is_empty() {
                        add_target(value, *dyn_flag)?;
                    } else {
                        return Err(
                            "PowerShell Copy-Item destination cannot be resolved statically"
                                .to_string(),
                        );
                    }
                } else {
                    return Err(
                        "PowerShell Copy-Item destination cannot be resolved statically"
                            .to_string(),
                    );
                }
            }
            if positionals.len() >= 2 {
                for (value, dyn_flag) in &positionals[..positionals.len() - 1] {
                    push_source(&mut sources, value, *dyn_flag)?;
                }
            } else if !positionals.is_empty() && !destination_values.is_empty() {
                for (value, dyn_flag) in &positionals {
                    push_source(&mut sources, value, *dyn_flag)?;
                }
            }
        }
        "rename-item" => {
            let (source, new_name) = match (
                path_values.is_empty(),
                positionals.as_slice(),
                name_values.as_slice(),
            ) {
                (false, [], [name]) => (path_values[0].clone(), name.clone()),
                (false, [(name, false)], []) => (path_values[0].clone(), name.clone()),
                (false, [], []) => {
                    return Err(
                        "PowerShell Rename-Item requires a literal -NewName destination"
                            .to_string(),
                    );
                }
                (true, [(source, false), (name, false)], []) => (source.clone(), name.clone()),
                _ => {
                    return Err(
                        "PowerShell Rename-Item source/NewName cannot be verified statically"
                            .to_string(),
                    );
                }
            };
            add_target(&source, false)?;
            if new_name.contains('/') || new_name.contains('\\') {
                return Err(
                    "PowerShell Rename-Item -NewName must be a plain file name; cross-directory destinations are not accepted statically"
                        .to_string(),
                );
            }
            add_target(&new_name, false)?;
            let source_norm = source.replace('\\', "/");
            let parent = source_norm
                .rsplit_once('/')
                .map(|(p, _)| p.to_string())
                .unwrap_or_default();
            let dest = if parent.is_empty() {
                new_name.clone()
            } else {
                format!("{parent}/{new_name}")
            };
            add_target(&dest, false)?;
        }
        "new-item" => {
            let mut base_paths: Vec<String> = path_values.clone();
            if base_paths.is_empty() {
                if let Some((value, dyn_flag)) = positionals.first() {
                    if *dyn_flag {
                        return Err(
                            "PowerShell write target cannot be resolved statically".to_string()
                        );
                    }
                    base_paths.push(value.clone());
                }
            }
            if name_values.is_empty() {
                for value in &base_paths {
                    add_target(value, false)?;
                }
            } else {
                for name in &name_values {
                    if base_paths.is_empty() {
                        add_target(name, false)?;
                    } else {
                        for base in &base_paths {
                            let combined = format!(
                                "{}/{}",
                                base.trim_end_matches(['/', '\\']),
                                name.trim_start_matches(['/', '\\'])
                            );
                            add_target(&combined, false)?;
                        }
                    }
                }
            }
        }
        _ => {
            for value in &path_values {
                add_target(value, false)?;
            }
            if canonical == "tee-object" {
                for (value, dyn_flag) in &positionals {
                    add_target(value, *dyn_flag)?;
                }
            } else if let Some((value, dyn_flag)) = positionals.first() {
                add_target(value, *dyn_flag)?;
            }
        }
    }

    if targets.is_empty() {
        return Err(format!(
            "PowerShell write cmdlet `{canonical}` has no resolvable target path"
        ));
    }
    Ok((targets, sources, recursive))
}

fn ps_analyze(command: &str, initial_cwd: &Path) -> std::result::Result<PsAnalysis, String> {
    let tokens = tokenize_powershell(command)?;
    let mut writes = Vec::new();
    let mut unknown_invocations = Vec::new();
    let mut invocations = Vec::new();
    let mut read_only = true;
    let mut command_pos = true;
    let mut call_operator_command = false;
    let mut depth = 0i32;
    let mut current_cwd = initial_cwd.to_path_buf();
    let mut dir_stack: Vec<PathBuf> = Vec::new();
    let mut cwd_uncertain = false;
    let mut i = 0usize;

    while i < tokens.len() {
        match &tokens[i] {
            PsToken::Op(op) => {
                match op.as_str() {
                    "{" | "(" => {
                        depth += 1;
                        command_pos = true;
                        call_operator_command = false;
                    }
                    "}" | ")" => {
                        if depth == 0 {
                            return Err("unbalanced PowerShell braces/parentheses".to_string());
                        }
                        depth -= 1;
                        command_pos = false;
                        call_operator_command = false;
                    }
                    ">" | ">>" => {
                        if i + 1 >= tokens.len() {
                            return Err(
                                "PowerShell redirection is missing a target path".to_string()
                            );
                        }
                        match &tokens[i + 1] {
                            PsToken::Word { text, dynamic, .. } => {
                                if *dynamic {
                                    return Err(
                                        "PowerShell redirection target cannot be resolved statically"
                                            .to_string(),
                                    );
                                }
                                let resolved =
                                    ps_resolve_target(text, &current_cwd, cwd_uncertain)?;
                                writes.push(PsWriteOp {
                                    cmdlet: "redirection".to_string(),
                                    kind: PsWriteKind::Other,
                                    targets: vec![resolved],
                                    recursive: false,
                                });
                                read_only = false;
                                i += 2;
                                command_pos = false;
                                call_operator_command = false;
                                continue;
                            }
                            _ => {
                                return Err("PowerShell redirection target is not a literal path"
                                    .to_string());
                            }
                        }
                    }
                    ">&" => {
                        command_pos = false;
                        call_operator_command = false;
                    }
                    "&" => {
                        if i + 1 >= tokens.len() {
                            return Err(
                                "PowerShell call operator '&' is missing a command".to_string()
                            );
                        }
                        if let Some((_, true, _)) = tokens[i + 1].word() {
                            return Err(
                                "PowerShell call operator target is dynamic and cannot be verified statically"
                                    .to_string(),
                            );
                        }
                        read_only = false;
                        command_pos = true;
                        call_operator_command = true;
                    }
                    ";" | "|" | "||" | "&&" | "=" => {
                        command_pos = true;
                        call_operator_command = false;
                    }
                    "," => {
                        command_pos = false;
                        call_operator_command = false;
                    }
                    _ => {
                        command_pos = false;
                        call_operator_command = false;
                    }
                }
                i += 1;
            }
            PsToken::Word {
                text,
                dynamic,
                quoted,
            } => {
                if text.contains("$(") || text.contains("@(") {
                    return Err(
                        "PowerShell subexpression inside a string/argument cannot be verified statically"
                            .to_string(),
                    );
                }
                if (text == "$" || text == "@") && i + 1 < tokens.len() && tokens[i + 1].is_op("(")
                {
                    return Err(
                        "PowerShell subexpression cannot be verified statically".to_string()
                    );
                }
                let followed_by_paren = i + 1 < tokens.len() && tokens[i + 1].is_op("(");
                if followed_by_paren {
                    let key = ps_cmdlet_key(text);
                    let control_paren = command_pos
                        && !*quoted
                        && !*dynamic
                        && matches!(
                            key.as_str(),
                            "if" | "elseif"
                                | "while"
                                | "for"
                                | "foreach"
                                | "switch"
                                | "catch"
                                | "function"
                                | "param"
                        );
                    if !control_paren {
                        return Err(format!(
                            "PowerShell method/expression call `{text}(...)` cannot be verified statically"
                        ));
                    }
                }
                if !command_pos && !call_operator_command {
                    i += 1;
                    continue;
                }
                if !call_operator_command && i + 1 < tokens.len() && tokens[i + 1].is_op("=") {
                    command_pos = false;
                    i += 1;
                    continue;
                }
                if !call_operator_command && (text == "." || ps_cmdlet_key(text) == ".") {
                    return Err(
                        "PowerShell dot-source/call operator '.' cannot be verified statically"
                            .to_string(),
                    );
                }
                if !call_operator_command && (text.starts_with('[') && text.contains("::")) {
                    return Err(
                        "PowerShell .NET method invocation cannot be verified statically"
                            .to_string(),
                    );
                }
                if call_operator_command {
                    call_operator_command = false;
                    if *dynamic {
                        return Err(
                            "PowerShell call operator target is dynamic and cannot be verified statically"
                                .to_string(),
                        );
                    }
                } else if *quoted
                    || *dynamic
                    || text.starts_with('$')
                    || text.starts_with('@')
                    || text.starts_with('-')
                    || text.chars().next().is_some_and(|c| c.is_ascii_digit())
                {
                    command_pos = false;
                    i += 1;
                    continue;
                }
                let key = ps_cmdlet_key(text);
                let args = ps_collect_args(&tokens, i + 1);
                if ps_is_nested_shell(&key) {
                    if cwd_uncertain {
                        return Err(
                            "PowerShell nested shell invocation after an uncertain cwd cannot be verified statically"
                                .to_string(),
                        );
                    }
                    return Err(format!(
                        "PowerShell nested shell invocation `{text}` cannot be verified statically; failing closed"
                    ));
                }
                let recognized_command = ps_is_location_cmdlet(&key)
                    || ps_unsafe_cmdlet(&key)
                    || ps_write_cmdlet(&key).is_some()
                    || ps_is_read_only_cmdlet(&key)
                    || key == "git";
                if ps_has_shell_exec_flag(&args) && !recognized_command {
                    return Err(format!(
                        "PowerShell executable `{text}` with shell-like execution flag cannot be verified statically; failing closed"
                    ));
                }
                if ps_is_location_cmdlet(&key) {
                    if depth > 0 {
                        // A location change inside an if/else/loop/try/script
                        // block/function must not be assumed to affect later
                        // top-level statements; mark cwd uncertain so later
                        // relative targets fail closed.
                        cwd_uncertain = true;
                        read_only = false;
                        command_pos = false;
                        i += 1;
                        continue;
                    }
                    if cwd_uncertain {
                        return Err(
                            "PowerShell cwd is uncertain; location changes cannot be tracked statically"
                                .to_string(),
                        );
                    }
                    let is_push = matches!(key.as_str(), "push-location" | "pushd");
                    let is_pop = matches!(key.as_str(), "pop-location" | "popd");
                    if is_pop {
                        if args.iter().any(|t| t.word().is_some()) {
                            return Err(
                                "PowerShell Pop-Location arguments cannot be verified statically"
                                    .to_string(),
                            );
                        }
                        let Some(prev) = dir_stack.pop() else {
                            return Err(
                                "PowerShell Pop-Location has no tracked location stack; failing closed"
                                    .to_string(),
                            );
                        };
                        current_cwd = prev;
                    } else {
                        let raw_target = ps_location_target(&args)?;
                        let resolved = ps_resolve_target(&raw_target, &current_cwd, false)?;
                        if !Path::new(&resolved).is_dir() {
                            return Err(format!(
                                "PowerShell location target `{raw_target}` cannot be proven to be an existing directory"
                            ));
                        }
                        if is_push {
                            dir_stack.push(current_cwd.clone());
                        }
                        current_cwd = PathBuf::from(resolved);
                    }
                    command_pos = false;
                    i += 1;
                    continue;
                }
                invocations.push(ps_invocation_words(text, &args));
                if ps_unsafe_cmdlet(&key) {
                    return Err(format!(
                        "PowerShell cmdlet `{text}` can execute dynamic code and cannot be verified statically"
                    ));
                }
                if let Some((canonical, kind)) = ps_write_cmdlet(&key) {
                    let (raw_targets, raw_sources, recursive) = ps_write_targets(canonical, &args)?;
                    let mut targets = Vec::with_capacity(raw_targets.len());
                    for raw in &raw_targets {
                        targets.push(ps_resolve_target(raw, &current_cwd, cwd_uncertain)?);
                    }
                    let mut source_paths = Vec::new();
                    for raw in &raw_sources {
                        source_paths.push(ps_resolve_target(raw, &current_cwd, cwd_uncertain)?);
                    }
                    if matches!(kind, PsWriteKind::Copy | PsWriteKind::Move)
                        && !source_paths.is_empty()
                    {
                        let source_names: Vec<String> = source_paths
                            .iter()
                            .filter_map(|source| {
                                Path::new(source)
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                            })
                            .collect();
                        let mut derived = Vec::new();
                        for target in &targets {
                            if Path::new(target).is_dir() {
                                for name in &source_names {
                                    let candidate =
                                        format!("{}/{}", target.trim_end_matches('/'), name);
                                    if !targets.contains(&candidate)
                                        && !derived.contains(&candidate)
                                    {
                                        derived.push(candidate);
                                    }
                                }
                            }
                        }
                        targets.extend(derived);
                    }
                    writes.push(PsWriteOp {
                        cmdlet: text.clone(),
                        kind,
                        targets,
                        recursive,
                    });
                    read_only = false;
                    command_pos = false;
                    i += 1;
                    continue;
                }
                if ps_is_read_only_cmdlet(&key) {
                    if ps_is_control_keyword(&key)
                        && args.iter().any(|token| {
                            token.word().is_some_and(|(word, _, _)| {
                                ps_is_location_cmdlet(&ps_cmdlet_key(word))
                            })
                        })
                    {
                        // A no-brace conditional/loop statement such as
                        // `if ($false) Set-Location src` can change cwd only
                        // when executed; later relative targets must fail closed.
                        cwd_uncertain = true;
                        read_only = false;
                    }
                    command_pos = false;
                    i += 1;
                    continue;
                }
                if key == "git" && ps_git_args_read_only(&args) {
                    command_pos = false;
                    i += 1;
                    continue;
                }
                unknown_invocations.push((text.clone(), current_cwd.clone(), cwd_uncertain, args));
                read_only = false;
                command_pos = false;
                i += 1;
            }
        }
    }
    if depth != 0 {
        return Err("unbalanced PowerShell braces/parentheses".to_string());
    }
    if !writes.is_empty() || !unknown_invocations.is_empty() {
        read_only = false;
    }
    Ok(PsAnalysis {
        writes,
        unknown_invocations,
        invocations,
        read_only,
    })
}

/// Whether a PowerShell command is provably read-only under the conservative
/// allowlist; anything unknown/uncertain returns false (possible write).
pub fn powershell_command_is_provably_read_only(command: &str) -> bool {
    ps_analyze(command, Path::new("."))
        .map(|a| a.read_only)
        .unwrap_or(false)
}

/// Resolve provable PowerShell write targets for snapshot / grant finalization.
/// Unparseable or uncertain commands return a fail-closed error.
pub fn powershell_write_targets(command: &str, cwd: &Path) -> Result<Vec<String>> {
    let analysis = ps_analyze(command, cwd).map_err(VeriGuardError::BashGuard)?;
    let mut targets = Vec::new();
    for write in analysis.writes {
        for target in write.targets {
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    Ok(targets)
}

fn normalize_powershell_target(raw: &str, cwd: &Path) -> std::result::Result<String, String> {
    if ps_is_drive_relative(raw) {
        return Err(format!(
            "PowerShell drive-relative path `{raw}` cannot be resolved statically; failing closed"
        ));
    }
    let mut text = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    let lower = text.to_ascii_lowercase();
    if let Some(idx) = lower.find("filesystem::") {
        text = text[idx + "filesystem::".len()..].to_string();
    }
    let converted = text.replace('\\', "/");
    Ok(crate::policy::normalize_path(&converted, cwd)
        .to_string_lossy()
        .replace('\\', "/"))
}

fn decide_path_deferred(
    ctx: &GuardCtx<'_>,
    effective: &str,
    header: &str,
    advice: Option<&str>,
) -> Result<Option<String>> {
    let attempt = ProtectionAttempt {
        tool: ctx.tool,
        session_id: ctx.session_id,
        raw_path: effective,
        resolved_path: None,
        header,
        advice,
    };
    match crate::policy::enforce_protection_path_deferred(
        ctx.config,
        ctx.project_root,
        ctx.matcher,
        &attempt,
    )? {
        EnforceOutcome::Block(reason) => Ok(Some(reason)),
        _ => Ok(None),
    }
}

/// Evaluate a Claude Code Windows PowerShell tool command with conservative
/// read-only/write discrimination and protected-path enforcement.
pub fn evaluate_powershell(
    config: &Config,
    project_root: &Path,
    command: &str,
    payload: &HookPayload,
) -> Result<HookDecision> {
    if command.trim().is_empty() {
        return Ok(HookDecision::Allow);
    }
    let matcher = ImmutableMatcher::new(config, project_root)?;
    let initial_cwd = payload
        .cwd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|cwd| crate::policy::normalize_path(cwd, project_root))
        .unwrap_or_else(|| crate::policy::normalize_lexical(project_root));
    let analysis = match ps_analyze(command, &initial_cwd) {
        Ok(analysis) => analysis,
        Err(reason) => {
            return Ok(HookDecision::Block(format!(
                "PowerShell command rejected (fail-closed): {reason}."
            )));
        }
    };
    let ctx = GuardCtx {
        config,
        matcher: &matcher,
        project_root,
        tool: payload.tool_name.as_deref().unwrap_or("PowerShell"),
        session_id: payload.session_id.as_deref(),
    };

    // Approval token is a floor secret for shell commands too.
    let command_lower = command.to_ascii_lowercase();
    let token_path = crate::grants::approve_token_path(config, project_root)
        .to_string_lossy()
        .replace('\\', "/");
    if command_lower.contains("approve.token")
        || (!token_path.is_empty() && command.replace('\\', "/").contains(&token_path))
    {
        return Ok(HookDecision::Block(
            "The VeriGuard human approval token is a protected secret and cannot be read or \
             referenced by PowerShell commands. Ask the human to approve outside the agent."
                .to_string(),
        ));
    }

    // Share Bash's configured blocked_commands and dangerous Git rules.
    for words in &analysis.invocations {
        let spans = vec![(0usize, 0usize); words.len()];
        if let Some(reason) = check_configured_blocked_commands(config, words, &spans, &[0], 0) {
            return Ok(HookDecision::Block(reason));
        }
        if let Some(first) = words.first() {
            if ps_cmdlet_key(first) == "git" {
                if let Some(reason) = check_high_risk_git(&words[1..]) {
                    return Ok(HookDecision::Block(reason));
                }
            }
        }
    }

    let advice = "PowerShell 寫入受保護路徑已被攔截；請改用受監控的 Edit/Write 工具，或依上方指令申請單次放行。";
    for write in &analysis.writes {
        for effective in &write.targets {
            if effective.is_empty() {
                continue;
            }
            let header = format!(
                "PowerShell '{}' is writing to protected path '{}'",
                write.cmdlet, effective
            );
            if let Some(reason) = decide_path_deferred(&ctx, effective, &header, Some(advice))? {
                return Ok(HookDecision::Block(reason));
            }
            if matches!(
                write.kind,
                PsWriteKind::Remove | PsWriteKind::Move | PsWriteKind::Rename
            ) && ctx.matcher.is_project_root_or_git(effective)
            {
                return Ok(HookDecision::Block(format!(
                    "PowerShell '{}' deleting/moving the project root or .git is blocked.",
                    write.cmdlet
                )));
            }
            let target_path = Path::new(effective);
            if write.recursive || target_path.is_dir() {
                if let Some(pattern) = ctx.matcher.directory_intersects_blocking_rule(effective) {
                    return Ok(HookDecision::Block(format!(
                        "PowerShell '{}' targets directory '{}' which may affect protected rules (rule `{}`); failing closed.",
                        write.cmdlet, effective, pattern
                    )));
                }
            }
        }
    }

    // Unknown commands cannot be proven read-only. They are allowed only when
    // they do not reference a protected path; activity is recorded as possible
    // write by the caller.
    for (cmd, cwd, cwd_uncertain, args) in &analysis.unknown_invocations {
        if *cwd_uncertain
            && args.iter().any(|token| {
                token
                    .word()
                    .is_some_and(|(text, _, _)| !text.starts_with('-'))
            })
        {
            return Ok(HookDecision::Block(format!(
                "PowerShell command `{cmd}` follows an uncertain cwd change and cannot be verified statically; failing closed."
            )));
        }
        for token in args {
            let Some((text, dynamic, _)) = token.word() else {
                continue;
            };
            if dynamic && !text.contains('/') && !text.contains('\\') {
                continue;
            }
            let mut candidates = vec![text.to_string()];
            candidates.extend(
                text.split(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '\'' | '"'
                                | ','
                                | ';'
                                | '('
                                | ')'
                                | '{'
                                | '}'
                                | '['
                                | ']'
                                | '='
                                | '|'
                                | '&'
                        )
                })
                .map(str::to_string),
            );
            for candidate in candidates {
                let candidate = candidate.trim();
                if candidate.is_empty()
                    || candidate.starts_with('-')
                    || candidate.starts_with('$')
                    || candidate.starts_with('@')
                {
                    continue;
                }
                let effective = match normalize_powershell_target(candidate, cwd) {
                    Ok(effective) => effective,
                    Err(reason) => {
                        return Ok(HookDecision::Block(format!(
                            "PowerShell command `{cmd}` references an unresolvable path: {reason}"
                        )));
                    }
                };
                if effective.is_empty() {
                    continue;
                }
                if let Some((_, entry)) = ctx.matcher.match_protection(&effective) {
                    if entry.blocking() {
                        return Ok(HookDecision::Block(format!(
                            "PowerShell command `{cmd}` cannot be proven read-only and references \
                             protected path `{effective}`; failing closed."
                        )));
                    }
                }
            }
        }
    }

    Ok(HookDecision::Allow)
}

/// A resolved command's tokens plus source spans and dynamic-expansion flags.
struct CommandTokens<'a> {
    words: &'a [String],
    spans: &'a [(usize, usize)],
    dynamic: &'a [bool],
}

/// Analyze one resolved command (already in token form). Used for top-level
/// commands and for `find -exec/-ok` subcommands.
fn check_command_words(
    tokens: CommandTokens<'_>,
    ctx: &GuardCtx<'_>,
    cwd: &mut PathBuf,
    dir_stack: &mut Vec<PathBuf>,
    depth: usize,
    find_depth: usize,
) -> Result<Option<String>> {
    let CommandTokens {
        words,
        spans: word_spans,
        dynamic,
    } = tokens;
    let wrapped = find_wrapped_command(words);
    if let Some(error) = wrapped.error {
        return Ok(Some(error));
    }
    // GNU `env -S/--split-string` reparses its argument as a command line; the
    // resulting command is not represented in our token list, so fail closed.
    if wrapped.env_split_string {
        return Ok(Some(
            "`env -S`/`--split-string` (including short-flag clusters such as \
             `-iS`/`-0S`) reparses its argument as a shell command line and cannot \
             be analyzed statically; failing closed."
                .to_string(),
        ));
    }
    let idx = wrapped.index;
    if wrapped.query_only || idx >= words.len() {
        return Ok(None);
    }

    // Configured rules only match at recognized command positions (the wrapper
    // itself or the wrapped command), never at arbitrary argument positions.
    let mut starts = vec![0usize];
    if idx != 0 {
        starts.push(idx);
    }
    if let Some(blocked) =
        check_configured_blocked_commands(ctx.config, words, word_spans, &starts, depth)
    {
        return Ok(Some(blocked));
    }

    let cmd = command_basename(&words[idx]);
    let args = &words[idx + 1..];
    let arg_spans = &word_spans[idx + 1..];
    let dynamic_args = &dynamic[idx + 1..];

    // The human approval token is a floor secret: no shell command may read or
    // reference it, even through a read-only command such as cat/head/grep.
    if command_references_approve_token(ctx, words) {
        return Ok(Some(
            "The VeriGuard human approval token is a protected secret and cannot be read or \
             referenced by shell commands (cat/head/tail/less/grep/python/…). Ask the human to \
             approve outside the agent."
                .to_string(),
        ));
    }

    // Agents must not self-approve from the shell. The CLI itself enforces a
    // TTY/token gate, but shell execution of approve/revoke is blocked outright.
    if cmd == "veriguard" && is_veriguard_approval_invocation(args) {
        return Ok(Some(
            "Agents must not run `veriguard approve` or `veriguard grants revoke` from the \
             shell. Ask a human to approve it outside the agent (interactive TTY or protected \
             approval token)."
                .to_string(),
        ));
    }

    // xargs appends stdin-derived arguments/flags after the static command
    // line, so only an explicit read-only allowlist may run under it. This
    // check must precede the normal read-only fast path: `xargs find .` looks
    // read-only statically but stdin can append `-delete`.
    if wrapped.via_xargs && !is_xargs_safe_command(&cmd) {
        return Ok(Some(format!(
            "'xargs' appends unreviewed arguments to '{cmd}', which is not on the static \
             xargs read-only allowlist; failing closed. Use an explicit, literal command \
             that does not rely on xargs-appended flags or paths."
        )));
    }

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
            if dynamic_args.iter().any(|is_dynamic| *is_dynamic) {
                return Ok(Some(
                    "Destructive 'find' contains an argument that VeriGuard cannot resolve \
                     statically (shell expansion/command substitution); failing closed."
                        .to_string(),
                ));
            }
            for root_arg in find_search_roots(args) {
                let effective = resolve_shell_path(&root_arg, cwd);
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
            // Hand each `-exec/-ok` subcommand to the normal high-risk checks.
            if let Some(reason) = check_find_exec_commands(
                args,
                arg_spans,
                dynamic_args,
                ctx,
                cwd,
                depth,
                find_depth,
            )? {
                return Ok(Some(reason));
            }
        }
        return Ok(None);
    }

    // 0.6 File-mutating commands with arguments we cannot resolve statically
    //     (unknown `$VAR`, `$(...)`, ANSI-C strings) are fail-closed.
    if is_dynamic_path_command(&cmd) && dynamic_args.iter().any(|is_dynamic| *is_dynamic) {
        return Ok(Some(format!(
            "Command '{cmd}' contains an argument that VeriGuard cannot resolve statically \
             (shell expansion, command substitution, or ANSI-C quoting); failing closed. \
             Rewrite it with literal paths."
        )));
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
    if let Some(reason) = check_inline_interpreter(&cmd, args, dynamic_args, ctx, cwd, depth)? {
        return Ok(Some(reason));
    }

    Ok(None)
}

fn is_dynamic_path_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "rm" | "mv"
            | "cp"
            | "ln"
            | "install"
            | "touch"
            | "truncate"
            | "shred"
            | "unlink"
            | "dd"
            | "tee"
            | "chmod"
            | "chown"
            | "sed"
            | "perl"
            | "awk"
            | "find"
    )
}

/// Commands that are safe to receive xargs-appended arguments: pure
/// read/print/stat operations whose option grammar cannot write files or
/// execute another program. Flag-sensitive tools (`find`, `sort`, `diff`,
/// `tree`, `rg --pre`, editors, git, interpreters, …) are deliberately absent.
const XARGS_SAFE_COMMANDS: &[&str] = &[
    "echo",
    "printf",
    "wc",
    "basename",
    "dirname",
    "stat",
    "ls",
    "head",
    "tail",
    "cat",
    "grep",
    "egrep",
    "fgrep",
    "cut",
    "comm",
    "column",
    "fold",
    "nl",
    "rev",
    "tac",
    "cmp",
    "uniq",
    "tr",
    "jq",
    "true",
    "false",
    "test",
    "sha256sum",
    "md5sum",
    "shasum",
    "cksum",
    "realpath",
    "readlink",
    "pwd",
    "which",
    "type",
];

fn is_xargs_safe_command(cmd: &str) -> bool {
    XARGS_SAFE_COMMANDS.contains(&cmd)
}

fn command_references_approve_token(ctx: &GuardCtx<'_>, words: &[String]) -> bool {
    let token = crate::grants::approve_token_path(ctx.config, ctx.project_root);
    let token_fwd = token.to_string_lossy().replace('\\', "/");
    words.iter().any(|word| {
        let lower = word.to_ascii_lowercase();
        let forward = word.replace('\\', "/");
        lower.contains("approve.token") || (!token_fwd.is_empty() && forward.contains(&token_fwd))
    })
}

fn script_references_approval_secret(script: &str) -> bool {
    let lower = script.to_ascii_lowercase();
    lower.contains("approve.token")
        || lower.contains("approve-token")
        || (lower.contains("veriguard")
            && (lower.contains("approve")
                || (lower.contains("grants") && lower.contains("revoke"))))
}

fn veriguard_subcommand(args: &[String]) -> Option<&str> {
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--config" | "--project-root" | "--format" => index += 2,
            _ if arg.starts_with("--config=")
                || arg.starts_with("--project-root=")
                || arg.starts_with("--format=") =>
            {
                index += 1;
            }
            _ if arg.starts_with('-') => index += 1,
            _ => return Some(arg),
        }
    }
    None
}

fn is_veriguard_approval_invocation(args: &[String]) -> bool {
    match veriguard_subcommand(args) {
        Some("approve") => true,
        Some("grants") => {
            let Some(position) = args.iter().position(|arg| arg == "grants") else {
                return false;
            };
            let mut index = position + 1;
            while index < args.len() {
                let arg = args[index].as_str();
                match arg {
                    "--config" | "--project-root" | "--format" => index += 2,
                    _ if arg.starts_with('-') => index += 1,
                    _ => return arg == "revoke",
                }
            }
            false
        }
        _ => false,
    }
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Skip the flags/arguments belonging to `sudo`, returning the next token index.
fn skip_sudo_args(words: &[String], mut idx: usize) -> usize {
    while idx < words.len() {
        let word = &words[idx];
        if word == "--" {
            return idx + 1;
        }
        if word.starts_with("--") {
            let name = word.split('=').next().unwrap_or(word);
            let takes_arg = matches!(
                name,
                "--user"
                    | "--group"
                    | "--prompt"
                    | "--chdir"
                    | "--host"
                    | "--other-user"
                    | "--role"
                    | "--type"
                    | "--command-timeout"
                    | "--close-from"
                    | "--chroot"
            );
            idx += if takes_arg && !word.contains('=') {
                2
            } else {
                1
            };
            continue;
        }
        if word.starts_with('-') && word.len() > 1 {
            let mut takes_next = false;
            let mut chars = word[1..].chars().peekable();
            while let Some(flag) = chars.next() {
                if matches!(
                    flag,
                    'u' | 'g' | 'p' | 'C' | 'h' | 'U' | 'r' | 't' | 'T' | 'R' | 'D'
                ) {
                    takes_next = chars.peek().is_none();
                    break;
                }
            }
            idx += if takes_next { 2 } else { 1 };
            continue;
        }
        if is_env_assignment(word) {
            idx += 1;
            continue;
        }
        break;
    }
    idx
}

/// Parse only the `env` flag/assignment region. Returns the next token index and
/// whether that region uses `-S`/`--split-string` (including short clusters such
/// as `-iS`/`-0S`). Downstream command flags are never inspected here.
fn skip_env_args(words: &[String], mut idx: usize) -> (usize, bool) {
    let mut split_string = false;
    while idx < words.len() {
        let word = &words[idx];
        if word == "--" {
            return (idx + 1, split_string);
        }
        if word.starts_with("--") {
            if word == "--split-string" || word.starts_with("--split-string=") {
                split_string = true;
            }
            let name = word.split('=').next().unwrap_or(word);
            let takes_arg = matches!(name, "--unset" | "--chdir" | "--split-string" | "--argv0");
            idx += if takes_arg && !word.contains('=') {
                2
            } else {
                1
            };
            continue;
        }
        if word.starts_with('-') && word.len() > 1 {
            let mut takes_next = false;
            let mut chars = word[1..].chars().peekable();
            while let Some(flag) = chars.next() {
                if flag == 'S' {
                    split_string = true;
                }
                if matches!(flag, 'u' | 'C' | 'S') {
                    takes_next = chars.peek().is_none();
                    break;
                }
            }
            idx += if takes_next { 2 } else { 1 };
            continue;
        }
        if is_env_assignment(word) {
            idx += 1;
            continue;
        }
        break;
    }
    (idx, split_string)
}

/// Skip `xargs`'s own options. Unknown options are rejected (fail-closed)
/// because a misparsed option could hide the executed command.
fn skip_xargs_args(words: &[String], mut idx: usize) -> std::result::Result<usize, String> {
    while idx < words.len() {
        let word = &words[idx];
        if word == "--" {
            return Ok(idx + 1);
        }
        if word.starts_with("--") {
            let (name, has_value) = match word.split_once('=') {
                Some((name, _)) => (name, true),
                None => (word.as_str(), false),
            };
            let known = matches!(
                name,
                "--null"
                    | "--interactive"
                    | "--no-run-if-empty"
                    | "--verbose"
                    | "--exit"
                    | "--open-tty"
                    | "--show-limits"
                    | "--help"
                    | "--version"
                    | "--arg-file"
                    | "--delimiter"
                    | "--eof"
                    | "--replace"
                    | "--max-lines"
                    | "--max-args"
                    | "--max-procs"
                    | "--max-chars"
                    | "--process-slot-var"
            );
            if !known {
                return Err(format!(
                    "'xargs {word}' uses an option VeriGuard cannot analyze; failing closed"
                ));
            }
            if matches!(name, "--eof" | "--max-lines") && !has_value {
                return Err(format!(
                    "'xargs {word}' has an ambiguous optional value; failing closed"
                ));
            }
            let required_arg = matches!(
                name,
                "--arg-file"
                    | "--delimiter"
                    | "--max-args"
                    | "--max-procs"
                    | "--max-chars"
                    | "--process-slot-var"
            );
            if required_arg && !has_value {
                if idx + 1 >= words.len() {
                    return Err(format!(
                        "'xargs {word}' is missing its required value; failing closed"
                    ));
                }
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        if word.starts_with('-') && word.len() > 1 {
            let mut takes_next = false;
            let mut chars = word[1..].chars().peekable();
            while let Some(flag) = chars.next() {
                match flag {
                    '0' | 'o' | 'p' | 'r' | 't' | 'x' => continue,
                    'a' | 'd' | 'E' | 'I' | 'n' | 'P' | 's' => {
                        takes_next = chars.peek().is_none();
                        break;
                    }
                    // `-e` has an optional EOF string; a bare -e is ambiguous
                    // (could swallow the command), so fail closed.
                    'e' => {
                        if chars.peek().is_some() {
                            break;
                        }
                        return Err(format!(
                            "'xargs {word}' has an ambiguous optional EOF value; failing closed"
                        ));
                    }
                    // Optional arguments: attached only, never consume the next token.
                    'i' | 'l' => break,
                    _ => {
                        return Err(format!(
                            "'xargs {word}' uses an option VeriGuard cannot analyze; failing closed"
                        ));
                    }
                }
            }
            if takes_next {
                if idx + 1 >= words.len() {
                    return Err(format!(
                        "'xargs {word}' is missing its required value; failing closed"
                    ));
                }
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        break;
    }
    Ok(idx)
}

fn skip_time_args(words: &[String], mut idx: usize) -> usize {
    while idx < words.len() {
        match words[idx].as_str() {
            "--" => return idx + 1,
            "-o" | "--output" => idx += 2,
            _ if words[idx].starts_with('-') => idx += 1,
            _ => break,
        }
    }
    idx
}

struct WrappedCommand {
    index: usize,
    query_only: bool,
    via_xargs: bool,
    env_split_string: bool,
    error: Option<String>,
}

/// Resolve leading wrappers using each command's own flag grammar.
fn find_wrapped_command(words: &[String]) -> WrappedCommand {
    let mut idx = 0usize;
    let mut via_xargs = false;
    while idx < words.len() {
        let base = command_basename(&words[idx]);
        match base.as_str() {
            "sudo" => {
                idx = skip_sudo_args(words, idx + 1);
            }
            "env" => {
                let (next, split_string) = skip_env_args(words, idx + 1);
                if split_string {
                    return WrappedCommand {
                        index: next,
                        query_only: false,
                        via_xargs,
                        env_split_string: true,
                        error: None,
                    };
                }
                idx = next;
            }
            "xargs" => match skip_xargs_args(words, idx + 1) {
                Ok(next) => {
                    idx = next;
                    via_xargs = true;
                }
                Err(error) => {
                    return WrappedCommand {
                        index: idx,
                        query_only: false,
                        via_xargs,
                        env_split_string: false,
                        error: Some(error),
                    };
                }
            },
            "command" => {
                idx += 1;
                let mut query_only = false;
                while idx < words.len() {
                    match words[idx].as_str() {
                        "--" => {
                            idx += 1;
                            break;
                        }
                        "-v" | "-V" => {
                            query_only = true;
                            idx += 1;
                        }
                        "-p" => idx += 1,
                        flag if flag.starts_with('-') => idx += 1,
                        _ => break,
                    }
                }
                if query_only {
                    return WrappedCommand {
                        index: words.len(),
                        query_only: true,
                        via_xargs,
                        env_split_string: false,
                        error: None,
                    };
                }
            }
            "nohup" => {
                idx += 1;
                while idx < words.len() && matches!(words[idx].as_str(), "--help" | "--version") {
                    idx += 1;
                }
            }
            "time" => {
                idx = skip_time_args(words, idx + 1);
            }
            _ => break,
        }
    }
    WrappedCommand {
        index: idx,
        query_only: false,
        via_xargs,
        env_split_string: false,
        error: None,
    }
}

/// Return the starting points of a `find` expression. Global options (`-H`,
/// `-L`, `-P`, `-D debugopts`, `-Olevel`) are skipped; the first expression token
/// starts with `-`, `(`, `!`, or `)`. If no explicit root is present, the
/// current working directory (the shell's effective CWD, tracked through `cd`)
/// is used.
fn find_search_roots(args: &[String]) -> Vec<String> {
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-H" | "-L" | "-P" => index += 1,
            "-D" => index += 2,
            option if option.starts_with("-O") => index += 1,
            _ => break,
        }
    }
    let mut roots = Vec::new();
    while index < args.len() {
        let arg = args[index].as_str();
        if arg.starts_with('-') || matches!(arg, "(" | ")" | "!") {
            break;
        }
        roots.push(arg.to_string());
        index += 1;
    }
    if roots.is_empty() {
        roots.push(".".to_string());
    }
    roots
}

fn is_find_exec_terminator(token: &str) -> bool {
    matches!(token, ";" | "\\;" | "+")
}

fn check_find_exec_commands(
    args: &[String],
    arg_spans: &[(usize, usize)],
    dynamic: &[bool],
    ctx: &GuardCtx<'_>,
    cwd: &Path,
    depth: usize,
    find_depth: usize,
) -> Result<Option<String>> {
    let mut index = 0usize;
    while index < args.len() {
        let predicate = args[index].as_str();
        if matches!(predicate, "-exec" | "-execdir" | "-ok" | "-okdir") {
            let start = index + 1;
            let mut end = start;
            while end < args.len() && !is_find_exec_terminator(&args[end]) {
                end += 1;
            }
            if end == start {
                return Ok(Some(format!(
                    "'find {predicate}' has no executable command; failing closed."
                )));
            }
            if find_depth >= MAX_SUBSHELL_RECURSION {
                return Ok(Some(format!(
                    "'find {predicate}' nesting exceeds the analysis limit ({MAX_SUBSHELL_RECURSION}); failing closed."
                )));
            }
            let mut exec_cwd = cwd.to_path_buf();
            let mut exec_dir_stack = Vec::new();
            if let Some(reason) = check_command_words(
                CommandTokens {
                    words: &args[start..end],
                    spans: &arg_spans[start..end],
                    dynamic: &dynamic[start..end],
                },
                ctx,
                &mut exec_cwd,
                &mut exec_dir_stack,
                depth,
                find_depth + 1,
            )? {
                return Ok(Some(reason));
            }
            index = end;
            if index < args.len() {
                index += 1;
            }
            continue;
        }
        index += 1;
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
    dynamic_args: &[bool],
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
            if dynamic_args.get(i + 1).copied().unwrap_or(false) {
                return Ok(Some(format!(
                    "Inline interpreter '{cmd}' received a script that VeriGuard cannot resolve statically \
                     (shell expansion/command substitution); failing closed."
                )));
            }
            inline_scripts.push(args[i + 1].as_str());
            i += 2;
            continue;
        }
        i += 1;
    }

    if inline_scripts.is_empty() {
        return Ok(None);
    }

    for script in &inline_scripts {
        if script_references_approval_secret(script) {
            return Ok(Some(
                "Inline interpreter script references `veriguard approve`/`grants revoke` or the \
                 approval token; agents must not self-approve or read the human token. Failing \
                 closed."
                    .to_string(),
            ));
        }
    }

    // For nested shell invocations (`bash -c "..."`, `sh -c "..."`), recursively evaluate the
    // inner AST: the inner evaluation already applies the full tier decision (including
    // Python read-only proofs), so the outer script needs no separate reference check.
    // At the analysis limit we cannot inspect the inner script, so fail closed.
    if is_shell {
        if depth >= MAX_SUBSHELL_RECURSION {
            return Ok(Some(format!(
                "Nested shell depth limit ({MAX_SUBSHELL_RECURSION}) reached while analyzing \
                 '{cmd} -c'; failing closed instead of skipping the inner script."
            )));
        }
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
                        out.push_str(&decode_double_quoted_content(
                            child.utf8_text(src).unwrap_or(""),
                        ));
                    }
                    "escape_sequence" => {
                        out.push_str(&decode_double_quote_escape(
                            child.utf8_text(src).unwrap_or(""),
                        ));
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
        "word" => {
            let raw = node.utf8_text(src).unwrap_or("");
            expand_env_inline(&unescape_unquoted(raw), env)
        }
        "escaped_char" => {
            let raw = node.utf8_text(src).unwrap_or("");
            match raw.strip_prefix('\\') {
                Some("\n") => String::new(),
                Some(rest) => rest.to_string(),
                None => raw.to_string(),
            }
        }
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

fn expansion_key(raw: &str) -> &str {
    raw.trim_start_matches('$')
        .trim_start_matches('{')
        .trim_end_matches('}')
}

fn resolve_expansion(node: Node, src: &[u8], env: &HashMap<String, String>) -> String {
    let raw = node.utf8_text(src).unwrap_or("");
    if let Some(val) = env.get(expansion_key(raw)) {
        val.clone()
    } else {
        raw.to_string()
    }
}

/// Decode a double-quoted `escape_sequence`: only `\"`, `\\`, `\$`, `` \` ``
/// and backslash-newline are special inside double quotes; other backslashes
/// are literal.
fn decode_double_quote_escape(raw: &str) -> String {
    let mut chars = raw.chars();
    if chars.next() != Some('\\') {
        return raw.to_string();
    }
    match chars.next() {
        Some('$') => "$".to_string(),
        Some('`') => "`".to_string(),
        Some('"') => "\"".to_string(),
        Some('\\') => "\\".to_string(),
        Some('\n') => String::new(),
        Some(other) => format!("\\{other}"),
        None => "\\".to_string(),
    }
}

/// tree-sitter-bash keeps some escapes inside `string_content`; apply the same
/// double-quote escape rules to the whole content span.
fn decode_double_quoted_content(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('$') => out.push('$'),
            Some('`') => out.push('`'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('\n') => {}
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Unquoted shell words process a backslash by making the next character
/// literal (and line continuations disappear).
fn unescape_unquoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\n') => {}
                Some(next) => out.push(next),
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Whether a token contains a shell construct whose value cannot be determined
/// statically (unknown expansion, command/process substitution, ANSI-C string).
fn node_has_dynamic_semantics(node: Node, src: &[u8], env: &HashMap<String, String>) -> bool {
    match node.kind() {
        "command_substitution" | "process_substitution" | "ansi_c_string" => true,
        "simple_expansion" | "expansion" => {
            let raw = node.utf8_text(src).unwrap_or("");
            !env.contains_key(expansion_key(raw))
        }
        _ => {
            let mut cursor = node.walk();
            let dynamic = node
                .children(&mut cursor)
                .any(|child| node_has_dynamic_semantics(child, src, env));
            dynamic
        }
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

    fn eval_with_rules(cmd: &str, rules: &[&str]) -> HookDecision {
        let mut cfg = Config::default();
        cfg.bash_guard.blocked_commands = rules.iter().map(|rule| rule.to_string()).collect();
        // Research-preset protection so the red-team semantics (writes into
        // eval/tests/benchmarks and the contract) stay exercised. Generic
        // defaults deliberately leave these directories unprotected; tests that
        // study generic-default behavior use their own configs.
        cfg.protection.rules.push(crate::config::ProtectionRule {
            paths: vec![
                "eval/**".to_string(),
                "tests/**".to_string(),
                "benchmarks/**".to_string(),
                "data/raw/**".to_string(),
                "RESEARCH_CONTRACT.md".to_string(),
            ],
            tier: crate::config::Tier::Locked,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: Some("preset ml-research (test)".to_string()),
        });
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

    fn eval_cmd(cmd: &str) -> HookDecision {
        eval_with_rules(cmd, &["rm -rf /", "mkfs", "chmod 777"])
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

        // Diagnostics name the rule, byte range, and source script. Use a
        // mutable find root so the find-root guard does not mask the exec check.
        match eval_cmd("find /tmp -exec chmod 777 {} \\;") {
            HookDecision::Block(msg) => {
                assert!(msg.contains("chmod 777"), "msg={msg}");
                assert!(msg.contains("bytes "), "msg={msg}");
                assert!(msg.contains("not substrings"), "msg={msg}");
                assert!(msg.contains("top-level script"), "msg={msg}");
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
                r#"bash -c 'python3 -c "import json; json.load(open(\".claude/settings.json\"))"'"#
            ),
            HookDecision::Allow
        );
    }

    #[test]
    fn tree_sitter_parse_errors_fail_closed() {
        for malformed in [
            "echo \"unterminated",
            "if [ -f x ]; then echo hi",
            "for x in; do echo $x",
        ] {
            match eval_cmd(malformed) {
                HookDecision::Block(msg) => {
                    assert!(
                        msg.contains("could not reliably parse"),
                        "{malformed} -> {msg}"
                    );
                }
                other => panic!("malformed command must fail closed: {malformed} -> {other:?}"),
            }
        }
    }

    #[test]
    fn wrapper_flag_grammars_reach_the_real_command() {
        for cmd in [
            "sudo -u root chmod 777 /etc/passwd",
            "sudo -u root -- chmod 777 /etc/passwd",
            "sudo -Eu root chmod 777 /etc/passwd",
            "env -u HOME chmod 777 /etc/passwd",
            "env FOO=bar chmod 777 /etc/passwd",
            "command -p chmod 777 /etc/passwd",
            "nohup chmod 777 /etc/passwd",
            "time -p chmod 777 /etc/passwd",
            "time -o /tmp/timing.log chmod 777 /etc/passwd",
        ] {
            assert!(
                eval_with_rules(cmd, &[]).is_block(),
                "wrapper must not hide chmod: {cmd}"
            );
        }
        // `command -v` is a query, not an execution.
        assert_eq!(
            eval_with_rules("command -v chmod", &[]),
            HookDecision::Allow
        );
        assert_eq!(eval_with_rules("sudo -u root ls", &[]), HookDecision::Allow);
        // `env -S` reparses its argument as a command line: fail closed.
        assert!(eval_with_rules("env -S 'chmod 777 /etc/passwd'", &[]).is_block());
        assert!(eval_with_rules("env --split-string='chmod 777 /x'", &[]).is_block());
    }

    #[test]
    fn shell_cannot_run_veriguard_approve_or_revoke() {
        for cmd in [
            "veriguard approve 0123456789abcdef --reason x",
            "sudo veriguard approve 0123456789abcdef",
            "env FOO=1 veriguard approve 0123456789abcdef",
            "/usr/local/bin/veriguard approve 0123456789abcdef",
            "veriguard grants revoke abcdef0123456789",
            "veriguard --config veriguard.toml grants revoke --last",
        ] {
            assert!(
                eval_with_rules(cmd, &[]).is_block(),
                "shell self-approval must be blocked: {cmd}"
            );
        }
        assert_eq!(
            eval_with_rules("veriguard status --json", &[]),
            HookDecision::Allow
        );
        assert_eq!(
            eval_with_rules("veriguard grants list --pending --json", &[]),
            HookDecision::Allow
        );
    }

    #[test]
    fn env_split_string_is_detected_within_the_env_flag_region_only() {
        // Short-flag clusters containing S reparse the next argument as a command.
        for cmd in [
            "env -iS chmod 777 /etc/passwd",
            "env -0S chmod 777 /etc/passwd",
            "env -iS 'chmod 777 /etc/passwd'",
            "env --split-string 'chmod 777 /etc/passwd'",
            "env -S chmod 777 /etc/passwd",
        ] {
            match eval_with_rules(cmd, &[]) {
                HookDecision::Block(msg) => {
                    assert!(
                        msg.contains("env -S") || msg.contains("split-string"),
                        "{cmd} -> {msg}"
                    );
                }
                other => panic!("env split-string must fail closed: {cmd} -> {other:?}"),
            }
        }
        // A downstream command's -S option must not be mistaken for env's -S.
        assert_eq!(
            eval_with_rules("env FOO=1 sort -S 2G", &[]),
            HookDecision::Allow
        );
        assert_eq!(
            eval_with_rules("env FOO=1 ls -S 2G", &[]),
            HookDecision::Allow
        );
    }

    #[test]
    fn xargs_wrapped_commands_are_checked_and_dangerous_usage_fails_closed() {
        for cmd in [
            "xargs rm -rf /",
            "xargs chmod 777 /etc/passwd",
            "xargs -0 -n1 rm",
            "xargs -I{} cp {} /tmp/out",
            "xargs -r chmod 777",
            "xargs -iS chmod 777 /etc/passwd",
            "xargs --bogus rm",
            "xargs -n",
            "xargs -e END rm -rf /",
            "xargs --eof END rm -rf /",
            "xargs find .",
            "xargs sort",
            "xargs python -c 'print(1)'",
            r#"printf -- '-delete\n' | xargs find ."#,
            r#"printf -- '-o/eval/metrics.py\n' | xargs sort"#,
            r#"echo /eval/metrics.py | xargs python -c 'print(1)'"#,
        ] {
            assert!(
                eval_with_rules(cmd, &[]).is_block(),
                "expected block: {cmd}"
            );
        }
        // Explicit rule matching still runs at the wrapped command position.
        match eval_with_rules("xargs rm -rf /", &["rm -rf /"]) {
            HookDecision::Block(msg) => {
                assert!(msg.contains("configured rule 'rm -rf /'"), "msg={msg}");
            }
            other => panic!("expected custom-rule block, got {other:?}"),
        }
        // Strict read-only allowlist: safe xargs targets remain allowed.
        assert_eq!(eval_with_rules("xargs echo hi", &[]), HookDecision::Allow);
        assert_eq!(
            eval_with_rules("xargs cat /tmp/file", &[]),
            HookDecision::Allow
        );
        assert_eq!(
            eval_with_rules("xargs -n1 grep pattern", &[]),
            HookDecision::Allow
        );
        assert_eq!(
            eval_with_rules("xargs -I{} jq . {}", &[]),
            HookDecision::Allow
        );
    }

    #[test]
    fn find_search_roots_handle_missing_roots_and_global_options() {
        // No explicit root -> effective CWD. `cd eval` makes that a protected dir.
        assert!(eval_with_rules("cd eval && find -iname '*' -delete", &[]).is_block());
        assert!(eval_with_rules("cd eval && find . -delete", &[]).is_block());
        // Project-root CWD is blocked outright for destructive find.
        assert!(eval_with_rules("find -name '*.py' -delete", &[]).is_block());
        // Explicit mutable roots and global find options remain allowed.
        assert_eq!(
            eval_with_rules("find /tmp -name '*.py' -delete", &[]),
            HookDecision::Allow
        );
        assert_eq!(
            eval_with_rules("find -L /tmp -name '*.py' -delete", &[]),
            HookDecision::Allow
        );
        assert_eq!(
            eval_with_rules("find -D tree /tmp -name '*.py' -delete", &[]),
            HookDecision::Allow
        );
    }

    #[test]
    fn nested_shell_depth_limit_fails_closed() {
        let mut script = "echo hi".to_string();
        for _ in 0..=MAX_SUBSHELL_RECURSION {
            script = format!(
                "bash -c \"{}\"",
                script.replace('\\', "\\\\").replace('"', "\\\"")
            );
        }
        match eval_with_rules(&script, &[]) {
            HookDecision::Block(msg) => {
                assert!(msg.contains("depth limit"), "msg={msg}");
            }
            other => panic!("nested shell must fail closed, got {other:?}"),
        }
    }

    #[test]
    fn unresolved_dynamic_targets_fail_closed() {
        for cmd in [
            "rm -rf \"$UNKNOWN_TARGET\"",
            "mv \"$UNKNOWN_SRC\" dest",
            "tee \"$UNKNOWN_TARGET\"",
            "sed -i 's/a/b/' \"$UNKNOWN_FILE\"",
            "echo x > \"$UNKNOWN_TARGET\"",
            "bash -c \"$UNKNOWN_SCRIPT\"",
            "python3 -c \"$UNKNOWN_CODE\"",
        ] {
            match eval_with_rules(cmd, &[]) {
                HookDecision::Block(msg) => {
                    assert!(
                        msg.contains("cannot") || msg.contains("failing closed"),
                        "{cmd} -> {msg}"
                    );
                }
                other => panic!("dynamic target must fail closed: {cmd} -> {other:?}"),
            }
        }
        // Known variable expansions still resolve and are not rejected merely
        // for being expansions.
        assert_eq!(
            eval_with_rules("TARGET=/tmp/veriguard-nonexistent; rm -rf \"$TARGET\"", &[]),
            HookDecision::Allow
        );
    }

    #[test]
    fn escaped_and_quoted_paths_preserve_shell_semantics() {
        // Backslash-escaped slash is an ordinary slash to the shell; it must
        // still resolve to the protected eval/ path.
        assert!(eval_with_rules(r"rm -rf eval\/metrics.py", &[]).is_block());
        assert!(eval_with_rules(r#"rm -rf "eval/metrics.py""#, &[]).is_block());
        // Empty quoted arguments are preserved instead of shifting later args.
        assert!(eval_with_rules(r#"rm -rf "" eval/metrics.py"#, &[]).is_block());
    }

    #[test]
    fn custom_rules_only_match_command_positions_and_normalize_exe() {
        // Not at a command position: text inside an argument is not an invocation.
        assert_eq!(
            eval_with_rules("echo rm -rf /", &["rm -rf /"]),
            HookDecision::Allow
        );
        // Command position + rule name in the diagnostic.
        match eval_with_rules("rm -rf /", &["rm -rf /"]) {
            HookDecision::Block(msg) => {
                assert!(msg.contains("configured rule 'rm -rf /'"), "msg={msg}");
                assert!(msg.contains("top-level script"), "msg={msg}");
            }
            other => panic!("expected custom-rule block, got {other:?}"),
        }
        // Built-in bans are separate from custom rules and do not mention them.
        match eval_with_rules("chmod 777 /etc/passwd", &[]) {
            HookDecision::Block(msg) => {
                assert!(msg.contains("permission command"), "msg={msg}");
                assert!(!msg.contains("configured rule"), "msg={msg}");
            }
            other => panic!("expected built-in chmod block, got {other:?}"),
        }
        // `.exe` is normalized consistently on both the rule and the candidate.
        assert!(eval_with_rules("danger", &["danger.exe"]).is_block());
        assert!(eval_with_rules("DANGER.EXE", &["danger"]).is_block());
    }

    #[test]
    fn find_exec_subcommands_go_through_high_risk_checks() {
        assert!(eval_with_rules("find /tmp -exec chmod 777 {} \\;", &[]).is_block());
        assert!(eval_with_rules("find /tmp -exec rm -rf / \\;", &[]).is_block());
        assert_eq!(
            eval_with_rules("find /tmp -exec rm -rf /tmp/cache \\;", &[]),
            HookDecision::Allow
        );
        // Custom rules also match the exec subcommand at its command position.
        match eval_with_rules("find /tmp -exec chmod 777 {} \\;", &["chmod 777"]) {
            HookDecision::Block(msg) => {
                assert!(msg.contains("configured rule 'chmod 777'"), "msg={msg}");
            }
            other => panic!("expected exec custom-rule block, got {other:?}"),
        }
    }

    #[test]
    fn nested_script_diagnostic_marks_its_source() {
        match eval_with_rules("bash -c 'chmod 777 /x'", &["chmod 777"]) {
            HookDecision::Block(msg) => {
                assert!(msg.contains("nested inline script (depth 1)"), "msg={msg}");
            }
            other => panic!("expected nested custom-rule block, got {other:?}"),
        }
    }

    #[test]
    fn read_only_classifier_rejects_attached_output_flags() {
        assert!(!command_is_provably_read_only(
            "sort -osrc/output.txt src/input.txt"
        ));
        assert!(!command_is_provably_read_only(
            "sort -o src/output.txt src/input.txt"
        ));
        assert!(!command_is_provably_read_only(
            "sort -uoout.txt src/input.txt"
        ));
        assert!(!command_is_provably_read_only(
            "sort --output=out.txt src/input.txt"
        ));
        assert!(!command_is_provably_read_only(
            "sort --out=out.txt src/input.txt"
        ));
        assert!(!command_is_provably_read_only("tree -oout.txt"));
        assert!(!command_is_provably_read_only("tree --output=out.txt"));
        assert!(!command_is_provably_read_only("uniq in.txt out.txt"));
        assert!(!command_is_provably_read_only("uniq -f1 in.txt out.txt"));
        assert!(command_is_provably_read_only("sort -rn src/input.txt"));
        assert!(command_is_provably_read_only(
            "sort --numeric-sort src/input.txt"
        ));
        assert!(command_is_provably_read_only("uniq in.txt"));
        assert!(command_is_provably_read_only("uniq -f 1 -s 2 in.txt"));
    }

    #[test]
    fn powershell_read_only_classifier_accepts_common_safe_commands() {
        for command in [
            "Get-Content -Path \"eval\\metrics.py\"",
            "get-content 'eval/metrics.py' | Select-String \"lr\"",
            "Get-ChildItem -Recurse -File | Where-Object { $_.Name -like '*.py' }",
            "Get-Item eval\\metrics.py | Select-Object Name,Length",
            "Test-Path 'eval/metrics.py'",
            "Write-Host 'hello'",
            "git status --short",
            "Get-Content \"src\\train.py\" | ForEach-Object { $_.Name }",
        ] {
            assert!(
                powershell_command_is_provably_read_only(command),
                "expected provably read-only: {command}"
            );
        }
    }

    #[test]
    fn powershell_read_only_classifier_rejects_writes_and_uncertain_input() {
        for command in [
            "Set-Content -Path src\\train.py -Value 'x'",
            "Get-Content dbg.txt > out.txt",
            "Invoke-Expression $payload",
            "& $commandName",
            "Set-Content -Path $target -Value 'x'",
            "Get-Content \"unterminated",
            "Set-Content -Path src\\train.py -Value 'x' }",
            "[System.IO.File]::WriteAllText('eval\\metrics.py', 'x')",
            "CustomTool eval\\metrics.py",
            "& \"Set-Content\" -LiteralPath eval\\metrics.py -Value hacked",
            "Write-Output \"$(Set-Content -LiteralPath eval\\metrics.py -Value hacked)\"",
            "$x = Get-Item eval\\metrics.py; $x.Delete()",
            ". .\\evil.ps1",
            "Set-Content -Path \"ev*/metrics.py\" -Value hacked",
            "Set-Content -Path src/a.txt,eval/metrics.py -Value hacked",
            "Set-Location src; Set-Content -LiteralPath ../eval/metrics.py -Value bypass",
            "Rename-Item -LiteralPath notes.txt -NewName AGENTS.md",
            "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe -Command \"Get-Content eval\\metrics.py\"",
            "Set-Content -Path D:eval/metrics.py -Value hacked",
        ] {
            assert!(
                !powershell_command_is_provably_read_only(command),
                "expected possible-write/uncertain: {command}"
            );
        }
    }
}
