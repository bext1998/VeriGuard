//! Hook-manifest contract for the shipped host integrations.
//!
//! Claude Code, Codex CLI and Antigravity enforce hook timeouts themselves, and
//! a hook the host kills for exceeding its timeout is a *non-blocking* event:
//! the guard reports nothing and the tool call or turn proceeds. A `Stop` hook
//! killed at 60 s therefore silently skips the cross-model audit (fail-open),
//! even though `veriguard audit-intent` may legitimately run for the whole
//! `[cross_auditor] timeout_secs` window. These tests pin the manifests to
//! outlast the longest auditor the config schema accepts, and keep the
//! post-edit seam on the full `post-tool` finalizer rather than the lint-only
//! `post-ml-lint` compatibility alias.

use serde_json::Value;
use std::path::Path;
use veriguard::config::AUDITOR_TIMEOUT_SECS_MAX;

/// Slack a `Stop` hook must allow on top of the schema maximum for process
/// start, contract/diff collection, and JSON marshalling (seconds).
const STOP_HEADROOM_SECS: u64 = 30;

const MANIFESTS: [&str; 3] = [
    "plugins/veriguard/hooks/hooks.json",
    "plugins/veriguard/hooks/codex-hooks.json",
    "plugins/agy-veriguard/hooks.json",
];

const AGY_MANIFEST: &str = "plugins/agy-veriguard/hooks.json";

fn manifest(relative: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    let body = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&body)
        .unwrap_or_else(|e| panic!("{} is not valid JSON: {e}", path.display()))
}

/// Collect the JSON values stored under `section` anywhere in the manifest.
/// Walking keys (not command strings) keeps the check tied to the lifecycle hook.
fn collect_sections(node: &Value, section: &str, out: &mut Vec<Value>) {
    match node {
        Value::Object(map) => {
            for (key, value) in map {
                if key == section {
                    out.push(value.clone());
                } else {
                    collect_sections(value, section, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_sections(item, section, out);
            }
        }
        _ => {}
    }
}

/// Collect hook entries (objects carrying a string `command`) in a subtree.
/// Covers both the Claude Code / Codex nested `{matcher, hooks: [...]}` shape and
/// the Antigravity flat shape.
fn collect_entries(node: &Value, out: &mut Vec<Value>) {
    match node {
        Value::Object(map) => {
            if map.get("command").and_then(Value::as_str).is_some() {
                out.push(node.clone());
            }
            for value in map.values() {
                collect_entries(value, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_entries(item, out);
            }
        }
        _ => {}
    }
}

/// Hook entries declared for one lifecycle section of one manifest.
fn entries(manifest: &Value, section: &str) -> Vec<Value> {
    let mut sections = Vec::new();
    collect_sections(manifest, section, &mut sections);
    let mut entries = Vec::new();
    for section in &sections {
        collect_entries(section, &mut entries);
    }
    entries
}

fn command(entry: &Value) -> &str {
    entry
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn timeout(entry: &Value, manifest_name: &str, section: &str) -> u64 {
    entry
        .get("timeout")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| {
            panic!("{manifest_name} {section} hook must declare an explicit timeout")
        })
}

#[test]
fn stop_hook_timeouts_outlast_the_longest_configured_auditor() {
    let required = AUDITOR_TIMEOUT_SECS_MAX + STOP_HEADROOM_SECS;
    for relative in MANIFESTS {
        let manifest = manifest(relative);
        let stops = entries(&manifest, "Stop");
        assert_eq!(
            stops.len(),
            1,
            "{relative} must declare exactly one Stop hook entry"
        );
        let entry = &stops[0];
        assert!(
            command(entry).contains("audit-intent"),
            "{relative} Stop must run audit-intent, got {:?}",
            command(entry)
        );
        let seconds = timeout(entry, relative, "Stop");
        assert!(
            seconds >= required,
            "{relative} Stop timeout is {seconds}s, but the host kills hooks on timeout \
             without blocking, so a cut-short audit is silently skipped (fail-open). \
             The config schema accepts cross_auditor.timeout_secs up to \
             {AUDITOR_TIMEOUT_SECS_MAX}s, so the Stop timeout must be >= {required}s \
             (schema maximum + {STOP_HEADROOM_SECS}s headroom)"
        );
    }
}

#[test]
fn post_tool_use_hooks_use_the_full_post_tool_finalizer() {
    for relative in MANIFESTS {
        let manifest = manifest(relative);
        let posts = entries(&manifest, "PostToolUse");
        assert!(
            !posts.is_empty(),
            "{relative} must declare a PostToolUse hook"
        );
        for entry in &posts {
            let cmd = command(entry);
            assert!(
                cmd.contains("post-tool"),
                "{relative} PostToolUse must run post-tool (ML lint plus single-shot grant \
                 close-out and approved-baseline write), got {cmd:?}"
            );
            assert!(
                !cmd.contains("post-ml-lint"),
                "{relative} PostToolUse must not use post-ml-lint: that alias only lints and \
                 leaves pending grants open with no baseline commit, got {cmd:?}"
            );
        }
    }
}

#[test]
fn antigravity_manifest_uses_the_antigravity_hook_format() {
    let manifest = manifest(AGY_MANIFEST);
    for section in ["SessionStart", "PreToolUse", "PostToolUse", "Stop"] {
        let section_entries = entries(&manifest, section);
        assert_eq!(
            section_entries.len(),
            1,
            "{AGY_MANIFEST} must declare exactly one {section} hook entry"
        );
        for entry in &section_entries {
            assert!(
                command(entry).contains("--format antigravity"),
                "{AGY_MANIFEST} {section} must run with --format antigravity, got {:?}",
                command(entry)
            );
            assert!(
                timeout(entry, AGY_MANIFEST, section) > 0,
                "{AGY_MANIFEST} {section} timeout must be positive"
            );
        }
    }
}

#[test]
fn claude_and_codex_manifests_use_the_default_exit_code_format() {
    for relative in [
        "plugins/veriguard/hooks/hooks.json",
        "plugins/veriguard/hooks/codex-hooks.json",
    ] {
        let manifest = manifest(relative);
        for section in ["SessionStart", "PreToolUse", "PostToolUse", "Stop"] {
            let section_entries = entries(&manifest, section);
            assert!(
                !section_entries.is_empty(),
                "{relative} must declare a {section} hook"
            );
            for entry in &section_entries {
                assert!(
                    !command(entry).contains("--format antigravity"),
                    "{relative} {section} must keep the default exit-code contract format, got {:?}",
                    command(entry)
                );
            }
        }
    }
}

/// Collect matcher strings declared inside a lifecycle section (the nested
/// `{matcher, hooks: [...]}` shape stores them on the group object, the flat
/// Antigravity shape on the hook entry itself).
fn collect_matcher_strings(node: &Value, out: &mut Vec<String>) {
    match node {
        Value::Object(map) => {
            if let Some(Value::String(m)) = map.get("matcher") {
                out.push(m.clone());
            }
            for value in map.values() {
                collect_matcher_strings(value, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_matcher_strings(item, out);
            }
        }
        _ => {}
    }
}

fn section_matchers(manifest: &Value, section: &str) -> Vec<String> {
    let mut out = Vec::new();
    collect_sections(manifest, section, &mut Vec::new());
    let mut sections = Vec::new();
    collect_sections(manifest, section, &mut sections);
    for section_value in &sections {
        collect_matcher_strings(section_value, &mut out);
    }
    out
}

/// Write-capable tool names from a PreToolUse matcher must also be observed by
/// the PostToolUse finalizer: `run_command` reaches files through shell
/// redirections/interpreters that bypass the Write/Edit matchers, so the
/// post-edit seam (ML lint + single-shot grant close-out + baseline commit)
/// must fire for it too.
#[test]
fn post_tool_use_matchers_cover_all_pre_tool_use_write_tools() {
    for relative in MANIFESTS {
        let manifest = manifest(relative);
        let pre_matchers = section_matchers(&manifest, "PreToolUse");
        let post_matchers = section_matchers(&manifest, "PostToolUse");
        assert!(
            !pre_matchers.is_empty() && !post_matchers.is_empty(),
            "{relative} must declare PreToolUse and PostToolUse matchers"
        );
        let pre_tools: Vec<String> = pre_matchers
            .iter()
            .flat_map(|m| {
                m.split('|')
                    .map(str::trim)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect();
        let post_tools: Vec<String> = post_matchers
            .iter()
            .flat_map(|m| {
                m.split('|')
                    .map(str::trim)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect();
        // The shell seam is where file writes hide (redirections, interpreters).
        // Hosts name it differently: Antigravity uses `run_command`, Claude Code
        // and Codex CLI use `Bash`. Whichever the PreToolUse matcher observes,
        // the PostToolUse matcher must observe the same one.
        let shell_tools = ["run_command", "Bash"];
        let pre_shell: Vec<String> = pre_tools
            .iter()
            .filter(|t| shell_tools.contains(&t.as_str()))
            .cloned()
            .collect();
        assert!(
            !pre_shell.is_empty(),
            "{relative} PreToolUse must observe the shell seam (run_command/Bash), got {pre_tools:?}"
        );
        for shell_tool in &pre_shell {
            assert!(
                post_tools.iter().any(|t| t == shell_tool),
                "{relative} PostToolUse must cover {shell_tool}: shell-triggered writes                  otherwise skip the post-tool finalizer (no ML lint, no grant close-out,                  no baseline commit), got {post_tools:?}"
            );
        }
        // Generic coverage: every write tool in PreToolUse must appear in PostToolUse.
        const WRITE_TOOLS: [&str; 9] = [
            "write_file",
            "edit_file",
            "write_to_file",
            "replace_file_content",
            "multi_replace_file_content",
            "delete_file",
            "Edit",
            "Write",
            "MultiEdit",
        ];
        for tool in WRITE_TOOLS {
            if pre_tools.iter().any(|t| t == tool) {
                assert!(
                    post_tools.iter().any(|t| t == tool),
                    "{relative} PostToolUse must cover PreToolUse write tool {tool}, got {post_tools:?}"
                );
            }
        }
    }
}

#[test]
fn claude_manifest_matches_powershell_tool_events() {
    let manifest = manifest("plugins/veriguard/hooks/hooks.json");
    for section in ["PreToolUse", "PostToolUse"] {
        let matchers = section_matchers(&manifest, section);
        let tools: Vec<String> = matchers
            .iter()
            .flat_map(|m| m.split('|').map(str::trim).map(str::to_string))
            .collect();
        assert!(
            tools.iter().any(|t| t == "Bash"),
            "Claude {section} matcher must retain Bash"
        );
        assert!(
            tools.iter().any(|t| t == "PowerShell"),
            "Claude {section} matcher must include Windows PowerShell (Bash|PowerShell)"
        );
    }
}
