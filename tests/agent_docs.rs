use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

fn veriguard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_veriguard")
}

fn clean_token(token: &str) -> &str {
    token.trim_matches(|c: char| c.is_whitespace() || "`\"'()<>[]{}.,;:，。、".contains(c))
}

fn push_command(text: &str, commands: &mut HashSet<String>) {
    let Some(rest) = text.trim().strip_prefix("veriguard") else {
        return;
    };
    if !rest.chars().next().is_some_and(char::is_whitespace) {
        return;
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Some(first) = tokens.first().map(|t| clean_token(t)) else {
        return;
    };
    if first.is_empty() || first.starts_with('-') {
        return;
    }
    if first == "vault" {
        let second = tokens.get(1).map(|t| clean_token(t)).unwrap_or("");
        if matches!(second, "log" | "prune" | "restore") {
            commands.insert(format!("vault {second}"));
            return;
        }
    }
    if first == "grants" {
        let second = tokens.get(1).map(|t| clean_token(t)).unwrap_or("");
        if matches!(second, "list" | "revoke" | "request" | "wait" | "watch") {
            commands.insert(format!("grants {second}"));
            return;
        }
    }
    commands.insert(first.to_string());
}

/// Extract `veriguard <subcommand>` invocations from inline code spans and from
/// lines that start with `veriguard`, then canonicalize them to schema names.
/// Prose such as "The CLI name is `veriguard`" is intentionally ignored.
fn mentioned_commands(doc: &str) -> HashSet<String> {
    let mut commands = HashSet::new();

    // Inline code spans (they may wrap across a line break).
    let mut remainder = doc;
    while let Some(start) = remainder.find('`') {
        let after = &remainder[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        push_command(&after[..end], &mut commands);
        remainder = &after[end + 1..];
    }

    // Fenced/plain code lines.
    for line in doc.lines() {
        push_command(line.trim(), &mut commands);
    }

    commands
}

#[test]
fn agent_docs_schema_and_help_stay_in_sync() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let skill_path = manifest.join("plugins/veriguard/skills/veriguard/SKILL.md");
    let playbook_path = manifest.join("docs/agent-playbook.md");
    let skill = std::fs::read_to_string(&skill_path).expect("read SKILL.md");
    let playbook = std::fs::read_to_string(&playbook_path).expect("read agent-playbook.md");

    // 1. Skill frontmatter is valid for the plugin skills directory.
    assert!(
        skill.starts_with("---\n"),
        "SKILL.md must start with frontmatter"
    );
    let frontmatter = skill
        .split("---")
        .nth(1)
        .expect("SKILL.md must have frontmatter");
    assert!(frontmatter.contains("name: veriguard"), "{frontmatter}");
    assert!(frontmatter.contains("description:"), "{frontmatter}");
    assert!(
        frontmatter.contains("never self-approve") || frontmatter.contains("approval"),
        "description must explain when the skill applies"
    );

    // 2. `veriguard --help` documents the exit-code contract and agent notes,
    //    and no stale Vault doc comment pollutes audit-intent.
    let help_out = Command::new(veriguard_bin())
        .arg("--help")
        .output()
        .expect("run veriguard --help");
    assert!(
        help_out.status.success(),
        "veriguard --help failed: {}",
        String::from_utf8_lossy(&help_out.stderr)
    );
    let help = String::from_utf8_lossy(&help_out.stdout);
    assert!(help.contains("EXIT CODES:"), "{help}");
    assert!(help.contains("AGENT NOTES:"), "{help}");
    assert!(
        !help.contains("Inspect or restore pre-edit snapshots from the VeriGuard vault Run"),
        "audit-intent help must not contain the stale Vault doc line: {help}"
    );

    // 3. `veriguard help --json` exposes the machine-readable contract.
    let schema_out = Command::new(veriguard_bin())
        .args(["help", "--json"])
        .output()
        .expect("run veriguard help --json");
    assert!(
        schema_out.status.success(),
        "veriguard help --json failed: {}",
        String::from_utf8_lossy(&schema_out.stderr)
    );
    let schema: Value = serde_json::from_slice(&schema_out.stdout).expect("valid schema JSON");
    assert_eq!(schema["name"], Value::String("veriguard".to_string()));
    assert!(schema["version"].is_string());
    let notes = schema["notes"]
        .as_array()
        .expect("notes array")
        .iter()
        .filter_map(|note| note.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        notes.contains("veriguard approve <16-hex-id> --reason"),
        "help --json notes must point at the approve line: {notes}"
    );
    assert!(
        notes.contains("no request id"),
        "help --json notes must explain sealed paths have no request id: {notes}"
    );
    assert!(
        notes.contains("delegated/audit tiers do not block"),
        "help --json notes must explain delegated/audit tiers: {notes}"
    );
    assert!(
        !notes.contains("report the 16-hex request_id to a human"),
        "stale unconditional request_id guidance must be gone: {notes}"
    );
    let commands = schema["commands"]
        .as_array()
        .expect("commands must be an array");
    assert!(commands.len() > 5, "expected a full command list");
    let mut schema_names = HashSet::new();
    for entry in commands {
        let name = entry["name"].as_str().expect("command name");
        schema_names.insert(name.to_string());
        assert!(entry["stdin"].is_boolean(), "{name}: stdin flag missing");
        assert!(entry["json"].is_boolean(), "{name}: json flag missing");
        assert!(
            entry["exit_codes"]
                .as_array()
                .is_some_and(|v| !v.is_empty()),
            "{name}: exit codes missing"
        );

        // Every schema command must exist in --help, and its `json`/`stdin`
        // claims must match the real clap help text.
        let mut args: Vec<&str> = name.split(' ').collect();
        args.push("--help");
        let out = Command::new(veriguard_bin())
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("failed to run `veriguard {name} --help`: {e}"));
        assert!(
            out.status.success(),
            "`veriguard {name} --help` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let supports_json = entry["json"].as_bool().unwrap();
        assert_eq!(
            text.contains("--json"),
            supports_json,
            "schema says json={supports_json} for `{name}` but --help disagrees:\n{text}"
        );
        let reads_stdin = entry["stdin"].as_bool().unwrap();
        assert_eq!(
            text.contains("stdin"),
            reads_stdin,
            "schema says stdin={reads_stdin} for `{name}` but --help disagrees:\n{text}"
        );
    }

    // 3b. `help --json` must keep working in a project whose config is corrupt,
    //     so an agent can recover the CLI contract before fixing the config.
    let broken = std::env::temp_dir().join(format!(
        "veriguard_agent_docs_broken_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&broken).expect("create broken project");
    std::fs::write(broken.join("veriguard.toml"), "not valid toml {{{")
        .expect("write corrupt toml");
    let broken_out = Command::new(veriguard_bin())
        .args(["--project-root"])
        .arg(&broken)
        .args(["help", "--json"])
        .output()
        .expect("run help --json in broken project");
    assert!(
        broken_out.status.success(),
        "help --json must not parse veriguard.toml: {}",
        String::from_utf8_lossy(&broken_out.stderr)
    );
    assert!(serde_json::from_slice::<Value>(&broken_out.stdout).is_ok());
    let _ = std::fs::remove_dir_all(&broken);

    // 3c. Reverse check: every clap top-level command/group must be represented
    // in the schema (Clap -> help_schema coverage).
    let top_level_help = help
        .split("Commands:")
        .nth(1)
        .expect("--help Commands section")
        .split("\n\n")
        .next()
        .expect("command list");
    let mut help_names = HashSet::new();
    for line in top_level_help.lines() {
        if let Some(name) = line.split_whitespace().next() {
            if !name.is_empty() {
                help_names.insert(name.to_string());
            }
        }
    }
    let mut schema_top_level = HashSet::new();
    for name in &schema_names {
        schema_top_level.insert(
            name.split(' ')
                .next()
                .expect("schema command name")
                .to_string(),
        );
    }
    assert_eq!(
        help_names, schema_top_level,
        "`veriguard --help` and `help --json` top-level command coverage drifted"
    );

    for group in ["vault", "grants"] {
        let group_help = Command::new(veriguard_bin())
            .args([group, "--help"])
            .output()
            .unwrap_or_else(|e| panic!("failed to run `veriguard {group} --help`: {e}"));
        assert!(group_help.status.success());
        let text = String::from_utf8_lossy(&group_help.stdout);
        let children = text
            .split("Commands:")
            .nth(1)
            .unwrap_or("")
            .split("\n\n")
            .next()
            .unwrap_or("");
        let mut group_help_names = HashSet::new();
        for line in children.lines() {
            if let Some(name) = line.split_whitespace().next() {
                if !name.is_empty() {
                    group_help_names.insert(format!("{group} {name}"));
                }
            }
        }
        let schema_group_names: HashSet<String> = schema_names
            .iter()
            .filter(|name| name.starts_with(&format!("{group} ")))
            .cloned()
            .collect();
        assert_eq!(
            group_help_names, schema_group_names,
            "`veriguard {group} --help` and `help --json` nested coverage drifted"
        );
    }

    // 4. Every command named by the skill/playbook must be a real command.
    // Only the markdown body names commands; the YAML frontmatter has
    // `name: veriguard` followed by `description:`, which is not an invocation.
    let skill_body = skill.splitn(3, "---").nth(2).unwrap_or(skill.as_str());
    let skill_commands = mentioned_commands(skill_body);
    let playbook_commands = mentioned_commands(&playbook);
    for (label, commands) in [
        ("SKILL.md", &skill_commands),
        ("agent-playbook.md", &playbook_commands),
    ] {
        for name in commands {
            assert!(
                schema_names.contains(name),
                "{label} mentions `veriguard {name}`, which is not in `veriguard help --json`"
            );
        }
    }
    assert_eq!(
        skill_commands, playbook_commands,
        "SKILL.md and the canonical agent playbook drifted; update both"
    );

    // The agent docs must encode the human-approval rule, not self-approval.
    for (label, doc) in [("SKILL.md", &skill), ("agent-playbook.md", &playbook)] {
        assert!(
            doc.contains("Never") || doc.contains("never"),
            "{label} must state the approval rule"
        );
        assert!(
            doc.contains("request_id"),
            "{label} must explain the request_id handoff"
        );
        assert!(
            doc.contains("antigravity"),
            "{label} must document the --format antigravity difference"
        );
    }
}
