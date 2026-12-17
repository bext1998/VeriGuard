use crate::{Result, VeriGuardError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::io::Read;

/// Decision produced by a VeriGuard hook handler.
///
/// Exit code contract for Claude Code CLI & OpenAI Codex CLI:
/// - `Allow` -> exit `0`
/// - `Warn(msg)` -> print `msg` to `stderr`, exit `0`
/// - `Block(reason)` -> print `reason` to `stderr`, exit `2` (deterministic block)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookDecision {
    Allow,
    Warn(String),
    Block(String),
}

impl HookDecision {
    pub fn exit_code(&self) -> i32 {
        match self {
            HookDecision::Allow | HookDecision::Warn(_) => 0,
            HookDecision::Block(_) => 2,
        }
    }

    pub fn is_block(&self) -> bool {
        matches!(self, HookDecision::Block(_))
    }
}

/// Flexible hook payload supporting Claude Code CLI, OpenAI Codex CLI, and Antigravity CLI JSON schemas.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HookPayload {
    #[serde(alias = "conversationId")]
    pub session_id: Option<String>,
    #[serde(alias = "hookEventName")]
    pub hook_event_name: Option<String>,
    pub tool_name: Option<String>,
    pub tool_input: Value,
    pub tool_response: Option<Value>,
    pub cwd: Option<String>,
    #[serde(alias = "workspacePaths")]
    pub workspace_paths: Vec<String>,
    #[serde(alias = "transcriptPath")]
    pub transcript_path: Option<String>,
    pub last_assistant_message: Option<String>,
    pub stop_message: Option<String>,
    pub message: Option<String>,
    #[serde(alias = "lastUserInput")]
    pub prompt: Option<String>,
    #[serde(alias = "toolCall")]
    pub tool_call: Option<Value>,
    #[serde(alias = "continuationActive")]
    pub continuation_active: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl HookPayload {
    /// Parse a hook payload from a JSON string. Rejects empty or non-object payloads.
    pub fn from_json_str(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(VeriGuardError::Protocol(
                "empty hook JSON payload on stdin".to_string(),
            ));
        }
        let value: Value = serde_json::from_str(trimmed)
            .map_err(|e| VeriGuardError::Protocol(format!("invalid hook JSON payload: {}", e)))?;
        if !value.is_object() {
            return Err(VeriGuardError::Protocol(
                "hook JSON payload must be a JSON object".to_string(),
            ));
        }
        let mut payload: Self = serde_json::from_value(value).map_err(|e| {
            VeriGuardError::Protocol(format!("failed to decode hook payload: {}", e))
        })?;
        payload.normalize_antigravity_tool_call();
        payload.validate_apply_patch_change_data()?;
        Ok(payload)
    }

    /// Populate `tool_name` and `tool_input` from Antigravity's `toolCall: { name, args }` when present.
    fn normalize_antigravity_tool_call(&mut self) {
        if let Some(tc) = self.tool_call.as_ref().and_then(Value::as_object) {
            if self.tool_name.is_none() {
                if let Some(name) = tc.get("name").and_then(Value::as_str) {
                    self.tool_name = Some(name.to_string());
                }
            }
            if self.tool_input.is_null() {
                if let Some(args) = tc.get("args") {
                    self.tool_input = args.clone();
                }
            }
        }
    }

    /// Read and parse a hook payload from any `Read` stream (e.g., `std::io::stdin()`).
    pub fn from_reader<R: Read>(mut reader: R) -> Result<Self> {
        let mut buf = String::new();
        reader.read_to_string(&mut buf)?;
        Self::from_json_str(&buf)
    }

    /// Whether this hook event is a Codex `apply_patch` file edit.
    pub fn is_apply_patch_tool(&self) -> bool {
        self.tool_name
            .as_deref()
            .map(|name| name.trim().eq_ignore_ascii_case("apply_patch"))
            .unwrap_or(false)
    }

    /// Codex `apply_patch` events carry the raw patch in `tool_input.command`.
    /// Validate the patch body itself (not just generic path fields): missing,
    /// malformed, or target-less official patch data fails closed.
    pub fn validate_apply_patch_change_data(&self) -> Result<()> {
        if self.is_apply_patch_tool() && !self.has_valid_apply_patch_change_data() {
            return Err(VeriGuardError::Protocol(
                "apply_patch hook event is missing valid change data: expected a valid \
                 Codex apply_patch payload in tool_input.command naming at least one file target"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Whether an `apply_patch` event carries valid patch content (not merely
    /// generic path fields such as `file_path` alongside a missing/broken patch).
    fn has_valid_apply_patch_change_data(&self) -> bool {
        if let Some(raw_patch) = self.tool_input.as_str() {
            return patch_text_is_valid_change_data(raw_patch, false);
        }
        let Some(obj) = self.tool_input.as_object() else {
            return false;
        };
        if obj.contains_key("command") {
            return obj
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|patch| patch_text_is_valid_change_data(patch, true));
        }
        ["patch", "diff", "patch_text", "input"].iter().any(|key| {
            obj.get(*key)
                .and_then(Value::as_str)
                .is_some_and(|patch| patch_text_is_valid_change_data(patch, false))
        })
    }

    /// Extract candidate file paths from `tool_input` across common Claude Code & Codex schemas:
    /// `file_path`, `path`, `paths`, `target_file`, `edits`, and patch fields
    /// (`patch`, `diff`, `patch_text`, `input`, plus Codex `apply_patch`'s `command`).
    pub fn extract_file_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut push_unique = |s: &str| {
            let trimmed = s.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        };

        if let Some(obj) = self.tool_input.as_object() {
            for key in [
                "file_path",
                "path",
                "target_file",
                "Path",
                "TargetFile",
                "AbsolutePath",
            ] {
                if let Some(s) = obj.get(key).and_then(Value::as_str) {
                    push_unique(s);
                }
            }

            if let Some(arr) = obj.get("paths").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push_unique(s);
                    }
                }
            }

            if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
                for edit in edits {
                    if let Some(edit_obj) = edit.as_object() {
                        for key in ["file_path", "path", "target_file"] {
                            if let Some(s) = edit_obj.get(key).and_then(Value::as_str) {
                                push_unique(s);
                            }
                        }
                    }
                }
            }

            let mut patch_keys = vec!["patch", "diff", "patch_text", "input"];
            if self.is_apply_patch_tool() {
                // Codex hooks expose apply_patch's freeform patch body here.
                // Bash also has a `command` field, so only apply_patch treats it
                // as patch text.
                patch_keys.push("command");
            }
            for key in patch_keys {
                if let Some(patch) = obj.get(key).and_then(Value::as_str) {
                    for path in extract_paths_from_patch_text(patch) {
                        push_unique(&path);
                    }
                }
            }
        }

        if let Some(raw_patch) = self.tool_input.as_str() {
            for path in extract_paths_from_patch_text(raw_patch) {
                push_unique(&path);
            }
        }

        out
    }

    /// Extract a shell/bash command string from `tool_input` (`command`, `cmd`, or Antigravity `CommandLine`).
    pub fn extract_command(&self) -> Option<String> {
        if self.is_apply_patch_tool() {
            return None;
        }
        let obj = self.tool_input.as_object()?;
        for key in ["command", "cmd", "CommandLine"] {
            if let Some(val) = obj.get(key) {
                if let Some(s) = val.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                } else if let Some(arr) = val.as_array() {
                    let parts: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
                    if !parts.is_empty() {
                        return Some(parts.join(" "));
                    }
                }
            }
        }
        None
    }

    /// Return the assistant's final/stop message from whichever field the host CLI populated.
    pub fn assistant_message(&self) -> Option<&str> {
        self.last_assistant_message
            .as_deref()
            .or(self.stop_message.as_deref())
            .or(self.message.as_deref())
    }

    /// Heuristic check for whether this hook invocation is a shell/bash tool call.
    pub fn is_bash_tool(&self) -> bool {
        if self.extract_command().is_some() {
            return true;
        }
        if let Some(name) = self.tool_name.as_deref() {
            let lower = name.to_ascii_lowercase();
            return matches!(
                lower.as_str(),
                "bash"
                    | "shell"
                    | "local_shell"
                    | "execute_command"
                    | "run_command"
                    | "exec_command"
                    | "terminal"
                    | "pwsh"
                    | "powershell"
            );
        }
        false
    }
}

/// Extract file paths from Codex `apply_patch` or unified diff text.
///
/// Codex `apply_patch` is a stateful format: `*** Update/Add/Delete File:`
/// and `*** Move to:` are headers only at column 0 in valid section positions.
/// Context (` `), added (`+`), and removed (`-`) body lines are never treated
/// as headers, even when their content looks like a marker.
pub fn extract_paths_from_patch_text(patch: &str) -> Vec<String> {
    let parsed = parse_codex_apply_patch(patch, false);
    if parsed.has_codex_markers {
        parsed.paths
    } else {
        extract_paths_from_unified_diff(patch)
    }
}

fn patch_text_is_valid_change_data(patch: &str, require_envelope: bool) -> bool {
    if patch.trim().is_empty() {
        return false;
    }
    let parsed = parse_codex_apply_patch(patch, require_envelope);
    if parsed.has_codex_markers || require_envelope {
        return parsed.valid && !parsed.paths.is_empty();
    }
    !extract_paths_from_unified_diff(patch).is_empty()
}

#[derive(Debug)]
struct ParsedPatch {
    paths: Vec<String>,
    valid: bool,
    has_codex_markers: bool,
}

#[derive(Debug, Clone, Copy)]
enum PatchSection {
    Outside,
    Add { has_body: bool },
    Update { has_change: bool, moved: bool },
    Delete,
}

impl PatchSection {
    fn is_valid(self) -> bool {
        match self {
            PatchSection::Outside | PatchSection::Delete => true,
            PatchSection::Add { has_body } => has_body,
            PatchSection::Update { has_change, .. } => has_change,
        }
    }
}

fn header_path<'a>(line: &'a str, marker: &str) -> Option<std::result::Result<&'a str, ()>> {
    let rest = line.strip_prefix(marker)?;
    let path = rest.trim();
    if path.is_empty() {
        Some(Err(()))
    } else {
        Some(Ok(path))
    }
}

fn line_starts_codex_marker(line: &str) -> bool {
    [
        "*** Add File:",
        "*** Update File:",
        "*** Delete File:",
        "*** Move to:",
    ]
    .iter()
    .any(|marker| line.starts_with(marker))
}

fn push_parsed_path(parsed: &mut ParsedPatch, result: std::result::Result<&str, ()>) {
    match result {
        Ok(path) => parsed.paths.push(path.to_string()),
        Err(()) => parsed.valid = false,
    }
}

fn parse_codex_apply_patch(patch: &str, require_envelope: bool) -> ParsedPatch {
    let lines: Vec<&str> = patch.lines().collect();
    let has_codex_markers = lines
        .iter()
        .any(|line| line_starts_codex_marker(line) || line.trim_end() == "*** Begin Patch");
    let mut parsed = ParsedPatch {
        paths: Vec::new(),
        valid: true,
        has_codex_markers,
    };
    let Some(first_nonempty) = lines.iter().position(|line| !line.trim().is_empty()) else {
        parsed.valid = false;
        return parsed;
    };
    let first_line = lines[first_nonempty].trim();
    let has_begin = first_line == "*** Begin Patch";
    if require_envelope && !has_begin {
        parsed.valid = false;
        return parsed;
    }
    if !has_begin && first_line == "*** End Patch" {
        parsed.valid = false;
        return parsed;
    }

    let mut index = if has_begin {
        first_nonempty + 1
    } else {
        first_nonempty
    };
    let mut end_seen = false;
    let mut section = PatchSection::Outside;

    while index < lines.len() {
        let line = lines[index];
        index += 1;

        if end_seen {
            if !line.trim().is_empty() {
                parsed.valid = false;
            }
            continue;
        }

        // Context lines may start with a space and look like `*** End Patch`;
        // only a column-0 marker terminates the patch.
        if line.trim_end() == "*** End Patch" {
            if !section.is_valid() {
                parsed.valid = false;
            }
            section = PatchSection::Outside;
            end_seen = true;
            continue;
        }

        if let Some(result) = header_path(line, "*** Add File:") {
            if !section.is_valid() {
                parsed.valid = false;
            }
            push_parsed_path(&mut parsed, result);
            section = PatchSection::Add { has_body: false };
            continue;
        }
        if let Some(result) = header_path(line, "*** Update File:") {
            if !section.is_valid() {
                parsed.valid = false;
            }
            push_parsed_path(&mut parsed, result);
            section = PatchSection::Update {
                has_change: false,
                moved: false,
            };
            continue;
        }
        if let Some(result) = header_path(line, "*** Delete File:") {
            if !section.is_valid() {
                parsed.valid = false;
            }
            push_parsed_path(&mut parsed, result);
            section = PatchSection::Delete;
            continue;
        }
        if let Some(result) = header_path(line, "*** Move to:") {
            match section {
                PatchSection::Update {
                    has_change: false,
                    moved: false,
                } => {
                    push_parsed_path(&mut parsed, result);
                    section = PatchSection::Update {
                        has_change: false,
                        moved: true,
                    };
                }
                _ => parsed.valid = false,
            }
            continue;
        }

        match &mut section {
            PatchSection::Outside => {
                if line.trim().is_empty() {
                    continue;
                }
                if has_begin
                    && parsed.paths.is_empty()
                    && line
                        .strip_prefix("*** Environment ID:")
                        .is_some_and(|id| !id.trim().is_empty())
                {
                    continue;
                }
                parsed.valid = false;
            }
            PatchSection::Add { has_body } => {
                if line.starts_with('+') {
                    *has_body = true;
                } else {
                    parsed.valid = false;
                }
            }
            PatchSection::Delete => {
                parsed.valid = false;
            }
            PatchSection::Update { has_change, .. } => {
                if line == "@@" || line.starts_with("@@ ") {
                    // Context marker; change lines must follow.
                } else if line.trim_end() == "*** End of File" {
                    if !*has_change {
                        parsed.valid = false;
                    }
                } else if line.is_empty()
                    || line.starts_with(' ')
                    || line.starts_with('+')
                    || line.starts_with('-')
                {
                    *has_change = true;
                } else {
                    parsed.valid = false;
                }
            }
        }
    }

    if !section.is_valid() {
        parsed.valid = false;
    }
    if has_begin && !end_seen {
        parsed.valid = false;
    }
    parsed
}

fn extract_paths_from_unified_diff(patch: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut in_hunk = false;
    for line in patch.lines() {
        if line.starts_with("diff --git ") {
            in_hunk = false;
            continue;
        }
        if line.starts_with("@@") {
            in_hunk = true;
            continue;
        }
        if in_hunk {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("+++ ")
            .or_else(|| line.strip_prefix("--- "))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_paths_from_direct_and_patch_inputs() {
        let raw = r#"{
            "session_id": "sess-1",
            "tool_name": "apply_patch",
            "tool_input": {
                "file_path": "src/train.py",
                "edits": [{"target_file": "eval/score.py"}],
                "patch": "*** Update File: tests/test_eval.py\n+++ b/benchmarks/run.py\n"
            }
        }"#;
        let payload = HookPayload::from_json_str(raw).expect("valid payload");
        let paths = payload.extract_file_paths();
        assert_eq!(
            paths,
            vec!["src/train.py", "eval/score.py", "tests/test_eval.py"]
        );
    }

    #[test]
    fn ignores_codex_patch_body_lookalikes_and_validates_patch_content() {
        let lookalikes =
            include_str!("../tests/fixtures/codex/apply_patch_pre_body_lookalikes.json");
        let payload = HookPayload::from_json_str(lookalikes).expect("lookalike fixture decodes");
        assert_eq!(payload.extract_file_paths(), vec!["src/train.py"]);

        let move_raw = r##"{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: src/old.py\n*** Move to: src/new.py\n@@\n-old\n+new\n*** End Patch\n"}}"##;
        let move_payload = HookPayload::from_json_str(move_raw).expect("move patch decodes");
        assert_eq!(
            move_payload.extract_file_paths(),
            vec!["src/old.py", "src/new.py"]
        );

        let unified_raw = r##"{"tool_name":"apply_patch","tool_input":{"diff":"diff --git a/tests/a.py b/tests/a.py\n--- a/tests/a.py\n+++ b/tests/a.py\n@@\n--- a/fake.py\n+++ b/fake.py\n"}}"##;
        let unified = HookPayload::from_json_str(unified_raw).expect("unified diff decodes");
        assert_eq!(unified.extract_file_paths(), vec!["tests/a.py"]);

        for (label, payload) in [
            (
                "empty update hunk with file_path",
                json!({
                    "tool_name": "apply_patch",
                    "tool_input": {
                        "command": "*** Begin Patch\n*** Update File: src/train.py\n*** End Patch\n",
                        "file_path": "src/train.py"
                    }
                }),
            ),
            (
                "garbage with file_path",
                json!({
                    "tool_name": "apply_patch",
                    "tool_input": {
                        "command": "not a patch",
                        "file_path": "src/train.py"
                    }
                }),
            ),
            (
                "missing patch body with file_path",
                json!({
                    "tool_name": "apply_patch",
                    "tool_input": { "file_path": "src/train.py" }
                }),
            ),
            (
                "missing end marker with file_path",
                json!({
                    "tool_name": "apply_patch",
                    "tool_input": {
                        "command": "*** Begin Patch\n*** Update File: src/train.py\n@@\n-old\n+new\n",
                        "file_path": "src/train.py"
                    }
                }),
            ),
        ] {
            assert!(
                HookPayload::from_json_str(&payload.to_string()).is_err(),
                "{label} must fail closed"
            );
        }
    }

    #[test]
    fn extracts_command_from_string_or_array() {
        let p1 = HookPayload::from_json_str(
            r#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#,
        )
        .unwrap();
        assert_eq!(p1.extract_command().as_deref(), Some("git status"));
        assert!(p1.is_bash_tool());

        let p2 = HookPayload::from_json_str(
            r#"{"tool_name":"shell","tool_input":{"cmd":["python3","-c","print(1)"]}}"#,
        )
        .unwrap();
        assert_eq!(p2.extract_command().as_deref(), Some("python3 -c print(1)"));
    }

    #[test]
    fn parses_official_codex_apply_patch_command_payloads() {
        let single = HookPayload::from_json_str(include_str!(
            "../tests/fixtures/codex/apply_patch_pre_single.json"
        ))
        .expect("official single-file fixture decodes");
        assert_eq!(single.extract_file_paths(), vec!["src/train.py"]);
        assert_eq!(single.extract_command(), None);
        assert!(!single.is_bash_tool());

        let multi = HookPayload::from_json_str(include_str!(
            "../tests/fixtures/codex/apply_patch_pre_multi.json"
        ))
        .expect("official multi-file fixture decodes");
        assert_eq!(
            multi.extract_file_paths(),
            vec!["src/train.py", "src/models/new_model.py"]
        );

        let missing = HookPayload::from_json_str(include_str!(
            "../tests/fixtures/codex/apply_patch_pre_missing_change_data.json"
        ));
        assert!(
            missing.is_err(),
            "apply_patch without valid change data must fail closed"
        );
    }

    #[test]
    fn rejects_empty_and_non_object_json() {
        assert!(HookPayload::from_json_str("   ").is_err());
        assert!(HookPayload::from_json_str("[1, 2, 3]").is_err());
    }

    #[test]
    fn parses_antigravity_camel_case_tool_call_payload() {
        let raw_cmd = r#"{
            "conversationId": "conv-42",
            "workspacePaths": ["/workspace/proj"],
            "cwd": "/workspace/proj",
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "toolu_01",
                "name": "run_command",
                "args": { "CommandLine": "git push --force" }
            }
        }"#;
        let p_cmd = HookPayload::from_json_str(raw_cmd).expect("antigravity cmd payload");
        assert_eq!(p_cmd.session_id.as_deref(), Some("conv-42"));
        assert_eq!(p_cmd.tool_name.as_deref(), Some("run_command"));
        assert_eq!(p_cmd.extract_command().as_deref(), Some("git push --force"));

        let raw_file = r#"{
            "conversationId": "conv-42",
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "toolu_02",
                "name": "write_file",
                "args": { "Path": "eval/metrics.py", "Content": "x" }
            }
        }"#;
        let p_file = HookPayload::from_json_str(raw_file).expect("antigravity file payload");
        assert_eq!(p_file.extract_file_paths(), vec!["eval/metrics.py"]);
    }
}
