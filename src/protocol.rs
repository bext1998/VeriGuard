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
    /// Reject events that do not contain parseable change data with at least
    /// one file target, so a malformed event can never fail open.
    pub fn validate_apply_patch_change_data(&self) -> Result<()> {
        if self.is_apply_patch_tool() && self.extract_file_paths().is_empty() {
            return Err(VeriGuardError::Protocol(
                "apply_patch hook event is missing valid change data: expected a non-empty \
                 patch in tool_input.command naming at least one file target"
                    .to_string(),
            ));
        }
        Ok(())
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
                    for path in extract_paths_from_patch(patch) {
                        push_unique(&path);
                    }
                }
            }
        }

        if let Some(raw_patch) = self.tool_input.as_str() {
            for path in extract_paths_from_patch(raw_patch) {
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

/// Extract file paths referenced in unified diffs or Codex `apply_patch` payloads.
fn extract_paths_from_patch(patch: &str) -> Vec<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
            vec![
                "src/train.py",
                "eval/score.py",
                "tests/test_eval.py",
                "benchmarks/run.py"
            ]
        );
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
