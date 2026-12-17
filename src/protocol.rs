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
    /// Claude Code / Codex CLI Stop re-entry flag: this Stop is already a
    /// continuation caused by a previous Stop hook decision.
    #[serde(alias = "stopHookActive")]
    pub stop_hook_active: bool,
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

    /// Whether this hook invocation is Claude Code's Windows PowerShell tool
    /// (`tool_name: "PowerShell"`) or a `pwsh`-named shell tool.
    pub fn is_powershell_tool(&self) -> bool {
        self.tool_name
            .as_deref()
            .map(|name| {
                matches!(
                    name.trim().to_ascii_lowercase().as_str(),
                    "powershell" | "pwsh"
                )
            })
            .unwrap_or(false)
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
    Add,
    Update {
        moved: bool,
        has_change: bool,
        chunk_open: bool,
        current_chunk_has_lines: bool,
        current_chunk_eof: bool,
    },
    Delete,
}

impl PatchSection {
    fn is_valid(self) -> bool {
        match self {
            PatchSection::Outside | PatchSection::Add | PatchSection::Delete => true,
            PatchSection::Update {
                has_change,
                chunk_open,
                current_chunk_has_lines,
                ..
            } => has_change && (!chunk_open || current_chunk_has_lines),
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
    // Match Codex's lenient parser: trim the patch text and unwrap a heredoc
    // envelope (`<<EOF` / `<<'EOF'` / `<<\"EOF\"` ... `EOF`) before parsing.
    let trimmed_patch = patch.trim();
    let mut lines: Vec<&str> = trimmed_patch.lines().collect();
    if lines.len() >= 4 {
        let first = lines[0];
        let last = lines.last().copied().unwrap_or("");
        if matches!(first, "<<EOF" | "<<'EOF'" | "<<\"EOF\"") && last.ends_with("EOF") {
            lines = lines[1..lines.len() - 1].to_vec();
        }
    }

    let has_codex_markers = lines
        .iter()
        .any(|line| line_starts_codex_marker(line) || line.trim_end() == "*** Begin Patch");
    let mut parsed = ParsedPatch {
        paths: Vec::new(),
        valid: true,
        has_codex_markers,
    };
    let Some(first_raw) = lines.first().copied() else {
        parsed.valid = false;
        return parsed;
    };
    let first_line = first_raw.trim();
    let has_begin = first_line == "*** Begin Patch";
    if require_envelope && !has_begin {
        parsed.valid = false;
        return parsed;
    }
    if !has_begin && first_line == "*** End Patch" {
        parsed.valid = false;
        return parsed;
    }

    let mut index = if has_begin { 1 } else { 0 };
    let mut end_seen = false;
    let mut environment_id_seen = false;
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
            // Codex accepts an empty Add File hunk (e.g. an empty `__init__.py`).
            section = PatchSection::Add;
            continue;
        }
        if let Some(result) = header_path(line, "*** Update File:") {
            if !section.is_valid() {
                parsed.valid = false;
            }
            push_parsed_path(&mut parsed, result);
            section = PatchSection::Update {
                moved: false,
                has_change: false,
                chunk_open: false,
                current_chunk_has_lines: false,
                current_chunk_eof: false,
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
                    moved: false,
                    has_change: false,
                    chunk_open: false,
                    ..
                } => {
                    push_parsed_path(&mut parsed, result);
                    section = PatchSection::Update {
                        moved: true,
                        has_change: false,
                        chunk_open: false,
                        current_chunk_has_lines: false,
                        current_chunk_eof: false,
                    };
                }
                _ => parsed.valid = false,
            }
            continue;
        }

        match &mut section {
            PatchSection::Outside => {
                if has_begin
                    && parsed.paths.is_empty()
                    && !environment_id_seen
                    && line
                        .strip_prefix("*** Environment ID:")
                        .is_some_and(|id| !id.trim().is_empty())
                {
                    environment_id_seen = true;
                    continue;
                }
                parsed.valid = false;
            }
            PatchSection::Add => {
                if !line.starts_with('+') {
                    parsed.valid = false;
                }
            }
            PatchSection::Delete => {
                parsed.valid = false;
            }
            PatchSection::Update {
                has_change,
                chunk_open,
                current_chunk_has_lines,
                current_chunk_eof,
                ..
            } => {
                // Codex trims trailing whitespace for update markers (`@@`,
                // `@@ ...`, and `*** End of File`) but keeps leading spaces so
                // context lines that look like markers stay context lines.
                let update_line = line.trim_end();
                if update_line == "@@" || update_line.starts_with("@@ ") {
                    if *chunk_open && !*current_chunk_has_lines {
                        parsed.valid = false;
                    }
                    *chunk_open = true;
                    *current_chunk_has_lines = false;
                    *current_chunk_eof = false;
                } else if *current_chunk_eof {
                    // After `*** End of File`, Codex only permits blank lines
                    // until the next `@@` chunk or hunk/end marker.
                    if !update_line.is_empty() {
                        parsed.valid = false;
                    }
                } else if update_line == "*** End of File" {
                    if !*has_change || (*chunk_open && !*current_chunk_has_lines) {
                        parsed.valid = false;
                    } else {
                        *current_chunk_eof = true;
                    }
                } else if line.is_empty()
                    || line.starts_with(' ')
                    || line.starts_with('+')
                    || line.starts_with('-')
                {
                    *has_change = true;
                    *current_chunk_has_lines = true;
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

fn parse_unified_range(token: &str, prefix: char) -> Option<u32> {
    let rest = token.strip_prefix(prefix)?;
    match rest.split_once(',') {
        Some((_, count)) => count.parse().ok(),
        None => Some(1),
    }
}

fn parse_unified_hunk_counts(line: &str) -> Option<(u32, u32)> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "@@" {
        return None;
    }
    let old = parse_unified_range(parts.next()?, '-')?;
    let new = parse_unified_range(parts.next()?, '+')?;
    Some((old, new))
}

fn extract_paths_from_unified_diff(patch: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut hunk_remaining: Option<(u32, u32)> = None;
    for line in patch.lines() {
        if let Some((old, new)) = hunk_remaining {
            if old == 0 && new == 0 {
                hunk_remaining = None;
            } else {
                hunk_remaining = Some(match line.as_bytes().first().copied() {
                    Some(b' ') => (old.saturating_sub(1), new.saturating_sub(1)),
                    Some(b'-') => (old.saturating_sub(1), new),
                    Some(b'+') => (old, new.saturating_sub(1)),
                    Some(b'\\') => (old, new),
                    // `git diff --suppress-blank-empty` omits the leading space
                    // on empty context lines; they still consume both sides.
                    None => (old.saturating_sub(1), new.saturating_sub(1)),
                    _ => (old, new),
                });
                continue;
            }
        }
        if let Some((old, new)) = parse_unified_hunk_counts(line) {
            hunk_remaining = if old == 0 && new == 0 {
                None
            } else {
                Some((old, new))
            };
            continue;
        }
        if line.starts_with("diff --git ") {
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

        let unified_raw = r##"{"tool_name":"apply_patch","tool_input":{"diff":"diff --git a/tests/a.py b/tests/a.py\n--- a/tests/a.py\n+++ b/tests/a.py\n@@ -1,2 +1,2 @@\n keep\n--- a/fake.py\n+++ b/fake.py\n"}}"##;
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
    fn accepts_codex_empty_add_and_heredoc_wrapped_patch() {
        let empty_add = "*** Begin Patch\n*** Add File: pkg/__init__.py\n*** End Patch\n";
        let cases = [
            ("plain empty add", empty_add.to_string()),
            ("<<EOF", format!("<<EOF\n{empty_add}EOF\n")),
            ("<<'EOF'", format!("<<'EOF'\n{empty_add}EOF\n")),
            ("<<\"EOF\"", format!("<<\"EOF\"\n{empty_add}EOF\n")),
        ];
        for (label, command) in cases {
            let raw = json!({
                "tool_name": "apply_patch",
                "tool_input": { "command": command }
            })
            .to_string();
            let payload = HookPayload::from_json_str(&raw)
                .unwrap_or_else(|err| panic!("{label} must be accepted: {err}"));
            assert_eq!(
                payload.extract_file_paths(),
                vec!["pkg/__init__.py"],
                "{label} must parse the empty Add File target"
            );
        }

        let heredoc_update = "<<'EOF'\n*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr = 1e-3\n+lr = 3e-4\n*** End Patch\nEOF\n";
        let raw = json!({
            "tool_name": "apply_patch",
            "tool_input": { "command": heredoc_update }
        })
        .to_string();
        let payload = HookPayload::from_json_str(&raw).expect("heredoc update must be accepted");
        assert_eq!(payload.extract_file_paths(), vec!["src/train.py"]);
    }

    #[test]
    fn rejects_codex_empty_followup_update_chunk() {
        for (label, command) in [
            (
                "same-file empty second chunk",
                "*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr = 1e-3\n+lr = 3e-4\n@@\n*** End Patch\n",
            ),
            (
                "empty chunk before next hunk",
                "*** Begin Patch\n*** Update File: src/train.py\n@@\n-old\n+new\n@@\n*** Add File: src/other.py\n+x\n*** End Patch\n",
            ),
            (
                "same-file second Update File with empty hunk",
                "*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr = 1e-3\n+lr = 3e-4\n*** Update File: src/train.py\n@@\n*** End Patch\n",
            ),
        ] {
            let raw = json!({
                "tool_name": "apply_patch",
                "tool_input": {
                    "command": command,
                    "file_path": "src/train.py"
                }
            })
            .to_string();
            assert!(
                HookPayload::from_json_str(&raw).is_err(),
                "{label} must fail closed"
            );
        }
    }

    #[test]
    fn extracts_all_files_from_legacy_multifile_unified_diff() {
        let diff = "--- a/src/train.py\n+++ b/src/train.py\n@@ -1 +1 @@\n-lr = 1e-3\n+lr = 3e-4\n--- a/tests/test_core.py\n+++ b/tests/test_core.py\n@@ -1 +1 @@\n-assert False\n+assert True\n";
        let raw = json!({
            "tool_name": "apply_patch",
            "tool_input": { "patch": diff }
        })
        .to_string();
        let payload =
            HookPayload::from_json_str(&raw).expect("legacy multi-file unified diff decodes");
        assert_eq!(
            payload.extract_file_paths(),
            vec!["src/train.py", "tests/test_core.py"]
        );
    }

    #[test]
    fn extracts_multifile_unified_diff_with_suppressed_blank_context() {
        let diff = "--- a/src/train.py\n+++ b/src/train.py\n@@ -1,3 +1,3 @@\n line1\n\n-line3\n+line3changed\n--- a/tests/test_core.py\n+++ b/tests/test_core.py\n@@ -1 +1 @@\n-assert False\n+assert True\n";
        let raw = json!({
            "tool_name": "apply_patch",
            "tool_input": { "patch": diff }
        })
        .to_string();
        let payload = HookPayload::from_json_str(&raw)
            .expect("suppressBlankEmpty multi-file unified diff decodes");
        assert_eq!(
            payload.extract_file_paths(),
            vec!["src/train.py", "tests/test_core.py"],
            "empty context line must consume hunk counts so the next file header is parsed"
        );
    }

    #[test]
    fn accepts_codex_update_markers_with_trailing_whitespace() {
        for (label, marker) in [
            ("trailing tab", "@@\t"),
            ("trailing spaces", "@@   "),
            ("tab and spaces", "@@ \t  "),
            ("context label with trailing tab", "@@ fn main()\t"),
        ] {
            let patch = format!(
                "*** Begin Patch\n*** Update File: src/train.py\n{marker}\n-lr = 1e-3\n+lr = 3e-4\n*** End Patch\n"
            );
            let raw = json!({
                "tool_name": "apply_patch",
                "tool_input": { "command": patch }
            })
            .to_string();
            let payload = HookPayload::from_json_str(&raw)
                .unwrap_or_else(|err| panic!("{label} must be accepted: {err}"));
            assert_eq!(payload.extract_file_paths(), vec!["src/train.py"]);
        }
    }

    #[test]
    fn rejects_codex_update_lines_after_end_of_file() {
        for (label, command) in [
            (
                "added line after end-of-file",
                "*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr = 1e-3\n+lr = 3e-4\n*** End of File\n+extra\n*** End Patch\n",
            ),
            (
                "removed line after end-of-file",
                "*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr = 1e-3\n+lr = 3e-4\n*** End of File\n-extra\n*** End Patch\n",
            ),
            (
                "context line after end-of-file",
                "*** Begin Patch\n*** Update File: src/train.py\n@@\n-lr = 1e-3\n+lr = 3e-4\n*** End of File\n extra\n*** End Patch\n",
            ),
        ] {
            let raw = json!({
                "tool_name": "apply_patch",
                "tool_input": {
                    "command": command,
                    "file_path": "src/train.py"
                }
            })
            .to_string();
            assert!(
                HookPayload::from_json_str(&raw).is_err(),
                "{label} must fail closed"
            );
        }

        for (label, command) in [
            (
                "blank line then end",
                "*** Begin Patch\n*** Update File: src/train.py\n@@\n-old\n+new\n*** End of File\n\n*** End Patch\n",
            ),
            (
                "new chunk after end-of-file",
                "*** Begin Patch\n*** Update File: src/train.py\n@@\n-old\n+new\n*** End of File\n@@\n-old2\n+new2\n*** End Patch\n",
            ),
        ] {
            let raw = json!({
                "tool_name": "apply_patch",
                "tool_input": { "command": command }
            })
            .to_string();
            assert!(
                HookPayload::from_json_str(&raw).is_ok(),
                "{label} must remain valid"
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
