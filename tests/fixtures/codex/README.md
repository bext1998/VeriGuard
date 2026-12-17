# Codex `apply_patch` hook fixtures

These fixtures use the official OpenAI Codex hooks wire format documented at
<https://developers.openai.com/codex/hooks/> (currently redirects to
<https://learn.chatgpt.com/docs/hooks>). Codex reports file edits with
`tool_name: "apply_patch"` and carries the raw patch body in
`tool_input.command`; see the `PreToolUse` / `PostToolUse` input field tables in
the Codex Hooks documentation.

- `apply_patch_pre_single.json`: single-file `PreToolUse` update of a mutable file.
- `apply_patch_pre_multi.json`: multi-file `PreToolUse` update + add of mutable files.
- `apply_patch_pre_multi_protected.json`: multi-file `PreToolUse` touching a protected file.
- `apply_patch_pre_body_lookalikes.json`: patch body context/add/remove lines that look like file headers (must not be treated as targets).
- `apply_patch_pre_missing_change_data.json`: `apply_patch` event missing `tool_input.command` (fail-closed regression).
