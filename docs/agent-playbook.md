# VeriGuard Agent Playbook

This is the canonical playbook for AI coding agents working in a VeriGuard-protected
project. `plugins/veriguard/skills/veriguard/SKILL.md` is the installable copy; keep
both files in sync (the `agent_docs` test verifies that every command they mention
exists in `veriguard --help`).

## When to use this playbook

- A tool call was blocked with `[VeriGuard BLOCK]` (exit code `2`).
- You need to inspect protection tiers, pending release requests, or recent audit events.
- You are preparing or reviewing a project's `veriguard.toml` / protection rules.
- You need to recover a file from the pre-edit vault after an approved change.

## Golden rules

1. **Never self-approve.** `veriguard approve` / `veriguard grants revoke` are human
   operations requiring a TTY or the protected approval token; `bash_guard` blocks shell
   execution of both. If you are blocked, extract the `request_id` and hand it to the
   human (or use `veriguard grants request` when the project explicitly allows capped
   self-grants). Never read, copy, or search for `approve.token` / the approval token; it is a
   mandatory-floor secret and read tools plus shell reads are blocked. Do not ask a human to
   "just say yes in chat" and then run approve yourself.
2. **Never bypass the guard.** Do not edit `veriguard.toml`, `.claude/**`, `.codex/**`,
   `.git/hooks/**`, or use `chmod`, redirects, inline interpreters, `sed -i`, `tee`,
   force-push, or new filenames to evade a protected path.
3. **Fail-closed is intentional.** Exit code `2` means "blocked or the guard could not
   prove safety". Exit code `1` is not a VeriGuard policy outcome.
4. **Retry only the exact approved modification.** A grant is bound to the old content
   hash; editing anything else mints a different request and stays blocked.
5. **Do not disable protections to make a test pass.** If a task needs a protected file
   changed, explain the need and ask for a human single-shot approval.

## CLI identity

The command is `veriguard` (no `vg` alias). `veriguard --help` includes the exit-code
contract and agent notes. For a machine-readable schema:

```bash
veriguard help --json
```

The JSON contains `name`, `version`, `exit_codes`, `notes`, and `commands[]` with
`stdin`, `json`, `exit_codes`, `summary`, and `examples` for each entry.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Allow, or Warn (warnings are printed to stderr); `grants request` approved |
| `2` | Deterministic block, fail-closed error, or `grants request` denied |
| `3` | `grants request` / `grants wait` pending human approval (not a block) |

## Command map

| Goal | Command |
| --- | --- |
| See tiers, pending grants, self-grant counts, audit tail | `veriguard status --json` |
| See pending ids + copyable approve commands | `veriguard status --pending` |
| List pending release requests as JSON | `veriguard grants list --pending --json` |
| Inspect a pending request without changing state | `veriguard approve --last --dry-run` |
| Ask for a temporary release (self-grant only if capped/allowed) | `veriguard grants request --path <path> --ttl 300 --uses 1 --reason "<why>" --session-id <session> --json` |
| Wait for a human to approve a request | `veriguard grants wait <request_id> --timeout 120 --json` |
| Revoke a stale request (human only) | `veriguard grants revoke <request_id>` |
| Print shell completions (includes pending ids helper) | `veriguard completions bash` |
| Suggest project-tailored protection rules | `veriguard scan` |
| Apply selected suggestions to `veriguard.toml` (human review first) | `veriguard scan --json --apply` |
| Enable research protection and research ML lint (writes explicit rules) | `veriguard scan --preset ml-research` |
| Diagnose installation consistency (read-only; host plugin versions, DSH snapshots, project config) | `veriguard doctor` |
| Inspect snapshots + disk usage | `veriguard vault log --limit 20` |
| Machine-readable snapshot/usage data | `veriguard vault log --json` |
| Reclaim vault space (dry-run first) | `veriguard vault prune --dry-run` |
| Restore one snapshot byte-for-byte | `veriguard vault restore <snapshot_id>` |
| Open the human configuration UI | `veriguard ui` |
| Machine-readable CLI contract | `veriguard help --json` |

Hook subcommands (`session-init`, `pre-tool`, `post-ml-lint`, `post-tool`,
`audit-intent`) read one Hook JSON object from stdin and are normally invoked by the
agent host, not by hand. They are inert in projects without a `veriguard.toml`;
global protection must be enabled explicitly with `--global-protection` or
`VERIGUARD_GLOBAL_PROTECTION=1` (DSH `requireProjectConfig: false`). `veriguard audit-intent --close-only` closes session liveness
without running the judge while preserving pending-audit state; add `--clear-pending`
when intent auditing is disabled entirely. `veriguard audit-intent --manual` runs an
on-demand review even when automatic review is disabled or a re-entry flag is set.
`veriguard post-tool --skip-lint` skips only
the ML linter while still finalizing single-shot grants and the baseline.

On Windows, Claude Code's `PowerShell` tool events (`tool_name: "PowerShell"`, `tool_input.command`, matcher `Bash|PowerShell`) are guarded with the same fail-closed contract as Bash: only simple provably read-only PowerShell commands (for example `Get-Content`, `Get-ChildItem`, `Select-String`, `Test-Path`, `Where-Object`, read-only `git` subcommands) are treated as read-only; write cmdlets/redirections are resolved to paths (wildcards/comma arrays rejected, `Rename-Item` destination and tracked `Set-Location`/`Push-Location` cwd changes handled), dangerous `git` and configured `blocked_commands` are shared with Bash, and dynamic/unparseable/call-operator/subexpression/method-call/Invoke-Expression input fails closed. PowerShell write targets enter the normal pre-edit snapshot and single-shot grant finalization flow.

## When a write is blocked

Read the actual diagnostic: a block may or may not contain a releasable request id.

### With a single-shot release (has a 16-hex id)

```text
[VeriGuard BLOCK] Tool 'Edit' attempted to modify a protected path
  檔案: eval/metrics.py
  級別: locked（單次放行：可用）
  規則: eval/**（來源: [immutable].paths）
  工具: Edit（session: 0123abcd）
  單次放行（約 15 分鐘內有效，僅限本次修改）:
    veriguard approve 0123456789abcdef --reason "核准原因"
  Web UI: 執行 `veriguard ui` → 「保護與放行」分頁 → 核准此請求（免輸入 ID）
  建議: 改用受監控的 Edit/Write 工具修改檔案…
```

The 16-hex id is the token after `veriguard approve`; there is **no** `request_id:`
label. Do this:

1. Extract that 16-hex id from the `veriguard approve <id> --reason ...` line.
2. Tell the human exactly what needs to change, why, and the id. Ask them to review
   and approve it themselves.
3. Wait. The human runs `veriguard approve <request_id> --reason "<why>"` (or approves
   it in `veriguard ui`).
4. Retry the **same** modification. The next matching pre-tool call consumes the grant.
5. After the tool succeeds, `post-tool` finalizes the baseline automatically.

### Without a release (sealed; no request id)

```text
[VeriGuard BLOCK] Tool 'Edit' attempted to modify a protected path
  檔案: eval/metrics.py
  級別: locked（完全封死（未開放單次放行））
  規則: eval/**（來源: [immutable].paths）
  工具: Edit（session: 0123abcd）
  此路徑已設定為完全封死；永久調整請由使用者編輯 veriguard.toml（會留下稽核紀錄）。
  建議: 改用受監控的 Edit/Write 工具修改檔案…
```

No `veriguard approve` line means there is no request id to hand over. This happens
when a rule sets `allow_single_grant = false` or `locked_grant_mode = "disabled"`.
Ask the user to adjust `veriguard.toml` protection; do not guess an id and do not
retry the same blocked write blindly.

`audit` and `delegated` tiers normally do **not** produce a block at all: they allow
the write and record `write_logged` / `delegated_skip`. If you see them in
`veriguard status`, there is no approval flow; follow the project's own guard or ask
the user to review the audit record.

### Optional capped self-grant

When the project sets `agent_self_grant = "capped"` and the matched rule sets
`allow_agent_self_grant = true`, you may ask for a release instead of only reporting it:

```bash
veriguard grants request --path src/model/x.py --ttl 300 --uses 1 \
  --reason "fix metric" --session-id "$SESSION" --json
```

Exit `0` = approved (retry the exact write), `3` = pending_human (tell the human the id),
`2` = denied (do not retry). The mandatory floor, `eval/`, `tests/`, `benchmarks/`,
`.claude/`, `.codex/`, `.git/`, `veriguard.toml`, and `locked_grant_mode = "disabled"`
can never be self-granted. `--uses` currently supports only `1`.

Do not do this:

- Do not run `veriguard approve` or `veriguard grants revoke` yourself (shell execution is blocked).
- Do not change the file content to make approval fail and re-trigger a different request.
- Do not invent a request id when the message has no approve line.
- Do not use bash/Python redirection, `sed -i`, `tee`, or a new filename to write the
  protected path.

## `--format antigravity`

`--format antigravity` is hook-only. It applies to `session-init`, `pre-tool`,
`post-ml-lint`, `post-tool`, and `audit-intent` (JSON decisions on stdout). Other
subcommands (`status`, `scan`, `vault`, `ui`, `approve`, `grants`, `help`) ignore the
flag, keep their normal output, and print a warning to stderr.

## Vault and retention

- `veriguard vault log --json` returns `usage` (snapshot/CAS/total bytes), `retention`,
  and the newest snapshots.
- `veriguard vault prune --dry-run` shows what retention would delete.
- Snapshots older than `[general].vault_retention_days` or beyond
  `[general].vault_max_snapshots` are pruned; CAS objects are collected only when no
  remaining snapshot, baseline entry, or grant references them.
- `session-init` applies the same retention automatically (best-effort).

## Safe examples

```bash
# Inspect what is protected and whether a release is pending
veriguard status --json

# Read a protected file without modifying it
cat eval/metrics.py

# Propose new protection rules, then let the human review/apply
veriguard scan --json

# Recover a file after a human-approved change
veriguard vault log --json
veriguard vault restore <snapshot_id>
```
