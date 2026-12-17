---
name: veriguard
description: Use when a VeriGuard block appears (exit code 2), when you need to inspect protection tiers, pending single-shot release requests, vault snapshots, or the audit trail, or when preparing a project's veriguard.toml. Covers the CLI contract, the human-approval flow, and the rule that agents must never self-approve.
---

# VeriGuard skill

VeriGuard is a fail-closed runtime guardrail for AI coding agents. It blocks direct and
indirect edits to protected paths, lints Python ML pipelines, and audits contract drift.
This skill is the installable copy of `docs/agent-playbook.md`; keep them in sync.

## Non-negotiable rules

1. **Never run `veriguard approve` or `veriguard grants revoke` yourself.** Approval is
   a human decision requiring a TTY or the protected approval token; `bash_guard` blocks
   shell execution of both. Only when the diagnostic contains a
   `veriguard approve <16-hex-id> --reason "..."` line should you extract that id (it has
   no `request_id:` label) and give it to the human (or use capped `grants request` when
   the project explicitly allows it). Never read, copy, or search for `approve.token`; it is a
   mandatory-floor secret and read tools plus shell reads are blocked.
2. **Never bypass a protected path** with `chmod`, `sed -i`, `tee`, shell redirects,
   inline interpreters, force-push, or a new filename. Do not edit `veriguard.toml` or
   agent hook/config files to weaken protection.
3. **Exit code `2` is a deterministic block** or a fail-closed error. It is never `1`.
4. **A grant releases exactly one content-bound modification.** Retrying a different
   edit mints a fresh request and stays blocked.
5. **Do not disable guardrails to make tests pass.** Ask the human for a single-shot
   release instead.

## Command map

| Goal | Command |
| --- | --- |
| Inspect protection tiers, pending grants, self-grant counts, audit tail | `veriguard status --json` |
| Pending ids + copyable approve commands | `veriguard status --pending` |
| List pending release requests as JSON | `veriguard grants list --pending --json` |
| Inspect a pending request without changing state | `veriguard approve --last --dry-run` |
| Ask for a temporary release (self-grant only if capped/allowed) | `veriguard grants request --path <path> --ttl 300 --uses 1 --reason "<why>" --session-id <session> --json` |
| Wait for a human to approve | `veriguard grants wait <request_id> --timeout 120 --json` |
| Print shell completions | `veriguard completions bash` |
| Show the machine-readable CLI contract | `veriguard help --json` |
| Scan project for protection suggestions | `veriguard scan` |
| Apply reviewed suggestions (writes veriguard.toml) | `veriguard scan --json --apply` |
| Enable research protection and research ML lint (writes explicit rules) | `veriguard scan --preset ml-research` |
| Diagnose installation consistency (read-only) | `veriguard doctor` |
| Inspect snapshots + disk usage | `veriguard vault log --limit 20` |
| Machine-readable usage/snapshots | `veriguard vault log --json` |
| Preview retention/GC | `veriguard vault prune --dry-run` |
| Restore a file from a snapshot | `veriguard vault restore <snapshot_id>` |
| Open the human Web UI | `veriguard ui` |
| Human approval (never the agent) | `veriguard approve <request_id> --reason "<why>"` |
| Revoke a stale request (human) | `veriguard grants revoke <request_id>` |

Hook subcommands (`session-init`, `pre-tool`, `post-ml-lint`, `post-tool`,
`audit-intent`) read Hook JSON from stdin and are usually invoked by the host, not by
hand. They are inert in projects without a `veriguard.toml`; global protection must be
enabled explicitly with `--global-protection` or `VERIGUARD_GLOBAL_PROTECTION=1` (DSH
`requireProjectConfig: false`). `veriguard audit-intent --close-only` closes session liveness without running the
judge while preserving pending-audit state; add `--clear-pending` when intent auditing
is disabled entirely. `veriguard audit-intent --manual` runs an on-demand review even
when automatic review is disabled or a re-entry flag is set. `veriguard post-tool --skip-lint` skips only the ML linter while
still finalizing single-shot grants and the baseline.

On Windows, Claude Code's `PowerShell` tool events (`tool_name: "PowerShell"`, `tool_input.command`, matcher `Bash|PowerShell`) are guarded with the same fail-closed contract as Bash: only simple provably read-only PowerShell commands (for example `Get-Content`, `Get-ChildItem`, `Select-String`, `Test-Path`, `Where-Object`, read-only `git` subcommands) are treated as read-only; write cmdlets/redirections are resolved to paths (wildcards/comma arrays rejected, `Rename-Item` destination and tracked `Set-Location`/`Push-Location` cwd changes handled), dangerous `git` and configured `blocked_commands` are shared with Bash, and dynamic/unparseable/call-operator/subexpression/method-call/Invoke-Expression input fails closed. PowerShell write targets enter the normal pre-edit snapshot and single-shot grant finalization flow.

## Blocked-write workflow

A block has one of two shapes:

**Releasable** — stderr contains an approve line, for example:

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

1. Extract the 16-hex id after `veriguard approve` (there is no `request_id:` label).
2. Explain the needed change and the id to the human; do not approve it yourself.
3. The human approves with `veriguard approve <request_id> --reason "<why>"` or via
   `veriguard ui`.
4. Retry the exact same modification; the grant is consumed once.
5. `post-tool` commits the approved new content to the baseline.

**Sealed** — the message ends with `此路徑已設定為完全封死…` and has no
`veriguard approve` line. There is no request id; the agent cannot release it. Ask the
user to change `veriguard.toml` protection (`allow_single_grant = false` /
`locked_grant_mode = "disabled"` cause this), or use the project's own flow. Do not
guess an id and do not retry blindly.

`audit` and `delegated` tiers normally do not block: they allow the write and log
`write_logged` / `delegated_skip`, so they have no request id. If you see them in
`veriguard status`, ask the user to review the audit record or the project's guard.

### Optional capped self-grant

When the project sets `agent_self_grant = "capped"` and the rule sets
`allow_agent_self_grant = true`, ask instead of only reporting:

```bash
veriguard grants request --path src/model/x.py --ttl 300 --uses 1 \
  --reason "fix metric" --session-id "$SESSION" --json
```

Exit `0` = approved (retry the exact write), `3` = pending_human (give the id to the
human), `2` = denied. The mandatory floor, `eval/`, `tests/`, `benchmarks/`, `.claude/`,
`.codex/`, `.git/`, `veriguard.toml`, and `locked_grant_mode = "disabled"` can never be
self-granted. `--uses` currently supports only `1`.

Generic default (no preset): `eval/`, `tests/`, `benchmarks/` are NOT protected
— writes are allowed and snapshotted. Research assets are protected only when
the project enabled the `ml-research` preset or listed `[immutable].paths`;
`veriguard status` shows every effective rule and its source.

If the human declines, choose a different approach that does not touch the protected
path (or ask them to revise the rule).

## Output and format notes

- `veriguard --help` documents the exit codes and these agent notes.
- `veriguard help --json` lists every command with `stdin`, `json`, `exit_codes`,
  `summary`, and `examples`.
- `--format antigravity` only affects hook subcommands. Other commands ignore it with a
  warning and keep their normal output (for example `veriguard vault log --json`).
- The CLI name is `veriguard`; there is no `vg` alias.

## Recovery

`veriguard vault log --json` reports snapshots plus snapshot/CAS/total bytes.
`veriguard vault prune --dry-run` previews retention. `veriguard vault restore
<snapshot_id>` restores byte-for-byte. Retention is configured with
`[general].vault_retention_days` and `vault_max_snapshots`.
