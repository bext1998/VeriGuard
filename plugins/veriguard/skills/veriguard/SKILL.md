---
name: veriguard
description: Use when a VeriGuard block appears (exit code 2), when you need to inspect protection tiers, pending single-shot release requests, vault snapshots, or the audit trail, or when preparing a project's veriguard.toml. Covers the CLI contract, the human-approval flow, and the rule that agents must never self-approve.
---

# VeriGuard skill

VeriGuard is a fail-closed runtime guardrail for AI coding agents. It blocks direct and
indirect edits to protected paths, lints Python ML pipelines, and audits contract drift.
This skill is the installable copy of `docs/agent-playbook.md`; keep them in sync.

## Non-negotiable rules

1. **Never run `veriguard approve` yourself.** Approval is a human decision. Extract the
   16-hex `request_id` from the block diagnostic and give it to the human.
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
| Inspect protection tiers, pending grants, audit tail | `veriguard status --json` |
| List release requests | `veriguard grants list --limit 10` |
| Show the machine-readable CLI contract | `veriguard help --json` |
| Scan project for protection suggestions | `veriguard scan` |
| Apply reviewed suggestions (writes veriguard.toml) | `veriguard scan --json --apply` |
| Inspect snapshots + disk usage | `veriguard vault log --limit 20` |
| Machine-readable usage/snapshots | `veriguard vault log --json` |
| Preview retention/GC | `veriguard vault prune --dry-run` |
| Restore a file from a snapshot | `veriguard vault restore <snapshot_id>` |
| Open the human Web UI | `veriguard ui` |
| Human approval (never the agent) | `veriguard approve <request_id> --reason "<why>"` |
| Revoke a stale request (human) | `veriguard grants revoke <request_id>` |

Hook subcommands (`session-init`, `pre-tool`, `post-ml-lint`, `post-tool`,
`audit-intent`) read Hook JSON from stdin and are usually invoked by the host, not by
hand.

## Blocked-write workflow

1. Read stderr: note the path, tier, rule/source, and the 16-hex `request_id`.
2. Explain the needed change and the request id to the human; do not approve it yourself.
3. The human approves with `veriguard approve <request_id> --reason "<why>"` or via
   `veriguard ui`.
4. Retry the exact same modification; the grant is consumed once.
5. `post-tool` commits the approved new content to the baseline.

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
