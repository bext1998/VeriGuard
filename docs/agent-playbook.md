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

1. **Never self-approve.** `veriguard approve` is a human decision. If you are blocked,
   extract the `request_id` and hand it to the human. Do not run `approve`, do not ask
   a human to "just say yes in chat" and then run it yourself.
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
| `0` | Allow, or Warn (warnings are printed to stderr) |
| `2` | Deterministic block, or any fail-closed infrastructure/config/auditor error |

## Command map

| Goal | Command |
| --- | --- |
| See tiers, delegated guards, pending grants, audit tail | `veriguard status --json` |
| List single-shot release requests | `veriguard grants list --limit 10` |
| Revoke a stale request (human) | `veriguard grants revoke <request_id>` |
| Suggest project-tailored protection rules | `veriguard scan` |
| Apply selected suggestions to `veriguard.toml` (human review first) | `veriguard scan --json --apply` |
| Inspect snapshots + disk usage | `veriguard vault log --limit 20` |
| Machine-readable snapshot/usage data | `veriguard vault log --json` |
| Reclaim vault space (dry-run first) | `veriguard vault prune --dry-run` |
| Restore one snapshot byte-for-byte | `veriguard vault restore <snapshot_id>` |
| Open the human configuration UI | `veriguard ui` |
| Machine-readable CLI contract | `veriguard help --json` |

Hook subcommands (`session-init`, `pre-tool`, `post-ml-lint`, `post-tool`,
`audit-intent`) read one Hook JSON object from stdin and are normally invoked by the
agent host, not by hand.

## When a write is blocked

A block diagnostic on stderr contains the protected path, tier, rule/source, and a
single-shot `request_id` (16 hex characters), for example:

```text
[VeriGuard BLOCK] ... request_id: 0123456789abcdef ...
```

Do this:

1. Parse the 16-hex `request_id` from the diagnostic.
2. Tell the human exactly what needs to change, why, and the request id. Ask them to
   review and approve it themselves.
3. Wait. The human runs `veriguard approve <request_id> --reason "<why>"` (or approves
   it in `veriguard ui`).
4. Retry the **same** modification. The next matching pre-tool call consumes the grant.
5. After the tool succeeds, `post-tool` finalizes the baseline automatically.

Do not do this:

- Do not run `veriguard approve` yourself.
- Do not change the file content to make approval fail and re-trigger a different request.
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
