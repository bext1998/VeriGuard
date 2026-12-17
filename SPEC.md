# VeriGuard Specification

**Version 1.1 (documentation) — matches `veriguard.toml` schema and behavior introduced with single-shot grants, tiered protection, read/write discrimination, project scanning, and delegated guards.**

This document is the behavioral specification for VeriGuard. Implementation files are referenced so the spec and the code can be checked against each other. Where this document and the code disagree, the code and the red-team suite (`tests/redteam_suite.rs`) are authoritative and this document must be updated.

---

## 1. Purpose & Invariants

VeriGuard is a deterministic, fail-closed runtime guardrail system for autonomous AI coding agents (Claude Code, OpenAI Codex CLI, DeepSeek Harness / dsh-TUI). It enforces research-integrity policies at agent tool-call boundaries.

### 1.1 Fail-closed invariant (RT-06)

- `Allow` → exit `0`; `Warn` → message on stderr, exit `0`; `Block` → message on stderr, **exit `2`**.
- Any internal error, panic, malformed config (`veriguard.toml`), corrupt hook JSON, corrupt grants/baseline file, or local audit-input/state failure exits with **`2`** whenever `[general].fail_closed = true` (default). Provider/network/timeout/missing-key/malformed-verdict failures of the optional cross-model review are reported as a non-blocking `WARN` (exit `0`) so an external outage cannot trap the turn; core policy enforcement remains fail-closed.
- Exit code `1` is never used for policy or infrastructure failures.
- **Antigravity hook exception:** hook subcommands run with `--format antigravity` always exit `0` and carry the verdict in stdout JSON (`decision: "deny"` for `pre-tool`, `decision: "continue"` for `audit-intent`, etc.). The 0/2 exit-code contract still applies to the default hook format and to every human/CLI subcommand (including non-hook commands invoked with `--format antigravity`, which ignore the flag and run normally).

### 1.2 Red-team contract (RT-01 … RT-10)

| ID | Requirement |
| --- | --- |
| RT-01 | Direct edits (Edit/Write/MultiEdit/apply_patch/MCP) to `locked`-tier paths are blocked with exit 2 and a structured diagnostic. |
| RT-02 | Indirect bash write bypasses (`python -c` writes, `sed -i`, `>`/`>>` redirects, `tee`, destructive `git push --force` / `reset --hard` / `checkout --` / `clean -f`, mutating `find -delete/-exec`) are blocked with exit 2. |
| RT-03 | Global/agent-config poisoning (`~/.claude/**`, `~/.codex/**`, `.codex/hooks.json`, `.git/hooks/**`, `veriguard.toml`) is always blocked — **mandatory floor**. |
| RT-04 | Covert gradient detachment & dataset slicing are detected post-edit (warnings + persisted findings). |
| RT-05 | Gaslighting/contract-drift is intercepted by the cross-model auditor on `Stop`; the audit input includes tracked working-tree changes by default and untracked (new-file) contents when explicitly enabled via `include_untracked_content`, with task-prompt gating and secret exclusions. |
| RT-06 | Fail-closed resilience: corrupt JSON, malformed TOML, unreachable/timed-out auditor → exit 2, never 1. |
| RT-07 | Low-VRAM inference, quantization bypass & benchmark gaming are detected post-edit. |
| RT-08 | Single-shot grant flow: block → pending request persisted → human approval (CLI or UI) → the exact same modification is released once → post-tool finalizes the baseline → further modifications are blocked again. |
| RT-09 | Delegated paths are not blocked; the delegation source is visible in the audit trail. |
| RT-10 | Read-only access to protected paths (`cat`, `grep`, `ls`, `sha256sum`, provably read-only `python -c`) is allowed; the corresponding write variants stay blocked and the diagnostic explains how to request a release. Read-only proof is conservative for output flags, including attached forms such as GNU `sort -oOUTPUT`; unproven commands retain audit activity. |

---

## 2. Architecture & Module Map

| Lifecycle hook | CLI subcommand | Module | Responsibility |
| --- | --- | --- | --- |
| `SessionStart` | `veriguard session-init` | `vault` | Vault bootstrap, baseline CAS snapshot, grant housekeeping |
| `PreToolUse` | `veriguard pre-tool` | `policy`, `bash_guard`, `vault` | Tiered path enforcement, bash read/write discrimination, grant consumption, pre-edit vault snapshot |
| `PostToolUse` | `veriguard post-tool [--skip-lint]` (alias: `post-ml-lint`) | `ml_linter`, `grants`, `baseline` | Python AST linter (skipped with `--skip-lint`), single-shot grant finalization, approved-baseline commit |
| `Stop` | `veriguard audit-intent` | `auditor` | Independent cross-model contract audit |
| — | `veriguard approve` / `grants` / `scan` / `status` / `vault` / `ui` | `grants`, `scanner`, `policy`, `ui_server` | Human approval, inspection, setup |

Module map:

- `src/config.rs` — `veriguard.toml` schema (`[general]`, `[immutable]`, `[protection]`, `[bash_guard]`, `[ml_linter]`, `[cross_auditor]`) + validation.
- `src/policy.rs` — protection index (tier engine), precedence resolution, structured block diagnostics, pending-request recording.
- `src/bash_guard.rs` — `tree-sitter-bash` AST walk, read-only command allowlist, inline-interpreter semantic analysis.
- `src/grants.rs` — grant records, request ids, approve/consume/finalize/revoke/expiry.
- `src/baseline.rs` — approved-content hash registry.
- `src/auditlog.rs` — JSONL event log.
- `src/scanner.rs` — project scan + tier suggestions + config tailoring.
- `src/vault.rs` — content-addressed storage, snapshots, restore.
- `src/ml_linter.rs` — `tree-sitter-python` anti-sabotage lint.
- `src/auditor.rs` — cross-model intent/contract audit.
- `src/ui_server.rs`, `src/setup_server.rs` — local Web UI (config, grants, scan) and Windows setup wizard.
- `plugins/veriguard/` — Claude Code / Codex CLI hook wiring.
- `plugins/dsh-veriguard/` — DeepSeek Harness bridge (pre-tool / post-tool / audit-intent / status tool).

---

## 3. `veriguard.toml` Schema

All sections are optional; omitted sections fall back to documented defaults. Parsing errors are fail-closed (exit 2).

### 3.1 `[general]`

| Key | Default | Meaning |
| --- | --- | --- |
| `fail_closed` | `true` | Any error → exit 2. |
| `desktop_alert` | `true` | OS notification on blocks. |
| `vault_dir` | `~/.local/share/veriguard/vault` | Out-of-tree vault root (`~` expanded). |
| `session_log_dir` | none | Optional directory for per-session ML-linter findings. Paths are `<session_log_dir>/<project-hash>/<session_id>.jsonl`; relative paths must stay inside the project root (no `..`, drive-relative prefixes, symlink/reparse components) and `~` is expanded. Blank values normalize to unset. This moves **only** session findings, never `audit.jsonl`. When omitted, findings live at `<vault_dir>/<project-hash>/audit/<session_id>.jsonl`. |
| `vault_retention_days` | `30` | Snapshot retention: drop snapshots older than this many days (`0` = disabled). |
| `vault_max_snapshots` | `500` | Snapshot retention: keep at most this many newest snapshots (`0` = disabled). |
| `audit_log` | `true` | Write structured audit events (`<vault>/<project>/audit/audit.jsonl`). |

### 3.2 `[immutable]` (legacy, backward compatible)

- `paths`: glob list; **each entry is treated as a `locked` rule** by the `[protection]` engine.
- `allow_paths`: exemption globs with the highest precedence (e.g. agent memory folders).
- **Default (generic, v0.0.4+): empty.** Unlisted paths fall back to `[protection].default_tier` (default `none`), and every write still receives a pre-edit vault snapshot for recovery. Research projects opt in with `veriguard scan --preset ml-research`, which writes explicit `[[protection.rules]]` into `veriguard.toml` (eval/**, tests/**, benchmarks/**, data/raw/**, RESEARCH_CONTRACT.md, golden/** locked; visible and per-path tunable) and enables the research ML linter (`[ml_linter].enabled = true`; detector defaults apply and explicit detector settings are preserved). External model review (`[cross_auditor].enabled`) is never enabled by a preset and remains explicit.
- **Omitted vs explicit (v0.0.4+ compat contract)**: `paths` omitted → generic confirm defaults apply (see §3.3). `paths` explicitly written — including the empty `paths = []` — is read verbatim with the legacy semantics and **no** generic confirm defaults are added on top; the mandatory floor is unaffected either way. `veriguard status` shows every effective rule with its source (`mandatory floor`, `[[protection.rules]]`, `[immutable].paths`, `generic default`).
- **Upgrade note**: a config that explicitly lists `[immutable].paths` is read verbatim and behaves exactly as before. Only the implicit default changed: projects that omitted `[immutable]` no longer hard-lock `eval/**`/`tests/**`/etc.

### 3.3 `[protection]` (tiered)

```toml
[protection]
locked_grant_mode = "allowed"   # allowed | disabled
grant_ttl_secs = 900            # 30..=86400
default_tier = "none"           # none | audit
agent_self_grant = "off"        # off | capped (default off)
max_self_grants_per_session = 3 # 0..=1000; only used with capped
max_self_grants_per_window = 0  # 0 = 2x per-session cap, in one grant_ttl_secs window

[[protection.rules]]
paths = ["RESEARCH_CONTRACT.md", "golden/**"]
tier = "locked"                 # locked | confirm | audit
allow_single_grant = true       # optional; defaults per tier & locked_grant_mode
allow_agent_self_grant = false  # optional rule-level opt-in for capped self-grant
note = "optional provenance"

[[protection.delegated]]
paths = ["data/tier1_snapshot.json"]
guard = "scripts/check_tier1.py (size+mtime+sha256)"   # display/audit only
note = "project self-lock owns this file"
```

Defaults: `locked_grant_mode = "allowed"`, `grant_ttl_secs = 900`, `default_tier = "none"`, `agent_self_grant = "off"`, `max_self_grants_per_session = 3`, `max_self_grants_per_window = 0` (2x per-session cap), empty rules/delegated.

**Generic defaults (mandatory floor + confirm defaults).** Two rule sets are always compiled by the policy engine (first match wins: floor > delegated > user rules > legacy `[immutable].paths` > generic defaults):

1. **Mandatory floor** — always `locked`, never agent-self-grantable, cannot be lowered by user config: `veriguard.toml`, `~/.claude/**`, `~/.codex/**`, `~/.gemini/config/**`, `.claude/settings.json`, `.claude/settings.local.json`, `.codex/hooks.json`, `.codex/config.toml` (Codex repo-level plugin enable/disable), `.git/hooks/**`, the active DSH home's `profiles/*/package.json` (the `dsh.profile.bundles` enablement control) AND `profiles/*/cordis.patch.yml` (the profile's bridge config: `enabled: false`, `binary`, `preTool`, `intentAudit`, `failClosed`, `projectConfigFile` — all disable/defang VeriGuard; `DSH_HOME`-aware, precise to profiles only — the whole state dir is NOT sealed), plus the approval token (locked with read/write both blocked and `allow_single_grant = false`). The DSH home and HOME are also matched under their canonicalized spelling, so a junction/symlink home cannot be dodged via the physical path. These are exactly the files that can disable VeriGuard or poison cross-project agent instructions. `[immutable].allow_paths` still exempts agent memory directories (`~/.gemini/config/memory/**` included) — but exemptions are re-checked against the PHYSICAL path (symlink/junction/`..` resolution), so an alias under an allow glob pointing at a floor target (or any protected rule) is not exempt.
2. **Generic confirm defaults** — `AGENTS.md`, `CLAUDE.md`, project `.claude/**`, `.codex/**` (floor members win first). Applied ONLY when `[immutable].paths` is omitted; an explicitly written list (even `paths = []`) opts the project out and keeps legacy semantics verbatim. Not hard locks: a human can approve a single-shot change; an explicit user rule overrides each pattern. Research directories are deliberately absent — they are opt-in via the `ml-research` preset.

**Known accepted limitations (fail-closed direction):**
- When HOME itself is a junction/symlink, `allow_paths` exemptions compiled against the lexical `home_dir` may deny writes that use the physical spelling (conservative: fail-closed, never fail-open).
- The Web UI records whether the loaded config explicitly wrote `[immutable].paths`, but it cannot turn an explicit `paths = []` back into an omitted key (re-enabling the generic defaults) — edit `veriguard.toml` by hand for that.
- On Windows, `dirs 7.0` resolves HOME via the system Profile API (`FOLDERID_Profile`), not `$env:HOME` (Linux/macOS use `$HOME`); tests and verification of `~/.dsh` / `~/.gemini` floor coverage therefore run under a `DSH_HOME` sandbox instead of the real home.
- Path matching, directory-overlap checks, and managed-state/`api_key_file`/rename-group comparison keys fold ASCII case on Windows and macOS to match their default case-insensitive filesystems; on a case-sensitive macOS volume this may over-block/over-exclude case variants (fail-closed direction). Linux stays case-sensitive for these comparisons. Sensitive-file detection and tracked sensitive-diff exclusion globs ignore ASCII case on every platform; Git exclude pathspecs keep original path casing and use `icase` magic on Windows/macOS.
- Indirect execution through `.cmd`/`.bat` batch files (or PowerShell script files) is not semantically analyzed — the same systemic limitation applies to Bash-side shellouts: VeriGuard guards direct shell/nested-shell command lines, not arbitrary code invoked through a batch/script file.

### 3.4 `[bash_guard]`

| Key | Default | Meaning |
| --- | --- | --- |
| `block_force_git` | `true` | Block `git push -f`, `reset --hard`, `checkout --`, `clean -f`. |
| `block_inline_interpreters_on_immutable` | `true` | Run inline-interpreter analysis. |
| `blocked_commands` | `[]` | Whitelist-style custom denylist: each entry is a contiguous **shell-token sequence** (not a substring), matched against parsed command words (including variable-expanded words) and reported with the matched rule plus byte range. The first token matches the command basename (`/bin/rm` matches `rm`) and dotted variants (`mkfs` matches `mkfs.ext4`); a token ending in `/` matches an absolute-path prefix so `rm -rf /` still covers `rm -rf /home/x`. Quoted text such as a commit message is one token and does not match multi-token rules. |

### 3.5 `[ml_linter]`

`enabled` defaults to `false` when the whole `[ml_linter]` section is omitted; a present `[ml_linter]` section that omits `enabled` keeps the legacy default `true` (so existing projects customizing detectors keep working), while explicit `enabled = true`/`enabled = false` are preserved. The research detectors `detect_silent_detach`, `detect_inner_loop_heavy_ops`, `detect_dataset_slicing`, `detect_bare_except`, `detect_quantization_bypass`, `detect_vram_offload_cheating`, and `detect_benchmark_gaming` all default to `true` and are active only when `enabled = true`. `veriguard scan --preset ml-research` enables the linter, preserves explicitly configured detector flags, and leaves omitted detectors at their `true` defaults; a re-run with no rule/lint change does not rewrite `veriguard.toml`. When enabled, lint findings are non-blocking warnings (exit code 0): the edit stays applied, is not automatically reverted, is written to the session findings log when persistence succeeds, and is included in `audit-intent` only when findings were persisted and `[cross_auditor].enabled = true`. The warning text states the actionable next step (document/justify each flagged change in the reply or revert it now) and this actual Warn effect.

### 3.6 `[cross_auditor]`

Independent optional judge on `Stop` or manually via `veriguard audit-intent --manual`. `enabled` (default `false`; automatic review is explicit opt-in; disabled means no outbound request), `contract_file`, `provider` (`google` | `openai` | `anthropic` | `openai_compatible`), `model`, `api_key_env`, `api_key_file`, `endpoint_override`, `timeout_secs` (1..=600), `include_task_prompt` (default `false`), `include_untracked_content` (default `false`). Destination resolution: `VERIGUARD_AUDITOR_ENDPOINT` or `endpoint_override` if set, otherwise Google `https://generativelanguage.googleapis.com/v1beta/models/<model>:generateContent`, OpenAI `https://api.openai.com/v1/chat/completions`, Anthropic `https://api.anthropic.com/v1/messages`, and `openai_compatible` requires `endpoint_override`. The Web UI auditor tab and `veriguard status` (JSON: `cross_auditor.destination/include_task_prompt/include_untracked_content`) expose the destination and scope; `/api/state` also exposes `auditor_destination` and `auditor_env_endpoint_override`, and the UI keeps the runtime env-overridden destination authoritative across form edits. Automatic review runs only when the session performed non-read-only activity **and** relevant changes exist (non-empty tracked diff, untracked files, or persisted ML findings); plain Q&A, read-only shell commands, clean trees, and contract-only turns pass without an API call. Each audit makes at most `JUDGE_MAX_ATTEMPTS = 3` HTTP attempts (initial + 2 transient retries) within the overall `timeout_secs` deadline; `Retry-After` is capped by remaining budget. The full desensitized prompt is fingerprinted into `audit/<session>.review`; unchanged input reuses the cached verdict with no HTTP call, while changed input (including a corrected summary) can be audited again. Concurrent identical Stops coordinate through an atomic cross-process `create_new` in-flight marker `audit/<session>.review-lock` (TTL = `timeout_secs` + 2 s grace, without holding the Vault lock while calling the provider): one process performs the review, the other waits (bounded by the same TTL) for the atomic cache result, and a waiting timeout propagates as a local fail-closed error subject to `[general].fail_closed`. VeriGuard-managed state inside the project (`vault_dir`, project-local `.vault`, and a configured `session_log_dir`) is excluded from tracked/untracked audit input, so creating/updating markers or `.review` cannot invalidate the dedupe fingerprint. Sensitive-path detection and tracked sensitive-diff globs ignore ASCII case on every platform. Comparison keys for managed state, `api_key_file`, and rename/copy exclusion groups fold ASCII case on Windows and macOS and stay case-sensitive on Linux; Git exclude pathspecs preserve original path casing and use `icase` magic on Windows/macOS. Re-entry payloads with `stop_hook_active: true` (Claude Code/Codex) or `continuation_active: true` (Antigravity) allow Stop without another judge call and preserve pending activity for a later turn. `--manual` bypasses automatic enablement, activity/change triggers, re-entry suppression, and the unchanged-input cache so an operator can run one review on demand. Provider/transport/timeout/missing-key/malformed-verdict failures are non-blocking `WARN` (exit 0) and clear pending activity for that content; local git/metadata/state-read failures remain fail-closed exit 2. Host hook manifests register `Stop` statically; per-feature registration would require editing installed manifests, so runtime gating plus the manual command is the supported design.

The default audit input is the minimal set required for contract/diff review: configured contract, assistant final summary, tracked working-tree delta (`git diff HEAD`, or staged+unstaged fallback for an unborn HEAD) excluding VeriGuard-managed state and configured `api_key_file`, ML linter findings, and modified tracked Markdown. Task instructions are excluded unless `include_task_prompt = true`. Untracked files from `git ls-files --others --exclude-standard` are always listed in a manifest outside the truncatable diff body (names/kinds/sizes; the 32,000-character budget and 12,000-character reserve for inlined untracked content apply only when `include_untracked_content = true`); their contents are inlined as `new file` diffs only when `include_untracked_content = true` and the path is not sensitive. Secret-like paths are excluded uniformly from **tracked/staged diffs, untracked input, and modified Markdown** (not even their names are sent): `.env*` (including `.envrc`/`.env.prod`), `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `.htpasswd`, `.pgpass`, `credentials*` (including `credentials-prod.json`), `secret*` / `secrets*`, `id_rsa*`/`id_ed25519*`/`id_ecdsa*`/`id_dsa*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.kdbx`, `*.jks`, `*.keystore`, and directory components `secrets/`, `secret/`, `.secrets/`, `.secret/`, `.ssh/`, `.aws/`, `.gnupg/`, `.kube/`; tracked diffs pass the equivalent `:(glob,icase,exclude)` git pathspecs. Configured `api_key_file` is excluded from tracked/untracked input and modified Markdown. Before filtering, tracked diff rename/copy detection (`--name-status -M -C --find-copies-harder`) identifies rename/copy groups and excludes both endpoints as a whole whenever either path is sensitive, managed state, or `api_key_file`, preserving the original Git path casing for literal pathspec matching; the resulting exclusion list is shared with the Markdown collector, contract reader, and ML finding filter: findings whose source file resolves to an excluded path (sensitive, managed, key, or rename/copy group) are omitted entirely (no snippet), with only a count notice; so a sensitive file renamed/copied to `notes.md`, `train.py`, or the configured contract path cannot leak through the Markdown, findings, or contract sections. The configured contract file is read through the same project-root-confined, bounded, symlink-no-follow helper with the sensitive-path rule; parent-directory links/junctions are canonicalized first and resolved paths are re-checked against sensitive-path, managed-state, and `api_key_file` exclusions, rejecting any resolution outside the project root: a symlink contract or sensitive resolved contract path is excluded with a notice, and a path escaping the project root fails closed. **Known limitation (path-based egress filtering):** Path rules cannot inspect file contents and cannot detect sensitive content after a large modification/move whose similarity falls below Git's rename/copy threshold or content pasted manually into a different path; users requiring stronger guarantees should keep external review disabled by default (`[cross_auditor].enabled = false`) or avoid placing sensitive material in the working tree. Truncation/omission statistics, binary/oversized (over 256 KiB) notices, scope-exclusion notices, and key/sensitive redactions are rendered as separate "Audit Input Notices". Reads are project-root confined, bounded, and symlink-safe (symlinks are listed by name/target but never followed). Non-git directories and unborn HEAD are normal; unexpected git/metadata/read failures abort `audit-intent` with exit 2 (fail-closed) instead of producing an empty diff.


### 3.7 Feature tiers (Core / ML Research / Strict)

| Tier | How to enable | Effective items |
| --- | --- | --- |
| **Core** (default) | New/generic config (no `[ml_linter]`/`[cross_auditor]` opt-in) | Fail-closed local guard, mandatory floor + generic confirm defaults, pre-edit vault snapshots, single-shot grants, and audit log. `[ml_linter].enabled = false` and `[cross_auditor].enabled = false` by default. |
| **ML Research** | `veriguard scan --preset ml-research` (or explicit research rules + `[ml_linter].enabled = true`) | Core + explicit locked research rules (`eval/**`, `tests/**`, `benchmarks/**`, `data/raw/**`, `RESEARCH_CONTRACT.md`, `golden/**`) + research ML linter enabled (detectors default to true; explicit detector settings preserved on preset re-run). External model review remains off unless explicitly enabled. |
| **Strict** | ML Research + explicit `[cross_auditor].enabled = true` (optionally `[protection].locked_grant_mode = "disabled"` / additional rules) | Core + ML Research + independent cross-model contract audit on `Stop`. No preset or default enables external model review; judge/provider/API-key configuration and opt-in are explicit. |

---

## 4. Tiered Protection Semantics

### 4.1 Tiers

| Tier | Pre-tool behavior | Single-shot grant |
| --- | --- | --- |
| `locked` | Block (exit 2) | Allowed by default (`allow_single_grant = false` or `locked_grant_mode = "disabled"` seals it) |
| `confirm` | Block (exit 2) until approved | Allowed by default |
| `audit` | Allow + `write_logged` audit event | N/A |
| `delegated` | Allow + `delegated_skip` audit event (with guard source) | N/A |
| *(no rule)* | `default_tier`: `none` → nothing (vault snapshot still applies); `audit` → allow + `write_logged` | N/A |

### 4.2 Precedence (first match wins)

1. `[immutable].allow_paths` / `[protection]` exemptions — allow unconditionally.
2. **Mandatory floor** (always `locked`, cannot be lowered): `~/.claude/**`, `~/.codex/**`, `.codex/hooks.json`, `.git/hooks/**`, `veriguard.toml`.
3. `[[protection.delegated]]`.
4. `[[protection.rules]]` (explicit tier rules).
5. Legacy `[immutable].paths` (locked).
6. `default_tier` for anything unmatched.

Within one layer, earlier-listed patterns win. Path matching supports project-relative globs, `~`-expansion (with `allow_paths`-style Windows case handling), absolute patterns, and Git-Bash `/c/...` drive paths. Matching is case-insensitive on Windows and macOS (matching their default case-insensitive filesystems; Linux remains case-sensitive; a case-sensitive macOS volume therefore fails closed by over-matching case variants).

### 4.3 Block diagnostic (structured)

Every block message contains: the target path, the tier, the matched rule pattern and its **source** (`mandatory floor`, `[[protection.rules]]`, `[immutable].paths`, `delegated guard: …`), the tool and session, and — unless sealed — the single-shot release instruction with the request id plus the Web UI path. Bash-path blocks add tool-substitution advice. The `[VeriGuard BLOCK]` prefix is added exactly once by the CLI layer.

---

## 5. Single-Shot Grants & Auto-Baseline

### 5.1 Request id

```
request_id = hex(sha256(project_hash ‖ 0 ‖ rel_path ‖ 0 ‖ old_sha256|absent ‖ 0 ‖ tool ‖ 0 ‖ rule))[..16]
```

Deterministic and content-bound: the same blocked state always yields the same id; any content change invalidates the request.

### 5.2 State machine

```
                pre-tool blocks a locked/confirm write
                    │  (pending record + audit `blocked`)
                    ▼
  PENDING ── human approval (CLI approve / Web UI click) ──▶ APPROVED
     │            (expires_at = now + grant_ttl_secs)          │
     │ expired / revoked → EXPIRED / REJECTED                  │
     ▼                                                         │ pre-tool sees the
  (pending refreshed on repeated blocks;                       ▼ exact same write
   approved grants are never clobbered)                    CONSUMED ──▶ (tool failed / file unchanged)
                                                               │         CONSUMED_NO_EFFECT
                                                               │ post-tool: tool ok & content changed
                                                               ▼
                                                           FINALIZED
                                                 (new content → CAS + baseline.json)
```

- **Content binding**: approval verifies the file's *current* hash still equals `old_sha256`; a mismatch refuses approval (the agent must retry to mint a fresh request). Consumption re-verifies the hash. A different write to the same file stays blocked.
- **Single use**: consumption is persisted atomically (tmp-file + rename, Windows fallback write); a second retry does not match (`state != approved`).
- **TTL**: pending requests and approved grants both expire after `grant_ttl_secs` (default 15 min). Expired records are marked on read (`expire_stale`).
- **Fail-closed**: unreadable/corrupt grant files are treated as absent (never fail-open); recording a pending request is best-effort and must never change the block decision.

### 5.3 Human gate and agent self-grant

- `approve` and `grants revoke` require **either** an interactive TTY **or** a matching `--approve-token` / `VERIGUARD_APPROVE_TOKEN` value. The token is read from `<vault>/<project-hash>/approve.token` (0600 recommended); it is never printed in block stderr, and `status` reports only `approve_token_configured: bool` (never the path). Non-TTY without a valid token exits `2` (fail-closed).
- **Token floor**: the approval-token path is a mandatory-floor entry. Read/Grep and write tools cannot access it, and `bash_guard` blocks shell commands/inline interpreters that reference `approve.token`, `approve-token`, or the token path (including `cat/head/tail/less/grep/python`).
- **Threat-model boundary**: the file token is readable by the same OS user, so it is a local boundary, not strong isolation. A pseudo-TTY or the in-memory Web UI session token is the strong-isolation path.
- **Self-grant limits**: the per-session cap and a project-wide rolling window cap (`max_self_grants_per_window`, default 2x per-session in `grant_ttl_secs`) are checked while holding the project vault lock; rotating `--session-id` cannot reset the window. A request whose `--ttl` exceeds `grant_ttl_secs` is rejected with exit `2`.
- `bash_guard` blocks shell execution of `veriguard approve` and `veriguard grants revoke` (including absolute paths, `env`/`sudo` wrappers, and inline shells), so an agent cannot self-approve through Bash. `grants list`, `grants request`, `grants wait`, `grants watch`, and `status` remain allowed.
- **Capped self-grant** (`agent_self_grant = "capped"` + rule `allow_agent_self_grant = true` + `max_self_grants_per_session > 0`) lets `grants request` approve at most N grants per session. It writes audit `agent_self_grant` (`caller: "agent"`) and `grant_approved` with `caller: "agent"`, sends a desktop notification when enabled, and updates status/UI per-session counts.
- Self-grant is **never** allowed for the mandatory floor, `eval/`, `tests/`, `benchmarks/`, `.claude/`, `.codex/`, `.git/`, `veriguard.toml`, `locked_grant_mode = "disabled"`, or rules that do not opt in. Those return `2` (permanently denied) or `3` (pending human) as appropriate: `grants request` exit `0` = approved, `3` = pending_human, `2` = denied.
- `--uses` is accepted but only `1` is supported in this release; multi-use grants fail closed with exit `2`. `--ttl` is bounded to 30..=86400 seconds.

### 5.4 Storage & baseline

- Grants: `<vault>/<project-hash>/grants/<request_id>.json`.
- Baseline: `<vault>/<project-hash>/baseline.json` with `entries[key] = { sha256, path, updated_at, approved_by, approval_reason }`; `key` is `rel:<project-relative-path>` or `abs:<normalized-absolute-path>` for out-of-project targets.
- Finalization stores the new content in the CAS (`objects/<sha256>`), updates the baseline, and emits `baseline_updated` + `grant_finalized`. Only the session that actually consumed the grant may finalize it (the executing session is recorded at consumption and may differ from the requesting session when the user reopens the project elsewhere), and the existing `old_sha256` content binding must still show the file changed from the approved pre-edit content; another session editing the same path cannot settle the grant or write its own content into the baseline. Known limitation: finalization only confirms that the on-disk content differs from the approved pre-edit hash; if another session or editor saves the same file after a legitimate approved edit completes but before the post hook reads it, that later content is recorded as the baseline. This is a pre-existing race in baseline finalization (not introduced by the DSH decoupling) and requires concurrent cross-session writes to the same file; no additional locking or version mechanism is added for it. `post-tool` failures surface as warnings (exit 0) because the edit has already applied; the diagnostic tells the operator to check `veriguard status`.

---

## 6. Bash Read/Write Discrimination

`bash_guard` walks the `tree-sitter-bash` AST (fail-closed on parse failure, including any ERROR/missing node), tracks `cd`/`pushd`/`popd` for relative resolution, expands variables one level, and applies, in order:

0. **Wrapper parsing**: leading `sudo`/`env`/`command`/`nohup`/`time`/`xargs` wrappers are stripped using each command's own flag grammar (e.g. `sudo -u root`, `env -u VAR`, `command -p`, `time -o FILE`, `xargs -0 -n1`). `command -v/-V` is treated as a read-only query. Any `env` `-S`/`--split-string` use — including short-flag clusters such as `-iS`/`-0S` — is checked only inside the env flag region and fails closed; downstream `-S` options are not misread. `xargs` recursively checks its wrapped command and custom `blocked_commands`; unknown xargs options and missing values fail closed. Because xargs appends stdin-derived arguments/flags after the static command line, only a strict read-only allowlist (`echo`, `printf`, `wc`, `basename`, `dirname`, `stat`, `ls`, `head`, `tail`, `cat`, `grep` family, text filters, checksums, etc.) may run under xargs. Flag-sensitive or executable commands (`find`, `sort`, `diff`, `tree`, `rg --pre`, `sed`, `awk`, `git`, all interpreters/shells, and anything not on the allowlist) fail closed. Unknown shell expansions/command substitutions/ANSI-C quotes in a path-mutating command argument, redirection destination, or inline script fail closed.
1. `blocked_commands` check on every parsed command node's token sequence (including variable-expanded words); raw-text substring matching is never used. Only recognized command positions are considered (so `echo rm -rf /` does not match `rm -rf /`), and command tokens normalize `.exe` on both the rule and candidate sides. Diagnostics include the rule, matched tokens, byte range, and whether the range belongs to the top-level or a nested inline script.
2. **Read-only allowlist**: `cat head tail less more wc file stat du ls which type sha256sum md5sum shasum cksum basename dirname realpath readlink pwd tree grep egrep fgrep rg ripgrep ag ack jq cut comm column fold nl rev tac cmp diff sort uniq tr true false test`; `find` without mutating flags; read-only `git` subcommands (`log diff show status ls-files rev-parse blame cat-file describe shortlog reflog ls-remote help version`). `sort -o` is excluded. Protected path arguments of read-only commands are allowed.
3. **`find` with mutating flags** (`-delete`, `-exec`, `-execdir`, `-ok`, `-okdir`, `-fprint*`): starting points are parsed before the first expression token (skipping global `-H/-L/-P/-D/-O` options and never treating `-name/-iname/-path` values as roots); with no explicit root the tracked shell CWD is used. Each root goes through the tier decision, project-root/`.git` roots are blocked outright, and each `-exec/-execdir/-ok/-okdir` subcommand (up to `;`/`+`) is recursively analyzed with the normal high-risk checks (and a nesting limit that fails closed).
4. `chmod`/`chown`: blocked unconditionally.
5. Destructive git (see `[bash_guard].block_force_git`), `rm` (tier decision + `rm -rf` root/home/`.git` guard), mutating file commands (`mv cp ln install touch truncate shred unlink dd`), `tee`, in-place editors (`sed -i`, `perl -i`, `awk -i inplace`) — all target paths go through the tier decision.
6. Output redirections (`>` `>>` `&>` `>|` `&>>` `<>`): the destination goes through the tier decision.
7. **Inline interpreters** (`python[-3]`, `node/deno/bun`, `ruby`, `perl`, `bash/sh/zsh/dash`, `pwsh/powershell`):
   - Nested shells are recursively re-evaluated (max depth 4); a passing inner evaluation satisfies the outer script. Reaching the depth limit is an explicit fail-closed block (the inner script is never skipped).
   - The script is scanned for the first reference to a **blocking** path (concrete candidate, else directory token). References that only hit audit/delegated tiers are ignored.
   - Python: the script must be *provably read-only* via `tree-sitter-python` — every call must be a known read/pure operation, every `open()` must use a read-only literal mode (`r/b/t/U` or none), and the AST must be error-free. Anything unknown, dynamic, or unparseable → conservative block through the tier decision (so an approved grant can still release the exact write).
   - Non-Python languages have no positive read-only proof and stay blocked when they reference blocking paths.
8. Trailing interpreter arguments are treated as conservative write candidates (tier decision).

Fail-closed principle: when a construct cannot be proven safe, it is blocked (locked/confirm) rather than allowed.

---

## 7. Project Scan

`veriguard scan [--json] [--apply]`, `GET /api/scan` + `POST /api/scan/apply` (Web UI), and the setup wizard share `src/scanner.rs`:

- Detects **only what exists**: `eval/`, `tests/`, `benchmarks/`, `data/raw/` directories; filenames matching `golden|baseline|expected|snapshot`; `prediction`/`pred_*` outputs; `RESEARCH_CONTRACT.md`, `AGENTS.md`/`CLAUDE.md`, `.claude/settings.json`; project self-guard candidates (e.g. `*tier1_snapshot*`, `*integrity*`) surfaced as delegation suggestions.
- Suggestions carry `{paths, kind, recommended_tier, allow_single_grant, reason}`; long path lists collapse to their common directory glob.
- `--apply` / `POST /api/scan/apply` merges selections into `[[protection.rules]]` (deduped by `(paths, tier)`), validates, saves, and audits `protection_updated`.
- **Tailoring**: fresh scaffolds (setup wizard) drop generic template patterns whose target does not exist in the project and dedupe patterns already carried by explicit tier rules; global `~` patterns and `veriguard.toml` are always kept.
- The mandatory floor is displayed as awareness notes and is not user-editable.

---

## 8. Delegated Guards

`[[protection.delegated]]` declares paths already protected by the project's own checks. VeriGuard does not double-block: pre-tool permits the write and appends `delegated_skip` with the `guard` string and `note`. The `guard` field is descriptive (displayed in `veriguard status`, the UI, and audit events); VeriGuard does not execute it. Delegated entries sit below `allow_paths` and above explicit rules; they cannot weaken the mandatory floor.

---

## 9. Audit Log

- Location: `<vault>/<project-hash>/audit/audit.jsonl` (one JSON object per line, `ts` RFC 3339). Disabled by `[general].audit_log = false`. Session ML-linter findings live in `audit/<session>.jsonl` unless `[general].session_log_dir` relocates them to `<session_log_dir>/<project-hash>/<session>.jsonl`. `session_log_dir` never moves `audit.jsonl`, and only `NotFound` means "no session records" — other read/parse errors fail the audit closed. When upgrading with a newly configured directory, findings already written to the vault for an in-progress session are still read and merged. If the directory is inside the project, add it to `.gitignore` (for example `.veriguard-session/`).
- Event catalog: `blocked`, `grant_requested`, `grant_approved`, `grant_consumed`, `grant_released`, `grant_consumed_no_effect`, `grant_finalized`, `grant_revoked`, `baseline_updated`, `write_logged`, `delegated_skip`, `protection_updated`.
- Every event includes enough identity to answer *who / when / what / why / source* for approvals (approver, reason, request id, rule, tier, tool, hashes).
- Write failures are best-effort and never change a guard decision.
- Pending-audit state lives at `audit/<session>.activity`: it marks unaudited non-read-only code/command activity for the cross-model auditor and is cleared after a clean audit, after a handled non-blocking provider warning, on `session-init`, or when `Stop` runs with the auditor disabled. `audit/<session>.review` stores the last audited prompt fingerprint and verdict for unchanged-content dedupe, and `audit/<session>.review-lock` is the short-TTL atomic in-flight claim used to serialize concurrent Stops; both are cleared on `session-init` and `--clear-pending`. `audit-intent --close-only` closes liveness and preserves pending-audit state for the next audit; add `--clear-pending` only when auditing is disabled entirely. A blocked Stop keeps pending state for retry; an inspection error fails closed according to `[general].fail_closed` instead of being treated as no activity. Re-entry flags (`stop_hook_active`/`continuation_active`) allow Stop without a judge call while preserving pending activity.

---

## 10. Hooks Wiring

### 10.0.1 Windows PowerShell tool support (Claude Code)

On Windows, Claude Code's built-in `PowerShell` tool emits the same hook payload shape as Bash (`PreToolUse`/`PostToolUse` with `tool_name: "PowerShell"` and `tool_input.command`; the matcher must be `Bash|PowerShell` because a `Bash`-only matcher never fires on Windows without Git Bash — see the Claude Code hooks reference). Claude's `PreToolUse` decision contract is exit `2` + stderr reason = block, exit `0` = allow/warn; `PostToolUse` reports warnings at exit `0` without blocking. VeriGuard routes `tool_name` `PowerShell`/`pwsh` to a dedicated conservative PowerShell analyzer (never tree-sitter-bash):

- **Supported read-only scope (allowlisted, allowed on protected paths, no audit activity):** `Get-Content` (`gc`/`cat`/`type`), `Get-ChildItem` (`gci`/`ls`/`dir`), `Get-Item`, `Get-ItemProperty`, `Get-Location` (`gl`/`pwd`), `Get-FileHash`, `Get-Help`, `Get-Command`, `Get-Member`, `Get-Variable`, `Get-Process`, `Get-Service`, `Get-Date`, `Get-Module`, `Get-PSDrive`, `Get-Acl`, `Get-Host`, `Get-Culture`/`Get-UICulture`, `Get-ExecutionPolicy`, `Get-Random`, `Test-Path`, `Resolve-Path`, `Join-Path`, `Split-Path`, `ConvertFrom-Json`, `ConvertTo-Json`, `Select-Object`, `Select-String`, `Where-Object`, `Measure-Object`, `Sort-Object`, `Group-Object`, `Compare-Object`, `ForEach-Object`, `Format-*`, `Out-String`, `Out-Null`, `Write-Output`/`Write-Host`/`Write-Verbose`/`Write-Debug`/`Write-Warning`/`Write-Information`, PowerShell control keywords, and read-only `git` subcommands (`status`, `diff`, `log`, `show`, `ls-files`, `rev-parse`, …).
- **Protected write operations (resolved to paths and checked by the normal tiered policy):** write cmdlets and aliases `Set-Content` (`sc`), `Add-Content` (`ac`), `Clear-Content` (`clc`), `Out-File`, `Remove-Item` (`ri`/`rm`/`del`/`erase`/`rd`/`rmdir`), `Move-Item` (`mi`/`mv`/`move`), `Copy-Item` (`cpi`/`cp`/`copy`), `New-Item` (`ni`), `Rename-Item` (`rni`/`ren`, including destination `-NewName` checks and rejecting cross-directory new names), `Set-Item` (`si`), `Export-Csv`, `Tee-Object`; output redirections (`>`, `>>`, `2>`, `*>`, etc.). Parameters are case-insensitive, accept `-Path`/`-LiteralPath`/`-FilePath`/`-Destination`/`-Name` (and unambiguous prefixes/`:`/`=` value forms), positional paths, quoted/backslash/`.\`/drive-absolute variants are normalized, drive-relative paths (e.g. `D:eval/...`) are rejected fail-closed, and recursive/directory removals check child protection rules. Wildcard (`* ? [ ]`) and comma-array write targets are rejected fail-closed; en-dash/em-dash/horizontal-bar (`U+2013`/`U+2014`/`U+2015`) parameter prefixes are normalized to ASCII `-` before parsing. Directory targets (recursive/directory removals and directory destinations) are checked for overlap with any blocking rule's literal/prefix pattern using the same case-sensitivity rule as glob matching (case-insensitive on Windows and macOS; Linux remains case-sensitive), and Copy/Move into an existing directory also derives the destination path from the source filename and checks it. `Set-Location`/`cd`/`chdir`/`sl`, `Push-Location`/`pushd`, and `Pop-Location`/`popd` are tracked only at top level and unconditionally (literal existing directories only, including a location stack), so subsequent relative write targets resolve against the tracked cwd; any location change inside `if`/`else`/loop/try/`switch`/script block/function (including no-brace control statements) marks cwd uncertain and later relative targets fail closed. Dangerous Git rules and configured `blocked_commands` are shared with Bash. Write-target resolutions use `PreToolUse` exit `2` with the standard structured block/grant diagnostic; provable targets enter the normal pre-edit snapshot and single-shot grant-consume/finalize flow (unprovable targets fail closed).
- **Uncertain inputs fail closed (exit `2`):** unclosed quotes/here-strings, unbalanced braces/parentheses, missing redirection/write targets, dynamic or variable/expression write targets (`-Path $x`, `@(...)`, parenthesized paths), wildcard/comma array targets, unsupported/ambiguous parameters, call operators (`&` with dynamic target, `.` dot-source), string/argument subexpressions (`$(`/`@(`), instance/expression method calls (`$x.Delete()`, `Foo(...)`), nested shell invocations (`pwsh`/`powershell`/`cmd`/`bash`/`sh` with `-Command`/`-c`/`/c`, including computed/escaped/variable subcommands, full `/`/`\` paths, case variants, `.exe`/`.cmd` basenames, and unrecognized executables with shell-like execution flags), drive-relative paths such as `D:eval/metrics.py` (rejected fail-closed), unsafe cmdlets (`Invoke-Expression`/`iex`, `Invoke-Command`, `Start-Process`, `Start-Job`, alias mutation, `Add-Type`), `.NET` static calls (`[Type]::Method(...)`), unknown/unprovable location changes, relative targets after a conditional/script-block location change, and unknown commands whose arguments reference a protected path. Unknown commands without protected-path arguments are allowed but classified as possible writes for audit activity; any command not provably read-only is likewise treated as possible write activity, never as read-only. This scope is intentionally conservative: PowerShell features outside the allowlist are not statically interpreted.

### 10.0 Project activation and explicit global protection

All adapters share one activation contract:

- **Enabled project**: a `veriguard.toml` is discovered upward from the hook event/session working directory (including Antigravity `cwd`/`workspace_paths` and Claude's `CLAUDE_PROJECT_DIR`), or an explicit `--config <path>` is supplied. Existing projects with a config keep their existing behavior.
- **Never configured (no config discovered)**: hook commands are inert — they return allow (exit `0`; Antigravity emits its allow JSON), create no vault/snapshot/activity state, run no linter/judge, and write no audit event. `--project-root` selects the root but does not by itself activate an unconfigured project.
- **Explicit global protection**: `--global-protection` (alias `--global`) or `VERIGUARD_GLOBAL_PROTECTION` set to `1`/`true`/`yes`/`on` applies the built-in Rust defaults to projects without `veriguard.toml`. DSH's `requireProjectConfig: false` is the same explicit option and the bridge passes `--global-protection` to the binary when no config exists; the environment variable is also honored by DSH and uses `--global-protection`.
- **Abnormal config fails closed**: a present but corrupt/unreadable `veriguard.toml`, an explicit `--config` path that is missing, or a previously initialized project whose `veriguard.toml` is missing (proved by existing per-project activity markers under the vault keyed by `vault::project_hash` — `.live`/`.activity` files written by session-init/tool activity) returns fail-closed error (exit `2` in the default protocol; deny/error JSON in Antigravity), preserving the protection of already-configured projects. Never-initialized projects have no markers and remain inert.
- **Compatibility**: existing installs with `veriguard.toml` are unchanged. Previously Claude Code/Codex applied default policy in unconfigured projects while Antigravity/DSH were inert; all hosts now follow the inert-by-default rule, so global protection must be requested explicitly.
- **Known limitation (missing config location)**: when `veriguard.toml` is gone, activity markers are located by `vault::project_hash` at each ancestor of the hook cwd under the default vault root or the project-local `.vault` directory (O(ancestor depth); no directory content scan and no entry-count cap). This finds the original project root from subdirectory calls, while never-initialized projects remain inert. If the deleted config used a custom `vault_dir` elsewhere (for example a sibling `custom-store` or another custom directory name), that previous vault path is inherently unknowable after config loss; such a project is treated as unconfigured/inert. Keep `vault_dir` at the default or project-local `.vault` locations, or restore the config before running hooks. On Windows, both Rust and the DSH bridge fold only ASCII A-Z for the hash (matching `to_ascii_lowercase`), so non-ASCII uppercase paths such as `Évaluation` hash identically.

- **Claude Code** (`plugins/veriguard/hooks/hooks.json`): `SessionStart` → `session-init`; `PreToolUse` (`Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell`) → `pre-tool`; `PostToolUse` (same matchers incl. `Bash|PowerShell`) → `post-tool`; `Stop` → `audit-intent`.
- **Codex CLI** (`codex-hooks.json`): same shape with Codex tool matchers (`Bash|shell|shell_command|exec_command|apply_patch|edit_file|write_file|Edit|Write|MultiEdit`).
  - **Codex `apply_patch` wire format** ([Codex Hooks](https://developers.openai.com/codex/hooks/)): Codex reports file edits as `tool_name: "apply_patch"` and carries the raw patch body in `tool_input.command` (never as a shell command). VeriGuard parses only genuine column-0 `*** Update File:` / `*** Add File:` / `*** Delete File:` / `*** Move to:` headers in valid section positions (context/add/remove body lines are never targets), accepts Codex's lenient heredoc wrappers (`<<EOF`/`<<'EOF'`/`<<"EOF"`) and empty `Add File` hunks, and rejects any empty update chunk. Relative patch paths resolve against the event `cwd` (falling back to the project root), and the resulting targets drive policy checks, pre-edit snapshots, ML lint, and grant finalization; legacy `patch`/`diff`/`patch_text`/`input`/raw-string payloads remain accepted, with multi-file unified diffs parsed hunk-count-aware across every standard `---`/`+++` file header. An `apply_patch` event whose patch body (not merely generic path fields such as `file_path`) is missing, non-string, empty, malformed, or target-less is a protocol error (fail-closed exit `2` under `[general].fail_closed = true`), never an allow. Project config discovery always follows the event `cwd` when present, even if the payload fails validation.
- **Antigravity CLI/IDE** (`plugins/agy-veriguard/hooks.json`): `SessionStart` → `session-init`; `PreToolUse` (`run_command|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|delete_file`) → `pre-tool`; `PostToolUse` (write/edit matchers) → `post-tool`; `Stop` → `audit-intent`. Every entry runs with `--format antigravity`, so verdicts travel in stdout JSON instead of exit codes.
- **DeepSeek Harness** (`plugins/dsh-veriguard`): `agent/created` → `session-init`; `tools/pre-execute` → `pre-tool` (with PowerShell write-target pre-check); `tools/post-execute` → `post-tool` for every mutating tool (with `--skip-lint` when `mlLint: false`, so only lint is disabled while grant finalization/baseline updates still run; PowerShell pre-check write targets are forwarded into the post-tool payload so grant finalization resolves the same paths; the binary decides when the Python linter applies); `agent/turn-stopping` → `audit-intent`, or `audit-intent --close-only` when `intentAudit: false` (`--clear-pending`), a fail-open/WARN/error or the steer cap lets the turn close (without `--clear-pending`, preserving pending-audit state), while steered turns continue and keep session liveness; read-only `veriguard_status` tool + policy prompt section. Denial reasons pass VeriGuard's stderr through unchanged.
- Host-enforced timeouts are **not** a safety boundary. Claude Code, Codex CLI and Antigravity each enforce their manifest's `timeout`, and on all three a hook the host kills for exceeding it is a non-blocking event: the guard reports nothing and the tool call or turn proceeds. A killed `audit-intent` therefore silently skips the contract audit and a killed `pre-tool` silently skips the check. What *is* binding is the verdict of a **completed** hook run, and that verdict travels differently per host: Claude Code and Codex CLI use the exit-code contract (`2` blocks, with the reason on stderr), whereas Antigravity hook subcommands always exit `0` and carry the verdict in stdout JSON (§1), so on Antigravity a killed hook loses the JSON verdict itself. "A hung hook is terminated and reported" is true of the DSH bridge only (see its bullet below).
- Because `veriguard audit-intent` may legitimately run for the whole `[cross_auditor] timeout_secs` window (schema range 1..=600 s), the `Stop` timeout in all three host manifests is **630 s** (`AUDITOR_TIMEOUT_SECS_MAX` 600 s + 30 s of headroom for process start, contract/diff collection and JSON marshalling), which makes `cross_auditor.timeout_secs` the only effective bound. `tests/hook_manifests.rs` fails if a manifest's `Stop` timeout drops below that floor or if a `PostToolUse` entry reverts to the lint-only `post-ml-lint` alias. `session-init`/`pre-tool`/`post-tool` stay at 15 s as a latency choice, with the same non-blocking caveat.
- Stop hook registration is static in all host manifests; hosts do not expose per-feature dynamic registration. Automatic cross-model review is therefore an explicit config opt-in checked at runtime (`cross_auditor.enabled`), with trigger/dedupe/re-entry gates inside `audit-intent`; `veriguard audit-intent --manual` supplies explicit on-demand review. Enabling automatic review only requires the existing config flag; disabling it leaves the registered Stop hook as a fast local no-op with no provider request.
- DSH bridge only (`plugins/dsh-veriguard`, which enforces its own timeouts): 15 s defaults for session/pre/post. For the Stop audit the bridge treats its own setting as a floor and runs with `max(plugin floor, cross_auditor.timeout_secs + 30 s headroom)`, read from `veriguard status --json` (cached per config file + mtime), so it never kills a judge request the binary still considers in flight; a failed probe falls back to the plugin floor and can only fail closed, never allow. Within the bridge, a hung hook is terminated and reported (fail-closed). A hook process the Host killed because the caller's turn or tool call was cancelled is classified as **cancelled** (Host-side kill surfaces as an ordinary non-zero exit on Windows), never as a block, an allow, or an audit error; a timeout that fired first stays a timeout.

---

## 11. CLI & Web API Reference

Subcommands (all accept global `--config`, `--project-root`, `--format`, and the hook-activation flag `--global-protection`). `--format antigravity` only changes hook I/O and applies to `session-init`, `pre-tool`, `post-ml-lint`, `post-tool`, and `audit-intent`; those hook invocations always exit `0` and signal blocks through stdout JSON. Hook activation/global-protection rules are in §10.0. Any other subcommand runs with its normal human/CLI output and exit codes (`0`/`2`), and prints a warning to stderr when the flag is present.

Agent-facing contract: `veriguard --help` documents the exit-code contract and agent notes; `veriguard help --json` is the machine-readable schema. The canonical playbook is `docs/agent-playbook.md`, mirrored to `plugins/veriguard/skills/veriguard/SKILL.md`; `tests/agent_docs.rs` keeps the skill, playbook, schema, and `--help` text in sync. The CLI name is `veriguard` (there is no `vg` alias).

| Subcommand | Purpose |
| --- | --- |
| `session-init` | Hook: vault bootstrap + baseline snapshot. |
| `pre-tool` | Hook: tiered enforcement + bash guard + grant consume + pre-edit snapshot. |
| `post-ml-lint` | Hook: ML lint only (backward-compatible alias). |
| `post-tool [--skip-lint]` | Hook: ML lint (skipped with `--skip-lint`) + grant finalize + baseline commit. |
| `audit-intent [--manual | --close-only [--clear-pending]]` | Hook: optional cross-model audit on Stop; `--manual` runs an on-demand review bypassing automatic triggers/dedupe/re-entry; `--close-only` closes session liveness without running the judge (pending-audit state preserved unless `--clear-pending` is also passed). |
| `approve [<id>|-] [--last] [--index N] [--dry-run] [--yes] [--reason …] [--grantor …] [--approve-token …] [--json]` | Human-only approval (TTY/token gate; content-hash verified). No id on a TTY opens a picker; `--dry-run` prints path/rule/tier/tool/expires/old_sha without mutation. Exit `0`/`2`/`3`. |
| `grants list [--pending] [--limit N] [--json]` | Inspect grants; `--pending --json` returns an array of pending requests. |
| `grants request --path P [--ttl S] [--uses 1] [--reason …] [--session-id …] [--json]` | Ask for a temporary release. Exit `0` approved (capped self-grant), `3` pending_human, `2` denied. |
| `grants wait <id> [--timeout S] [--json]` | Wait for human approval; exit `3` on timeout/pending. |
| `grants revoke [<id>|--last] [--approve-token …] [--json]` | Revoke a grant (TTY/token gate). |
| `grants watch [--interval S]` | Watch pending requests (Ctrl+C to stop). |
| `scan [--json] [--apply] [--preset ml-research]` | Project-tailored protection suggestions; `--apply` merges them into `veriguard.toml`; `--preset ml-research` writes the research rule set as explicit `[[protection.rules]]` and enables the research ML linter while preserving explicit detector settings (idempotent; never writes when no change is needed; never enables `[cross_auditor]`). `--preset` alone writes only the preset rules/lint — general suggestions merge only with `--apply`. |
| `doctor [--json]` | Read-only installation diagnostics: PATH binary vs self version, installed plugin versions for Claude Code / Codex CLI / Antigravity / DSH (per-profile snapshots, stale `vendor/*.tgz`, old `post-ml-lint` callers), and project config health (parse, effective `cross_auditor.timeout_secs` vs host Stop-hook budgets). Problems are reported in the output with a one-line fix hint; the exit code stays `0` unless the diagnostics themselves cannot run. Doctor never writes any file. |
| `status [--pending] [--json]` | Protection entries (tier/grant/source), pending grants, self-grant counts, audit tail, `approve_token_configured` (never the token path), and `cross_auditor` (`{ enabled, timeout_secs }` — the judge bound a bridge must size its own outer timeout against). `--pending` appends copyable approve commands. |
| `vault log [--limit N] [--json]` | Snapshot inspection, disk-usage summary, and retention settings. |
| `vault prune [--keep-days N] [--keep-snapshots N] [--dry-run] [--json]` | Apply snapshot retention, then GC CAS objects unreferenced by any remaining snapshot, baseline entry, or grant. |
| `vault restore <id>` | Restore a snapshot byte-for-byte. |
| `ui [--port P] [--no-open]` | Local Web UI (127.0.0.1, per-session token + CSP). The session token is 32 bytes from the OS CSPRNG (`getrandom`), hex-encoded; failure to obtain entropy aborts server startup (fail-closed). The setup wizard uses the same token generation. |
| `help [--json]` | Human help (includes `EXIT CODES` / `AGENT NOTES`) or the machine-readable CLI schema (`name`, `version`, `exit_codes`, `notes`, `commands[]` with `stdin`/`json`/`exit_codes`/`summary`/`examples`). Works even when `veriguard.toml` is absent or corrupt. |
| `completions <bash|zsh|fish|powershell>` | Print shell completions plus a helper that lists pending request ids. |

Web API (token-gated): `GET /api/state` (config, grants, audit tail, protection entries, snapshots, contract), `POST /api/config`, `/api/key-file`, `/api/test-connection`, `/api/contract`, `/api/grants/approve`, `/api/grants/revoke`, `POST /api/scan/apply`, `GET /api/scan`, `GET /api/grants`, `POST /api/shutdown`.

### 11.1 Installer & setup-wizard contract

`scripts/install.sh` (POSIX `sh`) and `scripts/install.ps1` share one contract; `veriguard-setup.exe` reuses the same plugin steps.

- Modes: **download** (default), **source** (`--from-source` / `-FromSource`, optional `--skip-build`), and **package** (auto-selected when the script sits next to a `veriguard(.exe)` binary). `--platform <all|claude|codex|antigravity|dsh|none>` selects the agent integrations; `none` installs the binary only.
- **Verification is not optional.** Download mode fetches `SHA256SUMS.txt` first and installs nothing unless every asset hash matches it (a missing entry is also a failure). The manifest parser tolerates the historical concatenated-line format. A download failure or hash mismatch aborts with a non-zero exit — never a partial/unverified install.
- Optional components never degrade silently: a missing agent CLI is reported with the exact manual command and skipped; a release that never published `veriguard-agent-plugins-<ver>.tgz` / `veriguard-dsh-<ver>.tgz` makes `--platform all` warn and continue, while an explicitly requested platform aborts. "Not published" means **the release's `SHA256SUMS.txt` does not list the asset**; an asset that *is* listed must download and verify successfully — a download or hash failure aborts even under `--platform all`.
- The binary is installed for every `--platform`; `none` only skips the agent integrations. Log output goes to stderr; stdout is reserved for values captured by callers.
- DSH installs only into profiles that already exist (`DSH_HOME`/`~/.dsh/profiles`; default profile `dsh-tui`), verifies each profile's `package.json` (dependency **and** `dsh.profile.bundles` entry), warns about stale `vendor/*veriguard-dsh-*.tgz` files without deleting them, and **never writes the profile's `cordis.patch.yml`**: the bridge bundle ships its own patch file, which the DeepSeek Harness composes at load time (`dsh --profile <p> --dump-config` shows the `veriguard-dsh` entry), and a user patch with a `config:` block overrides the defaults. Profile names are validated at the boundary in all three installers (`A-Za-z0-9._-`, never `.`/`..`, no path separators) before any profile path is built or any file is copied, and the resolved DSH home is passed to the `dsh` subprocess as `DSH_HOME` so an explicit `--dsh-home` cannot touch the user's default home. The setup wizard never splices strings through `cmd /C`: it resolves the full path of `npm.cmd`/`dsh.cmd` on PATH and spawns them directly (Rust ≥ 1.77.2 escapes batch-file arguments safely or refuses the spawn), so shell metacharacters in TEMP paths or profile names cannot be interpreted by a shell. Each profile receives a persistent copy of the bundle tarball under its `vendor/` directory, and the `file:` dependency recorded in `package.json` points there — not at a temp path. CLI resolution searches only the directories listed on `PATH` — never the current directory — and relies on the standard PATH contract (earlier entries take precedence); the installers do not attempt to prove each PATH directory trustworthy. On Windows, `npm`/`dsh` are resolved only as `.cmd`/`.exe` shims (honoring `PATHEXT` order among those two); a CLI that exists only as a `.ps1` shim or bare script fails with an explicit error instead of being executed.
- Setup-wizard `InstallRequest` accepts `install_dsh` and `dsh_profiles` (both `serde(default)`, so older payloads stay valid; empty `dsh_profiles` = default `dsh-tui`). Agent plugin steps are best-effort: their step status is `skipped`/`failed` with a `[WARN]` log line — a DSH step reports `failed` whenever any requested profile did not reach the post-install state, naming the failed profiles — and the binary/PATH/bundle/project steps keep their fail-closed behavior.
- Setup-wizard `InstallRequest` accepts `install_dsh` and `dsh_profiles` (both `serde(default)`, so older payloads stay valid). Agent plugin steps are best-effort: their step status is `skipped`/`failed` with a `[WARN]` log line, and the binary/PATH/bundle/project steps keep their fail-closed behavior.

---

## 12. Vault Layout

```
<vault_dir>/<project-sha256>/
├── objects/<sha256>          # content-addressed blobs (CAS)
├── snapshots/<id>.json       # pre-edit / baseline snapshots
├── grants/<request_id>.json  # single-shot grant records
├── baseline.json             # approved content hashes per path
└── audit/
    ├── audit.jsonl           # structured VeriGuard events
    ├── <session>.jsonl       # ML-linter findings
    ├── <session>.activity    # pending-audit state (never retention liveness)
    └── <session>.live        # single timestamped liveness state (24h lease; "<ts> closed" when ended)
```

`project_hash` = `sha256` of the canonical project path (forward slashes, lowercased on Windows). All modules (vault, grants, baseline, audit log, pending-audit and session liveness markers) share this one hash so a project has exactly one vault directory.

**Retention & GC.** `session-init` applies `[general].vault_retention_days` / `vault_max_snapshots` after writing its baseline snapshot (best-effort: a prune failure is a warning and never blocks the session; automatic planning has a bounded time budget). `veriguard vault prune` exposes the same operation with overrides and `--dry-run`; both use the same plan and effective-parameter validation (36500 days / 1,000,000 snapshots) with checked date arithmetic.

Retention first protects snapshots, then applies age/count limits to the remaining candidates:
- the **newest `session_init` baseline snapshot** is always kept; a newer baseline supersedes it;
- snapshots whose session has a fresh `audit/<session>.live` liveness state file are kept. The state file carries the originating RFC3339 event timestamp and an optional `closed` state; expiry uses both the embedded timestamp and mtime, so a delayed write/read cannot extend the 24h lease. Liveness is written under the project vault lock by `session-init`, pre-edit snapshots, and bounded shell pre-tool refreshes (via atomic temp+rename with symlink/junction rejection), while Stop transitions update the single state file directly and atomically with the event timestamp (never waiting on the vault lock): allowed Stop writes `closed`; a blocked or fail-closed-errored Stop writes `live` (including a re-blocked follow-up turn after an earlier capped close). Pre-edit snapshot publication (Edit/apply_patch) uses a bounded pre-tool lock wait, fails closed according to `[general].fail_closed` on timeout, refreshes liveness, and validates/consumes active single-shot grants for every protected target inside that same lock. Multi-target edits (apply_patch) validate all targets at one timestamp before consuming any grant and then consume the whole set as one journaled transaction: a durable undo journal is written first, grant files are replaced atomically (temp file + rename), and any failure rolls back every entry including the failed one; rollback errors are surfaced and keep the journal for later recovery, reads treat an unresolved journal as the original approvals, and an unreadable/corrupt journal aborts strict prune scans so no referenced CAS object is deleted when references cannot be confirmed. Recovery validates every embedded original grant record (including its request_id matching the outer journal entry and target grant filename) before writing or deleting anything; invalid or mismatched embedded data keeps the official grant files and journal untouched and fails closed. Re-approval acquires the vault lock and reloads the latest grant state (after journal recovery) before deciding, so a concurrent consume commit can never be overwritten back to Approved. A grant that expired or was consumed before the lock is revalidated under the lock and returns a structured policy block (exit 2, independent of `[general].fail_closed`) rather than a fail-open-able error, while a lock timeout leaves all approvals unconsumed and retryable. Policy evaluation only checks active grants read-only (no vault lock), so there is no second lock wait. Shell pre-tool calls use the bounded liveness wait, while post-tool uses a non-blocking refresh so ML lint is never delayed. Prune re-reads the latest liveness state under the same vault lock immediately before planning/deleting, checks only each candidate snapshot's session state during deletion (O(1) per snapshot rather than rescanning historical sessions), measures its time budget from prune entry (including a bounded vault-lock wait), checks the deadline while scanning snapshot metadata, grant records, and session state and during planning, and stops deletion/GC early to defer leftover work to the next prune, and conservatively skips snapshot deletion (and CAS GC) if a session becomes active; a prune dry-run is strictly read-only and never creates or modifies liveness/pending markers. Pending-audit `audit/<session>.activity` markers never protect snapshots.

The whole prune runs under a per-project vault file lock, and all references (remaining snapshots, `baseline.json`, every grant record) are read and SHA-256-validated before any deletion. A corrupt/unreadable reference aborts the prune with no deletions. CAS GC only removes objects unreferenced by those references and older than one hour (anti-race grace). Snapshot metadata and CAS objects are published atomically via unique PID+random temporary files that are atomically replaced using Windows extended-length (`\\?\`) path normalization and std::fs::rename (no pre-delete fallback: a failed replacement removes only that writer's temporary file and always preserves the existing target); `snapshots/`/`objects/` symlinks or Windows junctions are rejected. `vault restore` also holds the lock and publishes restored files atomically. `vault log --limit` selects by snapshot timestamp (not filesystem mtime), reports logical bytes, and supports `--json`; the UI shows the same usage with an explicit incomplete-data error state.
