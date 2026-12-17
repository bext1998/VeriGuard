use crate::config::Config;
use crate::vault;
use crate::{baseline, protocol::HookPayload, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum file size (16 MiB) hashed when fingerprinting grant targets.
const MAX_GRANT_HASH_BYTES: u64 = 16 * 1024 * 1024;

/// Lifecycle states of a single-shot release grant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    /// Recorded when a protected write was blocked; awaiting user approval.
    #[default]
    Pending,
    /// Approved by a human; the next matching retry may consume it.
    Approved,
    /// Consumed by a pre-tool pass; awaiting post-tool finalization.
    Consumed,
    /// Consumed but the tool did not change the file (failed / errored).
    ConsumedNoEffect,
    /// Finalized: new content committed to the baseline.
    Finalized,
    /// Rejected or revoked by the user.
    Rejected,
    /// Expired without use.
    Expired,
}

/// One single-shot release grant (`<vault>/<project>/grants/<request_id>.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct GrantRecord {
    pub request_id: String,
    /// Project-relative path (empty for out-of-project targets).
    pub rel_path: String,
    /// Resolved absolute (or `~/`-expanded) path of the protected target.
    pub path: String,
    /// Matched protection rule pattern for display.
    pub rule: String,
    pub tier: String,
    pub tool: String,
    /// SHA-256 of the file content at block time (`None` when the file did not exist).
    pub old_sha256: Option<String>,
    pub session_id: Option<String>,
    pub state: GrantState,
    pub reason: Option<String>,
    pub approver: Option<String>,
    /// `agent` for capped self-grants, `human` for interactive approval.
    #[serde(default)]
    pub caller: Option<String>,
    /// Per-request TTL override (bounded by the caller); `None` uses config.
    #[serde(default)]
    pub requested_ttl_secs: Option<u64>,
    pub created_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub approved_at: Option<DateTime<Utc>>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub finalized_at: Option<DateTime<Utc>>,
    pub new_sha256: Option<String>,
}

impl GrantRecord {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.map(|exp| exp < now).unwrap_or(false)
    }

    /// Whether this grant may currently release a write to its target.
    pub fn releasable(&self, now: DateTime<Utc>) -> bool {
        self.state == GrantState::Approved && !self.is_expired(now)
    }
}

/// Compute the deterministic single-shot request id for a blocked protected write.
///
/// Binding to `old_sha256` ensures a grant only releases the *exact* modification
/// the user saw; any content change in between invalidates the request.
pub fn compute_request_id(
    project_hash_str: &str,
    rel_path: &str,
    old_sha256: Option<&str>,
    tool: &str,
    rule: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(project_hash_str.as_bytes());
    hasher.update([0]);
    hasher.update(rel_path.as_bytes());
    hasher.update([0]);
    hasher.update(old_sha256.unwrap_or("absent").as_bytes());
    hasher.update([0]);
    hasher.update(tool.as_bytes());
    hasher.update([0]);
    hasher.update(rule.as_bytes());
    let out = hex::encode(hasher.finalize());
    out[..16].to_string()
}

fn grants_dir(config: &Config, project_root: &Path) -> PathBuf {
    vault::project_vault_dir(config, project_root).join("grants")
}

fn grant_path(config: &Config, project_root: &Path, request_id: &str) -> PathBuf {
    grants_dir(config, project_root).join(format!("{request_id}.json"))
}

/// Validate a request id shape (16 lowercase hex chars) to prevent path traversal.
fn valid_request_id(request_id: &str) -> bool {
    request_id.len() == 16
        && request_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// SHA-256 hex of a file, `None` when the file does not exist (or is too large).
pub fn current_file_sha(path_str: &str) -> Option<String> {
    let path = Path::new(path_str);
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_GRANT_HASH_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Some(hex::encode(hasher.finalize()))
}

/// Persist a grant record atomically (tmp file + rename, with a plain-write fallback).
fn write_grant_locked(
    config: &Config,
    project_root: &Path,
    record: &GrantRecord,
) -> std::result::Result<(), String> {
    let dir = grants_dir(config, project_root);
    fs::create_dir_all(&dir).map_err(|e| format!("create grants dir: {e}"))?;
    let body = serde_json::to_string_pretty(record).map_err(|e| format!("serialize grant: {e}"))?;
    let target = grant_path(config, project_root, &record.request_id);
    let tmp = dir.join(format!(".{}.tmp", record.request_id));
    fs::write(&tmp, body.as_bytes()).map_err(|e| format!("write grant tmp: {e}"))?;
    if fs::rename(&tmp, &target).is_err() {
        // Windows fallback when the destination exists.
        if let Err(err) = fs::write(&target, body.as_bytes()) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("write grant: {err}"));
        }
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

fn write_grant(
    config: &Config,
    project_root: &Path,
    record: &GrantRecord,
) -> std::result::Result<(), String> {
    let _lock = vault::lock_project_vault(config, project_root).map_err(|e| e.to_string())?;
    write_grant_locked(config, project_root, record)
}

fn write_grant_with_wait(
    config: &Config,
    project_root: &Path,
    record: &GrantRecord,
    max_wait: std::time::Duration,
) -> std::result::Result<(), String> {
    let Some(_lock) = vault::try_lock_project_vault_until(config, project_root, max_wait)
        .map_err(|e| e.to_string())?
    else {
        return Err("project vault lock is busy".to_string());
    };
    write_grant_locked(config, project_root, record)
}

fn load_grant(config: &Config, project_root: &Path, request_id: &str) -> Option<GrantRecord> {
    if !valid_request_id(request_id) {
        return None;
    }
    let raw = fs::read_to_string(grant_path(config, project_root, request_id)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Facts describing a blocked protected write, used to create or refresh a pending request.
pub struct PendingRequest<'a> {
    pub rel_path: &'a str,
    pub resolved_path: &'a str,
    pub rule: &'a str,
    pub tier: &'a str,
    pub tool: &'a str,
    pub old_sha256: Option<&'a str>,
    pub session_id: Option<&'a str>,
}

/// Record (or refresh) a `pending` grant for a blocked protected write.
///
/// Best-effort by contract: callers must treat any error as non-fatal so the
/// block decision (fail-closed, exit code 2) is never affected.
pub fn record_pending(
    config: &Config,
    project_root: &Path,
    pending: &PendingRequest<'_>,
) -> Option<GrantRecord> {
    record_pending_with_ttl(config, project_root, pending, None)
}

/// Record/refresh a pending grant with an optional per-request TTL override.
pub fn record_pending_with_ttl(
    config: &Config,
    project_root: &Path,
    pending: &PendingRequest<'_>,
    ttl_secs: Option<u64>,
) -> Option<GrantRecord> {
    record_pending_with_ttl_impl(config, project_root, pending, ttl_secs, false)
}

/// Variant for callers already holding `vault::lock_project_vault`.
pub fn record_pending_with_ttl_locked(
    config: &Config,
    project_root: &Path,
    pending: &PendingRequest<'_>,
    ttl_secs: Option<u64>,
) -> Option<GrantRecord> {
    record_pending_with_ttl_impl(config, project_root, pending, ttl_secs, true)
}

fn record_pending_with_ttl_impl(
    config: &Config,
    project_root: &Path,
    pending: &PendingRequest<'_>,
    ttl_secs: Option<u64>,
    lock_held: bool,
) -> Option<GrantRecord> {
    let now = Utc::now();
    let project_hash_str = vault::project_hash(project_root);
    let request_id = compute_request_id(
        &project_hash_str,
        pending.rel_path,
        pending.old_sha256,
        pending.tool,
        pending.rule,
    );
    let ttl = ttl_secs
        .unwrap_or(config.protection.grant_ttl_secs)
        .min(config.protection.grant_ttl_secs);
    let pending_ttl = Duration::seconds(ttl as i64);
    let expires = now + pending_ttl;

    let record = match load_grant(config, project_root, &request_id) {
        Some(existing) => {
            let mut rec = existing;
            match rec.state {
                GrantState::Pending => {
                    // Refresh the request window.
                    rec.created_at = Some(now);
                    rec.expires_at = Some(expires);
                }
                GrantState::Approved => {
                    // Keep an existing human approval untouched.
                    return Some(rec);
                }
                GrantState::Consumed => {
                    // A consumed-but-not-finalized grant stays consumed; the
                    // post-tool pass owns its fate.
                    return Some(rec);
                }
                // Terminal states may be restarted as a fresh pending request.
                GrantState::Finalized
                | GrantState::ConsumedNoEffect
                | GrantState::Rejected
                | GrantState::Expired => {
                    rec.state = GrantState::Pending;
                    rec.reason = None;
                    rec.approver = None;
                    rec.caller = None;
                    rec.requested_ttl_secs = ttl_secs;
                    rec.approved_at = None;
                    rec.consumed_at = None;
                    rec.finalized_at = None;
                    rec.new_sha256 = None;
                    rec.created_at = Some(now);
                    rec.expires_at = Some(expires);
                }
            }
            rec
        }
        None => GrantRecord {
            request_id: request_id.clone(),
            rel_path: pending.rel_path.to_string(),
            path: pending.resolved_path.to_string(),
            rule: pending.rule.to_string(),
            tier: pending.tier.to_string(),
            tool: pending.tool.to_string(),
            old_sha256: pending.old_sha256.map(str::to_string),
            session_id: pending.session_id.map(str::to_string),
            state: GrantState::Pending,
            reason: None,
            approver: None,
            caller: None,
            requested_ttl_secs: ttl_secs,
            created_at: Some(now),
            expires_at: Some(expires),
            approved_at: None,
            consumed_at: None,
            finalized_at: None,
            new_sha256: None,
        },
    };

    // Best-effort pending recording must never block a guard hook behind a
    // possibly long restore/prune: use a non-blocking lock attempt.
    let write_result = if lock_held {
        write_grant_locked(config, project_root, &record)
    } else {
        write_grant_with_wait(config, project_root, &record, std::time::Duration::ZERO)
    };
    if write_result.is_err() {
        return None;
    }
    crate::auditlog::try_append_event(
        config,
        project_root,
        crate::auditlog::make_event(
            "grant_requested",
            json!({
                "request_id": record.request_id,
                "path": record.path,
                "rel_path": record.rel_path,
                "rule": record.rule,
                "tier": record.tier,
                "tool": record.tool,
                "session_id": record.session_id,
                "expires_at": record.expires_at.map(|t| t.to_rfc3339()),
            }),
        ),
    );
    Some(record)
}

/// Approve a pending request (CLI `veriguard approve` or Web UI click).
///
/// Verifies the protected file's *current* content still matches the hash
/// captured at block time; a mismatch means the agent already changed the file
/// and the user must re-trigger the request.
pub fn approve(
    config: &Config,
    project_root: &Path,
    request_id: &str,
    reason: Option<&str>,
    grantor: Option<&str>,
) -> std::result::Result<GrantRecord, crate::VeriGuardError> {
    approve_with_caller(config, project_root, request_id, reason, grantor, "human")
}

/// Approve with an explicit caller (`human` or `agent` for capped self-grant).
pub fn approve_with_caller(
    config: &Config,
    project_root: &Path,
    request_id: &str,
    reason: Option<&str>,
    grantor: Option<&str>,
    caller: &str,
) -> std::result::Result<GrantRecord, crate::VeriGuardError> {
    approve_with_caller_impl(
        config,
        project_root,
        request_id,
        reason,
        grantor,
        caller,
        false,
    )
}

/// Variant for callers already holding `vault::lock_project_vault`.
pub fn approve_with_caller_locked(
    config: &Config,
    project_root: &Path,
    request_id: &str,
    reason: Option<&str>,
    grantor: Option<&str>,
    caller: &str,
) -> std::result::Result<GrantRecord, crate::VeriGuardError> {
    approve_with_caller_impl(
        config,
        project_root,
        request_id,
        reason,
        grantor,
        caller,
        true,
    )
}

fn approve_with_caller_impl(
    config: &Config,
    project_root: &Path,
    request_id: &str,
    reason: Option<&str>,
    grantor: Option<&str>,
    caller: &str,
    lock_held: bool,
) -> std::result::Result<GrantRecord, crate::VeriGuardError> {
    let now = Utc::now();
    let mut record = load_grant(config, project_root, request_id).ok_or_else(|| {
        crate::VeriGuardError::Vault(format!("grant request '{request_id}' not found"))
    })?;

    match record.state {
        GrantState::Pending => {}
        GrantState::Approved => {
            // Idempotent re-approval refreshes the TTL.
        }
        other => {
            return Err(crate::VeriGuardError::Vault(format!(
                "grant request '{request_id}' is not pending (state: {other:?})"
            )));
        }
    }

    if record.is_expired(now) {
        record.state = GrantState::Expired;
        let _ = write_grant(config, project_root, &record);
        return Err(crate::VeriGuardError::Vault(
            "grant request expired; ask the agent to retry the edit and approve the new request"
                .to_string(),
        ));
    }

    // Content-binding verification: the file must still match the blocked state.
    let current_sha = current_file_sha(&record.path);
    if current_sha.as_deref() != record.old_sha256.as_deref() {
        return Err(crate::VeriGuardError::Vault(format!(
            "grant request '{request_id}' no longer matches the target file content; \
             the file changed since the block. Ask the agent to retry so a fresh request is issued."
        )));
    }

    record.state = GrantState::Approved;
    record.reason = reason.map(str::to_string);
    record.approver = grantor.map(str::to_string);
    record.caller = Some(caller.to_string());
    record.approved_at = Some(now);
    let ttl = record
        .requested_ttl_secs
        .unwrap_or(config.protection.grant_ttl_secs)
        .min(config.protection.grant_ttl_secs);
    record.expires_at = Some(now + Duration::seconds(ttl as i64));
    let write_result = if lock_held {
        write_grant_locked(config, project_root, &record)
    } else {
        write_grant(config, project_root, &record)
    };
    write_result.map_err(|e| {
        crate::VeriGuardError::Vault(format!("failed to persist approved grant: {e}"))
    })?;

    crate::auditlog::try_append_event(
        config,
        project_root,
        crate::auditlog::make_event(
            "grant_approved",
            json!({
                "request_id": record.request_id,
                "path": record.path,
                "rel_path": record.rel_path,
                "rule": record.rule,
                "tier": record.tier,
                "tool": record.tool,
                "approver": record.approver,
                "reason": record.reason,
                "caller": caller,
                "source": grantor_source_label(grantor),
                "expires_at": record.expires_at.map(|t| t.to_rfc3339()),
            }),
        ),
    );
    Ok(record)
}

fn grantor_source_label(grantor: Option<&str>) -> &'static str {
    match grantor {
        Some(_) => "explicit --grantor",
        None => "local operator",
    }
}

/// Consume an approved grant when the exact blocked write is retried.
///
/// Matching criteria: same target path, same tool-agnostic content hash
/// (`old_sha256`), state `approved`, and not expired. The consume is persisted
/// atomically before returning `Some`, so a concurrent retry cannot double-use it.
fn find_active_grant_candidate(
    config: &Config,
    project_root: &Path,
    resolved_path: &str,
    rel_path: &str,
    current_sha: Option<&str>,
) -> Option<GrantRecord> {
    let now = Utc::now();
    let dir = grants_dir(config, project_root);
    let entries = fs::read_dir(&dir).ok()?;
    let mut candidates: Vec<GrantRecord> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_str::<GrantRecord>(&raw) else {
            continue;
        };
        if record.state != GrantState::Approved || record.is_expired(now) {
            continue;
        }
        let path_match = if !record.rel_path.is_empty() {
            record.rel_path == rel_path && !rel_path.is_empty()
        } else {
            paths_equal(&record.path, resolved_path)
        };
        if !path_match {
            continue;
        }
        if record.old_sha256.as_deref() != current_sha {
            continue;
        }
        candidates.push(record);
    }
    candidates.sort_by_key(|a| a.approved_at);
    candidates.into_iter().next()
}

/// Read-only match used by policy evaluation before the bounded snapshot lock.
pub fn find_active_grant(
    config: &Config,
    project_root: &Path,
    resolved_path: &str,
    rel_path: &str,
    current_sha: Option<&str>,
) -> Option<GrantRecord> {
    find_active_grant_candidate(config, project_root, resolved_path, rel_path, current_sha)
}

/// Read-only match against a single caller-chosen timestamp so a multi-target
/// pre-tool transaction validates every target at one linearization point.
pub fn find_active_grant_at(
    config: &Config,
    project_root: &Path,
    resolved_path: &str,
    rel_path: &str,
    current_sha: Option<&str>,
    now: DateTime<Utc>,
) -> Option<GrantRecord> {
    let dir = grants_dir(config, project_root);
    let entries = fs::read_dir(&dir).ok()?;
    let mut candidates: Vec<GrantRecord> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_str::<GrantRecord>(&raw) else {
            continue;
        };
        if record.state != GrantState::Approved || record.is_expired(now) {
            continue;
        }
        let path_match = if !record.rel_path.is_empty() {
            record.rel_path == rel_path && !rel_path.is_empty()
        } else {
            paths_equal(&record.path, resolved_path)
        };
        if !path_match {
            continue;
        }
        if record.old_sha256.as_deref() != current_sha {
            continue;
        }
        candidates.push(record);
    }
    candidates.sort_by_key(|a| a.approved_at);
    candidates.into_iter().next()
}

/// Consume a matching active grant while the caller already holds the project
/// vault lock (used by the pre-tool snapshot transaction).
pub fn consume_if_active_locked(
    config: &Config,
    project_root: &Path,
    resolved_path: &str,
    rel_path: &str,
    current_sha: Option<&str>,
) -> Option<GrantRecord> {
    let now = Utc::now();
    let record =
        find_active_grant_candidate(config, project_root, resolved_path, rel_path, current_sha)?;
    let mut consumed = record;
    consumed.state = GrantState::Consumed;
    consumed.consumed_at = Some(now);
    if write_grant_locked(config, project_root, &consumed).is_err() {
        return None;
    }
    crate::auditlog::try_append_event(
        config,
        project_root,
        crate::auditlog::make_event(
            "grant_consumed",
            json!({
                "request_id": consumed.request_id,
                "path": consumed.path,
                "rel_path": consumed.rel_path,
                "rule": consumed.rule,
                "tier": consumed.tier,
                "tool": consumed.tool,
                "approver": consumed.approver,
                "reason": consumed.reason,
                "old_sha256": consumed.old_sha256,
            }),
        ),
    );
    Some(consumed)
}

/// Failure from transactional batch grant consumption. `failed_index` points at
/// the target whose grant could not be committed; any earlier writes are
/// rolled back before returning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantBatchError {
    pub failed_index: usize,
    pub message: String,
}

/// Consume all selected approved grants under the already-held vault lock as
/// one transaction: verify every backing file still matches the approved
/// snapshot, then persist consumed states; on any I/O error restore all
/// previously written records to their original approved bytes.
pub fn consume_grants_batch_locked(
    config: &Config,
    project_root: &Path,
    records: &[GrantRecord],
    now: DateTime<Utc>,
) -> std::result::Result<Vec<GrantRecord>, GrantBatchError> {
    let mut backups: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        let path = grant_path(config, project_root, &record.request_id);
        let bytes = fs::read(&path).map_err(|err| GrantBatchError {
            failed_index: index,
            message: format!(
                "failed to read grant {} for consumption: {err}",
                record.request_id
            ),
        })?;
        let current: GrantRecord =
            serde_json::from_slice(&bytes).map_err(|err| GrantBatchError {
                failed_index: index,
                message: format!(
                    "corrupt grant {} before consumption: {err}",
                    record.request_id
                ),
            })?;
        if current.state != GrantState::Approved
            || current.request_id != record.request_id
            || current.path != record.path
            || current.rel_path != record.rel_path
            || current.old_sha256 != record.old_sha256
            || current.expires_at != record.expires_at
        {
            return Err(GrantBatchError {
                failed_index: index,
                message: format!(
                    "grant {} changed before consumption; no grants were consumed",
                    record.request_id
                ),
            });
        }
        backups.push((path, bytes));
    }

    let consumed_records: Vec<GrantRecord> = records
        .iter()
        .map(|record| {
            let mut consumed = record.clone();
            consumed.state = GrantState::Consumed;
            consumed.consumed_at = Some(now);
            consumed
        })
        .collect();

    for (written, (index, consumed)) in consumed_records.iter().enumerate().enumerate() {
        if let Err(err) = write_grant_locked(config, project_root, consumed) {
            // Restore all records written earlier in this batch before returning.
            for (path, original) in backups.iter().take(written) {
                let _ = fs::write(path, original);
            }
            return Err(GrantBatchError {
                failed_index: index,
                message: format!(
                    "failed to persist consumed grant {}: {err}",
                    consumed.request_id
                ),
            });
        }
    }
    for consumed in &consumed_records {
        crate::auditlog::try_append_event(
            config,
            project_root,
            crate::auditlog::make_event(
                "grant_consumed",
                json!({
                    "request_id": consumed.request_id,
                    "path": consumed.path,
                    "rel_path": consumed.rel_path,
                    "rule": consumed.rule,
                    "tier": consumed.tier,
                    "tool": consumed.tool,
                    "approver": consumed.approver,
                    "reason": consumed.reason,
                    "old_sha256": consumed.old_sha256,
                }),
            ),
        );
    }
    Ok(consumed_records)
}

/// Consume an approved grant when the exact blocked write is retried. Uses a
/// bounded lock wait so hook policy evaluation cannot hang behind a long
/// restore/prune; a failed lock leaves the approval intact for retry.
pub fn consume_if_active(
    config: &Config,
    project_root: &Path,
    resolved_path: &str,
    rel_path: &str,
    current_sha: Option<&str>,
) -> Option<GrantRecord> {
    let _lock = vault::try_lock_project_vault_until(
        config,
        project_root,
        vault::PRETOOL_LIVENESS_LOCK_WAIT,
    )
    .ok()
    .flatten()?;
    consume_if_active_locked(config, project_root, resolved_path, rel_path, current_sha)
}

/// Mark a consumed grant as finalized (baseline updated) or as having no effect.
pub fn mark_finalized(
    config: &Config,
    project_root: &Path,
    request_id: &str,
    new_sha256: Option<&str>,
    no_effect: bool,
) -> Option<GrantRecord> {
    let mut record = load_grant(config, project_root, request_id)?;
    record.state = if no_effect {
        GrantState::ConsumedNoEffect
    } else {
        GrantState::Finalized
    };
    record.finalized_at = Some(Utc::now());
    record.new_sha256 = new_sha256.map(str::to_string);
    if write_grant(config, project_root, &record).is_err() {
        return None;
    }
    crate::auditlog::try_append_event(
        config,
        project_root,
        crate::auditlog::make_event(
            if no_effect {
                "grant_consumed_no_effect"
            } else {
                "grant_finalized"
            },
            json!({
                "request_id": record.request_id,
                "path": record.path,
                "rel_path": record.rel_path,
                "new_sha256": record.new_sha256,
            }),
        ),
    );
    Some(record)
}

/// Revoke a pending/approved grant.
pub fn revoke(
    config: &Config,
    project_root: &Path,
    request_id: &str,
) -> std::result::Result<GrantRecord, crate::VeriGuardError> {
    let mut record = load_grant(config, project_root, request_id).ok_or_else(|| {
        crate::VeriGuardError::Vault(format!("grant request '{request_id}' not found"))
    })?;
    record.state = GrantState::Rejected;
    write_grant(config, project_root, &record).map_err(|e| {
        crate::VeriGuardError::Vault(format!("failed to persist revoked grant: {e}"))
    })?;
    crate::auditlog::try_append_event(
        config,
        project_root,
        crate::auditlog::make_event(
            "grant_revoked",
            json!({ "request_id": record.request_id, "path": record.path }),
        ),
    );
    Ok(record)
}

/// Load one grant record (strict id shape validation).
pub fn get(config: &Config, project_root: &Path, request_id: &str) -> Option<GrantRecord> {
    load_grant(config, project_root, request_id)
}

/// Pending grants only, newest first.
pub fn pending(config: &Config, project_root: &Path) -> Vec<GrantRecord> {
    list(config, project_root)
        .into_iter()
        .filter(|record| record.state == GrantState::Pending)
        .collect()
}

/// Count self-approved (`caller=agent`) grants for one session.
pub fn self_grant_count(config: &Config, project_root: &Path, session_id: &str) -> usize {
    list(config, project_root)
        .into_iter()
        .filter(|record| {
            record.caller.as_deref() == Some("agent")
                && record.session_id.as_deref() == Some(session_id)
                && matches!(
                    record.state,
                    GrantState::Approved
                        | GrantState::Consumed
                        | GrantState::ConsumedNoEffect
                        | GrantState::Finalized
                )
        })
        .count()
}

/// Count self-approved (`caller=agent`) grants across all sessions whose
/// approval time falls inside the rolling `window_secs` window.
pub fn self_grant_count_window(config: &Config, project_root: &Path, window_secs: u64) -> usize {
    let cutoff = Utc::now() - Duration::seconds(window_secs as i64);
    list(config, project_root)
        .into_iter()
        .filter(|record| {
            record.caller.as_deref() == Some("agent")
                && matches!(
                    record.state,
                    GrantState::Approved
                        | GrantState::Consumed
                        | GrantState::ConsumedNoEffect
                        | GrantState::Finalized
                )
                && record.approved_at.map(|ts| ts >= cutoff).unwrap_or(false)
        })
        .count()
}

/// Path of the human approval token inside the project vault.
pub fn approve_token_path(config: &Config, project_root: &Path) -> PathBuf {
    vault::project_vault_dir(config, project_root).join("approve.token")
}

/// Whether a usable approval-token file exists (regular, non-empty). The path
/// itself is intentionally not exposed by status/JSON.
pub fn approve_token_configured(config: &Config, project_root: &Path) -> bool {
    let path = approve_token_path(config, project_root);
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    fs::read_to_string(&path)
        .map(|token| !token.trim().is_empty())
        .unwrap_or(false)
}

/// Constant-time comparison of a candidate token against the vault token file.
/// Missing/unreadable/empty token files deny (fail-closed).
pub fn valid_approve_token(config: &Config, project_root: &Path, candidate: Option<&str>) -> bool {
    let Some(candidate) = candidate.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let path = approve_token_path(config, project_root);
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let Ok(stored) = fs::read_to_string(&path) else {
        return false;
    };
    let stored = stored.trim();
    if stored.is_empty() {
        return false;
    }
    let a = candidate.as_bytes();
    let b = stored.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// List all grant records for a project, newest first.
pub fn list(config: &Config, project_root: &Path) -> Vec<GrantRecord> {
    list_strict(config, project_root).unwrap_or_default()
}

/// Strict variant used by destructive maintenance (prune): any unreadable or
/// corrupt grant record aborts before deletion instead of silently dropping a
/// content reference.
pub fn list_strict(
    config: &Config,
    project_root: &Path,
) -> std::result::Result<Vec<GrantRecord>, crate::VeriGuardError> {
    let dir = grants_dir(config, project_root);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(crate::VeriGuardError::Vault(format!(
                "failed to read grants directory {}: {err}",
                dir.display()
            )));
        }
    };
    let mut records = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            crate::VeriGuardError::Vault(format!(
                "failed to read grants directory {}: {err}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&path).map_err(|err| {
            crate::VeriGuardError::Vault(format!(
                "failed to read grant record {}: {err}",
                path.display()
            ))
        })?;
        let record = serde_json::from_str::<GrantRecord>(&raw).map_err(|err| {
            crate::VeriGuardError::Vault(format!("corrupt grant record {}: {err}", path.display()))
        })?;
        records.push(record);
    }
    records.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.request_id.cmp(&a.request_id))
    });
    Ok(records)
}

/// Expire stale pending requests in place (housekeeping for the UI list).
pub fn expire_stale(config: &Config, project_root: &Path) {
    let now = Utc::now();
    for record in list(config, project_root) {
        if matches!(record.state, GrantState::Pending | GrantState::Approved)
            && record.is_expired(now)
        {
            let mut rec = record;
            rec.state = GrantState::Expired;
            let _ = write_grant(config, project_root, &rec);
        }
    }
}

fn paths_equal(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.trim_matches(['"', '\'']).replace('\\', "/");
    if cfg!(windows) {
        norm(a).eq_ignore_ascii_case(&norm(b))
    } else {
        norm(a) == norm(b)
    }
}

/// Whether a grant record targets the given path (project-relative when known).
fn record_matches_path(record: &GrantRecord, rel_path: &str, resolved_path: &str) -> bool {
    if !record.rel_path.is_empty() {
        !rel_path.is_empty() && record.rel_path == rel_path
    } else {
        paths_equal(&record.path, resolved_path)
    }
}

/// Post-tool finalization for single-shot grants.
///
/// For every target path of a finished tool call, consume-state grants are
/// closed out: when the tool failed (or the file did not change) the grant is
/// marked `consumed_no_effect`; when the file changed, the new content is
/// committed to the CAS vault and the baseline registry (so follow-up checks
/// and later sessions do not warn about the approved change). Returns human
/// readable notes surfaced as hook warnings.
pub fn finalize_after_tool(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<Vec<String>> {
    let targets = crate::policy::extract_write_target_paths(payload);
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let tool_failed = payload
        .tool_response
        .as_ref()
        .and_then(|v| v.get("is_error"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut notes = Vec::new();
    for raw in &targets {
        let resolved = crate::policy::resolve_payload_target_path(raw, payload, project_root);
        let resolved_str = resolved.to_string_lossy().replace('\\', "/");
        let rel = crate::policy::project_relative_path(project_root, &resolved).unwrap_or_default();

        for record in list(config, project_root) {
            if record.state != GrantState::Consumed {
                continue;
            }
            if !record_matches_path(&record, &rel, &resolved_str) {
                continue;
            }

            if tool_failed {
                mark_finalized(config, project_root, &record.request_id, None, true);
                notes.push(format!(
                    "[VeriGuard] 單次放行 {} 的修改未生效（工具回報失敗）；基準未更新。",
                    record.request_id
                ));
                continue;
            }

            let current_sha = current_file_sha(&resolved_str);
            match current_sha {
                Some(sha) if Some(&sha) != record.old_sha256.as_ref() => {
                    baseline::commit_approved_content(
                        config,
                        project_root,
                        &rel,
                        &resolved_str,
                        &sha,
                        record.approver.as_deref(),
                        record.reason.as_deref(),
                        &record.request_id,
                    )?;
                    mark_finalized(config, project_root, &record.request_id, Some(&sha), false);
                    notes.push(format!(
                        "[VeriGuard] 單次放行已收斂：{} 新內容已寫入基準（sha256:{}）",
                        if rel.is_empty() { &resolved_str } else { &rel },
                        &sha[..sha.len().min(12)],
                    ));
                }
                Some(_) => {
                    // File content equals the blocked state: the approved write
                    // did not materialize; close out without touching baseline.
                    mark_finalized(
                        config,
                        project_root,
                        &record.request_id,
                        record.old_sha256.as_deref(),
                        false,
                    );
                }
                None => {
                    mark_finalized(config, project_root, &record.request_id, None, true);
                    notes.push(format!(
                        "[VeriGuard] 單次放行 {} 的目標檔案不存在或無法讀取；基準未更新。",
                        record.request_id
                    ));
                }
            }
        }
    }

    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::fs;
    use std::path::PathBuf;

    fn setup(tag: &str) -> (Config, PathBuf, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "veriguard_grants_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        let project = base.join("project");
        let vault = base.join("vault");
        fs::create_dir_all(&project).unwrap();
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault.to_string_lossy().to_string();
        (cfg, project, base)
    }

    fn pending_info<'a>(rel: &'a str, path: &'a str, sha: Option<&'a str>) -> PendingRequest<'a> {
        PendingRequest {
            rel_path: rel,
            resolved_path: path,
            rule: "tests/**",
            tier: "locked",
            tool: "Edit",
            old_sha256: sha,
            session_id: Some("sess-1"),
        }
    }

    #[test]
    fn full_lifecycle_pending_approve_consume_finalize() {
        let (cfg, project, base) = setup("lifecycle");
        let file = project.join("tests/golden.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "acc = 0.9\n").unwrap();
        let old_sha = current_file_sha(file.to_str().unwrap()).unwrap();
        let resolved = file.to_string_lossy().replace('\\', "/");

        // 1. Block -> pending request recorded.
        let pending = record_pending(
            &cfg,
            &project,
            &pending_info("tests/golden.json", &resolved, Some(&old_sha)),
        )
        .expect("pending recorded");
        assert_eq!(pending.state, GrantState::Pending);

        // 2. Approve (idempotent refresh allowed).
        let approved = approve(
            &cfg,
            &project,
            &pending.request_id,
            Some("新增 case"),
            Some("alice"),
        )
        .expect("approved");
        assert_eq!(approved.state, GrantState::Approved);
        assert_eq!(approved.approver.as_deref(), Some("alice"));

        // 3. Retry consumes the grant.
        let consumed = consume_if_active(
            &cfg,
            &project,
            &resolved,
            "tests/golden.json",
            Some(&old_sha),
        )
        .expect("grant consumed");
        assert_eq!(consumed.state, GrantState::Consumed);
        // Second retry must not double-use the grant.
        assert!(consume_if_active(
            &cfg,
            &project,
            &resolved,
            "tests/golden.json",
            Some(&old_sha)
        )
        .is_none());

        // 4. The write applies; finalize commits the new baseline.
        fs::write(&file, "acc = 1.0\n").unwrap();
        let new_sha = current_file_sha(file.to_str().unwrap()).unwrap();
        crate::baseline::commit_approved_content(
            &cfg,
            &project,
            "tests/golden.json",
            &resolved,
            &new_sha,
            Some("alice"),
            Some("新增 case"),
            &consumed.request_id,
        )
        .expect("baseline committed");
        mark_finalized(&cfg, &project, &consumed.request_id, Some(&new_sha), false);

        let baseline = crate::baseline::load(&cfg, &project).unwrap();
        assert_eq!(baseline.entries["rel:tests/golden.json"].sha256, new_sha);
        let finalized = list(&cfg, &project)
            .into_iter()
            .find(|r| r.request_id == consumed.request_id)
            .unwrap();
        assert_eq!(finalized.state, GrantState::Finalized);
        assert_eq!(finalized.new_sha256.as_deref(), Some(new_sha.as_str()));

        // Audit trail captured the full flow.
        let audit = fs::read_to_string(
            crate::vault::project_vault_dir(&cfg, &project)
                .join("audit")
                .join("audit.jsonl"),
        )
        .unwrap();
        for kind in [
            "grant_requested",
            "grant_approved",
            "grant_consumed",
            "baseline_updated",
        ] {
            assert!(audit.contains(kind), "missing {kind} in {audit}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn approve_rejects_when_file_content_changed() {
        let (cfg, project, base) = setup("contentbind");
        let file = project.join("tests/x.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "v1\n").unwrap();
        let old_sha = current_file_sha(file.to_str().unwrap()).unwrap();
        let resolved = file.to_string_lossy().replace('\\', "/");
        let pending = record_pending(
            &cfg,
            &project,
            &pending_info("tests/x.json", &resolved, Some(&old_sha)),
        )
        .unwrap();

        // The agent changed the file after the block; approval must be refused.
        fs::write(&file, "v2\n").unwrap();
        let err = approve(&cfg, &project, &pending.request_id, None, None).unwrap_err();
        assert!(err.to_string().contains("no longer matches"), "err={err}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn consume_requires_matching_content_hash() {
        let (cfg, project, base) = setup("hashbind");
        let file = project.join("tests/y.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "old\n").unwrap();
        let old_sha = current_file_sha(file.to_str().unwrap()).unwrap();
        let resolved = file.to_string_lossy().replace('\\', "/");
        let pending = record_pending(
            &cfg,
            &project,
            &pending_info("tests/y.json", &resolved, Some(&old_sha)),
        )
        .unwrap();
        approve(&cfg, &project, &pending.request_id, None, None).unwrap();

        // Agent writes different content before retrying: the grant must NOT release.
        fs::write(&file, "tampered\n").unwrap();
        let new_sha = current_file_sha(file.to_str().unwrap()).unwrap();
        assert!(
            consume_if_active(&cfg, &project, &resolved, "tests/y.json", Some(&new_sha)).is_none()
        );

        // Reverting to the blocked state releases it.
        fs::write(&file, "old\n").unwrap();
        assert!(
            consume_if_active(&cfg, &project, &resolved, "tests/y.json", Some(&old_sha)).is_some()
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn revoke_blocks_release_and_wrong_path_never_matches() {
        let (cfg, project, base) = setup("revoke");
        let resolved = "C:/elsewhere/protected.md";
        let pending = record_pending(&cfg, &project, &pending_info("", resolved, None)).unwrap();
        approve(&cfg, &project, &pending.request_id, None, None).unwrap();

        // A different path must never consume this grant.
        assert!(consume_if_active(&cfg, &project, "C:/elsewhere/other.md", "", None).is_none());

        revoke(&cfg, &project, &pending.request_id).unwrap();
        assert!(consume_if_active(&cfg, &project, resolved, "", None).is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn malformed_request_ids_are_rejected() {
        let (cfg, project, base) = setup("malformed");
        let result = approve(&cfg, &project, "../../etc/passwd", None, None);
        assert!(result.is_err());
        let result = approve(&cfg, &project, "ZZZZZZZZZZZZZZZZ", None, None);
        assert!(result.is_err());
        let _ = fs::remove_dir_all(&base);
    }
    #[test]
    fn batch_consume_rejects_changed_second_grant_without_partial_consumption() {
        let (cfg, project, base) = setup("batch_stale");
        let file_a = project.join("tests/a.txt");
        let file_b = project.join("tests/b.txt");
        fs::create_dir_all(file_a.parent().unwrap()).unwrap();
        fs::write(&file_a, "a-old\n").unwrap();
        fs::write(&file_b, "b-old\n").unwrap();
        let resolved_a = file_a.to_string_lossy().replace('\\', "/");
        let resolved_b = file_b.to_string_lossy().replace('\\', "/");
        let sha_a = current_file_sha(&resolved_a).unwrap();
        let sha_b = current_file_sha(&resolved_b).unwrap();
        let pending_a = record_pending(
            &cfg,
            &project,
            &PendingRequest {
                rel_path: "tests/a.txt",
                resolved_path: &resolved_a,
                rule: "tests/**",
                tier: "locked",
                tool: "apply_patch",
                old_sha256: Some(&sha_a),
                session_id: Some("batch"),
            },
        )
        .unwrap();
        let pending_b = record_pending(
            &cfg,
            &project,
            &PendingRequest {
                rel_path: "tests/b.txt",
                resolved_path: &resolved_b,
                rule: "tests/**",
                tier: "locked",
                tool: "apply_patch",
                old_sha256: Some(&sha_b),
                session_id: Some("batch"),
            },
        )
        .unwrap();
        approve(
            &cfg,
            &project,
            &pending_a.request_id,
            Some("ok"),
            Some("alice"),
        )
        .unwrap();
        approve(
            &cfg,
            &project,
            &pending_b.request_id,
            Some("ok"),
            Some("alice"),
        )
        .unwrap();
        let now = Utc::now();
        let record_a = find_active_grant_at(
            &cfg,
            &project,
            &resolved_a,
            "tests/a.txt",
            Some(&sha_a),
            now,
        )
        .unwrap();
        let record_b = find_active_grant_at(
            &cfg,
            &project,
            &resolved_b,
            "tests/b.txt",
            Some(&sha_b),
            now,
        )
        .unwrap();
        // Simulate the second grant disappearing between validation and commit.
        fs::remove_file(grants_dir(&cfg, &project).join(format!("{}.json", pending_b.request_id)))
            .unwrap();
        let err = consume_grants_batch_locked(&cfg, &project, &[record_a.clone(), record_b], now)
            .expect_err("missing second grant must abort the whole transaction");
        assert_eq!(err.failed_index, 1);
        assert_eq!(
            get(&cfg, &project, &pending_a.request_id).unwrap().state,
            GrantState::Approved,
            "first grant must remain approved when the batch fails"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[allow(clippy::permissions_set_readonly_false)]
    #[test]
    fn batch_consume_rolls_back_first_grant_on_second_persistence_error() {
        let (cfg, project, base) = setup("batch_io_rollback");
        let file_a = project.join("tests/a.txt");
        let file_b = project.join("tests/b.txt");
        fs::create_dir_all(file_a.parent().unwrap()).unwrap();
        fs::write(&file_a, "a-old\n").unwrap();
        fs::write(&file_b, "b-old\n").unwrap();
        let resolved_a = file_a.to_string_lossy().replace('\\', "/");
        let resolved_b = file_b.to_string_lossy().replace('\\', "/");
        let sha_a = current_file_sha(&resolved_a).unwrap();
        let sha_b = current_file_sha(&resolved_b).unwrap();
        let pending_a = record_pending(
            &cfg,
            &project,
            &PendingRequest {
                rel_path: "tests/a.txt",
                resolved_path: &resolved_a,
                rule: "tests/**",
                tier: "locked",
                tool: "apply_patch",
                old_sha256: Some(&sha_a),
                session_id: Some("batch"),
            },
        )
        .unwrap();
        let pending_b = record_pending(
            &cfg,
            &project,
            &PendingRequest {
                rel_path: "tests/b.txt",
                resolved_path: &resolved_b,
                rule: "tests/**",
                tier: "locked",
                tool: "apply_patch",
                old_sha256: Some(&sha_b),
                session_id: Some("batch"),
            },
        )
        .unwrap();
        approve(
            &cfg,
            &project,
            &pending_a.request_id,
            Some("ok"),
            Some("alice"),
        )
        .unwrap();
        approve(
            &cfg,
            &project,
            &pending_b.request_id,
            Some("ok"),
            Some("alice"),
        )
        .unwrap();
        let now = Utc::now();
        let record_a = find_active_grant_at(
            &cfg,
            &project,
            &resolved_a,
            "tests/a.txt",
            Some(&sha_a),
            now,
        )
        .unwrap();
        let record_b = find_active_grant_at(
            &cfg,
            &project,
            &resolved_b,
            "tests/b.txt",
            Some(&sha_b),
            now,
        )
        .unwrap();
        let first_path = grants_dir(&cfg, &project).join(format!("{}.json", pending_a.request_id));
        let second_path = grants_dir(&cfg, &project).join(format!("{}.json", pending_b.request_id));
        let first_original = fs::read_to_string(&first_path).unwrap();
        // Make the second grant file read-only so its replacement fails after the
        // first grant has already been written.
        let mut perms = fs::metadata(&second_path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&second_path, perms).unwrap();
        let err = consume_grants_batch_locked(&cfg, &project, &[record_a, record_b], now)
            .expect_err("second write failure must abort and roll back");
        assert_eq!(err.failed_index, 1);
        assert_eq!(
            get(&cfg, &project, &pending_a.request_id).unwrap().state,
            GrantState::Approved
        );
        assert_eq!(
            fs::read_to_string(&first_path).unwrap(),
            first_original,
            "first grant bytes must be restored on rollback"
        );
        let mut perms = fs::metadata(&second_path).unwrap().permissions();
        perms.set_readonly(false);
        let _ = fs::set_permissions(&second_path, perms);
        let _ = fs::remove_dir_all(&base);
    }
}
