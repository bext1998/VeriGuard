use crate::config::Config;
use crate::vault;
use crate::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// One baseline entry: the approved content hash of a protected file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineEntry {
    pub sha256: String,
    /// Display path (project-relative when inside the project).
    pub path: String,
    pub updated_at: String,
    /// Who approved the change that produced this baseline (grant approver / reason).
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default)]
    pub approval_reason: Option<String>,
}

/// The baseline hash registry for a project (`<vault>/<project>/baseline.json`).
///
/// After a single-shot release is finalized, the new content hash is recorded
/// here so later sessions and follow-up checks do not warn about the approved
/// change, and locked-path tampering detection has a reference point.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Baseline {
    pub updated_at: Option<String>,
    pub entries: BTreeMap<String, BaselineEntry>,
}

/// Baseline key for a path: project-relative when possible, otherwise the
/// normalized absolute path (covers `~/.claude/**` and other out-of-project targets).
pub fn baseline_key(rel_path: &str, resolved_path: &str) -> String {
    if !rel_path.is_empty() {
        format!("rel:{rel_path}")
    } else {
        let norm = resolved_path.replace('\\', "/");
        let lowered = if cfg!(windows) {
            norm.to_ascii_lowercase()
        } else {
            norm
        };
        format!("abs:{lowered}")
    }
}

fn baseline_path(config: &Config, project_root: &Path) -> PathBuf {
    vault::project_vault_dir(config, project_root).join("baseline.json")
}

/// Load the project baseline (empty when absent or corrupt; corruption is reported).
pub fn load(config: &Config, project_root: &Path) -> Result<Baseline> {
    let path = baseline_path(config, project_root);
    if !path.is_file() {
        return Ok(Baseline::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| {
        crate::VeriGuardError::Vault(format!("failed to read {}: {e}", path.display()))
    })?;
    serde_json::from_str(&raw).map_err(|e| {
        crate::VeriGuardError::Vault(format!("corrupt baseline {}: {e}", path.display()))
    })
}

fn save_locked(config: &Config, project_root: &Path, baseline: &Baseline) -> Result<()> {
    let path = baseline_path(config, project_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(baseline)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body.as_bytes())?;
    if fs::rename(&tmp, &path).is_err() {
        fs::write(&path, body.as_bytes())?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

/// Persist the baseline atomically under the project vault lock.
pub fn save(config: &Config, project_root: &Path, baseline: &Baseline) -> Result<()> {
    let _lock = vault::lock_project_vault(config, project_root)?;
    save_locked(config, project_root, baseline)
}

fn update_entry_locked(
    config: &Config,
    project_root: &Path,
    key: &str,
    entry: BaselineEntry,
) -> Result<()> {
    let mut baseline = load(config, project_root)?;
    baseline.entries.insert(key.to_string(), entry);
    baseline.updated_at = Some(Utc::now().to_rfc3339());
    save_locked(config, project_root, &baseline)
}

/// Insert or update one baseline entry under the project vault lock.
pub fn update_entry(
    config: &Config,
    project_root: &Path,
    key: &str,
    entry: BaselineEntry,
) -> Result<()> {
    let _lock = vault::lock_project_vault(config, project_root)?;
    update_entry_locked(config, project_root, key, entry)
}

/// Human-approval metadata recorded with an approved baseline commit (internal).
struct ApprovalMetadata<'a> {
    approver: Option<&'a str>,
    reason: Option<&'a str>,
    request_id: &'a str,
}

/// Record the approved new content of a protected file into the CAS vault and
/// the baseline registry, then emit audit events.
///
/// This signature is part of the public Rust API; the internal `ApprovalMetadata`
/// struct only groups the three approval fields for readability.
///
/// Returns the stored new hash when the update happened.
#[allow(clippy::too_many_arguments)]
// Public API compatibility: downstream callers depend on this exact 8-argument signature.
pub fn commit_approved_content(
    config: &Config,
    project_root: &Path,
    rel_path: &str,
    resolved_path: &str,
    new_sha256: &str,
    approved_by: Option<&str>,
    approval_reason: Option<&str>,
    request_id: &str,
) -> Result<String> {
    let approval = ApprovalMetadata {
        approver: approved_by,
        reason: approval_reason,
        request_id,
    };
    commit_approved_content_with_metadata(
        config,
        project_root,
        rel_path,
        resolved_path,
        new_sha256,
        &approval,
    )
}

fn commit_approved_content_with_metadata(
    config: &Config,
    project_root: &Path,
    rel_path: &str,
    resolved_path: &str,
    new_sha256: &str,
    approval: &ApprovalMetadata<'_>,
) -> Result<String> {
    let _lock = vault::lock_project_vault(config, project_root)?;
    let path = Path::new(resolved_path);
    let bytes = fs::read(path).map_err(|e| {
        crate::VeriGuardError::Vault(format!(
            "failed to read approved content {resolved_path}: {e}"
        ))
    })?;
    let stored_hash = vault::store_cas_object_locked(config, project_root, &bytes)?;
    if stored_hash != new_sha256 {
        return Err(crate::VeriGuardError::Vault(format!(
            "content hash drift for {resolved_path}: expected {new_sha256}, stored {stored_hash}"
        )));
    }

    let key = baseline_key(rel_path, resolved_path);
    update_entry_locked(
        config,
        project_root,
        &key,
        BaselineEntry {
            sha256: new_sha256.to_string(),
            path: if rel_path.is_empty() {
                resolved_path.to_string()
            } else {
                rel_path.to_string()
            },
            updated_at: Utc::now().to_rfc3339(),
            approved_by: approval.approver.map(str::to_string),
            approval_reason: approval.reason.map(str::to_string),
        },
    )?;

    crate::auditlog::try_append_event(
        config,
        project_root,
        crate::auditlog::make_event(
            "baseline_updated",
            json!({
                "request_id": approval.request_id,
                "key": key,
                "path": resolved_path,
                "rel_path": rel_path,
                "new_sha256": new_sha256,
                "approved_by": approval.approver,
                "approval_reason": approval.reason,
            }),
        ),
    );
    Ok(stored_hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veriguard_baseline_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn public_commit_api_signature_remains_compatible() {
        let base = temp_dir("api_compat");
        let project = base.join("project");
        fs::create_dir_all(&project).unwrap();
        let file = project.join("golden.json");
        fs::write(&file, "{\"acc\":0.9}\n").unwrap();
        let sha = crate::grants::current_file_sha(file.to_str().unwrap()).unwrap();
        let mut cfg = Config::default();
        cfg.general.vault_dir = base.join("vault").to_string_lossy().to_string();

        // The original 8-argument public signature must keep compiling.
        let stored = commit_approved_content(
            &cfg,
            &project,
            "golden.json",
            file.to_str().unwrap(),
            &sha,
            Some("alice"),
            Some("reviewed"),
            "0123456789abcdef",
        )
        .unwrap();
        assert_eq!(stored, sha);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn baseline_roundtrip_and_update() {
        let base = temp_dir("rt");
        let project = base.join("project");
        fs::create_dir_all(&project).unwrap();
        let mut cfg = Config::default();
        cfg.general.vault_dir = base.join("vault").to_string_lossy().to_string();

        assert_eq!(load(&cfg, &project).unwrap(), Baseline::default());

        update_entry(
            &cfg,
            &project,
            "rel:tests/golden.json",
            BaselineEntry {
                sha256: "abc123".to_string(),
                path: "tests/golden.json".to_string(),
                updated_at: "t1".to_string(),
                approved_by: Some("alice".to_string()),
                approval_reason: Some("add case".to_string()),
            },
        )
        .unwrap();

        let loaded = load(&cfg, &project).unwrap();
        assert_eq!(loaded.entries["rel:tests/golden.json"].sha256, "abc123");
        assert_eq!(
            loaded.entries["rel:tests/golden.json"]
                .approved_by
                .as_deref(),
            Some("alice")
        );

        // Out-of-project key normalization: separators always, letter case only
        // on case-insensitive Windows file systems (POSIX paths are distinct).
        let k1 = baseline_key("", "C:/Users/x/.claude/CLAUDE.md");
        let k2 = baseline_key("", "C:\\Users\\x\\.claude\\CLAUDE.md");
        assert_eq!(
            k1, k2,
            "separator normalization must be platform independent"
        );
        let k3 = baseline_key("", "c:\\users\\x\\.claude\\CLAUDE.md");
        if cfg!(windows) {
            assert_eq!(k1, k3, "Windows keys are case-insensitive");
        } else {
            assert_ne!(k1, k3, "POSIX keys stay case-sensitive");
        }
        assert_eq!(baseline_key("a/b.txt", "ignored"), "rel:a/b.txt");

        let _ = fs::remove_dir_all(&base);
    }
}
