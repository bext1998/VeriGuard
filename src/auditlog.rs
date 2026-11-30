use crate::config::Config;
use crate::vault;
use crate::Result;
use chrono::Utc;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Append one structured audit event to the project's JSONL audit log.
///
/// The audit log lives in the out-of-tree vault:
/// `<vault_dir>/<project-hash>/audit/audit.jsonl`. Failures are best-effort:
/// they never change a guard decision (callers ignore the result), but the
/// error is reported so fail-closed callers can decide what to do.
pub fn append_event(config: &Config, project_root: &Path, mut event: Value) -> Result<()> {
    if !config.general.audit_log {
        return Ok(());
    }
    let audit_dir = vault::project_vault_dir(config, project_root).join("audit");
    fs::create_dir_all(&audit_dir)?;
    let obj = event
        .as_object_mut()
        .ok_or_else(|| crate::VeriGuardError::Vault("audit event must be a JSON object".into()))?;
    obj.insert("ts".into(), json!(Utc::now().to_rfc3339()));
    let path = audit_dir.join("audit.jsonl");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    let line = serde_json::to_string(&event)?;
    writeln!(file, "{line}")?;
    Ok(())
}

/// Best-effort variant of [`append_event`]: swallows all errors.
pub fn try_append_event(config: &Config, project_root: &Path, event: Value) {
    let _ = append_event(config, project_root, event);
}

/// Build a standard audit event object with the common identity fields.
pub fn make_event(kind: &str, fields: Value) -> Value {
    let mut event = json!({ "event": kind });
    if let (Some(obj), Some(extra)) = (event.as_object_mut(), fields.as_object()) {
        for (k, v) in extra {
            obj.insert(k.clone(), v.clone());
        }
    }
    event
}

/// Read the last `n` audit event lines (oldest first) for status displays.
pub fn tail(config: &Config, project_root: &Path, n: usize) -> Vec<String> {
    let path = vault::project_vault_dir(config, project_root)
        .join("audit")
        .join("audit.jsonl");
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].iter().map(|l| l.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veriguard_audit_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn appends_jsonl_events_and_respects_audit_log_flag() {
        let base = temp_dir("on");
        let project = base.join("project");
        let vault_base = base.join("vault");
        fs::create_dir_all(&project).unwrap();
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();

        try_append_event(
            &cfg,
            &project,
            make_event("blocked", json!({ "path": "eval/x.py" })),
        );
        try_append_event(
            &cfg,
            &project,
            make_event("grant_approved", json!({ "request_id": "abc" })),
        );

        let vault_project = vault::project_vault_dir(&cfg, &project);
        let log = fs::read_to_string(vault_project.join("audit").join("audit.jsonl")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"event\":\"blocked\""));
        assert!(lines[0].contains("eval/x.py"));
        assert!(lines[1].contains("\"event\":\"grant_approved\""));
        assert!(lines[0].contains("\"ts\""));

        // Disabled flag suppresses writes entirely.
        cfg.general.audit_log = false;
        try_append_event(&cfg, &project, make_event("blocked", json!({})));
        let log2 = fs::read_to_string(vault_project.join("audit").join("audit.jsonl")).unwrap();
        assert_eq!(log2.lines().count(), 2);

        let _ = fs::remove_dir_all(&base);
    }
}
