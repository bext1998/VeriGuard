use crate::config::Config;
use crate::policy::{
    extract_write_target_paths, is_write_or_edit_tool, normalize_lexical, normalize_path,
    strip_verbatim_prefix, to_forward_slash,
};
use crate::protocol::{HookDecision, HookPayload};
use crate::{Result, VeriGuardError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Directories skipped during `session-init` baseline indexing.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".veriguard-session",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "out",
    "dist",
    "build",
    "CMakeFiles",
    ".cache",
    ".vs",
    ".idea",
    ".gradle",
    ".next",
    ".nuxt",
];

/// File extensions (lowercase, without leading dot) skipped during `session-init` baseline indexing.
const SKIP_EXTENSIONS: &[&str] = &[
    "safetensors",
    "bin",
    "pt",
    "pth",
    "ckpt",
    "onnx",
    "gguf",
    "ggml",
    "pb",
    "tflite",
    "h5",
    "hdf5",
    "pkl",
    "pickle",
    "joblib",
    "npy",
    "npz",
    "parquet",
    "arrow",
    "feather",
    "o",
    "obj",
    "a",
    "lib",
    "so",
    "dylib",
    "dll",
    "exe",
    "pdb",
    "ilk",
    "exp",
    "pyc",
    "pyo",
    "pyd",
    "whl",
    "tar",
    "gz",
    "zip",
    "7z",
    "xz",
    "zst",
    "bz2",
    "iso",
    "img",
    "mp4",
    "avi",
    "mov",
    "wav",
    "mp3",
    "png",
    "jpg",
    "jpeg",
    "webp",
    "gif",
    "pdf",
];

/// Maximum single-file size (5 MiB) indexed during `session-init` baseline scan.
const MAX_BASELINE_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum number of files indexed during `session-init` baseline scan.
const MAX_BASELINE_FILES: usize = 2_000;
/// Maximum total bytes (64 MiB) indexed during `session-init` baseline scan.
const MAX_BASELINE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum wall-clock duration for `session-init` baseline scan.
const MAX_BASELINE_DURATION: Duration = Duration::from_secs(5);

/// A single file entry recorded in a vault snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotFileEntry {
    pub rel_path: String,
    pub sha256: Option<String>,
    pub existed: bool,
    #[serde(default)]
    pub size_bytes: u64,
}

/// Metadata stored in `<project_vault>/snapshots/<snapshot_id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotMetadata {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub session_id: String,
    pub tool_name: String,
    pub files: Vec<SnapshotFileEntry>,
}

/// Compute the deterministic SHA-256 hex identifier for a project root path.
pub fn project_hash(project_root: &Path) -> String {
    let canonical = fs::canonicalize(project_root)
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| normalize_lexical(project_root));
    let mut normalized = to_forward_slash(&canonical);
    if cfg!(windows) {
        normalized = normalized.to_ascii_lowercase();
    }
    let normalized = normalized.trim_end_matches('/');
    sha256_hex(normalized.as_bytes())
}

/// Return the out-of-tree vault directory for a given project:
/// `<vault_dir>/<project-sha256>/`.
pub fn project_vault_dir(config: &Config, project_root: &Path) -> PathBuf {
    config.resolved_vault_dir().join(project_hash(project_root))
}

/// Initialize a VeriGuard session: ensure vault directories exist and capture a
/// baseline CAS snapshot of non-ignored project files.
pub fn init_session(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<HookDecision> {
    let vault_root = project_vault_dir(config, project_root);
    let objects_dir = vault_root.join("objects");
    let snapshots_dir = vault_root.join("snapshots");
    fs::create_dir_all(&objects_dir)?;
    fs::create_dir_all(&snapshots_dir)?;

    let mut entries = Vec::new();
    if project_root.exists() {
        let mut budget = BaselineBudget::default();
        if let Some(git_rel_paths) = list_git_project_files(project_root) {
            for rel_path in git_rel_paths {
                if budget.exhausted(entries.len()) {
                    break;
                }
                if validate_safe_rel_path(&rel_path).is_err() || rel_path_has_skipped_dir(&rel_path)
                {
                    continue;
                }
                let abs_path = project_root.join(Path::new(&rel_path));
                snapshot_baseline_file(
                    &abs_path,
                    rel_path,
                    &objects_dir,
                    &mut budget,
                    &mut entries,
                )?;
            }
        } else {
            walk_project_files(
                project_root,
                project_root,
                &objects_dir,
                &mut budget,
                &mut entries,
            )?;
        }
    }
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let session_id = payload
        .session_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("default");

    let _meta = write_snapshot(&snapshots_dir, session_id, "session_init", entries)?;
    Ok(HookDecision::Allow)
}

/// Snapshot target mutable files into the CAS vault prior to a tool edit.
pub fn snapshot_before_edit(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<()> {
    if !is_write_or_edit_tool(payload) {
        return Ok(());
    }

    let raw_paths = extract_write_target_paths(payload);
    if raw_paths.is_empty() {
        return Ok(());
    }

    let vault_root = project_vault_dir(config, project_root);
    let objects_dir = vault_root.join("objects");
    let snapshots_dir = vault_root.join("snapshots");
    fs::create_dir_all(&objects_dir)?;
    fs::create_dir_all(&snapshots_dir)?;

    let root_norm = normalize_lexical(project_root);
    let root_canon = fs::canonicalize(project_root)
        .ok()
        .map(|p| strip_verbatim_prefix(&p));

    let mut entries = Vec::new();
    let mut seen_rel = HashSet::new();

    for raw in &raw_paths {
        let resolved = normalize_path(raw, &root_norm);
        let Some(rel_path) = relative_to_project(&resolved, &root_norm, root_canon.as_deref())
        else {
            continue;
        };

        if !seen_rel.insert(rel_path.clone()) {
            continue;
        }

        let disk_path = project_root.join(&rel_path);
        if disk_path.exists() && disk_path.is_file() {
            let bytes = fs::read(&disk_path)?;
            let hash = store_cas_object(&objects_dir, &bytes)?;
            entries.push(SnapshotFileEntry {
                rel_path,
                sha256: Some(hash),
                existed: true,
                size_bytes: bytes.len() as u64,
            });
        } else if !disk_path.exists() {
            entries.push(SnapshotFileEntry {
                rel_path,
                sha256: None,
                existed: false,
                size_bytes: 0,
            });
        }
    }

    if entries.is_empty() {
        return Ok(());
    }

    let session_id = payload
        .session_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("default");
    let tool_name = payload
        .tool_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("unknown");

    let _meta = write_snapshot(&snapshots_dir, session_id, tool_name, entries)?;
    Ok(())
}

/// List all snapshots stored for `project_root`, sorted newest-first.
pub fn list_snapshots(config: &Config, project_root: &Path) -> Result<Vec<SnapshotMetadata>> {
    let snapshots_dir = project_vault_dir(config, project_root).join("snapshots");
    if !snapshots_dir.exists() {
        return Ok(Vec::new());
    }

    let mut snapshots = Vec::new();
    for entry in fs::read_dir(&snapshots_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&path)?;
        let meta: SnapshotMetadata = serde_json::from_str(&raw).map_err(|e| {
            VeriGuardError::Vault(format!("corrupt snapshot metadata {}: {e}", path.display()))
        })?;
        snapshots.push(meta);
    }

    snapshots.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    Ok(snapshots)
}

/// Print vault snapshot log entries to stdout.
pub fn run_log(config: &Config, project_root: &Path, limit: Option<usize>) -> Result<()> {
    let snapshots = list_snapshots(config, project_root)?;
    let max_entries = limit.unwrap_or(20);

    if snapshots.is_empty() {
        println!(
            "No snapshots found in vault ({}).",
            project_vault_dir(config, project_root).display()
        );
        return Ok(());
    }

    for snap in snapshots.into_iter().take(max_entries) {
        let total_bytes: u64 = snap.files.iter().map(|f| f.size_bytes).sum();
        println!(
            "{}  [{}]  session={}  tool={}  files={} ({} bytes)",
            snap.id,
            snap.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            snap.session_id,
            snap.tool_name,
            snap.files.len(),
            total_bytes
        );
        for f in &snap.files {
            if f.existed {
                let short_hash = f
                    .sha256
                    .as_deref()
                    .map(|h| &h[..h.len().min(12)])
                    .unwrap_or("none");
                println!(
                    "    - {} ({} bytes, sha256:{})",
                    f.rel_path, f.size_bytes, short_hash
                );
            } else {
                println!("    - {} (did not exist prior to edit)", f.rel_path);
            }
        }
    }

    Ok(())
}

/// Restore all files from `snapshot_id` directly from CAS back into `project_root`,
/// bypassing git completely. Files recorded with `existed == false` are removed.
pub fn run_restore(config: &Config, project_root: &Path, snapshot_id: &str) -> Result<()> {
    let vault_root = project_vault_dir(config, project_root);
    let objects_dir = vault_root.join("objects");
    let snapshots = list_snapshots(config, project_root)?;

    let target_snap = snapshots
        .iter()
        .find(|s| s.id == snapshot_id)
        .or_else(|| {
            let matches: Vec<&SnapshotMetadata> = snapshots
                .iter()
                .filter(|s| s.id.starts_with(snapshot_id))
                .collect();
            if matches.len() == 1 {
                Some(matches[0])
            } else {
                None
            }
        })
        .ok_or_else(|| {
            VeriGuardError::Vault(format!(
                "snapshot '{snapshot_id}' not found in {}",
                vault_root.display()
            ))
        })?;

    let mut restored_count = 0usize;
    let mut deleted_count = 0usize;

    for file in &target_snap.files {
        validate_safe_rel_path(&file.rel_path)?;
        let dest = project_root.join(&file.rel_path);

        if file.existed {
            let hash = file.sha256.as_deref().ok_or_else(|| {
                VeriGuardError::Vault(format!(
                    "snapshot '{}' entry '{}' missing sha256 hash",
                    target_snap.id, file.rel_path
                ))
            })?;
            let blob_path = objects_dir.join(hash);
            if !blob_path.exists() {
                return Err(VeriGuardError::Vault(format!(
                    "missing CAS object '{}' for '{}'",
                    hash, file.rel_path
                )));
            }
            let bytes = fs::read(&blob_path)?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest, bytes)?;
            restored_count += 1;
        } else if dest.exists() {
            if dest.is_file() {
                fs::remove_file(&dest)?;
                deleted_count += 1;
            }
        }
    }

    println!(
        "Restored snapshot '{}': {} file(s) restored, {} newly created file(s) removed.",
        target_snap.id, restored_count, deleted_count
    );
    Ok(())
}

struct BaselineBudget {
    started: Instant,
    total_bytes: u64,
    max_files: usize,
    max_total_bytes: u64,
    max_duration: Duration,
}

impl Default for BaselineBudget {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            total_bytes: 0,
            max_files: MAX_BASELINE_FILES,
            max_total_bytes: MAX_BASELINE_TOTAL_BYTES,
            max_duration: MAX_BASELINE_DURATION,
        }
    }
}

impl BaselineBudget {
    fn exhausted(&self, file_count: usize) -> bool {
        file_count >= self.max_files
            || self.total_bytes >= self.max_total_bytes
            || self.started.elapsed() >= self.max_duration
    }
}

fn should_skip_dir(name: &str) -> bool {
    if SKIP_DIRS.contains(&name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.starts_with("build-") || lower.starts_with("build_") || lower.starts_with("cmake-build-")
}

fn rel_path_has_skipped_dir(rel_path: &str) -> bool {
    let mut parts = rel_path.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_some() && should_skip_dir(part) {
            return true;
        }
    }
    false
}

fn should_skip_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| SKIP_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// List non-ignored project-relative file paths using `git ls-files`.
/// Returns `None` if `project_root` is not a git work tree or `git` fails.
fn list_git_project_files(project_root: &Path) -> Option<Vec<String>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let paths = output
        .stdout
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect();
    Some(paths)
}

fn snapshot_baseline_file(
    abs_path: &Path,
    rel_path: String,
    objects_dir: &Path,
    budget: &mut BaselineBudget,
    out: &mut Vec<SnapshotFileEntry>,
) -> Result<()> {
    if should_skip_extension(abs_path) {
        return Ok(());
    }
    let Ok(meta) = fs::symlink_metadata(abs_path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(());
    }
    if meta.len() > MAX_BASELINE_FILE_BYTES
        || budget.total_bytes.saturating_add(meta.len()) > budget.max_total_bytes
    {
        return Ok(());
    }
    let Ok(bytes) = fs::read(abs_path) else {
        return Ok(());
    };
    let hash = store_cas_object(objects_dir, &bytes)?;
    budget.total_bytes = budget.total_bytes.saturating_add(bytes.len() as u64);
    out.push(SnapshotFileEntry {
        rel_path,
        sha256: Some(hash),
        existed: true,
        size_bytes: bytes.len() as u64,
    });
    Ok(())
}

fn walk_project_files(
    project_root: &Path,
    dir: &Path,
    objects_dir: &Path,
    budget: &mut BaselineBudget,
    out: &mut Vec<SnapshotFileEntry>,
) -> Result<()> {
    if budget.exhausted(out.len()) {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries {
        if budget.exhausted(out.len()) {
            break;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();

        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        if meta.is_dir() {
            if should_skip_dir(&name_str) {
                continue;
            }
            walk_project_files(project_root, &path, objects_dir, budget, out)?;
        } else if meta.is_file() {
            let Ok(rel) = path.strip_prefix(project_root) else {
                continue;
            };
            let rel_path = to_forward_slash(rel);
            snapshot_baseline_file(&path, rel_path, objects_dir, budget, out)?;
        }
    }
    Ok(())
}

fn store_cas_object(objects_dir: &Path, bytes: &[u8]) -> Result<String> {
    let hash = sha256_hex(bytes);
    let obj_path = objects_dir.join(&hash);
    if !obj_path.exists() {
        fs::write(&obj_path, bytes)?;
    }
    Ok(hash)
}

/// Public wrapper around the CAS object store used by the baseline module:
/// stores `bytes` under `<vault>/<project>/objects/<sha256>` and returns the hash.
pub fn store_cas_object_pub(config: &Config, project_root: &Path, bytes: &[u8]) -> Result<String> {
    let objects_dir = project_vault_dir(config, project_root).join("objects");
    fs::create_dir_all(&objects_dir)?;
    store_cas_object(&objects_dir, bytes)
}

fn write_snapshot(
    snapshots_dir: &Path,
    session_id: &str,
    tool_name: &str,
    files: Vec<SnapshotFileEntry>,
) -> Result<SnapshotMetadata> {
    let now = Utc::now();
    let ts_str = now.format("%Y%m%dT%H%M%S%3fZ").to_string();
    let safe_session = sanitize_id_component(session_id);
    let safe_tool = sanitize_id_component(tool_name);

    let base_id = format!("{ts_str}_{safe_session}_{safe_tool}");
    let mut id = base_id.clone();
    let mut suffix = 1usize;
    while snapshots_dir.join(format!("{id}.json")).exists() {
        id = format!("{base_id}_{suffix}");
        suffix += 1;
    }

    let meta = SnapshotMetadata {
        id: id.clone(),
        timestamp: now,
        session_id: session_id.to_string(),
        tool_name: tool_name.to_string(),
        files,
    };

    let json = serde_json::to_string_pretty(&meta)?;
    fs::write(snapshots_dir.join(format!("{id}.json")), json)?;
    Ok(meta)
}

fn relative_to_project(
    resolved: &Path,
    root_norm: &Path,
    root_canon: Option<&Path>,
) -> Option<String> {
    if let Ok(rel) = resolved.strip_prefix(root_norm) {
        let s = to_forward_slash(rel);
        if !s.is_empty() && !s.starts_with("..") {
            return Some(s);
        }
    }

    if let Some(canon) = root_canon {
        let resolved_canon = fs::canonicalize(resolved)
            .ok()
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|| resolved.to_path_buf());
        if let Ok(rel) = resolved_canon.strip_prefix(canon) {
            let s = to_forward_slash(rel);
            if !s.is_empty() && !s.starts_with("..") {
                return Some(s);
            }
        }
    }

    #[cfg(windows)]
    {
        let p_fwd = to_forward_slash(resolved);
        let r_fwd = to_forward_slash(root_norm)
            .trim_end_matches('/')
            .to_string();
        let prefix = format!("{}/", r_fwd.to_ascii_lowercase());
        if p_fwd.to_ascii_lowercase().starts_with(&prefix) {
            let rel = &p_fwd[prefix.len()..];
            if !rel.is_empty() && !rel.starts_with("..") {
                return Some(rel.to_string());
            }
        }
    }

    None
}

fn validate_safe_rel_path(rel_path: &str) -> Result<()> {
    let p = Path::new(rel_path);
    if p.is_absolute() {
        return Err(VeriGuardError::Vault(format!(
            "refusing to restore absolute path '{rel_path}'"
        )));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::Prefix(_) | Component::RootDir
        ) {
            return Err(VeriGuardError::Vault(format!(
                "refusing to restore unsafe path '{rel_path}'"
            )));
        }
    }
    Ok(())
}

fn sanitize_id_component(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.len() > 40 {
        out.truncate(40);
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("veriguard_vault_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn session_init_and_pre_tool_snapshot_and_restore_roundtrip() {
        let project = make_temp_dir("proj");
        let vault_base = make_temp_dir("vault");

        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();

        // Seed project files + ignored directory.
        fs::create_dir_all(project.join("src")).unwrap();
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::write(project.join("src/train.py"), "lr = 3e-4\n").unwrap();
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        // 1. session-init creates baseline snapshot and skips .git/
        let init_payload = HookPayload {
            session_id: Some("sess-01".to_string()),
            hook_event_name: Some("SessionStart".to_string()),
            ..Default::default()
        };
        assert_eq!(
            init_session(&cfg, &project, &init_payload).unwrap(),
            HookDecision::Allow
        );

        let snaps = list_snapshots(&cfg, &project).unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].tool_name, "session_init");
        assert!(snaps[0].files.iter().any(|f| f.rel_path == "src/train.py"));
        assert!(!snaps[0]
            .files
            .iter()
            .any(|f| f.rel_path.starts_with(".git")));

        // 2. pre-tool snapshot before editing existing file src/train.py
        let edit_payload = HookPayload {
            session_id: Some("sess-01".to_string()),
            tool_name: Some("Edit".to_string()),
            tool_input: serde_json::json!({
                "file_path": "src/train.py",
                "old_string": "3e-4",
                "new_string": "1e-6"
            }),
            ..Default::default()
        };
        snapshot_before_edit(&cfg, &project, &edit_payload).unwrap();

        // Simulate agent corrupting src/train.py.
        fs::write(project.join("src/train.py"), "CORRUPTED_BY_AGENT\n").unwrap();

        // 3. pre-tool snapshot before creating a brand-new file src/new_file.py
        let create_payload = HookPayload {
            session_id: Some("sess-01".to_string()),
            tool_name: Some("Write".to_string()),
            tool_input: serde_json::json!({
                "file_path": "src/new_file.py",
                "content": "print('hello')\n"
            }),
            ..Default::default()
        };
        snapshot_before_edit(&cfg, &project, &create_payload).unwrap();
        fs::write(project.join("src/new_file.py"), "print('hello')\n").unwrap();

        let snaps = list_snapshots(&cfg, &project).unwrap();
        assert_eq!(snaps.len(), 3);

        // Restore the Write snapshot -> should delete src/new_file.py since existed == false.
        let write_snap = snaps.iter().find(|s| s.tool_name == "Write").unwrap();
        assert!(!write_snap.files[0].existed);
        run_restore(&cfg, &project, &write_snap.id).unwrap();
        assert!(!project.join("src/new_file.py").exists());

        // Restore the Edit snapshot -> should restore original src/train.py byte-for-byte.
        let edit_snap = snaps.iter().find(|s| s.tool_name == "Edit").unwrap();
        run_restore(&cfg, &project, &edit_snap.id).unwrap();
        assert_eq!(
            fs::read_to_string(project.join("src/train.py")).unwrap(),
            "lr = 3e-4\n"
        );

        // Verify run_log succeeds without error.
        run_log(&cfg, &project, Some(5)).unwrap();

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn session_init_skips_build_dirs_and_binary_model_artifacts() {
        let project = make_temp_dir("skip_artifacts");
        let vault_base = make_temp_dir("skip_artifacts_vault");

        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();

        fs::create_dir_all(project.join("src")).unwrap();
        fs::create_dir_all(project.join("build")).unwrap();
        fs::create_dir_all(project.join("build-release")).unwrap();
        fs::create_dir_all(project.join("cmake-build-debug")).unwrap();
        fs::create_dir_all(project.join("out")).unwrap();
        fs::create_dir_all(project.join("dist")).unwrap();

        fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(project.join("src/model.safetensors"), "weights").unwrap();
        fs::write(project.join("src/model.gguf"), "weights").unwrap();
        fs::write(project.join("src/ckpt.pt"), "weights").unwrap();
        fs::write(project.join("src/blob.bin"), "weights").unwrap();
        fs::write(project.join("build/artifact.txt"), "ignored").unwrap();
        fs::write(project.join("build-release/artifact.txt"), "ignored").unwrap();
        fs::write(project.join("cmake-build-debug/artifact.txt"), "ignored").unwrap();
        fs::write(project.join("out/artifact.txt"), "ignored").unwrap();
        fs::write(project.join("dist/artifact.txt"), "ignored").unwrap();

        let init_payload = HookPayload {
            session_id: Some("sess-skip".to_string()),
            hook_event_name: Some("SessionStart".to_string()),
            ..Default::default()
        };
        assert_eq!(
            init_session(&cfg, &project, &init_payload).unwrap(),
            HookDecision::Allow
        );

        let snaps = list_snapshots(&cfg, &project).unwrap();
        assert_eq!(snaps.len(), 1);
        let paths: Vec<&str> = snaps[0].files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["src/main.rs"]);

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn session_init_respects_gitignore_in_git_repo() {
        let project = make_temp_dir("git_ignore");
        let vault_base = make_temp_dir("git_ignore_vault");

        let init_status = Command::new("git")
            .arg("init")
            .arg(&project)
            .output()
            .expect("git init must run")
            .status;
        assert!(init_status.success());

        fs::write(project.join(".gitignore"), "ignored_dir/\n*.log\n").unwrap();
        fs::create_dir_all(project.join("src")).unwrap();
        fs::create_dir_all(project.join("ignored_dir")).unwrap();
        fs::write(project.join("src/app.py"), "print('ok')\n").unwrap();
        fs::write(project.join("ignored_dir/huge.py"), "print('ignored')\n").unwrap();
        fs::write(project.join("debug.log"), "trace\n").unwrap();

        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();

        let init_payload = HookPayload {
            session_id: Some("sess-git".to_string()),
            hook_event_name: Some("SessionStart".to_string()),
            ..Default::default()
        };
        assert_eq!(
            init_session(&cfg, &project, &init_payload).unwrap(),
            HookDecision::Allow
        );

        let snaps = list_snapshots(&cfg, &project).unwrap();
        assert_eq!(snaps.len(), 1);
        let paths: Vec<&str> = snaps[0].files.iter().map(|f| f.rel_path.as_str()).collect();
        assert!(paths.contains(&"src/app.py"));
        assert!(paths.contains(&".gitignore"));
        assert!(!paths.iter().any(|p| p.contains("ignored_dir")));
        assert!(!paths.iter().any(|p| p.ends_with(".log")));

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }
}
