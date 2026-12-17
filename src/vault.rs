use crate::config::Config;
use crate::policy::{
    extract_write_target_paths, is_write_or_edit_tool, normalize_lexical,
    resolve_payload_target_path, strip_verbatim_prefix, to_forward_slash,
};
use crate::protocol::{HookDecision, HookPayload};
use crate::{Result, VeriGuardError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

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
/// Unreferenced CAS objects younger than this are never garbage-collected, so a
/// concurrent edit that has not yet been snapshotted cannot be raced.
const CAS_GC_GRACE: Duration = Duration::from_secs(60 * 60);

/// Session liveness lease. A `.live` marker older than this (by file mtime or
/// embedded RFC 3339 timestamp) is treated as expired after an abnormal
/// interruption, so its snapshots become eligible for retention again.
pub const SESSION_LIVENESS_TTL_SECS: u64 = 24 * 60 * 60;
pub const SESSION_LIVENESS_TTL: Duration = Duration::from_secs(SESSION_LIVENESS_TTL_SECS);
/// Bounded wait for Stop/close liveness cleanup so a long restore/prune can
/// never turn a finished audit decision into a hook timeout.
pub const LIVENESS_LOCK_WAIT: Duration = Duration::from_millis(250);
/// Bounded wait for pre-tool liveness refresh before failing closed.
pub const PRETOOL_LIVENESS_LOCK_WAIT: Duration = Duration::from_secs(1);
/// Bounded wait for the pre-edit snapshot lock before failing closed.
pub const PRETOOL_SNAPSHOT_LOCK_WAIT: Duration = Duration::from_secs(1);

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

/// Whether an audit directory contains persisted per-project activity markers
/// (`.live` or `.activity`) written by `session-init`/tool activity.
fn audit_dir_has_activity_markers(audit_dir: &Path) -> Result<bool> {
    let entries = match fs::read_dir(audit_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(VeriGuardError::Vault(format!(
                "failed to inspect project activity markers in {}: {err}",
                audit_dir.display()
            )));
        }
    };
    for entry in entries {
        let entry = entry.map_err(|err| {
            VeriGuardError::Vault(format!(
                "failed to inspect project activity markers in {}: {err}",
                audit_dir.display()
            ))
        })?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".live") || name.ends_with(".activity") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the project vault contains any persisted per-project activity
/// marker for `project_root`.
pub fn project_has_activity_markers(config: &Config, project_root: &Path) -> Result<bool> {
    let audit_dir = project_vault_dir(config, project_root).join("audit");
    audit_dir_has_activity_markers(&audit_dir)
}

/// Find a previously initialized project root among `start_dir` and its
/// ancestors using existing per-project activity markers and
/// `vault::project_hash`. This also works when a hook is invoked from a
/// subdirectory after `veriguard.toml` disappeared: the original project root
/// is matched by its hash under the default vault root or under any immediate
/// vault directory stored inside that project root (no vault directory name is
/// guessed). Custom vaults outside the project cannot be located once the
/// config is gone; that remains a documented limitation.
pub fn find_previously_initialized_project(start_dir: &Path) -> Result<Option<PathBuf>> {
    const MAX_SCAN_ENTRIES: usize = 1024;
    let default_vault_root = Config::default().resolved_vault_dir();
    let mut scanned_entries = 0usize;
    for ancestor in start_dir.ancestors() {
        let hash = project_hash(ancestor);
        let default_audit = default_vault_root.join(&hash).join("audit");
        if default_audit.exists() && audit_dir_has_activity_markers(&default_audit)? {
            return Ok(Some(ancestor.to_path_buf()));
        }
        // A project-local vault can live in any directory directly inside the
        // project root; identify it by the project's hash directory rather than
        // by guessing the vault directory name.
        let direct_audit = ancestor.join(&hash).join("audit");
        if direct_audit.exists() && audit_dir_has_activity_markers(&direct_audit)? {
            return Ok(Some(ancestor.to_path_buf()));
        }
        let entries = match fs::read_dir(ancestor) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(VeriGuardError::Vault(format!(
                    "failed to inspect {} for project activity markers: {err}",
                    ancestor.display()
                )));
            }
        };
        for entry in entries {
            if scanned_entries >= MAX_SCAN_ENTRIES {
                break;
            }
            scanned_entries += 1;
            let entry = entry.map_err(|err| {
                VeriGuardError::Vault(format!(
                    "failed to inspect {} for project activity markers: {err}",
                    ancestor.display()
                ))
            })?;
            let file_type = entry.file_type().map_err(|err| {
                VeriGuardError::Vault(format!(
                    "failed to inspect {} for project activity markers: {err}",
                    entry.path().display()
                ))
            })?;
            if !file_type.is_dir() || file_type.is_symlink() {
                continue;
            }
            let candidate_audit = entry.path().join(&hash).join("audit");
            if candidate_audit.exists() && audit_dir_has_activity_markers(&candidate_audit)? {
                return Ok(Some(ancestor.to_path_buf()));
            }
        }
    }
    Ok(None)
}

/// Session liveness marker path: `<vault>/<project-hash>/audit/<session>.live`.
/// This is separate from the cross-auditor's pending-audit `.activity` marker.
pub fn session_live_marker_path(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
) -> PathBuf {
    let sid = crate::ml_linter::sanitize_session_id(session_id);
    project_vault_dir(config, project_root)
        .join("audit")
        .join(format!("{sid}.live"))
}

fn checked_live_audit_dir(vault_root: &Path, create: bool) -> Result<PathBuf> {
    ensure_vault_layout_safe(vault_root)?;
    let audit_dir = vault_root.join("audit");
    reject_symlink(&audit_dir, "audit directory")?;
    match fs::metadata(&audit_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(VeriGuardError::Vault(format!(
                "audit path {} is not a directory",
                audit_dir.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if create {
                fs::create_dir_all(&audit_dir)?;
                ensure_vault_layout_safe(vault_root)?;
                reject_symlink(&audit_dir, "audit directory")?;
            }
        }
        Err(err) => {
            return Err(VeriGuardError::Vault(format!(
                "failed to inspect audit directory {}: {err}",
                audit_dir.display()
            )));
        }
    }
    Ok(audit_dir)
}

/// Write a `.live` heartbeat while the caller already holds the project vault
/// lock. The audit directory and marker file are validated against
/// symlinks/junctions before writing.
pub(crate) fn checked_audit_marker_path(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
    extension: &str,
    create_dir: bool,
) -> Result<PathBuf> {
    let vault_root = project_vault_dir(config, project_root);
    let audit_dir = checked_live_audit_dir(&vault_root, create_dir)?;
    let sid = crate::ml_linter::sanitize_session_id(session_id);
    let path = audit_dir.join(format!("{sid}.{extension}"));
    reject_symlink(&path, "session audit marker")?;
    Ok(path)
}

fn write_session_liveness_state_at(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
    live: bool,
    timestamp: DateTime<Utc>,
) -> Result<()> {
    let path = checked_audit_marker_path(config, project_root, session_id, "live", true)?;
    let ts = timestamp.to_rfc3339();
    let body = if live {
        format!("{ts}\n")
    } else {
        format!("{ts} closed\n")
    };
    write_file_atomic(&path, body.as_bytes())
}

fn write_session_live_marker_locked(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
) -> Result<()> {
    write_session_liveness_state_at(config, project_root, session_id, true, Utc::now())
}

/// Direct atomic liveness state update that never waits for the vault lock.
/// The embedded RFC3339 timestamp records the originating event time, so a
/// later reader/prune still expires delayed state using the original event time.
pub fn record_session_live_state(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
    live: bool,
) -> Result<()> {
    write_session_liveness_state_at(config, project_root, session_id, live, Utc::now())
}

/// Mark a session live or refresh its heartbeat timestamp.
pub fn record_session_live(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
) -> Result<()> {
    let _lock = lock_project_vault(config, project_root)?;
    write_session_live_marker_locked(config, project_root, session_id)
}

/// Wait up to `max_wait` for the exclusive vault lock.
pub fn try_lock_project_vault_until(
    config: &Config,
    project_root: &Path,
    max_wait: Duration,
) -> Result<Option<ProjectVaultLock>> {
    let deadline = Instant::now() + max_wait;
    loop {
        if let Some(lock) = try_lock_project_vault(config, project_root)? {
            return Ok(Some(lock));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Refresh liveness with a bounded lock wait (`max_wait = 0` is non-blocking).
pub fn record_session_live_wait(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
    max_wait: Duration,
) -> Result<bool> {
    let Some(_lock) = try_lock_project_vault_until(config, project_root, max_wait)? else {
        return Ok(false);
    };
    write_session_live_marker_locked(config, project_root, session_id)?;
    Ok(true)
}

/// Non-blocking best-effort liveness refresh used by post-tool paths: returns
/// `Ok(false)` when another holder owns the vault lock (e.g. long restore/prune).
pub fn try_record_session_live(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
) -> Result<bool> {
    record_session_live_wait(config, project_root, session_id, Duration::ZERO)
}

fn lock_project_vault_if_present(
    config: &Config,
    project_root: &Path,
) -> Result<Option<ProjectVaultLock>> {
    let vault_root = project_vault_dir(config, project_root);
    if !vault_root.exists() {
        return Ok(None);
    }
    ensure_vault_layout_safe(&vault_root)?;
    let lock_path = vault_root.join(".lock");
    reject_symlink(&lock_path, "vault lock")?;
    if !lock_path.exists() {
        return Ok(None);
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|err| {
            VeriGuardError::Vault(format!(
                "failed to open vault lock {}: {err}",
                lock_path.display()
            ))
        })?;
    match file.try_lock() {
        Ok(()) => Ok(Some(ProjectVaultLock { _file: file })),
        // A dry-run is read-only and must not block behind a long restore/prune;
        // it reads the latest state snapshots without mutating anything.
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(err)) => Err(VeriGuardError::Vault(format!(
            "failed to lock project vault {}: {err}",
            vault_root.display()
        ))),
    }
}

/// Clear a session liveness marker when the turn/session stops. The single
/// state file is updated atomically with the event timestamp and never waits
/// for the vault lock, so Stop cleanup is bounded by definition.
pub fn clear_session_live(config: &Config, project_root: &Path, session_id: Option<&str>) -> bool {
    let vault_root = project_vault_dir(config, project_root);
    if !vault_root.exists() {
        return true;
    }
    let path = match checked_audit_marker_path(config, project_root, session_id, "live", false) {
        Ok(path) => path,
        Err(_) => return false,
    };
    match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return false,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    }
    write_session_liveness_state_at(config, project_root, session_id, false, Utc::now()).is_ok()
}

/// Compatibility helper: write the single liveness state file directly.
pub fn queue_liveness_state(
    config: &Config,
    project_root: &Path,
    session_id: Option<&str>,
    live: bool,
) -> Result<()> {
    record_session_live_state(config, project_root, session_id, live)
}

fn live_marker_is_fresh(path: &Path, meta: &fs::Metadata, now: SystemTime) -> bool {
    if let Ok(content) = fs::read_to_string(path) {
        let mut parts = content.split_whitespace();
        let first = parts.next();
        if first == Some("closed") || parts.next() == Some("closed") {
            return false;
        }
        if let Some(token) = first {
            if let Ok(parsed) = DateTime::parse_from_rfc3339(token) {
                let age = Utc::now().signed_duration_since(parsed.with_timezone(&Utc));
                if age > chrono::Duration::seconds(SESSION_LIVENESS_TTL_SECS as i64) {
                    return false;
                }
            }
        }
    }
    meta.modified()
        .ok()
        .map(|mtime| {
            now.duration_since(mtime)
                .map_or(true, |age| age <= SESSION_LIVENESS_TTL)
        })
        .unwrap_or(false)
}

/// Whether the session currently has a fresh liveness heartbeat.
pub fn is_session_live(config: &Config, project_root: &Path, session_id: Option<&str>) -> bool {
    let Ok(path) = checked_audit_marker_path(config, project_root, session_id, "live", false)
    else {
        return false;
    };
    let Ok(meta) = fs::metadata(&path) else {
        return false;
    };
    live_marker_is_fresh(&path, &meta, SystemTime::now())
}

/// Automatic snapshot pruning must not stall the session-start hook.
const AUTO_PRUNE_TIME_BUDGET: Duration = Duration::from_secs(2);
const PRUNE_DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(5);

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn reject_symlink(path: &Path, label: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(VeriGuardError::Vault(format!(
            "refusing to use {label} '{}': symlink/reparse point is not allowed inside a project vault",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Reject symlink/junction `snapshots/`, `objects/`, `grants/`, and `audit/`
/// directories inside a project vault (including the lock file).
fn ensure_vault_layout_safe(vault_root: &Path) -> Result<()> {
    reject_symlink(vault_root, "project vault")?;
    for (name, label) in [
        ("snapshots", "snapshots directory"),
        ("objects", "CAS objects directory"),
        ("grants", "grants directory"),
        ("audit", "audit directory"),
        (".lock", "vault lock file"),
    ] {
        reject_symlink(&vault_root.join(name), label)?;
    }
    Ok(())
}

/// Exclusive per-project vault lock. Dropping the guard releases the OS lock.
pub struct ProjectVaultLock {
    _file: fs::File,
}

fn open_vault_lock_file(vault_root: &Path) -> Result<fs::File> {
    let lock_path = vault_root.join(".lock");
    fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|err| {
            VeriGuardError::Vault(format!(
                "failed to open vault lock {}: {err}",
                lock_path.display()
            ))
        })
}

pub fn lock_project_vault(config: &Config, project_root: &Path) -> Result<ProjectVaultLock> {
    let vault_root = project_vault_dir(config, project_root);
    fs::create_dir_all(&vault_root)?;
    ensure_vault_layout_safe(&vault_root)?;
    let file = open_vault_lock_file(&vault_root)?;
    file.lock().map_err(|err| {
        VeriGuardError::Vault(format!(
            "failed to lock project vault {}: {err}",
            vault_root.display()
        ))
    })?;
    Ok(ProjectVaultLock { _file: file })
}

/// Non-blocking lock attempt: `Ok(None)` means another process/thread holds it.
pub fn try_lock_project_vault(
    config: &Config,
    project_root: &Path,
) -> Result<Option<ProjectVaultLock>> {
    let vault_root = project_vault_dir(config, project_root);
    fs::create_dir_all(&vault_root)?;
    ensure_vault_layout_safe(&vault_root)?;
    let file = open_vault_lock_file(&vault_root)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(ProjectVaultLock { _file: file })),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(err)) => Err(VeriGuardError::Vault(format!(
            "failed to try-lock project vault {}: {err}",
            vault_root.display()
        ))),
    }
}

#[cfg(windows)]
fn windows_long_path(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut text = absolute.to_string_lossy().replace('/', "\\");
    if text.starts_with(r"\\?\") {
        return Ok(PathBuf::from(text));
    }
    if let Some(rest) = text.strip_prefix(r"\\") {
        text = format!(r"\\?\UNC\{rest}");
    } else {
        text = format!(r"\\?\{text}");
    }
    Ok(PathBuf::from(text))
}

#[cfg(windows)]
fn replace_file_atomic(tmp: &Path, path: &Path) -> std::io::Result<()> {
    // std::fs::rename uses atomic replace semantics on Windows; normalize both
    // paths to extended-length form so deep paths work too. Never delete the
    // old target first: if replacement fails, the existing file must remain.
    let tmp_long = windows_long_path(tmp)?;
    let path_long = windows_long_path(path)?;
    fs::rename(&tmp_long, &path_long)
}

#[cfg(not(windows))]
fn replace_file_atomic(tmp: &Path, path: &Path) -> std::io::Result<()> {
    fs::rename(tmp, path)
}

fn unique_temp_path(path: &Path) -> Result<PathBuf> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|err| {
        VeriGuardError::Vault(format!("failed to generate temporary file suffix: {err}"))
    })?;
    Ok(path.with_file_name(format!(
        ".vg-{}-{}.tmp",
        std::process::id(),
        hex::encode(nonce)
    )))
}

/// Write a file through a unique temporary file + atomic replace so readers
/// never observe a partially written snapshot/baseline/restored file, and
/// concurrent writers of the same target never share or delete each other's
/// temporary file.
#[cfg(test)]
static TEST_REPLACE_HOLD_PATH: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
#[cfg(test)]
static TEST_REPLACE_HOLD_REACHED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
static TEST_REPLACE_HOLD_RELEASE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".to_string());
    // Reject a legacy fixed-name temp symlink for defense in depth; new writes
    // always use a unique create_new temporary path below.
    let legacy_tmp = path.with_file_name(format!(".{file_name}.tmp"));
    reject_symlink(&legacy_tmp, "temporary file")?;
    let tmp = unique_temp_path(path)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|err| {
            VeriGuardError::Vault(format!(
                "failed to create temporary file {}: {err}",
                tmp.display()
            ))
        })?;
    let write_result = file.write_all(bytes).and_then(|()| file.flush());
    drop(file);
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    #[cfg(test)]
    {
        let held = TEST_REPLACE_HOLD_PATH
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|held| held == path))
            .unwrap_or(false);
        if held {
            TEST_REPLACE_HOLD_REACHED.store(true, std::sync::atomic::Ordering::SeqCst);
            while !TEST_REPLACE_HOLD_RELEASE.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    let mut last_err = None;
    for attempt in 0..5 {
        match replace_file_atomic(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
    // Only remove our own unique temp file; an already-published target must
    // remain intact on replacement failure.
    let _ = fs::remove_file(&tmp);
    let rename_err = last_err.expect("replace_file_atomic always returns an error on retry exit");
    Err(VeriGuardError::Vault(format!(
        "failed to publish {}: {rename_err}",
        path.display()
    )))
}

/// Initialize a VeriGuard session: ensure vault directories exist and capture a
/// baseline CAS snapshot of non-ignored project files.
pub fn init_session(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<HookDecision> {
    let vault_root = project_vault_dir(config, project_root);
    let lock = lock_project_vault(config, project_root)?;
    let objects_dir = vault_root.join("objects");
    let snapshots_dir = vault_root.join("snapshots");
    fs::create_dir_all(&objects_dir)?;
    fs::create_dir_all(&snapshots_dir)?;
    ensure_vault_layout_safe(&vault_root)?;
    let session_id = payload
        .session_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("default");
    write_session_live_marker_locked(config, project_root, payload.session_id.as_deref())?;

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

    let _meta = write_snapshot(&snapshots_dir, session_id, "session_init", entries)?;
    // Release the lock before pruning (prune acquires its own exclusive lock).
    drop(lock);

    // Retention housekeeping is best-effort: a failed prune must never prevent
    // the session from starting (and must never change a guard decision).
    let prune_options =
        PruneOptions::from_config(config).with_max_duration(Some(AUTO_PRUNE_TIME_BUDGET));
    if !prune_options.is_disabled() {
        match prune_vault(config, project_root, prune_options) {
            Ok(report) if report.removed_snapshots > 0 || report.removed_objects > 0 => {
                eprintln!(
                    "[VeriGuard] vault retention: removed {} snapshot(s) and {} CAS object(s), reclaimed {} bytes.",
                    report.removed_snapshots, report.removed_objects, report.reclaimed_bytes
                );
            }
            Ok(_) => {}
            Err(err) => eprintln!("[VeriGuard WARN] vault auto-prune skipped: {err}"),
        }
    }

    Ok(HookDecision::Allow)
}

/// Outcome of the pre-tool snapshot transaction when deferred grant
/// consumption is requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreToolSnapshotOutcome {
    Continue { liveness_refreshed: bool },
    Blocked(String),
}

/// Snapshot target mutable files into the CAS vault prior to a tool edit.
pub fn snapshot_before_edit(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<()> {
    match snapshot_before_edit_inner(config, project_root, payload, false)? {
        PreToolSnapshotOutcome::Continue { .. } => Ok(()),
        PreToolSnapshotOutcome::Blocked(reason) => Err(VeriGuardError::Policy(reason)),
    }
}

/// Snapshot target mutable files and refresh liveness in the same vault lock.
/// Returns `true` when this call acquired the lock and refreshed liveness, so
/// the pre-tool hook must not wait for the lock a second time.
pub fn snapshot_before_edit_with_liveness(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<bool> {
    match snapshot_before_edit_inner(config, project_root, payload, false)? {
        PreToolSnapshotOutcome::Continue { liveness_refreshed } => Ok(liveness_refreshed),
        PreToolSnapshotOutcome::Blocked(reason) => Err(VeriGuardError::Policy(reason)),
    }
}

/// Pre-tool transaction: snapshot, liveness, and deferred single-shot grant
/// validation/consumption all complete under one bounded vault lock.
pub fn snapshot_before_edit_for_pre_tool(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
) -> Result<PreToolSnapshotOutcome> {
    snapshot_before_edit_inner(config, project_root, payload, true)
}

fn snapshot_before_edit_inner(
    config: &Config,
    project_root: &Path,
    payload: &HookPayload,
    consume_grants: bool,
) -> Result<PreToolSnapshotOutcome> {
    if !is_write_or_edit_tool(payload) {
        return Ok(PreToolSnapshotOutcome::Continue {
            liveness_refreshed: false,
        });
    }

    let raw_paths = extract_write_target_paths(payload);
    if raw_paths.is_empty() {
        return Ok(PreToolSnapshotOutcome::Continue {
            liveness_refreshed: false,
        });
    }

    let vault_root = project_vault_dir(config, project_root);
    let Some(lock) =
        try_lock_project_vault_until(config, project_root, PRETOOL_SNAPSHOT_LOCK_WAIT)?
    else {
        return Err(VeriGuardError::Vault(
            "timed out waiting for the project vault lock to snapshot pre-edit state".to_string(),
        ));
    };
    let objects_dir = vault_root.join("objects");
    let snapshots_dir = vault_root.join("snapshots");
    fs::create_dir_all(&objects_dir)?;
    fs::create_dir_all(&snapshots_dir)?;
    ensure_vault_layout_safe(&vault_root)?;
    write_session_live_marker_locked(config, project_root, payload.session_id.as_deref())?;

    let root_norm = normalize_lexical(project_root);
    let root_canon = fs::canonicalize(project_root)
        .ok()
        .map(|p| strip_verbatim_prefix(&p));

    let mut entries = Vec::new();
    let mut seen_rel = HashSet::new();

    for raw in &raw_paths {
        let resolved = resolve_payload_target_path(raw, payload, project_root);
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
        if consume_grants {
            if let Some(reason) =
                crate::policy::consume_deferred_grants_locked(config, project_root, payload)?
            {
                drop(lock);
                return Ok(PreToolSnapshotOutcome::Blocked(reason));
            }
        }
        return Ok(PreToolSnapshotOutcome::Continue {
            liveness_refreshed: true,
        });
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
    if consume_grants {
        if let Some(reason) =
            crate::policy::consume_deferred_grants_locked(config, project_root, payload)?
        {
            drop(lock);
            return Ok(PreToolSnapshotOutcome::Blocked(reason));
        }
    }
    drop(lock);
    Ok(PreToolSnapshotOutcome::Continue {
        liveness_refreshed: true,
    })
}

fn read_snapshots_with_paths(snapshots_dir: &Path) -> Result<Vec<(PathBuf, SnapshotMetadata)>> {
    read_snapshots_with_paths_bounded(snapshots_dir, None)
}

fn read_snapshots_with_paths_bounded(
    snapshots_dir: &Path,
    deadline: Option<Instant>,
) -> Result<Vec<(PathBuf, SnapshotMetadata)>> {
    if !snapshots_dir.exists() {
        return Ok(Vec::new());
    }
    let mut snapshots = Vec::new();
    let entries = fs::read_dir(snapshots_dir)?;
    for entry in entries {
        check_prune_deadline(deadline, "snapshot metadata scan")?;
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&path)?;
        let meta: SnapshotMetadata = serde_json::from_str(&raw).map_err(|e| {
            VeriGuardError::Vault(format!("corrupt snapshot metadata {}: {e}", path.display()))
        })?;
        snapshots.push((path, meta));
    }
    Ok(snapshots)
}

/// List all snapshots stored for `project_root`, sorted newest-first by the
/// snapshot's own timestamp (not filesystem mtime).
pub fn list_snapshots(config: &Config, project_root: &Path) -> Result<Vec<SnapshotMetadata>> {
    let vault_root = project_vault_dir(config, project_root);
    ensure_vault_layout_safe(&vault_root)?;
    let snapshots_dir = vault_root.join("snapshots");
    let mut snapshots: Vec<SnapshotMetadata> = read_snapshots_with_paths(&snapshots_dir)?
        .into_iter()
        .map(|(_, meta)| meta)
        .collect();
    snapshots.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    Ok(snapshots)
}

/// Disk usage summary for one project's vault.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultDiskUsage {
    pub vault_dir: String,
    pub snapshot_count: usize,
    pub snapshot_bytes: u64,
    pub object_count: usize,
    pub object_bytes: u64,
    pub total_bytes: u64,
}

fn flat_dir_usage(dir: &Path, extension: Option<&str>) -> Result<(usize, u64)> {
    if !dir.exists() {
        return Ok((0, 0));
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(ext) = extension {
            if path.extension().and_then(|e| e.to_str()) != Some(ext) {
                continue;
            }
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        count += 1;
        bytes = bytes.saturating_add(meta.len());
    }
    Ok((count, bytes))
}

fn recursive_dir_size(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut bytes = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            bytes = bytes.saturating_add(recursive_dir_size(&entry.path()));
        } else if meta.is_file() {
            bytes = bytes.saturating_add(meta.len());
        }
    }
    bytes
}

/// Compute snapshot/CAS/total disk usage for one project's vault.
pub fn vault_disk_usage(config: &Config, project_root: &Path) -> Result<VaultDiskUsage> {
    let vault_root = project_vault_dir(config, project_root);
    ensure_vault_layout_safe(&vault_root)?;
    let (snapshot_count, snapshot_bytes) =
        flat_dir_usage(&vault_root.join("snapshots"), Some("json"))?;
    let (object_count, object_bytes) = flat_dir_usage(&vault_root.join("objects"), None)?;
    Ok(VaultDiskUsage {
        vault_dir: vault_root.display().to_string(),
        snapshot_count,
        snapshot_bytes,
        object_count,
        object_bytes,
        total_bytes: recursive_dir_size(&vault_root),
    })
}

/// Snapshot retention + CAS garbage-collection options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneOptions {
    /// Delete snapshots older than this many days (0 = disabled).
    pub keep_days: u64,
    /// Keep at most this many newest non-protected snapshots (0 = disabled).
    pub keep_snapshots: u64,
    /// Report what would be removed without deleting anything.
    pub dry_run: bool,
    /// Optional wall-clock budget for planning. Exceeding it aborts before any
    /// deletion (used by automatic prune on `session-init`).
    pub max_duration: Option<Duration>,
}

impl PruneOptions {
    pub fn from_config(config: &Config) -> Self {
        Self {
            keep_days: config.general.vault_retention_days,
            keep_snapshots: config.general.vault_max_snapshots,
            dry_run: false,
            max_duration: None,
        }
    }

    pub fn is_disabled(&self) -> bool {
        self.keep_days == 0 && self.keep_snapshots == 0
    }

    pub fn with_overrides(
        mut self,
        keep_days: Option<u64>,
        keep_snapshots: Option<u64>,
        dry_run: bool,
    ) -> Self {
        if let Some(days) = keep_days {
            self.keep_days = days;
        }
        if let Some(count) = keep_snapshots {
            self.keep_snapshots = count;
        }
        self.dry_run = dry_run;
        self
    }

    pub fn with_max_duration(mut self, max_duration: Option<Duration>) -> Self {
        self.max_duration = max_duration;
        self
    }
}

/// Outcome of [`prune_vault`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PruneReport {
    pub dry_run: bool,
    pub protected_snapshots: usize,
    pub kept_snapshots: usize,
    pub removed_snapshots: usize,
    pub kept_objects: usize,
    pub removed_objects: usize,
    pub reclaimed_bytes: u64,
}

fn is_sha256_hex(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_sha256(hash: &str, label: &str) -> Result<()> {
    if is_sha256_hex(hash) {
        Ok(())
    } else {
        Err(VeriGuardError::Vault(format!(
            "corrupt {label}: expected a 64-hex SHA-256, got '{hash}'"
        )))
    }
}

fn check_prune_deadline(deadline: Option<Instant>, phase: &str) -> Result<()> {
    if let Some(deadline) = deadline {
        if Instant::now() >= deadline {
            return Err(VeriGuardError::Vault(format!(
                "vault prune planning exceeded its time budget during {phase}; no files were deleted"
            )));
        }
    }
    Ok(())
}

/// Sanitized session ids that currently have a fresh `.live` liveness marker.
/// Pending-audit `.activity` markers are deliberately ignored here.
fn active_session_ids_bounded(
    vault_root: &Path,
    deadline: Option<Instant>,
) -> Result<HashSet<String>> {
    let audit_dir = vault_root.join("audit");
    let entries = match fs::read_dir(&audit_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(HashSet::new()),
        Err(err) => {
            return Err(VeriGuardError::Vault(format!(
                "failed to read audit directory {} for active sessions: {err}",
                audit_dir.display()
            )));
        }
    };
    let now = SystemTime::now();
    let mut ids = HashSet::new();
    for entry in entries {
        check_prune_deadline(deadline, "active session scan")?;
        let entry = entry.map_err(|err| {
            VeriGuardError::Vault(format!(
                "failed to read audit directory {}: {err}",
                audit_dir.display()
            ))
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("live") {
            continue;
        }
        let meta = match fs::metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(VeriGuardError::Vault(format!(
                    "failed to inspect session liveness marker {}: {err}",
                    path.display()
                )));
            }
        };
        if !live_marker_is_fresh(&path, &meta, now) {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            ids.insert(stem.to_string());
        }
    }
    Ok(ids)
}

#[derive(Debug)]
struct PrunePlan {
    keep_ids: HashSet<String>,
    protected_snapshots: usize,
    remove_snapshots: Vec<(PathBuf, String, u64)>,
    objects_to_delete: Vec<(PathBuf, u64)>,
    kept_objects: usize,
    reclaimed_bytes: u64,
}

#[cfg(test)]
fn build_prune_plan(
    config: &Config,
    project_root: &Path,
    vault_root: &Path,
    options: PruneOptions,
) -> Result<PrunePlan> {
    let deadline = options
        .max_duration
        .map(|duration| Instant::now() + duration);
    build_prune_plan_at(config, project_root, vault_root, options, deadline)
}

fn build_prune_plan_at(
    config: &Config,
    project_root: &Path,
    vault_root: &Path,
    options: PruneOptions,
    deadline: Option<Instant>,
) -> Result<PrunePlan> {
    check_prune_deadline(deadline, "prune start")?;
    // Validate the effective (possibly CLI-overridden) retention parameters.
    if options.keep_days > 36_500 {
        return Err(VeriGuardError::Vault(format!(
            "keep_days {} exceeds the supported maximum (36500)",
            options.keep_days
        )));
    }
    if options.keep_snapshots > 1_000_000 {
        return Err(VeriGuardError::Vault(format!(
            "keep_snapshots {} exceeds the supported maximum (1000000)",
            options.keep_snapshots
        )));
    }
    let snapshots_dir = vault_root.join("snapshots");
    let objects_dir = vault_root.join("objects");

    let mut snapshots = read_snapshots_with_paths_bounded(&snapshots_dir, deadline)?;
    check_prune_deadline(deadline, "snapshot metadata sort")?;
    snapshots.sort_by(|(_, a), (_, b)| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));

    // Validate every reference before planning any deletion.
    for (_, meta) in &snapshots {
        check_prune_deadline(deadline, "snapshot validation")?;
        for file in &meta.files {
            if file.existed && file.sha256.is_none() {
                return Err(VeriGuardError::Vault(format!(
                    "corrupt snapshot '{}': {} has no SHA-256",
                    meta.id, file.rel_path
                )));
            }
            if let Some(hash) = &file.sha256 {
                validate_sha256(hash, &format!("snapshot '{}' entry", meta.id))?;
            }
        }
    }

    let baseline = crate::baseline::load(config, project_root)?;
    for entry in baseline.entries.values() {
        check_prune_deadline(deadline, "baseline validation")?;
        validate_sha256(&entry.sha256, "baseline entry")?;
    }
    check_prune_deadline(deadline, "grant scan")?;
    let grants = crate::grants::list_strict_bounded(config, project_root, deadline)?;
    for record in &grants {
        check_prune_deadline(deadline, "grant validation")?;
        if let Some(hash) = &record.old_sha256 {
            validate_sha256(hash, "grant old_sha256")?;
        }
        if let Some(hash) = &record.new_sha256 {
            validate_sha256(hash, "grant new_sha256")?;
        }
    }

    check_prune_deadline(deadline, "active session scan")?;
    let active_sessions = active_session_ids_bounded(vault_root, deadline)?;
    let newest_session_init = snapshots
        .iter()
        .find(|(_, meta)| meta.tool_name == "session_init")
        .map(|(_, meta)| meta.id.clone());

    let cutoff = if options.keep_days > 0 {
        // The value is bounded above, so this cannot overflow; checked_sub_signed
        // still avoids panicking on an unexpected clock/date edge.
        let cutoff = Utc::now()
            .checked_sub_signed(chrono::Duration::days(options.keep_days as i64))
            .ok_or_else(|| VeriGuardError::Vault("retention cutoff is out of range".to_string()))?;
        Some(cutoff)
    } else {
        None
    };
    let max_snapshots = usize::try_from(options.keep_snapshots).unwrap_or(usize::MAX);

    let mut keep_ids: HashSet<String> = HashSet::new();
    let mut remove_snapshots: Vec<(PathBuf, String, u64)> = Vec::new();
    let mut protected_snapshots = 0usize;
    let mut kept_candidates = 0usize;
    let mut reclaimed_bytes = 0u64;

    for (path, meta) in &snapshots {
        check_prune_deadline(deadline, "retention plan")?;
        let sanitized_session =
            crate::ml_linter::sanitize_session_id(Some(meta.session_id.as_str()));
        let protected = newest_session_init.as_deref() == Some(meta.id.as_str())
            || active_sessions.contains(&sanitized_session);
        if protected {
            protected_snapshots += 1;
            keep_ids.insert(meta.id.clone());
            continue;
        }

        let too_old = cutoff
            .map(|cutoff| meta.timestamp < cutoff)
            .unwrap_or(false);
        let over_count = max_snapshots > 0 && kept_candidates >= max_snapshots;
        if too_old || over_count {
            let meta_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            reclaimed_bytes = reclaimed_bytes.saturating_add(meta_len);
            remove_snapshots.push((path.clone(), sanitized_session, meta_len));
        } else {
            kept_candidates += 1;
            keep_ids.insert(meta.id.clone());
        }
    }

    let mut referenced: HashSet<String> = HashSet::new();
    for (_, meta) in snapshots
        .iter()
        .filter(|(_, meta)| keep_ids.contains(&meta.id))
    {
        for file in &meta.files {
            if let Some(hash) = &file.sha256 {
                referenced.insert(hash.clone());
            }
        }
    }
    for entry in baseline.entries.values() {
        referenced.insert(entry.sha256.clone());
    }
    for record in &grants {
        if let Some(hash) = &record.old_sha256 {
            referenced.insert(hash.clone());
        }
        if let Some(hash) = &record.new_sha256 {
            referenced.insert(hash.clone());
        }
    }

    let mut objects_to_delete = Vec::new();
    let mut kept_objects = 0usize;
    if objects_dir.exists() {
        let now = SystemTime::now();
        for entry in fs::read_dir(&objects_dir)? {
            check_prune_deadline(deadline, "CAS object scan")?;
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_sha256_hex(name) {
                continue;
            }
            let meta = entry.metadata()?;
            if !meta.is_file() {
                continue;
            }
            if referenced.contains(name) {
                kept_objects += 1;
                continue;
            }
            let old_enough = meta
                .modified()
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .map(|age| age >= CAS_GC_GRACE)
                .unwrap_or(false);
            if !old_enough {
                kept_objects += 1;
                continue;
            }
            reclaimed_bytes = reclaimed_bytes.saturating_add(meta.len());
            objects_to_delete.push((path, meta.len()));
        }
    }

    Ok(PrunePlan {
        keep_ids,
        protected_snapshots,
        remove_snapshots,
        objects_to_delete,
        kept_objects,
        reclaimed_bytes,
    })
}

/// Re-read liveness state under the held vault lock immediately before any
/// deletion. A session that became live while planning must keep its snapshots;
/// rebuild the plan with the latest state until it is stable, or fail
/// conservatively without deleting anything if state keeps changing.
fn revalidate_prune_plan(
    config: &Config,
    project_root: &Path,
    vault_root: &Path,
    options: PruneOptions,
    deadline: Option<Instant>,
    mut plan: PrunePlan,
) -> Result<PrunePlan> {
    for _ in 0..8 {
        check_prune_deadline(deadline, "prune revalidation")?;
        let active = active_session_ids_bounded(vault_root, deadline)?;
        if !plan
            .remove_snapshots
            .iter()
            .any(|(_, sid, _)| active.contains(sid))
        {
            return Ok(plan);
        }
        plan = build_prune_plan_at(config, project_root, vault_root, options, deadline)?;
    }
    Err(VeriGuardError::Vault(
        "session liveness state changed repeatedly during prune; no snapshots were deleted"
            .to_string(),
    ))
}

fn prune_deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

/// Freshness check for one already-sanitized session id. Used in the deletion
/// loop so each snapshot costs O(1) instead of rescanning all historical
/// sessions in the audit directory.
fn sanitized_session_is_live(vault_root: &Path, sanitized_session: &str) -> Result<bool> {
    let path = vault_root
        .join("audit")
        .join(format!("{sanitized_session}.live"));
    reject_symlink(&path, "session liveness marker")?;
    let meta = match fs::metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(VeriGuardError::Vault(format!(
                "failed to inspect session liveness marker {}: {err}",
                path.display()
            )));
        }
    };
    Ok(live_marker_is_fresh(&path, &meta, SystemTime::now()))
}

struct PruneDeletionOutcome {
    removed_snapshots: usize,
    removed_meta_bytes: u64,
    active_skipped: usize,
    budget_skipped: usize,
    removed_objects: usize,
    removed_object_bytes: u64,
    deferred_objects: usize,
}

fn delete_prune_plan_locked(
    vault_root: &Path,
    plan: &PrunePlan,
    deadline: Option<Instant>,
) -> Result<PruneDeletionOutcome> {
    let mut outcome = PruneDeletionOutcome {
        removed_snapshots: 0,
        removed_meta_bytes: 0,
        active_skipped: 0,
        budget_skipped: 0,
        removed_objects: 0,
        removed_object_bytes: 0,
        deferred_objects: 0,
    };
    let mut stopped_early = false;
    for (index, (path, sid, meta_len)) in plan.remove_snapshots.iter().enumerate() {
        if prune_deadline_expired(deadline) {
            outcome.budget_skipped = plan.remove_snapshots.len() - index;
            stopped_early = true;
            break;
        }
        if sanitized_session_is_live(vault_root, sid)? {
            outcome.active_skipped = plan.remove_snapshots.len() - index;
            stopped_early = true;
            break;
        }
        fs::remove_file(path)?;
        outcome.removed_snapshots += 1;
        outcome.removed_meta_bytes = outcome.removed_meta_bytes.saturating_add(*meta_len);
    }
    if stopped_early {
        // Defer CAS GC to the next prune so budgeted runs stay bounded and keep
        // anything still referenced by deferred snapshots.
        outcome.deferred_objects = plan.objects_to_delete.len();
        return Ok(outcome);
    }
    for (index, (path, bytes)) in plan.objects_to_delete.iter().enumerate() {
        if prune_deadline_expired(deadline) {
            outcome.deferred_objects = plan.objects_to_delete.len() - index;
            break;
        }
        fs::remove_file(path)?;
        outcome.removed_objects += 1;
        outcome.removed_object_bytes = outcome.removed_object_bytes.saturating_add(*bytes);
    }
    Ok(outcome)
}

/// Apply snapshot retention, then garbage-collect CAS objects that are no longer
/// referenced by any remaining snapshot, approved baseline entry, or grant.
///
/// The whole operation holds the per-project vault lock. All references are read
/// and SHA-256 validated before any deletion; `--dry-run` uses the same plan and
/// simply skips the deletes.
pub fn prune_vault(
    config: &Config,
    project_root: &Path,
    options: PruneOptions,
) -> Result<PruneReport> {
    let started = Instant::now();
    let deadline = options.max_duration.map(|duration| started + duration);
    let _lock = if options.dry_run {
        lock_project_vault_if_present(config, project_root)?
    } else {
        let lock_wait = deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(PRUNE_DEFAULT_LOCK_WAIT);
        let Some(lock) = try_lock_project_vault_until(config, project_root, lock_wait)? else {
            return Err(VeriGuardError::Vault(
                "timed out waiting for the project vault lock to prune; no files were deleted"
                    .to_string(),
            ));
        };
        Some(lock)
    };
    let vault_root = project_vault_dir(config, project_root);
    let mut plan = build_prune_plan_at(config, project_root, &vault_root, options, deadline)?;

    // A dry run is strictly read-only: it reads the current liveness state
    // without applying/removing anything. A real run re-reads state under the
    // same lock before deleting and conservatively skips deletion if a session
    // became active while planning.
    if !options.dry_run {
        plan = revalidate_prune_plan(config, project_root, &vault_root, options, deadline, plan)?;
    }

    let mut report = PruneReport {
        dry_run: options.dry_run,
        protected_snapshots: plan.protected_snapshots,
        kept_snapshots: plan.keep_ids.len(),
        removed_snapshots: plan.remove_snapshots.len(),
        kept_objects: plan.kept_objects,
        removed_objects: plan.objects_to_delete.len(),
        reclaimed_bytes: plan.reclaimed_bytes,
    };

    if !options.dry_run {
        let outcome = delete_prune_plan_locked(&vault_root, &plan, deadline)?;
        report.removed_snapshots = outcome.removed_snapshots;
        report.protected_snapshots += outcome.active_skipped;
        report.kept_snapshots += outcome.active_skipped + outcome.budget_skipped;
        report.removed_objects = outcome.removed_objects;
        report.kept_objects += outcome.deferred_objects;
        report.reclaimed_bytes = outcome
            .removed_meta_bytes
            .saturating_add(outcome.removed_object_bytes);
    }
    Ok(report)
}

/// Print vault snapshot log entries plus a disk-usage summary.
pub fn run_log(
    config: &Config,
    project_root: &Path,
    limit: Option<usize>,
    json_output: bool,
) -> Result<()> {
    let max_entries = limit.unwrap_or(20);
    // Select by the snapshot's own timestamp (not filesystem mtime) so
    // `vault log --limit` always reflects the newest logical snapshots.
    let mut snapshots = list_snapshots(config, project_root)?;
    snapshots.truncate(max_entries);
    let usage = vault_disk_usage(config, project_root)?;

    if json_output {
        let payload = serde_json::json!({
            "project_vault_dir": usage.vault_dir,
            "usage": usage,
            "retention": {
                "keep_days": config.general.vault_retention_days,
                "keep_snapshots": config.general.vault_max_snapshots,
            },
            "snapshots": snapshots,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!("Vault: {}", usage.vault_dir);
    println!(
        "Disk usage: {} snapshot(s) ({} bytes), {} CAS object(s) ({} bytes), total {} bytes.",
        usage.snapshot_count,
        usage.snapshot_bytes,
        usage.object_count,
        usage.object_bytes,
        usage.total_bytes
    );
    println!(
        "Retention: {} day(s) / {} snapshot(s) (0 = disabled; apply with `veriguard vault prune`).",
        config.general.vault_retention_days, config.general.vault_max_snapshots
    );

    if snapshots.is_empty() {
        println!("No snapshots found in vault ({}).", usage.vault_dir);
        return Ok(());
    }

    for snap in snapshots {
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

/// Apply snapshot retention and CAS garbage collection, printing a summary.
pub fn run_prune(
    config: &Config,
    project_root: &Path,
    options: PruneOptions,
    json_output: bool,
) -> Result<()> {
    let report = prune_vault(config, project_root, options)?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if report.dry_run {
        println!(
            "Vault prune (dry-run): would remove {} snapshot(s) and {} CAS object(s), reclaiming {} bytes; {} snapshot(s) ({} protected) and {} object(s) kept.",
            report.removed_snapshots,
            report.removed_objects,
            report.reclaimed_bytes,
            report.kept_snapshots,
            report.protected_snapshots,
            report.kept_objects,
        );
    } else {
        println!(
            "Vault prune: removed {} snapshot(s) and {} CAS object(s), reclaimed {} bytes; {} snapshot(s) ({} protected) and {} object(s) kept.",
            report.removed_snapshots,
            report.removed_objects,
            report.reclaimed_bytes,
            report.kept_snapshots,
            report.protected_snapshots,
            report.kept_objects,
        );
    }
    Ok(())
}

/// Restore all files from `snapshot_id` directly from CAS back into `project_root`,
/// bypassing git completely. Files recorded with `existed == false` are removed.
pub fn run_restore(config: &Config, project_root: &Path, snapshot_id: &str) -> Result<()> {
    // Hold the project vault lock for the whole restore: a concurrent prune must
    // not collect objects while we are reading them.
    let _lock = lock_project_vault(config, project_root)?;
    let vault_root = project_vault_dir(config, project_root);
    ensure_vault_layout_safe(&vault_root)?;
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
            validate_sha256(hash, "snapshot restore hash")?;
            let blob_path = objects_dir.join(hash);
            if !blob_path.exists() {
                return Err(VeriGuardError::Vault(format!(
                    "missing CAS object '{}' for '{}'",
                    hash, file.rel_path
                )));
            }
            let bytes = fs::read(&blob_path)?;
            // Publish each restored file atomically so an interrupted restore
            // cannot leave a half-written project file.
            write_file_atomic(&dest, &bytes)?;
            restored_count += 1;
        } else if dest.exists() && dest.is_file() {
            fs::remove_file(&dest)?;
            deleted_count += 1;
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
        // Content-addressed: publish atomically so a concurrent reader can
        // never see a partial object. The project vault lock serializes our
        // own writers; if another process won the race, same hash means same
        // bytes, so treat it as success.
        let tmp = objects_dir.join(format!(".{hash}.tmp"));
        fs::write(&tmp, bytes)?;
        if let Err(err) = fs::rename(&tmp, &obj_path) {
            let _ = fs::remove_file(&tmp);
            if !obj_path.exists() {
                return Err(VeriGuardError::Vault(format!(
                    "failed to publish CAS object {hash}: {err}"
                )));
            }
        }
    }
    Ok(hash)
}

/// CAS store for callers that already hold the project vault lock.
pub(crate) fn store_cas_object_locked(
    config: &Config,
    project_root: &Path,
    bytes: &[u8],
) -> Result<String> {
    let objects_dir = project_vault_dir(config, project_root).join("objects");
    fs::create_dir_all(&objects_dir)?;
    ensure_vault_layout_safe(&project_vault_dir(config, project_root))?;
    store_cas_object(&objects_dir, bytes)
}

/// Public wrapper around the CAS object store: stores `bytes` under
/// `<vault>/<project>/objects/<sha256>` and returns the hash.
pub fn store_cas_object_pub(config: &Config, project_root: &Path, bytes: &[u8]) -> Result<String> {
    let _lock = lock_project_vault(config, project_root)?;
    store_cas_object_locked(config, project_root, bytes)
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
    write_file_atomic(&snapshots_dir.join(format!("{id}.json")), json.as_bytes())?;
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

    #[cfg(unix)]
    fn create_dir_link(link: &Path, target: &Path) {
        std::os::unix::fs::symlink(target, link).expect("create directory symlink");
    }

    #[cfg(windows)]
    fn create_dir_link(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt as _;
        let link_arg = link.display().to_string().replace('\'', "''");
        let target_arg = target.display().to_string().replace('\'', "''");
        let script = format!(
            "New-Item -ItemType Junction -Path '{link_arg}' -Target '{target_arg}' | Out-Null"
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .creation_flags(0x0800_0000)
            .output()
            .expect("spawn powershell");
        assert!(
            out.status.success(),
            "junction creation failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn remove_dir_link(link: &Path) {
        #[cfg(unix)]
        let _ = std::fs::remove_file(link);
        #[cfg(windows)]
        let _ = std::fs::remove_dir(link);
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

        // Verify run_log succeeds without error (human + JSON output).
        run_log(&cfg, &project, Some(5), false).unwrap();
        run_log(&cfg, &project, Some(5), true).unwrap();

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

    fn age_file(path: &Path, age: std::time::Duration) {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open object for aging");
        file.set_modified(SystemTime::now() - age)
            .expect("set object mtime");
    }

    #[test]
    fn vault_prune_applies_retention_and_keeps_referenced_objects() {
        let project = make_temp_dir("prune_proj");
        let vault_base = make_temp_dir("prune_vault");

        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        // Keep the test deterministic: count-based retention only.
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 2;

        fs::create_dir_all(project.join("src")).unwrap();
        let snapshot = |content: &str| {
            fs::write(project.join("src/train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some("prune-session".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "src/train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
            sha256_hex(content.as_bytes())
        };
        let h1 = snapshot("v1\n");
        let h2 = snapshot("v2\n");
        let h3 = snapshot("v3\n");
        assert_eq!(list_snapshots(&cfg, &project).unwrap().len(), 3);
        clear_session_live(&cfg, &project, Some("prune-session"));

        let objects_dir = project_vault_dir(&cfg, &project).join("objects");
        assert!(objects_dir.join(&h1).exists());
        assert!(objects_dir.join(&h2).exists());
        assert!(objects_dir.join(&h3).exists());

        // Baseline-referenced content must survive GC even without a snapshot.
        let baseline_bytes = b"approved baseline content";
        let baseline_hash = sha256_hex(baseline_bytes);
        fs::write(objects_dir.join(&baseline_hash), baseline_bytes).unwrap();
        let mut baseline = crate::baseline::Baseline::default();
        baseline.entries.insert(
            "rel:tests/golden.json".to_string(),
            crate::baseline::BaselineEntry {
                sha256: baseline_hash.clone(),
                path: "tests/golden.json".to_string(),
                updated_at: Utc::now().to_rfc3339(),
                approved_by: None,
                approval_reason: None,
            },
        );
        crate::baseline::save(&cfg, &project, &baseline).unwrap();

        // Unreferenced objects: an aged one is collected, a fresh one is kept by
        // the anti-race grace period.
        let aged_bytes = b"unreferenced aged object";
        let aged_hash = sha256_hex(aged_bytes);
        fs::write(objects_dir.join(&aged_hash), aged_bytes).unwrap();
        age_file(
            &objects_dir.join(&aged_hash),
            std::time::Duration::from_secs(7200),
        );

        let fresh_bytes = b"unreferenced fresh object";
        let fresh_hash = sha256_hex(fresh_bytes);
        fs::write(objects_dir.join(&fresh_hash), fresh_bytes).unwrap();

        // Grant-referenced content must survive GC (old content hash binding).
        let grant_bytes = b"grant-bound blocked content";
        let grant_hash = sha256_hex(grant_bytes);
        fs::write(objects_dir.join(&grant_hash), grant_bytes).unwrap();
        crate::grants::record_pending(
            &cfg,
            &project,
            &crate::grants::PendingRequest {
                rel_path: "tests/grant.txt",
                resolved_path: "tests/grant.txt",
                rule: "tests/**",
                tier: "locked",
                tool: "Edit",
                old_sha256: Some(&grant_hash),
                session_id: Some("prune-session"),
            },
        )
        .expect("record pending grant");
        age_file(
            &objects_dir.join(&grant_hash),
            std::time::Duration::from_secs(7200),
        );
        age_file(
            &objects_dir.join(&baseline_hash),
            std::time::Duration::from_secs(7200),
        );

        // h1 is only referenced by the oldest snapshot, which retention drops.
        age_file(&objects_dir.join(&h1), std::time::Duration::from_secs(7200));

        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 2,
                dry_run: false,
                max_duration: None,
            },
        )
        .unwrap();

        assert_eq!(report.removed_snapshots, 1, "report={report:?}");
        assert_eq!(report.kept_snapshots, 2, "report={report:?}");
        assert!(report.removed_objects >= 2, "report={report:?}");
        assert_eq!(list_snapshots(&cfg, &project).unwrap().len(), 2);
        assert!(
            !objects_dir.join(&h1).exists(),
            "old snapshot object not collected"
        );
        assert!(objects_dir.join(&h2).exists());
        assert!(objects_dir.join(&h3).exists());
        assert!(
            objects_dir.join(&baseline_hash).exists(),
            "baseline-referenced object must never be collected"
        );
        assert!(
            objects_dir.join(&grant_hash).exists(),
            "grant-referenced object must never be collected"
        );
        assert!(!objects_dir.join(&aged_hash).exists());
        assert!(
            objects_dir.join(&fresh_hash).exists(),
            "fresh unreferenced objects must survive the GC grace period"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn vault_prune_dry_run_reports_without_deleting() {
        let project = make_temp_dir("prune_dry_proj");
        let vault_base = make_temp_dir("prune_dry_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();

        fs::write(project.join("train.py"), "v1\n").unwrap();
        for _ in 0..3 {
            let payload = HookPayload {
                session_id: Some("dry".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        clear_session_live(&cfg, &project, Some("dry"));

        // Aged orphan object: dry-run must report it but leave it untouched.
        let objects_dir = project_vault_dir(&cfg, &project).join("objects");
        let orphan_bytes = b"dry-run orphan object";
        let orphan_hash = sha256_hex(orphan_bytes);
        fs::write(objects_dir.join(&orphan_hash), orphan_bytes).unwrap();
        age_file(
            &objects_dir.join(&orphan_hash),
            std::time::Duration::from_secs(7200),
        );

        let before = list_snapshots(&cfg, &project).unwrap().len();
        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: true,
                max_duration: None,
            },
        )
        .unwrap();
        assert!(report.dry_run);
        assert_eq!(report.removed_snapshots, before - 1);
        assert_eq!(report.removed_objects, 1);
        assert_eq!(list_snapshots(&cfg, &project).unwrap().len(), before);
        assert!(
            objects_dir.join(&orphan_hash).exists(),
            "dry-run must not delete the orphan"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn session_init_auto_prunes_to_configured_snapshot_limit() {
        let project = make_temp_dir("auto_prune_proj");
        let vault_base = make_temp_dir("auto_prune_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;

        fs::write(project.join("train.py"), "lr = 3e-4\n").unwrap();
        for idx in 0..3 {
            let payload = HookPayload {
                session_id: Some(format!("auto-{idx}")),
                hook_event_name: Some("SessionStart".to_string()),
                ..Default::default()
            };
            init_session(&cfg, &project, &payload).unwrap();
            if idx < 2 {
                clear_session_live(&cfg, &project, Some(&format!("auto-{idx}")));
            }
        }

        let snaps = list_snapshots(&cfg, &project).unwrap();
        // The newest session-init baseline is protected and does not consume
        // the retention quota; the configured keep_snapshots applies to the
        // remaining candidates.
        assert_eq!(
            snaps.len(),
            2,
            "protected baseline + vault_max_snapshots candidates"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn prune_protects_newest_session_init_and_active_session_snapshots() {
        let project = make_temp_dir("prune_protected_proj");
        let vault_base = make_temp_dir("prune_protected_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;

        fs::write(project.join("train.py"), "v1\n").unwrap();
        let init_payload = HookPayload {
            session_id: Some("current".to_string()),
            hook_event_name: Some("SessionStart".to_string()),
            ..Default::default()
        };
        init_session(&cfg, &project, &init_payload).unwrap();
        let session_init_id = list_snapshots(&cfg, &project).unwrap()[0].id.clone();

        // Mark "active" with a fresh session liveness heartbeat.
        record_session_live(&cfg, &project, Some("active")).unwrap();
        assert!(is_session_live(&cfg, &project, Some("active")));

        let mut snap_ids = Vec::new();
        for (session, content) in [("active", "v2\n"), ("idle", "v3\n"), ("idle", "v4\n")] {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some(session.to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
            if session == "idle" {
                clear_session_live(&cfg, &project, Some(session));
            }
            let latest = list_snapshots(&cfg, &project).unwrap();
            snap_ids.push(latest[0].id.clone());
        }
        let active_id = &snap_ids[0];
        let idle_old_id = &snap_ids[1];
        let idle_new_id = &snap_ids[2];

        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: false,
                max_duration: None,
            },
        )
        .unwrap();
        assert_eq!(report.protected_snapshots, 2, "report={report:?}");
        let remaining: HashSet<String> = list_snapshots(&cfg, &project)
            .unwrap()
            .into_iter()
            .map(|snap| snap.id)
            .collect();
        assert!(
            remaining.contains(&session_init_id),
            "baseline snapshot lost"
        );
        assert!(
            remaining.contains(active_id),
            "active-session snapshot lost"
        );
        assert!(remaining.contains(idle_new_id), "newest candidate lost");
        assert!(
            !remaining.contains(idle_old_id),
            "oldest candidate should be pruned"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn prune_ignores_pending_audit_marker_without_live_session() {
        let project = make_temp_dir("prune_pending_only_proj");
        let vault_base = make_temp_dir("prune_pending_only_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;

        fs::write(project.join("train.py"), "v1\n").unwrap();
        let snap = |content: &str| {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some("pending-only".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
            list_snapshots(&cfg, &project).unwrap()[0].id.clone()
        };
        let old_id = snap("v1\n");
        let new_id = snap("v2\n");

        // Pending audit state only: record activity (which also touches
        // liveness), then clear liveness to simulate Stop closing the session.
        crate::auditor::record_session_activity(&cfg, &project, Some("pending-only"), "Edit")
            .unwrap();
        clear_session_live(&cfg, &project, Some("pending-only"));
        assert!(crate::auditor::has_session_activity(
            &cfg,
            &project,
            Some("pending-only")
        ));
        assert!(!is_session_live(&cfg, &project, Some("pending-only")));

        let old_path = project_vault_dir(&cfg, &project)
            .join("snapshots")
            .join(format!("{old_id}.json"));
        let mut old_meta: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&old_path).unwrap()).unwrap();
        old_meta["timestamp"] = serde_json::Value::String("2000-01-01T00:00:00Z".to_string());
        fs::write(&old_path, serde_json::to_string_pretty(&old_meta).unwrap()).unwrap();

        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: false,
                max_duration: None,
            },
        )
        .unwrap();
        assert_eq!(report.protected_snapshots, 0, "report={report:?}");
        assert_eq!(report.removed_snapshots, 1, "report={report:?}");
        let remaining: HashSet<String> = list_snapshots(&cfg, &project)
            .unwrap()
            .into_iter()
            .map(|snap| snap.id)
            .collect();
        assert!(remaining.contains(&new_id));
        assert!(!remaining.contains(&old_id));
        assert!(
            crate::auditor::has_session_activity(&cfg, &project, Some("pending-only")),
            "pending audit marker must remain independent from liveness retention"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn prune_ignores_live_marker_with_expired_timestamp() {
        let project = make_temp_dir("prune_expired_ts_proj");
        let vault_base = make_temp_dir("prune_expired_ts_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;

        fs::write(project.join("train.py"), "v1\n").unwrap();
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some("crashed-ts".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        record_session_live(&cfg, &project, Some("crashed-ts")).unwrap();
        let live_path = session_live_marker_path(&cfg, &project, Some("crashed-ts"));
        fs::write(&live_path, "2000-01-01T00:00:00Z\n").unwrap();
        assert!(
            !is_session_live(&cfg, &project, Some("crashed-ts")),
            "expired embedded timestamp must invalidate liveness despite fresh mtime"
        );

        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: false,
                max_duration: None,
            },
        )
        .unwrap();
        assert_eq!(report.protected_snapshots, 0, "report={report:?}");
        assert_eq!(report.removed_snapshots, 1, "report={report:?}");

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn prune_ignores_live_marker_with_expired_mtime() {
        let project = make_temp_dir("prune_expired_mtime_proj");
        let vault_base = make_temp_dir("prune_expired_mtime_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;

        fs::write(project.join("train.py"), "v1\n").unwrap();
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some("crashed-mtime".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        record_session_live(&cfg, &project, Some("crashed-mtime")).unwrap();
        let live_path = session_live_marker_path(&cfg, &project, Some("crashed-mtime"));
        age_file(&live_path, SESSION_LIVENESS_TTL + Duration::from_secs(60));
        assert!(
            !is_session_live(&cfg, &project, Some("crashed-mtime")),
            "stale marker mtime must expire after the liveness lease"
        );

        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: false,
                max_duration: None,
            },
        )
        .unwrap();
        assert_eq!(report.protected_snapshots, 0, "report={report:?}");
        assert_eq!(report.removed_snapshots, 1, "report={report:?}");

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn prune_releases_ended_session_and_keeps_parallel_live_session() {
        let project = make_temp_dir("prune_parallel_proj");
        let vault_base = make_temp_dir("prune_parallel_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;

        fs::write(project.join("train.py"), "v1\n").unwrap();
        let snap = |session: &str, content: &str| {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some(session.to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
            list_snapshots(&cfg, &project).unwrap()[0].id.clone()
        };
        let ended_old = snap("ended-a", "v1\n");
        let ended_new = snap("ended-a", "v2\n");
        let live_b = snap("live-b", "v3\n");

        // ended-a has an expired/cleared liveness lease but pending audit state;
        // live-b still has a fresh liveness heartbeat.
        crate::auditor::record_session_activity(&cfg, &project, Some("ended-a"), "Edit").unwrap();
        clear_session_live(&cfg, &project, Some("ended-a"));
        record_session_live(&cfg, &project, Some("live-b")).unwrap();
        assert!(is_session_live(&cfg, &project, Some("live-b")));

        let old_path = project_vault_dir(&cfg, &project)
            .join("snapshots")
            .join(format!("{ended_old}.json"));
        let mut old_meta: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&old_path).unwrap()).unwrap();
        old_meta["timestamp"] = serde_json::Value::String("2000-01-01T00:00:00Z".to_string());
        fs::write(&old_path, serde_json::to_string_pretty(&old_meta).unwrap()).unwrap();

        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: false,
                max_duration: None,
            },
        )
        .unwrap();
        assert_eq!(report.protected_snapshots, 1, "report={report:?}");
        assert_eq!(report.removed_snapshots, 1, "report={report:?}");
        let remaining: HashSet<String> = list_snapshots(&cfg, &project)
            .unwrap()
            .into_iter()
            .map(|snap| snap.id)
            .collect();
        assert!(
            remaining.contains(&live_b),
            "parallel live session snapshot must stay protected"
        );
        assert!(
            remaining.contains(&ended_new),
            "newest ended-session candidate should remain"
        );
        assert!(
            !remaining.contains(&ended_old),
            "oldest ended-session snapshot should be pruned"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn snapshot_before_edit_marks_session_live_before_publishing() {
        let project = make_temp_dir("snapshot_live_proj");
        let vault_base = make_temp_dir("snapshot_live_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        fs::write(project.join("train.py"), "v1\n").unwrap();
        let payload = HookPayload {
            session_id: Some("race-session".to_string()),
            tool_name: Some("Edit".to_string()),
            tool_input: serde_json::json!({"file_path": "train.py"}),
            ..Default::default()
        };
        assert!(!is_session_live(&cfg, &project, Some("race-session")));
        snapshot_before_edit(&cfg, &project, &payload).unwrap();
        assert!(
            is_session_live(&cfg, &project, Some("race-session")),
            "snapshot publication must refresh liveness under the same vault lock"
        );
        assert_eq!(list_snapshots(&cfg, &project).unwrap().len(), 1);

        // If the liveness marker cannot be written, the snapshot must not be
        // published while holding the lock.
        let project2 = make_temp_dir("snapshot_live_fail_proj");
        let vault_base2 = make_temp_dir("snapshot_live_fail_vault");
        let mut cfg2 = Config::default();
        cfg2.general.vault_dir = vault_base2.to_string_lossy().to_string();
        fs::write(project2.join("train.py"), "v1\n").unwrap();
        let vault_root = project_vault_dir(&cfg2, &project2);
        fs::create_dir_all(&vault_root).unwrap();
        fs::write(vault_root.join("audit"), b"not a directory").unwrap();
        assert!(
            snapshot_before_edit(&cfg2, &project2, &payload).is_err(),
            "marker failure must abort snapshot publication"
        );
        assert_eq!(
            list_snapshots(&cfg2, &project2).unwrap().len(),
            0,
            "no snapshot may be published without a liveness marker in the same lock"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
        let _ = fs::remove_dir_all(&project2);
        let _ = fs::remove_dir_all(&vault_base2);
    }

    #[test]
    fn session_state_markers_reject_linked_audit_directory() {
        let project = make_temp_dir("linked_audit_proj");
        let vault_base = make_temp_dir("linked_audit_vault");
        let outside = make_temp_dir("linked_audit_outside");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        let vault_root = project_vault_dir(&cfg, &project);
        fs::create_dir_all(&vault_root).unwrap();
        fs::write(project.join("train.py"), "v1\n").unwrap();

        let external_live = outside.join("sess.live");
        let external_activity = outside.join("sess.activity");
        fs::write(&external_live, "EXTERNAL_LIVE\n").unwrap();
        fs::write(&external_activity, "EXTERNAL_ACTIVITY\n").unwrap();
        let audit_link = vault_root.join("audit");
        create_dir_link(&audit_link, &outside);

        assert!(
            record_session_live(&cfg, &project, Some("sess")).is_err(),
            "writing .live through a linked audit directory must be rejected"
        );
        assert_eq!(
            fs::read_to_string(&external_live).unwrap(),
            "EXTERNAL_LIVE\n"
        );
        clear_session_live(&cfg, &project, Some("sess"));
        assert_eq!(
            fs::read_to_string(&external_live).unwrap(),
            "EXTERNAL_LIVE\n",
            "clearing liveness must not delete an external file through a link"
        );
        assert!(!is_session_live(&cfg, &project, Some("sess")));

        assert!(
            crate::auditor::record_session_activity(&cfg, &project, Some("sess"), "Edit").is_err(),
            "writing .activity through a linked audit directory must be rejected"
        );
        assert_eq!(
            fs::read_to_string(&external_activity).unwrap(),
            "EXTERNAL_ACTIVITY\n"
        );
        assert!(!crate::auditor::has_session_activity(
            &cfg,
            &project,
            Some("sess")
        ));
        crate::auditor::clear_session_activity(&cfg, &project, Some("sess"));
        assert_eq!(
            fs::read_to_string(&external_activity).unwrap(),
            "EXTERNAL_ACTIVITY\n",
            "clearing pending activity must not delete an external file through a link"
        );

        let init_payload = HookPayload {
            session_id: Some("sess".to_string()),
            hook_event_name: Some("SessionStart".to_string()),
            ..Default::default()
        };
        assert!(init_session(&cfg, &project, &init_payload).is_err());
        let snap_payload = HookPayload {
            session_id: Some("sess".to_string()),
            tool_name: Some("Edit".to_string()),
            tool_input: serde_json::json!({"file_path": "train.py"}),
            ..Default::default()
        };
        assert!(snapshot_before_edit(&cfg, &project, &snap_payload).is_err());
        assert_eq!(
            fs::read_to_string(&external_live).unwrap(),
            "EXTERNAL_LIVE\n"
        );
        assert_eq!(
            fs::read_to_string(&external_activity).unwrap(),
            "EXTERNAL_ACTIVITY\n"
        );

        remove_dir_link(&audit_link);
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn prune_aborts_before_deletion_when_a_reference_is_corrupt() {
        let project = make_temp_dir("prune_corrupt_proj");
        let vault_base = make_temp_dir("prune_corrupt_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;
        fs::write(project.join("train.py"), "v1\n").unwrap();
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some("corrupt".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        let before = list_snapshots(&cfg, &project).unwrap().len();

        let vault = project_vault_dir(&cfg, &project);
        fs::write(
            vault.join("baseline.json"),
            serde_json::json!({
                "entries": {
                    "rel:train.py": {
                        "sha256": "not-a-sha256",
                        "path": "train.py",
                        "updated_at": "2026-01-01T00:00:00Z"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let err = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: false,
                max_duration: None,
            },
        )
        .expect_err("corrupt baseline reference must abort the prune");
        assert!(format!("{err}").contains("baseline"), "{err}");
        assert_eq!(list_snapshots(&cfg, &project).unwrap().len(), before);

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[cfg(unix)]
    #[test]
    fn prune_rejects_symlinked_snapshot_directory() {
        use std::os::unix::fs::symlink;

        let project = make_temp_dir("prune_symlink_proj");
        let vault_base = make_temp_dir("prune_symlink_vault");
        let outside = make_temp_dir("prune_symlink_outside");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        let vault = project_vault_dir(&cfg, &project);
        fs::create_dir_all(&vault).unwrap();
        symlink(&outside, vault.join("snapshots")).unwrap();

        assert!(
            prune_vault(
                &cfg,
                &project,
                PruneOptions::from_config(&cfg).with_max_duration(None)
            )
            .is_err(),
            "symlinked snapshots directory must be rejected"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn project_vault_lock_is_exclusive() {
        let project = make_temp_dir("lock_proj");
        let vault_base = make_temp_dir("lock_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();

        let _guard = lock_project_vault(&cfg, &project).unwrap();
        let lock_path = project_vault_dir(&cfg, &project).join(".lock");
        let second = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(
            second.try_lock().is_err(),
            "a second exclusive vault lock must be rejected while held"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn record_session_activity_does_not_block_on_held_vault_lock() {
        let project = make_temp_dir("activity_nonblock_proj");
        let vault_base = make_temp_dir("activity_nonblock_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        fs::create_dir_all(project.join("src")).unwrap();
        fs::write(project.join("src/train.py"), "v1\n").unwrap();

        let guard = lock_project_vault(&cfg, &project).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let cfg_thread = cfg.clone();
        let project_thread = project.clone();
        let handle = std::thread::spawn(move || {
            let result = crate::auditor::record_session_activity(
                &cfg_thread,
                &project_thread,
                Some("nonblock-session"),
                "Edit",
            );
            let _ = tx.send(result);
        });
        let result = rx.recv_timeout(Duration::from_millis(500));
        if result.is_err() {
            drop(guard);
            let _ = handle.join();
            panic!("record_session_activity must not block on the vault lock");
        }
        drop(guard);
        let result = result.unwrap();
        assert!(result.is_ok(), "record_session_activity failed: {result:?}");
        handle.join().unwrap();
        assert!(
            !is_session_live(&cfg, &project, Some("nonblock-session")),
            "liveness refresh must be skipped while the vault lock is busy"
        );
        assert!(crate::auditor::has_session_activity(
            &cfg,
            &project,
            Some("nonblock-session")
        ));

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[cfg(unix)]
    #[test]
    fn liveness_write_rejects_symlinked_temp_file() {
        use std::os::unix::fs::symlink;

        let project = make_temp_dir("live_tmp_proj");
        let vault_base = make_temp_dir("live_tmp_vault");
        let outside = make_temp_dir("live_tmp_outside");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        let vault_root = project_vault_dir(&cfg, &project);
        let audit_dir = vault_root.join("audit");
        fs::create_dir_all(&audit_dir).unwrap();
        let target = outside.join("target.txt");
        fs::write(&target, "OUTSIDE_TARGET\n").unwrap();
        let tmp = audit_dir.join(".sess.live.tmp");
        symlink(&target, &tmp).unwrap();

        assert!(
            record_session_live(&cfg, &project, Some("sess")).is_err(),
            "pre-existing symlinked temp file must be rejected before writing"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "OUTSIDE_TARGET\n",
            "writing the liveness temporary file must not follow a symlink outside the vault"
        );
        assert!(!audit_dir.join("sess.live").exists());
        let _ = fs::remove_file(&tmp);

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn prune_revalidates_liveness_after_planning_and_keeps_newly_active_snapshot() {
        let project = make_temp_dir("prune_revalidate_proj");
        let vault_base = make_temp_dir("prune_revalidate_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;
        fs::write(project.join("train.py"), "v1\n").unwrap();
        let payload = HookPayload {
            session_id: Some("race-session".to_string()),
            tool_name: Some("Edit".to_string()),
            tool_input: serde_json::json!({"file_path": "train.py"}),
            ..Default::default()
        };
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        clear_session_live(&cfg, &project, Some("race-session"));
        let vault_root = project_vault_dir(&cfg, &project);
        let options = PruneOptions {
            keep_days: 0,
            keep_snapshots: 1,
            dry_run: false,
            max_duration: None,
        };
        let initial = build_prune_plan(&cfg, &project, &vault_root, options).unwrap();
        assert_eq!(initial.remove_snapshots.len(), 1);
        assert_eq!(initial.protected_snapshots, 0);

        // Stop re-blocks while prune is planning and writes the single state
        // file directly (no lock needed). Revalidation under the same lock must
        // rebuild the plan and protect the session's snapshots.
        record_session_live_state(&cfg, &project, Some("race-session"), true).unwrap();
        let revalidated =
            revalidate_prune_plan(&cfg, &project, &vault_root, options, None, initial).unwrap();
        assert_eq!(
            revalidated.remove_snapshots.len(),
            0,
            "newly active session must not be scheduled for deletion"
        );
        assert_eq!(revalidated.protected_snapshots, 2);

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn vault_prune_dry_run_is_read_only_for_liveness_state() {
        let project = make_temp_dir("prune_dry_readonly_proj");
        let vault_base = make_temp_dir("prune_dry_readonly_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;
        fs::write(project.join("train.py"), "v1\n").unwrap();
        let payload = HookPayload {
            session_id: Some("dry-session".to_string()),
            tool_name: Some("Edit".to_string()),
            tool_input: serde_json::json!({"file_path": "train.py"}),
            ..Default::default()
        };
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        record_session_live_state(&cfg, &project, Some("dry-session"), true).unwrap();
        let live_path = session_live_marker_path(&cfg, &project, Some("dry-session"));
        let live_before = fs::read(&live_path).unwrap();
        let audit_dir = project_vault_dir(&cfg, &project).join("audit");
        // Keep a legacy pending marker around: dry-run must neither apply it
        // nor delete it.
        let legacy_pending = audit_dir.join("dry-session.live.pending");
        fs::write(&legacy_pending, "close\n").unwrap();
        let snapshots_before = list_snapshots(&cfg, &project).unwrap().len();
        let lock_path = project_vault_dir(&cfg, &project).join(".lock");
        let _ = fs::remove_file(&lock_path);

        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: true,
                max_duration: None,
            },
        )
        .unwrap();
        assert!(report.dry_run);
        assert_eq!(
            fs::read(&live_path).unwrap(),
            live_before,
            "dry-run must not modify the liveness state file"
        );
        assert_eq!(
            fs::read_to_string(&legacy_pending).unwrap(),
            "close\n",
            "dry-run must not apply or delete pending markers"
        );
        assert_eq!(
            list_snapshots(&cfg, &project).unwrap().len(),
            snapshots_before,
            "dry-run must not delete snapshots"
        );
        assert!(
            !lock_path.exists(),
            "dry-run must not create a vault lock file when none exists"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn liveness_state_with_old_event_timestamp_expires_despite_fresh_mtime() {
        let project = make_temp_dir("live_event_ts_proj");
        let vault_base = make_temp_dir("live_event_ts_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        fs::write(project.join("train.py"), "v1\n").unwrap();
        // Simulates a delayed state update: the file is written now (fresh
        // mtime) but carries the originating event timestamp older than TTL.
        write_session_liveness_state_at(
            &cfg,
            &project,
            Some("delayed-session"),
            true,
            Utc::now() - chrono::Duration::seconds(SESSION_LIVENESS_TTL_SECS as i64 + 60),
        )
        .unwrap();
        assert!(
            !is_session_live(&cfg, &project, Some("delayed-session")),
            "event timestamp must expire delayed liveness despite fresh mtime"
        );
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn concurrent_liveness_state_writes_keep_single_marker_alive() {
        let project = make_temp_dir("live_concurrent_proj");
        let vault_base = make_temp_dir("live_concurrent_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let successes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let cfg = cfg.clone();
            let project = project.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            let successes = std::sync::Arc::clone(&successes);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..20 {
                    if record_session_live_state(&cfg, &project, Some("concurrent"), true).is_ok() {
                        successes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().expect("writer thread");
        }
        assert!(
            successes.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "at least one concurrent liveness state write must succeed"
        );
        assert!(
            is_session_live(&cfg, &project, Some("concurrent")),
            "interleaved writers must leave a fresh published liveness state"
        );
        let live_path = session_live_marker_path(&cfg, &project, Some("concurrent"));
        let content = fs::read_to_string(&live_path).expect("read live marker");
        let first = content
            .split_whitespace()
            .next()
            .expect("live marker timestamp");
        assert!(
            DateTime::parse_from_rfc3339(first).is_ok(),
            "published marker must remain intact: {content:?}"
        );
        let audit_dir = project_vault_dir(&cfg, &project).join("audit");
        let leftovers: Vec<String> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "successful writers must not leave temp files: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn prune_deletion_loop_stops_when_budget_expired() {
        let project = make_temp_dir("prune_delete_budget_proj");
        let vault_base = make_temp_dir("prune_delete_budget_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;
        fs::write(project.join("train.py"), "v1\n").unwrap();
        let payload = HookPayload {
            session_id: Some("budget-session".to_string()),
            tool_name: Some("Edit".to_string()),
            tool_input: serde_json::json!({"file_path": "train.py"}),
            ..Default::default()
        };
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        clear_session_live(&cfg, &project, Some("budget-session"));
        let vault_root = project_vault_dir(&cfg, &project);
        let options = PruneOptions {
            keep_days: 0,
            keep_snapshots: 1,
            dry_run: false,
            max_duration: None,
        };
        let objects_dir = vault_root.join("objects");
        fs::create_dir_all(&objects_dir).unwrap();
        let aged_object = objects_dir.join("a".repeat(64));
        fs::write(&aged_object, b"unreferenced aged").unwrap();
        age_file(&aged_object, Duration::from_secs(7200));
        let plan = build_prune_plan(&cfg, &project, &vault_root, options).unwrap();
        assert_eq!(plan.remove_snapshots.len(), 1);
        assert_eq!(plan.objects_to_delete.len(), 1);
        let expired = Some(Instant::now() - Duration::from_secs(1));
        let outcome = delete_prune_plan_locked(&vault_root, &plan, expired).unwrap();
        assert_eq!(outcome.removed_snapshots, 0);
        assert_eq!(outcome.active_skipped, 0);
        assert_eq!(outcome.budget_skipped, 1);
        assert_eq!(outcome.removed_objects, 0);
        assert_eq!(
            outcome.deferred_objects, 1,
            "skipped CAS GC objects must be reported as kept"
        );
        assert_eq!(
            list_snapshots(&cfg, &project).unwrap().len(),
            2,
            "expired deletion budget must stop before deleting snapshots"
        );

        let report = prune_vault(&cfg, &project, options).unwrap();
        assert_eq!(report.removed_snapshots, 1);
        assert_eq!(list_snapshots(&cfg, &project).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn prune_lock_wait_respects_time_budget() {
        let project = make_temp_dir("prune_lock_budget_proj");
        let vault_base = make_temp_dir("prune_lock_budget_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        fs::write(project.join("train.py"), "v1\n").unwrap();
        let payload = HookPayload {
            session_id: Some("lock-budget".to_string()),
            tool_name: Some("Edit".to_string()),
            tool_input: serde_json::json!({"file_path": "train.py"}),
            ..Default::default()
        };
        snapshot_before_edit(&cfg, &project, &payload).unwrap();
        let before = list_snapshots(&cfg, &project).unwrap().len();
        let guard = lock_project_vault(&cfg, &project).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let cfg_thread = cfg.clone();
        let project_thread = project.clone();
        let handle = std::thread::spawn(move || {
            let result = prune_vault(
                &cfg_thread,
                &project_thread,
                PruneOptions {
                    keep_days: 0,
                    keep_snapshots: 0,
                    dry_run: false,
                    max_duration: Some(Duration::from_millis(150)),
                },
            );
            let _ = tx.send(result);
        });
        let result = rx.recv_timeout(Duration::from_secs(2));
        if result.is_err() {
            drop(guard);
            let _ = handle.join();
            panic!("prune must bound its lock wait by the remaining time budget");
        }
        let result = result.unwrap();
        assert!(result.is_err(), "lock timeout must abort prune safely");
        drop(guard);
        handle.join().unwrap();
        assert_eq!(
            list_snapshots(&cfg, &project).unwrap().len(),
            before,
            "timed-out prune must not delete snapshots"
        );
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn build_prune_plan_checks_deadline_before_reading_snapshot_directory() {
        let project = make_temp_dir("prune_plan_deadline_proj");
        let vault_base = make_temp_dir("prune_plan_deadline_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        let vault_root = project_vault_dir(&cfg, &project);
        let snapshots_dir = vault_root.join("snapshots");
        fs::create_dir_all(&snapshots_dir).unwrap();
        fs::write(snapshots_dir.join("corrupt.json"), b"not json").unwrap();
        let options = PruneOptions {
            keep_days: 0,
            keep_snapshots: 0,
            dry_run: false,
            max_duration: None,
        };
        let expired = Some(Instant::now() - Duration::from_secs(1));
        let err = build_prune_plan_at(&cfg, &project, &vault_root, options, expired)
            .expect_err("expired planning deadline must abort before scanning snapshots");
        assert!(
            format!("{err}").contains("time budget"),
            "expected time-budget error, got {err:?}"
        );
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn atomic_liveness_publish_succeeds_while_target_is_open_for_read() {
        let project = make_temp_dir("live_open_target_proj");
        let vault_base = make_temp_dir("live_open_target_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        record_session_live_state(&cfg, &project, Some("open-session"), true).unwrap();
        let live_path = session_live_marker_path(&cfg, &project, Some("open-session"));
        let handle = fs::File::open(&live_path).expect("open live state for reading");
        assert!(
            clear_session_live(&cfg, &project, Some("open-session")),
            "publishing a new liveness state must tolerate an open read handle"
        );
        drop(handle);
        assert!(!is_session_live(&cfg, &project, Some("open-session")));
        let content = fs::read_to_string(&live_path).unwrap();
        assert!(content.contains("closed"), "content={content:?}");
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[cfg(windows)]
    #[test]
    fn failed_atomic_replace_preserves_existing_target() {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileW(
                lp_file_name: *const u16,
                dw_desired_access: u32,
                dw_share_mode: u32,
                lp_security_attributes: *mut c_void,
                dw_creation_disposition: u32,
                dw_flags_and_attributes: u32,
                h_template_file: *mut c_void,
            ) -> *mut c_void;
            fn CloseHandle(h_object: *mut c_void) -> i32;
        }

        let project = make_temp_dir("replace_fail_proj");
        let target = project.join("target.txt");
        fs::write(&target, "OLD_CONTENT\n").unwrap();

        // Pause the writer after its unique temp file is complete, hold that
        // temp open without delete sharing, then let replacement fail. An old
        // remove-then-retry fallback would delete the destination before the
        // second rename fails; fixed atomic replacement must keep the old file.
        TEST_REPLACE_HOLD_PATH
            .lock()
            .unwrap()
            .replace(target.clone());
        TEST_REPLACE_HOLD_REACHED.store(false, std::sync::atomic::Ordering::SeqCst);
        TEST_REPLACE_HOLD_RELEASE.store(false, std::sync::atomic::Ordering::SeqCst);
        let target_thread = target.clone();
        let writer =
            std::thread::spawn(move || write_file_atomic(&target_thread, b"NEW_CONTENT\n"));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !TEST_REPLACE_HOLD_REACHED.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "writer did not reach replacement pause point"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let temp_path = fs::read_dir(&project)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .find(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".vg-") && name.ends_with(".tmp"))
            })
            .expect("writer temp file must exist");
        let wide: Vec<u16> = temp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x8000_0000, // GENERIC_READ
                0x0000_0001, // FILE_SHARE_READ only (deny delete/rename)
                std::ptr::null_mut(),
                3, // OPEN_EXISTING
                0x80,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            handle,
            (-1isize) as *mut c_void,
            "CreateFileW on temp failed: {}",
            std::io::Error::last_os_error()
        );
        TEST_REPLACE_HOLD_RELEASE.store(true, std::sync::atomic::Ordering::SeqCst);
        let result = writer.join().unwrap();
        unsafe {
            CloseHandle(handle);
        }
        TEST_REPLACE_HOLD_PATH.lock().unwrap().take();
        TEST_REPLACE_HOLD_REACHED.store(false, std::sync::atomic::Ordering::SeqCst);
        TEST_REPLACE_HOLD_RELEASE.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(
            result.is_err(),
            "replacement must fail while temp is held open"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "OLD_CONTENT\n",
            "failed replacement must leave the existing target intact"
        );
        let _ = fs::remove_dir_all(&project);
    }

    fn write_original_grant_journal(config: &Config, project: &Path, hash: &str) {
        let grants_dir = project_vault_dir(config, project).join("grants");
        fs::create_dir_all(&grants_dir).unwrap();
        let original = crate::grants::GrantRecord {
            request_id: "0123456789abcdef".to_string(),
            rel_path: "tests/golden.json".to_string(),
            path: "C:/workspace/tests/golden.json".to_string(),
            rule: "tests/**".to_string(),
            tier: "locked".to_string(),
            tool: "Edit".to_string(),
            old_sha256: Some(hash.to_string()),
            state: crate::grants::GrantState::Approved,
            ..Default::default()
        };
        let journal = serde_json::json!({
            "entries": [{
                "request_id": original.request_id,
                "original_json": serde_json::to_string_pretty(&original).unwrap(),
                "consumed_json": "{}"
            }]
        });
        fs::write(
            grants_dir.join(".consume-transaction"),
            serde_json::to_string_pretty(&journal).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn prune_aborts_before_deletion_when_grant_journal_is_corrupt() {
        let project = make_temp_dir("prune_bad_journal_proj");
        let vault_base = make_temp_dir("prune_bad_journal_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 1;
        fs::write(project.join("train.py"), "v1\n").unwrap();
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some("bad-journal".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        let grants_dir = project_vault_dir(&cfg, &project).join("grants");
        fs::create_dir_all(&grants_dir).unwrap();
        fs::write(grants_dir.join(".consume-transaction"), b"not json").unwrap();
        let before = list_snapshots(&cfg, &project).unwrap().len();
        let err = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 1,
                dry_run: false,
                max_duration: None,
            },
        )
        .expect_err("corrupt transaction journal must abort prune");
        assert!(
            format!("{err}").contains("journal"),
            "expected journal error, got {err:?}"
        );
        assert_eq!(
            list_snapshots(&cfg, &project).unwrap().len(),
            before,
            "prune must delete nothing when references cannot be confirmed"
        );
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn prune_keeps_object_referenced_only_by_journal_original_grant() {
        let project = make_temp_dir("prune_journal_ref_proj");
        let vault_base = make_temp_dir("prune_journal_ref_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        cfg.general.vault_retention_days = 0;
        cfg.general.vault_max_snapshots = 100;
        let vault_root = project_vault_dir(&cfg, &project);
        let objects_dir = vault_root.join("objects");
        fs::create_dir_all(&objects_dir).unwrap();
        let hash = sha256_hex(b"grant-referenced content");
        let object_path = objects_dir.join(&hash);
        fs::write(&object_path, b"grant-referenced content").unwrap();
        age_file(&object_path, Duration::from_secs(7200));
        // Only the journal holds the original approved grant (the official
        // grant file is missing after an interrupted transaction).
        write_original_grant_journal(&cfg, &project, &hash);

        let report = prune_vault(
            &cfg,
            &project,
            PruneOptions {
                keep_days: 0,
                keep_snapshots: 100,
                dry_run: false,
                max_duration: None,
            },
        )
        .unwrap();
        assert!(
            object_path.exists(),
            "CAS object referenced only by journal original grant must be kept"
        );
        assert_eq!(report.removed_objects, 0, "report={report:?}");
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[test]
    fn list_snapshots_orders_by_snapshot_timestamp_not_mtime() {
        let project = make_temp_dir("log_limit_proj");
        let vault_base = make_temp_dir("log_limit_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some("limit".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        let snapshots = list_snapshots(&cfg, &project).unwrap();
        let old_id = snapshots[1].id.clone();
        let new_id = snapshots[0].id.clone();
        let snapshots_dir = project_vault_dir(&cfg, &project).join("snapshots");

        // Make the older snapshot's timestamp newer and flip the filesystem
        // mtimes: `vault log --limit` must follow the metadata timestamp.
        let old_path = snapshots_dir.join(format!("{old_id}.json"));
        let mut meta: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&old_path).unwrap()).unwrap();
        meta["timestamp"] =
            serde_json::Value::String((Utc::now() + chrono::Duration::days(1)).to_rfc3339());
        fs::write(&old_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
        let new_path = snapshots_dir.join(format!("{new_id}.json"));
        age_file(&old_path, Duration::ZERO);
        age_file(&new_path, Duration::from_secs(7200));

        let ordered = list_snapshots(&cfg, &project).unwrap();
        assert_eq!(ordered[0].id, old_id, "timestamp order must win over mtime");
        assert_eq!(ordered[1].id, new_id);

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }

    #[cfg(unix)]
    #[test]
    fn prune_rejects_symlinked_objects_directory() {
        use std::os::unix::fs::symlink;

        let project = make_temp_dir("prune_obj_symlink_proj");
        let vault_base = make_temp_dir("prune_obj_symlink_vault");
        let outside = make_temp_dir("prune_obj_symlink_outside");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        let vault = project_vault_dir(&cfg, &project);
        fs::create_dir_all(&vault).unwrap();
        symlink(&outside, vault.join("objects")).unwrap();

        assert!(
            prune_vault(
                &cfg,
                &project,
                PruneOptions::from_config(&cfg).with_max_duration(None)
            )
            .is_err(),
            "symlinked objects directory must be rejected"
        );

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn prune_time_budget_aborts_before_deletion() {
        let project = make_temp_dir("prune_budget_proj");
        let vault_base = make_temp_dir("prune_budget_vault");
        let mut cfg = Config::default();
        cfg.general.vault_dir = vault_base.to_string_lossy().to_string();
        fs::write(project.join("train.py"), "v1\n").unwrap();
        for content in ["v1\n", "v2\n"] {
            fs::write(project.join("train.py"), content).unwrap();
            let payload = HookPayload {
                session_id: Some("budget".to_string()),
                tool_name: Some("Edit".to_string()),
                tool_input: serde_json::json!({"file_path": "train.py"}),
                ..Default::default()
            };
            snapshot_before_edit(&cfg, &project, &payload).unwrap();
        }
        let before = list_snapshots(&cfg, &project).unwrap().len();
        let options = PruneOptions {
            keep_days: 0,
            keep_snapshots: 1,
            dry_run: false,
            max_duration: Some(Duration::ZERO),
        };
        assert!(prune_vault(&cfg, &project, options).is_err());
        assert_eq!(list_snapshots(&cfg, &project).unwrap().len(), before);

        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&vault_base);
    }
}
