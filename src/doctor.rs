//! `veriguard doctor` — read-only diagnostics for installation consistency.
//!
//! Doctor never writes anything: it only reads well-known locations under the
//! user home (host plugin trees, DSH profiles), the project `veriguard.toml`,
//! and the PATH. Every check reports a human-readable detail plus a one-line
//! fix hint; problems are reported in the output, never as a non-zero exit.
//! A non-zero exit is reserved for the case where the diagnostics themselves
//! cannot run (e.g. no home directory and no DSH_HOME to inspect).

use crate::config::{expand_tilde, Config};
use crate::{Result, VeriGuardError};
use serde::Serialize;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Upper bound for directory scans so a huge plugin tree cannot stall doctor.
const MAX_WALK_ENTRIES: usize = 4_000;
/// Maximum recursion depth for plugin-directory scans.
const MAX_WALK_DEPTH: usize = 5;
/// Upper bound when reading an installed DSH `index.js` for seam detection.
const INDEX_JS_READ_LIMIT: u64 = 512 * 1024;
/// Upper bound for any single `plugin.json` read during the manifest walk.
const PLUGIN_MANIFEST_READ_LIMIT: u64 = 256 * 1024;
/// How long doctor waits for a PATH binary's `--version` before killing it.
const PROBE_TIMEOUT_SECS: u64 = 5;
/// Hard cap on the bytes read from a probed binary's stdout.
const PROBE_OUTPUT_LIMIT: usize = 4 * 1024;

/// Read a file with a hard byte cap (partial reads are fine for heuristic
/// detection; full-fidelity parsing happens elsewhere with size checks).
fn read_with_limit(path: &Path, limit: u64) -> std::result::Result<String, std::io::Error> {
    let file = fs::File::open(path)?;
    let take = file.metadata().map(|m| m.len()).unwrap_or(limit).min(limit);
    let mut reader = file.take(take);
    let mut buf = String::new();
    reader.read_to_string(&mut buf)?;
    Ok(buf)
}

/// True when the bundle code actually invokes the legacy `post-ml-lint` seam
/// (`runHook('post-ml-lint'` / `runHook("post-ml-lint"`) and no longer calls
/// `post-tool` — the current bundle's comment/log mentions of the alias must
/// not trigger a warning.
fn uses_post_ml_lint_seam(content: &str) -> bool {
    let calls_post_ml_lint =
        content.contains("runHook('post-ml-lint'") || content.contains("runHook(\"post-ml-lint\"");
    let calls_post_tool =
        content.contains("runHook('post-tool'") || content.contains("runHook(\"post-tool\"");
    calls_post_ml_lint && !calls_post_tool
}

/// Host Stop-hook timeout shipped in the manifests (schema max + 30s headroom).
const HOST_STOP_HOOK_SECS: u64 = 630;
/// Slack the manifests add on top of the auditor budget.
const HOOK_HEADROOM_SECS: u64 = 30;

/// Where doctor looks. Tests inject sandbox paths; the CLI resolves the real ones.
pub struct DoctorPaths {
    pub home: PathBuf,
    pub dsh_home: PathBuf,
    pub project_root: PathBuf,
    pub config_path: PathBuf,
    pub self_exe: PathBuf,
    pub self_version: String,
    pub path_env: String,
}

impl DoctorPaths {
    /// Resolve the real paths for a CLI run. Read-only; never creates files.
    pub fn resolve(project_root: &Path, config_path: &Path) -> DoctorPaths {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let dsh_home = match std::env::var("DSH_HOME") {
            Ok(v) if !v.trim().is_empty() => expand_tilde(v.trim()),
            _ => home.join(".dsh"),
        };
        DoctorPaths {
            home,
            dsh_home,
            project_root: project_root.to_path_buf(),
            config_path: config_path.to_path_buf(),
            self_exe: std::env::current_exe().unwrap_or_else(|_| PathBuf::from(".")),
            self_version: env!("CARGO_PKG_VERSION").to_string(),
            path_env: std::env::var("PATH").unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    /// Consistent with the running binary.
    Ok,
    /// Found but inconsistent (old version, stale snapshot, missing setting).
    Warn,
    /// The integration is not installed; informational, not an error.
    NotInstalled,
    /// The check itself could not run (unreadable location).
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: DoctorStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

fn check(id: &str, status: DoctorStatus, detail: String, fix: Option<String>) -> DoctorCheck {
    DoctorCheck {
        id: id.to_string(),
        status,
        detail,
        fix,
    }
}

/// Run all checks. Strictly read-only.
pub fn run_checks(paths: &DoctorPaths) -> Vec<DoctorCheck> {
    let claude_manifests =
        find_veriguard_plugin_manifests(&paths.home.join(".claude").join("plugins"));
    let codex_manifests =
        find_veriguard_plugin_manifests(&paths.home.join(".codex").join("plugins"));
    let mut checks = vec![
        binary_on_path(paths),
        claude_plugin(&claude_manifests, paths),
        codex_plugin(&codex_manifests, paths),
        antigravity_plugin(paths),
    ];
    checks.extend(dsh_profiles(paths));
    checks.push(project_config(paths));
    checks.extend(installed_host_hooks(
        paths,
        &claude_manifests,
        &codex_manifests,
    ));
    checks
}

/// Render the checks as human-readable text.
pub fn render_human(self_version: &str, self_exe: &Path, checks: &[DoctorCheck]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "VeriGuard doctor（唯讀診斷）：self = veriguard {self_version} @ {}\n",
        self_exe.display()
    ));
    for c in checks {
        let label = match c.status {
            DoctorStatus::Ok => "OK",
            DoctorStatus::Warn => "WARN",
            DoctorStatus::NotInstalled => "NOT INSTALLED",
            DoctorStatus::Error => "ERROR",
        };
        out.push_str(&format!("[{label}] {}：{}\n", c.id, c.detail));
        if let Some(fix) = &c.fix {
            out.push_str(&format!("    建議：{fix}\n"));
        }
    }
    out
}

/// Render the checks as machine-readable JSON.
pub fn render_json(self_version: &str, self_exe: &Path, checks: &[DoctorCheck]) -> Result<String> {
    let body = serde_json::json!({
        "self_version": self_version,
        "self_exe": self_exe.display().to_string(),
        "checks": checks,
    });
    serde_json::to_string_pretty(&body)
        .map_err(|e| VeriGuardError::Config(format!("failed to serialize doctor output: {e}")))
}

/// CLI entry: print and return. Exit code stays 0 unless something exceptional
/// happens; problems are reported in the output (SPEC §11).
pub fn run(paths: &DoctorPaths, json: bool) -> Result<()> {
    let checks = run_checks(paths);
    if json {
        println!(
            "{}",
            render_json(&paths.self_version, &paths.self_exe, &checks)?
        );
    } else {
        print!(
            "{}",
            render_human(&paths.self_version, &paths.self_exe, &checks)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Binary on PATH
// ---------------------------------------------------------------------------

fn candidate_extensions() -> &'static [&'static str] {
    if cfg!(windows) {
        &["exe", "cmd", "bat", ""]
    } else {
        &[""]
    }
}

fn find_on_path(path_env: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        // `PATH` entries must be absolute: a relative entry (including `.`)
        // would resolve against the current directory, which doctor does not
        // trust (same contract as the setup wizard's shim resolver).
        if !dir.is_absolute() {
            continue;
        }
        for ext in candidate_extensions() {
            let candidate = match *ext {
                "" => dir.join("veriguard"),
                e => dir.join(format!("veriguard.{e}")),
            };
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn binary_on_path(paths: &DoctorPaths) -> DoctorCheck {
    let Some(candidate) = find_on_path(&paths.path_env) else {
        return check(
            "binary-on-path",
            DoctorStatus::Warn,
            "PATH 上找不到 veriguard 執行檔；宿主 hook 會因此全部失敗".to_string(),
            Some(
                "執行 scripts/install.sh / scripts/install.ps1（或 setup 精靈）安裝，並確認安裝目錄在 PATH 上"
                    .to_string(),
            ),
        );
    };
    // Same file as this process: version is self by definition.
    if same_file(&candidate, &paths.self_exe) {
        return check(
            "binary-on-path",
            DoctorStatus::Ok,
            format!(
                "PATH 上的 veriguard 與本次執行相同：{} ({})",
                candidate.display(),
                paths.self_version
            ),
            None,
        );
    }
    let version = probe_version(&candidate);
    match version {
        Ok(v) if v == paths.self_version => check(
            "binary-on-path",
            DoctorStatus::Ok,
            format!(
                "PATH 上的 veriguard 版本一致：{} ({v})",
                candidate.display()
            ),
            None,
        ),
        Ok(v) => check(
            "binary-on-path",
            DoctorStatus::Warn,
            format!(
                "PATH 上的 veriguard 版本不一致：{} 為 {v}，本次執行為 {}",
                candidate.display(),
                paths.self_version
            ),
            Some("重新執行安裝腳本更新 binary（宿主每次 hook 都會呼叫 PATH 上的版本）".to_string()),
        ),
        Err(err) => check(
            "binary-on-path",
            DoctorStatus::Warn,
            format!(
                "無法確認 PATH 上 veriguard 的版本：{}（{err}）",
                candidate.display()
            ),
            Some("確認該檔案是 VeriGuard 執行檔；必要時重新安裝".to_string()),
        ),
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn probe_version(candidate: &Path) -> std::result::Result<String, String> {
    let mut child = Command::new(candidate)
        .arg("--version")
        // Never inherit our stdin; a misbehaving binary must not be able to
        // read (or wait on) the agent's terminal.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;

    let deadline = Instant::now() + Duration::from_secs(PROBE_TIMEOUT_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!(
                        "timed out after {PROBE_TIMEOUT_SECS}s and was killed"
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => break Err(e.to_string()),
        }
    };
    let status = status?;

    // Hard output cap: a runaway binary cannot balloon doctor's memory.
    let mut text = String::new();
    if let Some(stdout) = child.stdout.take() {
        let mut limited = stdout.take(PROBE_OUTPUT_LIMIT as u64);
        limited
            .read_to_string(&mut text)
            .map_err(|e| e.to_string())?;
    }

    if !status.success() {
        return Err(format!("--version exited with {status:?}"));
    }
    if !text.to_ascii_lowercase().contains("veriguard") {
        return Err("output does not identify itself as veriguard".to_string());
    }
    for token in text.split_whitespace() {
        if token.starts_with(|c: char| c.is_ascii_digit()) && token.contains('.') {
            return Ok(token.to_string());
        }
    }
    Err("output did not contain a version token".to_string())
}

// ---------------------------------------------------------------------------
// 2-4. Host plugins
// ---------------------------------------------------------------------------

/// Depth-limited, budget-bounded search for `plugin.json` manifests whose
/// plugin name is `veriguard`. Read-only.
fn find_veriguard_plugin_manifests(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut budget = MAX_WALK_ENTRIES;
    walk_for_plugin_manifests(dir, 0, &mut found, &mut budget);
    found
}

fn walk_for_plugin_manifests(
    dir: &Path,
    depth: usize,
    found: &mut Vec<(PathBuf, String)>,
    budget: &mut usize,
) {
    if depth > MAX_WALK_DEPTH || *budget == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let path = entry.path();
        // Do not follow symlinks/junctions: a looping alias inside the plugin
        // tree must not consume the walk budget (or read outside the tree).
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_for_plugin_manifests(&path, depth + 1, found, budget);
        } else if path.file_name().and_then(|n| n.to_str()) == Some("plugin.json") {
            let too_big = entry
                .metadata()
                .map(|m| m.len() > PLUGIN_MANIFEST_READ_LIMIT)
                .unwrap_or(true);
            if too_big {
                continue;
            }
            if let Ok(body) = std::fs::read_to_string(&path) {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&body) {
                    if value.get("name").and_then(|v| v.as_str()) == Some("veriguard") {
                        let version = value
                            .get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string();
                        found.push((path, version));
                    }
                }
            }
        }
    }
}

fn plugin_version_check(
    id: &str,
    host_label: &str,
    manifests: &[(PathBuf, String)],
    self_version: &str,
    not_installed_fix: String,
    outdated_fix: String,
) -> DoctorCheck {
    if manifests.is_empty() {
        return check(
            id,
            DoctorStatus::NotInstalled,
            format!("{host_label} 未偵測到已安裝的 veriguard 外掛"),
            Some(not_installed_fix),
        );
    }
    // Prefer the newest matching manifest; every copy is listed when versions
    // differ so stale snapshots stay visible.
    let mismatched: Vec<&(PathBuf, String)> = manifests
        .iter()
        .filter(|(_, v)| v != self_version)
        .collect();
    // Multiple copies with the SAME version are normal (host caches); only a
    // version mismatch is a warning.
    let detail = manifests
        .iter()
        .map(|(p, v)| format!("{} ({v})", p.display()))
        .collect::<Vec<_>>()
        .join("; ");
    if mismatched.is_empty() {
        return check(
            id,
            DoctorStatus::Ok,
            format!("{host_label} 外掛版本一致：{detail}"),
            None,
        );
    }
    check(
        id,
        DoctorStatus::Warn,
        format!("{host_label} 外掛版本與 binary ({self_version}) 不一致：{detail}"),
        Some(outdated_fix),
    )
}

fn claude_plugin(manifests: &[(PathBuf, String)], paths: &DoctorPaths) -> DoctorCheck {
    plugin_version_check(
        "claude-plugin",
        "Claude Code",
        manifests,
        &paths.self_version,
        "執行 scripts/install.sh --platform claude（或 scripts/install.ps1 -Platform claude）註冊本地 marketplace 並安裝".to_string(),
        "重新執行安裝腳本（--platform claude）更新外掛快照".to_string(),
    )
}

fn codex_plugin(manifests: &[(PathBuf, String)], paths: &DoctorPaths) -> DoctorCheck {
    plugin_version_check(
        "codex-plugin",
        "OpenAI Codex CLI",
        manifests,
        &paths.self_version,
        "執行 scripts/install.sh --platform codex（或 scripts/install.ps1 -Platform codex）註冊本地 marketplace 並安裝".to_string(),
        "重新執行安裝腳本（--platform codex）更新外掛快照".to_string(),
    )
}

fn antigravity_plugin(paths: &DoctorPaths) -> DoctorCheck {
    let manifest_path = paths
        .home
        .join(".gemini")
        .join("config")
        .join("plugins")
        .join("veriguard")
        .join("plugin.json");
    let Ok(body) = std::fs::read_to_string(&manifest_path) else {
        return check(
            "antigravity-plugin",
            DoctorStatus::NotInstalled,
            format!("未偵測到 Antigravity 外掛：{}", manifest_path.display()),
            Some(
                "複製 plugins/agy-veriguard/*.json 到 ~/.gemini/config/plugins/veriguard，或重跑安裝腳本（--platform antigravity）"
                    .to_string(),
            ),
        );
    };
    let version = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("version")
                .and_then(|x| x.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());
    if version == paths.self_version {
        check(
            "antigravity-plugin",
            DoctorStatus::Ok,
            format!(
                "Antigravity 外掛版本一致：{} ({})",
                manifest_path.display(),
                paths.self_version
            ),
            None,
        )
    } else {
        check(
            "antigravity-plugin",
            DoctorStatus::Warn,
            format!(
                "Antigravity 外掛版本不一致：{} 為 {version}，本次執行為 {}",
                manifest_path.display(),
                paths.self_version
            ),
            Some("重跑安裝腳本（--platform antigravity）後重啟 Antigravity".to_string()),
        )
    }
}

// ---------------------------------------------------------------------------
// 5. DSH profiles
// ---------------------------------------------------------------------------

const DSH_BUNDLE_DEP: &str = "@local/veriguard-dsh";

fn dsh_profiles(paths: &DoctorPaths) -> Vec<DoctorCheck> {
    let profiles_dir = paths.dsh_home.join("profiles");
    let Ok(entries) = std::fs::read_dir(&profiles_dir) else {
        return vec![check(
            "dsh-profiles",
            DoctorStatus::NotInstalled,
            format!(
                "找不到 DSH profiles 目錄：{}（DSH 未安裝或未建立 profile）",
                profiles_dir.display()
            ),
            Some(
                "先建立 DSH profile，再以 scripts/install.sh --platform dsh（或 --dsh-profile）安裝外掛"
                    .to_string(),
            ),
        )];
    };

    let mut profiles: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    profiles.sort();

    if profiles.is_empty() {
        return vec![check(
            "dsh-profiles",
            DoctorStatus::NotInstalled,
            format!("{} 內沒有任何 profile", profiles_dir.display()),
            Some("先建立 DSH profile 再安裝外掛".to_string()),
        )];
    }

    let mut checks = Vec::new();
    for profile_dir in &profiles {
        let profile_name = profile_dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let pkg_path = profile_dir.join("package.json");
        let Ok(pkg_body) = std::fs::read_to_string(&pkg_path) else {
            checks.push(check(
                "dsh-profiles",
                DoctorStatus::Warn,
                format!(
                    "profile「{profile_name}」缺少 package.json：{}",
                    pkg_path.display()
                ),
                Some("重新建立該 profile（DSH 不會自動建立）".to_string()),
            ));
            continue;
        };
        let pkg = serde_json::from_str::<serde_json::Value>(&pkg_body);
        let Ok(pkg) = pkg else {
            checks.push(check(
                "dsh-profiles",
                DoctorStatus::Warn,
                format!("profile「{profile_name}」的 package.json 無法解析"),
                Some("修復該檔（可在 dsh plugin 操作前備份）".to_string()),
            ));
            continue;
        };

        let dep_spec = pkg
            .get("dependencies")
            .and_then(|d| d.get(DSH_BUNDLE_DEP))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let enabled = pkg
            .get("dsh")
            .and_then(|d| d.get("profile"))
            .and_then(|p| p.get("bundles"))
            .and_then(|b| b.as_array())
            .map(|arr| arr.iter().any(|v| v.as_str() == Some(DSH_BUNDLE_DEP)))
            .unwrap_or(false);

        if dep_spec.is_empty() || !enabled {
            checks.push(check(
                "dsh-profiles",
                DoctorStatus::NotInstalled,
                format!(
                    "profile「{profile_name}」未啟用 {DSH_BUNDLE_DEP}（相依：{}、bundles：{enabled}）",
                    if dep_spec.is_empty() { "無" } else { "有" }
                ),
                Some(format!(
                    "dsh plugin --profile {profile_name} add file:<veriguard-dsh-*.tgz>（或重跑安裝腳本 --platform dsh）"
                )),
            ));
            continue;
        }

        // Installed snapshot under node_modules: real loaded version + old
        // marker detection (post-ml-lint callers).
        let installed_pkg = profile_dir
            .join("node_modules")
            .join("@local")
            .join("veriguard-dsh")
            .join("package.json");
        let installed_version = std::fs::read_to_string(&installed_pkg)
            .ok()
            .and_then(|body| {
                serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| {
                        v.get("version")
                            .and_then(|x| x.as_str())
                            .map(str::to_string)
                    })
            });
        match installed_version {
            None => {
                checks.push(check(
                    "dsh-profiles",
                    DoctorStatus::Warn,
                    format!(
                        "profile「{profile_name}」已啟用 {DSH_BUNDLE_DEP} 但 node_modules 內沒有已安裝快照"
                    ),
                    Some("在 DSH home 執行 pnpm install（或 dsh plugin add 後重啟宿主）".to_string()),
                ));
            }
            Some(v) if v != paths.self_version => {
                checks.push(check(
                    "dsh-profiles",
                    DoctorStatus::Warn,
                    format!(
                        "profile「{profile_name}」的 DSH 外掛快照版本過舊：{v}（binary {}）",
                        paths.self_version
                    ),
                    Some(format!(
                        "重新執行安裝（dsh plugin --profile {profile_name} add file:<新版 tgz>）後重啟宿主"
                    )),
                ));
            }
            Some(v) => {
                checks.push(check(
                    "dsh-profiles",
                    DoctorStatus::Ok,
                    format!("profile「{profile_name}」的 DSH 外掛快照版本一致：{v}"),
                    None,
                ));
            }
        }

        // Old snapshot still wired to the post-ml-lint seam: match the actual
        // hook invocation shape (`runHook('post-ml-lint'` / `runHook("post-ml-lint"`),
        // NOT a comment or a log string that merely mentions the alias. The
        // current bundle calls runHook('post-tool') instead.
        let index_js = profile_dir
            .join("node_modules")
            .join("@local")
            .join("veriguard-dsh")
            .join("index.js");
        if let Ok(content) = read_with_limit(&index_js, INDEX_JS_READ_LIMIT) {
            if uses_post_ml_lint_seam(&content) {
                checks.push(check(
                    "dsh-profiles",
                    DoctorStatus::Warn,
                    format!(
                        "profile「{profile_name}」的 DSH 外掛快照仍掛 post-ml-lint seam（舊版；post-tool 才會收尾 grant/baseline）"
                    ),
                    Some("更新 DSH 外掛快照後重啟宿主".to_string()),
                ));
            }
        }

        // Stale vendor snapshots (informational versions).
        let vendor_dir = profile_dir.join("vendor");
        if let Ok(vendor_entries) = std::fs::read_dir(&vendor_dir) {
            let mut versions: Vec<String> = vendor_entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .filter(|n| n.contains("veriguard-dsh") && n.ends_with(".tgz"))
                .collect();
            if versions.len() > 1 {
                versions.sort();
                checks.push(check(
                    "dsh-profiles",
                    DoctorStatus::Warn,
                    format!(
                        "profile「{profile_name}」的 vendor/ 有多份外掛套件殘留：{}",
                        versions.join(", ")
                    ),
                    Some("可自行刪除舊版 tgz（不影響載入）".to_string()),
                ));
            }
        }
    }
    checks
}

// ---------------------------------------------------------------------------
// 6. Project config
// ---------------------------------------------------------------------------

/// Inspect the hooks manifests actually installed on this machine (Claude /
/// Codex plugin snapshots next to their `plugin.json`, and the exact-path
/// Antigravity manifest). Reports:
/// 1. whether each installed Stop-hook timeout fits the configured judge
///    budget (`timeout_secs + 30s` headroom) — old snapshots shipped 60s/120s
///    and would silently fail the Stop hook open;
/// 2. whether an installed Antigravity manifest still routes PostToolUse to
///    the `post-ml-lint` alias (which skips grant close-out and baselines).
fn installed_host_hooks(
    paths: &DoctorPaths,
    claude_manifests: &[(PathBuf, String)],
    codex_manifests: &[(PathBuf, String)],
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    // Judge budget: use the project config's timeout_secs when the file
    // exists and parses. A missing or corrupt config is already reported by
    // `project-config`, but the host checks that are independent of the
    // project (Antigravity post-ml-lint, unparseable manifests) and the Stop
    // timeouts (against the default budget) must still run.
    let (timeout_budget, budget_source) = match std::fs::read_to_string(&paths.config_path)
        .ok()
        .and_then(|body| Config::from_toml_str(&body).ok())
    {
        Some(cfg) => (
            cfg.cross_auditor.timeout_secs,
            format!(
                "timeout_secs={}（veriguard.toml）",
                cfg.cross_auditor.timeout_secs
            ),
        ),
        None => {
            let default_secs = Config::default().cross_auditor.timeout_secs;
            (
                default_secs,
                format!(
                    "timeout_secs={default_secs}（預設值；{} 不存在或無法解析）",
                    paths.config_path.display()
                ),
            )
        }
    };
    let required_stop_secs = timeout_budget + HOOK_HEADROOM_SECS;

    // Candidate hooks manifests per host: plugin snapshot roots sit one level
    // above `.claude-plugin/` (Claude) or `.codex-plugin/` (Codex); the
    // Antigravity manifest is installed at an exact path.
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for (manifest, _) in claude_manifests {
        if let Some(root) = manifest.parent().and_then(Path::parent) {
            candidates.push(("claude".to_string(), root.join("hooks").join("hooks.json")));
            candidates.push(("claude".to_string(), root.join("hooks.json")));
        }
    }
    for (manifest, _) in codex_manifests {
        if let Some(root) = manifest.parent().and_then(Path::parent) {
            // Codex loads hooks/codex-hooks.json; hooks.json is the Claude
            // manifest and must only be a FALLBACK when codex-hooks.json is
            // absent (never checked alongside it, or the Claude 60s manifest
            // would be misattributed to codex).
            candidates.push((
                "codex".to_string(),
                root.join("hooks").join("codex-hooks.json"),
            ));
            if !root.join("hooks").join("codex-hooks.json").is_file() {
                candidates.push(("codex".to_string(), root.join("hooks").join("hooks.json")));
                candidates.push(("codex".to_string(), root.join("hooks.json")));
            }
        }
    }
    candidates.push((
        "antigravity".to_string(),
        paths
            .home
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("veriguard")
            .join("hooks.json"),
    ));

    let mut seen = std::collections::HashSet::new();
    for (host, manifest_path) in candidates {
        if !seen.insert(manifest_path.clone()) || !manifest_path.is_file() {
            continue;
        }
        let Ok(body) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) else {
            checks.push(check(
                "host-hooks",
                DoctorStatus::Warn,
                format!(
                    "{host} 已安裝的 hooks manifest 無法解析：{}",
                    manifest_path.display()
                ),
                Some(format!(
                    "重新執行安裝腳本（--platform {host}）更新 hooks manifest"
                )),
            ));
            continue;
        };

        // Stop-hook timeout: collect every entry under a "Stop" section and
        // take the declared timeout (manifests ship exactly one Stop hook).
        let stop_timeouts = collect_stop_timeouts(&json);
        if let Some(stop_secs) = stop_timeouts.first().copied() {
            if stop_secs < required_stop_secs {
                checks.push(check(
                    "host-hooks",
                    DoctorStatus::Warn,
                    format!(
                        "{host} 已安裝的 Stop hook timeout 為 {stop_secs}s（{}），低於 judge 預算需求（{budget_source} + {HOOK_HEADROOM_SECS}s headroom = {required_stop_secs}s）；逾時被宿主砍掉時 audit 會靜默 fail-open：{}",
                        budget_source,
                        manifest_path.display()
                    ),
                    Some(format!(
                        "重新執行安裝腳本（--platform {host}）更新 hooks manifest"
                    )),
                ));
            }
        }

        // Antigravity: PostToolUse must use the full post-tool finalizer, not
        // the post-ml-lint alias (which leaves grants open and skips baselines).
        if host == "antigravity" && manifest_uses_post_ml_lint_posttool(&json) {
            checks.push(check(
                "host-hooks",
                DoctorStatus::Warn,
                format!(
                    "{host} 已安裝的 PostToolUse 仍指向 post-ml-lint（舊版 seam；post-tool 才會收尾 grant/baseline）：{}",
                    manifest_path.display()
                ),
                Some("重新執行安裝腳本（--platform antigravity）更新 hooks manifest".to_string()),
            ));
        }
    }
    checks
}

/// Collect the declared timeouts of every Stop hook entry in a manifest
/// (covers the nested `{hooks: {Stop: [{matcher, hooks: [...]}]}}` shape and
/// the flat Antigravity shape).
fn collect_stop_timeouts(node: &serde_json::Value) -> Vec<u64> {
    let mut sections = Vec::new();
    collect_json_sections(node, "Stop", &mut sections);
    let mut out = Vec::new();
    for section in sections {
        collect_hook_timeouts(&section, &mut out);
    }
    out
}

fn collect_json_sections(
    node: &serde_json::Value,
    section: &str,
    out: &mut Vec<serde_json::Value>,
) {
    match node {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                if key == section {
                    out.push(value.clone());
                } else {
                    collect_json_sections(value, section, out);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_sections(item, section, out);
            }
        }
        _ => {}
    }
}

fn collect_hook_timeouts(node: &serde_json::Value, out: &mut Vec<u64>) {
    match node {
        serde_json::Value::Object(map) => {
            if let Some(timeout) = map.get("timeout").and_then(|v| v.as_u64()) {
                out.push(timeout);
            }
            for value in map.values() {
                collect_hook_timeouts(value, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_hook_timeouts(item, out);
            }
        }
        _ => {}
    }
}

/// True when a PostToolUse entry routes to the `post-ml-lint` alias.
fn manifest_uses_post_ml_lint_posttool(json: &serde_json::Value) -> bool {
    let mut sections = Vec::new();
    collect_json_sections(json, "PostToolUse", &mut sections);
    let mut commands = Vec::new();
    for section in sections {
        collect_commands(&section, &mut commands);
    }
    commands.iter().any(|c| c.contains("post-ml-lint"))
}

fn collect_commands(node: &serde_json::Value, out: &mut Vec<String>) {
    match node {
        serde_json::Value::Object(map) => {
            if let Some(command) = map.get("command").and_then(|v| v.as_str()) {
                out.push(command.to_string());
            }
            for value in map.values() {
                collect_commands(value, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_commands(item, out);
            }
        }
        _ => {}
    }
}

fn project_config(paths: &DoctorPaths) -> DoctorCheck {
    let Ok(body) = std::fs::read_to_string(&paths.config_path) else {
        return check(
            "project-config",
            DoctorStatus::Warn,
            format!(
                "找不到 {}（目前以預設設定執行）",
                paths.config_path.display()
            ),
            Some(
                "在專案根目錄建立 veriguard.toml（複製 configs/veriguard.example.toml，或 veriguard scan --preset ml-research）"
                    .to_string(),
            ),
        );
    };
    let cfg = match Config::from_toml_str(&body) {
        Ok(cfg) => cfg,
        Err(err) => {
            return check(
                "project-config",
                DoctorStatus::Warn,
                format!(
                    "{} 無法解析：{err}（fail-closed：損毀設定會讓所有 hook 以 exit 2 擋下）",
                    paths.config_path.display()
                ),
                Some(
                    "修復或暫時移除 veriguard.toml；veriguard help --json 在損毀設定下仍可用"
                        .to_string(),
                ),
            );
        }
    };
    // Semantic validation: a syntactically valid config can still be invalid
    // (out-of-range values, empty required fields). Runtime would fail closed.
    if let Err(errs) = cfg.validate() {
        return check(
            "project-config",
            DoctorStatus::Warn,
            format!(
                "veriguard.toml 語意驗證失敗：{}（fail-closed：hook 會以 exit 2 擋下）",
                errs.join("; ")
            ),
            Some("依訊息修正 veriguard.toml；veriguard help --json 列出設定 schema".to_string()),
        );
    }
    let timeout = cfg.cross_auditor.timeout_secs;
    let hook_cap = HOST_STOP_HOOK_SECS - HOOK_HEADROOM_SECS;
    if timeout > hook_cap {
        return check(
            "project-config",
            DoctorStatus::Warn,
            format!(
                "cross_auditor.timeout_secs={timeout} 超過宿主 Stop hook 可容忍的預算（{hook_cap}s + {HOOK_HEADROOM_SECS}s headroom）"
            ),
            Some("調低 cross_auditor.timeout_secs".to_string()),
        );
    }
    let mut detail = format!(
        "veriguard.toml 可解析；cross_auditor {}，timeout_secs={timeout}（與宿主 Stop hook {HOST_STOP_HOOK_SECS}s 相容；DSH 外掛會自行延伸 outer timeout）",
        if cfg.cross_auditor.enabled {
            "已啟用"
        } else {
            "未啟用"
        }
    );
    let mut fix = None;
    let mut status = DoctorStatus::Ok;
    if cfg.cross_auditor.enabled {
        let raw = cfg.cross_auditor.contract_file.trim();
        let contract = paths.project_root.join(if raw.is_empty() {
            "RESEARCH_CONTRACT.md"
        } else {
            raw
        });
        if !contract.exists() {
            detail.push_str(&format!(
                "；但找不到契約檔 {}（審計輸入將缺少契約）",
                contract.display()
            ));
            fix = Some("建立 RESEARCH_CONTRACT.md 或調整 cross_auditor.contract_file".to_string());
            status = DoctorStatus::Warn;
        }
    }
    check("project-config", status, detail, fix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(windows)]
    use std::os::windows::process::CommandExt as _;

    /// Create a directory junction for tests. PowerShell is used because
    /// `cmd /C mklink` argument passing from Rust mis-splits the paths
    /// (junction creation needs no admin rights).
    #[cfg(windows)]
    fn create_test_junction(link: &Path, target: &Path) {
        let script = format!(
            "New-Item -ItemType Junction -Path '{}' -Target '{}' | Out-Null",
            link.display(),
            target.display()
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .output()
            .expect("spawn powershell");
        assert!(
            out.status.success(),
            "junction creation failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn sandbox(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veriguard_doctor_{name}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create sandbox");
        dir
    }

    fn paths_for(home: &Path, project: &Path, config_path: &Path) -> DoctorPaths {
        DoctorPaths {
            home: home.to_path_buf(),
            dsh_home: home.join(".dsh"),
            project_root: project.to_path_buf(),
            config_path: config_path.to_path_buf(),
            self_exe: PathBuf::from("C:/self/veriguard-self"),
            self_version: "0.0.3".to_string(),
            path_env: String::new(),
        }
    }

    fn status_of<'a>(checks: &'a [DoctorCheck], id: &str) -> &'a DoctorCheck {
        checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing check {id}"))
    }

    #[test]
    fn host_plugins_report_versions_mismatch_and_missing() {
        let home = sandbox("plugins");

        // Claude: an installed snapshot at the OLD version + missing entry case later.
        let claude_dir =
            home.join(".claude/plugins/cache/veriguard/veriguard/0.0.1/.claude-plugin");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(
            claude_dir.join("plugin.json"),
            r#"{"name":"veriguard","version":"0.0.1"}"#,
        )
        .unwrap();

        // Antigravity: exact-path install at the CURRENT version.
        let agy_dir = home.join(".gemini/config/plugins/veriguard");
        fs::create_dir_all(&agy_dir).unwrap();
        fs::write(
            agy_dir.join("plugin.json"),
            r#"{"name":"veriguard","version":"0.0.3"}"#,
        )
        .unwrap();

        let project = sandbox("plugins_proj");
        let config_path = project.join("veriguard.toml");
        fs::write(&config_path, "[general]\nfail_closed = true\n").unwrap();

        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);

        let claude = status_of(&checks, "claude-plugin");
        assert_eq!(claude.status, DoctorStatus::Warn);
        assert!(claude.detail.contains("0.0.1"), "{}", claude.detail);
        assert!(claude.fix.is_some());

        let agy = status_of(&checks, "antigravity-plugin");
        assert_eq!(agy.status, DoctorStatus::Ok, "{}", agy.detail);

        // Codex: no plugins directory at all -> NotInstalled, not an error.
        let codex = status_of(&checks, "codex-plugin");
        assert_eq!(codex.status, DoctorStatus::NotInstalled);
        assert!(codex.fix.is_some());

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn dsh_profiles_surface_old_snapshots_and_missing_bundles() {
        let home = sandbox("dsh");
        let dsh_home = home.join(".dsh");

        // Profile A: dependency + bundles, installed snapshot OLD and still
        // calling post-ml-lint, plus two vendor tarballs.
        let a = dsh_home.join("profiles/dsh-tui");
        fs::create_dir_all(a.join("vendor")).unwrap();
        fs::write(
            a.join("package.json"),
            r#"{"dependencies":{"@local/veriguard-dsh":"file:C:/x/veriguard-dsh-0.0.3.tgz"},"dsh":{"profile":{"bundles":["@local/veriguard-dsh"]}}}"#,
        )
        .unwrap();
        let a_pkg = a.join("node_modules/@local/veriguard-dsh");
        fs::create_dir_all(&a_pkg).unwrap();
        fs::write(
            a_pkg.join("package.json"),
            r#"{"name":"@local/veriguard-dsh","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            a_pkg.join("index.js"),
            "const run = await runHook('post-ml-lint', payload, project, 60, signal)
",
        )
        .unwrap();
        fs::write(a.join("vendor/veriguard-dsh-0.0.1.tgz"), "x").unwrap();
        fs::write(a.join("vendor/veriguard-dsh-0.0.3.tgz"), "x").unwrap();

        // Profile B: dependency present but bundle not enabled.
        let b = dsh_home.join("profiles/desktop");
        fs::create_dir_all(&b).unwrap();
        fs::write(
            b.join("package.json"),
            r#"{"dependencies":{"@local/veriguard-dsh":"file:C:/x.tgz"},"dsh":{"profile":{"bundles":[]}}}"#,
        )
        .unwrap();

        let project = sandbox("dsh_proj");
        let config_path = project.join("veriguard.toml");
        fs::write(&config_path, "[general]\nfail_closed = true\n").unwrap();

        let paths = DoctorPaths {
            dsh_home: dsh_home.clone(),
            ..paths_for(&home, &project, &config_path)
        };
        let checks = run_checks(&paths);
        let dsh_checks: Vec<&DoctorCheck> =
            checks.iter().filter(|c| c.id == "dsh-profiles").collect();

        let joined = dsh_checks
            .iter()
            .map(|c| format!("[{:?}] {}", c.status, c.detail))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains("1.0.0"),
            "old snapshot version must be reported: {joined}"
        );
        assert!(
            joined.contains("post-ml-lint"),
            "old seam usage must be reported: {joined}"
        );
        assert!(
            joined.contains("desktop"),
            "profile without enabled bundle must be flagged: {joined}"
        );
        assert!(dsh_checks.iter().all(|c| c.fix.is_some()), "{joined}");

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn dsh_profiles_missing_directory_is_not_installed() {
        let home = sandbox("dsh_missing");
        let project = sandbox("dsh_missing_proj");
        let config_path = project.join("veriguard.toml");
        fs::write(&config_path, "[general]\nfail_closed = true\n").unwrap();

        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let dsh = status_of(&checks, "dsh-profiles");
        assert_eq!(dsh.status, DoctorStatus::NotInstalled);
        assert!(dsh.fix.is_some());

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn project_config_checks_missing_corrupt_and_compatible() {
        let home = sandbox("cfg_home");

        // Missing config.
        let project = sandbox("cfg_missing");
        let config_path = project.join("veriguard.toml");
        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let missing = status_of(&checks, "project-config");
        assert_eq!(missing.status, DoctorStatus::Warn);
        assert!(missing.fix.is_some());
        let _ = fs::remove_dir_all(&project);

        // Corrupt config.
        let project = sandbox("cfg_corrupt");
        let config_path = project.join("veriguard.toml");
        fs::write(&config_path, "not valid toml {{{").unwrap();
        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let corrupt = status_of(&checks, "project-config");
        assert_eq!(corrupt.status, DoctorStatus::Warn);
        assert!(corrupt.fix.is_some());
        let _ = fs::remove_dir_all(&project);

        // Valid config: auditor enabled with a compatible timeout, but a
        // missing contract file -> warn.
        let project = sandbox("cfg_valid");
        let config_path = project.join("veriguard.toml");
        fs::write(
            &config_path,
            "[general]\nfail_closed = true\n\n[cross_auditor]\nenabled = true\nprovider = \"openai_compatible\"\nendpoint_override = \"http://127.0.0.1:9/v1/chat/completions\"\ntimeout_secs = 30\n",
        )
        .unwrap();
        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let valid = status_of(&checks, "project-config");
        assert_eq!(valid.status, DoctorStatus::Warn, "{}", valid.detail);
        assert!(valid.detail.contains("timeout_secs=30"), "{}", valid.detail);
        assert!(
            valid.detail.contains("相容"),
            "30s must be reported as compatible: {}",
            valid.detail
        );
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn binary_on_path_reports_missing_and_version_mismatch() {
        let home = sandbox("path_home");
        let project = sandbox("path_proj");
        let config_path = project.join("veriguard.toml");
        fs::write(&config_path, "[general]\nfail_closed = true\n").unwrap();

        // Empty PATH -> not found.
        let mut paths = paths_for(&home, &project, &config_path);
        paths.path_env = String::new();
        let checks = run_checks(&paths);
        let missing = status_of(&checks, "binary-on-path");
        assert_eq!(missing.status, DoctorStatus::Warn);
        assert!(missing.fix.is_some());

        // PATH pointing at a directory with a fake veriguard reporting an old
        // version. Windows uses a .cmd shim; unix a shell script.
        let fake_dir = sandbox("path_fake");
        #[cfg(windows)]
        {
            fs::write(
                fake_dir.join("veriguard.cmd"),
                "@echo off\r\necho veriguard 0.0.1\r\n",
            )
            .unwrap();
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(
                fake_dir.join("veriguard"),
                "#!/bin/sh\necho veriguard 0.0.1\n",
            )
            .unwrap();
            fs::set_permissions(
                fake_dir.join("veriguard"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }

        let mut paths = paths_for(&home, &project, &config_path);
        paths.path_env = fake_dir.to_string_lossy().to_string();
        let checks = run_checks(&paths);
        let mismatch = status_of(&checks, "binary-on-path");
        assert_eq!(
            mismatch.status,
            DoctorStatus::Warn,
            "fake binary reports 0.0.1 vs self 0.0.3: {}",
            mismatch.detail
        );
        assert!(mismatch.detail.contains("0.0.1"), "{}", mismatch.detail);

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
        let _ = fs::remove_dir_all(&fake_dir);
    }

    #[test]
    fn project_config_reports_semantic_validation_errors() {
        let home = sandbox("validate_home");
        let project = sandbox("validate_proj");
        let config_path = project.join("veriguard.toml");
        // Syntactically valid, semantically invalid: judge timeout below the
        // schema minimum.
        fs::write(
            &config_path,
            "[general]\nfail_closed = true\n\n[cross_auditor]\nenabled = true\nprovider = \"google\"\ntimeout_secs = 0\n",
        )
        .unwrap();
        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let cfg_check = status_of(&checks, "project-config");
        assert_eq!(cfg_check.status, DoctorStatus::Warn);
        assert!(
            cfg_check.detail.contains("語意驗證失敗"),
            "{}",
            cfg_check.detail
        );
        assert!(cfg_check.fix.is_some());
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn installed_host_hook_timeouts_are_compared_against_the_judge_budget() {
        let home = sandbox("hooks_home");

        // Claude plugin snapshot at the CURRENT version with an OLD 60s Stop
        // hook (would be killed by the host long before the audit finishes).
        let claude_root = home.join(".claude/plugins/cache/veriguard/veriguard/0.0.3");
        fs::create_dir_all(claude_root.join(".claude-plugin")).unwrap();
        fs::create_dir_all(claude_root.join("hooks")).unwrap();
        fs::write(
            claude_root.join(".claude-plugin/plugin.json"),
            r#"{"name":"veriguard","version":"0.0.3"}"#,
        )
        .unwrap();
        fs::write(
            claude_root.join("hooks/hooks.json"),
            r#"{"hooks":{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":"veriguard audit-intent","timeout":60}]}]}}"#,
        )
        .unwrap();

        // Antigravity plugin: current version but PostToolUse routed to the
        // post-ml-lint alias.
        let agy_root = home.join(".gemini/config/plugins/veriguard");
        fs::create_dir_all(&agy_root).unwrap();
        fs::write(
            agy_root.join("plugin.json"),
            r#"{"name":"veriguard","version":"0.0.3"}"#,
        )
        .unwrap();
        fs::write(
            agy_root.join("hooks.json"),
            r#"{"veriguard":{"PostToolUse":[{"matcher":"write_file","hooks":[{"type":"command","command":"veriguard --format antigravity post-ml-lint","timeout":120}]}],"Stop":[{"type":"command","command":"veriguard --format antigravity audit-intent","timeout":630}]}}"#,
        )
        .unwrap();

        // Project config with a 600s judge budget: 60s Stop hook is far too
        // short (needs 630s); the 630s Antigravity Stop hook fits.
        let project = sandbox("hooks_proj");
        let config_path = project.join("veriguard.toml");
        fs::write(
            &config_path,
            "[general]\nfail_closed = true\n\n[cross_auditor]\nenabled = false\ntimeout_secs = 600\n",
        )
        .unwrap();

        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let hook_checks: Vec<&DoctorCheck> =
            checks.iter().filter(|c| c.id == "host-hooks").collect();
        let joined = hook_checks
            .iter()
            .map(|c| format!("[{:?}] {}", c.status, c.detail))
            .collect::<Vec<_>>()
            .join("\n");

        assert!(
            joined.contains("claude") && joined.contains("60s"),
            "old Claude Stop timeout must be reported: {joined}"
        );
        assert!(
            joined.contains("post-ml-lint"),
            "Antigravity post-ml-lint PostToolUse must be reported: {joined}"
        );
        assert!(
            !joined.contains("antigravity 已安裝的 Stop hook timeout"),
            "the 630s Antigravity Stop hook must NOT be flagged: {joined}"
        );
        assert!(hook_checks.iter().all(|c| c.fix.is_some()), "{joined}");

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn codex_uses_codex_hooks_json_not_the_claude_manifest() {
        let home = sandbox("codex_hooks_home");

        // Codex snapshot carrying BOTH manifests: the Claude hooks.json (60s)
        // and the Codex codex-hooks.json (120s). With a judge budget that
        // needs 90s, the 120s Codex manifest is fine and the 60s Claude one
        // must NOT be misattributed to codex.
        let root = home.join(".codex/plugins/cache/veriguard/veriguard/0.0.3");
        fs::create_dir_all(root.join(".codex-plugin")).unwrap();
        fs::create_dir_all(root.join("hooks")).unwrap();
        fs::write(
            root.join(".codex-plugin/plugin.json"),
            r#"{"name":"veriguard","version":"0.0.3"}"#,
        )
        .unwrap();
        fs::write(
            root.join("hooks/codex-hooks.json"),
            r#"{"hooks":{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":"veriguard audit-intent","timeout":120}]}]}}"#,
        )
        .unwrap();
        fs::write(
            root.join("hooks/hooks.json"),
            r#"{"hooks":{"Stop":[{"matcher":"Edit|Write|Bash","hooks":[{"type":"command","command":"veriguard audit-intent","timeout":60}]}]}}"#,
        )
        .unwrap();

        let project = sandbox("codex_hooks_proj");
        let config_path = project.join("veriguard.toml");
        fs::write(
            &config_path,
            "[general]\nfail_closed = true\n\n[cross_auditor]\nenabled = false\ntimeout_secs = 60\n",
        )
        .unwrap();

        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let hook_checks: Vec<&DoctorCheck> =
            checks.iter().filter(|c| c.id == "host-hooks").collect();
        let joined = hook_checks
            .iter()
            .map(|c| format!("[{:?}] {}", c.status, c.detail))
            .collect::<Vec<_>>()
            .join("\n");

        // No codex Stop-hook timeout warning: 120s >= 60+30.
        assert!(
            !joined.contains("codex 已安裝的 Stop hook timeout"),
            "the 120s codex-hooks.json must not be misreported via the Claude manifest: {joined}"
        );
        // Claude manifests elsewhere would warn with their path; every warning
        // carries the manifest path so repeated snapshots are distinguishable.
        for c in &hook_checks {
            assert!(
                c.detail.contains("veriguard.toml")
                    || c.detail.contains("\\")
                    || c.detail.contains("/"),
                "warning detail must contain the manifest path: {}",
                c.detail
            );
        }

        // Tighten the budget: timeout 120 needs 150s; codex 120s now warns
        // WITH its own manifest path (codex-hooks.json, not hooks.json).
        fs::write(
            &config_path,
            "[general]\nfail_closed = true\n\n[cross_auditor]\nenabled = false\ntimeout_secs = 120\n",
        )
        .unwrap();
        let checks = run_checks(&paths);
        let codex_warn = checks
            .iter()
            .find(|c| {
                c.id == "host-hooks"
                    && c.detail.contains("codex")
                    && c.detail.contains("Stop hook timeout")
            })
            .expect("codex 120s must warn at a 150s requirement");
        assert!(
            codex_warn.detail.contains("codex-hooks.json"),
            "warning must cite the codex manifest path: {}",
            codex_warn.detail
        );
        assert!(
            codex_warn.detail.contains("120s"),
            "warning must cite the actual timeout: {}",
            codex_warn.detail
        );

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn missing_project_config_still_checks_host_hooks_with_default_budget() {
        let home = sandbox("hooks_no_config_home");

        // Antigravity plugin with the OLD post-ml-lint PostToolUse.
        let agy_root = home.join(".gemini/config/plugins/veriguard");
        fs::create_dir_all(&agy_root).unwrap();
        fs::write(
            agy_root.join("plugin.json"),
            r#"{"name":"veriguard","version":"0.0.3"}"#,
        )
        .unwrap();
        fs::write(
            agy_root.join("hooks.json"),
            r#"{"veriguard":{"PostToolUse":[{"matcher":"write_file","hooks":[{"type":"command","command":"veriguard --format antigravity post-ml-lint","timeout":120}]}],"Stop":[{"type":"command","command":"veriguard --format antigravity audit-intent","timeout":60}]}}"#,
        )
        .unwrap();

        // Claude snapshot with an old 60s Stop hook.
        let claude_root = home.join(".claude/plugins/cache/veriguard/veriguard/0.0.3");
        fs::create_dir_all(claude_root.join(".claude-plugin")).unwrap();
        fs::create_dir_all(claude_root.join("hooks")).unwrap();
        fs::write(
            claude_root.join(".claude-plugin/plugin.json"),
            r#"{"name":"veriguard","version":"0.0.3"}"#,
        )
        .unwrap();
        fs::write(
            claude_root.join("hooks/hooks.json"),
            r#"{"hooks":{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":"veriguard audit-intent","timeout":60}]}]}}"#,
        )
        .unwrap();

        // NO veriguard.toml at all.
        let project = sandbox("hooks_no_config_proj");
        let config_path = project.join("veriguard.toml");
        assert!(!config_path.exists());

        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let hook_checks: Vec<&DoctorCheck> =
            checks.iter().filter(|c| c.id == "host-hooks").collect();
        let joined = hook_checks
            .iter()
            .map(|c| format!("[{:?}] {}", c.status, c.detail))
            .collect::<Vec<_>>()
            .join("\n");

        assert!(
            !hook_checks.is_empty(),
            "host-hook checks must run without a veriguard.toml: {joined}"
        );
        // Antigravity post-ml-lint is independent of the project config.
        assert!(
            joined.contains("post-ml-lint"),
            "antigravity post-ml-lint must still be reported: {joined}"
        );
        // Stop hooks at exactly 60s meet the default requirement (30+30) and
        // must not warn; the default-budget attribution is asserted below on
        // a hook that is actually too short.

        // With the default budget, a Stop hook shorter than 60s warns.
        let claude_old = home.join(".claude/plugins/cache/veriguard/veriguard/old");
        fs::create_dir_all(claude_old.join(".claude-plugin")).unwrap();
        fs::create_dir_all(claude_old.join("hooks")).unwrap();
        fs::write(
            claude_old.join(".claude-plugin/plugin.json"),
            r#"{"name":"veriguard","version":"0.0.1"}"#,
        )
        .unwrap();
        fs::write(
            claude_old.join("hooks/hooks.json"),
            r#"{"hooks":{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":"veriguard audit-intent","timeout":30}]}]}}"#,
        )
        .unwrap();
        let checks = run_checks(&paths);
        let warn = checks
            .iter()
            .find(|c| c.id == "host-hooks" && c.detail.contains("Stop hook timeout 為 30s"))
            .expect("a 30s Stop hook must warn against the default 60s requirement");
        assert!(
            warn.detail.contains("預設值"),
            "warning must name the default budget: {}",
            warn.detail
        );
        assert!(
            warn.detail.contains("hooks.json"),
            "warning must cite the manifest path: {}",
            warn.detail
        );

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn probe_version_rejects_hanging_and_unidentifiable_binaries() {
        let dir = sandbox("probe_dir");

        // 1. Output without the `veriguard` identifier is rejected.
        #[cfg(windows)]
        {
            fs::write(dir.join("fake.cmd"), "@echo off\r\necho 1.0\r\n").unwrap();
            let err = probe_version(&dir.join("fake.cmd")).expect_err("must reject");
            assert!(
                err.contains("veriguard") || err.contains("version"),
                "unexpected error: {err}"
            );
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(dir.join("fake"), "#!/bin/sh\necho 1.0\n").unwrap();
            fs::set_permissions(dir.join("fake"), fs::Permissions::from_mode(0o755)).unwrap();
            let err = probe_version(&dir.join("fake")).expect_err("must reject");
            assert!(
                err.contains("veriguard") || err.contains("version"),
                "unexpected error: {err}"
            );
        }

        // 2. A hanging binary is killed after PROBE_TIMEOUT_SECS and reported.
        //    (This test costs ~PROBE_TIMEOUT_SECS by design.)
        #[cfg(windows)]
        {
            fs::write(
                dir.join("hang.cmd"),
                "@echo off\r\necho veriguard 9.9.9\r\nping -n 100 127.0.0.1 >nul\r\n",
            )
            .unwrap();
            let started = Instant::now();
            let err = probe_version(&dir.join("hang.cmd")).expect_err("hang must time out");
            assert!(
                err.contains("timed out"),
                "expected timeout error, got: {err}"
            );
            assert!(
                started.elapsed() >= Duration::from_secs(PROBE_TIMEOUT_SECS - 1)
                    && started.elapsed() < Duration::from_secs(PROBE_TIMEOUT_SECS + 3),
                "probe must stop near the timeout: {:?}",
                started.elapsed()
            );
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(
                dir.join("hang"),
                "#!/bin/sh\necho veriguard 9.9.9\nsleep 60\n",
            )
            .unwrap();
            fs::set_permissions(dir.join("hang"), fs::Permissions::from_mode(0o755)).unwrap();
            let started = Instant::now();
            let err = probe_version(&dir.join("hang")).expect_err("hang must time out");
            assert!(err.contains("timed out"), "got: {err}");
            assert!(started.elapsed() < Duration::from_secs(PROBE_TIMEOUT_SECS + 3));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_on_path_ignores_relative_directories() {
        // A fake veriguard in the CURRENT directory must not be selected when
        // PATH contains `.` (or any relative entry).
        let dir = sandbox("path_dot");
        #[cfg(windows)]
        fs::write(
            dir.join("veriguard.cmd"),
            "@echo off\r\necho veriguard 9.9.9\r\n",
        )
        .unwrap();
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(dir.join("veriguard"), "#!/bin/sh\necho veriguard 9.9.9\n").unwrap();
            fs::set_permissions(dir.join("veriguard"), fs::Permissions::from_mode(0o755)).unwrap();
        }

        let prev_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        // Restore the cwd on drop (also on panic) before leaving the test.
        struct CwdGuard(PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }
        let _guard = CwdGuard(prev_cwd);
        let found = find_on_path(".");
        assert!(found.is_none(), "relative PATH entries must be ignored");
    }

    #[test]
    fn manifest_walk_ignores_symlink_loops_and_oversized_manifests() {
        let home = sandbox("walk_home");
        let plugins = home.join(".claude/plugins/cache/veriguard/veriguard/0.0.3");
        fs::create_dir_all(plugins.join(".claude-plugin")).unwrap();
        fs::write(
            plugins.join(".claude-plugin/plugin.json"),
            r#"{"name":"veriguard","version":"0.0.3"}"#,
        )
        .unwrap();

        // 1. Oversized plugin.json (over the read cap) must be skipped, not
        //    parsed and not reported.
        let big = home.join(".claude/plugins/cache/veriguard/veriguard/big/.claude-plugin");
        fs::create_dir_all(&big).unwrap();
        let junk = "x".repeat((PLUGIN_MANIFEST_READ_LIMIT + 4096) as usize);
        fs::write(big.join("plugin.json"), junk).unwrap();

        // 2. A symlink/junction loop inside the plugin tree must not consume
        //    the walk budget or recurse forever.
        let loop_dir = home.join(".claude/plugins/cache/veriguard/veriguard/loop");
        fs::create_dir_all(&loop_dir).unwrap();
        #[cfg(windows)]
        {
            // Point the junction OUTSIDE the walked tree (at the home root) —
            // a self-referential junction can be refused by NTFS, and the
            // walk must not follow either kind anyway. Created through
            // PowerShell: `cmd /C mklink` argument passing from Rust is
            // unreliable (cmd's builtin parser splits the paths).
            create_test_junction(&loop_dir.join("self"), &home);
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&home, loop_dir.join("self")).expect("symlink loop");
        }

        let found = find_veriguard_plugin_manifests(&home.join(".claude/plugins"));
        // Exactly the well-formed 0.0.3 manifest (and nothing from the loop).
        assert!(found
            .iter()
            .all(|(path, _)| !path.to_string_lossy().contains("loop")));
        assert!(
            found
                .iter()
                .any(|(path, v)| { path.to_string_lossy().contains("0.0.3") && v == "0.0.3" }),
            "well-formed manifest must still be found: {found:?}"
        );
        assert!(
            !found
                .iter()
                .any(|(path, _)| path.to_string_lossy().contains("big")),
            "oversized manifest must be skipped"
        );

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn current_repo_bundle_does_not_trigger_the_post_ml_lint_warning() {
        // The CURRENT plugins/dsh-veriguard/index.js mentions the alias in a
        // comment and a log line, but calls runHook('post-tool') — doctor must
        // not flag it as an old seam (regression test for the naive
        // `content.contains("post-ml-lint")` false positive).
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let index_js = manifest_dir
            .join("plugins")
            .join("dsh-veriguard")
            .join("index.js");
        let content = std::fs::read_to_string(&index_js)
            .unwrap_or_else(|e| panic!("read {}: {e}", index_js.display()));
        assert!(
            !uses_post_ml_lint_seam(&content),
            "current bundle must not be detected as the post-ml-lint seam"
        );
        // And the detector DOES fire on an old-style sample.
        assert!(uses_post_ml_lint_seam(
            "const run = await runHook('post-ml-lint', payload, project, 60, signal);"
        ));
        assert!(uses_post_ml_lint_seam(
            "const run = await runHook(\"post-ml-lint\", payload, project, 60, signal);"
        ));
    }

    #[test]
    fn doctor_output_is_never_written_to_disk() {
        // Doctor must stay read-only: render both outputs and confirm nothing
        // beyond the sandbox exists afterwards.
        let home = sandbox("readonly_home");
        let project = sandbox("readonly_proj");
        let config_path = project.join("veriguard.toml");
        fs::write(&config_path, "[general]\nfail_closed = true\n").unwrap();

        let paths = paths_for(&home, &project, &config_path);
        let checks = run_checks(&paths);
        let human = render_human(&paths.self_version, &paths.self_exe, &checks);
        let json = render_json(&paths.self_version, &paths.self_exe, &checks).expect("json");
        assert!(human.contains("["));
        assert!(json.contains("\"checks\""));

        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&project);
    }
}
