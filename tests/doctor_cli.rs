//! Black-box CLI contract for `veriguard doctor`.
//!
//! Doctor must run BEFORE `Config::load` (like `help`): a corrupt
//! `veriguard.toml` is exactly what it has to diagnose, and per SPEC §11 the
//! exit code stays 0 unless the diagnostics themselves cannot run.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn veriguard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_veriguard")
}

fn unique_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "veriguard_doctor_cli_{name}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).expect("create sandbox dir");
    dir
}

#[test]
fn doctor_runs_before_config_load_on_a_corrupt_config() {
    let project = unique_dir("corrupt");
    fs::write(project.join("veriguard.toml"), "not valid toml = = =").expect("seed corrupt toml");

    let out = Command::new(veriguard_bin())
        .arg("--project-root")
        .arg(&project)
        .args(["doctor", "--json"])
        .output()
        .expect("run veriguard doctor --json");
    assert_eq!(
        out.status.code(),
        Some(0),
        "doctor must exit 0 on a corrupt config: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("doctor --json must print JSON");
    let project_check = parsed["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "project-config")
        .expect("project-config check must be present");
    assert_eq!(
        project_check["status"], "warn",
        "a corrupt config must be reported as warn: {project_check}"
    );
    assert!(
        project_check["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("無法解析"),
        "detail must explain the parse failure: {project_check}"
    );

    // Human output works too and stays exit 0.
    let human = Command::new(veriguard_bin())
        .arg("--project-root")
        .arg(&project)
        .arg("doctor")
        .output()
        .expect("run veriguard doctor");
    assert_eq!(human.status.code(), Some(0));
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("project-config"), "{text}");

    let _ = fs::remove_dir_all(&project);
}

#[test]
fn doctor_reports_a_valid_project_as_ok_and_never_writes_files() {
    let project = unique_dir("valid");
    fs::write(
        project.join("veriguard.toml"),
        "[general]\nfail_closed = true\n\n[cross_auditor]\nenabled = false\ntimeout_secs = 30\n",
    )
    .expect("seed valid config");
    let before: Vec<(PathBuf, u64)> = walk_sizes(&project);

    let out = Command::new(veriguard_bin())
        .arg("--project-root")
        .arg(&project)
        .args(["doctor", "--json"])
        .output()
        .expect("run veriguard doctor --json");
    assert_eq!(out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("json");
    let project_check = parsed["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "project-config")
        .expect("project-config check");
    assert_eq!(project_check["status"], "ok", "{project_check}");

    // Read-only contract: nothing may appear or change in the project dir.
    let after = walk_sizes(&project);
    assert_eq!(before, after, "doctor must not write any file");

    let _ = fs::remove_dir_all(&project);
}

fn walk_sizes(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk_sizes(&path));
        } else {
            out.push((path.clone(), path.metadata().map(|m| m.len()).unwrap_or(0)));
        }
    }
    out.sort();
    out
}
