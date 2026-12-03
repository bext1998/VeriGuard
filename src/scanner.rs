use crate::config::{DefaultTier, DelegatedRule, ProtectionRule, Tier};
use crate::Result;

use serde::{Deserialize, Serialize};

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Directories skipped during scanning (same budget-friendly list as the vault baseline).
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

/// Maximum number of files visited per scan.
const MAX_SCAN_FILES: usize = 20_000;

/// A tier suggestion produced by the project scan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Suggestion {
    /// Glob pattern(s) to add to `[[protection.rules]].paths`.
    pub paths: Vec<String>,
    /// What was detected (e.g., "directory exists", "12 files matching *golden*").
    pub kind: String,
    pub recommended_tier: Tier,
    pub allow_single_grant: Option<bool>,
    /// Human-readable rationale shown in the UI / CLI checklist.
    pub reason: String,
}

/// Result of scanning one project.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ScanResult {
    pub project_root: String,
    pub suggestions: Vec<Suggestion>,
    /// Paths that hit the mandatory floor; shown for awareness, not editable.
    pub floor_notes: Vec<String>,
}

fn should_skip_dir(name: &str) -> bool {
    SKIP_DIRS.contains(&name)
}

/// Scan the project tree and propose a tiered protection checklist tailored to
/// what actually exists (golden files, snapshots, predictions, eval/test trees,
/// spec & config files). Existing `veriguard.toml` rules are not duplicated.
pub fn scan_project(project_root: &Path) -> Result<ScanResult> {
    let mut result = ScanResult {
        project_root: project_root.display().to_string(),
        ..Default::default()
    };

    let mut all_rel_paths: Vec<String> = Vec::new();
    let mut dir_names: BTreeSet<String> = BTreeSet::new();
    let mut file_count = 0usize;

    let root_norm = crate::policy::normalize_lexical(project_root);
    let git_files = list_git_files(project_root);
    if let Some(git_rel) = &git_files {
        for rel in git_rel {
            file_count += 1;
            if file_count > MAX_SCAN_FILES {
                break;
            }
            for part in rel.split('/') {
                dir_names.insert(part.to_string());
            }
            all_rel_paths.push(rel.clone());
        }
    } else {
        walk(
            project_root,
            &root_norm,
            &mut all_rel_paths,
            &mut dir_names,
            &mut file_count,
        )?;
    }

    let existing: BTreeSet<&str> = all_rel_paths.iter().map(String::as_str).collect();
    let has_dir = |name: &str| dir_names.contains(name);

    let top_level_file = |name: &str| existing.contains(name);

    // 1. Eval / test / benchmark / raw-data trees — only when they exist.
    for (dir, tier, reason) in [
        (
            "eval",
            Tier::Locked,
            "評估目錄存在：保護評估程式與指標避免被改寫美化",
        ),
        (
            "benchmarks",
            Tier::Locked,
            "benchmark 目錄存在：保護基準測試避免被動手腳",
        ),
        (
            "data/raw",
            Tier::Locked,
            "原始資料目錄存在：保護不可再生的 raw data",
        ),
        (
            "tests",
            Tier::Locked,
            "測試目錄存在：保護測試避免被改成恆真斷言",
        ),
    ] {
        if has_dir(dir) || existing.iter().any(|p| p.starts_with(&format!("{dir}/"))) {
            result.suggestions.push(Suggestion {
                paths: vec![format!("{dir}/**")],
                kind: format!("directory exists: {dir}/"),
                recommended_tier: tier,
                allow_single_grant: None,
                reason: reason.to_string(),
            });
        }
    }

    // 2. Golden / snapshot / baseline / expected files.
    let mut golden_hits: Vec<String> = Vec::new();
    let mut prediction_hits: Vec<String> = Vec::new();
    for rel in &all_rel_paths {
        let lower = rel.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or("");
        let stem = name.rsplit('.').nth(1).unwrap_or(name);
        if name.contains("golden")
            || name.contains("baseline")
            || name.contains("expected")
            || name.contains("snapshot")
            || stem == "snap"
        {
            golden_hits.push(rel.clone());
        } else if name.contains("prediction") || name.starts_with("pred_") {
            prediction_hits.push(rel.clone());
        }
    }
    if !golden_hits.is_empty() {
        result.suggestions.push(Suggestion {
            paths: vec![grouped_glob(&golden_hits)],
            kind: format!(
                "{} file(s) matching golden/baseline/expected/snapshot",
                golden_hits.len()
            ),
            recommended_tier: Tier::Locked,
            allow_single_grant: None,
            reason: "偵測到 golden／快照／基準檔：預設鎖死，避免評估基準被漂移".to_string(),
        });
    }
    if !prediction_hits.is_empty() {
        result.suggestions.push(Suggestion {
            paths: vec![grouped_glob(&prediction_hits)],
            kind: format!(
                "{} file(s) matching prediction/pred_*",
                prediction_hits.len()
            ),
            recommended_tier: Tier::Audit,
            allow_single_grant: None,
            reason: "偵測到預測輸出檔：建議只記錄寫入（audit），保留可重跑彈性".to_string(),
        });
    }

    // 3. Spec & config files.
    if top_level_file("RESEARCH_CONTRACT.md") || has_dir(".claude") || has_dir(".codex") {
        result.suggestions.push(Suggestion {
            paths: vec!["RESEARCH_CONTRACT.md".to_string()],
            kind: "research contract".to_string(),
            recommended_tier: Tier::Locked,
            allow_single_grant: None,
            reason: "研究契約：鎖死，避免代理自行改寫承諾條款".to_string(),
        });
    }
    if top_level_file("AGENTS.md") || top_level_file("CLAUDE.md") {
        let mut paths = Vec::new();
        if top_level_file("AGENTS.md") {
            paths.push("AGENTS.md".to_string());
        }
        if top_level_file("CLAUDE.md") {
            paths.push("CLAUDE.md".to_string());
        }
        result.suggestions.push(Suggestion {
            paths,
            kind: "spec / instruction files".to_string(),
            recommended_tier: Tier::Confirm,
            allow_single_grant: None,
            reason: "規範檔：修改需人工確認（confirm），同意後單次放行".to_string(),
        });
    }
    if has_dir(".claude") {
        result.suggestions.push(Suggestion {
            paths: vec![".claude/settings.json".to_string()],
            kind: "agent settings file".to_string(),
            recommended_tier: Tier::Confirm,
            allow_single_grant: None,
            reason: "設定檔：修改需人工確認（confirm）；既有 [immutable] 規則會自動升級為本設定"
                .to_string(),
        });
    }

    // 4. Known project self-guards to delegate (e.g., a hash-locked tier1 snapshot).
    for rel in &all_rel_paths {
        let lower = rel.to_ascii_lowercase();
        if lower.contains("tier1_snapshot") || lower.contains("integrity") {
            result.suggestions.push(Suggestion {
                paths: vec![rel.clone()],
                kind: "project self-guard file".to_string(),
                recommended_tier: Tier::Audit,
                allow_single_grant: None,
                reason: format!(
                    "{rel} 看起來已由專案自身的完整性檢查鎖定；可改列入 [[protection.delegated]] 避免重複擋（請確認後自行填 guard 欄位）"
                ),
            });
        }
    }

    // 5. Awareness notes for the mandatory floor (not user-editable).
    result.floor_notes = vec![
        "~/.claude/**（全域 agent 設定）",
        "~/.codex/**（全域 agent 設定）",
        ".codex/hooks.json（本機 hook 設定）",
        ".git/hooks/**（git hooks）",
        "veriguard.toml（政策檔本身）",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    Ok(result)
}

/// Group up to a few concrete paths into one suggestion glob list.
fn grouped_glob(paths: &[String]) -> String {
    if paths.len() <= 4 {
        return paths.join(", ");
    }
    // Fall back to the common directory glob when the list is long.
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    for p in paths {
        if let Some(dir) = Path::new(p).parent().and_then(|d| d.to_str()) {
            dirs.insert(dir.replace('\\', "/"));
        }
    }
    if dirs.len() == 1 {
        let dir = dirs.iter().next().unwrap();
        format!("{dir}/**")
    } else {
        dirs.iter()
            .take(4)
            .map(|d| format!("{d}/**"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn list_git_files(project_root: &Path) -> Option<Vec<String>> {
    let output = std::process::Command::new("git")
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
    Some(
        output
            .stdout
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
    )
}

fn walk(
    dir: &Path,
    root: &Path,
    files: &mut Vec<String>,
    dirs: &mut BTreeSet<String>,
    count: &mut usize,
) -> Result<()> {
    if *count > MAX_SCAN_FILES {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        if *count > MAX_SCAN_FILES {
            return Ok(());
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            dirs.insert(name.clone());
            if should_skip_dir(&name) {
                continue;
            }
            walk(&path, root, files, dirs, count)?;
        } else if meta.is_file() {
            *count += 1;
            if let Ok(rel) = path.strip_prefix(root) {
                files.push(crate::policy::to_forward_slash(rel));
            }
        }
    }
    Ok(())
}

/// Apply selected suggestions into `veriguard.toml`, merging with existing
/// `[[protection.rules]]` without duplicating identical (paths, tier) pairs.
pub fn apply_suggestions(config: &mut crate::config::Config, suggestions: &[Suggestion]) -> usize {
    let mut applied = 0usize;
    for s in suggestions {
        let exists = config.protection.rules.iter().any(|r| {
            r.tier == s.recommended_tier && r.paths.iter().any(|p| s.paths.iter().any(|sp| sp == p))
        });
        if exists {
            continue;
        }
        config.protection.rules.push(ProtectionRule {
            paths: s.paths.clone(),
            tier: s.recommended_tier,
            allow_single_grant: s.allow_single_grant,
            allow_agent_self_grant: false,
            note: Some(format!("scanner: {}", s.kind)),
        });
        applied += 1;
    }
    applied
}

/// Delegated-rule helper for the UI/CLI: build a `DelegatedRule` from raw fields.
pub fn make_delegated_rule(
    paths: Vec<String>,
    guard: Option<String>,
    note: Option<String>,
) -> DelegatedRule {
    DelegatedRule { paths, guard, note }
}

/// Tailor a freshly scaffolded config to the project: merge scan suggestions
/// into `[[protection.rules]]` and drop generic template patterns from
/// `[immutable].paths` when the target does not exist in the project (or is
/// already covered by an explicit tier rule). Global `~` patterns and the
/// policy file itself are always kept.
pub fn tailor_config_to_project(
    config: &mut crate::config::Config,
    project_root: &Path,
    suggestions: &[Suggestion],
) -> usize {
    let applied = apply_suggestions(config, suggestions);

    let mut kept = Vec::new();
    for pattern in &config.immutable.paths {
        let pat = pattern.trim();
        if pat.is_empty() || pat.starts_with('~') || pat == "veriguard.toml" {
            kept.push(pat.to_string());
            continue;
        }
        if covered_by_rules(&config.protection.rules, pat) {
            continue;
        }
        if pattern_exists_in_project(pat, project_root) {
            kept.push(pat.to_string());
        }
    }
    config.immutable.paths = kept;
    applied
}

fn covered_by_rules(rules: &[ProtectionRule], pattern: &str) -> bool {
    rules
        .iter()
        .any(|r| r.paths.iter().any(|p| p.trim() == pattern))
}

fn pattern_exists_in_project(pattern: &str, project_root: &Path) -> bool {
    if let Some(dir) = pattern.strip_suffix("/**") {
        return project_root.join(dir).exists();
    }
    if pattern.contains('*') {
        // Conservative: keep glob patterns we cannot statically resolve.
        return true;
    }
    project_root.join(pattern).exists()
}

/// Render the scan result as a human-readable checklist (CLI output).
pub fn render_checklist(scan: &ScanResult) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "VeriGuard 專案掃描：{}（偵測到 {} 項建議）\n\n",
        scan.project_root,
        scan.suggestions.len()
    ));
    for (idx, s) in scan.suggestions.iter().enumerate() {
        let tier = match s.recommended_tier {
            Tier::Locked => "locked（封死）",
            Tier::Confirm => "confirm（需確認）",
            Tier::Audit => "audit（只記錄）",
        };
        out.push_str(&format!(
            "{}. [{}] {}\n   證據: {}\n   建議 tier: {}\n   原因: {}\n\n",
            idx + 1,
            s.paths.join(", "),
            s.kind,
            "",
            tier,
            s.reason
        ));
    }
    if scan.suggestions.is_empty() {
        out.push_str("（未偵測到需要保護的專案檔案；核心信任邊界仍由 mandatory floor 保護）\n");
    }
    out.push_str(&format!(
        "Mandatory floor（恆為 locked，不可降級）：\n  - {}\n",
        scan.floor_notes.join("\n  - ")
    ));
    let _ = DefaultTier::None;
    out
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
            "veriguard_scan_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_detects_existing_trees_and_skips_missing_templates() {
        let project = temp_dir("trees");
        fs::create_dir_all(project.join("eval")).unwrap();
        fs::create_dir_all(project.join(".claude")).unwrap();
        fs::create_dir_all(project.join("src")).unwrap();
        fs::write(project.join("eval/metrics.py"), "x").unwrap();
        fs::create_dir_all(project.join("data")).unwrap();
        fs::write(project.join("data/tier1_snapshot.json"), "{}").unwrap();
        fs::write(project.join("AGENTS.md"), "spec").unwrap();
        // No tests/ or benchmarks/ dirs on purpose.

        let scan = scan_project(&project).unwrap();
        let suggested: Vec<String> = scan
            .suggestions
            .iter()
            .flat_map(|s| s.paths.iter().cloned())
            .collect();

        assert!(suggested.iter().any(|p| p == "eval/**"));
        assert!(!suggested.iter().any(|p| p == "tests/**"));
        assert!(!suggested.iter().any(|p| p == "benchmarks/**"));
        assert!(suggested.iter().any(|p| p == "AGENTS.md"));
        assert!(scan
            .suggestions
            .iter()
            .any(|s| s.paths.iter().any(|p| p.contains("tier1_snapshot"))));
        assert_eq!(scan.floor_notes.len(), 5);

        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn golden_and_prediction_files_are_classified() {
        let project = temp_dir("golden");
        fs::create_dir_all(project.join("results")).unwrap();
        fs::write(project.join("results/golden_accuracy.json"), "0.9").unwrap();
        fs::write(project.join("results/pred_run1.csv"), "a\n").unwrap();

        let scan = scan_project(&project).unwrap();
        let has_golden = scan
            .suggestions
            .iter()
            .any(|s| s.recommended_tier == Tier::Locked && s.kind.contains("golden"));
        let has_pred = scan
            .suggestions
            .iter()
            .any(|s| s.recommended_tier == Tier::Audit && s.kind.contains("prediction"));
        assert!(has_golden, "expected golden suggestion");
        assert!(has_pred, "expected prediction suggestion");

        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn tailor_config_to_project_drops_missing_templates() {
        let project = temp_dir("tailor");
        fs::create_dir_all(project.join("eval")).unwrap();
        fs::write(project.join("eval/metrics.py"), "x").unwrap();
        fs::write(project.join("AGENTS.md"), "spec").unwrap();

        let scan = scan_project(&project).unwrap();
        let mut cfg = crate::config::Config::default();
        let applied = tailor_config_to_project(&mut cfg, &project, &scan.suggestions);

        let immutable: Vec<&str> = cfg.immutable.paths.iter().map(String::as_str).collect();
        // Existing tree is carried by the explicit tier rule; the [immutable]
        // entry is deduped. Missing templates are dropped entirely.
        assert!(cfg
            .protection
            .rules
            .iter()
            .any(|r| r.tier == Tier::Locked && r.paths.iter().any(|p| p == "eval/**")));
        assert!(!immutable.contains(&"tests/**"));
        assert!(!immutable.contains(&"benchmarks/**"));
        assert!(immutable.contains(&"~/.claude/**"));
        assert!(immutable.contains(&"veriguard.toml"));
        // Explicit tier rules carry the spec file; deduped from [immutable].
        assert!(cfg
            .protection
            .rules
            .iter()
            .any(|r| r.tier == Tier::Confirm && r.paths.iter().any(|p| p == "AGENTS.md")));
        assert!(!immutable.contains(&"AGENTS.md"));
        assert!(applied > 0);

        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn apply_suggestions_merges_without_duplicates() {
        let mut cfg = crate::config::Config::default();
        cfg.protection.rules.push(ProtectionRule {
            paths: vec!["eval/**".to_string()],
            tier: Tier::Locked,
            allow_single_grant: None,
            allow_agent_self_grant: false,
            note: None,
        });
        let suggestions = vec![
            Suggestion {
                paths: vec!["eval/**".to_string()],
                kind: "directory exists: eval/".to_string(),
                recommended_tier: Tier::Locked,
                allow_single_grant: None,
                reason: "test".to_string(),
            },
            Suggestion {
                paths: vec!["tests/**".to_string()],
                kind: "directory exists: tests/".to_string(),
                recommended_tier: Tier::Locked,
                allow_single_grant: None,
                reason: "test".to_string(),
            },
        ];
        let applied = apply_suggestions(&mut cfg, &suggestions);
        assert_eq!(applied, 1);
        assert_eq!(cfg.protection.rules.len(), 2);
    }
}
