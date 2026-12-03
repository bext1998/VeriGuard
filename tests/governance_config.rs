use std::fs;
use std::path::Path;

#[test]
fn release_workflow_uses_least_privilege_and_validates_tags() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let release = fs::read_to_string(manifest.join(".github/workflows/release.yml"))
        .expect("read release workflow");

    assert!(
        release.contains("permissions:\n  contents: read"),
        "top-level release permissions must be read-only"
    );
    assert!(
        release.contains("permissions:\n      contents: write"),
        "only the publish job may request contents: write"
    );
    assert!(
        release.contains("INPUT_TAG: ${{ inputs.tag }}"),
        "workflow_dispatch tag must be passed through env"
    );
    assert!(
        !release.contains("tag=\"${{ inputs.tag }}\""),
        "inputs.tag must never be interpolated directly into shell"
    );
    assert!(
        release.contains("^v[0-9]+\\.[0-9]+\\.[0-9]+"),
        "release tag format must be validated with a regex"
    );
    assert!(
        !release.contains("macos-14"),
        "unsupported macos-14 runner must be removed from release.yml"
    );
    assert_eq!(
        release.matches("os: macos-15").count(),
        2,
        "both Apple targets must use a supported macOS runner"
    );

    let ci =
        fs::read_to_string(manifest.join(".github/workflows/ci.yml")).expect("read CI workflow");
    assert!(
        ci.contains("macos-15"),
        "CI must use the supported macOS 15 runner"
    );
    assert!(!ci.contains("macos-14"));

    let docs = fs::read_to_string(manifest.join("docs/ci-and-release.md")).expect("read CI docs");
    assert!(
        docs.contains("macos-15") && !docs.contains("macos-14"),
        "CI/release docs must match the supported macOS runner"
    );
}

#[test]
fn codeowners_and_dependabot_cover_security_sensitive_files() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let codeowners =
        fs::read_to_string(manifest.join(".github/CODEOWNERS")).expect("read CODEOWNERS");
    for path in [
        "/src/policy.rs",
        "/src/grants.rs",
        "/src/bash_guard.rs",
        "/src/ui_server.rs",
        "/src/setup_server.rs",
        "/.github/",
    ] {
        assert!(codeowners.contains(path), "CODEOWNERS must protect {path}");
    }

    let dependabot = fs::read_to_string(manifest.join(".github/dependabot.yml"))
        .expect("read dependabot config");
    assert!(dependabot.contains("package-ecosystem: cargo"));
    assert!(dependabot.contains("package-ecosystem: github-actions"));
}
