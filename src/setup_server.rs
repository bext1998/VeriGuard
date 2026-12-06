use crate::config::{expand_tilde, Config};
use crate::{scanner, Result, VeriGuardError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const SETUP_HTML: &str = include_str!("setup_assets/index.html");
const SETUP_CSS: &str = include_str!("setup_assets/style.css");
const SETUP_JS: &str = include_str!("setup_assets/app.js");
const EXAMPLE_TOML: &str = include_str!("../configs/veriguard.example.toml");
const EXAMPLE_CONTRACT: &str = include_str!("../configs/CONTRACT.example.md");

/// DeepSeek Harness bundle identity; must match `plugins/dsh-veriguard/package.json`
/// (`name`) and the `dsh.profile.bundles` entry `dsh plugin add` writes.
const DSH_BUNDLE_PKG: &str = "@local/veriguard-dsh";

/// Embedded plugin marketplace & agent hook bundles (Claude Code, OpenAI Codex CLI,
/// DeepSeek Harness / dsh-TUI) so a standalone `veriguard-setup.exe` can install
/// all plugins without requiring a local source checkout.
const EMBEDDED_PLUGIN_BUNDLE: &[(&str, &str)] = &[
    (
        ".claude-plugin/marketplace.json",
        include_str!("../.claude-plugin/marketplace.json"),
    ),
    (
        "plugins/veriguard/.claude-plugin/plugin.json",
        include_str!("../plugins/veriguard/.claude-plugin/plugin.json"),
    ),
    (
        "plugins/veriguard/.codex-plugin/plugin.json",
        include_str!("../plugins/veriguard/.codex-plugin/plugin.json"),
    ),
    (
        "plugins/veriguard/hooks/hooks.json",
        include_str!("../plugins/veriguard/hooks/hooks.json"),
    ),
    (
        "plugins/veriguard/hooks/codex-hooks.json",
        include_str!("../plugins/veriguard/hooks/codex-hooks.json"),
    ),
    (
        "plugins/dsh-veriguard/cordis.patch.yml",
        include_str!("../plugins/dsh-veriguard/cordis.patch.yml"),
    ),
    (
        "plugins/dsh-veriguard/icon.svg",
        include_str!("../plugins/dsh-veriguard/icon.svg"),
    ),
    (
        "plugins/dsh-veriguard/index.js",
        include_str!("../plugins/dsh-veriguard/index.js"),
    ),
    (
        "plugins/dsh-veriguard/package.json",
        include_str!("../plugins/dsh-veriguard/package.json"),
    ),
    (
        "plugins/dsh-veriguard/README.md",
        include_str!("../plugins/dsh-veriguard/README.md"),
    ),
    (
        "plugins/dsh-veriguard/lib/config.js",
        include_str!("../plugins/dsh-veriguard/lib/config.js"),
    ),
    (
        "plugins/dsh-veriguard/lib/veriguard.js",
        include_str!("../plugins/dsh-veriguard/lib/veriguard.js"),
    ),
    (
        "plugins/dsh-veriguard/locale/en.json",
        include_str!("../plugins/dsh-veriguard/locale/en.json"),
    ),
    (
        "plugins/dsh-veriguard/locale/zh.json",
        include_str!("../plugins/dsh-veriguard/locale/zh.json"),
    ),
];

#[cfg(veriguard_embedded_bin)]
const EMBEDDED_VERIGUARD_BIN: Option<&[u8]> =
    Some(include_bytes!(env!("VERIGUARD_EMBED_BIN_PATH")));
#[cfg(not(veriguard_embedded_bin))]
const EMBEDDED_VERIGUARD_BIN: Option<&[u8]> = None;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const CSP_HEADER: &str = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Options for starting the local installer wizard server.
#[derive(Debug, Clone)]
pub struct SetupServerOptions {
    pub port: u16,
    pub open_browser: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallRequest {
    pub install_dir: String,
    pub add_to_path: bool,
    pub install_claude: bool,
    pub install_codex: bool,
    /// Install the DeepSeek Harness bridge into existing `dsh` profiles.
    #[serde(default)]
    pub install_dsh: bool,
    /// Empty means: every profile already present under `<DSH_HOME>/profiles`.
    #[serde(default)]
    pub dsh_profiles: Vec<String>,
    pub project_dir: Option<String>,
    /// When true, only a locked install-target `veriguard.exe` is terminated
    /// (taskkill /IM veriguard.exe) before replacing it.
    #[serde(default)]
    pub close_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PickFolderRequest {
    title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallStep {
    pub id: String,
    pub label: String,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InstallJobState {
    pub running: bool,
    pub done: bool,
    pub success: bool,
    pub error: Option<String>,
    pub steps: Vec<InstallStep>,
    pub logs: Vec<String>,
    pub installed_bin: Option<String>,
    pub bundle_dir: Option<String>,
    pub dsh_plugin_dir: Option<String>,
    pub initialized_project: Option<String>,
}

pub struct SetupServer {
    listener: TcpListener,
    addr: SocketAddr,
    token: String,
    shutdown: Arc<AtomicBool>,
    job: Arc<Mutex<InstallJobState>>,
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status_code: u16,
    status_text: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

impl SetupServer {
    pub fn bind(options: &SetupServerOptions) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", options.port)).map_err(|e| {
            VeriGuardError::Config(format!(
                "failed to bind setup server on 127.0.0.1:{}: {e}",
                options.port
            ))
        })?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let token = generate_session_token()?;

        Ok(Self {
            listener,
            addr,
            token,
            shutdown: Arc::new(AtomicBool::new(false)),
            job: Arc::new(Mutex::new(InstallJobState::default())),
        })
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.addr.port())
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn run_until_shutdown(self) -> Result<()> {
        while !self.shutdown.load(Ordering::SeqCst) {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    self.handle_connection(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
        Ok(())
    }

    fn handle_connection(&self, mut stream: TcpStream) {
        let req = match read_http_request(&mut stream) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(resp) => {
                let _ = write_http_response(&mut stream, &resp);
                return;
            }
        };
        let resp = self.dispatch(&req);
        let _ = write_http_response(&mut stream, &resp);
    }

    fn dispatch(&self, req: &HttpRequest) -> HttpResponse {
        if let Some(host) = req.headers.get("host") {
            if !is_allowed_localhost_host(host) {
                return json_error(403, "Forbidden", "invalid Host header (localhost only)");
            }
        }

        let clean_path = req.path.split('?').next().unwrap_or(req.path.as_str());
        if clean_path.starts_with("/api/") {
            let provided = req
                .headers
                .get("x-veriguard-token")
                .map(String::as_str)
                .unwrap_or("");
            if !constant_time_eq(provided.as_bytes(), self.token.as_bytes()) {
                return json_error(403, "Forbidden", "missing or invalid X-VeriGuard-Token");
            }
        }

        match (req.method.as_str(), clean_path) {
            ("GET", "/") | ("GET", "/index.html") => {
                let html = SETUP_HTML.replace("__VERIGUARD_TOKEN__", &self.token);
                HttpResponse {
                    status_code: 200,
                    status_text: "OK",
                    content_type: "text/html; charset=utf-8",
                    body: html.into_bytes(),
                }
            }
            ("GET", "/style.css") => HttpResponse {
                status_code: 200,
                status_text: "OK",
                content_type: "text/css; charset=utf-8",
                body: SETUP_CSS.as_bytes().to_vec(),
            },
            ("GET", "/app.js") => HttpResponse {
                status_code: 200,
                status_text: "OK",
                content_type: "application/javascript; charset=utf-8",
                body: SETUP_JS.as_bytes().to_vec(),
            },
            ("GET", "/api/env") => self.api_env(),
            ("GET", "/api/status") => self.api_status(),
            ("POST", "/api/pick-folder") => self.api_pick_folder(&req.body),
            ("POST", "/api/install") => self.api_start_install(&req.body),
            ("POST", "/api/launch-ui") => self.api_launch_ui(),
            ("POST", "/api/shutdown") => {
                self.shutdown.store(true, Ordering::SeqCst);
                json_ok(json!({ "ok": true }))
            }
            _ => json_error(404, "Not Found", "route not found"),
        }
    }

    fn api_env(&self) -> HttpResponse {
        let default_install_dir = default_install_dir();
        let installed_bin = default_install_dir.join(bin_filename());
        let bundle_dir = default_bundle_dir();
        let dsh_plugin_dir = bundle_dir.join("plugins").join("dsh-veriguard");
        let repo_root = detect_repo_root();
        let sibling_binary = detect_sibling_binary();
        let repo_release_binary = repo_root
            .as_ref()
            .map(|r| r.join("target").join("release").join(bin_filename()))
            .filter(|p| p.is_file());

        json_ok(json!({
            "default_install_dir": default_install_dir.display().to_string(),
            "bundle_dir": bundle_dir.display().to_string(),
            "dsh_plugin_dir": dsh_plugin_dir.display().to_string(),
            "embedded_plugins": true,
            "existing_installed": installed_bin.is_file(),
            "embedded_binary": EMBEDDED_VERIGUARD_BIN.is_some(),
            "sibling_binary": sibling_binary.map(|p| p.display().to_string()),
            "repo_release_binary": repo_release_binary.map(|p| p.display().to_string()),
            "repo_root": repo_root.map(|p| p.display().to_string()),
            "has_claude": command_exists("claude"),
            "has_codex": command_exists("codex"),
            "has_cargo": command_exists("cargo"),
            "has_dsh": command_exists("dsh"),
            "has_npm": command_exists("npm"),
            "dsh_home": dsh_home_dir().display().to_string(),
            "dsh_profiles": list_dsh_profiles(&dsh_home_dir()),
        }))
    }

    fn api_status(&self) -> HttpResponse {
        let state = self.job.lock().map(|g| g.clone()).unwrap_or_default();
        json_ok(serde_json::to_value(state).unwrap_or_else(|_| json!({})))
    }

    fn api_pick_folder(&self, body: &[u8]) -> HttpResponse {
        let req: PickFolderRequest =
            serde_json::from_slice(body).unwrap_or(PickFolderRequest { title: None });
        let title = req.title.unwrap_or_else(|| "選擇資料夾".to_string());
        match pick_folder_native(&title) {
            Ok(path) => json_ok(json!({ "ok": true, "path": path })),
            Err(err) => json_error(500, "Internal Server Error", &err),
        }
    }

    fn api_start_install(&self, body: &[u8]) -> HttpResponse {
        let req: InstallRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return json_error(400, "Bad Request", &format!("參數錯誤：{err}")),
        };

        if req.install_dir.trim().is_empty() {
            return json_error(400, "Bad Request", "安裝目錄不得為空");
        }

        let initial_state = {
            let mut guard = match self.job.lock() {
                Ok(g) => g,
                Err(_) => return json_error(500, "Internal Server Error", "內部狀態鎖定失敗"),
            };
            if guard.running {
                return json_error(409, "Conflict", "目前已有安裝任務正在執行中");
            }
            *guard = InstallJobState {
                running: true,
                done: false,
                success: false,
                error: None,
                steps: vec![
                    InstallStep {
                        id: "close_running".into(),
                        label: "檢查並關閉執行中的 VeriGuard".into(),
                        status: "pending".into(),
                    },
                    InstallStep {
                        id: "binary".into(),
                        label: "安裝 veriguard 執行檔".into(),
                        status: "pending".into(),
                    },
                    InstallStep {
                        id: "path".into(),
                        label: "更新使用者 PATH 環境變數".into(),
                        status: "pending".into(),
                    },
                    InstallStep {
                        id: "bundle".into(),
                        label: "釋放內嵌外掛套件（Claude / Codex / DSH）".into(),
                        status: "pending".into(),
                    },
                    InstallStep {
                        id: "claude".into(),
                        label: "註冊 Claude Code 外掛".into(),
                        status: "pending".into(),
                    },
                    InstallStep {
                        id: "codex".into(),
                        label: "註冊 OpenAI Codex CLI 外掛".into(),
                        status: "pending".into(),
                    },
                    InstallStep {
                        id: "dsh".into(),
                        label: "安裝 DeepSeek Harness 外掛".into(),
                        status: "pending".into(),
                    },
                    InstallStep {
                        id: "project".into(),
                        label: "初始化專案設定與研究契約".into(),
                        status: "pending".into(),
                    },
                ],
                logs: vec!["[setup] 已啟動背景安裝任務…".into()],
                installed_bin: None,
                bundle_dir: None,
                dsh_plugin_dir: None,
                initialized_project: None,
            };
            guard.clone()
        };

        let job_arc = Arc::clone(&self.job);
        thread::spawn(move || {
            run_install_pipeline(req, job_arc);
        });

        json_ok(serde_json::to_value(initial_state).unwrap_or_else(|_| json!({})))
    }

    fn api_launch_ui(&self) -> HttpResponse {
        let (bin_path, project_dir) = {
            let guard = match self.job.lock() {
                Ok(g) => g,
                Err(_) => return json_error(500, "Internal Server Error", "無法讀取安裝狀態"),
            };
            (
                guard.installed_bin.clone().unwrap_or_else(|| {
                    default_install_dir()
                        .join(bin_filename())
                        .display()
                        .to_string()
                }),
                guard.initialized_project.clone(),
            )
        };

        let mut cmd = hidden_command(&bin_path);
        cmd.arg("ui");
        if let Some(ref proj) = project_dir {
            cmd.args(["--project-root", proj]);
        }
        match cmd.spawn() {
            Ok(_) => json_ok(json!({
                "ok": true,
                "message": "已啟動 VeriGuard 模型 API 設定控制台，瀏覽器即將開啟。"
            })),
            Err(err) => json_error(
                500,
                "Internal Server Error",
                &format!("無法啟動 {bin_path} ui：{err}"),
            ),
        }
    }
}

/// Start the interactive setup wizard and open the system browser.
pub fn run_setup_wizard(options: SetupServerOptions) -> Result<()> {
    let server = SetupServer::bind(&options)?;
    let url = server.url();
    if options.open_browser {
        let _ = open_in_browser(&url);
    }
    server.run_until_shutdown()
}

fn run_install_pipeline(req: InstallRequest, job: Arc<Mutex<InstallJobState>>) {
    let set_step = |id: &str, status: &str| {
        if let Ok(mut g) = job.lock() {
            if let Some(s) = g.steps.iter_mut().find(|s| s.id == id) {
                s.status = status.to_string();
            }
        }
    };
    let log = |msg: String| {
        if let Ok(mut g) = job.lock() {
            g.logs.push(msg);
        }
    };
    let fail = |step_id: &str, err_msg: String| {
        if let Ok(mut g) = job.lock() {
            if let Some(s) = g.steps.iter_mut().find(|s| s.id == step_id) {
                s.status = "failed".to_string();
            }
            g.logs.push(format!("[ERROR] {err_msg}"));
            g.running = false;
            g.done = true;
            g.success = false;
            g.error = Some(err_msg);
        }
    };

    // Step 1: check/close the install target, then install the binary.
    let install_dir = expand_tilde(req.install_dir.trim());
    if let Err(err) = fs::create_dir_all(&install_dir) {
        fail(
            "binary",
            format!("無法建立安裝目錄 {}：{err}", install_dir.display()),
        );
        return;
    }
    let dst_bin = install_dir.join(bin_filename());
    set_step("close_running", "running");
    match prepare_target_binary(&dst_bin, req.close_running, &log) {
        Ok(was_locked) => {
            set_step("close_running", if was_locked { "done" } else { "skipped" });
        }
        Err(err) => {
            fail("close_running", err);
            return;
        }
    }
    set_step("binary", "running");
    match install_veriguard_binary(&dst_bin, &log) {
        Ok(()) => {
            log(format!("[setup] 已安裝執行檔 -> {}", dst_bin.display()));
            if let Ok(mut g) = job.lock() {
                g.installed_bin = Some(dst_bin.display().to_string());
            }
            set_step("binary", "done");
        }
        Err(err) => {
            fail("binary", err);
            return;
        }
    }

    // Step 2: Update User PATH
    if req.add_to_path {
        set_step("path", "running");
        match add_to_user_path(&install_dir) {
            Ok(added) => {
                if added {
                    log(format!(
                        "[setup] 已將 {} 加入使用者 PATH 環境變數",
                        install_dir.display()
                    ));
                } else {
                    log(format!(
                        "[setup] {} 已存在於使用者 PATH 中，略過重複寫入",
                        install_dir.display()
                    ));
                }
                set_step("path", "done");
            }
            Err(err) => {
                fail("path", format!("更新使用者 PATH 失敗：{err}"));
                return;
            }
        }
    } else {
        log("[setup] 使用者未勾選加入 PATH，已略過。".into());
        set_step("path", "skipped");
    }

    // Step 3: Extract embedded plugin bundle (Claude Code, Codex CLI, DeepSeek Harness / dsh-TUI)
    set_step("bundle", "running");
    let bundle_root = default_bundle_dir();
    match extract_embedded_plugin_bundle(&bundle_root, &log) {
        Ok(()) => {
            let dsh_dir = bundle_root.join("plugins").join("dsh-veriguard");
            if let Ok(mut g) = job.lock() {
                g.bundle_dir = Some(bundle_root.display().to_string());
                g.dsh_plugin_dir = Some(dsh_dir.display().to_string());
            }
            log(format!(
                "[setup] DeepSeek Harness / dsh-TUI 外掛目錄已就緒 -> {}",
                dsh_dir.display()
            ));
            set_step("bundle", "done");
        }
        Err(err) => {
            fail("bundle", format!("釋放內嵌外掛套件失敗：{err}"));
            return;
        }
    }

    // Step 4: Claude Code plugin (uses extracted standalone bundle; no git repo needed)
    if req.install_claude {
        set_step("claude", "running");
        if !command_exists("claude") {
            log("[setup] 未偵測到 claude CLI，已略過 Claude Code 外掛註冊。".into());
            set_step("claude", "skipped");
        } else {
            match install_claude_plugin(&bundle_root, &log) {
                Ok(()) => set_step("claude", "done"),
                Err(err) => {
                    log(format!("[WARN] Claude Code 外掛註冊未完成：{err}"));
                    set_step("claude", "failed");
                }
            }
        }
    } else {
        set_step("claude", "skipped");
    }

    // Step 5: OpenAI Codex CLI plugin (uses extracted standalone bundle; no git repo needed)
    if req.install_codex {
        set_step("codex", "running");
        if !command_exists("codex") {
            log("[setup] 未偵測到 codex CLI，已略過 OpenAI Codex 外掛註冊。".into());
            set_step("codex", "skipped");
        } else {
            match install_codex_plugin(&bundle_root, &log) {
                Ok(()) => set_step("codex", "done"),
                Err(err) => {
                    log(format!("[WARN] OpenAI Codex 外掛註冊未完成：{err}"));
                    set_step("codex", "failed");
                }
            }
        }
    } else {
        set_step("codex", "skipped");
    }

    // Step 6: DeepSeek Harness bridge (best-effort like the other CLI plugins).
    if req.install_dsh {
        set_step("dsh", "running");
        if !command_exists("dsh") {
            log("[setup] 未偵測到 dsh CLI，已略過 DeepSeek Harness 外掛安裝（可用下方片段手動安裝）。".into());
            set_step("dsh", "skipped");
        } else {
            match install_dsh_plugin(&bundle_root, &req.dsh_profiles, &log) {
                Ok(summary) if summary.failed.is_empty() => set_step("dsh", "done"),
                Ok(summary) => {
                    log(format!(
                        "[WARN] DeepSeek Harness 外掛安裝未完成，失敗的 profile：{}",
                        summary.failed.join("、")
                    ));
                    set_step("dsh", "failed");
                }
                Err(err) => {
                    log(format!("[WARN] DeepSeek Harness 外掛安裝未完成：{err}"));
                    set_step("dsh", "failed");
                }
            }
        }
    } else {
        set_step("dsh", "skipped");
    }

    // Step 7: Scaffold project files
    if let Some(proj_raw) = req
        .project_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        set_step("project", "running");
        let proj_dir = expand_tilde(proj_raw);
        match scaffold_project(&proj_dir, &log) {
            Ok(()) => {
                if let Ok(mut g) = job.lock() {
                    g.initialized_project = Some(proj_dir.display().to_string());
                }
                set_step("project", "done");
            }
            Err(err) => {
                fail("project", err);
                return;
            }
        }
    } else {
        log("[setup] 未指定初始化專案目錄，略過建立設定檔。".into());
        set_step("project", "skipped");
    }

    log("[setup] 全部安裝流程已完成。".into());
    if let Ok(mut g) = job.lock() {
        g.running = false;
        g.done = true;
        g.success = true;
    }
}

fn target_binary_is_locked(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    // Opening for write without truncation does not modify the file. On Windows
    // a running executable is opened without FILE_SHARE_WRITE, so this fails.
    match fs::OpenOptions::new().write(true).open(path) {
        Ok(file) => {
            drop(file);
            false
        }
        Err(_) => true,
    }
}

fn prepare_target_binary(
    dst_bin: &Path,
    close_running: bool,
    log: &dyn Fn(String),
) -> std::result::Result<bool, String> {
    if dst_bin.file_name().and_then(|n| n.to_str()) != Some(bin_filename()) {
        return Err(format!(
            "拒絕處理非 veriguard 執行檔的目標：{}",
            dst_bin.display()
        ));
    }
    if !dst_bin.exists() {
        log(format!(
            "[setup] 目標 {} 尚未安裝，不需關閉舊程序。",
            dst_bin.display()
        ));
        return Ok(false);
    }
    if !target_binary_is_locked(dst_bin) {
        log(format!(
            "[setup] 目標 {} 目前未被鎖定，可直接更新。",
            dst_bin.display()
        ));
        return Ok(false);
    }
    if !close_running {
        return Err(format!(
            "安裝目標 {} 正在執行或被鎖定。請勾選「關閉執行中的 VeriGuard 再安裝」後重試（只會關閉 veriguard.exe）。",
            dst_bin.display()
        ));
    }

    log(format!(
        "[setup] 偵測到執行中的 {}，僅針對 veriguard.exe 執行 taskkill…",
        dst_bin.display()
    ));
    terminate_running_veriguard(log);
    for attempt in 1..=3 {
        if !target_binary_is_locked(dst_bin) {
            log(format!(
                "[setup] 舊程序已結束（嘗試 {attempt}/3），準備寫入新執行檔。"
            ));
            return Ok(true);
        }
        if attempt < 3 {
            thread::sleep(Duration::from_millis(500));
        }
    }
    Err(format!(
        "已嘗試關閉執行中的 veriguard.exe，但 {} 仍被鎖定。請手動結束該程序後重試。",
        dst_bin.display()
    ))
}

fn terminate_running_veriguard(log: &dyn Fn(String)) {
    #[cfg(windows)]
    {
        match hidden_command("taskkill")
            .args(["/F", "/IM", bin_filename()])
            .output()
        {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if !stdout.is_empty() {
                    log(format!("[setup] taskkill: {stdout}"));
                }
                if !stderr.is_empty() {
                    log(format!("[setup] taskkill stderr: {stderr}"));
                }
                if !out.status.success() {
                    log(format!(
                        "[setup] taskkill 結束碼 {:?}（若無執行中的程序屬正常）",
                        out.status.code()
                    ));
                }
            }
            Err(err) => log(format!("[setup] 無法執行 taskkill：{err}")),
        }
    }
    #[cfg(not(windows))]
    {
        log("[setup] 非 Windows 平台不執行 taskkill，改用 rename/retry 處理。".into());
    }
}

fn staging_binary_path(dst_bin: &Path) -> PathBuf {
    let name = dst_bin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(bin_filename());
    dst_bin.with_file_name(format!(".{name}.new"))
}

fn replace_staged_binary(staging: &Path, dst_bin: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        // Windows rename does not replace an existing destination. The staging
        // file is already fully written; removing the locked target fails if a
        // process still holds it, which is surfaced as a retryable error.
        if dst_bin.exists() {
            fs::remove_file(dst_bin)?;
        }
    }
    fs::rename(staging, dst_bin)
}

fn finalize_staged_binary(
    staging: &Path,
    dst_bin: &Path,
    log: &dyn Fn(String),
) -> std::result::Result<(), String> {
    for attempt in 1..=3 {
        match replace_staged_binary(staging, dst_bin) {
            Ok(()) => return Ok(()),
            Err(err) if attempt < 3 => {
                log(format!(
                    "[setup] 替換執行檔失敗（嘗試 {attempt}/3）：{err}；500ms 後重試…"
                ));
                thread::sleep(Duration::from_millis(500));
            }
            Err(err) => {
                // Keep the fully written staging file: on Windows the old
                // target may already have been removed, and this is then the
                // only copy of the new binary.
                return Err(format!(
                    "寫入 {} 失敗（目標 veriguard.exe 可能仍在執行；請勾選「關閉執行中的 VeriGuard 再安裝」或手動結束後重試）：{err}。暫存檔保留於 {}",
                    dst_bin.display(),
                    staging.display()
                ));
            }
        }
    }
    Err(format!(
        "寫入 {} 失敗：重試次數已用盡。暫存檔保留於 {}",
        dst_bin.display(),
        staging.display()
    ))
}

fn install_veriguard_binary(
    dst_bin: &Path,
    log: &dyn Fn(String),
) -> std::result::Result<(), String> {
    let staging = staging_binary_path(dst_bin);
    let _ = fs::remove_file(&staging);

    if let Some(bytes) = EMBEDDED_VERIGUARD_BIN {
        log(format!(
            "[setup] 使用內嵌的獨立執行檔（{} bytes）寫入暫存檔…",
            bytes.len()
        ));
        write_executable_bytes(&staging, bytes)
            .map_err(|e| format!("寫入暫存執行檔 {} 失敗：{e}", staging.display()))?;
        return finalize_staged_binary(&staging, dst_bin, log);
    }

    if let Some(src) = detect_sibling_binary() {
        log(format!("[setup] 複製同目錄執行檔：{}", src.display()));
        fs::copy(&src, &staging).map_err(|e| format!("複製 {} 失敗：{e}", src.display()))?;
        return finalize_staged_binary(&staging, dst_bin, log);
    }

    if let Some(repo) = detect_repo_root() {
        let release_bin = repo.join("target").join("release").join(bin_filename());
        if release_bin.is_file() {
            log(format!(
                "[setup] 複製本機已建置的 release 執行檔：{}",
                release_bin.display()
            ));
            fs::copy(&release_bin, &staging)
                .map_err(|e| format!("複製 {} 失敗：{e}", release_bin.display()))?;
            return finalize_staged_binary(&staging, dst_bin, log);
        }

        if command_exists("cargo") {
            log(
                "[setup] 未找到預編執行檔，正在背景執行 `cargo build --release --bin veriguard`…"
                    .into(),
            );
            let out = hidden_command("cargo")
                .args(["build", "--release", "--bin", "veriguard"])
                .current_dir(&repo)
                .output()
                .map_err(|e| format!("執行 cargo 失敗：{e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "cargo build 失敗：{}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            fs::copy(&release_bin, &staging)
                .map_err(|e| format!("複製建置完成的 {} 失敗：{e}", release_bin.display()))?;
            return finalize_staged_binary(&staging, dst_bin, log);
        }
    }

    Err("找不到內嵌或本機已編譯的 veriguard 執行檔，且本機未安裝 Rust (cargo)。請改用內嵌版 veriguard-setup.exe。".into())
}

fn write_executable_bytes(dst: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(dst, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn scaffold_project(project_dir: &Path, log: &dyn Fn(String)) -> std::result::Result<(), String> {
    fs::create_dir_all(project_dir)
        .map_err(|e| format!("無法建立專案目錄 {}：{e}", project_dir.display()))?;

    let toml_path = project_dir.join("veriguard.toml");
    if toml_path.exists() {
        log(format!("[setup] 保留既有設定檔：{}", toml_path.display()));
    } else {
        // Tailor a fresh config to what the project actually contains: generic
        // templates (eval/**, tests/**, ...) only survive when the target exists.
        let tailored = scanner::scan_project(project_dir).map(|scan| {
            let mut cfg = Config::default();
            let applied =
                scanner::tailor_config_to_project(&mut cfg, project_dir, &scan.suggestions);
            (cfg, applied)
        });
        match tailored {
            Ok((cfg, applied)) => {
                if let Err(errors) = cfg.validate() {
                    log(format!(
                        "[setup] 專案掃描設定驗證失敗（改用範本預設）：{}",
                        errors.join("；")
                    ));
                    fs::write(&toml_path, EXAMPLE_TOML.as_bytes())
                        .map_err(|e| format!("無法寫入 {}：{e}", toml_path.display()))?;
                } else if let Err(err) = cfg.save(&toml_path) {
                    log(format!(
                        "[setup] 專案掃描設定寫入失敗（改用範本預設）：{err}"
                    ));
                    fs::write(&toml_path, EXAMPLE_TOML.as_bytes())
                        .map_err(|e| format!("無法寫入 {}：{e}", toml_path.display()))?;
                } else {
                    log(format!(
                        "[setup] 已建立專案化設定檔：{}（依掃描加入 {applied} 條分級規則）",
                        toml_path.display()
                    ));
                }
            }
            Err(err) => {
                log(format!("[setup] 專案掃描失敗（改用範本預設）：{err}"));
                fs::write(&toml_path, EXAMPLE_TOML.as_bytes())
                    .map_err(|e| format!("無法寫入 {}：{e}", toml_path.display()))?;
            }
        }
    }

    let contract_path = project_dir.join("RESEARCH_CONTRACT.md");
    if contract_path.exists() {
        log(format!(
            "[setup] 保留既有研究契約：{}",
            contract_path.display()
        ));
    } else {
        fs::write(&contract_path, EXAMPLE_CONTRACT.as_bytes())
            .map_err(|e| format!("無法寫入 {}：{e}", contract_path.display()))?;
        log(format!(
            "[setup] 已建立研究契約：{}",
            contract_path.display()
        ));
    }
    Ok(())
}

fn install_claude_plugin(repo: &Path, log: &dyn Fn(String)) -> std::result::Result<(), String> {
    log("[setup] 背景執行：claude plugin marketplace add ...".into());
    let add = run_cli(
        "claude",
        &["plugin", "marketplace", "add", &repo.display().to_string()],
    )?;
    if !add.status.success() {
        let _ = run_cli("claude", &["plugin", "marketplace", "update", "veriguard"]);
    }
    log("[setup] 背景執行：claude plugin install veriguard@veriguard".into());
    let inst = run_cli("claude", &["plugin", "install", "veriguard@veriguard"])?;
    if !inst.status.success() {
        return Err(format!(
            "exit {:?}: {}",
            inst.status.code(),
            String::from_utf8_lossy(&inst.stderr).trim()
        ));
    }
    log("[setup] Claude Code 外掛安裝成功。".into());
    Ok(())
}

fn install_codex_plugin(repo: &Path, log: &dyn Fn(String)) -> std::result::Result<(), String> {
    log("[setup] 背景執行：codex plugin marketplace add ...".into());
    let _ = run_cli(
        "codex",
        &["plugin", "marketplace", "add", &repo.display().to_string()],
    );
    log("[setup] 背景執行：codex plugin add veriguard@veriguard".into());
    let inst = run_cli("codex", &["plugin", "add", "veriguard@veriguard"])?;
    if !inst.status.success() {
        return Err(format!(
            "exit {:?}: {}",
            inst.status.code(),
            String::from_utf8_lossy(&inst.stderr).trim()
        ));
    }
    log("[setup] OpenAI Codex CLI 外掛安裝成功。".into());
    Ok(())
}

fn dsh_home_dir() -> PathBuf {
    let raw = std::env::var("DSH_HOME").unwrap_or_default();
    if !raw.trim().is_empty() {
        return expand_tilde(raw.trim());
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".dsh")
}

fn list_dsh_profiles(home: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(home.join("profiles")) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    out.push(name.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

/// True when the profile's `package.json` both depends on the bridge and lists it
/// in `dsh.profile.bundles` — the state `dsh plugin add` must end in.
fn profile_has_dsh_bundle(profile_dir: &Path) -> bool {
    let raw = match fs::read_to_string(profile_dir.join("package.json")) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let value: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let has_dep = value
        .get("dependencies")
        .and_then(Value::as_object)
        .map(|map| map.contains_key(DSH_BUNDLE_PKG))
        .unwrap_or(false);
    let enabled = value
        .get("dsh")
        .and_then(|d| d.get("profile"))
        .and_then(|p| p.get("bundles"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().any(|v| v.as_str() == Some(DSH_BUNDLE_PKG)))
        .unwrap_or(false);
    has_dep && enabled
}

/// A DSH profile name must be a single path component: it is joined into
/// profile paths and handed to the dsh CLI on the command line, so anything
/// outside this strict allowlist (path separators, cmd metacharacters,
/// `.` / `..`) is rejected before any path is built or any process runs.
fn valid_dsh_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && name != "."
        && name != ".."
}

fn hidden_command_path(program: &Path) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(program)
    }
}

/// Resolve the full path of a npm-style `.cmd` shim (npm.cmd / dsh.cmd) in
/// the directories listed on PATH (never the current directory) and spawn
/// it directly — never through `cmd /C` string splicing. Rust
/// (>= 1.77.2) escapes batch-file arguments safely and refuses the spawn when
/// an argument cannot be escaped, so shell metacharacters in TEMP paths or
/// profile names can never be interpreted by a shell. Fails closed when the
/// CLI only exists in a form we cannot spawn directly.
fn resolve_shim(program: &str) -> std::result::Result<PathBuf, String> {
    #[cfg(windows)]
    {
        // Only directories listed in PATH are trusted; the current directory
        // must never be searched implicitly (where.exe would also match it).
        // Supported shim forms stay limited to .cmd / .exe (see SPEC §11.1).
        let path_env = std::env::var("PATH").unwrap_or_default();
        let pathext = std::env::var("PATHEXT").unwrap_or_default();
        let mut exts: Vec<String> = pathext
            .split(';')
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| e == "cmd" || e == "exe")
            .collect();
        if exts.is_empty() {
            exts = vec!["cmd".to_string(), "exe".to_string()];
        }
        for dir in std::env::split_paths(&path_env) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            for ext in &exts {
                let candidate = dir.join(format!("{program}.{ext}"));
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        Err(format!(
            "PATH 上找不到可直接執行的 {program}（支援 {program}.cmd / .exe；若是 .ps1 shim 請改用 npm/node 安裝）"
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = program;
        Ok(PathBuf::from(program))
    }
}

/// Spawn a resolved `.cmd`/binary shim directly (no shell in between).
fn run_shim_env(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> std::result::Result<Output, String> {
    let shim = resolve_shim(program)?;
    let mut cmd = hidden_command_path(&shim);
    cmd.args(args);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().map_err(|e| format!("無法執行 {program}：{e}"))
}

/// `npm pack` the embedded bridge into the tarball `dsh plugin … add file:<tgz>` takes.
fn pack_dsh_tgz(plugin_dir: &Path, out_dir: &Path) -> std::result::Result<PathBuf, String> {
    if !command_exists("npm") {
        return Err("未偵測到 npm CLI（安裝 DSH 外掛需要 npm 打包）".into());
    }
    let mut pack_cmd = {
        let shim = resolve_shim("npm")?;
        let mut cmd = hidden_command_path(&shim);
        cmd.args(["pack", "--pack-destination"])
            .arg(out_dir)
            .current_dir(plugin_dir);
        cmd
    };
    let output = pack_cmd
        .output()
        .map_err(|e| format!("無法執行 npm pack：{e}"))?;
    if !output.status.success() {
        return Err(format!(
            "npm pack 失敗：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let leaf = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .ok_or_else(|| "npm pack 沒有回報檔名".to_string())?
        .to_string();
    let packed = out_dir.join(&leaf);
    if !packed.is_file() {
        return Err(format!("npm pack 產物不存在：{}", packed.display()));
    }
    Ok(packed)
}

/// Outcome of one `install_dsh_plugin` run: which profiles were attempted and
/// which did not reach the post-install state (CLI failure, or a `package.json`
/// that does not show the bundle as both dependency and enabled bundle).
/// The caller turns a non-empty `failed` into a `failed` step, never `done`.
#[derive(Debug)]
struct DshInstallSummary {
    attempted: Vec<String>,
    failed: Vec<String>,
}

fn install_dsh_plugin(
    bundle_root: &Path,
    profiles: &[String],
    log: &dyn Fn(String),
) -> std::result::Result<DshInstallSummary, String> {
    // 0. Trust boundary: profile names are handed to `cmd /C dsh …` on Windows.
    //    Validate every requested name before touching the bundle, the temp dir,
    //    or any profile.
    let requested: Vec<String> = if profiles.is_empty() {
        log("[setup] 未指定 profile：使用預設 profile「dsh-tui」。".into());
        vec!["dsh-tui".to_string()]
    } else {
        profiles.iter().map(|p| p.trim().to_string()).collect()
    };
    let invalid: Vec<&str> = requested
        .iter()
        .map(String::as_str)
        .filter(|p| !valid_dsh_profile_name(p))
        .collect();
    if !invalid.is_empty() {
        return Err(format!(
            "不合法的 DSH profile 名稱（僅允許 A-Z a-z 0-9 . _ -，不得為 . 或 ..）：{}",
            invalid.join("、")
        ));
    }

    let plugin_dir = bundle_root.join("plugins").join("dsh-veriguard");
    if !plugin_dir.join("package.json").is_file() {
        return Err(format!("內嵌 DSH 外掛目錄不完整：{}", plugin_dir.display()));
    }
    let home = dsh_home_dir();
    let profiles_dir = home.join("profiles");
    if !profiles_dir.is_dir() {
        return Err(format!(
            "找不到 DSH profiles 目錄：{}（可設定 DSH_HOME）",
            profiles_dir.display()
        ));
    }

    // Pre-flight: every requested profile must already exist. Fail before any
    // packing/CLI work and name every missing profile in the error.
    let missing: Vec<String> = requested
        .iter()
        .filter(|p| !profiles_dir.join(p).is_dir())
        .cloned()
        .collect();
    if !missing.is_empty() {
        let available = list_dsh_profiles(&home);
        let list = if available.is_empty() {
            "(無)".to_string()
        } else {
            available.join("、")
        };
        return Err(format!(
            "DSH profile 不存在：{}（可用 profile：{list}；DSH profile 不會自動建立）",
            missing.join("、")
        ));
    }

    let work = std::env::temp_dir().join(format!("veriguard-dsh-pack-{}", std::process::id()));
    fs::create_dir_all(&work).map_err(|e| format!("無法建立暫存目錄 {}：{e}", work.display()))?;
    let tgz = match pack_dsh_tgz(&plugin_dir, &work) {
        Ok(p) => p,
        Err(err) => {
            let _ = fs::remove_dir_all(&work);
            return Err(err);
        }
    };
    // The tgz is copied into each profile's persistent vendor/ directory before
    // `dsh plugin add` runs, so the recorded `file:` dependency keeps working
    // after this temp directory is cleaned up.
    let tgz_name = tgz
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    let mut summary = DshInstallSummary {
        attempted: Vec::new(),
        failed: Vec::new(),
    };
    for profile in &requested {
        summary.attempted.push(profile.clone());
        if let Err(err) = install_dsh_profile_once(&home, profile, &tgz, &tgz_name, log) {
            log(format!("[WARN] DSH profile「{profile}」安裝失敗：{err}"));
            summary.failed.push(profile.clone());
        }
    }
    let _ = fs::remove_dir_all(&work);

    if !summary.failed.is_empty() {
        log(format!(
            "[WARN] 以下 DSH profile 未完成安裝：{}",
            summary.failed.join("、")
        ));
    }
    Ok(summary)
}

/// Install the bridge into one profile. The bundle ships its own
/// `cordis.patch.yml`: verified against the real `dsh` CLI, `dsh plugin add`
/// never touches the profile's patch file, the bundle's `insert:` entry is
/// composed at load time, and the user's own `cordis.patch.yml` overrides it —
/// so installers must not write that file at all.
fn install_dsh_profile_once(
    home: &Path,
    profile: &str,
    tgz: &Path,
    tgz_name: &str,
    log: &dyn Fn(String),
) -> std::result::Result<(), String> {
    let profile_dir = home.join("profiles").join(profile);
    if !profile_dir.is_dir() {
        return Err(format!("profile 不存在：{}", profile_dir.display()));
    }
    // Persist the bundle under the profile's vendor/ dir (same layout the
    // installer scripts use) and install from there: the profile's
    // package.json then references a file that outlives the temp work dir.
    let vendor_dir = profile_dir.join("vendor");
    fs::create_dir_all(&vendor_dir)
        .map_err(|e| format!("無法建立 {}：{e}", vendor_dir.display()))?;
    let vendor_tgz = vendor_dir.join(tgz_name);
    fs::copy(tgz, &vendor_tgz)
        .map_err(|e| format!("無法複製外掛套件到 {}：{e}", vendor_tgz.display()))?;
    // pnpm wants forward slashes even on Windows, and `file:` must be absolute.
    let spec = format!(
        "file:{}",
        vendor_tgz.display().to_string().replace('\\', "/")
    );
    let home_str = home.to_string_lossy().to_string();
    match run_shim_env(
        "dsh",
        &["plugin", "--profile", profile, "add", &spec],
        &[("DSH_HOME", home_str.as_str())],
    ) {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            return Err(format!(
                "dsh plugin --profile {profile} add 失敗：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Err(err) => return Err(format!("無法執行 dsh plugin：{err}")),
    }
    if profile_has_dsh_bundle(&profile_dir) {
        log(format!(
            "[setup] DSH profile「{profile}」已安裝 {DSH_BUNDLE_PKG}（相依與 dsh.profile.bundles 皆已確認）。"
        ));
    } else {
        return Err(format!(
            "安裝後 {DSH_BUNDLE_PKG} 未同時出現在 package.json 的 dependencies 與 dsh.profile.bundles，外掛不會載入"
        ));
    }
    if let Ok(entries) = fs::read_dir(profile_dir.join("vendor")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name != tgz_name
                && (name.starts_with("veriguard-dsh-") || name.starts_with("local-veriguard-dsh-"))
            {
                log(format!(
                    "[NOTE] profile「{profile}」的 vendor/ 仍有舊版外掛套件：{name}（不會自動刪除）"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn add_to_user_path(dir: &Path) -> std::result::Result<bool, String> {
    let dir_str = dir.display().to_string().replace('\'', "''");
    let script = format!(
        "$target = '{dir_str}'; \
         $cur = [Environment]::GetEnvironmentVariable('Path', 'User'); \
         $parts = @(); if ($cur) {{ $parts = $cur -split ';' | Where-Object {{ $_ -ne '' }} }}; \
         if ($parts -contains $target) {{ Write-Output 'EXISTS'; exit 0 }}; \
         $newPath = ($parts + $target) -join ';'; \
         [Environment]::SetEnvironmentVariable('Path', $newPath, 'User'); \
         Write-Output 'ADDED'"
    );
    let out = hidden_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim() == "ADDED")
}

#[cfg(not(windows))]
fn add_to_user_path(_dir: &Path) -> std::result::Result<bool, String> {
    Ok(false)
}

#[cfg(windows)]
fn pick_folder_native(title: &str) -> std::result::Result<Option<String>, String> {
    let safe_title = title.replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; \
         $owner = New-Object System.Windows.Forms.Form; \
         $owner.TopMost = $true; \
         $dlg = New-Object System.Windows.Forms.FolderBrowserDialog; \
         $dlg.Description = '{safe_title}'; \
         $dlg.ShowNewFolderButton = $true; \
         if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {{ \
           [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
           Write-Output $dlg.SelectedPath \
         }}"
    );
    let out = hidden_command("powershell")
        .args(["-NoProfile", "-STA", "-Command", &script])
        .output()
        .map_err(|e| format!("無法啟動資料夾選擇視窗：{e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let selected = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if selected.is_empty() {
        Ok(None)
    } else {
        Ok(Some(selected))
    }
}

#[cfg(not(windows))]
fn pick_folder_native(_title: &str) -> std::result::Result<Option<String>, String> {
    Ok(None)
}

fn extract_embedded_plugin_bundle(
    bundle_root: &Path,
    log: &dyn Fn(String),
) -> std::result::Result<(), String> {
    fs::create_dir_all(bundle_root)
        .map_err(|e| format!("無法建立外掛目錄 {}：{e}", bundle_root.display()))?;
    for (rel, content) in EMBEDDED_PLUGIN_BUNDLE {
        let dest = bundle_root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("無法建立子目錄 {}：{e}", parent.display()))?;
        }
        fs::write(&dest, content.as_bytes())
            .map_err(|e| format!("無法寫入外掛檔案 {}：{e}", dest.display()))?;
    }
    log(format!(
        "[setup] 已釋放 {} 個內嵌外掛檔案至 {}",
        EMBEDDED_PLUGIN_BUNDLE.len(),
        bundle_root.display()
    ));
    Ok(())
}

fn default_bundle_dir() -> PathBuf {
    if let Some(local_data) = dirs::data_local_dir() {
        return local_data.join("VeriGuard").join("bundle");
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("share")
        .join("veriguard")
        .join("bundle")
}

fn default_install_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("bin")
}

fn bin_filename() -> &'static str {
    if cfg!(windows) {
        "veriguard.exe"
    } else {
        "veriguard"
    }
}

fn detect_sibling_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join(bin_filename());
    if candidate.is_file() && candidate != exe {
        Some(candidate)
    } else {
        None
    }
}

fn detect_repo_root() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.to_path_buf());
        }
    }
    for start in candidates {
        for ancestor in start.ancestors() {
            if ancestor.join("Cargo.toml").is_file()
                && ancestor
                    .join("configs")
                    .join("veriguard.example.toml")
                    .is_file()
            {
                return Some(ancestor.to_path_buf());
            }
        }
    }
    None
}

fn hidden_command(program: &str) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(program)
    }
}

fn run_cli(program: &str, args: &[&str]) -> std::result::Result<Output, String> {
    #[cfg(windows)]
    {
        let mut cmd = hidden_command("cmd");
        cmd.arg("/C").arg(program).args(args);
        cmd.output().map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        hidden_command(program)
            .args(args)
            .output()
            .map_err(|e| e.to_string())
    }
}

fn command_exists(program: &str) -> bool {
    // PATH-only existence check that never spawns a searcher: where.exe/which
    // would also match a same-named file in the current directory.
    #[cfg(windows)]
    {
        resolve_shim(program).is_ok()
    }
    #[cfg(not(windows))]
    {
        match std::env::var("PATH") {
            Ok(path_env) => std::env::split_paths(&path_env)
                .filter(|dir| !dir.as_os_str().is_empty())
                .any(|dir| dir.join(program).is_file()),
            Err(_) => false,
        }
    }
}

fn open_in_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        hidden_command("cmd")
            .args(["/C", "start", "", url])
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(url).spawn()?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(url).spawn()?;
        Ok(())
    }
}

fn is_allowed_localhost_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    let host_only = if lower.starts_with('[') {
        lower
            .split(']')
            .next()
            .map(|s| format!("{s}]"))
            .unwrap_or(lower)
    } else {
        lower.split(':').next().unwrap_or("").to_string()
    };
    matches!(host_only.as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

fn session_token_from_fill(
    fill: impl FnOnce(&mut [u8; 32]) -> std::result::Result<(), String>,
) -> Result<String> {
    let mut bytes = [0u8; 32];
    fill(&mut bytes).map_err(|err| {
        VeriGuardError::Config(format!(
            "failed to obtain a CSPRNG setup session token (failing closed): {err}"
        ))
    })?;
    Ok(hex::encode(bytes))
}

fn generate_session_token() -> Result<String> {
    session_token_from_fill(|bytes| getrandom::fill(bytes).map_err(|err| err.to_string()))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn read_http_request(
    stream: &mut TcpStream,
) -> std::result::Result<Option<HttpRequest>, HttpResponse> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    match reader.read_line(&mut request_line) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(_) => return Ok(None),
    }

    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = match parts.next() {
        Some(m) => m.to_string(),
        None => return Err(json_error(400, "Bad Request", "malformed request line")),
    };
    let path = match parts.next() {
        Some(p) => p.to_string(),
        None => return Err(json_error(400, "Bad Request", "missing request path")),
    };

    let mut headers = HashMap::new();
    let mut header_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|_| json_error(400, "Bad Request", "failed to read headers"))?;
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(json_error(
                431,
                "Request Header Fields Too Large",
                "headers too large",
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err(json_error(
            413,
            "Payload Too Large",
            "request body too large",
        ));
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|_| json_error(400, "Bad Request", "incomplete request body"))?;
    }

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nContent-Security-Policy: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        resp.status_code,
        resp.status_text,
        resp.content_type,
        resp.body.len(),
        CSP_HEADER,
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

fn json_ok(value: Value) -> HttpResponse {
    HttpResponse {
        status_code: 200,
        status_text: "OK",
        content_type: "application/json; charset=utf-8",
        body: serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

fn json_error(status_code: u16, status_text: &'static str, message: &str) -> HttpResponse {
    HttpResponse {
        status_code,
        status_text,
        content_type: "application/json; charset=utf-8",
        body: serde_json::to_vec(&json!({ "ok": false, "error": message }))
            .unwrap_or_else(|_| b"{\"ok\":false}".to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// Serializes tests that mutate global env (DSH_HOME / PATH / TEMP).
    static DSH_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Changes the process current directory and restores the original one on
    /// drop — including on panic. Only the Windows shim-resolution test uses it.
    #[cfg(windows)]
    struct CurrentDirGuard(PathBuf);

    #[cfg(windows)]
    impl CurrentDirGuard {
        fn set(path: &Path) -> CurrentDirGuard {
            let original = std::env::current_dir().expect("current dir");
            std::env::set_current_dir(path).expect("set current dir");
            CurrentDirGuard(original)
        }
    }

    #[cfg(windows)]
    impl Drop for CurrentDirGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    /// Sets an env var and restores the original value on drop — including on
    /// panic, so a failing test never leaks its sandbox into other tests.
    struct EnvVarGuard {
        key: &'static str,
        original: Option<String>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> EnvVarGuard {
            let original = std::env::var(key).ok();
            std::env::set_var(key, value);
            EnvVarGuard { key, original }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match self.original.take() {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    /// Writes a fake `dsh` CLI onto a directory that will be prepended to PATH.
    /// `noop` exits 0 and only records the DSH_HOME it saw; `install` also
    /// performs the two writes of the real `dsh plugin add` (dependency +
    /// dsh.profile.bundles entry), so post-install state can be asserted.
    fn write_fake_dsh(bin_dir: &Path, seen_file: &Path, mode: &str) {
        fs::create_dir_all(bin_dir).expect("fake bin");
        #[cfg(windows)]
        {
            let seen = seen_file.display().to_string();
            let update = bin_dir.join("dsh-add.js");
            fs::write(
                bin_dir.join("dsh.cmd"),
                format!(
                    "@echo off\r\necho %DSH_HOME%> \"{seen}\"\r\nnode \"%~dp0dsh-add.js\" %*\r\nexit /b 0\r\n"
                ),
            )
            .expect("fake dsh.cmd");
            if mode == "install" {
                fs::write(&update, FAKE_DSH_JS).expect("fake dsh-add.js");
            } else {
                let _ = fs::remove_file(&update);
            }
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let body = if mode == "install" {
                format!(
                    "#!/bin/sh{}printf '%s' \"$DSH_HOME\" > \"{}\"{}node '{}' \"$@\"{}exit 0{}",
                    "\n",
                    seen_file.display(),
                    "\n",
                    bin_dir.join("dsh-add.js").display(),
                    "\n",
                    "\n"
                )
            } else {
                format!(
                    "#!/bin/sh\nprintf '%s' \"$DSH_HOME\" > \"{}\"\nexit 0\n",
                    seen_file.display()
                )
            };
            fs::write(bin_dir.join("dsh"), body).expect("fake dsh");
            if mode == "install" {
                fs::write(bin_dir.join("dsh-add.js"), FAKE_DSH_JS).expect("fake dsh-add.js");
            }
            fs::set_permissions(bin_dir.join("dsh"), fs::Permissions::from_mode(0o755))
                .expect("chmod fake dsh");
        }
    }

    const FAKE_DSH_JS: &str = r#"const fs = require("fs");
const args = process.argv.slice(2);
let profile = "";
let spec = "";
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--profile") { profile = args[i + 1] || ""; i++; }
  else if (args[i] === "add") { spec = args[i + 1] || ""; i++; }
}
const pkgPath = process.env.DSH_HOME + "/profiles/" + profile + "/package.json";
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
pkg.dependencies = pkg.dependencies || {};
pkg.dependencies["@local/veriguard-dsh"] = spec;
pkg.dsh = pkg.dsh || {};
pkg.dsh.profile = pkg.dsh.profile || {};
pkg.dsh.profile.bundles = pkg.dsh.profile.bundles || [];
if (!pkg.dsh.profile.bundles.includes("@local/veriguard-dsh")) {
  pkg.dsh.profile.bundles.push("@local/veriguard-dsh");
}
fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
"#;

    #[test]
    fn dsh_profile_names_are_validated_at_the_boundary() {
        let quiet = |_msg: String| {};
        let missing = PathBuf::from("Z:/no-such-bundle");
        // Command-injection shapes, traversal, separators and empties are all
        // rejected at the boundary — before the (also missing) bundle is even
        // looked at, so the rejection cannot be about anything else.
        for bad in [
            "p&whoami", "a|b", "..", "x/y", "x\\y", "", " ", "a b", "dsh*", "a\tb", "%x%",
        ] {
            let err = install_dsh_plugin(&missing, &[bad.to_string()], &quiet)
                .expect_err("bad profile name must be rejected");
            assert!(err.contains("不合法"), "case {bad:?}: {err}");
        }
        // A valid name passes the boundary and then fails on the missing bundle.
        let err = install_dsh_plugin(&missing, &["dsh-tui".to_string()], &quiet)
            .expect_err("bundle missing");
        assert!(err.contains("不完整"), "unexpected error text: {err}");
    }

    #[test]
    fn install_dsh_plugin_aborts_before_packaging_on_incomplete_inputs() {
        let _guard = DSH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_temp_dir("dsh_install_guard");
        let quiet = |_msg: String| {};
        let bundle = root.join("bundle");
        fs::create_dir_all(bundle.join("plugins").join("dsh-veriguard")).expect("bundle dirs");

        // Embedded bundle without package.json -> nothing may be packaged or installed.
        let err = install_dsh_plugin(&bundle, &["dsh-tui".to_string()], &quiet)
            .expect_err("incomplete bundle");
        assert!(err.contains("不完整"), "unexpected error text: {err}");

        // Complete bundle but no DSH home: profiles are never invented.
        fs::write(
            bundle
                .join("plugins")
                .join("dsh-veriguard")
                .join("package.json"),
            "{\"name\": \"@local/veriguard-dsh\"}",
        )
        .expect("package.json");
        let _home_guard = EnvVarGuard::set("DSH_HOME", root.join("no-such-dsh-home"));
        let err = install_dsh_plugin(&bundle, &[], &quiet).expect_err("missing DSH home");
        assert!(err.contains("profiles"), "unexpected error text: {err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dsh_install_reports_per_profile_failures_and_passes_dsh_home_env() {
        let _guard = DSH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_temp_dir("dsh_install_partial");
        let quiet = |_msg: String| {};

        // Minimal embedded bundle (valid enough for `npm pack`).
        let plugin_dir = root.join("bundle").join("plugins").join("dsh-veriguard");
        fs::create_dir_all(&plugin_dir).expect("bundle dirs");
        fs::write(
            plugin_dir.join("package.json"),
            serde_json::to_string(&json!({
                "name": "@local/veriguard-dsh",
                "version": "0.0.0-test"
            }))
            .expect("json"),
        )
        .expect("plugin package.json");

        // Fake `dsh` on PATH: exits 0 without touching profiles (noop mode), so
        // the aggregation logic — including the post-install verification
        // failure for "ghost" — is tested without a real CLI.
        let fake_bin = root.join("fake-bin");
        let seen_file = root.join("seen-dsh-home.txt");
        write_fake_dsh(&fake_bin, &seen_file, "noop");

        let home = root.join("dsh-home");
        let profiles = home.join("profiles");
        fs::create_dir_all(profiles.join("ghost")).expect("ghost profile");
        fs::create_dir_all(profiles.join("good")).expect("good profile");
        // "good" reaches the post-install state; "ghost" never shows the bundle.
        fs::write(
            profiles.join("good").join("package.json"),
            serde_json::to_string(&json!({
                "dependencies": { "@local/veriguard-dsh": "file:C:/tmp/veriguard-dsh-0.0.3.tgz" },
                "dsh": { "profile": { "bundles": ["@deepseek-ai/dsh-base", "@local/veriguard-dsh"] } }
            }))
            .expect("json"),
        )
        .expect("good package.json");

        #[cfg(windows)]
        let sep = ";";
        #[cfg(not(windows))]
        let sep = ":";
        let _path_guard = EnvVarGuard::set(
            "PATH",
            format!(
                "{}{}{}",
                fake_bin.display(),
                sep,
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        let _home_guard = EnvVarGuard::set("DSH_HOME", &home);

        // A single failed profile -> attempted and failed are both reported.
        let summary =
            install_dsh_plugin(&root.join("bundle"), &["ghost".to_string()], &quiet).expect("run");
        assert_eq!(summary.attempted, vec!["ghost".to_string()]);
        assert_eq!(summary.failed, vec!["ghost".to_string()]);

        // Partial failure: the good profile succeeds, the failed one is named.
        let summary = install_dsh_plugin(
            &root.join("bundle"),
            &["good".to_string(), "ghost".to_string()],
            &quiet,
        )
        .expect("run");
        assert_eq!(
            summary.attempted,
            vec!["good".to_string(), "ghost".to_string()]
        );
        assert_eq!(summary.failed, vec!["ghost".to_string()]);

        // The fake dsh must have received the resolved sandbox home, not the
        // caller's inherited environment.
        let seen = fs::read_to_string(&seen_file).expect("fake dsh wrote DSH_HOME");
        assert!(
            seen.trim().ends_with("dsh-home"),
            "dsh must see the resolved DSH_HOME, got: {seen}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    // Windows-only: there resolve_shim walks PATH itself to find npm.cmd /
    // dsh.cmd. Elsewhere it returns the bare program name and the OS exec
    // (execvp) searches PATH, never the cwd, so there is nothing to resolve.
    #[cfg(windows)]
    #[test]
    fn resolve_shim_never_picks_a_same_named_file_in_the_current_directory() {
        let _guard = DSH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_temp_dir("shim_cwd");
        let untrusted = root.join("untrusted-cwd");
        fs::create_dir_all(&untrusted).expect("untrusted cwd");
        // A benign but untrusted shim that would exit 37 if anyone executed it;
        // the test only resolves, never runs it.
        fs::write(untrusted.join("npm.cmd"), "@echo off\r\nexit /b 37\r\n")
            .expect("benign npm.cmd");

        let resolved = {
            let _cwd_guard = CurrentDirGuard::set(&untrusted);
            resolve_shim("npm")
        };
        match resolved {
            Ok(path) => {
                assert_ne!(
                    path,
                    untrusted.join("npm.cmd"),
                    "resolve_shim must not pick a cwd file that is not on PATH"
                );
                assert!(
                    path.is_absolute(),
                    "resolved shim must be absolute: {path:?}"
                );
            }
            Err(err) => {
                // No npm on PATH at all is acceptable; the important part is
                // that the cwd shim was not selected.
                assert!(err.contains("PATH"), "unexpected error: {err}");
            }
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wizard_installs_from_persistent_vendor_and_survives_metacharacters() {
        let _guard = DSH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = unique_temp_dir("dsh_install_vendor");
        let quiet = |_msg: String| {};

        let plugin_dir = root.join("bundle").join("plugins").join("dsh-veriguard");
        fs::create_dir_all(&plugin_dir).expect("bundle dirs");
        fs::write(
            plugin_dir.join("package.json"),
            serde_json::to_string(&json!({
                "name": "@local/veriguard-dsh",
                "version": "0.0.0-test"
            }))
            .expect("json"),
        )
        .expect("plugin package.json");

        let fake_bin = root.join("fake-bin");
        let seen_file = root.join("seen-dsh-home.txt");
        write_fake_dsh(&fake_bin, &seen_file, "install");

        let home = root.join("dsh-home");
        fs::create_dir_all(home.join("profiles").join("good")).expect("profile");
        fs::write(
            home.join("profiles").join("good").join("package.json"),
            serde_json::to_string(&json!({ "name": "dsh-profile-good", "private": true }))
                .expect("json"),
        )
        .expect("profile package.json");

        #[cfg(windows)]
        let sep = ";";
        #[cfg(not(windows))]
        let sep = ":";
        let _path_guard = EnvVarGuard::set(
            "PATH",
            format!(
                "{}{}{}",
                fake_bin.display(),
                sep,
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        let _home_guard = EnvVarGuard::set("DSH_HOME", &home);

        // TEMP directories whose names are pure cmd metacharacters: with a
        // `cmd /C` splice these either truncate the path or run
        // `nonexistent_review_command`; with direct spawning they are just names.
        for tricky in [
            "amp&nonexistent_review_command",
            "pct%nonexistent_review_command%",
        ] {
            let tricky_root = root.join(tricky);
            fs::create_dir_all(&tricky_root).expect("tricky temp root");
            let _tmp_guard = EnvVarGuard::set("TEMP", &tricky_root);
            let _tmp_guard2 = EnvVarGuard::set("TMP", &tricky_root);

            let summary = install_dsh_plugin(&root.join("bundle"), &["good".to_string()], &quiet)
                .expect("install must succeed with metacharacter temp paths");
            assert!(summary.failed.is_empty(), "failed: {:?}", summary.failed);

            // The recorded dependency must point at the persistent vendor copy,
            // and that file must exist after the temp work dir is gone.
            let pkg: Value = serde_json::from_str(
                &fs::read_to_string(home.join("profiles").join("good").join("package.json"))
                    .expect("profile package.json"),
            )
            .expect("parse profile package.json");
            let dep = pkg["dependencies"]["@local/veriguard-dsh"]
                .as_str()
                .expect("dependency recorded");
            assert!(dep.starts_with("file:"), "dependency: {dep}");
            let dep_path = PathBuf::from(dep.trim_start_matches("file:"));
            assert!(
                dep_path.is_file(),
                "dependency file must exist after cleanup: {dep}"
            );
            assert!(
                dep_path.starts_with(home.join("profiles").join("good").join("vendor")),
                "dependency must live in the profile vendor dir: {dep}"
            );
            assert!(
                !dep.contains(tricky),
                "dependency must not reference the temp work dir: {dep}"
            );

            // The temp pack dir is cleaned up; nothing references it.
            let work =
                std::env::temp_dir().join(format!("veriguard-dsh-pack-{}", std::process::id()));
            assert!(
                !work.exists(),
                "temp pack dir must be removed: {}",
                work.display()
            );

            // The fake dsh must have seen the resolved sandbox home.
            let seen = fs::read_to_string(&seen_file).expect("fake dsh saw DSH_HOME");
            assert!(seen.trim().ends_with("dsh-home"), "seen: {seen}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dsh_profile_detection_reads_dependency_and_enabled_bundle() {
        let root = unique_temp_dir("dsh_profile_detect");
        let profiles = root.join("profiles");
        fs::create_dir_all(profiles.join("alpha")).expect("alpha");
        fs::create_dir_all(profiles.join("beta")).expect("beta");
        fs::write(profiles.join("loose.txt"), "not a profile").expect("stray file");

        let mut names = list_dsh_profiles(&root);
        names.sort();
        assert_eq!(names, vec!["alpha".to_string(), "beta".to_string()]);

        // alpha: installed and enabled.
        fs::write(
            profiles.join("alpha").join("package.json"),
            serde_json::to_string(&json!({
                "dependencies": { "@local/veriguard-dsh": "file:C:/tmp/veriguard-dsh-0.0.3.tgz" },
                "dsh": { "profile": { "bundles": ["@deepseek-ai/dsh-base", "@local/veriguard-dsh"] } }
            }))
            .expect("json"),
        )
        .expect("alpha package.json");
        assert!(profile_has_dsh_bundle(&profiles.join("alpha")));

        // beta: dependency present but bundle not enabled -> not considered installed.
        fs::write(
            profiles.join("beta").join("package.json"),
            serde_json::to_string(&json!({
                "dependencies": { "@local/veriguard-dsh": "file:C:/tmp/veriguard-dsh-0.0.3.tgz" },
                "dsh": { "profile": { "bundles": ["@deepseek-ai/dsh-base"] } }
            }))
            .expect("json"),
        )
        .expect("beta package.json");
        assert!(!profile_has_dsh_bundle(&profiles.join("beta")));
        assert!(!profile_has_dsh_bundle(&profiles.join("missing")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn setup_server_env_auth_and_scaffold_flow() {
        let server = SetupServer::bind(&SetupServerOptions {
            port: 0,
            open_browser: false,
        })
        .expect("bind setup server");
        let base_url = server.url();
        let token = server.token().to_string();
        let handle = thread::spawn(move || server.run_until_shutdown());

        // 1. Index HTML embeds session token
        let html = ureq::get(&base_url)
            .call()
            .expect("GET /")
            .body_mut()
            .read_to_string()
            .expect("html");
        assert!(html.contains(&token));

        // 2. Rejects unauthorized API call
        let unauth = ureq::get(&format!("{base_url}api/env")).call();
        match unauth {
            Err(ureq::Error::StatusCode(code)) => assert_eq!(code, 403),
            other => panic!("expected 403, got {other:?}"),
        }

        // 3. Authorized /api/env succeeds
        let env: Value = ureq::get(&format!("{base_url}api/env"))
            .header("X-VeriGuard-Token", &token)
            .call()
            .expect("GET /api/env")
            .body_mut()
            .read_json()
            .expect("env json");
        assert!(env["default_install_dir"].is_string());

        // 4. Direct scaffold_project test (preserves existing files)
        let proj = unique_temp_dir("veriguard_setup_proj");
        scaffold_project(&proj, &|_| {}).expect("scaffold");
        assert!(proj.join("veriguard.toml").is_file());
        assert!(proj.join("RESEARCH_CONTRACT.md").is_file());
        fs::write(proj.join("veriguard.toml"), "# custom\n").expect("overwrite");
        scaffold_project(&proj, &|_| {}).expect("scaffold again");
        assert_eq!(
            fs::read_to_string(proj.join("veriguard.toml")).expect("read"),
            "# custom\n"
        );

        // 5. Embedded plugin bundle extraction test (Claude / Codex / DeepSeek Harness)
        let bundle = unique_temp_dir("veriguard_setup_bundle");
        extract_embedded_plugin_bundle(&bundle, &|_| {}).expect("extract bundle");
        assert!(bundle.join(".claude-plugin/marketplace.json").is_file());
        assert!(bundle.join("plugins/veriguard/hooks/hooks.json").is_file());
        assert!(bundle
            .join("plugins/veriguard/hooks/codex-hooks.json")
            .is_file());
        assert!(bundle.join("plugins/dsh-veriguard/index.js").is_file());
        assert!(bundle
            .join("plugins/dsh-veriguard/lib/veriguard.js")
            .is_file());

        // 6. Graceful shutdown
        let shut: Value = ureq::post(&format!("{base_url}api/shutdown"))
            .header("X-VeriGuard-Token", &token)
            .send_json(json!({}))
            .expect("shutdown")
            .body_mut()
            .read_json()
            .expect("json");
        assert_eq!(shut["ok"], Value::Bool(true));
        handle.join().expect("join").expect("clean exit");

        let _ = fs::remove_dir_all(&proj);
        let _ = fs::remove_dir_all(&bundle);
    }

    #[test]
    fn setup_session_token_is_32_byte_csprng_and_fails_closed() {
        let token_a = generate_session_token().expect("CSPRNG token");
        let token_b = generate_session_token().expect("CSPRNG token");
        assert_eq!(token_a.len(), 64, "32 bytes must hex-encode to 64 chars");
        assert!(token_a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(token_a, token_b);

        let failed = session_token_from_fill(|_| Err("entropy unavailable".to_string()));
        assert!(
            failed.is_err(),
            "token generation must fail closed when no CSPRNG is available"
        );
    }
}
