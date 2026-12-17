use crate::auditor;
use crate::config::{expand_tilde, recommended_key_file_path, Config};
use crate::grants;
use crate::policy::{normalize_lexical, strip_verbatim_prefix, ImmutableMatcher};
use crate::scanner;
use crate::vault;
use crate::{auditlog, Result, VeriGuardError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const INDEX_HTML: &str = include_str!("ui_assets/index.html");
const STYLE_CSS: &str = include_str!("ui_assets/style.css");
const APP_JS: &str = include_str!("ui_assets/app.js");
const CONTRACT_TEMPLATE: &str = include_str!("../configs/CONTRACT.example.md");

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

const CSP_HEADER: &str = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'";

/// Options for launching the local configuration Web UI server.
#[derive(Debug, Clone)]
pub struct UiServerOptions {
    pub project_root: PathBuf,
    pub config_path: PathBuf,
    pub port: u16,
    pub open_browser: bool,
}

/// Running local UI server handle (also usable in integration tests).
pub struct UiServer {
    listener: TcpListener,
    addr: SocketAddr,
    token: String,
    project_root: PathBuf,
    config_path: PathBuf,
    shutdown: Arc<AtomicBool>,
}

#[derive(Debug)]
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

#[derive(Debug, Deserialize)]
struct KeyFileWriteRequest {
    path: String,
    api_key: String,
}

#[derive(Debug, Deserialize)]
struct ContractWriteRequest {
    contract_file: String,
    content: String,
}

impl UiServer {
    /// Bind the local UI server on `127.0.0.1:<port>` (use `port = 0` for an ephemeral port).
    pub fn bind(options: &UiServerOptions) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", options.port)).map_err(|e| {
            VeriGuardError::Config(format!(
                "failed to bind local UI server on 127.0.0.1:{}: {e}",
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
            project_root: options.project_root.clone(),
            config_path: options.config_path.clone(),
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.addr.port())
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Run the accept loop until `POST /api/shutdown` or the shutdown flag is triggered.
    pub fn run_until_shutdown(self) -> Result<()> {
        while !self.shutdown.load(Ordering::SeqCst) {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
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
            Ok(Some(req)) => req,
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
                let html = INDEX_HTML.replace("__VERIGUARD_TOKEN__", &self.token);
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
                body: STYLE_CSS.as_bytes().to_vec(),
            },
            ("GET", "/app.js") => HttpResponse {
                status_code: 200,
                status_text: "OK",
                content_type: "application/javascript; charset=utf-8",
                body: APP_JS.as_bytes().to_vec(),
            },
            ("GET", "/api/state") => self.api_get_state(),
            ("POST", "/api/config") => self.api_save_config(&req.body),
            ("POST", "/api/key-file") => self.api_write_key_file(&req.body),
            ("POST", "/api/test-connection") => self.api_test_connection(&req.body),
            ("POST", "/api/contract") => self.api_save_contract(&req.body),
            ("GET", "/api/grants") => self.api_list_grants(),
            ("POST", "/api/grants/approve") => self.api_approve_grant(&req.body),
            ("POST", "/api/grants/revoke") => self.api_revoke_grant(&req.body),
            ("GET", "/api/scan") => self.api_scan(),
            ("POST", "/api/scan/apply") => self.api_scan_apply(&req.body),
            ("POST", "/api/shutdown") => {
                self.shutdown.store(true, Ordering::SeqCst);
                json_ok(json!({ "ok": true, "message": "server shutting down" }))
            }
            _ => json_error(404, "Not Found", "route not found"),
        }
    }

    fn load_current_config(&self) -> Result<(Config, bool)> {
        if self.config_path.is_file() {
            let cfg = Config::load(Some(&self.config_path), &self.project_root)?;
            Ok((cfg, true))
        } else {
            Ok((Config::default(), false))
        }
    }

    fn api_get_state(&self) -> HttpResponse {
        let (config, config_exists) = match self.load_current_config() {
            Ok(v) => v,
            Err(err) => {
                return json_error(500, "Internal Server Error", &err.to_string());
            }
        };

        let key_status = auditor::inspect_key_status(&config);
        let contract_path = self.project_root.join(&config.cross_auditor.contract_file);
        let contract_exists = contract_path.is_file();
        let contract_content = if contract_exists {
            fs::read_to_string(&contract_path).unwrap_or_default()
        } else {
            String::new()
        };

        let (snapshots, snapshots_error) = match vault::list_snapshots(&config, &self.project_root)
        {
            Ok(snapshots) => (snapshots.into_iter().take(20).collect::<Vec<_>>(), None),
            Err(err) => (Vec::new(), Some(err.to_string())),
        };
        let (vault_usage, vault_usage_error) =
            match vault::vault_disk_usage(&config, &self.project_root) {
                Ok(usage) => (Some(usage), None),
                Err(err) => (None, Some(err.to_string())),
            };

        grants::expire_stale(&config, &self.project_root);
        let grant_records = grants::list(&config, &self.project_root);
        let mut self_grant_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for record in &grant_records {
            if record.caller.as_deref() == Some("agent")
                && matches!(
                    record.state,
                    grants::GrantState::Approved
                        | grants::GrantState::Consumed
                        | grants::GrantState::ConsumedNoEffect
                        | grants::GrantState::Finalized
                )
            {
                let session = record
                    .session_id
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());
                *self_grant_counts.entry(session).or_default() += 1;
            }
        }
        let audit_tail = auditlog::tail(&config, &self.project_root, 10);
        let protection_entries = ImmutableMatcher::new(&config, &self.project_root)
            .map(|m| {
                m.entries()
                    .iter()
                    .map(|e| {
                        json!({
                            "patterns": e.patterns,
                            "tier": e.tier_label(),
                            "allow_single_grant": e.allow_single_grant,
                            "allow_agent_self_grant": e.allow_agent_self_grant,
                            "source": e.source,
                            "delegated_guard": e.delegated_guard,
                            "delegated_note": e.delegated_note,
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let binary_path = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "veriguard".to_string());

        json_ok(json!({
            "project_root": self.project_root.display().to_string(),
            "config_path": self.config_path.display().to_string(),
            "config_exists": config_exists,
            "config": config,
            "defaults": Config::default(),
            "key_status": key_status,
            "auditor_destination": auditor::effective_endpoint(&config),
            "auditor_env_endpoint_override": auditor::env_endpoint_override(),
            "recommended_key_file": recommended_key_file_path(),
            "binary_path": binary_path,
            "contract": {
                "path": contract_path.display().to_string(),
                "exists": contract_exists,
                "content": contract_content,
                "template": CONTRACT_TEMPLATE,
            },
            "snapshots": snapshots,
            "snapshots_error": snapshots_error,
            "vault_usage": vault_usage,
            "vault_usage_error": vault_usage_error,
            "grants": grant_records,
            "self_grant_counts": self_grant_counts,
            "audit_tail": audit_tail,
            "protection_entries": protection_entries,
        }))
    }

    fn api_save_config(&self, body: &[u8]) -> HttpResponse {
        let mut cfg: Config = match serde_json::from_slice(body) {
            Ok(c) => c,
            Err(err) => {
                return json_error(400, "Bad Request", &format!("設定格式錯誤：{err}"));
            }
        };
        cfg.normalize();

        if let Err(errors) = cfg.validate() {
            return json_error(400, "Bad Request", &errors.join("；"));
        }

        if let Err(err) = cfg.save(&self.config_path) {
            return json_error(
                500,
                "Internal Server Error",
                &format!("寫入設定檔失敗：{err}"),
            );
        }

        let key_status = auditor::inspect_key_status(&cfg);
        json_ok(json!({
            "ok": true,
            "message": format!("已儲存設定至 {}", self.config_path.display()),
            "config": cfg,
            "key_status": key_status,
        }))
    }

    fn api_write_key_file(&self, body: &[u8]) -> HttpResponse {
        let req: KeyFileWriteRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                return json_error(400, "Bad Request", &format!("請求格式錯誤：{err}"));
            }
        };

        let trimmed_path = req.path.trim();
        let trimmed_key = req.api_key.trim();
        if trimmed_path.is_empty() {
            return json_error(400, "Bad Request", "金鑰檔路徑不得為空");
        }
        if trimmed_key.is_empty() {
            return json_error(400, "Bad Request", "API Key 不得為空");
        }

        let expanded = expand_tilde(trimmed_path);
        let resolved = if expanded.is_absolute() {
            normalize_lexical(&expanded)
        } else {
            normalize_lexical(&self.project_root.join(&expanded))
        };

        if is_inside_directory(&resolved, &self.project_root) {
            return json_error(
                400,
                "Bad Request",
                "為避免將明文 API Key 誤提交至版本控制，金鑰檔不可建立於專案目錄內；請改用專案外路徑（例如 ~/.config/veriguard/judge.key）。",
            );
        }

        if let Some(parent) = resolved.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                return json_error(
                    500,
                    "Internal Server Error",
                    &format!("無法建立金鑰目錄：{err}"),
                );
            }
        }

        if let Err(err) = write_secret_file(&resolved, trimmed_key) {
            return json_error(
                500,
                "Internal Server Error",
                &format!("無法寫入金鑰檔：{err}"),
            );
        }

        let mut cfg = self
            .load_current_config()
            .map(|(c, _)| c)
            .unwrap_or_default();
        cfg.cross_auditor.api_key_file = Some(trimmed_path.to_string());
        let key_status = auditor::inspect_key_status(&cfg);

        json_ok(json!({
            "ok": true,
            "path": resolved.display().to_string(),
            "message": format!("已安全寫入金鑰檔：{}（請點擊下方「儲存 veriguard.toml」使設定生效）", resolved.display()),
            "key_status": key_status,
        }))
    }

    fn api_test_connection(&self, body: &[u8]) -> HttpResponse {
        let draft: Config = match serde_json::from_slice(body) {
            Ok(c) => c,
            Err(err) => {
                return json_error(400, "Bad Request", &format!("測試設定格式錯誤：{err}"));
            }
        };

        let result = auditor::test_connection(&draft);
        json_ok(serde_json::to_value(result).unwrap_or_else(|_| json!({ "ok": false })))
    }

    fn api_save_contract(&self, body: &[u8]) -> HttpResponse {
        let req: ContractWriteRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => {
                return json_error(400, "Bad Request", &format!("請求格式錯誤：{err}"));
            }
        };

        let rel = req.contract_file.trim();
        let target = match resolve_project_relative_file(&self.project_root, rel) {
            Ok(p) => p,
            Err(msg) => return json_error(400, "Bad Request", &msg),
        };

        if let Some(parent) = target.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                return json_error(
                    500,
                    "Internal Server Error",
                    &format!("無法建立契約目錄：{err}"),
                );
            }
        }

        if let Err(err) = fs::write(&target, req.content.as_bytes()) {
            return json_error(
                500,
                "Internal Server Error",
                &format!("無法寫入契約檔：{err}"),
            );
        }

        json_ok(json!({
            "ok": true,
            "path": target.display().to_string(),
            "message": format!("已儲存契約檔：{}", target.display()),
        }))
    }

    fn api_list_grants(&self) -> HttpResponse {
        let (config, _) = match self.load_current_config() {
            Ok(v) => v,
            Err(err) => return json_error(500, "Internal Server Error", &err.to_string()),
        };
        grants::expire_stale(&config, &self.project_root);
        json_ok(json!({
            "grants": grants::list(&config, &self.project_root),
            "audit_tail": auditlog::tail(&config, &self.project_root, 10),
        }))
    }

    fn api_approve_grant(&self, body: &[u8]) -> HttpResponse {
        #[derive(Deserialize)]
        struct ApproveRequest {
            request_id: String,
            #[serde(default)]
            reason: Option<String>,
            #[serde(default)]
            grantor: Option<String>,
        }
        let req: ApproveRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return json_error(400, "Bad Request", &format!("請求格式錯誤：{err}")),
        };
        let (config, _) = match self.load_current_config() {
            Ok(v) => v,
            Err(err) => return json_error(500, "Internal Server Error", &err.to_string()),
        };
        let grantor = req
            .grantor
            .filter(|g| !g.trim().is_empty())
            .or_else(|| Some("web-ui".to_string()));
        match grants::approve(
            &config,
            &self.project_root,
            req.request_id.trim(),
            req.reason.as_deref(),
            grantor.as_deref(),
        ) {
            Ok(record) => json_ok(json!({
                "ok": true,
                "message": format!(
                    "已核准單次放行 {}（僅限本次修改）；下一次代理重試時自動放行，完成後自動更新基準。",
                    record.request_id
                ),
                "grant": record,
            })),
            Err(err) => json_error(400, "Bad Request", &err.to_string()),
        }
    }

    fn api_revoke_grant(&self, body: &[u8]) -> HttpResponse {
        #[derive(Deserialize)]
        struct RevokeRequest {
            request_id: String,
        }
        let req: RevokeRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return json_error(400, "Bad Request", &format!("請求格式錯誤：{err}")),
        };
        let (config, _) = match self.load_current_config() {
            Ok(v) => v,
            Err(err) => return json_error(500, "Internal Server Error", &err.to_string()),
        };
        match grants::revoke(&config, &self.project_root, req.request_id.trim()) {
            Ok(record) => json_ok(json!({
                "ok": true,
                "message": format!("已撤銷放行請求 {}", record.request_id),
            })),
            Err(err) => json_error(400, "Bad Request", &err.to_string()),
        }
    }

    fn api_scan(&self) -> HttpResponse {
        match scanner::scan_project(&self.project_root) {
            Ok(scan) => serde_json::to_value(&scan)
                .map(json_ok)
                .unwrap_or_else(|_| json_ok(json!({}))),
            Err(err) => json_error(500, "Internal Server Error", &err.to_string()),
        }
    }

    fn api_scan_apply(&self, body: &[u8]) -> HttpResponse {
        #[derive(Deserialize)]
        struct ScanApplyRequest {
            /// Indices into the suggestion list returned by `GET /api/scan`.
            indices: Vec<usize>,
        }
        let req: ScanApplyRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return json_error(400, "Bad Request", &format!("請求格式錯誤：{err}")),
        };
        let scan = match scanner::scan_project(&self.project_root) {
            Ok(s) => s,
            Err(err) => return json_error(500, "Internal Server Error", &err.to_string()),
        };
        let selected: Vec<scanner::Suggestion> = req
            .indices
            .iter()
            .filter_map(|i| scan.suggestions.get(*i).cloned())
            .collect();
        if selected.is_empty() {
            return json_error(400, "Bad Request", "未選取任何建議");
        }

        let (mut config, _) = match self.load_current_config() {
            Ok(v) => v,
            Err(err) => return json_error(500, "Internal Server Error", &err.to_string()),
        };
        let applied = scanner::apply_suggestions(&mut config, &selected);
        if let Err(errors) = config.validate() {
            return json_error(400, "Bad Request", &errors.join("；"));
        }
        if let Err(err) = config.save(&self.config_path) {
            return json_error(
                500,
                "Internal Server Error",
                &format!("寫入設定檔失敗：{err}"),
            );
        }
        auditlog::try_append_event(
            &config,
            &self.project_root,
            auditlog::make_event(
                "protection_updated",
                json!({ "source": "web-ui scan", "applied": applied }),
            ),
        );
        json_ok(json!({
            "ok": true,
            "applied": applied,
            "message": format!("已套用 {applied} 條掃描建議至 {}", self.config_path.display()),
        }))
    }
}

/// Launch the interactive local Web UI server and block until shutdown.
pub fn run_ui_server(options: UiServerOptions) -> Result<()> {
    let server = UiServer::bind(&options)?;
    let url = server.url();
    println!("VeriGuard 設定控制台已啟動：{url}");
    println!("專案目錄：{}", options.project_root.display());
    println!("設定檔案：{}", options.config_path.display());
    println!("按 Ctrl+C 或在網頁點擊「關閉介面伺服器」即可停止。");

    if options.open_browser {
        if let Err(err) = open_in_browser(&url) {
            eprintln!("[VeriGuard UI] 無法自動開啟瀏覽器（{err}），請手動開啟：{url}");
        }
    }

    server.run_until_shutdown()
}

fn open_in_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        Command::new("cmd").args(["/C", "start", "", url]).spawn()?;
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

fn write_secret_file(path: &Path, secret: &str) -> std::io::Result<()> {
    fs::write(path, format!("{secret}\n").as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn resolve_project_relative_file(
    project_root: &Path,
    rel: &str,
) -> std::result::Result<PathBuf, String> {
    if rel.is_empty() {
        return Err("契約檔路徑不得為空".to_string());
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err("契約檔必須是相對於專案根目錄的路徑".to_string());
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("契約檔路徑不可包含 `..` 或越出專案根目錄".to_string());
            }
            _ => {}
        }
    }
    Ok(project_root.join(p))
}

/// Canonicalize `path`, falling back to canonicalizing its nearest existing
/// ancestor and re-appending the remaining components.
///
/// Guard checks compare a target path that usually does **not** exist yet (the
/// key file the user is about to create) against a directory that does. A plain
/// `fs::canonicalize` on the target therefore fails and the lexical fallback
/// keeps whatever spelling the caller used. Whenever that spelling differs from
/// the canonical directory - Windows 8.3 short names, junctions or reparse
/// points (GitHub Actions runners keep `TEMP` under `D:\_temp`), or a different
/// drive-letter case - the prefix comparison breaks and the guard silently
/// allows writing a plaintext API key inside the repository.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return strip_verbatim_prefix(&canon);
    }

    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path.to_path_buf();
    while let Some(name) = cursor.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() || parent == cursor {
            break;
        }
        cursor = parent.to_path_buf();
        if let Ok(canon) = fs::canonicalize(&cursor) {
            let mut out = strip_verbatim_prefix(&canon);
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return out;
        }
    }

    normalize_lexical(path)
}

fn is_inside_directory(candidate: &Path, dir: &Path) -> bool {
    let dir_norm = canonicalize_best_effort(dir);
    let cand_norm = canonicalize_best_effort(candidate);

    if cfg!(windows) {
        let dir_s = dir_norm.to_string_lossy().to_ascii_lowercase();
        let cand_s = cand_norm.to_string_lossy().to_ascii_lowercase();
        cand_s == dir_s
            || cand_s.starts_with(&format!("{dir_s}\\"))
            || cand_s.starts_with(&format!("{dir_s}/"))
    } else {
        cand_norm.starts_with(&dir_norm)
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
            "failed to obtain a CSPRNG session token (failing closed): {err}"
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
            "request body exceeds 2 MiB limit",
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
    use crate::config::AuditorProvider;

    /// HTTP client with explicit timeouts: the in-process server is single
    /// threaded, so an unanswered request must fail the test instead of
    /// blocking the CI runner forever.
    fn test_http_agent() -> ureq::Agent {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_per_read(Some(Duration::from_secs(10)))
            .timeout_per_write(Some(Duration::from_secs(10)))
            .build();
        ureq::Agent::new_with_config(config)
    }

    #[test]
    fn ui_assets_use_backend_auditor_destination() {
        assert!(
            APP_JS.contains("applyConfigToForm(data.config, data.auditor_destination)"),
            "the UI must display the backend-provided effective auditor destination"
        );
        assert!(
            APP_JS.contains("function applyConfigToForm(cfg, backendDestination = null)"),
            "applyConfigToForm must accept the backend destination override"
        );
        assert!(
            APP_JS.contains("state.auditorEnvEndpointOverride")
                && APP_JS.contains("state.auditorDestinationOverride"),
            "form interactions must preserve the backend/env effective destination"
        );
        assert!(INDEX_HTML.contains("id=\"auditor-destination\""));
    }

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn spawn_mock_judge_server() -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock judge");
        let port = listener.local_addr().expect("addr").port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = read_http_request(&mut stream);
                let body = r#"{"choices":[{"message":{"content":"{\"verdict\":\"PASS\",\"mismatch_detected\":false,\"category\":\"NONE\",\"evidence\":\"connectivity ok\",\"remediation\":\"\"}"}}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        (
            format!("http://127.0.0.1:{port}/v1/chat/completions"),
            handle,
        )
    }

    #[test]
    fn ui_server_grants_scan_and_approval_flow() {
        let project_dir = unique_temp_dir("veriguard_ui_grants");
        let config_path = project_dir.join("veriguard.toml");
        fs::write(&config_path, "[general]\nfail_closed = true\n").expect("seed config");
        fs::create_dir_all(project_dir.join("eval")).expect("seed eval dir");
        fs::write(project_dir.join("eval/metrics.py"), "x").expect("seed eval file");
        fs::create_dir_all(project_dir.join("tests")).expect("seed tests dir");
        fs::write(project_dir.join("tests/golden.json"), "{\"acc\": 0.9}\n").expect("seed golden");

        let server = UiServer::bind(&UiServerOptions {
            project_root: project_dir.clone(),
            config_path: config_path.clone(),
            port: 0,
            open_browser: false,
        })
        .expect("bind ui server");
        let base_url = server.url();
        let token = server.token().to_string();
        let server_thread = thread::spawn(move || server.run_until_shutdown());
        let http = test_http_agent();

        let get = |path: &str| -> Value {
            http.get(&format!("{base_url}{}", path.trim_start_matches('/')))
                .header("X-VeriGuard-Token", &token)
                .call()
                .expect("GET")
                .body_mut()
                .read_json()
                .expect("json")
        };
        let post = |path: &str, body: Value| -> Value {
            http.post(&format!("{base_url}{}", path.trim_start_matches('/')))
                .header("X-VeriGuard-Token", &token)
                .send_json(body)
                .expect("POST")
                .body_mut()
                .read_json()
                .expect("json")
        };
        let post_status = |path: &str, body: Value| -> u16 {
            match http
                .post(&format!("{base_url}{}", path.trim_start_matches('/')))
                .header("X-VeriGuard-Token", &token)
                .send_json(body)
            {
                Err(ureq::Error::StatusCode(code)) => code,
                other => panic!("expected HTTP error status, got {other:?}"),
            }
        };

        // 1. Scan returns project-specific suggestions (eval exists, nonexistent trees absent).
        let scan = get("/api/scan");
        let suggestions = scan["suggestions"].as_array().expect("suggestions");
        let suggested_paths: Vec<&str> = suggestions
            .iter()
            .flat_map(|s| {
                s["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p.as_str().unwrap())
            })
            .collect();
        assert!(suggested_paths.contains(&"eval/**"));
        assert!(!suggested_paths.contains(&"benchmarks/**"));

        // 2. Applying the golden suggestion records a locked tier rule.
        let golden_idx = suggestions
            .iter()
            .position(|s| {
                s["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p.as_str() == Some("eval/**"))
            })
            .expect("eval suggestion index");
        let applied = post("/api/scan/apply", json!({ "indices": [golden_idx] }));
        assert_eq!(applied["ok"], Value::Bool(true));
        let reloaded = Config::load(Some(&config_path), &project_dir).expect("reload");
        assert!(reloaded.protection.rules.iter().any(
            |r| r.tier == crate::config::Tier::Locked && r.paths.iter().any(|p| p == "eval/**")
        ));

        // 3. State exposes grants + protection entries.
        let state = get("/api/state");
        assert!(!state["protection_entries"]
            .as_array()
            .expect("entries")
            .is_empty());
        assert_eq!(state["grants"].as_array().map(Vec::len), Some(0));
        // Vault usage/error fields are always present so the UI can distinguish
        // "empty" from "failed to read" instead of silently showing nothing.
        assert!(state.get("vault_usage").is_some());
        assert!(state.get("vault_usage_error").is_some());
        assert!(state.get("snapshots_error").is_some());
        assert!(state.get("self_grant_counts").is_some());
        assert!(
            state["protection_entries"]
                .as_array()
                .and_then(|entries| entries.first())
                .and_then(|entry| entry.get("allow_agent_self_grant"))
                .is_some(),
            "protection entries must expose the rule-level self-grant opt-in"
        );

        // 4. Approving an unknown request id returns a 400 (not a panic/fail-open).
        assert_eq!(
            post_status(
                "/api/grants/approve",
                json!({ "request_id": "0123456789abcdef" })
            ),
            400
        );

        // 5. Revoke of an unknown id also 400s.
        assert_eq!(
            post_status(
                "/api/grants/revoke",
                json!({ "request_id": "0123456789abcdef" })
            ),
            400
        );

        let shut: Value = post("/api/shutdown", json!({}));
        assert_eq!(shut["ok"], Value::Bool(true));
        server_thread
            .join()
            .expect("join")
            .expect("server exited cleanly");

        let _ = fs::remove_dir_all(&project_dir);
    }

    #[test]
    fn ui_server_end_to_end_api_and_security_checks() {
        let project_dir = unique_temp_dir("veriguard_ui_proj");
        let external_dir = unique_temp_dir("veriguard_ui_ext");
        let config_path = project_dir.join("veriguard.toml");

        let server = UiServer::bind(&UiServerOptions {
            project_root: project_dir.clone(),
            config_path: config_path.clone(),
            port: 0,
            open_browser: false,
        })
        .expect("bind ui server");

        let base_url = server.url();
        let token = server.token().to_string();
        let server_thread = thread::spawn(move || server.run_until_shutdown());
        let http = test_http_agent();

        // 1. HTML index includes embedded session token & CSP header
        let mut index_resp = http.get(&base_url).call().expect("GET /");
        assert_eq!(index_resp.status(), 200);
        assert!(index_resp
            .headers()
            .get("Content-Security-Policy")
            .is_some());
        let html = index_resp.body_mut().read_to_string().expect("html body");
        assert!(html.contains(&token));

        // 2. API rejects missing token with 403
        let unauth = http.get(&format!("{base_url}api/state")).call();
        match unauth {
            Err(ureq::Error::StatusCode(code)) => assert_eq!(code, 403),
            other => panic!("expected 403 for missing token, got {other:?}"),
        }

        // 3. API state returns defaults when veriguard.toml does not exist yet
        let state: Value = http
            .get(&format!("{base_url}api/state"))
            .header("X-VeriGuard-Token", &token)
            .call()
            .expect("GET /api/state")
            .body_mut()
            .read_json()
            .expect("state json");
        assert_eq!(state["config_exists"], Value::Bool(false));

        // 4. Writing key file inside project_root is rejected (prevents accidental git commit)
        let inside_key = project_dir.join("leak.key");
        let bad_key_res = http
            .post(&format!("{base_url}api/key-file"))
            .header("X-VeriGuard-Token", &token)
            .send_json(json!({
                "path": inside_key.display().to_string(),
                "api_key": "sk-test-secret"
            }));
        match bad_key_res {
            Err(ureq::Error::StatusCode(code)) => assert_eq!(code, 400),
            other => panic!("expected 400 for in-project key file, got {other:?}"),
        }

        // 5. Writing key file outside project_root succeeds
        let outside_key = external_dir.join("judge.key");
        let ok_key: Value = http
            .post(&format!("{base_url}api/key-file"))
            .header("X-VeriGuard-Token", &token)
            .send_json(json!({
                "path": outside_key.display().to_string(),
                "api_key": "sk-test-secret-123"
            }))
            .expect("POST /api/key-file")
            .body_mut()
            .read_json()
            .expect("key json");
        assert_eq!(ok_key["ok"], Value::Bool(true));
        assert_eq!(ok_key["key_status"]["ready"], Value::Bool(true));
        assert_eq!(
            fs::read_to_string(&outside_key).expect("read key").trim(),
            "sk-test-secret-123"
        );

        // 6. Save config and verify veriguard.toml loads identically
        let mut cfg = Config::default();
        cfg.cross_auditor.provider = AuditorProvider::OpenaiCompatible;
        cfg.cross_auditor.model = "deepseek-chat".to_string();
        cfg.cross_auditor.api_key_file = Some(outside_key.display().to_string());
        let (mock_endpoint, mock_handle) = spawn_mock_judge_server();
        cfg.cross_auditor.endpoint_override = Some(mock_endpoint);

        let save_res: Value = http
            .post(&format!("{base_url}api/config"))
            .header("X-VeriGuard-Token", &token)
            .send_json(serde_json::to_value(&cfg).expect("cfg value"))
            .expect("POST /api/config")
            .body_mut()
            .read_json()
            .expect("save json");
        assert_eq!(save_res["ok"], Value::Bool(true));
        assert!(config_path.is_file());
        let reloaded = Config::load(Some(&config_path), &project_dir).expect("reload config");
        assert_eq!(reloaded, cfg);

        // 7. Test connection against local mock judge server
        let test_res: Value = http
            .post(&format!("{base_url}api/test-connection"))
            .header("X-VeriGuard-Token", &token)
            .send_json(serde_json::to_value(&cfg).expect("cfg value"))
            .expect("POST /api/test-connection")
            .body_mut()
            .read_json()
            .expect("test json");
        assert_eq!(test_res["ok"], Value::Bool(true));
        assert_eq!(test_res["verdict_parsed"], Value::Bool(true));
        let _ = mock_handle.join();

        // 8. Contract path traversal rejected; valid contract saved
        let bad_contract = http
            .post(&format!("{base_url}api/contract"))
            .header("X-VeriGuard-Token", &token)
            .send_json(json!({
                "contract_file": "../escape.md",
                "content": "bad"
            }));
        match bad_contract {
            Err(ureq::Error::StatusCode(code)) => assert_eq!(code, 400),
            other => panic!("expected 400 for contract traversal, got {other:?}"),
        }

        let ok_contract: Value = http
            .post(&format!("{base_url}api/contract"))
            .header("X-VeriGuard-Token", &token)
            .send_json(json!({
                "contract_file": "RESEARCH_CONTRACT.md",
                "content": "# My Contract\n"
            }))
            .expect("POST /api/contract")
            .body_mut()
            .read_json()
            .expect("contract json");
        assert_eq!(ok_contract["ok"], Value::Bool(true));
        assert_eq!(
            fs::read_to_string(project_dir.join("RESEARCH_CONTRACT.md")).expect("read contract"),
            "# My Contract\n"
        );

        // 9. Graceful shutdown
        let shut: Value = http
            .post(&format!("{base_url}api/shutdown"))
            .header("X-VeriGuard-Token", &token)
            .send_json(json!({}))
            .expect("POST /api/shutdown")
            .body_mut()
            .read_json()
            .expect("shutdown json");
        assert_eq!(shut["ok"], Value::Bool(true));
        server_thread
            .join()
            .expect("join ui server")
            .expect("server exited cleanly");

        let _ = fs::remove_dir_all(&project_dir);
        let _ = fs::remove_dir_all(&external_dir);
    }

    #[test]
    fn ui_config_save_preserves_explicit_empty_immutable_paths() {
        // Compatibility contract: `[immutable] paths = []` is an explicit
        // opt-out of the generic confirm defaults; the Web UI save endpoint
        // must not silently rewrite it into an omitted key (which would
        // re-enable the defaults).
        let project_dir = unique_temp_dir("veriguard_ui_paths");
        let config_path = project_dir.join("veriguard.toml");
        fs::write(
            &config_path,
            "[general]\nfail_closed = true\n\n[immutable]\npaths = []\n",
        )
        .expect("seed config with explicit empty paths");

        let server = UiServer::bind(&UiServerOptions {
            project_root: project_dir.clone(),
            config_path: config_path.clone(),
            port: 0,
            open_browser: false,
        })
        .expect("bind ui server");
        let base_url = server.url();
        let token = server.token().to_string();
        let server_thread = thread::spawn(move || server.run_until_shutdown());
        let http = test_http_agent();

        let get = |path: &str| -> Value {
            http.get(&format!("{base_url}{}", path.trim_start_matches('/')))
                .header("X-VeriGuard-Token", &token)
                .call()
                .expect("GET")
                .body_mut()
                .read_json()
                .expect("json")
        };
        let post = |path: &str, body: Value| -> Value {
            http.post(&format!("{base_url}{}", path.trim_start_matches('/')))
                .header("X-VeriGuard-Token", &token)
                .send_json(body)
                .expect("POST")
                .body_mut()
                .read_json()
                .expect("json")
        };

        let state = get("/api/state");
        let loaded_paths = state["config"]["immutable"]["paths"]
            .as_array()
            .expect("explicit paths = [] must be rendered as a JSON array, not omitted");
        assert!(
            loaded_paths.is_empty(),
            "explicit empty list must survive a load: {loaded_paths:?}"
        );

        // Save another setting while keeping `paths: []` explicit.
        let mut body = serde_json::to_value(
            Config::load(Some(&config_path), &project_dir).expect("load config"),
        )
        .expect("cfg value");
        body["general"]["desktop_alert"] = Value::Bool(false);
        let save = post("/api/config", body);
        assert_eq!(save["ok"], Value::Bool(true));

        let saved = fs::read_to_string(&config_path).expect("read saved toml");
        assert!(
            saved.contains("paths = []"),
            "explicit empty paths must survive the save round-trip: {saved}"
        );
        let reloaded = Config::load(Some(&config_path), &project_dir).expect("reload");
        assert!(
            reloaded.immutable.paths_explicit(),
            "paths must stay explicit after save"
        );

        // The omitted case stays omitted through the same endpoint.
        fs::write(
            &config_path,
            "[general]\nfail_closed = true\ndesktop_alert = false\n",
        )
        .expect("seed config with omitted paths");
        let body_omitted = serde_json::to_value(
            Config::load(Some(&config_path), &project_dir).expect("load config"),
        )
        .expect("cfg value");
        assert!(
            body_omitted["immutable"]["paths"].is_null(),
            "omitted paths must serialize as absent, got {}",
            body_omitted["immutable"]["paths"]
        );
        let save2 = post("/api/config", body_omitted);
        assert_eq!(save2["ok"], Value::Bool(true));
        let saved2 = fs::read_to_string(&config_path).expect("read saved toml 2");
        assert!(
            !saved2
                .lines()
                .any(|line| line.trim_start().starts_with("paths")),
            "omitted paths must stay omitted after save: {saved2}"
        );
        let reloaded2 = Config::load(Some(&config_path), &project_dir).expect("reload 2");
        assert!(!reloaded2.immutable.paths_explicit());

        let shut = post("/api/shutdown", json!({}));
        assert_eq!(shut["ok"], Value::Bool(true));
        server_thread
            .join()
            .expect("join")
            .expect("server exited cleanly");

        let _ = fs::remove_dir_all(&project_dir);
    }

    #[test]
    fn ui_vault_usage_and_integer_validation() {
        assert!(INDEX_HTML.contains("id=\"vault-usage\""));
        assert!(INDEX_HTML.contains("id=\"agent-self-counts\""));
        assert!(APP_JS.contains("Agent 自助放行次數"));
        assert!(APP_JS.contains("Vault 用量（邏輯位元組）"));
        assert!(APP_JS.contains("vault_usage"));
        assert!(APP_JS.contains("vault_usage_error"));
        assert!(APP_JS.contains("snapshots_error"));
        assert!(APP_JS.contains("valueAsNumber"));
        assert!(APP_JS.contains("Number.isInteger(value)"));
        assert!(APP_JS.contains("readIntegerField"));
        assert!(INDEX_HTML.contains("id=\"general-vault-retention-days\""));
        assert!(INDEX_HTML.contains("id=\"general-vault-max-snapshots\""));
    }

    #[test]
    fn ui_textarea_resize_controls_and_height_bounds() {
        // Blink/WebKit get a contrasting vertical grip instead of the UA triangle.
        assert!(
            STYLE_CSS.contains("textarea::-webkit-resizer"),
            "WebKit/Blink resize grip must be styled"
        );
        assert!(
            STYLE_CSS.contains("data:image/svg+xml") && STYLE_CSS.contains("a1a1aa"),
            "resize grip must use the high-contrast vertical icon"
        );
        // Firefox cannot style its native grip: resize is disabled there, with
        // explicit keyboard/touch controls replacing it.
        assert!(
            STYLE_CSS.contains("@supports (-moz-appearance: none)"),
            "Firefox fallback must hide the native resizer"
        );
        assert!(
            STYLE_CSS.contains("min-height: min(4.5rem, 55vh)")
                && STYLE_CSS.contains("min(8rem, 55vh)")
                && STYLE_CSS.contains("min(16rem, 55vh)"),
            "short viewports must constrain min-height below max-height"
        );
        assert!(
            STYLE_CSS.contains("max-height: 60vh") && STYLE_CSS.contains("overflow: auto"),
            "textareas must keep scrolling and stay capped at 60vh"
        );
        assert!(
            APP_JS.contains("textarea-resize-controls")
                && APP_JS.contains("aria-describedby")
                && APP_JS.contains("展開高度")
                && APP_JS.contains("重設高度"),
            "keyboard/touch expand+reset controls and a described hint are required"
        );
        for id in [
            "immutable-paths",
            "immutable-allow-paths",
            "bash-blocked-commands",
            "protection-rules-json",
            "protection-delegated-json",
            "contract-editor",
        ] {
            assert!(
                INDEX_HTML.contains(&format!("id=\"{id}\"")),
                "textarea #{id} must remain present in the UI"
            );
        }
        assert!(
            INDEX_HTML.contains("可用下方按鈕展開／重設高度"),
            "textarea hint must not promise a drag handle Firefox cannot show"
        );

        // Contract save controls stay visible in a sticky bar.
        assert!(INDEX_HTML.contains("contract-save-bar"));
        assert!(STYLE_CSS.contains(".contract-save-bar"));
        let contract_form = INDEX_HTML
            .split("id=\"contract-form\"")
            .nth(1)
            .expect("contract form");
        assert!(contract_form.contains("id=\"btn-save-contract\""));
        assert!(contract_form.contains("sticky-save-bar"));
    }

    #[test]
    fn ui_toasts_queue_tooltips_are_real_nodes_and_copy_is_accurate() {
        // Fixed toast stack: never part of the document flow, animated in/out.
        assert!(INDEX_HTML.contains("id=\"global-toast\" class=\"toast-region\""));
        assert!(STYLE_CSS.contains(".toast-region"));
        assert!(STYLE_CSS.contains("@keyframes toast-in"));
        assert!(STYLE_CSS.contains("@keyframes toast-out"));

        // Auto-dismiss after 4s, hover/focus pause, queue (not eviction) for 4+.
        assert!(APP_JS.contains("TOAST_DURATION_MS = 4000"));
        assert!(APP_JS.contains("TOAST_LIMIT = 3"));
        assert!(APP_JS.contains("toastState.queue"));
        assert!(APP_JS.contains("promoteQueuedToast"));
        assert!(
            !APP_JS.contains("firstElementChild?.remove()"),
            "fourth toast must queue instead of evicting a visible one"
        );
        assert!(
            APP_JS.contains("entry.remaining = 0") && APP_JS.contains("resumeToast"),
            "paused-at-zero boundary must dismiss on resume"
        );
        assert!(APP_JS.contains("event.key !== 'Escape'"));
        assert!(APP_JS.contains("restoreFocus"));
        assert!(APP_JS.contains("'aria-label', '關閉提示'"));
        assert!(
            !APP_JS.contains("toast.textContent = message"),
            "the old single-overwriting toast must be gone"
        );

        // Scrollable stack that avoids the sticky save bar.
        assert!(STYLE_CSS.contains("max-height: calc(100vh - 7rem)"));
        assert!(STYLE_CSS.contains("overflow-y: auto"));
        assert!(STYLE_CSS.contains("inset-block-end: 5.5rem"));

        // Real role=tooltip node + aria-describedby + viewport-aware placement.
        assert!(APP_JS.contains("'role', 'tooltip'"));
        assert!(APP_JS.contains("aria-describedby"));
        assert!(APP_JS.contains("vg-tooltip"));
        assert!(APP_JS.contains("positionTooltip"));
        assert!(APP_JS.contains("window.innerWidth") && APP_JS.contains("window.innerHeight"));
        assert!(APP_JS.contains("enhanceDisabledTooltips"));
        assert!(STYLE_CSS.contains(".vg-tooltip"));
        assert!(STYLE_CSS.contains(".tooltip-anchor"));
        // Disabled-button wrapper state must follow runtime `disabled` toggles.
        assert!(APP_JS.contains("syncDisabledTooltipWrapper"));
        assert!(APP_JS.contains("MutationObserver"));
        assert!(APP_JS.contains("setAttribute('role', 'note')"));
        assert!(APP_JS.contains("removeAttribute('tabindex')"));
        assert!(APP_JS.contains("（目前停用）"));
        let scan_section = APP_JS
            .split("function renderScanResults")
            .nth(1)
            .expect("renderScanResults");
        assert!(
            scan_section.contains("syncDisabledTooltipWrapper(applyScanBtn)"),
            "apply-scan enable/disable must resync the focusable tooltip wrapper"
        );

        // Persistent inline feedback for save failures.
        assert!(INDEX_HTML.contains("id=\"config-feedback\""));
        assert!(INDEX_HTML.contains("id=\"contract-feedback\""));
        assert!(APP_JS.contains("setConfigFeedback"));
        assert!(APP_JS.contains("setContractFeedback"));

        // Security-relevant copy is accurate and keyboard-reachable.
        for anchor in [
            "btn-save-config",
            "dirty-indicator",
            "protection-locked-grant-mode",
            "protection-default-tier",
            "btn-approve-grant",
            "btn-revoke-grant",
            "btn-apply-scan",
        ] {
            assert!(
                INDEX_HTML.contains(anchor),
                "missing tooltip target {anchor}"
            );
        }
        assert!(INDEX_HTML.contains("修改前內容雜湊"));
        assert!(INDEX_HTML.contains("不會建立 Vault 快照"));
        assert!(INDEX_HTML.contains("allow_single_grant=false 只封死"));
        assert!(INDEX_HTML.contains("tabindex=\"0\" data-tooltip"));

        // State tint over an opaque popover keeps text contrast >= 4.5:1.
        assert!(STYLE_CSS.contains("background-color: var(--popover)"));
        assert!(STYLE_CSS.contains("linear-gradient(var(--ok-bg)"));
        assert!(STYLE_CSS.contains("linear-gradient(var(--destructive-bg)"));

        // Reduced motion disables the new slide/fade animations.
        assert!(STYLE_CSS.contains("prefers-reduced-motion: reduce"));
        assert!(APP_JS.contains("prefers-reduced-motion: reduce"));
    }

    #[test]
    fn ui_session_token_is_32_byte_csprng_and_fails_closed() {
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
