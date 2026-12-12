use crate::config::AppConfig;
use crate::network::classify_web_ai_response;
use crate::syswin::random_hex;
use std::collections::HashSet;
use std::ffi::c_void;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use winreg::{enums::*, RegKey};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const INTERNET_OPTION_REFRESH: u32 = 37;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
const REG_INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REG_PREV_PAC_VALUE: &str = "LunaPatcherPrevPAC";
const PAC_PATH: &str = "/lunapatcher.pac";
const PREFERRED_PROXY_PORT: u16 = 18421;
const MAX_CONCURRENT_CONNS: usize = 128;
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const WARP_ENDPOINTS: &[&str] = &["162.159.198.1", "162.159.198.2"];

/// Foreign SNI-proxy egress pool used behind WARP MASQUE (and direct+ClientHello-split fallback).
/// Behind WARP MASQUE, RU ISP DPI never sees the SNI or target IP, unlocking DE/US/NL nodes cleanly!
pub const PROXY_POOL_IPS: &[&str] = &[
    "91.218.247.249",  // luma.dagami: Gemini H2 200 OK + ChatGPT + Claude + Grok + Copilot
    "46.183.16.27",    // NL (sync.bezmezhau): Gemini 200 OK (Direct+Split & WARP) + ChatGPT
    "144.31.159.185",  // DE (pereval): NotebookLM OK + Claude + Copilot
    "31.58.216.201",   // NL (bezmezhau): fast ChatGPT + Claude + Grok + Copilot + NotebookLM
    "191.217.212.117", // NL (wlrus): fast ChatGPT + Claude + Grok + Copilot + NotebookLM
    "179.254.186.80",  // US (dagami): ChatGPT + Claude + Grok
    "188.130.251.99",  // RU-entry foreign-egress backup
    "31.31.207.68",    // RU-entry foreign-egress backup
];

const GEMINI_DOMAINS: &[&str] = &[
    "gemini.google.com",
    "aistudio.google.com",
    "geminiweb-pa.clients6.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "alkalimakersuiteapplets.pa.googleapis.com",
];

const NOTEBOOK_DOMAINS: &[&str] = &[
    "notebooklm.google.com",
    "notebook.google.com",
    "notebooklm.google",
    "jules.google.com",
    "labs.google",
    "deepmind.google",
    "proactivebackend-pa.clients6.google.com",
];

const GENERAL_WEB_AI_DOMAINS: &[&str] = &[
    // ChatGPT / OpenAI / Sora
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "sora.com",
    // Claude / Anthropic
    "claude.ai",
    "anthropic.com",
    "claude.com",
    // Grok / xAI
    "grok.com",
    "x.ai",
    // Copilot
    "copilot.microsoft.com",
    "copilot.cloud.microsoft",
    "copilot.com",
    "sydney.bing.com",
    "edgeservices.bing.com",
    "githubcopilot.com",
];

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut c_void,
        dw_option: u32,
        lp_buffer: *mut c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainSlot {
    Gemini,
    Notebook,
    Web,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteTarget {
    pub ip: Ipv4Addr,
    pub via_warp: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WebProxyRoutes {
    pub web: Option<RouteTarget>,
    pub gemini: Option<RouteTarget>,
    pub notebook: Option<RouteTarget>,
}

impl WebProxyRoutes {
    pub fn pick(&self, slot: DomainSlot) -> Option<RouteTarget> {
        match slot {
            DomainSlot::Gemini => self.gemini.or(self.notebook).or(self.web),
            DomainSlot::Notebook => self.notebook.or(self.gemini).or(self.web),
            DomainSlot::Web => self.web.or(self.notebook).or(self.gemini),
        }
    }

    pub fn any_ready(&self) -> bool {
        self.web.is_some() || self.gemini.is_some() || self.notebook.is_some()
    }

    pub fn uses_warp(&self) -> bool {
        [self.web, self.gemini, self.notebook]
            .into_iter()
            .flatten()
            .any(|r| r.via_warp)
    }

    pub fn summary(&self) -> String {
        let fmt = |t: Option<RouteTarget>| -> String {
            match t {
                Some(r) => format!("{}{}", r.ip, if r.via_warp { "/WARP" } else { "/Split" }),
                None => "—".into(),
            }
        };
        format!(
            "Web: {} · Gemini: {} · NotebookLM: {}",
            fmt(self.web),
            fmt(self.gemini),
            fmt(self.notebook)
        )
    }
}

fn host_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

pub fn classify_web_ai_host(raw_host: &str) -> Option<DomainSlot> {
    let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if GEMINI_DOMAINS.iter().any(|&d| host_matches(&host, d)) {
        return Some(DomainSlot::Gemini);
    }
    if NOTEBOOK_DOMAINS.iter().any(|&d| host_matches(&host, d)) {
        return Some(DomainSlot::Notebook);
    }
    if GENERAL_WEB_AI_DOMAINS.iter().any(|&d| host_matches(&host, d)) {
        return Some(DomainSlot::Web);
    }
    None
}

fn build_pac_script(proxy_port: u16) -> String {
    let mut domains = Vec::with_capacity(
        GEMINI_DOMAINS.len() + NOTEBOOK_DOMAINS.len() + GENERAL_WEB_AI_DOMAINS.len(),
    );
    domains.extend_from_slice(GEMINI_DOMAINS);
    domains.extend_from_slice(NOTEBOOK_DOMAINS);
    domains.extend_from_slice(GENERAL_WEB_AI_DOMAINS);
    let quoted: Vec<String> = domains.iter().map(|d| format!("\"{}\"", d)).collect();
    format!(
        "var D=[{}];\nfunction FindProxyForURL(u,h){{\n h=h.toLowerCase();\n for(var i=0;i<D.length;i++){{\n  var d=D[i];\n  if(h===d||shExpMatch(h,\"*.\"+d)) return \"PROXY 127.0.0.1:{}\";\n }}\n return \"DIRECT\";\n}}\n",
        quoted.join(","),
        proxy_port
    )
}

fn notify_wininet_proxy_change() {
    unsafe {
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

fn is_our_pac_url(val: &str) -> bool {
    let low = val.trim().to_ascii_lowercase();
    let Some(rest) = low.strip_prefix("http://127.0.0.1:") else {
        return false;
    };
    let Some((port_s, path)) = rest.split_once('/') else {
        return false;
    };
    port_s.parse::<u16>().is_ok() && path == PAC_PATH.trim_start_matches('/')
}

/// Registers our local PAC URL in Windows Internet Settings without clobbering any third-party PAC.
pub fn apply_system_pac(proxy_port: u16) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(REG_INTERNET_SETTINGS, KEY_READ | KEY_WRITE)
        .map_err(|e| format!("Реестр Internet Settings: {}", e))?;

    let pac_url = format!("http://127.0.0.1:{}{}", proxy_port, PAC_PATH);
    let existing = key
        .get_value::<String, _>("AutoConfigURL")
        .unwrap_or_default();
    let trimmed = existing.trim();
    if trimmed.is_empty() {
        let _ = key.delete_value(REG_PREV_PAC_VALUE);
    } else if !is_our_pac_url(trimmed) {
        let _ = key.set_value(REG_PREV_PAC_VALUE, &trimmed);
    }
    key.set_value("AutoConfigURL", &pac_url)
        .map_err(|e| format!("Запись AutoConfigURL: {}", e))?;
    notify_wininet_proxy_change();
    Ok(())
}

/// Cleanly removes our local PAC URL and restores any pre-existing user PAC URL.
pub fn remove_system_pac() {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = hkcu.open_subkey_with_flags(REG_INTERNET_SETTINGS, KEY_READ | KEY_WRITE) else {
        return;
    };
    let current: String = key.get_value("AutoConfigURL").unwrap_or_default();
    // Clean up legacy `/proxy.pac` ONLY on our dedicated port 18421 from previous versions.
    let is_legacy_ours = current
        .trim()
        .eq_ignore_ascii_case("http://127.0.0.1:18421/proxy.pac");
    if is_our_pac_url(&current) || is_legacy_ours {
        if let Ok(prev) = key.get_value::<String, _>(REG_PREV_PAC_VALUE) {
            if !prev.trim().is_empty() && !is_our_pac_url(&prev) {
                let _ = key.set_value("AutoConfigURL", &prev);
            } else {
                let _ = key.delete_value("AutoConfigURL");
            }
            let _ = key.delete_value(REG_PREV_PAC_VALUE);
        } else {
            let _ = key.delete_value("AutoConfigURL");
        }
        notify_wininet_proxy_change();
    } else {
        // User switched to a third-party PAC or cleared AutoConfigURL: discard stale backup so it never resurrects.
        let _ = key.delete_value(REG_PREV_PAC_VALUE);
    }
}

/// Kills any orphaned `usque.exe` processes launched from LunaPatcher's directory (never touches user-installed usque).
pub fn kill_orphaned_usque() {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        ProcessRefreshKind::new().with_exe(UpdateKind::OnlyIfNotSet),
    );
    for p in sys.processes().values() {
        let name = p.name().to_string_lossy().to_lowercase();
        if name == "usque.exe" {
            let is_ours = p
                .exe()
                .map(|e| {
                    let low = e.to_string_lossy().to_lowercase();
                    low.contains("lunapatcher") || low.contains("antigravity-control")
                })
                .unwrap_or(false);
            if is_ours {
                let _ = p.kill();
            }
        }
    }
}

pub fn find_usque_binary(resource_dir: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(res) = resource_dir {
        candidates.push(res.join("warp").join("usque.exe"));
        candidates.push(res.join("resources").join("usque.exe"));
        candidates.push(res.join("usque.exe"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("warp").join("usque.exe"));
            candidates.push(dir.join("resources").join("usque.exe"));
            candidates.push(dir.join("usque.exe"));
        }
    }
    // Dev mode fallback (excluded from release builds so local build paths are not embedded).
    #[cfg(debug_assertions)]
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources").join("usque.exe"));
    candidates.into_iter().find(|p| {
        p.is_file()
            && !fs::symlink_metadata(p)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
    })
}

fn warp_config_path() -> PathBuf {
    AppConfig::app_dir().join("warp.json")
}

async fn pick_reachable_warp_endpoint() -> &'static str {
    let mut set = JoinSet::new();
    for &ep in WARP_ENDPOINTS {
        set.spawn(async move {
            let ok = tokio::time::timeout(
                Duration::from_millis(1200),
                TcpStream::connect(format!("{}:443", ep)),
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
            ok.then_some(ep)
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some(ep)) = res {
            set.abort_all();
            return ep;
        }
    }
    WARP_ENDPOINTS[0]
}

fn ensure_warp_config_sync(usque_exe: &Path, preferred_endpoint: &str) -> Result<PathBuf, String> {
    let cfg_path = warp_config_path();
    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Папка warp.json: {}", e))?;
    }

    let needs_reg = match fs::read_to_string(&cfg_path) {
        Ok(raw) => serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}'))
            .map(|v| v.get("private_key").and_then(|k| k.as_str()).unwrap_or("").is_empty())
            .unwrap_or(true),
        Err(_) => true,
    };

    if needs_reg {
        let _ = fs::remove_file(&cfg_path);
        let mut child = Command::new(usque_exe)
            .args(["register", "-a", "-c"])
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Запуск usque register: {}", e))?;

        // Drain stderr on a helper thread so a chatty error never deadlocks on the 4 KiB OS pipe buffer.
        let stderr_reader = child.stderr.take().map(|mut se| {
            std::thread::spawn(move || {
                use std::io::Read;
                let mut buf = Vec::new();
                let _ = se.by_ref().take(4096).read_to_end(&mut buf);
                String::from_utf8_lossy(&buf).trim().to_string()
            })
        });

        let deadline = Instant::now() + Duration::from_secs(12);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("Таймаут регистрации WARP (12с)".into());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Ожидание usque register: {}", e));
                }
            }
        };
        if !status.success() {
            let err_msg = stderr_reader
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            return Err(format!("Регистрация WARP не удалась: {}", err_msg));
        }
    }

    // Patch endpoint_v4 to the reachable MASQUE IP (e.g. 162.159.198.1 when .2 is DPI-blocked) without BOM.
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}')) {
            let cur = val.get("endpoint_v4").and_then(|v| v.as_str()).unwrap_or("");
            if cur != preferred_endpoint {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("endpoint_v4".into(), serde_json::Value::String(preferred_endpoint.into()));
                }
                if let Ok(text) = serde_json::to_string_pretty(&val) {
                    let _ = fs::write(&cfg_path, text.as_bytes());
                }
            }
        }
    }

    Ok(cfg_path)
}

fn find_free_loopback_port() -> Option<u16> {
    StdTcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}

struct UsqueChild(StdMutex<Option<Child>>);

impl UsqueChild {
    fn new(child: Option<Child>) -> Self {
        Self(StdMutex::new(child))
    }

    fn is_alive(&self) -> bool {
        if let Ok(mut g) = self.0.lock() {
            matches!(g.as_mut().and_then(|c| c.try_wait().ok()), Some(None))
        } else {
            false
        }
    }

    fn kill(&self) {
        if let Ok(mut g) = self.0.lock() {
            if let Some(mut c) = g.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

impl Drop for UsqueChild {
    fn drop(&mut self) {
        self.kill();
    }
}

pub struct WebProxyHandle {
    pub proxy_port: u16,
    pub warp_port: Option<u16>,
    probe_secret: String,
    routes: Arc<StdRwLock<WebProxyRoutes>>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    usque: Arc<UsqueChild>,
    pac_cleaned: AtomicBool,
}

impl WebProxyHandle {
    pub fn routes(&self) -> WebProxyRoutes {
        self.routes.read().ok().map(|g| *g).unwrap_or_default()
    }

    pub fn set_routes(&self, next: WebProxyRoutes) {
        if let Ok(mut g) = self.routes.write() {
            *g = next;
        }
    }

    pub fn probe_secret(&self) -> &str {
        &self.probe_secret
    }

    pub fn mark_pac_active(&self) {
        self.pac_cleaned.store(false, Ordering::SeqCst);
    }

    /// Returns `true` when WARP is not active or its `usque.exe` child process is still running.
    pub fn is_warp_alive(&self) -> bool {
        self.warp_port.is_none() || self.usque.is_alive()
    }

    pub fn mode_label(&self) -> &'static str {
        let r = self.routes();
        if r.uses_warp() {
            "WARP MASQUE + PAC"
        } else if r.any_ready() {
            "PAC + DPI-Split"
        } else if self.warp_port.is_some() {
            "WARP MASQUE (подбор...)"
        } else {
            "PAC (подбор...)"
        }
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.task.take() {
            let ah = h.abort_handle();
            if tokio::time::timeout(Duration::from_millis(350), h).await.is_err() {
                ah.abort();
            }
        }
        let u = self.usque.clone();
        self.pac_cleaned.store(true, Ordering::SeqCst);
        let _ = tokio::task::spawn_blocking(move || {
            u.kill();
            remove_system_pac();
        })
        .await;
    }
}

impl Drop for WebProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.task.take() {
            h.abort();
        }
        self.usque.kill();
        if !self.pac_cleaned.swap(true, Ordering::SeqCst) {
            remove_system_pac();
        }
    }
}

fn base64_decode(input: &str) -> Option<String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8(out).ok()
}

fn is_public_unicast_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_documentation()
        && !cgnat
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Parses internal `Proxy-Authorization: Basic <base64(secret|ip:warp|direct)>` used only by our own route probes.
fn parse_probe_override(headers: &str, secret: &str) -> Option<RouteTarget> {
    for line in headers.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else { continue };
        if !k.trim().eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let val = v.trim();
        let Some(b64) = val
            .strip_prefix("Basic ")
            .or_else(|| val.strip_prefix("basic "))
        else {
            continue;
        };
        let decoded = base64_decode(b64.trim())?;
        let (user, mode) = decoded.split_once(':')?;
        let (tok, ip_s) = user.split_once('|')?;
        if !ct_eq(tok, secret) {
            return None;
        }
        let via_warp = match mode {
            "warp" => true,
            "direct" => false,
            _ => return None,
        };
        let ip = ip_s.parse::<Ipv4Addr>().ok()?;
        if !is_public_unicast_v4(ip) {
            return None;
        }
        return Some(RouteTarget { ip, via_warp });
    }
    None
}

async fn connect_via_warp(warp_port: u16, target_ip: Ipv4Addr, target_port: u16) -> Result<TcpStream, String> {
    let mut stream = tokio::time::timeout(
        Duration::from_millis(2500),
        TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), warp_port)),
    )
    .await
    .map_err(|_| "WARP local timeout".to_string())?
    .map_err(|e| format!("WARP local connect: {}", e))?;
    let _ = stream.set_nodelay(true);

    let req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n",
        target_ip, target_port, target_ip, target_port
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("WARP CONNECT write: {}", e))?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    let read_res = tokio::time::timeout(Duration::from_millis(4500), async {
        while resp.len() < 4096 {
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WARP EOF",
                ));
            }
            resp.push(byte[0]);
            if resp.ends_with(b"\r\n\r\n") {
                return Ok(());
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "WARP header too large",
        ))
    })
    .await;

    match read_res {
        Ok(Ok(())) => {
            let head = String::from_utf8_lossy(&resp);
            let first = head.lines().next().unwrap_or("");
            if first.split_whitespace().nth(1) == Some("200") {
                Ok(stream)
            } else {
                Err(format!("WARP CONNECT rejected: {}", first))
            }
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("WARP CONNECT timeout".into()),
    }
}

/// Bidirectional TCP relay with a true per-transfer idle timeout and immediate cancellation on shutdown.
async fn relay_with_idle_timeout(
    mut client: TcpStream,
    mut upstream: TcpStream,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut c2u = [0u8; 16384];
    let mut u2c = [0u8; 16384];
    let mut client_eof = false;
    let mut upstream_eof = false;
    let idle = tokio::time::sleep(TUNNEL_IDLE_TIMEOUT);
    tokio::pin!(idle);

    loop {
        if *stop_rx.borrow() || (client_eof && upstream_eof) {
            break;
        }
        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            _ = &mut idle => break,
            res = client.read(&mut c2u), if !client_eof => {
                match res {
                    Ok(0) => {
                        client_eof = true;
                        let _ = upstream.shutdown().await;
                    }
                    Ok(n) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + TUNNEL_IDLE_TIMEOUT);
                        if upstream.write_all(&c2u[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            res = upstream.read(&mut u2c), if !upstream_eof => {
                match res {
                    Ok(0) => {
                        upstream_eof = true;
                        let _ = client.shutdown().await;
                    }
                    Ok(n) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + TUNNEL_IDLE_TIMEOUT);
                        if client.write_all(&u2c[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn handle_proxy_client(
    mut client: TcpStream,
    pac_body: Arc<String>,
    routes: Arc<StdRwLock<WebProxyRoutes>>,
    warp_port: Option<u16>,
    probe_secret: Arc<String>,
    tunnel_sem: Arc<Semaphore>,
    stop_rx: watch::Receiver<bool>,
) {
    let _ = client.set_nodelay(true);
    let mut head_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    let read_ok = tokio::time::timeout(Duration::from_secs(5), async {
        while head_buf.len() < 8192 {
            let n = client.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            head_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Some(pos + 4);
            }
        }
        None
    })
    .await
    .ok()
    .flatten();

    let Some(header_end) = read_ok else {
        return;
    };
    let head_str = String::from_utf8_lossy(&head_buf[..header_end]);
    let first_line = head_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("GET")
        && (target.starts_with(PAC_PATH) || target.starts_with("/proxy.pac"))
    {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pac_body.len(),
            pac_body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return;
    }

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.trim_matches(['[', ']']), port),
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
        },
        None => (target, 443),
    };
    if port != 443 && port != 80 {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }
    let Some(slot) = classify_web_ai_host(host) else {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let Ok(_tunnel_permit) = tunnel_sem.try_acquire_owned() else {
        let _ = client
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let route_opt = parse_probe_override(&head_str, &probe_secret)
        .or_else(|| routes.read().ok().and_then(|g| g.pick(slot)));

    let Some(route) = route_opt else {
        let _ = client
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let mut used_direct_split = false;
    let upstream_res = if route.via_warp {
        if let Some(wp) = warp_port {
            connect_via_warp(wp, route.ip, port).await
        } else {
            used_direct_split = true;
            tokio::time::timeout(
                Duration::from_millis(3200),
                TcpStream::connect(SocketAddr::new(IpAddr::V4(route.ip), port)),
            )
            .await
            .map_err(|_| "Direct SNI timeout".to_string())
            .and_then(|r| r.map_err(|e| e.to_string()))
        }
    } else {
        used_direct_split = true;
        tokio::time::timeout(
            Duration::from_millis(3200),
            TcpStream::connect(SocketAddr::new(IpAddr::V4(route.ip), port)),
        )
        .await
        .map_err(|_| "Direct SNI timeout".to_string())
        .and_then(|r| r.map_err(|e| e.to_string()))
    };

    let Ok(mut upstream) = upstream_res else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };
    let _ = upstream.set_nodelay(true);

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    // Any pipelined bytes right after CONNECT header:
    let leftover = &head_buf[header_end..];
    if !leftover.is_empty() {
        if upstream.write_all(leftover).await.is_err() {
            return;
        }
    } else if used_direct_split {
        // Userspace TLS ClientHello split (ByeDPI-style, zero kernel driver):
        // Splits the first TLS record across 2 TCP packets so ISP DPI cannot inspect SNI.
        let mut hello = [0u8; 4096];
        match tokio::time::timeout(Duration::from_secs(4), client.read(&mut hello)).await {
            Ok(Ok(n)) if n > 0 => {
                if n >= 6 && hello[0] == 0x16 {
                    if upstream.write_all(&hello[..2]).await.is_err() {
                        return;
                    }
                    let _ = upstream.flush().await;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    if upstream.write_all(&hello[2..n]).await.is_err() {
                        return;
                    }
                } else if upstream.write_all(&hello[..n]).await.is_err() {
                    return;
                }
            }
            _ => return,
        }
    }

    relay_with_idle_timeout(client, upstream, stop_rx).await;
}

/// Probes a single URL through our own local proxy with an explicit `(ip, via_warp)` override.
async fn probe_target_via_local_proxy(
    proxy_port: u16,
    probe_secret: &str,
    target: RouteTarget,
    url: &str,
    sem: Arc<Semaphore>,
) -> Option<u64> {
    let _permit = sem.acquire_owned().await.ok()?;
    let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{}", proxy_port))
        .ok()?
        .basic_auth(
            &format!("{}|{}", probe_secret, target.ip),
            if target.via_warp { "warp" } else { "direct" },
        );
    let client = reqwest::Client::builder()
        .proxy(proxy)
        // Use HTTP/1.1 for route probes: hyper's strict h2 client trips PROTOCOL_ERROR on some
        // SNI proxies serving full Gemini responses where browsers (Chrome/Firefox) get 200 OK.
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(5500))
        .timeout(Duration::from_millis(8000))
        .pool_max_idle_per_host(0)
        .build()
        .ok()?;
    let started = Instant::now();
    let resp = client
        .get(url)
        .header(
            reqwest::header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        )
        .send()
        .await
        .ok()?;
    let (ok, _, _) = classify_web_ai_response(resp).await;
    ok.then_some(started.elapsed().as_millis() as u64)
}

async fn race_slot(
    proxy_port: u16,
    probe_secret: String,
    candidates: Vec<RouteTarget>,
    urls: &'static [&'static str],
    sem: Arc<Semaphore>,
) -> Option<RouteTarget> {
    if candidates.is_empty() {
        return None;
    }
    let mut set = JoinSet::new();
    for target in candidates {
        let sec = probe_secret.clone();
        let sem_c = sem.clone();
        set.spawn(async move {
            for &u in urls {
                probe_target_via_local_proxy(proxy_port, &sec, target, u, sem_c.clone()).await?;
            }
            Some(target)
        });
    }
    let winner = tokio::time::timeout(Duration::from_secs(9), async {
        while let Some(res) = set.join_next().await {
            if let Ok(Some(win)) = res {
                return Some(win);
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    set.abort_all();
    winner
}

/// Probes only the requested `(need_web, need_gemini, need_notebook)` slots with bounded concurrency (max 8 in-flight)
/// so `usque` QUIC is never flooded on startup or heal. WARP MASQUE first, direct ClientHello-split fallback.
pub async fn probe_web_proxy_routes(
    proxy_port: u16,
    probe_secret: &str,
    warp_available: bool,
    preferred_ip: Option<Ipv4Addr>,
    banned: &HashSet<Ipv4Addr>,
    need: (bool, bool, bool),
) -> WebProxyRoutes {
    let (need_web, need_gem, need_nb) = need;
    let mut ips: Vec<Ipv4Addr> = Vec::new();
    if let Some(p) = preferred_ip {
        ips.push(p);
    }
    for &s in PROXY_POOL_IPS {
        if let Ok(ip) = s.parse::<Ipv4Addr>() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    let fresh_ips: Vec<Ipv4Addr> = ips.iter().copied().filter(|ip| !banned.contains(ip)).collect();
    let excluded_ips: Vec<Ipv4Addr> = ips.iter().copied().filter(|ip| banned.contains(ip)).collect();
    let base_ips = if fresh_ips.is_empty() { ips } else { fresh_ips };

    let sec = probe_secret.to_string();
    let sem = Arc::new(Semaphore::new(8));
    let mut routes = WebProxyRoutes::default();

    // Stage 1: Try WARP MASQUE -> foreign SNI proxies first (DPI-proof, unlocks DE/US/RU-entry nodes cleanly).
    if warp_available {
        let warp_cands: Vec<RouteTarget> = base_ips
            .iter()
            .copied()
            .map(|ip| RouteTarget { ip, via_warp: true })
            .collect();
        let (g, w, n) = tokio::join!(
            async {
                if need_gem {
                    race_slot(proxy_port, sec.clone(), warp_cands.clone(), &["https://gemini.google.com/"], sem.clone()).await
                } else {
                    None
                }
            },
            async {
                if need_web {
                    race_slot(proxy_port, sec.clone(), warp_cands.clone(), &["https://chatgpt.com/", "https://copilot.microsoft.com/"], sem.clone()).await
                } else {
                    None
                }
            },
            async {
                if need_nb {
                    race_slot(proxy_port, sec.clone(), warp_cands.clone(), &["https://notebooklm.google.com/", "https://notebook.google.com/"], sem.clone()).await
                } else {
                    None
                }
            },
        );
        routes.web = w;
        routes.gemini = g;
        routes.notebook = n;
    }

    // Stage 2: Direct SNI + ClientHello-split fallback for any requested slot still missing.
    let miss_w = need_web && routes.web.is_none();
    let miss_g = need_gem && routes.gemini.is_none();
    let miss_n = need_nb && routes.notebook.is_none();
    if miss_w || miss_g || miss_n {
        let direct_cands: Vec<RouteTarget> = base_ips
            .iter()
            .copied()
            .map(|ip| RouteTarget { ip, via_warp: false })
            .collect();
        let (w, g, n) = tokio::join!(
            async {
                if miss_w {
                    race_slot(proxy_port, sec.clone(), direct_cands.clone(), &["https://chatgpt.com/", "https://copilot.microsoft.com/"], sem.clone()).await
                } else {
                    None
                }
            },
            async {
                if miss_g {
                    race_slot(proxy_port, sec.clone(), direct_cands.clone(), &["https://gemini.google.com/"], sem.clone()).await
                } else {
                    None
                }
            },
            async {
                if miss_n {
                    race_slot(proxy_port, sec.clone(), direct_cands.clone(), &["https://notebooklm.google.com/", "https://notebook.google.com/"], sem.clone()).await
                } else {
                    None
                }
            },
        );
        routes.web = routes.web.or(w);
        routes.gemini = routes.gemini.or(g);
        routes.notebook = routes.notebook.or(n);
    }

    // Stage 3: Per-slot retry of previously banned IPs so a transient strike never permanently starves a slot.
    let miss_w = need_web && routes.web.is_none();
    let miss_g = need_gem && routes.gemini.is_none();
    let miss_n = need_nb && routes.notebook.is_none();
    if !excluded_ips.is_empty() && (miss_w || miss_g || miss_n) {
        let retry_cands: Vec<RouteTarget> = excluded_ips
            .iter()
            .copied()
            .map(|ip| RouteTarget { ip, via_warp: warp_available })
            .collect();
        let (w, g, n) = tokio::join!(
            async {
                if miss_w {
                    race_slot(proxy_port, sec.clone(), retry_cands.clone(), &["https://chatgpt.com/", "https://copilot.microsoft.com/"], sem.clone()).await
                } else {
                    None
                }
            },
            async {
                if miss_g {
                    race_slot(proxy_port, sec.clone(), retry_cands.clone(), &["https://gemini.google.com/"], sem.clone()).await
                } else {
                    None
                }
            },
            async {
                if miss_n {
                    race_slot(proxy_port, sec.clone(), retry_cands.clone(), &["https://notebooklm.google.com/", "https://notebook.google.com/"], sem.clone()).await
                } else {
                    None
                }
            },
        );
        routes.web = routes.web.or(w);
        routes.gemini = routes.gemini.or(g);
        routes.notebook = routes.notebook.or(n);
    }

    routes
}

/// Starts local WARP MASQUE (`usque l4-http-proxy`) + Rust HTTP CONNECT/PAC proxy, probes routes, and applies Windows PAC.
pub async fn start_web_proxy(
    resource_dir: Option<PathBuf>,
    preferred_ip: Option<Ipv4Addr>,
) -> Result<(WebProxyHandle, String), String> {
    let listener = match TcpListener::bind(("127.0.0.1", PREFERRED_PROXY_PORT)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Не удалось открыть локальный прокси-порт: {}", e))?,
    };
    let proxy_port = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();

    // Start bundled `usque.exe` directly from its install/resource dir (never copy to user-writable %APPDATA%).
    let mut warp_port: Option<u16> = None;
    let usque = Arc::new(UsqueChild::new(None));
    let mut warp_note = String::new();

    if let Some(usque_exe) = find_usque_binary(resource_dir.as_deref()) {
        let ep = pick_reachable_warp_endpoint().await;
        let exe_c = usque_exe.clone();
        let cfg_res = tokio::task::spawn_blocking(move || ensure_warp_config_sync(&exe_c, ep))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        match cfg_res {
            Ok(cfg_path) => {
                if let Some(wp) = find_free_loopback_port() {
                    let child_res = Command::new(&usque_exe)
                        .args(["-c"])
                        .arg(&cfg_path)
                        .args(["l4-http-proxy", "-b", "127.0.0.1", "-p", &wp.to_string()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn();
                    if let Ok(child) = child_res {
                        if let Ok(mut g) = usque.0.lock() {
                            *g = Some(child);
                        }
                        let mut listening = false;
                        for _ in 0..25 {
                            if !usque.is_alive() {
                                break;
                            }
                            let ok = tokio::time::timeout(
                                Duration::from_millis(150),
                                TcpStream::connect(("127.0.0.1", wp)),
                            )
                            .await
                            .map(|r| r.is_ok())
                            .unwrap_or(false);
                            if ok {
                                listening = true;
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        if listening && usque.is_alive() {
                            warp_port = Some(wp);
                            warp_note = format!("WARP MASQUE ({})", ep);
                        } else {
                            usque.kill();
                            warp_note = "WARP не ответил — резерв DPI-Split".into();
                        }
                    }
                }
            }
            Err(e) => {
                warp_note = format!("WARP недоступен ({}) — резерв DPI-Split", e);
            }
        }
    } else {
        warp_note = "usque.exe не найден — режим DPI-Split".into();
    }

    let probe_secret = random_hex(32);

    let routes = Arc::new(StdRwLock::new(WebProxyRoutes::default()));
    let (shutdown_tx, mut stop_rx) = watch::channel(false);
    let pac_body = Arc::new(build_pac_script(proxy_port));
    let routes_task = routes.clone();
    let secret_arc = Arc::new(probe_secret.clone());
    let tunnel_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let accept_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS * 2));

    let task = tokio::spawn(async move {
        loop {
            if *stop_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let (stream, _) = match res {
                        Ok(pair) => pair,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = accept_sem.clone().try_acquire_owned() else { continue };
                    let pac = pac_body.clone();
                    let r = routes_task.clone();
                    let sec = secret_arc.clone();
                    let t_sem = tunnel_sem.clone();
                    let client_stop = stop_rx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_proxy_client(stream, pac, r, warp_port, sec, t_sem, client_stop).await;
                    });
                }
            }
        }
    });

    // Construct handle BEFORE probing so cancelling `start_web_proxy` always cleans up `usque` + listener task!
    let handle = WebProxyHandle {
        proxy_port,
        warp_port,
        probe_secret: probe_secret.clone(),
        routes: routes.clone(),
        shutdown_tx,
        task: Some(task),
        usque,
        pac_cleaned: AtomicBool::new(true), // PAC not applied yet; sync_web_proxy marks false once applied.
    };

    let empty_ban = HashSet::new();
    let initial_routes = tokio::time::timeout(
        Duration::from_secs(20),
        probe_web_proxy_routes(
            proxy_port,
            &probe_secret,
            warp_port.is_some(),
            preferred_ip,
            &empty_ban,
            (true, true, true),
        ),
    )
    .await
    .unwrap_or_default();

    handle.set_routes(initial_routes);

    let detail = if initial_routes.any_ready() {
        format!("{} · {}", warp_note, initial_routes.summary())
    } else {
        format!("{} · маршруты подбираются в фоне", warp_note)
    };
    Ok((handle, detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_classification_and_pac_work() {
        assert_eq!(classify_web_ai_host("gemini.google.com"), Some(DomainSlot::Gemini));
        assert_eq!(classify_web_ai_host("aistudio.google.com"), Some(DomainSlot::Gemini));
        assert_eq!(classify_web_ai_host("notebooklm.google.com"), Some(DomainSlot::Notebook));
        assert_eq!(classify_web_ai_host("notebook.google.com"), Some(DomainSlot::Notebook));
        assert_eq!(classify_web_ai_host("chatgpt.com"), Some(DomainSlot::Web));
        assert_eq!(classify_web_ai_host("cdn.oaistatic.com"), Some(DomainSlot::Web));
        assert_eq!(classify_web_ai_host("accounts.google.com"), None);
        assert_eq!(classify_web_ai_host("evil.example.com"), None);

        let pac = build_pac_script(18421);
        assert!(pac.contains("PROXY 127.0.0.1:18421"));
        assert!(pac.contains("\"gemini.google.com\""));
        assert!(pac.contains("\"notebook.google.com\""));

        assert!(is_our_pac_url("http://127.0.0.1:18421/lunapatcher.pac"));
        assert!(!is_our_pac_url("http://127.0.0.1:7890/proxy.pac"));
        assert!(!is_our_pac_url("http://corp.local/lunapatcher.pac"));

        // "s1|144.31.159.185:warp" in base64 = "czF8MTQ0LjMxLjE1OS4xODU6d2FycA=="
        let hdr = "CONNECT gemini.google.com:443 HTTP/1.1\r\nProxy-Authorization: Basic czF8MTQ0LjMxLjE1OS4xODU6d2FycA==\r\n\r\n";
        let parsed = parse_probe_override(hdr, "s1").expect("valid override");
        assert_eq!(parsed.ip, Ipv4Addr::new(144, 31, 159, 185));
        assert!(parsed.via_warp);
        assert!(parse_probe_override(hdr, "wrong").is_none());
        // "s1|127.0.0.1:direct" in base64 = "czF8MTI3LjAuMC4xOmRpcmVjdA=="
        let priv_hdr = "CONNECT gemini.google.com:443 HTTP/1.1\r\nProxy-Authorization: Basic czF8MTI3LjAuMC4xOmRpcmVjdA==\r\n\r\n";
        assert!(parse_probe_override(priv_hdr, "s1").is_none());
        assert!(!UsqueChild::new(None).is_alive());
    }
}
