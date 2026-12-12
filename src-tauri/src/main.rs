#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod freeze;
mod network;
mod patcher;
mod syswin;
mod webproxy;

use chrono::Local;
use config::{load_meta_cache, save_meta_cache, set_windows_autostart, AppConfig};
use freeze::{
    apply_acrylic_blur, find_antigravity_window, find_window_and_suspend, hide_overlay_hwnd,
    install_panic_resume_hook, nudge_window_awake, prepare_overlay_hwnd,
    reset_all_antigravity_external_tcp, reset_external_tcp_connections,
    resume_all_antigravity_processes, set_overlay_clickthrough, show_overlay_over,
    start_network_interface_watcher, suspend_antigravity_processes, TargetWindow, WinRect,
};
use network::{
    benchmark_all_doh, build_doh_client, check_external_geo, clean_stale_proxy,
    detect_active_vpn, extract_host, flush_dns_cache, has_basic_internet, has_gpo_nrpt_override,
    next_lower_mtu, optimize_tun_mtu, probe_antigravity_endpoint, probe_direct_sni_fallbacks,
    probe_oauth_sni_fallback, probe_oauth_tls, probe_single_doh, probe_web_ai_services,
    remove_nrpt_rules, start_doh_relay, summarize_dns_failures, DnsProbeItem, DohRelayHandle,
    RelayProxyOverride, WebAiProbeItem,
};
use webproxy::{
    apply_system_pac, kill_orphaned_usque, probe_web_proxy_routes, remove_system_pac,
    start_web_proxy, WebProxyHandle, WebProxyRoutes,
};
use patcher::{
    ensure_patches_with_paths, find_ag_files_with_paths, is_antigravity_running,
    is_safe_local_user_path, kill_antigravity, launch_antigravity_targets, open_url_unelevated,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use syswin::{
    check_system_health, clear_windows_notification, ensure_dnscache_running,
    install_shutdown_hook, pick_executable_dialog, random_hex, send_windows_notification,
    system32_exe, HealthReport, NotifyKind,
};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinSet;

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_ALREADY_EXISTS: u32 = 183;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;
const MAX_LOG_CHUNK_BYTES: u64 = 256 * 1024;
const TELEGRAM_URL: &str = "https://t.me/LunaPatcherAG";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/lobzik645/antigravity-bypass-all-in-one/releases/latest";
const GITHUB_RELEASES_WEB: &str =
    "https://github.com/lobzik645/antigravity-bypass-all-in-one/releases/latest";

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(attrs: *const std::ffi::c_void, initial_owner: i32, name: *const u16) -> isize;
    fn GetLastError() -> u32;
    fn CloseHandle(handle: isize) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn FindWindowW(class_name: *const u16, window_name: *const u16) -> isize;
    fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

struct SingleInstanceGuard(isize);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    let name = to_wide_null(r"Local\LunaPatcher_SingleInstance_v1");
    unsafe {
        let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if handle == 0 {
            if GetLastError() == ERROR_ACCESS_DENIED {
                return None;
            }
            return Some(SingleInstanceGuard(0));
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            let title = to_wide_null("LunaPatcher");
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if hwnd != 0 {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            return None;
        }
        Some(SingleInstanceGuard(handle))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FreezeOverlayPayload {
    pub seq: u64,
    pub visible: bool,
    pub phase: String, // "freezing" | "done" | "warn"
    pub title: String,
    pub subtitle: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInfo {
    pub version: String,
    pub tag: String,
    pub html_url: String,
    pub download_url: Option<String>,
    pub asset_name: Option<String>,
    pub is_installer: bool,
    #[serde(skip_serializing)]
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiState {
    pub app_version: String,
    pub update_available: Option<UpdateInfo>,
    pub updating_app: bool,
    pub running_task: bool,
    pub task_label: String,
    pub ag_running: bool,
    pub ls_running: bool,
    pub last_response_at: Option<String>,
    pub last_response_ms: Option<u64>,
    pub patch_status: String,
    pub network_mode: String,
    pub web_proxy_mode: Option<String>,
    pub active_dns: Option<String>,
    pub last_dns_error: Option<String>,
    pub last_auto_heal: Option<String>,
    pub retry_prompt: Option<String>,
    pub detected_ag2_path: Option<String>,
    pub detected_ide_path: Option<String>,
    pub detected_cli_path: Option<String>,
    pub ag2_path_valid: bool,
    pub ide_path_valid: bool,
    pub cli_path_valid: bool,
    pub health: HealthReport,
    pub dns_results: Vec<DnsProbeItem>,
    pub logs: Vec<String>,
    pub config: AppConfig,
}

struct SharedInner {
    state: UiState,
    relay: Option<DohRelayHandle>,
    web_proxy: Option<WebProxyHandle>,
    meta_cache: HashMap<String, String>,
    last_vpn_key: String,
    last_log_cursor: HashMap<PathBuf, u64>,
    log_cursor_seeded: bool,
    app_started_at: SystemTime,
    route_gen: u64,
    consecutive_ping_fails: u32,
    consecutive_oauth_fails: u32,
    last_auto_restart: Option<Instant>,
    last_geo_reprobe: Option<Instant>,
    last_doh_failover: Option<Instant>,
    last_tls_heal: Option<Instant>,
    last_dns_retry: Option<Instant>,
    dns_retry_backoff_secs: u64,
    last_web_ai_check: Option<Instant>,
    last_route_switch_at: Option<Instant>,
    retry_prompt_set_at: Option<Instant>,
    retry_prompt_log_total: u64,
    geo_blocked_hosts: HashSet<String>,
    tls_failed_hosts: HashSet<String>,
    tls_failed_ips: HashSet<Ipv4Addr>,
}

struct AppContext {
    inner: Mutex<SharedInner>,
    config_lock: Mutex<()>,
    net_lock: Mutex<()>,
    web_proxy_lock: Mutex<()>,
    freeze_lock: Mutex<()>,
    patch_lock: Mutex<()>,
    doh_fail_tx: UnboundedSender<String>,
    minimize_to_tray: AtomicBool,
    notifications_enabled: AtomicBool,
    exiting: AtomicBool,
    route_switch_in_flight: AtomicBool,
    overlay_gen: AtomicU64,
    overlay_payload: StdMutex<FreezeOverlayPayload>,
    main_hwnd: AtomicIsize,
}

async fn save_config_bg(cfg: AppConfig) -> Result<(), String> {
    tokio::task::spawn_blocking(move || cfg.save())
        .await
        .map_err(|e| format!("Ошибка сохранения: {}", e))?
}

type AppState = Arc<AppContext>;

enum SwitchReason {
    VpnConnected(String),
    VpnDisconnected,
    DnsFailed(String),
    GeoBlocked(Option<String>),
    TlsTimeout(Option<String>),
}

impl SwitchReason {
    fn copy(&self) -> (String, String, String) {
        match self {
            SwitchReason::VpnConnected(name) => (
                "Обнаружен VPN".into(),
                format!("{} · перехожу в режим VPN", name),
                format!("Включён VPN ({})", name),
            ),
            SwitchReason::VpnDisconnected => (
                "VPN отключён".into(),
                "Переключаюсь на Smart DNS".into(),
                "VPN отключён".into(),
            ),
            SwitchReason::DnsFailed(host) => (
                "DNS не отвечает".into(),
                format!("{} отвалился · подбираю резервный DoH", host),
                format!("Сбой DNS ({})", host),
            ),
            SwitchReason::GeoBlocked(_) => (
                "Смена маршрута".into(),
                "Ошибка региона · подбираю рабочий DNS".into(),
                "Ошибка региона (HTTP 400)".into(),
            ),
            SwitchReason::TlsTimeout(_) => (
                "Сбой TLS-соединения".into(),
                "Меняю DNS-маршрут и сбрасываю зависшие сокеты".into(),
                "TLS handshake timeout".into(),
            ),
        }
    }

    fn exclude_host(&self) -> Option<&str> {
        match self {
            SwitchReason::DnsFailed(h) => Some(h.as_str()),
            SwitchReason::GeoBlocked(h) | SwitchReason::TlsTimeout(h) => h.as_deref(),
            _ => None,
        }
    }

    fn retry_prompt(&self) -> Option<&'static str> {
        match self {
            SwitchReason::GeoBlocked(_) => Some("Ошибка 400 исправлена — нажмите «Retry» в Antigravity"),
            SwitchReason::TlsTimeout(_) => Some("Сбой TLS исправлен — нажмите «Retry» в Antigravity"),
            SwitchReason::DnsFailed(_) => Some("DNS переключён — нажмите «Retry» в Antigravity"),
            _ => None,
        }
    }
}

fn push_log(inner: &mut SharedInner, msg: impl Into<String>) {
    let ts = Local::now().format("%H:%M:%S");
    inner.state.logs.insert(0, format!("[{}] {}", ts, msg.into()));
    if inner.state.logs.len() > 200 {
        inner.state.logs.truncate(200);
    }
}

fn emit_state(app: &AppHandle, state: &UiState) {
    let _ = app.emit("state-update", state);
}

fn notify_win(shared: &AppState, title: &str, body: &str, kind: NotifyKind) {
    if !shared.notifications_enabled.load(Ordering::Relaxed) {
        return;
    }
    let hwnd = shared.main_hwnd.load(Ordering::Relaxed);
    if hwnd != 0 {
        send_windows_notification(hwnd, title, body, kind);
    }
}

fn overlay_raw_hwnd(app: &AppHandle) -> Option<isize> {
    let w = app.get_webview_window("overlay")?;
    w.hwnd().ok().map(|h| h.0 as isize)
}

fn push_overlay_payload(app: &AppHandle, shared: &AppState, payload: &FreezeOverlayPayload) {
    if let Ok(mut guard) = shared.overlay_payload.lock() {
        *guard = payload.clone();
    }
    if let Some(w) = app.get_webview_window("overlay") {
        if let Ok(json) = serde_json::to_string(payload) {
            let _ = w.eval(format!(
                "window.__setFreezeOverlay && window.__setFreezeOverlay({});",
                json
            ));
        }
    }
    let _ = app.emit_to("overlay", "freeze-overlay", payload);
}

fn show_frost_overlay(
    app: &AppHandle,
    shared: &AppState,
    target: &TargetWindow,
    title: String,
    subtitle: String,
    phase: &str,
) {
    let gen = shared.overlay_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let payload = FreezeOverlayPayload {
        seq: gen,
        visible: true,
        phase: phase.into(),
        title,
        subtitle,
    };
    push_overlay_payload(app, shared, &payload);

    if let Some(w) = app.get_webview_window("overlay") {
        let _ = w.set_ignore_cursor_events(false);
        if let Ok(h) = w.hwnd() {
            let hwnd = h.0 as isize;
            prepare_overlay_hwnd(hwnd);
            show_overlay_over(hwnd, target);
            // Wake WebView2 controller IsVisible without stealing focus (WS_EX_NOACTIVATE + focusable: false).
            let _ = w.show();
            apply_acrylic_blur(hwnd);
            show_overlay_over(hwnd, target);

            // Re-push payload after first woke paint frame so cold-started WebView2 never renders blank.
            let app_c = app.clone();
            let shared_c = shared.clone();
            let payload_c = payload.clone();
            let target_c = *target;
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if shared_c.overlay_gen.load(Ordering::SeqCst) == gen {
                    push_overlay_payload(&app_c, &shared_c, &payload_c);
                    if let Some(hwnd2) = overlay_raw_hwnd(&app_c) {
                        apply_acrylic_blur(hwnd2);
                        show_overlay_over(hwnd2, &target_c);
                    }
                }
            });
        }
    }
}

/// Immediately enables click-through for 0ms post-thaw input, then safely hides after fade if gen unchanged.
fn fade_and_hide_overlay_async(app: AppHandle, shared: AppState) {
    let gen = shared.overlay_gen.fetch_add(1, Ordering::SeqCst) + 1;
    if let Some(w) = app.get_webview_window("overlay") {
        let _ = w.set_ignore_cursor_events(true);
    }
    if let Some(hwnd) = overlay_raw_hwnd(&app) {
        set_overlay_clickthrough(hwnd, true);
    }
    let hide_payload = FreezeOverlayPayload {
        seq: gen,
        visible: false,
        phase: "done".into(),
        title: String::new(),
        subtitle: String::new(),
    };
    push_overlay_payload(&app, &shared, &hide_payload);

    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(140)).await;
        if shared.overlay_gen.load(Ordering::SeqCst) != gen {
            return;
        }
        if let Some(hwnd) = overlay_raw_hwnd(&app) {
            hide_overlay_hwnd(hwnd);
        }
        if shared.overlay_gen.load(Ordering::SeqCst) != gen {
            return;
        }
        if let Some(w) = app.get_webview_window("overlay") {
            let _ = w.hide();
            let _ = w.set_ignore_cursor_events(false);
        }
    });
}

async fn stop_relay_async(shared: &AppState) {
    let handle = {
        let mut g = shared.inner.lock().await;
        g.state.active_dns = None;
        g.relay.take()
    };
    if let Some(r) = handle {
        r.stop().await;
    }
    let _ = tokio::task::spawn_blocking(remove_nrpt_rules).await;
}

/// Collects recent log files across ALL 3 Antigravity editions:
/// - Antigravity 2.0: %APPDATA%\Antigravity\logs\
/// - Antigravity IDE: %APPDATA%\Antigravity IDE\logs\
/// - Antigravity CLI: %USERPROFILE%\.gemini\antigravity-cli\cli.log
fn collect_all_ag_log_files() -> Vec<(SystemTime, PathBuf)> {
    let mut files: Vec<(SystemTime, PathBuf)> = Vec::new();

    fn walk(dir: &PathBuf, out: &mut Vec<(SystemTime, PathBuf)>, depth: usize) {
        if depth > 4 || !dir.is_dir() {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(&p, out, depth + 1);
            } else if p.extension().and_then(|e| e.to_str()) == Some("log") {
                if let Ok(m) = p.metadata().and_then(|m| m.modified()) {
                    out.push((m, p));
                }
            }
        }
    }

    if let Ok(appdata) = std::env::var("APPDATA") {
        let base = PathBuf::from(appdata);
        walk(&base.join("Antigravity").join("logs"), &mut files, 0);
        walk(&base.join("Antigravity IDE").join("logs"), &mut files, 0);
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let cli_log = PathBuf::from(profile)
            .join(".gemini")
            .join("antigravity-cli")
            .join("cli.log");
        if cli_log.is_file() {
            if let Ok(m) = cli_log.metadata().and_then(|m| m.modified()) {
                files.push((m, cli_log));
            }
        }
    }

    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    files
}

fn seed_existing_log_cursors(cursor: &mut HashMap<PathBuf, u64>) {
    for (_, path) in collect_all_ag_log_files().into_iter().take(16) {
        if let Ok(meta) = fs::metadata(&path) {
            cursor.insert(path, meta.len());
        }
    }
}

fn cursor_total_bytes(cursor: &HashMap<PathBuf, u64>) -> u64 {
    cursor.values().copied().sum()
}

fn relay_override_from_probe(
    probe: &DnsProbeItem,
    direct_sni_only: bool,
) -> RelayProxyOverride {
    let proxy_ip = probe.ip.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok());
    let rewrite_oauth_direct =
        proxy_ip.is_some() && (direct_sni_only || probe.sni_oauth_rewrite || probe.oauth_proxied);
    RelayProxyOverride {
        proxy_ip,
        oauth_proxy_ip: if rewrite_oauth_direct { proxy_ip } else { None },
        rewrite_ai_direct: proxy_ip.is_some()
            && (direct_sni_only || probe.sni_ai_rewrite || probe.ai_full_coverage),
        rewrite_oauth_direct,
        direct_sni_only,
        http1_only: probe.http1_only,
    }
}

/// Stops the Web-AI proxy assuming caller ALREADY holds `shared.web_proxy_lock`.
async fn stop_web_proxy_locked(app: Option<&AppHandle>, shared: &AppState) {
    let handle = {
        let mut g = shared.inner.lock().await;
        let had = g.web_proxy.take();
        if g.state.web_proxy_mode.take().is_some() {
            if let Some(a) = app {
                emit_state(a, &g.state);
            }
        }
        had
    };
    if let Some(h) = handle {
        h.stop().await;
    } else {
        let _ = tokio::task::spawn_blocking(remove_system_pac).await;
    }
}

/// Acquires `web_proxy_lock` and cleanly stops the Web-AI proxy + removes PAC.
async fn stop_web_proxy_async(app: Option<&AppHandle>, shared: &AppState) {
    let _guard = shared.web_proxy_lock.lock().await;
    stop_web_proxy_locked(app, shared).await;
}

/// Ensures the WARP MASQUE + local PAC Web-AI proxy matches current config & VPN state (independent of Smart DNS!).
async fn sync_web_proxy(app: &AppHandle, shared: &AppState) {
    let _guard = shared.web_proxy_lock.lock().await;

    let (enabled, vpn_known, already_running, preferred_ip) = {
        let g = shared.inner.lock().await;
        (
            g.state.config.web_ai_enabled,
            !g.last_vpn_key.is_empty(),
            g.web_proxy.is_some(),
            g.relay.as_ref().and_then(|r| r.primary_proxy_ip),
        )
    };

    let vpn_active = vpn_known
        || tokio::task::spawn_blocking(|| detect_active_vpn().is_some())
            .await
            .unwrap_or(false);

    if shared.exiting.load(Ordering::SeqCst) || !enabled || vpn_active {
        if already_running {
            stop_web_proxy_locked(Some(app), shared).await;
            let mut g = shared.inner.lock().await;
            push_log(
                &mut g,
                if vpn_active {
                    "[Веб-ИИ] WARP/PAC остановлен (активен VPN)"
                } else {
                    "[Веб-ИИ] Обход отключён, системный PAC очищен"
                },
            );
            emit_state(app, &g.state);
        }
        return;
    }

    if already_running {
        return;
    }

    {
        let mut g = shared.inner.lock().await;
        g.state.web_proxy_mode = Some("Запуск WARP MASQUE...".into());
        emit_state(app, &g.state);
    }

    let res_dir = app.path().resource_dir().ok();
    match start_web_proxy(res_dir, preferred_ip).await {
        Ok((handle, detail)) => {
            // Re-check exit/VPN/toggle state BEFORE touching Windows AutoConfigURL so concurrent
            // shutdown or VPN connect can never be overridden by an in-flight startup.
            let still_wanted = !shared.exiting.load(Ordering::SeqCst) && {
                let g = shared.inner.lock().await;
                g.state.config.web_ai_enabled && g.last_vpn_key.is_empty()
            };
            if !still_wanted {
                handle.stop().await;
                let mut g = shared.inner.lock().await;
                if g.web_proxy.is_none() && g.state.web_proxy_mode.take().is_some() {
                    emit_state(app, &g.state);
                }
                return;
            }
            let port = handle.proxy_port;
            if let Err(e) = tokio::task::spawn_blocking(move || apply_system_pac(port))
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
            {
                handle.stop().await;
                let mut g = shared.inner.lock().await;
                g.state.web_proxy_mode = None;
                push_log(&mut g, format!("[Веб-ИИ] Ошибка применения PAC: {}", e));
                emit_state(app, &g.state);
                return;
            }
            handle.mark_pac_active();
            let mode = handle.mode_label().to_string();
            let (abort_now, old) = {
                let mut g = shared.inner.lock().await;
                if shared.exiting.load(Ordering::SeqCst)
                    || !g.state.config.web_ai_enabled
                    || !g.last_vpn_key.is_empty()
                {
                    if g.web_proxy.is_none() && g.state.web_proxy_mode.take().is_some() {
                        emit_state(app, &g.state);
                    }
                    (true, None)
                } else {
                    let old = g.web_proxy.replace(handle);
                    g.state.web_proxy_mode = Some(mode);
                    g.last_web_ai_check = Some(Instant::now());
                    push_log(&mut g, format!("[Веб-ИИ] Прокси 127.0.0.1:{} + PAC активен ({})", port, detail));
                    emit_state(app, &g.state);
                    (false, old)
                }
            };
            if abort_now {
                // Note: handle was not stored; `stop_web_proxy_locked` clears PAC if needed, and handle drops & cleans up.
                let _ = tokio::task::spawn_blocking(remove_system_pac).await;
                return;
            }
            if let Some(o) = old {
                o.stop().await;
            }
        }
        Err(e) => {
            let mut g = shared.inner.lock().await;
            g.state.web_proxy_mode = None;
            push_log(&mut g, format!("[Веб-ИИ] Ошибка запуска прокси: {}", e));
            emit_state(app, &g.state);
        }
    }
}

fn update_cached_sni_ips(cfg: &mut AppConfig, results: &[DnsProbeItem]) {
    let mut next: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for r in results.iter().filter(|r| r.ok && r.ttfb_verified && !r.proxy_geo_risky) {
        if let Some(ip) = r.ip.as_deref() {
            if ip.parse::<Ipv4Addr>().is_ok() && seen.insert(ip.to_string()) {
                next.push(ip.to_string());
                if next.len() >= 6 {
                    break;
                }
            }
        }
    }
    if !next.is_empty() {
        for old in &cfg.cached_sni_proxy_ips {
            if next.len() >= 6 {
                break;
            }
            if seen.insert(old.clone()) {
                next.push(old.clone());
            }
        }
        cfg.cached_sni_proxy_ips = next;
    }
}

/// Scans ALL 6 most-recent Antigravity 2.0 / IDE / CLI log files for errors.
/// Always advances cursors for EVERY scanned file (no early-return cursor bug!) so one error duplicated
/// across main.log / renderer.log / language_server.log can NEVER cascade-ban multiple Smart DNS servers!
fn scan_ag_logs_for_errors(
    cursor: &mut HashMap<PathBuf, u64>,
    seeded: &mut bool,
    app_started_at: SystemTime,
) -> Option<&'static str> {
    if !*seeded {
        seed_existing_log_cursors(cursor);
        *seeded = true;
        return None;
    }

    let mut detected: Option<&'static str> = None;
    let rank = |k: &str| -> u8 {
        match k {
            "proxy_53129" => 4,
            "geo_400" => 3,
            "tls_timeout" => 2,
            "ineligible" => 1,
            _ => 0,
        }
    };
    let mut record = |kind: &'static str| {
        if detected.map(|d| rank(kind) > rank(d)).unwrap_or(true) {
            detected = Some(kind);
        }
    };

    for (modified, path) in collect_all_ag_log_files().into_iter().take(6) {
        let Ok(meta) = fs::metadata(&path) else { continue };
        let len = meta.len();
        let prev = match cursor.get(&path).copied() {
            Some(p) if len < p => 0,
            Some(p) => p,
            None => {
                if modified >= app_started_at {
                    0
                } else {
                    cursor.insert(path.clone(), len);
                    continue;
                }
            }
        };
        cursor.insert(path.clone(), len);
        if len <= prev {
            continue;
        }

        let start = if len - prev > MAX_LOG_CHUNK_BYTES {
            len - MAX_LOG_CHUNK_BYTES
        } else {
            prev
        };
        let to_read = (len - start) as usize;
        if let Ok(mut f) = File::open(&path) {
            if f.seek(SeekFrom::Start(start)).is_ok() {
                let mut buf = vec![0u8; to_read];
                if let Ok(n) = f.read(&mut buf) {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    for line in text.lines() {
                        if line.contains("127.0.0.1:53129")
                            && (line.contains("connectex")
                                || line.contains("proxyconnect")
                                || line.contains("dial tcp")
                                || line.contains("refused")
                                || line.contains("error")
                                || line.contains("failed"))
                        {
                            record("proxy_53129");
                        }
                        // Only match fatal HTTP 400 region rejections — ignore non-fatal `aicode ... falling back to CCPA`!
                        if (line.contains("FAILED_PRECONDITION (code 400): User location is not supported")
                            || line.contains("HTTP 400): User location is not supported")
                            || line.contains("\"message\": \"User location is not supported"))
                            && !line.contains("falling back to CCPA")
                        {
                            record("geo_400");
                        }
                        // Only trigger `tls_timeout` for CRITICAL Antigravity AI endpoints — NEVER for background
                        // telemetry (`play.googleapis.com/log`), remote-control polling (`jetski-webchannel`),
                        // updater (`storage.googleapis.com`), or background `Cache(peopleInfo)` refreshes!
                        let is_noise_tls = line.contains("play.googleapis.com")
                            || line.contains("jetski-webchannel")
                            || line.contains("storage.googleapis.com")
                            || line.contains("Cache(peopleInfo)")
                            || line.contains("Failed to refresh cache in background");
                        let is_critical_ai_host = line.contains("daily-cloudcode-pa")
                            || line.contains("cloudcode-pa")
                            || line.contains("aicode.googleapis.com")
                            || line.contains("antigravity-pa")
                            || line.contains("generativelanguage");
                        if !is_noise_tls
                            && is_critical_ai_host
                            && (line.contains("net/http: TLS handshake timeout")
                                || line.contains("remote error: tls: handshake")
                                || line.contains("tls: handshake failure"))
                        {
                            record("tls_timeout");
                        }
                        if line.contains("ineligible")
                            && !line.contains("aicode")
                            && !line.contains("falling back to CCPA")
                            && (line.contains("error")
                                || line.contains("ERROR")
                                || line.contains("PERMISSION_DENIED")
                                || line.contains("account")
                                || line.contains("not eligible"))
                        {
                            record("ineligible");
                        }
                    }
                }
            }
        }
    }
    detected
}

/// Switches DoH/VPN route. Runs TLS-verified Fast Failover in parallel, never picks HTTPS-broken proxies,
/// and checks `exiting` before applying NRPT rules.
async fn setup_network_route(
    app: &AppHandle,
    shared: &AppState,
    force_benchmark: bool,
    await_geo: bool,
    exclude_host: Option<&str>,
    allow_bootstrap: bool,
) -> (String, bool) {
    let _net_guard = shared.net_lock.lock().await;

    if shared.exiting.load(Ordering::SeqCst) {
        return ("Завершение работы".into(), false);
    }

    let (
        smart_enabled,
        web_ai_enabled,
        auto_mtu,
        vpn_mtu,
        saved_best,
        saved_bootstrap,
        cached_sni_ips,
        all_urls,
        cached_results,
        geo_blocked,
        tls_failed,
        my_gen,
    ) = {
        let mut g = shared.inner.lock().await;
        g.route_gen = g.route_gen.wrapping_add(1);
        if let Some(bad) = exclude_host {
            let bad_low = bad.to_lowercase();
            let is_geo_ban = g.geo_blocked_hosts.contains(&bad_low);
            for r in &mut g.state.dns_results {
                if r.host.eq_ignore_ascii_case(bad) {
                    r.ok = false;
                    r.reason = if is_geo_ban {
                        "HTTP 400 (регион Google)".into()
                    } else {
                        "Отвалился (failover)".into()
                    };
                }
            }
        }
        (
            g.state.config.smart_dns_enabled,
            g.state.config.web_ai_enabled,
            g.state.config.auto_mtu,
            g.state.config.vpn_mtu,
            g.state.config.best_doh_url.clone(),
            g.state.config.best_doh_bootstrap_ip.clone(),
            g.state.config.cached_sni_proxy_ips.clone(),
            g.state.config.all_doh_urls(),
            g.state.dns_results.clone(),
            g.geo_blocked_hosts.clone(),
            g.tls_failed_hosts.clone(),
            g.route_gen,
        )
    };

    let mut excluded_hosts: HashSet<String> = geo_blocked.clone();
    if let Some(bad) = exclude_host {
        excluded_hosts.insert(bad.to_lowercase());
        for h in &tls_failed {
            excluded_hosts.insert(h.clone());
        }
    }

    let vpn_opt = tokio::task::spawn_blocking(detect_active_vpn)
        .await
        .ok()
        .flatten();

    if let Some(vpn) = vpn_opt {
        // Record last_vpn_key BEFORE stopping Web-AI proxy so any in-flight sync_web_proxy immediately aborts.
        {
            shared.inner.lock().await.last_vpn_key = vpn.key.clone();
        }
        stop_relay_async(shared).await;
        stop_web_proxy_async(Some(app), shared).await;
        let mtu_ok = if auto_mtu {
            let v_clone = vpn.clone();
            tokio::task::spawn_blocking(move || optimize_tun_mtu(&v_clone, vpn_mtu))
                .await
                .unwrap_or(false)
        } else {
            false
        };

        {
            let mut g = shared.inner.lock().await;
            g.last_vpn_key = vpn.key.clone();
            g.state.last_dns_error = None;
            g.consecutive_ping_fails = 0;
            push_log(&mut g, format!("Обнаружен активный VPN: {}", vpn.name));
            if mtu_ok {
                push_log(&mut g, format!("Применён Auto-MTU {} для TUN-адаптера", vpn_mtu));
            }
            g.state.network_mode = "VPN (проверка IP...)".into();
            emit_state(app, &g.state);
        }

        if await_geo {
            let geo = tokio::time::timeout(Duration::from_millis(2400), check_external_geo())
                .await
                .ok()
                .flatten();
            let mut g = shared.inner.lock().await;
            if g.route_gen == my_gen {
                if let Some((ip, cc)) = geo {
                    let is_leak = cc == "RU" || cc == "BY";
                    if is_leak {
                        g.state.network_mode = format!("VPN ({} УТЕЧКА!)", cc);
                        g.state.last_auto_heal = Some(format!(
                            "Обнаружена утечка IP {} ({}). Включите TUN или смените сервер VPN.",
                            ip, cc
                        ));
                        push_log(&mut g, format!("ВНИМАНИЕ: утечка IP {} ({})", ip, cc));
                        notify_win(
                            shared,
                            "Утечка IP через VPN",
                            &format!("Внешний IP {} ({}) — смените сервер VPN или включите TUN", ip, cc),
                            NotifyKind::Error,
                        );
                    } else {
                        g.state.network_mode = format!("VPN ({})", cc);
                        push_log(&mut g, format!("Внешний IP: {} ({})", ip, cc));
                    }
                    emit_state(app, &g.state);
                    return (g.state.network_mode.clone(), is_leak);
                }
            }
            return (format!("VPN ({})", vpn.name), false);
        } else {
            let app_c = app.clone();
            let shared_c = shared.clone();
            tokio::spawn(async move {
                if let Some((ip, cc)) = check_external_geo().await {
                    let mut g = shared_c.inner.lock().await;
                    if g.route_gen != my_gen {
                        return;
                    }
                    if cc == "RU" || cc == "BY" {
                        g.state.network_mode = format!("VPN ({} УТЕЧКА!)", cc);
                        g.state.last_auto_heal = Some(format!(
                            "Обнаружена утечка IP {} ({}). Включите TUN или смените сервер VPN.",
                            ip, cc
                        ));
                        push_log(&mut g, format!("ВНИМАНИЕ: утечка IP {} ({})", ip, cc));
                        notify_win(
                            &shared_c,
                            "Утечка IP через VPN",
                            &format!("Внешний IP {} ({}) — смените сервер VPN", ip, cc),
                            NotifyKind::Error,
                        );
                    } else {
                        g.state.network_mode = format!("VPN ({})", cc);
                        push_log(&mut g, format!("Внешний IP: {} ({})", ip, cc));
                    }
                    emit_state(&app_c, &g.state);
                }
            });
            return (format!("VPN ({})", vpn.name), false);
        }
    }

    {
        let mut g = shared.inner.lock().await;
        g.last_vpn_key.clear();
    }
    if web_ai_enabled {
        let app_wp = app.clone();
        let shared_wp = shared.clone();
        tokio::spawn(async move {
            sync_web_proxy(&app_wp, &shared_wp).await;
        });
    }

    if !smart_enabled {
        stop_relay_async(shared).await;
        let mut g = shared.inner.lock().await;
        g.state.last_dns_error = None;
        g.state.network_mode = "Выключен (Smart DNS откл.)".into();
        emit_state(app, &g.state);
        return (g.state.network_mode.clone(), false);
    }

    let mut chosen_url: Option<String> = None;
    let mut chosen_bootstrap_ip: Option<String> = None;
    let mut chosen_override = RelayProxyOverride::default();
    let mut latest_results: Vec<DnsProbeItem> = Vec::new();

    // Fast Parallel Failover: verify top 4 cached non-excluded backup DoH servers IN PARALLEL with real HTTPS/TLS + geo check!
    if !excluded_hosts.is_empty() && !force_benchmark {
        let backups: Vec<DnsProbeItem> = cached_results
            .iter()
            .filter(|r| r.ok && !r.url.starts_with("sni://") && !excluded_hosts.contains(&r.host.to_lowercase()))
            .take(4)
            .cloned()
            .collect();

        if !backups.is_empty() {
            let client = build_doh_client(2800, None);
            let mut set = JoinSet::new();
            for cand in backups {
                let c = client.clone();
                set.spawn(async move {
                    probe_single_doh(c, cand.url, true, true, cand.bootstrap_ip.as_deref()).await
                });
            }
            let mut best_backup: Option<DnsProbeItem> = None;
            let mut first_win_deadline: Option<tokio::time::Instant> = None;

            loop {
                let next_res = if let Some(deadline) = first_win_deadline {
                    tokio::select! {
                        r = set.join_next() => r,
                        _ = tokio::time::sleep_until(deadline) => {
                            set.abort_all();
                            break;
                        }
                    }
                } else {
                    set.join_next().await
                };

                let Some(joined) = next_res else { break };
                if let Ok(probe) = joined {
                    if probe.ok {
                        let better = match &best_backup {
                            None => true,
                            Some(cur) => {
                                (
                                    !probe.proxy_geo_risky,
                                    probe.oauth_ok,
                                    probe.ai_full_coverage,
                                    probe.oauth_proxied,
                                    std::cmp::Reverse(probe.latency_ms.unwrap_or(9999)),
                                ) > (
                                    !cur.proxy_geo_risky,
                                    cur.oauth_ok,
                                    cur.ai_full_coverage,
                                    cur.oauth_proxied,
                                    std::cmp::Reverse(cur.latency_ms.unwrap_or(9999)),
                                )
                            }
                        };
                        if better {
                            best_backup = Some(probe);
                        }
                        if first_win_deadline.is_none() {
                            first_win_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(350));
                        }
                    }
                }
            }
            if let Some(winner) = best_backup {
                // If failover only found a risky unverified-RU IP in cache, fall through to full benchmark!
                if !winner.proxy_geo_risky {
                    chosen_url = Some(winner.url.clone());
                    chosen_bootstrap_ip = winner.bootstrap_ip.clone();
                    chosen_override = relay_override_from_probe(&winner, false);
                    let cfg_snap = {
                        let mut g = shared.inner.lock().await;
                        g.state.config.best_doh_url = Some(winner.url.clone());
                        g.state.config.best_doh_bootstrap_ip = winner.bootstrap_ip.clone();
                        update_cached_sni_ips(&mut g.state.config, std::slice::from_ref(&winner));
                        push_log(
                            &mut g,
                            format!(
                                "[Failover] Резервный DNS проверен по HTTPS: {} ({})",
                                winner.host, winner.reason
                            ),
                        );
                        g.state.config.clone()
                    };
                    let _ = save_config_bg(cfg_snap).await;
                }
            }
        }
    }

    // Verify saved best DNS with real HTTPS/TLS + live Google geo check.
    if chosen_url.is_none() && !force_benchmark {
        if let Some(best) = saved_best {
            if !best.starts_with("sni://") {
                let best_host_low = extract_host(&best).to_lowercase();
                if !excluded_hosts.contains(&best_host_low) {
                    let client = build_doh_client(3000, None);
                    let probe = probe_single_doh(
                        client,
                        best.clone(),
                        true,
                        true,
                        saved_bootstrap.as_deref(),
                    )
                    .await;
                    if probe.ok && !probe.proxy_geo_risky {
                        chosen_url = Some(best);
                        chosen_bootstrap_ip = probe.bootstrap_ip.clone();
                        chosen_override = relay_override_from_probe(&probe, false);
                        let cfg_snap = {
                            let mut g = shared.inner.lock().await;
                            if g.state.config.best_doh_bootstrap_ip != chosen_bootstrap_ip {
                                g.state.config.best_doh_bootstrap_ip = chosen_bootstrap_ip.clone();
                            }
                            update_cached_sni_ips(&mut g.state.config, std::slice::from_ref(&probe));
                            push_log(
                                &mut g,
                                format!("Запомненный DNS прошёл HTTPS-проверку: {} ({})", probe.host, probe.reason),
                            );
                            g.state.config.clone()
                        };
                        let _ = save_config_bg(cfg_snap).await;
                    } else if probe.ok && probe.proxy_geo_risky {
                        let mut g = shared.inner.lock().await;
                        let cc = probe.proxy_country.as_deref().unwrap_or("RU");
                        push_log(
                            &mut g,
                            format!(
                                "Сохранённый DNS {} использует IP из {} (риск HTTP 400) — ищу проверенный DNS...",
                                probe.host, cc
                            ),
                        );
                    } else {
                        let mut g = shared.inner.lock().await;
                        push_log(
                            &mut g,
                            format!("Сохранённый DNS {} не прошёл проверку ({}), ищу другой...", probe.host, probe.reason),
                        );
                    }
                }
            }
        }
    }

    if chosen_url.is_none() {
        {
            let mut g = shared.inner.lock().await;
            push_log(
                &mut g,
                format!("Тестирование {} Smart DNS (HTTP/2 + Bootstrap + HTTPS + Google Geo)...", all_urls.len()),
            );
            g.state.network_mode = "Подбор лучшего DNS...".into();
            emit_state(app, &g.state);
        }

        let pick_winner = |results: &[DnsProbeItem]| -> Option<DnsProbeItem> {
            // Prefer verified & geo-clean first; NEVER pick a session geo-blocked host!
            results
                .iter()
                .find(|r| r.ok && r.ttfb_verified && !excluded_hosts.contains(&r.host.to_lowercase()) && !r.proxy_geo_risky)
                .or_else(|| {
                    results
                        .iter()
                        .find(|r| r.ok && r.ttfb_verified && !excluded_hosts.contains(&r.host.to_lowercase()))
                })
                .or_else(|| {
                    results
                        .iter()
                        .find(|r| r.ok && !excluded_hosts.contains(&r.host.to_lowercase()) && !r.proxy_geo_risky)
                })
                .or_else(|| {
                    results
                        .iter()
                        .find(|r| r.ok && !geo_blocked.contains(&r.host.to_lowercase()))
                })
                .cloned()
        };

        // Always allow bootstrap fallback during full benchmarks so poisoned ISP DNS never knocks out healthy DoH servers!
        let mut results = benchmark_all_doh(all_urls.clone(), true).await;
        for r in &mut results {
            if geo_blocked.contains(&r.host.to_lowercase()) {
                r.ok = false;
                r.reason = "HTTP 400 (регион Google)".into();
            }
        }
        let mut winner = pick_winner(&results);

        // Automatic 1-shot DNS self-heal if all DoH probes failed (reset Dnscache/NRPT/cache and retry once).
        if winner.is_none() && !allow_bootstrap && !shared.exiting.load(Ordering::SeqCst) {
            {
                let mut g = shared.inner.lock().await;
                push_log(&mut g, "[Auto-Fix DNS] DoH не ответили — сбрасываю NRPT/кэш и повторяю проверку...");
                g.state.network_mode = "Авто-починка DNS...".into();
                emit_state(app, &g.state);
            }
            let _ = tokio::task::spawn_blocking(|| {
                let _ = ensure_dnscache_running();
                remove_nrpt_rules();
                flush_dns_cache();
            })
            .await;

            results = benchmark_all_doh(all_urls, true).await;
            for r in &mut results {
                if geo_blocked.contains(&r.host.to_lowercase()) {
                    r.ok = false;
                    r.reason = "HTTP 400 (регион Google)".into();
                }
            }
            winner = pick_winner(&results);
        }

        // LAST-RESORT RESILIENCE: If ALL DoH endpoints are blocked by ISP DPI, fall back to Direct SNI Proxy IP!
        if winner.is_none() && !shared.exiting.load(Ordering::SeqCst) {
            {
                let mut g = shared.inner.lock().await;
                push_log(&mut g, "[SNI-Fallback] DoH недоступны — проверяю прямые SNI-прокси без DoH...");
                g.state.network_mode = "Проверка прямых SNI-прокси...".into();
                emit_state(app, &g.state);
            }
            if let Some(sni_winner) = probe_direct_sni_fallbacks(&cached_sni_ips).await {
                results.insert(0, sni_winner.clone());
                winner = Some(sni_winner);
            }
        }

        latest_results = results.clone();
        let mut g = shared.inner.lock().await;
        update_cached_sni_ips(&mut g.state.config, &results);
        g.state.dns_results = results;
        if let Some(w) = winner {
            let is_direct_sni = w.url.starts_with("sni://");
            chosen_url = Some(w.url.clone());
            chosen_bootstrap_ip = w.bootstrap_ip.clone();
            chosen_override = relay_override_from_probe(&w, is_direct_sni);
            if !is_direct_sni {
                g.state.config.best_doh_url = Some(w.url.clone());
                g.state.config.best_doh_bootstrap_ip = w.bootstrap_ip.clone();
            }
            let cfg_snap = g.state.config.clone();
            push_log(&mut g, format!("Выбран лучший маршрут: {} ({})", w.host, w.reason));
            emit_state(app, &g.state);
            drop(g);
            let _ = save_config_bg(cfg_snap).await;
        } else {
            emit_state(app, &g.state);
        }
    }

    if shared.exiting.load(Ordering::SeqCst) {
        return ("Завершение работы".into(), false);
    }

    if let Some(url) = chosen_url {
        let is_direct_sni = url.starts_with("sni://");
        let host = if is_direct_sni {
            format!("SNI {}", url.trim_start_matches("sni://"))
        } else {
            extract_host(&url)
        };
        let fail_tx = Some(shared.doh_fail_tx.clone());

        // If primary Smart DNS doesn't proxy `www.googleapis.com`, attach a dedicated verified OAuth SNI IP.
        if chosen_override.oauth_proxy_ip.is_none() {
            let banned_ips = shared.inner.lock().await.tls_failed_ips.clone();
            if let Some(oip) = probe_oauth_sni_fallback(&banned_ips).await {
                chosen_override.oauth_proxy_ip = Some(oip);
                chosen_override.rewrite_oauth_direct = true;
            }
        }

        // True ZERO-GAP atomic swap: start new relay on the next rotated loopback IP (.53->.54->.55)
        // and atomically replace NRPT FIRST while old relay stays alive; only stop old relay afterwards!
        let start_res = match start_doh_relay(
            url.clone(),
            chosen_bootstrap_ip.clone(),
            chosen_override.clone(),
            fail_tx.clone(),
        )
        .await
        {
            Ok(h) => Ok(h),
            Err(first_err) if first_err.contains("Порт 53") => {
                // Fallback if all 3 loopback ports were busy: stop old relay to free its port and retry once.
                stop_relay_async(shared).await;
                start_doh_relay(url, chosen_bootstrap_ip, chosen_override.clone(), fail_tx).await
            }
            Err(e) => Err(e),
        };

        match start_res {
            Ok(handle) => {
                if shared.exiting.load(Ordering::SeqCst) {
                    handle.stop().await;
                    let _ = tokio::task::spawn_blocking(remove_nrpt_rules).await;
                    return ("Завершение работы".into(), false);
                }
                let fresh_cursors = tokio::task::spawn_blocking(|| {
                    let mut m = HashMap::new();
                    seed_existing_log_cursors(&mut m);
                    m
                })
                .await
                .unwrap_or_default();

                let (old_relay, mode_out) = {
                    let mut g = shared.inner.lock().await;
                    let bind = handle.bind_ip.clone();
                    let old = g.relay.replace(handle);
                    g.state.active_dns = Some(host.clone());
                    g.state.last_dns_error = None;
                    g.consecutive_ping_fails = 0;
                    g.consecutive_oauth_fails = 0;
                    g.dns_retry_backoff_secs = 30;
                    g.last_web_ai_check = Some(Instant::now());
                    // Drain stale pre-switch log lines & open 15s grace window so old errors never blame new DNS!
                    g.last_log_cursor = fresh_cursors;
                    g.log_cursor_seeded = true;
                    g.last_route_switch_at = Some(Instant::now());
                    g.state.health.port53_ok = true;
                    g.state.health.network_ok = true;
                    g.state.health.recompute_summary();
                    g.state.network_mode = if is_direct_sni {
                        format!("Direct SNI ({})", host.trim_start_matches("SNI "))
                    } else {
                        format!("Smart DNS ({})", host)
                    };
                    let sni_tag = if is_direct_sni {
                        "Direct SNI 0ms (без DoH)"
                    } else if chosen_override.rewrite_ai_direct || chosen_override.rewrite_oauth_direct {
                        "HTTP/2 + SNI-защита AI/OAuth + SWR"
                    } else {
                        "HTTP/2 + pre-warm + SWR"
                    };
                    let oauth_tag = match (chosen_override.oauth_proxy_ip, chosen_override.proxy_ip) {
                        (Some(oip), Some(pip)) if oip != pip => format!(" + OAuth-SNI ({})", oip),
                        _ => String::new(),
                    };
                    push_log(
                        &mut g,
                        format!(
                            "Локальный DNS-релей запущен на {}:53 -> {} ({}{})",
                            bind, host, sni_tag, oauth_tag
                        ),
                    );
                    emit_state(app, &g.state);
                    (old, g.state.network_mode.clone())
                };
                if let Some(old) = old_relay {
                    old.stop().await;
                }
                (mode_out, false)
            }
            Err(e) => {
                stop_relay_async(shared).await;
                let mut g = shared.inner.lock().await;
                g.state.network_mode = format!("Ошибка релея: {}", e);
                g.state.last_dns_error = Some(e.clone());
                push_log(&mut g, format!("Ошибка запуска DoH-релея: {}", e));
                emit_state(app, &g.state);
                notify_win(shared, "Ошибка Smart DNS", &e, NotifyKind::Error);
                (g.state.network_mode.clone(), true)
            }
        }
    } else {
        stop_relay_async(shared).await;
        let (short_mode, detail) = if !geo_blocked.is_empty()
            && latest_results
                .iter()
                .any(|r| geo_blocked.contains(&r.host.to_lowercase()))
        {
            (
                "Smart DNS заблокированы (400)".into(),
                "Все доступные Smart DNS получили HTTP 400 (регион Google). Включите VPN (TUN) или нажмите «Починить DNS».".into(),
            )
        } else {
            summarize_dns_failures(&latest_results)
        };
        let mut g = shared.inner.lock().await;
        g.state.network_mode = short_mode.clone();
        g.state.last_dns_error = Some(detail.clone());
        g.last_dns_retry = Some(Instant::now());
        g.dns_retry_backoff_secs = (g.dns_retry_backoff_secs.max(30) * 2).min(300);
        push_log(&mut g, format!("Smart DNS недоступны — {}", detail));
        emit_state(app, &g.state);
        notify_win(shared, &short_mode, &detail, NotifyKind::Error);
        (short_mode, true)
    }
}

/// Suspends Antigravity processes (~5ms), displays frosted overlay, switches route WITHOUT cancelling mid-swap,
/// resets all stale external TCP sockets (preserving 127.0.0.1 IPC!) BEFORE resume, then unfreezes with 0ms lag!
async fn switch_network_with_freeze(
    app: &AppHandle,
    shared: &AppState,
    reason: SwitchReason,
    force_benchmark: bool,
) -> (String, bool) {
    let _freeze_guard_lock = shared.freeze_lock.lock().await;

    let (freeze_enabled, is_busy, last_vpn_key, active_dns_now, relay_now) = {
        let g = shared.inner.lock().await;
        (
            g.state.config.freeze_on_network_change,
            g.state.running_task,
            g.last_vpn_key.clone(),
            g.state.active_dns.clone(),
            g.relay.is_some(),
        )
    };
    if is_busy || shared.exiting.load(Ordering::SeqCst) {
        return ("Занят".into(), false);
    }
    if shared.route_switch_in_flight.swap(true, Ordering::SeqCst) {
        return ("Переключение уже выполняется".into(), false);
    }
    struct RouteFlightGuard(AppState);
    impl Drop for RouteFlightGuard {
        fn drop(&mut self) {
            self.0.route_switch_in_flight.store(false, Ordering::SeqCst);
        }
    }
    let flight_guard = RouteFlightGuard(shared.clone());

    // Re-validate inside freeze_lock so concurrent triggers (net_change + watchdog) NEVER double-freeze!
    match &reason {
        SwitchReason::VpnConnected(_) | SwitchReason::VpnDisconnected => {
            let live_vpn_key = tokio::task::spawn_blocking(detect_active_vpn)
                .await
                .ok()
                .flatten()
                .map(|v| v.key)
                .unwrap_or_default();
            if live_vpn_key == last_vpn_key {
                return ("Без изменений".into(), false);
            }
        }
        SwitchReason::DnsFailed(bad)
            if !relay_now
                || !last_vpn_key.is_empty()
                || !active_dns_now
                    .as_deref()
                    .map(|a| a.eq_ignore_ascii_case(bad))
                    .unwrap_or(false) =>
        {
            return ("Уже переключено".into(), false);
        }
        SwitchReason::GeoBlocked(Some(bad)) | SwitchReason::TlsTimeout(Some(bad))
            if !active_dns_now
                .as_deref()
                .map(|a| a.eq_ignore_ascii_case(bad))
                .unwrap_or(false) =>
        {
            return ("Уже переключено".into(), false);
        }
        _ => {}
    }

    let exclude_owned = reason.exclude_host().map(|s| s.to_string());
    let (title, subtitle, log_reason) = reason.copy();

    if !freeze_enabled {
        let (new_mode, is_warn) =
            setup_network_route(app, shared, force_benchmark, false, exclude_owned.as_deref(), false).await;
        let reset_n = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp)
            .await
            .unwrap_or(0);
        let retry_msg = if !is_warn { reason.retry_prompt() } else { None };
        if reset_n > 0 || retry_msg.is_some() {
            let mut g = shared.inner.lock().await;
            if let Some(msg) = retry_msg {
                g.state.retry_prompt = Some(msg.into());
                g.retry_prompt_set_at = Some(Instant::now());
                g.retry_prompt_log_total = cursor_total_bytes(&g.last_log_cursor);
            }
            if reset_n > 0 {
                push_log(&mut g, format!("[Net] Сброшено зависших TCP-сокетов: {}", reset_n));
            }
            emit_state(app, &g.state);
        }
        if !is_warn {
            notify_win(shared, &title, &format!("Активный маршрут: {}", new_mode), NotifyKind::Info);
        }
        return (new_mode, is_warn);
    }

    // Single-pass (~5ms): locate Antigravity 2.0/IDE window + suspend all processes at once.
    let overlay_hwnd = overlay_raw_hwnd(app).unwrap_or(0);
    let (target_win, guard) = tokio::task::spawn_blocking(move || find_window_and_suspend(overlay_hwnd))
        .await
        .unwrap_or_else(|_| (None, suspend_antigravity_processes()));
    let frozen_count = guard.count();

    if frozen_count == 0 {
        let (new_mode, is_warn) =
            setup_network_route(app, shared, force_benchmark, false, exclude_owned.as_deref(), false).await;
        if !is_warn {
            notify_win(shared, &title, &format!("Активный маршрут: {}", new_mode), NotifyKind::Info);
        }
        return (new_mode, is_warn);
    }

    // Show the frost overlay IMMEDIATELY before any logging/network work!
    if let Some(ref target) = target_win {
        show_frost_overlay(app, shared, target, title.clone(), subtitle.clone(), "freezing");
    }

    {
        let mut g = shared.inner.lock().await;
        push_log(
            &mut g,
            format!("[Freeze] {} — заморожено процессов: {}", log_reason, frozen_count),
        );
        emit_state(app, &g.state);
    }

    // Spawn route switch so a 12s UI thaw cap NEVER aborts relay/NRPT mid-swap!
    // Move `flight_guard` into the spawned route task so subsequent triggers wait until the real switch completes.
    let (tx, rx) = oneshot::channel::<(String, bool)>();
    let app_route = app.clone();
    let shared_route = shared.clone();
    let excl_route = exclude_owned.clone();
    tokio::spawn(async move {
        let _flight_guard = flight_guard;
        let res = setup_network_route(
            &app_route,
            &shared_route,
            force_benchmark,
            false,
            excl_route.as_deref(),
            false,
        )
        .await;
        let (final_mode, final_warn) = res.clone();
        // If the 12s thaw cap already fired, flush DNS and reset stale sockets NOW so Antigravity switches cleanly!
        if tx.send(res).is_err() {
            let reset_late = tokio::task::spawn_blocking(|| {
                flush_dns_cache();
                reset_all_antigravity_external_tcp()
            })
            .await
            .unwrap_or(0);
            let mut g = shared_route.inner.lock().await;
            push_log(
                &mut g,
                format!(
                    "[Net] Фоновое переключение завершено ({}) · сброшено сокетов: {}",
                    final_mode, reset_late
                ),
            );
            emit_state(&app_route, &g.state);
            notify_win(
                &shared_route,
                "Маршрут переключён",
                &format!("Активный маршрут: {}", final_mode),
                if final_warn { NotifyKind::Warn } else { NotifyKind::Info },
            );
        }
    });

    let (new_mode, is_warn, timed_out) = tokio::select! {
        res = rx => match res {
            Ok((m, w)) => (m, w, false),
            Err(_) => ("Ошибка переключения сети".into(), true, false),
        },
        _ = tokio::time::sleep(Duration::from_secs(12)) => {
            ("Переключение завершается в фоне...".into(), true, true)
        }
    };

    // CRITICAL POST-UNFREEZE FIX:
    // Only reset external TCP sockets when route switch actually completed (otherwise the background task resets them on completion).
    let target_hwnd = target_win.map(|t| t.hwnd).unwrap_or(0);
    let frozen_pids = guard.all_pids();
    let do_reset = !timed_out;
    let reset_count = tokio::task::spawn_blocking(move || {
        let n = if do_reset {
            flush_dns_cache();
            reset_external_tcp_connections(&frozen_pids)
        } else {
            0
        };
        guard.resume_now();
        nudge_window_awake(target_hwnd);
        n
    })
    .await
    .unwrap_or(0);

    if target_win.is_some() {
        fade_and_hide_overlay_async(app.clone(), shared.clone());
    }

    let retry_msg = if !is_warn && !timed_out {
        reason.retry_prompt()
    } else {
        None
    };

    {
        let mut g = shared.inner.lock().await;
        if let Some(msg) = retry_msg {
            g.state.retry_prompt = Some(msg.into());
            g.retry_prompt_set_at = Some(Instant::now());
            g.retry_prompt_log_total = cursor_total_bytes(&g.last_log_cursor);
        }
        if reset_count > 0 {
            push_log(
                &mut g,
                format!(
                    "[Freeze] Antigravity разморожен ({}) · сброшено старых сокетов: {}",
                    new_mode, reset_count
                ),
            );
        } else {
            push_log(&mut g, format!("[Freeze] Antigravity разморожен ({})", new_mode));
        }
        emit_state(app, &g.state);
    }

    if !timed_out && !is_warn {
        match reason {
            SwitchReason::VpnConnected(_) => {
                if !is_warn {
                    notify_win(shared, "VPN подключён", &format!("Маршрут переключён на {}", new_mode), NotifyKind::Info);
                }
            }
            SwitchReason::VpnDisconnected => {
                notify_win(
                    shared,
                    "VPN отключён",
                    &format!("Активный маршрут: {}", new_mode),
                    if is_warn { NotifyKind::Warn } else { NotifyKind::Info },
                );
            }
            SwitchReason::DnsFailed(bad) => {
                notify_win(
                    shared,
                    "Smart DNS переключён",
                    &format!("{} не отвечал → {}", bad, new_mode),
                    if is_warn { NotifyKind::Error } else { NotifyKind::Warn },
                );
            }
            SwitchReason::GeoBlocked(_) => {
                notify_win(
                    shared,
                    "Маршрут обновлён",
                    &format!("После ошибки региона выбран: {}", new_mode),
                    NotifyKind::Warn,
                );
            }
            SwitchReason::TlsTimeout(_) => {
                notify_win(
                    shared,
                    "Смена DNS после TLS timeout",
                    &format!("Активный маршрут: {}", new_mode),
                    if is_warn { NotifyKind::Error } else { NotifyKind::Warn },
                );
            }
        }
    }

    (new_mode, is_warn)
}

async fn refresh_detected_paths(app: &AppHandle, shared: &AppState) {
    let (ag2_cfg, ide_cfg, cli_cfg) = {
        let g = shared.inner.lock().await;
        (
            g.state.config.ag2_path.clone(),
            g.state.config.ide_path.clone(),
            g.state.config.cli_path.clone(),
        )
    };
    let files = tokio::task::spawn_blocking(move || {
        find_ag_files_with_paths(ag2_cfg.as_deref(), ide_cfg.as_deref(), cli_cfg.as_deref())
    })
    .await
    .unwrap_or_else(|_| find_ag_files_with_paths(None, None, None));

    let mut g = shared.inner.lock().await;
    g.state.detected_ag2_path = files.ag2_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_ide_path = files.ide_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_cli_path = files.cli_client.as_ref().map(|p| p.display().to_string());
    g.state.ag2_path_valid = files.ag2_client.is_some();
    g.state.ide_path_valid = files.ide_client.is_some();
    g.state.cli_path_valid = files.cli_client.is_some();
    g.state.health.ide_found =
        files.ag2_client.is_some() || files.ide_client.is_some() || files.cli_client.is_some();
    g.state.health.recompute_summary();
    emit_state(app, &g.state);
}

async fn run_ensure_patches_bg(shared: &AppState, force_scan: bool) -> patcher::PatchReport {
    let _patch_guard = shared.patch_lock.lock().await;

    let (mut cache, ag2_cfg, ide_cfg, cli_cfg) = {
        let g = shared.inner.lock().await;
        (
            g.meta_cache.clone(),
            g.state.config.ag2_path.clone(),
            g.state.config.ide_path.clone(),
            g.state.config.cli_path.clone(),
        )
    };
    let (rep, new_cache) = tokio::task::spawn_blocking(move || {
        let r = ensure_patches_with_paths(
            &mut cache,
            force_scan,
            ag2_cfg.as_deref(),
            ide_cfg.as_deref(),
            cli_cfg.as_deref(),
        );
        if r.cache_changed {
            save_meta_cache(&cache);
        }
        (r, cache)
    })
    .await
    .unwrap_or_else(|e| {
        (
            patcher::PatchReport {
                status: "Ошибка".into(),
                patched_now: false,
                cache_changed: false,
                details: vec![format!("Ошибка задачи патча: {}", e)],
            },
            HashMap::new(),
        )
    });
    shared.inner.lock().await.meta_cache = new_cache;
    rep
}

/// Fast parallel launch: local prep (kill + proxy + cached SIMD patch check) runs concurrently with network setup.
async fn run_full_launch(app: &AppHandle, shared: &AppState, already_claimed: bool) {
    let (launch_ag2, launch_ide, launch_cli, ag2_path, ide_path, cli_path) = {
        let mut g = shared.inner.lock().await;
        if !already_claimed && g.state.running_task {
            return;
        }
        if !g.state.config.has_launch_target() {
            if already_claimed {
                g.state.running_task = false;
                g.state.task_label = "Готово".into();
            }
            push_log(
                &mut g,
                "Запуск заблокирован: выберите Antigravity 2.0, IDE или CLI во вкладке «Antigravity»",
            );
            emit_state(app, &g.state);
            restore_main_window(app);
            return;
        }
        g.state.running_task = true;
        g.state.task_label = "Подготовка файлов и сети...".into();
        g.state.retry_prompt = None;
        g.retry_prompt_set_at = None;
        push_log(&mut g, "Начат ускоренный цикл запуска Antigravity");
        emit_state(app, &g.state);
        (
            g.state.config.launch_ag2,
            g.state.config.launch_ide,
            g.state.config.launch_cli,
            g.state.config.ag2_path.clone(),
            g.state.config.ide_path.clone(),
            g.state.config.cli_path.clone(),
        )
    };

    let shared_local = shared.clone();
    let local_fut = async move {
        let (killed, fixes) = tokio::task::spawn_blocking(|| {
            let k = kill_antigravity();
            let f = clean_stale_proxy();
            (k, f)
        })
        .await
        .unwrap_or((0, Vec::new()));

        let rep = run_ensure_patches_bg(&shared_local, false).await;
        (killed, fixes, rep)
    };

    let net_fut = async {
        // Avoid duplicate benchmark if boot auto-start already brought a healthy relay online <30s ago!
        let _peek = shared.net_lock.lock().await;
        let reuse_existing = {
            let g = shared.inner.lock().await;
            g.relay.is_some()
                && g.state.config.smart_dns_enabled
                && g.state.last_dns_error.is_none()
                && g.last_vpn_key.is_empty()
                && g.last_route_switch_at
                    .map(|t| t.elapsed() < Duration::from_secs(30))
                    .unwrap_or(false)
        };
        drop(_peek);
        if reuse_existing {
            ("already_ready".into(), false)
        } else {
            setup_network_route(app, shared, false, false, None, false).await
        }
    };

    let ((killed, fixes, rep), _) = tokio::join!(local_fut, net_fut);

    {
        let mut g = shared.inner.lock().await;
        if killed > 0 {
            push_log(&mut g, format!("Закрыто процессов Antigravity: {}", killed));
        }
        for f in &fixes {
            push_log(&mut g, f.clone());
        }
        g.state.patch_status = rep.status.clone();
        for d in rep.details {
            push_log(&mut g, d);
        }
        if rep.status == "Ошибка" || rep.status == "Не найден" {
            notify_win(shared, "Ошибка патча", &format!("Статус: {}", rep.status), NotifyKind::Error);
        }
        g.state.task_label = "Запуск Antigravity...".into();
        emit_state(app, &g.state);
    }

    let launch_res = tokio::task::spawn_blocking(move || {
        launch_antigravity_targets(
            launch_ag2,
            launch_ide,
            launch_cli,
            ag2_path.as_deref(),
            ide_path.as_deref(),
            cli_path.as_deref(),
        )
    })
    .await
    .unwrap_or_else(|e| patcher::LaunchResult {
        launched: Vec::new(),
        errors: vec![format!("Ошибка запуска: {}", e)],
    });

    let launched_ok = !launch_res.launched.is_empty();
    {
        let mut g = shared.inner.lock().await;
        for it in &launch_res.launched {
            push_log(&mut g, format!("Запущен {}", it));
        }
        if launched_ok {
            g.state.ag_running = true;
        }
        for err in &launch_res.errors {
            push_log(&mut g, err.clone());
        }
        if !launch_res.errors.is_empty() {
            notify_win(
                shared,
                "Ошибка запуска Antigravity",
                &launch_res.errors.join(" · "),
                NotifyKind::Error,
            );
        }
        g.state.running_task = false;
        g.state.task_label = "Готово".into();
        emit_state(app, &g.state);
    }

    if launched_ok {
        let app_bg = app.clone();
        let s_bg = shared.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(900)).await;
            let (gui_ok, cli_ok, ls_ok) = tokio::task::spawn_blocking(is_antigravity_running)
                .await
                .unwrap_or((true, false, false));
            let ping_ms = probe_antigravity_endpoint().await;
            let now_str = Local::now().format("%H:%M:%S").to_string();

            let mut g = s_bg.inner.lock().await;
            g.state.ag_running = gui_ok || cli_ok;
            g.state.ls_running = ls_ok;
            if let Some(ms) = ping_ms {
                g.state.last_response_at = Some(now_str);
                g.state.last_response_ms = Some(ms);
                g.consecutive_ping_fails = 0;
                if !g.state.health.network_ok {
                    g.state.health.network_ok = true;
                    g.state.health.recompute_summary();
                }
                push_log(&mut g, format!("Сервер Antigravity ответил за {} мс", ms));
            }
            emit_state(&app_bg, &g.state);
        });
    }
}

async fn run_startup_health_check(app: &AppHandle, shared: &AppState) {
    let (relay_active, ag2_cfg, ide_cfg, cli_cfg) = {
        let g = shared.inner.lock().await;
        (
            g.relay.is_some(),
            g.state.config.ag2_path.clone(),
            g.state.config.ide_path.clone(),
            g.state.config.cli_path.clone(),
        )
    };
    let files = tokio::task::spawn_blocking(move || {
        find_ag_files_with_paths(ag2_cfg.as_deref(), ide_cfg.as_deref(), cli_cfg.as_deref())
    })
    .await
    .unwrap_or_else(|_| find_ag_files_with_paths(None, None, None));

    let ide_found =
        files.ag2_client.is_some() || files.ide_client.is_some() || files.cli_client.is_some();
    let net_ok = probe_antigravity_endpoint().await.is_some()
        || tokio::task::spawn_blocking(|| detect_active_vpn().is_some())
            .await
            .unwrap_or(false);
    let gpo_warn = tokio::task::spawn_blocking(has_gpo_nrpt_override)
        .await
        .unwrap_or(false);
    let zapret_running = tokio::task::spawn_blocking(|| {
        let mut sys = sysinfo::System::new();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All);
        sys.processes().values().any(|p| {
            let n = p.name().to_string_lossy().to_lowercase();
            n == "winws.exe" || n == "winws2.exe" || n == "goodbyedpi.exe"
        })
    })
    .await
    .unwrap_or(false);

    let report =
        tokio::task::spawn_blocking(move || check_system_health(relay_active, ide_found, net_ok, gpo_warn))
            .await
            .unwrap_or_default();

    let mut g = shared.inner.lock().await;
    g.state.detected_ag2_path = files.ag2_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_ide_path = files.ide_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_cli_path = files.cli_client.as_ref().map(|p| p.display().to_string());
    g.state.ag2_path_valid = files.ag2_client.is_some();
    g.state.ide_path_valid = files.ide_client.is_some();
    g.state.cli_path_valid = files.cli_client.is_some();

    if !report.issues.is_empty() {
        for iss in &report.issues {
            push_log(&mut g, format!("[Health] {}", iss));
        }
        if !report.dnscache_ok || !report.port53_ok || report.gpo_nrpt_warning {
            notify_win(shared, "Проблема системы", &report.summary, NotifyKind::Error);
        }
    } else {
        push_log(&mut g, "[Health] Dnscache OK · Порт 53 OK · Antigravity найден");
    }
    if zapret_running {
        push_log(
            &mut g,
            "[Health] Обнаружен Zapret/GoodbyeDPI (winws) — при обрывах TLS к Smart DNS убедитесь, что он не мешает :443",
        );
    }
    g.state.health = report;
    emit_state(app, &g.state);
}

async fn handle_vpn_change_event(app: &AppHandle, shared: &AppState) -> bool {
    let (is_busy, last_vpn_key) = {
        let g = shared.inner.lock().await;
        (g.state.running_task, g.last_vpn_key.clone())
    };
    if is_busy || shared.exiting.load(Ordering::SeqCst) {
        return false;
    }

    let vpn_now = tokio::task::spawn_blocking(detect_active_vpn)
        .await
        .ok()
        .flatten();
    let new_vpn_key = vpn_now.as_ref().map(|v| v.key.clone()).unwrap_or_default();
    if new_vpn_key == last_vpn_key {
        return false;
    }

    let reason = match vpn_now {
        Some(v) => SwitchReason::VpnConnected(v.name),
        None => SwitchReason::VpnDisconnected,
    };
    let _ = switch_network_with_freeze(app, shared, reason, false).await;
    true
}

/// Real, verified TLS timeout healer:
/// - VPN active: steps MTU down (1420 -> 1380 -> 1280) + resets stale sockets + verifies BOTH AI API & OAuth TLS!
/// - Smart DNS active: fails over to another DNS (excluding current) + resets stale sockets + verifies BOTH endpoints!
/// - NEVER claims "Исправлен" unless real TLS verification succeeds!
async fn heal_tls_timeout(app: &AppHandle, shared: &AppState) -> Option<String> {
    let (can_heal, active_dns, smart_dns_enabled) = {
        let mut g = shared.inner.lock().await;
        let ok = g
            .last_tls_heal
            .map(|t| t.elapsed() >= Duration::from_secs(180))
            .unwrap_or(true);
        if ok {
            g.last_tls_heal = Some(Instant::now());
        }
        (ok, g.state.active_dns.clone(), g.state.config.smart_dns_enabled)
    };
    if !can_heal {
        return None;
    }

    // Live sanity check BEFORE freezing/switching: if both AI API & OAuth respond cleanly right now,
    // it was a transient ISP blip — do not interrupt active Antigravity sessions!
    let (live_api, live_oauth) = tokio::join!(probe_antigravity_endpoint(), probe_oauth_tls());
    if live_api.is_some() && live_oauth.is_some() {
        return None;
    }

    let vpn_opt = tokio::task::spawn_blocking(detect_active_vpn)
        .await
        .ok()
        .flatten();

    if let Some(vpn) = vpn_opt {
        let stepped = if vpn.is_tun {
            if let Some(lower) = next_lower_mtu(vpn.current_mtu) {
                let v_clone = vpn.clone();
                let ok = tokio::task::spawn_blocking(move || optimize_tun_mtu(&v_clone, lower))
                    .await
                    .unwrap_or(false);
                if ok {
                    let cfg_snap = {
                        let mut g = shared.inner.lock().await;
                        g.state.config.vpn_mtu = lower;
                        push_log(&mut g, format!("[Auto-Heal] TLS timeout на VPN — понижен MTU до {}", lower));
                        g.state.config.clone()
                    };
                    let _ = save_config_bg(cfg_snap).await;
                    Some(lower)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let reset_n = tokio::task::spawn_blocking(|| {
            flush_dns_cache();
            reset_all_antigravity_external_tcp()
        })
        .await
        .unwrap_or(0);

        // Verify real TLS handshake on BOTH daily-cloudcode-pa AND www.googleapis.com/oauth2/v2/userinfo!
        let (api_ok, oauth_ok) = tokio::join!(probe_antigravity_endpoint(), probe_oauth_tls());
        let mut g = shared.inner.lock().await;
        if api_ok.is_some() && oauth_ok.is_some() {
            let msg = match stepped {
                Some(m) => format!("TLS восстановлен (MTU {}, сброшено сокетов: {})", m, reset_n),
                None => format!("TLS восстановлен после сброса сокетов ({})", reset_n),
            };
            push_log(&mut g, format!("[Auto-Heal] {}", msg));
            return Some(msg);
        }
        let warn = format!(
            "TLS timeout на VPN ({}) сохраняется (MTU {}). Смените сервер VPN.",
            vpn.name,
            stepped.unwrap_or(vpn.current_mtu)
        );
        push_log(&mut g, format!("[Auto-Heal] {}", warn));
        return Some(warn);
    }

    // Smart DNS mode (no VPN): ban BOTH active DoH host AND its dedicated OAuth SNI IP so failover picks a fresh route.
    if smart_dns_enabled {
        {
            let mut g = shared.inner.lock().await;
            if let Some(ref bad_h) = active_dns {
                g.tls_failed_hosts.insert(bad_h.to_lowercase());
            }
            if let Some(bad_oip) = g.relay.as_ref().and_then(|r| r.oauth_proxy_ip) {
                g.tls_failed_ips.insert(bad_oip);
            }
        }
        let (new_mode, is_warn) = switch_network_with_freeze(
            app,
            shared,
            SwitchReason::TlsTimeout(active_dns),
            false,
        )
        .await;
        if is_warn {
            return Some(format!("TLS timeout: не удалось переключить DNS ({})", new_mode));
        }
        // Give Windows Dnscache 250ms to settle NRPT policy before probing TLS.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (api_ok, oauth_ok) = tokio::join!(probe_antigravity_endpoint(), probe_oauth_tls());
        let mut g = shared.inner.lock().await;
        if api_ok.is_some() && oauth_ok.is_some() {
            let msg = format!("TLS восстановлен через {}", new_mode);
            push_log(&mut g, format!("[Auto-Heal] {}", msg));
            return Some(msg);
        }
        let warn = match (api_ok.is_some(), oauth_ok.is_some()) {
            (true, false) => format!(
                "TLS к www.googleapis.com всё ещё режется после смены на {} (AI API работает) — включите VPN (TUN)",
                new_mode
            ),
            (false, true) => format!(
                "TLS к daily-cloudcode-pa.googleapis.com режется после смены на {} — нажмите «Починить DNS» или включите VPN",
                new_mode
            ),
            _ => format!(
                "TLS к Google API и www.googleapis.com режется после смены на {} — включите VPN (TUN)",
                new_mode
            ),
        };
        push_log(&mut g, format!("[Auto-Heal] {}", warn));
        return Some(warn);
    }

    Some("TLS handshake timeout — включите Smart DNS или VPN (TUN)".into())
}

async fn watchdog_loop(app: AppHandle, shared: AppState) {
    let mut first_tick = true;
    loop {
        if !first_tick {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        first_tick = false;

        if shared.exiting.load(Ordering::SeqCst) {
            break;
        }

        let (is_busy, auto_heal, smart_dns_enabled, relay_active, last_vpn_key, can_retry_dns) = {
            let g = shared.inner.lock().await;
            let backoff = Duration::from_secs(g.dns_retry_backoff_secs.max(30));
            let retry_ok = g
                .last_dns_retry
                .map(|t| t.elapsed() >= backoff)
                .unwrap_or(true);
            (
                g.state.running_task,
                g.state.config.auto_heal,
                g.state.config.smart_dns_enabled,
                g.relay.is_some(),
                g.last_vpn_key.clone(),
                retry_ok,
            )
        };
        if is_busy {
            continue;
        }

        let (gui_ok, cli_ok, ls_ok) = tokio::task::spawn_blocking(is_antigravity_running)
            .await
            .unwrap_or((false, false, false));
        let ag_any = gui_ok || cli_ok;

        let (ping_ms, oauth_ms) = if ag_any {
            tokio::join!(probe_antigravity_endpoint(), probe_oauth_tls())
        } else {
            (None, None)
        };

        // Offline / sleep-wake false-positive guard: if BOTH AI API & OAuth fail, confirm basic internet before counting strikes!
        let internet_ok = if ag_any && ping_ms.is_none() && oauth_ms.is_none() {
            has_basic_internet().await
        } else {
            true
        };

        let mut need_restart = false;
        let mut need_geo_reprobe = false;
        let mut need_tls_heal = false;
        let mut need_ping_failover = false;
        let mut heal_note: Option<String> = None;

        {
            let mut g = shared.inner.lock().await;
            g.state.ag_running = ag_any;
            g.state.ls_running = ls_ok;
            if let Some(ms) = ping_ms {
                g.state.last_response_at = Some(Local::now().format("%H:%M:%S").to_string());
                g.state.last_response_ms = Some(ms);
                g.consecutive_ping_fails = 0;
                if !g.state.health.network_ok {
                    g.state.health.network_ok = true;
                    g.state.health.recompute_summary();
                }
            } else if ag_any && internet_ok && relay_active && last_vpn_key.is_empty() && smart_dns_enabled {
                g.consecutive_ping_fails = g.consecutive_ping_fails.saturating_add(1);
                if g.consecutive_ping_fails >= 3 {
                    g.consecutive_ping_fails = 0;
                    need_ping_failover = true;
                }
            }

            // Track www.googleapis.com OAuth TLS conservatively:
            // NEVER freeze/switch Smart DNS when AI API (`ping_ms`) is healthy UNLESS OAuth failed 40s straight
            // AND we actually have a better `oauth_proxied` Smart DNS candidate to upgrade to!
            if ag_any {
                if oauth_ms.is_some() {
                    g.consecutive_oauth_fails = 0;
                } else if internet_ok {
                    g.consecutive_oauth_fails = g.consecutive_oauth_fails.saturating_add(1);
                    let threshold = if ping_ms.is_some() { 4 } else { 2 };
                    if g.consecutive_oauth_fails >= threshold {
                        let has_oauth_upgrade = !last_vpn_key.is_empty()
                            || ping_ms.is_none()
                            || g.state.dns_results.iter().any(|r| {
                                r.ok && r.oauth_proxied
                                    && g.state
                                        .active_dns
                                        .as_deref()
                                        .map(|a| !a.eq_ignore_ascii_case(&r.host))
                                        .unwrap_or(true)
                                    && !g.tls_failed_hosts.contains(&r.host.to_lowercase())
                            });
                        g.consecutive_oauth_fails = 0;
                        if has_oauth_upgrade {
                            need_tls_heal = true;
                        }
                    }
                }
            }
        }

        if auto_heal {
            let proxy_fixes = tokio::task::spawn_blocking(clean_stale_proxy)
                .await
                .unwrap_or_default();
            if !proxy_fixes.is_empty() {
                let mut g = shared.inner.lock().await;
                for f in &proxy_fixes {
                    push_log(&mut g, format!("[Auto-Heal] {}", f));
                }
                heal_note = Some("Очищен зависший прокси 127.0.0.1:53129".into());
                if ag_any {
                    need_restart = true;
                }
            }

            let rep = run_ensure_patches_bg(&shared, false).await;
            if rep.patched_now {
                let mut g = shared.inner.lock().await;
                g.state.patch_status = rep.status;
                for d in rep.details {
                    push_log(&mut g, format!("[Auto-Heal] {}", d));
                }
                push_log(&mut g, "[Auto-Heal] Обнаружено обновление Antigravity — патч переприменён");
                heal_note = Some("Обновление Antigravity: патч восстановлен".into());
                if ag_any {
                    need_restart = true;
                }
            }

            let (mut cursor_snap, mut seeded, started_at, log_route_gen) = {
                let g = shared.inner.lock().await;
                (
                    g.last_log_cursor.clone(),
                    g.log_cursor_seeded,
                    g.app_started_at,
                    g.route_gen,
                )
            };
            let scan_res = tokio::task::spawn_blocking(move || {
                let k = scan_ag_logs_for_errors(&mut cursor_snap, &mut seeded, started_at);
                (k, cursor_snap, seeded)
            })
            .await;
            let err_kind = if let Ok((k, next_cursor, next_seeded)) = scan_res {
                let mut g = shared.inner.lock().await;
                if g.route_gen == log_route_gen {
                    g.last_log_cursor = next_cursor;
                    g.log_cursor_seeded = next_seeded;
                    k
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(err_kind) = err_kind {
                match err_kind {
                    "proxy_53129" => {
                        let _ = tokio::task::spawn_blocking(clean_stale_proxy).await;
                        let mut g = shared.inner.lock().await;
                        push_log(&mut g, "[Auto-Heal] В логах ошибка 53129 — очищен прокси");
                        heal_note = Some("Очищена ошибка прокси 53129".into());
                        need_restart = true;
                    }
                    "ineligible" => {
                        let rep = run_ensure_patches_bg(&shared, true).await;
                        let mut g = shared.inner.lock().await;
                        g.state.patch_status = rep.status;
                        for d in rep.details {
                            push_log(&mut g, format!("[Auto-Heal] {}", d));
                        }
                        if rep.patched_now {
                            push_log(&mut g, "[Auto-Heal] В логах ineligible — патч переприменён");
                            heal_note = Some("Обнаружен ineligible — патч переприменён".into());
                            need_restart = true;
                        } else {
                            push_log(&mut g, "[Auto-Heal] В логах ineligible, но бинарники уже пропатчены");
                        }
                    }
                    "tls_timeout" => {
                        let in_grace = {
                            let g = shared.inner.lock().await;
                            g.last_route_switch_at
                                .map(|t| t.elapsed() < Duration::from_secs(15))
                                .unwrap_or(false)
                        };
                        if !in_grace && ping_ms.is_none() {
                            need_tls_heal = true;
                        }
                    }
                    "geo_400" => {
                        let mut g = shared.inner.lock().await;
                        let in_grace = g
                            .last_route_switch_at
                            .map(|t| t.elapsed() < Duration::from_secs(15))
                            .unwrap_or(false);
                        if in_grace {
                            // Ignore buffered pre-switch log lines written right before/during the DNS switch.
                        } else if !g.last_vpn_key.is_empty() {
                            // VPN is active -> DO NOT falsely freeze Antigravity or touch Smart DNS; tell user to switch VPN node!
                            push_log(&mut g, "[Auto-Heal] HTTP 400 (регион) через VPN — смените сервер/локацию VPN");
                            heal_note = Some("Сервер VPN заблокирован Google (HTTP 400) — смените локацию VPN".into());
                            g.state.retry_prompt = Some("HTTP 400 через VPN — смените сервер VPN и нажмите «Retry»".into());
                            g.retry_prompt_set_at = Some(Instant::now());
                            g.retry_prompt_log_total = cursor_total_bytes(&g.last_log_cursor);
                        } else if smart_dns_enabled && g.relay.is_some() {
                            let mut save_cfg: Option<AppConfig> = None;
                            if let Some(bad_host) = g.state.active_dns.clone() {
                                let bad_low = bad_host.to_lowercase();
                                g.geo_blocked_hosts.insert(bad_low);
                                if g.state
                                    .config
                                    .best_doh_url
                                    .as_deref()
                                    .map(|u| extract_host(u).eq_ignore_ascii_case(&bad_host))
                                    .unwrap_or(false)
                                {
                                    g.state.config.best_doh_url = None;
                                    g.state.config.best_doh_bootstrap_ip = None;
                                    save_cfg = Some(g.state.config.clone());
                                }
                                for r in &mut g.state.dns_results {
                                    if r.host.eq_ignore_ascii_case(&bad_host) {
                                        r.ok = false;
                                        r.reason = "HTTP 400 (регион Google)".into();
                                    }
                                }
                                push_log(
                                    &mut g,
                                    format!(
                                        "[Auto-Heal] {} получил HTTP 400 (регион) — добавлен в блок-лист сессии, меняю DNS",
                                        bad_host
                                    ),
                                );
                            } else {
                                push_log(&mut g, "[Auto-Heal] В логах HTTP 400 (регион) — переподбор маршрута");
                            }
                            heal_note = Some("Ошибка 400 (регион): переключаюсь на другой зарубежный DNS".into());
                            let can_reprobe = g
                                .last_geo_reprobe
                                .map(|t| t.elapsed() >= Duration::from_secs(12))
                                .unwrap_or(true);
                            if can_reprobe {
                                g.last_geo_reprobe = Some(Instant::now());
                                need_geo_reprobe = true;
                            }
                            drop(g);
                            if let Some(cfg_s) = save_cfg {
                                let _ = save_config_bg(cfg_s).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let vpn_changed = handle_vpn_change_event(&app, &shared).await;

        if !vpn_changed {
            // Re-read fresh network state after handle_vpn_change_event (never act on stale 10s snapshot!).
            let (fresh_relay, fresh_vpn_key, fresh_active_dns, web_ai_on) = {
                let g = shared.inner.lock().await;
                (
                    g.relay.is_some(),
                    g.last_vpn_key.clone(),
                    g.state.active_dns.clone(),
                    g.state.config.web_ai_enabled,
                )
            };

            if smart_dns_enabled
                && !fresh_relay
                && fresh_vpn_key.is_empty()
                && can_retry_dns
                && (ag_any || web_ai_on)
            {
                if has_basic_internet().await {
                    {
                        shared.inner.lock().await.last_dns_retry = Some(Instant::now());
                    }
                    let _ = setup_network_route(&app, &shared, false, false, None, true).await;
                    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
                }
            } else if need_ping_failover && fresh_relay && fresh_vpn_key.is_empty() {
                let bad = fresh_active_dns.unwrap_or_else(|| "Smart DNS".into());
                let _ = switch_network_with_freeze(&app, &shared, SwitchReason::DnsFailed(bad), false).await;
            } else if need_tls_heal {
                if let Some(msg) = heal_tls_timeout(&app, &shared).await {
                    heal_note = Some(msg);
                }
            } else if need_geo_reprobe && fresh_vpn_key.is_empty() {
                let _ = switch_network_with_freeze(&app, &shared, SwitchReason::GeoBlocked(fresh_active_dns), false).await;
            } else if web_ai_on && fresh_vpn_key.is_empty() {
                // Ensure WARP/PAC Web-AI proxy stays up and heal any missing route slots every 90s.
                let check_ctx = {
                    let mut g = shared.inner.lock().await;
                    let due = g
                        .last_web_ai_check
                        .map(|t| t.elapsed() >= Duration::from_secs(90))
                        .unwrap_or(true);
                    if due {
                        g.last_web_ai_check = Some(Instant::now());
                        match g.web_proxy.as_ref() {
                            None => Some(None),
                            Some(wp) if !wp.is_warp_alive() => Some(None),
                            Some(wp) => {
                                let r = wp.routes();
                                if r.web.is_none() || r.gemini.is_none() || r.notebook.is_none() {
                                    Some(Some((
                                        wp.proxy_port,
                                        wp.probe_secret().to_string(),
                                        wp.warp_port.is_some(),
                                        g.relay.as_ref().and_then(|x| x.primary_proxy_ip),
                                        r,
                                    )))
                                } else {
                                    None
                                }
                            }
                        }
                    } else {
                        None
                    }
                };
                if let Some(opt_info) = check_ctx {
                    if has_basic_internet().await {
                        match opt_info {
                            None => {
                                let warp_died = {
                                    let g = shared.inner.lock().await;
                                    g.web_proxy.as_ref().is_some_and(|w| !w.is_warp_alive())
                                };
                                if warp_died {
                                    {
                                        let mut g = shared.inner.lock().await;
                                        push_log(&mut g, "[Веб-ИИ] Процесс WARP завершился — перезапуск...");
                                        emit_state(&app, &g.state);
                                    }
                                    stop_web_proxy_async(Some(&app), &shared).await;
                                }
                                sync_web_proxy(&app, &shared).await;
                            }
                            Some((port, secret, has_warp, pref_ip, cur)) => {
                                let empty = HashSet::new();
                                let need = (cur.web.is_none(), cur.gemini.is_none(), cur.notebook.is_none());
                                let probed = probe_web_proxy_routes(port, &secret, has_warp, pref_ip, &empty, need).await;
                                let merged = WebProxyRoutes {
                                    web: cur.web.or(probed.web),
                                    gemini: cur.gemini.or(probed.gemini),
                                    notebook: cur.notebook.or(probed.notebook),
                                };
                                if merged != cur {
                                    let mut g = shared.inner.lock().await;
                                    if let Some(wp) = g.web_proxy.as_ref() {
                                        wp.set_routes(merged);
                                        g.state.web_proxy_mode = Some(wp.mode_label().into());
                                        push_log(&mut g, format!("[Веб-ИИ] Обновлены маршруты: {}", merged.summary()));
                                        emit_state(&app, &g.state);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if need_restart && ag_any && !shared.exiting.load(Ordering::SeqCst) {
            let (can_restart, l_ag2, l_ide, l_cli, ag2_p, ide_p, cli_p) = {
                let mut g = shared.inner.lock().await;
                let ok = !g.state.running_task
                    && !shared.exiting.load(Ordering::SeqCst)
                    && g.last_auto_restart
                        .map(|t| t.elapsed() >= Duration::from_secs(60))
                        .unwrap_or(true);
                if ok {
                    g.last_auto_restart = Some(Instant::now());
                }
                let use_ag2 = if g.state.config.has_launch_target() {
                    g.state.config.launch_ag2
                } else {
                    gui_ok
                };
                (
                    ok,
                    use_ag2,
                    g.state.config.launch_ide,
                    g.state.config.launch_cli,
                    g.state.config.ag2_path.clone(),
                    g.state.config.ide_path.clone(),
                    g.state.config.cli_path.clone(),
                )
            };
            if can_restart && (l_ag2 || l_ide || l_cli) {
                let _ = tokio::task::spawn_blocking(move || {
                    kill_antigravity();
                    let _ = launch_antigravity_targets(
                        l_ag2,
                        l_ide,
                        l_cli,
                        ag2_p.as_deref(),
                        ide_p.as_deref(),
                        cli_p.as_deref(),
                    );
                })
                .await;
                let mut g = shared.inner.lock().await;
                push_log(&mut g, "[Auto-Heal] Antigravity перезапущен для применения исправлений");
                if let Some(ref mut note) = heal_note {
                    note.push_str(" (перезапущен)");
                }
            }
        }

        let mut g = shared.inner.lock().await;
        if let Some(note) = heal_note {
            notify_win(&shared, "Auto-Heal", &note, NotifyKind::Warn);
            g.state.last_auto_heal = Some(format!("[{}] {}", Local::now().format("%H:%M:%S"), note));
        }
        // Auto-clear Retry prompt once Antigravity closes or recovers with clean healthy traffic (no new errors).
        if g.state.retry_prompt.is_some() {
            let clear_now = if !ag_any {
                true
            } else if !need_geo_reprobe && !need_tls_heal && !need_ping_failover && ping_ms.is_some() {
                let cur_bytes = cursor_total_bytes(&g.last_log_cursor);
                let elapsed_ok = g
                    .retry_prompt_set_at
                    .map(|t| t.elapsed() >= Duration::from_secs(45))
                    .unwrap_or(true);
                let min_display = g
                    .retry_prompt_set_at
                    .map(|t| t.elapsed() >= Duration::from_secs(6))
                    .unwrap_or(true);
                elapsed_ok || (min_display && cur_bytes > g.retry_prompt_log_total.saturating_add(120))
            } else {
                false
            };
            if clear_now {
                g.state.retry_prompt = None;
                g.retry_prompt_set_at = None;
            }
        }
        emit_state(&app, &g.state);
    }
}

#[tauri::command]
async fn get_state(shared: State<'_, AppState>) -> Result<UiState, String> {
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn get_freeze_overlay_state(shared: State<'_, AppState>) -> Result<FreezeOverlayPayload, String> {
    let payload = shared
        .overlay_payload
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| FreezeOverlayPayload {
            seq: 0,
            visible: false,
            phase: "freezing".into(),
            title: String::new(),
            subtitle: String::new(),
        });
    Ok(payload)
}

#[tauri::command]
async fn open_telegram() -> Result<(), String> {
    tokio::task::spawn_blocking(|| open_url_unelevated(TELEGRAM_URL))
        .await
        .map_err(|e| format!("Ошибка открытия ссылки: {}", e))?
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

static GITHUB_UPDATE_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn is_allowed_update_redirect_url(u: &reqwest::Url) -> bool {
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    match host.as_str() {
        "api.github.com" => u
            .path()
            .starts_with("/repos/lobzik645/antigravity-bypass-all-in-one/"),
        "github.com" => u
            .path()
            .starts_with("/lobzik645/antigravity-bypass-all-in-one/releases/download/"),
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => true,
        _ => false,
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero extra crate dependencies) for verifying GitHub asset digests.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (hv, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hv = hv.wrapping_add(add);
        }
    }
    let mut out = String::with_capacity(64);
    for v in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:08x}", v);
    }
    out
}

/// Creates/hardens an Administrator+SYSTEM-only staging dir in `%ProgramData%\LunaPatcher\updates` so
/// medium-integrity processes can NEVER swap or symlink-hijack downloaded update binaries before execution.
fn prepare_secure_update_dir() -> Result<PathBuf, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let root = PathBuf::from(base).join("LunaPatcher");
    let upd = root.join("updates");
    for p in [&root, &upd] {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                return Err("Папка обновлений является символической ссылкой".into());
            }
        }
    }
    fs::create_dir_all(&upd).map_err(|e| format!("Не удалось создать папку updates: {}", e))?;
    let icacls = system32_exe("icacls.exe");
    let status = std::process::Command::new(&icacls)
        .arg(&upd)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("icacls: {}", e))?;
    if !status.success() {
        return Err("Не удалось защитить права папки обновлений".into());
    }
    Ok(upd)
}

fn github_update_client() -> &'static reqwest::Client {
    GITHUB_UPDATE_CLIENT.get_or_init(|| {
        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("Слишком много редиректов обновления")
            } else if !is_allowed_update_redirect_url(attempt.url()) {
                attempt.error("Редирект обновления на недоверенный домен или HTTP")
            } else {
                attempt.follow()
            }
        });
        reqwest::Client::builder()
            .no_proxy()
            .redirect(redirect_policy)
            .local_address(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap_or_default()
    })
}

fn validate_github_release_url(raw: &str) -> Result<String, String> {
    let parsed = reqwest::Url::parse(raw.trim()).map_err(|_| "Некорректная ссылка обновления".to_string())?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Ссылка обновления должна использовать HTTPS".into());
    }
    let host = parsed.host_str().unwrap_or("").to_lowercase();
    let allowed = host == "github.com"
        && parsed
            .path()
            .starts_with("/lobzik645/antigravity-bypass-all-in-one/releases/download/");
    if !allowed {
        return Err(format!("Недоверенный источник обновления: {}", host));
    }
    Ok(parsed.to_string())
}

/// Checks GitHub Releases for a newer LunaPatcher build.
/// Requires at least one `.exe` release asset so legacy `.bat` releases (v4.0/v5.0) never falsely trigger!
async fn fetch_github_latest_update() -> Option<UpdateInfo> {
    let resp = github_update_client()
        .get(GITHUB_RELEASES_API)
        .timeout(Duration::from_secs(8))
        .header("User-Agent", format!("LunaPatcher/{}", APP_VERSION))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: serde_json::Value = resp.json().await.ok()?;
    if val.get("draft").and_then(|v| v.as_bool()).unwrap_or(false)
        || val.get("prerelease").and_then(|v| v.as_bool()).unwrap_or(false)
    {
        return None;
    }
    let tag = val.get("tag_name").and_then(|v| v.as_str())?.trim().to_string();
    let html_url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .filter(|u| u.starts_with("https://github.com/lobzik645/antigravity-bypass-all-in-one/"))
        .unwrap_or(GITHUB_RELEASES_WEB)
        .to_string();

    let latest_ver = parse_semver(&tag)?;
    let current_ver = parse_semver(APP_VERSION).unwrap_or((1, 0, 0));
    if latest_ver <= current_ver {
        return None;
    }

    // Require an `.exe` release asset (preferring NSIS `*setup*.exe`, then standalone `LunaPatcher*.exe`).
    let assets = val.get("assets").and_then(|v| v.as_array())?;
    let mut best_setup: Option<(String, String, Option<String>)> = None;
    let mut best_exe: Option<(String, String, Option<String>)> = None;
    for a in assets {
        let Some(name) = a.get("name").and_then(|v| v.as_str()) else { continue };
        let Some(dl) = a.get("browser_download_url").and_then(|v| v.as_str()) else { continue };
        let low = name.to_lowercase();
        if !low.ends_with(".exe") {
            continue;
        }
        let sha = a
            .get("digest")
            .and_then(|v| v.as_str())
            .and_then(|d| d.strip_prefix("sha256:"))
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
        if low.contains("setup") || low.contains("installer") {
            best_setup = Some((name.to_string(), dl.to_string(), sha));
            break;
        } else if best_exe.is_none() || low.contains("lunapatcher") {
            best_exe = Some((name.to_string(), dl.to_string(), sha));
        }
    }

    let (asset_name, download_url, is_installer, expected_sha256) = if let Some((n, u, sha)) = best_setup {
        (Some(n), Some(u), true, sha)
    } else if let Some((n, u, sha)) = best_exe {
        (Some(n), Some(u), false, sha)
    } else {
        // No `.exe` asset (e.g. legacy `.bat` release) -> ignore!
        return None;
    };

    let clean_ver = tag.trim_start_matches(['v', 'V']).to_string();
    Some(UpdateInfo {
        version: clean_ver,
        tag,
        html_url,
        download_url,
        asset_name,
        is_installer,
        expected_sha256,
    })
}

async fn check_and_store_update(app: &AppHandle, shared: &AppState, notify_if_found: bool) {
    let found = fetch_github_latest_update().await;
    let mut g = shared.inner.lock().await;
    let prev_tag = g.state.update_available.as_ref().map(|u| u.tag.clone());
    g.state.update_available = found.clone();
    if let Some(ref info) = found {
        if prev_tag.as_deref() != Some(info.tag.as_str()) {
            push_log(
                &mut g,
                format!("[Update] Доступна новая версия LunaPatcher {} на GitHub", info.tag),
            );
            if notify_if_found {
                notify_win(
                    shared,
                    "Доступно обновление LunaPatcher",
                    &format!("Вышла версия {} — нажмите «Обновить» рядом с кнопкой запуска", info.tag),
                    NotifyKind::Info,
                );
            }
        }
    }
    emit_state(app, &g.state);
}

#[tauri::command]
async fn check_app_update(app: AppHandle, shared: State<'_, AppState>) -> Result<UiState, String> {
    check_and_store_update(&app, shared.inner(), false).await;
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn install_app_update(app: AppHandle, shared: State<'_, AppState>) -> Result<(), String> {
    let info = {
        let mut g = shared.inner.lock().await;
        if g.state.updating_app {
            return Err("Обновление уже загружается".into());
        }
        let Some(u) = g.state.update_available.clone() else {
            return Err("Обновлений не найдено".into());
        };
        g.state.updating_app = true;
        push_log(&mut g, format!("[Update] Загрузка LunaPatcher {}...", u.tag));
        emit_state(&app, &g.state);
        u
    };

    let dl_result: Result<PathBuf, String> = async {
        const MAX_UPDATE_BYTES: usize = 100 * 1024 * 1024; // 100 MiB hard cap
        let Some(ref raw_dl_url) = info.download_url else {
            return Err("Нет прямой ссылки на файл".into());
        };
        let dl_url = validate_github_release_url(raw_dl_url)?;
        let mut resp = github_update_client()
            .get(&dl_url)
            .header("User-Agent", format!("LunaPatcher/{}", APP_VERSION))
            .send()
            .await
            .map_err(|e| format!("Ошибка загрузки: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!("GitHub вернул HTTP {}", resp.status().as_u16()));
        }
        if let Some(len) = resp.content_length() {
            if (len as usize) > MAX_UPDATE_BYTES {
                return Err("Файл обновления превышает допустимый размер (100 МБ)".into());
            }
        }
        let mut bytes = Vec::with_capacity(
            resp.content_length()
                .map(|l| (l as usize).min(MAX_UPDATE_BYTES))
                .unwrap_or(8 * 1024 * 1024),
        );
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("Ошибка чтения файла: {}", e))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_UPDATE_BYTES {
                return Err("Файл обновления превышает допустимый размер (100 МБ)".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() < 1024 || &bytes[..2] != b"MZ" {
            return Err("Скачанный файл не является корректным Windows .exe".into());
        }
        if let Some(ref expected) = info.expected_sha256 {
            let actual = sha256_hex(&bytes);
            if actual != *expected {
                return Err("Контрольная сумма SHA-256 обновления не совпала!".into());
            }
        }
        let safe_ver: String = info
            .version
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
            .collect();
        let pid = std::process::id();
        let nonce = random_hex(8);
        let file_name = if info.is_installer {
            format!("LunaPatcher_setup_{}_{}_{}.exe", safe_ver, pid, nonce)
        } else {
            format!("LunaPatcher_update_{}_{}_{}.exe", safe_ver, pid, nonce)
        };
        let dest = tokio::task::spawn_blocking(move || -> Result<PathBuf, String> {
            use std::io::Write;
            let upd_dir = prepare_secure_update_dir()?;
            let dest = upd_dir.join(file_name);
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
                .map_err(|e| format!("Не удалось создать файл обновления: {}", e))?;
            f.write_all(&bytes)
                .and_then(|_| f.sync_all())
                .map_err(|e| format!("Не удалось сохранить файл: {}", e))?;
            Ok(dest)
        })
        .await
        .map_err(|e| format!("Ошибка задачи сохранения: {}", e))??;
        Ok(dest)
    }
    .await;

    match dl_result {
        Ok(downloaded_path) => {
            let launch_res: Result<(), String> = if info.is_installer {
                let path_c = downloaded_path.clone();
                tokio::task::spawn_blocking(move || {
                    std::process::Command::new(&path_c)
                        .spawn()
                        .map(|_| ())
                        .map_err(|e| format!("Не удалось запустить установщик: {}", e))
                })
                .await
                .unwrap_or_else(|e| Err(format!("Ошибка задачи: {}", e)))
            } else {
                // Standalone .exe replacement via full-path PowerShell using env vars (zero PATH/CWD/shell injection).
                match std::env::current_exe() {
                    Ok(cur_exe) => {
                        use std::os::windows::process::CommandExt;
                        const CREATE_NO_WINDOW: u32 = 0x08000000;
                        let ps_exe = system32_exe(r"WindowsPowerShell\v1.0\powershell.exe");
                        std::process::Command::new(&ps_exe)
                            .args([
                                "-NoProfile",
                                "-NonInteractive",
                                "-Command",
                                "Wait-Process -Id $env:LP_PID -Timeout 10 -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 300; Copy-Item -LiteralPath $env:LP_SRC -Destination $env:LP_DST -Force -ErrorAction Stop; Remove-Item -LiteralPath $env:LP_SRC -Force -ErrorAction SilentlyContinue; Start-Process -FilePath $env:LP_DST",
                            ])
                            .env("LP_PID", std::process::id().to_string())
                            .env("LP_SRC", &downloaded_path)
                            .env("LP_DST", &cur_exe)
                            .creation_flags(CREATE_NO_WINDOW)
                            .spawn()
                            .map(|_| ())
                            .map_err(|e| format!("Не удалось запустить замену exe: {}", e))
                    }
                    Err(e) => Err(format!("Не удалось определить путь к exe: {}", e)),
                }
            };

            if let Err(e) = launch_res {
                let mut g = shared.inner.lock().await;
                g.state.updating_app = false;
                push_log(&mut g, format!("[Update] {}", e));
                emit_state(&app, &g.state);
                return Err(e);
            }

            {
                let mut g = shared.inner.lock().await;
                push_log(
                    &mut g,
                    format!("[Update] Установщик {} запущен — выхожу для обновления...", info.tag),
                );
                emit_state(&app, &g.state);
            }
            trigger_clean_exit(app, shared.inner().clone());
            Ok(())
        }
        Err(err) => {
            {
                let mut g = shared.inner.lock().await;
                g.state.updating_app = false;
                push_log(
                    &mut g,
                    format!("[Update] {} — открываю страницу релиза в браузере", err),
                );
                emit_state(&app, &g.state);
            }
            let url = info.html_url.clone();
            let _ = tokio::task::spawn_blocking(move || open_url_unelevated(&url)).await;
            Ok(())
        }
    }
}

#[tauri::command]
async fn launch_antigravity(app: AppHandle, shared: State<'_, AppState>) -> Result<(), String> {
    {
        let mut g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Запуск уже выполняется".into());
        }
        if !g.state.config.has_launch_target() {
            return Err("Сначала выберите Antigravity 2.0, IDE или CLI во вкладке «Antigravity»".into());
        }
        // Claim `running_task` atomically before returning so UI `launchPending` can never get stuck!
        g.state.running_task = true;
        g.state.task_label = "Подготовка файлов и сети...".into();
        emit_state(&app, &g.state);
    }
    let s = shared.inner().clone();
    tokio::spawn(async move {
        run_full_launch(&app, &s, true).await;
    });
    Ok(())
}

#[tauri::command]
async fn apply_patches_now(app: AppHandle, shared: State<'_, AppState>) -> Result<UiState, String> {
    {
        let g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        if !g.state.config.has_launch_target() {
            return Err("Сначала выберите Antigravity 2.0, IDE или CLI во вкладке «Antigravity»".into());
        }
    }

    let rep = run_ensure_patches_bg(shared.inner(), true).await;
    let proxy_fixes = tokio::task::spawn_blocking(clean_stale_proxy)
        .await
        .unwrap_or_default();

    let mut g = shared.inner.lock().await;
    g.state.patch_status = rep.status.clone();
    for d in rep.details {
        push_log(&mut g, d);
    }
    for f in proxy_fixes {
        push_log(&mut g, f);
    }
    if rep.status == "Ошибка" || rep.status == "Не найден" {
        notify_win(shared.inner(), "Ошибка патча", &format!("Статус: {}", rep.status), NotifyKind::Error);
    }
    emit_state(&app, &g.state);
    Ok(g.state.clone())
}

#[tauri::command]
async fn benchmark_dns_now(app: AppHandle, shared: State<'_, AppState>) -> Result<UiState, String> {
    {
        let mut g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        g.geo_blocked_hosts.clear();
        g.tls_failed_hosts.clear();
        g.tls_failed_ips.clear();
        g.dns_retry_backoff_secs = 30;
    }
    let _ = setup_network_route(&app, shared.inner(), true, false, None, true).await;
    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn repair_dns_now(app: AppHandle, shared: State<'_, AppState>) -> Result<UiState, String> {
    {
        let mut g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        g.geo_blocked_hosts.clear();
        g.tls_failed_hosts.clear();
        g.tls_failed_ips.clear();
        g.dns_retry_backoff_secs = 30;
        g.state.network_mode = "Починка DNS...".into();
        g.state.last_dns_error = None;
        g.state.config.best_doh_url = None;
        g.state.config.best_doh_bootstrap_ip = None;
        let cfg_snap = g.state.config.clone();
        push_log(&mut g, "[Починка DNS] Запуск комплексного восстановления DNS...");
        emit_state(&app, &g.state);
        drop(g);
        let _ = save_config_bg(cfg_snap).await;
    }

    let (dnscache_res, proxy_fixes, reset_n) = {
        let _net_guard = shared.net_lock.lock().await;
        stop_relay_async(shared.inner()).await;
        tokio::task::spawn_blocking(|| {
            let dns_svc = ensure_dnscache_running();
            remove_nrpt_rules();
            let fixes = clean_stale_proxy();
            flush_dns_cache();
            let n = reset_all_antigravity_external_tcp();
            (dns_svc, fixes, n)
        })
        .await
        .unwrap_or_else(|e| (Err(format!("Ошибка задачи: {}", e)), Vec::new(), 0))
    };

    {
        let mut g = shared.inner.lock().await;
        match dnscache_res {
            Ok(true) => push_log(&mut g, "[Починка DNS] Служба Dnscache была остановлена и запущена"),
            Ok(false) => push_log(&mut g, "[Починка DNS] Dnscache OK · NRPT и кэш DNS сброшены"),
            Err(e) => push_log(&mut g, format!("[Починка DNS] Предупреждение: {}", e)),
        }
        if reset_n > 0 {
            push_log(&mut g, format!("[Починка DNS] Сброшено старых TCP-сокетов: {}", reset_n));
        }
        for f in proxy_fixes {
            push_log(&mut g, format!("[Починка DNS] {}", f));
        }
        emit_state(&app, &g.state);
    }

    let _ = setup_network_route(&app, shared.inner(), true, true, None, true).await;
    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    run_startup_health_check(&app, shared.inner()).await;
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn pick_ag_path(shared: State<'_, AppState>, target: String) -> Result<Option<String>, String> {
    let hwnd = shared.main_hwnd.load(Ordering::Relaxed);
    let initial = {
        let g = shared.inner.lock().await;
        match target.as_str() {
            "ag2" => g
                .state
                .config
                .ag2_path
                .clone()
                .or_else(|| g.state.detected_ag2_path.clone()),
            "cli" => g
                .state
                .config
                .cli_path
                .clone()
                .or_else(|| g.state.detected_cli_path.clone())
                .or_else(|| g.state.detected_ag2_path.clone()),
            _ => g
                .state
                .config
                .ide_path
                .clone()
                .or_else(|| g.state.detected_ide_path.clone()),
        }
    };
    let title = match target.as_str() {
        "ag2" => "Выберите Antigravity 2.0 (Antigravity.exe)",
        "cli" => "Выберите Antigravity CLI (agy.exe)",
        _ => "Выберите Antigravity IDE (Antigravity IDE.exe)",
    };
    let picked = tokio::task::spawn_blocking(move || {
        pick_executable_dialog(hwnd, title, initial.as_deref())
    })
    .await
    .map_err(|e| format!("Ошибка диалога: {}", e))?;
    Ok(picked)
}

#[tauri::command]
async fn test_freeze_overlay(app: AppHandle, shared: State<'_, AppState>) -> Result<(), String> {
    let app_c = app.clone();
    let s = shared.inner().clone();
    tokio::spawn(async move {
        let _lock = s.freeze_lock.lock().await;
        let overlay_hwnd = overlay_raw_hwnd(&app_c).unwrap_or(0);
        let ag_target = tokio::task::spawn_blocking(move || find_antigravity_window(overlay_hwnd))
            .await
            .ok()
            .flatten();

        let (target, guard_opt) = if let Some(t) = ag_target {
            let g = tokio::task::spawn_blocking(suspend_antigravity_processes)
                .await
                .ok();
            (Some(t), g)
        } else {
            let demo_target = app_c.get_webview_window("main").and_then(|w| {
                if w.is_minimized().unwrap_or(false) {
                    return None;
                }
                let pos = w.outer_position().ok()?;
                let size = w.outer_size().ok()?;
                let hwnd = w.hwnd().ok()?.0 as isize;
                Some(TargetWindow {
                    hwnd,
                    rect: WinRect {
                        left: pos.x,
                        top: pos.y,
                        right: pos.x + size.width as i32,
                        bottom: pos.y + size.height as i32,
                    },
                    insert_after: 0,
                })
            });
            (demo_target, None)
        };

        let Some(target) = target else { return };

        show_frost_overlay(
            &app_c,
            &s,
            &target,
            "Обнаружен VPN".into(),
            "Перехожу в другой режим".into(),
            "freezing",
        );

        tokio::time::sleep(Duration::from_millis(1400)).await;

        let target_hwnd = target.hwnd;
        if let Some(g) = guard_opt {
            let _ = tokio::task::spawn_blocking(move || {
                g.resume_now();
                nudge_window_awake(target_hwnd);
            })
            .await;
        }
        fade_and_hide_overlay_async(app_c, s.clone());
        notify_win(&s, "LunaPatcher", "Тест заморозки и уведомлений выполнен", NotifyKind::Info);
    });
    Ok(())
}

fn validate_doh_url(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty() || clean.len() > 256 {
        return Err("Некорректная длина DoH URL (макс. 256 символов)".into());
    }
    if clean.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("URL не должен содержать пробелы или управляющие символы".into());
    }
    let parsed = reqwest::Url::parse(clean)
        .map_err(|_| "Укажите корректный DoH URL, например https://dns.dagami.ru/dns-query".to_string())?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Укажите DoH URL, начинающийся с https:// без учётных данных".into());
    }
    let Some(host) = parsed.host_str() else {
        return Err("Укажите DoH URL с корректным доменом".into());
    };
    let host_low = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host_low == "localhost" || host_low.ends_with(".localhost") || host_low.ends_with(".local") {
        return Err("Локальные адреса запрещены для DoH".into());
    }
    if let Ok(ip) = host_low.parse::<std::net::IpAddr>() {
        let forbidden = match ip {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
            }
            std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
        };
        if forbidden {
            return Err("Частные и локальные IP запрещены для DoH".into());
        }
    }
    Ok(parsed.to_string())
}

#[tauri::command]
async fn add_custom_dns(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    let clean = validate_doh_url(&url)?;
    let _cfg_guard = shared.config_lock.lock().await;
    let (cfg_to_save, state_out) = {
        let g = shared.inner.lock().await;
        if !g.state.config.custom_doh_urls.contains(&clean) {
            if g.state.config.custom_doh_urls.len() >= 32 {
                return Err("Максимум 32 пользовательских DNS-сервера".into());
            }
            let mut next_cfg = g.state.config.clone();
            next_cfg.custom_doh_urls.push(clean.clone());
            (Some(next_cfg), None)
        } else {
            emit_state(&app, &g.state);
            (None, Some(g.state.clone()))
        }
    };
    if let Some(st) = state_out {
        return Ok(st);
    }
    if let Some(next_cfg) = cfg_to_save {
        save_config_bg(next_cfg).await?;
        let mut g = shared.inner.lock().await;
        if !g.state.config.custom_doh_urls.contains(&clean) {
            g.state.config.custom_doh_urls.push(clean.clone());
        }
        push_log(&mut g, format!("Добавлен пользовательский DNS: {}", clean));
        emit_state(&app, &g.state);
        return Ok(g.state.clone());
    }
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn remove_custom_dns(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    let _cfg_guard = shared.config_lock.lock().await;
    let next_cfg = {
        let g = shared.inner.lock().await;
        let mut c = g.state.config.clone();
        c.custom_doh_urls.retain(|u| u != &url);
        if c.best_doh_url.as_deref() == Some(&url) {
            c.best_doh_url = None;
            c.best_doh_bootstrap_ip = None;
        }
        c
    };
    save_config_bg(next_cfg).await?;
    let mut g = shared.inner.lock().await;
    g.state.config.custom_doh_urls.retain(|u| u != &url);
    if g.state.config.best_doh_url.as_deref() == Some(&url) {
        g.state.config.best_doh_url = None;
        g.state.config.best_doh_bootstrap_ip = None;
    }
    push_log(&mut g, format!("Удалён пользовательский DNS: {}", url));
    emit_state(&app, &g.state);
    Ok(g.state.clone())
}

#[tauri::command]
async fn select_best_dns(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    let url = validate_doh_url(&url)?;
    let _cfg_guard = shared.config_lock.lock().await;
    let cfg_to_save = {
        let mut g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        if !g.state.config.all_doh_urls().iter().any(|u| u == &url) {
            return Err("Указанный DNS не найден в списке провайдеров".into());
        }
        let selected_host = extract_host(&url);
        g.geo_blocked_hosts.remove(&selected_host.to_lowercase());
        g.tls_failed_hosts.remove(&selected_host.to_lowercase());
        g.tls_failed_ips.clear();
        g.dns_retry_backoff_secs = 30;
        let bip = g
            .state
            .dns_results
            .iter()
            .find(|r| r.url == url)
            .and_then(|r| r.bootstrap_ip.clone());
        g.state.config.best_doh_url = Some(url.clone());
        g.state.config.best_doh_bootstrap_ip = bip;
        push_log(&mut g, format!("Вручную выбран приоритетный DNS: {}", selected_host));
        g.state.config.clone()
    };
    save_config_bg(cfg_to_save).await?;
    drop(_cfg_guard);
    let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn update_config(app: AppHandle, shared: State<'_, AppState>, mut new_cfg: AppConfig) -> Result<UiState, String> {
    if !matches!(new_cfg.vpn_mtu, 1280 | 1380 | 1420) {
        new_cfg.vpn_mtu = 1380;
    }
    let clean_path = |v: Option<String>, label: &str| -> Result<Option<String>, String> {
        let Some(raw) = v else { return Ok(None) };
        let trimmed = raw.trim().trim_matches('"').trim().to_string();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if !is_safe_local_user_path(&trimmed) {
            return Err(format!("Недопустимый путь для {} (разрешены только локальные пути)", label));
        }
        Ok(Some(trimmed))
    };
    new_cfg.ag2_path = clean_path(new_cfg.ag2_path, "Antigravity 2.0")?;
    new_cfg.ide_path = clean_path(new_cfg.ide_path, "Antigravity IDE")?;
    new_cfg.cli_path = clean_path(new_cfg.cli_path, "Antigravity CLI")?;

    let _cfg_guard = shared.config_lock.lock().await;

    let (
        prev_autostart,
        prev_smart_dns,
        prev_web_ai,
        prev_mtu,
        prev_ag2_path,
        prev_ide_path,
        prev_cli_path,
    ) = {
        let g = shared.inner.lock().await;
        (
            g.state.config.auto_start_windows,
            g.state.config.smart_dns_enabled,
            g.state.config.web_ai_enabled,
            g.state.config.vpn_mtu,
            g.state.config.ag2_path.clone(),
            g.state.config.ide_path.clone(),
            g.state.config.cli_path.clone(),
        )
    };

    let autostart_changed = new_cfg.auto_start_windows != prev_autostart;
    if autostart_changed {
        let enable = new_cfg.auto_start_windows;
        tokio::task::spawn_blocking(move || set_windows_autostart(enable))
            .await
            .map_err(|e| format!("Ошибка автозапуска: {}", e))??;
    }

    // Merge ONLY user-editable fields into current live config inside `inner` so concurrent DoH failovers are never clobbered.
    let cfg_to_save = {
        let g = shared.inner.lock().await;
        let mut merged = g.state.config.clone();
        merged.smart_dns_enabled = new_cfg.smart_dns_enabled;
        merged.web_ai_enabled = new_cfg.web_ai_enabled;
        merged.auto_start_windows = new_cfg.auto_start_windows;
        merged.auto_patch_and_launch = new_cfg.auto_patch_and_launch;
        merged.minimize_to_tray = new_cfg.minimize_to_tray;
        merged.auto_mtu = new_cfg.auto_mtu;
        merged.vpn_mtu = new_cfg.vpn_mtu;
        merged.auto_heal = new_cfg.auto_heal;
        merged.freeze_on_network_change = new_cfg.freeze_on_network_change;
        merged.notifications_enabled = new_cfg.notifications_enabled;
        merged.ag2_path = new_cfg.ag2_path.clone();
        merged.ide_path = new_cfg.ide_path.clone();
        merged.cli_path = new_cfg.cli_path.clone();
        merged.launch_ag2 = new_cfg.launch_ag2;
        merged.launch_ide = new_cfg.launch_ide;
        merged.launch_cli = new_cfg.launch_cli;
        merged
    };

    if let Err(e) = save_config_bg(cfg_to_save.clone()).await {
        if autostart_changed {
            let _ = tokio::task::spawn_blocking(move || set_windows_autostart(prev_autostart)).await;
        }
        return Err(e);
    }

    shared
        .minimize_to_tray
        .store(cfg_to_save.minimize_to_tray, Ordering::Relaxed);
    shared
        .notifications_enabled
        .store(cfg_to_save.notifications_enabled, Ordering::Relaxed);

    let smart_dns_changed = cfg_to_save.smart_dns_enabled != prev_smart_dns;
    let web_ai_changed = cfg_to_save.web_ai_enabled != prev_web_ai;
    let mtu_changed = cfg_to_save.vpn_mtu != prev_mtu && cfg_to_save.auto_mtu;
    let new_mtu = cfg_to_save.vpn_mtu;
    let paths_changed = cfg_to_save.ag2_path != prev_ag2_path
        || cfg_to_save.ide_path != prev_ide_path
        || cfg_to_save.cli_path != prev_cli_path;

    {
        let mut g = shared.inner.lock().await;
        // Re-preserve backend-managed DNS fields once more in case a failover committed during `save_config_bg`.
        let mut final_cfg = cfg_to_save;
        final_cfg.best_doh_url = g.state.config.best_doh_url.clone();
        final_cfg.best_doh_bootstrap_ip = g.state.config.best_doh_bootstrap_ip.clone();
        final_cfg.cached_sni_proxy_ips = g.state.config.cached_sni_proxy_ips.clone();
        final_cfg.custom_doh_urls = g.state.config.custom_doh_urls.clone();
        g.state.config = final_cfg;
        if paths_changed {
            g.state.patch_status = "Не проверено".into();
        }
        push_log(&mut g, "Настройки сохранены");
        emit_state(&app, &g.state);
    }
    drop(_cfg_guard);

    if paths_changed {
        refresh_detected_paths(&app, shared.inner()).await;
    }

    if mtu_changed {
        let applied = tokio::task::spawn_blocking(move || {
            detect_active_vpn().map(|v| optimize_tun_mtu(&v, new_mtu)).unwrap_or(false)
        })
        .await
        .unwrap_or(false);
        if applied {
            let mut g = shared.inner.lock().await;
            push_log(&mut g, format!("Применён новый MTU {} для активного VPN", new_mtu));
            emit_state(&app, &g.state);
        }
    }

    if smart_dns_changed {
        let smart_dns_live = shared.inner.lock().await.state.config.smart_dns_enabled;
        if !smart_dns_live {
            let _net_guard = shared.net_lock.lock().await;
            if !shared.inner.lock().await.state.config.smart_dns_enabled {
                stop_relay_async(shared.inner()).await;
                let mut g = shared.inner.lock().await;
                g.state.last_dns_error = None;
                if !g.state.network_mode.starts_with("VPN") {
                    g.state.network_mode = "Выключен (Smart DNS откл.)".into();
                }
                push_log(&mut g, "Smart DNS остановлен и NRPT-правила очищены");
                emit_state(&app, &g.state);
            }
        } else {
            let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
            let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
        }
    }

    if web_ai_changed {
        let app_bg = app.clone();
        let shared_bg = shared.inner().clone();
        tokio::spawn(async move {
            sync_web_proxy(&app_bg, &shared_bg).await;
        });
    }

    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn check_web_ai_now(app: AppHandle, shared: State<'_, AppState>) -> Result<Vec<WebAiProbeItem>, String> {
    let (need_start, warp_died) = {
        let g = shared.inner.lock().await;
        let dead = g.web_proxy.as_ref().is_some_and(|w| !w.is_warp_alive());
        (
            g.state.config.web_ai_enabled && g.last_vpn_key.is_empty() && (g.web_proxy.is_none() || dead),
            dead,
        )
    };
    if warp_died {
        stop_web_proxy_async(Some(&app), shared.inner()).await;
    }
    if need_start {
        sync_web_proxy(&app, shared.inner()).await;
    }

    let proxy_port = {
        let g = shared.inner.lock().await;
        if g.state.config.web_ai_enabled && g.last_vpn_key.is_empty() {
            g.web_proxy.as_ref().map(|w| w.proxy_port)
        } else {
            None
        }
    };

    let results = probe_web_ai_services(proxy_port).await;
    let gem_failed = results.iter().any(|r| r.id == "gemini" && !r.ok);
    let nb_failed = results.iter().any(|r| r.id == "notebooklm" && !r.ok);
    let web_failed = results.iter().any(|r| r.id != "gemini" && r.id != "notebooklm" && !r.ok);

    if !gem_failed && !nb_failed && !web_failed {
        return Ok(results);
    }

    // Auto-heal: re-probe failing slots behind WARP MASQUE / DPI-Split excluding the broken IP(s), then re-check once.
    let heal_ctx = {
        let g = shared.inner.lock().await;
        if g.state.config.web_ai_enabled && g.last_vpn_key.is_empty() {
            g.web_proxy.as_ref().map(|wp| {
                let cur = wp.routes();
                let mut banned = HashSet::new();
                if web_failed {
                    if let Some(t) = cur.web {
                        banned.insert(t.ip);
                    }
                }
                if gem_failed {
                    if let Some(t) = cur.gemini.or(cur.notebook).or(cur.web) {
                        banned.insert(t.ip);
                    }
                }
                if nb_failed {
                    if let Some(t) = cur.notebook.or(cur.web) {
                        banned.insert(t.ip);
                    }
                }
                (
                    wp.proxy_port,
                    wp.probe_secret().to_string(),
                    wp.warp_port.is_some(),
                    g.relay.as_ref().and_then(|r| r.primary_proxy_ip),
                    cur,
                    banned,
                )
            })
        } else {
            None
        }
    };

    if let Some((port, secret, has_warp, pref_ip, cur, banned)) = heal_ctx {
        let probed = probe_web_proxy_routes(
            port,
            &secret,
            has_warp,
            pref_ip,
            &banned,
            (web_failed, gem_failed, nb_failed),
        )
        .await;
        let next = WebProxyRoutes {
            web: if web_failed { probed.web.or(cur.web) } else { cur.web.or(probed.web) },
            gemini: if gem_failed { probed.gemini.or(cur.gemini) } else { cur.gemini.or(probed.gemini) },
            notebook: if nb_failed { probed.notebook.or(cur.notebook) } else { cur.notebook.or(probed.notebook) },
        };
        let changed = {
            let mut g = shared.inner.lock().await;
            if let Some(wp) = g.web_proxy.as_ref() {
                if wp.routes() != next {
                    wp.set_routes(next);
                    g.state.web_proxy_mode = Some(wp.mode_label().into());
                    push_log(&mut g, format!("[Веб-ИИ] Авто-лечение маршрутов: {}", next.summary()));
                    emit_state(&app, &g.state);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if changed {
            return Ok(probe_web_ai_services(Some(port)).await);
        }
    }

    Ok(results)
}

const ALLOWED_EXTERNAL_HOSTS: &[&str] = &[
    "chatgpt.com",
    "claude.ai",
    "gemini.google.com",
    "notebooklm.google.com",
    "grok.com",
    "copilot.microsoft.com",
    "github.com",
    "t.me",
];

#[tauri::command]
async fn open_external_url(url: String) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| "Некорректная ссылка".to_string())?;
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if parsed.scheme() != "https" || !ALLOWED_EXTERNAL_HOSTS.contains(&host.as_str()) {
        return Err("Переход по данной ссылке не разрешён".into());
    }
    let clean = parsed.to_string();
    tokio::task::spawn_blocking(move || open_url_unelevated(&clean))
        .await
        .map_err(|e| format!("Ошибка запуска браузера: {}", e))?
}

#[tauri::command]
async fn clear_logs(app: AppHandle, shared: State<'_, AppState>) -> Result<UiState, String> {
    let mut g = shared.inner.lock().await;
    g.state.logs.clear();
    emit_state(&app, &g.state);
    Ok(g.state.clone())
}

fn restore_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn shutdown_query_resume() {
    resume_all_antigravity_processes();
}

fn shutdown_emergency_cleanup() {
    resume_all_antigravity_processes();
    remove_nrpt_rules();
    remove_system_pac();
    kill_orphaned_usque();
}

fn trigger_clean_exit(app: AppHandle, shared: AppState) {
    if shared.exiting.swap(true, Ordering::SeqCst) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        let _ = tokio::task::spawn_blocking(resume_all_antigravity_processes).await;
        if let Some(hwnd) = overlay_raw_hwnd(&app) {
            hide_overlay_hwnd(hwnd);
        }
        let main_hwnd = shared.main_hwnd.load(Ordering::Relaxed);
        if main_hwnd != 0 {
            let _ = tokio::task::spawn_blocking(move || clear_windows_notification(main_hwnd)).await;
        }
        if let Ok(g) = shared.inner.try_lock() {
            if let Some(r) = g.relay.as_ref() {
                r.signal_stop();
            }
        }
        // Acquire net_lock & web_proxy_lock (capped at 1.5s each) so no in-flight startup recreates NRPT/PAC after exit!
        let _net_guard = tokio::time::timeout(Duration::from_millis(1500), shared.net_lock.lock()).await;
        let wp_guard = tokio::time::timeout(Duration::from_millis(1500), shared.web_proxy_lock.lock()).await;
        stop_relay_async(&shared).await;
        stop_web_proxy_locked(None, &shared).await;
        if wp_guard.is_err() {
            let _ = tokio::task::spawn_blocking(|| {
                remove_system_pac();
                kill_orphaned_usque();
            })
            .await;
        }
        app.exit(0);
    });
}

fn main() {
    let Some(_single_instance) = acquire_single_instance() else {
        return;
    };

    install_panic_resume_hook(shutdown_emergency_cleanup);
    resume_all_antigravity_processes();

    let cfg = AppConfig::load();
    let disk_meta_cache = load_meta_cache();
    let auto_on_boot = cfg.auto_patch_and_launch;
    let init_minimize = cfg.minimize_to_tray;
    let init_notify = cfg.notifications_enabled;
    let is_autostart_arg = std::env::args().any(|a| a == "--autostart");

    let (doh_fail_tx, mut doh_fail_rx) = mpsc::unbounded_channel::<String>();
    let (net_change_tx, mut net_change_rx) = mpsc::unbounded_channel::<()>();

    let init_state = UiState {
        app_version: APP_VERSION.to_string(),
        update_available: None,
        updating_app: false,
        running_task: false,
        task_label: "Ожидание".into(),
        ag_running: false,
        ls_running: false,
        last_response_at: None,
        last_response_ms: None,
        patch_status: "Не проверено".into(),
        network_mode: "Ожидание".into(),
        web_proxy_mode: None,
        active_dns: None,
        last_dns_error: None,
        last_auto_heal: None,
        retry_prompt: None,
        detected_ag2_path: None,
        detected_ide_path: None,
        detected_cli_path: None,
        ag2_path_valid: false,
        ide_path_valid: false,
        cli_path_valid: false,
        health: HealthReport::default(),
        dns_results: Vec::new(),
        logs: vec!["LunaPatcher готов к работе".into()],
        config: cfg,
    };

    let shared: AppState = Arc::new(AppContext {
        inner: Mutex::new(SharedInner {
            state: init_state,
            relay: None,
            web_proxy: None,
            meta_cache: disk_meta_cache,
            last_vpn_key: String::new(),
            last_log_cursor: HashMap::new(),
            log_cursor_seeded: false,
            app_started_at: SystemTime::now(),
            route_gen: 0,
            consecutive_ping_fails: 0,
            consecutive_oauth_fails: 0,
            last_auto_restart: None,
            last_geo_reprobe: None,
            last_doh_failover: None,
            last_tls_heal: None,
            last_dns_retry: None,
            dns_retry_backoff_secs: 30,
            last_web_ai_check: None,
            last_route_switch_at: None,
            retry_prompt_set_at: None,
            retry_prompt_log_total: 0,
            geo_blocked_hosts: HashSet::new(),
            tls_failed_hosts: HashSet::new(),
            tls_failed_ips: HashSet::new(),
        }),
        config_lock: Mutex::new(()),
        net_lock: Mutex::new(()),
        web_proxy_lock: Mutex::new(()),
        freeze_lock: Mutex::new(()),
        patch_lock: Mutex::new(()),
        doh_fail_tx,
        minimize_to_tray: AtomicBool::new(init_minimize),
        notifications_enabled: AtomicBool::new(init_notify),
        exiting: AtomicBool::new(false),
        route_switch_in_flight: AtomicBool::new(false),
        overlay_gen: AtomicU64::new(0),
        overlay_payload: StdMutex::new(FreezeOverlayPayload {
            seq: 0,
            visible: false,
            phase: "freezing".into(),
            title: String::new(),
            subtitle: String::new(),
        }),
        main_hwnd: AtomicIsize::new(0),
    });

    let shared_for_setup = shared.clone();
    let shared_for_close = shared.clone();

    tauri::Builder::default()
        .manage(shared)
        .setup(move |app| {
            let show_i = MenuItem::with_id(app, "show", "Открыть LunaPatcher", true, None::<&str>)?;
            let launch_i = MenuItem::with_id(app, "launch", "Запустить Antigravity", true, None::<&str>)?;
            let tg_i = MenuItem::with_id(app, "telegram", "Telegram (@LunaPatcherAG)", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Выход (очистить NRPT)", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &launch_i, &tg_i, &quit_i])?;

            let s_tray = shared_for_setup.clone();
            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("LunaPatcher")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => restore_main_window(app),
                    "launch" => {
                        let a = app.clone();
                        let s = s_tray.clone();
                        tauri::async_runtime::spawn(async move {
                            run_full_launch(&a, &s, false).await;
                        });
                    }
                    "telegram" => {
                        let _ = std::thread::spawn(|| {
                            let _ = open_url_unelevated(TELEGRAM_URL);
                        });
                    }
                    "quit" => trigger_clean_exit(app.clone(), s_tray.clone()),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, .. } = event {
                        restore_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _tray = tray_builder.build(app)?;

            if let Some(main_win) = app.get_webview_window("main") {
                if let Ok(hwnd) = main_win.hwnd() {
                    let raw = hwnd.0 as isize;
                    shared_for_setup.main_hwnd.store(raw, Ordering::SeqCst);
                    install_shutdown_hook(raw, shutdown_query_resume, shutdown_emergency_cleanup);
                }
                if is_autostart_arg && init_minimize {
                    let _ = main_win.hide();
                }
            }

            if let Some(hwnd) = overlay_raw_hwnd(app.handle()) {
                prepare_overlay_hwnd(hwnd);
            }

            let app_handle = app.handle().clone();
            let s_boot = shared_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                // Clean up stale NRPT/PAC/usque left over from an unexpected crash/reboot.
                {
                    let _net = s_boot.net_lock.lock().await;
                    let _wp = s_boot.web_proxy_lock.lock().await;
                    let _ = tokio::task::spawn_blocking(|| {
                        remove_nrpt_rules();
                        remove_system_pac();
                        kill_orphaned_usque();
                    })
                    .await;
                }

                // Startup Health Check (Dnscache, port 53, GPO NRPT, all 3 Antigravity editions, network).
                run_startup_health_check(&app_handle, &s_boot).await;

                // Initialize baseline VPN state BEFORE listening to interface/route changes.
                if let Some(v) = tokio::task::spawn_blocking(detect_active_vpn).await.ok().flatten() {
                    s_boot.inner.lock().await.last_vpn_key = v.key;
                }

                // Instant Windows IP interface + route change watcher with asymmetric debounce:
                // - Fast 45ms on VPN connect (prevents IP leaks before freeze).
                // - 350ms settle on VPN disconnect (prevents false double-freeze during VPN server-switch jitter!).
                start_network_interface_watcher(net_change_tx);
                let app_net = app_handle.clone();
                let s_net = s_boot.clone();
                tauri::async_runtime::spawn(async move {
                    while net_change_rx.recv().await.is_some() {
                        let was_vpn = !s_net.inner.lock().await.last_vpn_key.is_empty();
                        let first_wait_ms = if was_vpn { 350 } else { 45 };
                        tokio::time::sleep(Duration::from_millis(first_wait_ms)).await;
                        while net_change_rx.try_recv().is_ok() {}
                        if handle_vpn_change_event(&app_net, &s_net).await {
                            continue;
                        }
                        tokio::time::sleep(Duration::from_millis(140)).await;
                        while net_change_rx.try_recv().is_ok() {}
                        if handle_vpn_change_event(&app_net, &s_net).await {
                            continue;
                        }
                        tokio::time::sleep(Duration::from_millis(280)).await;
                        while net_change_rx.try_recv().is_ok() {}
                        let _ = handle_vpn_change_event(&app_net, &s_net).await;
                    }
                });

                // Instant DoH failover watcher: strictly verifies event belongs to CURRENT active relay AND internet is online!
                let app_doh = app_handle.clone();
                let s_doh = s_boot.clone();
                tauri::async_runtime::spawn(async move {
                    while let Some(failed_host) = doh_fail_rx.recv().await {
                        if !has_basic_internet().await {
                            continue;
                        }
                        let can_failover = {
                            let mut g = s_doh.inner.lock().await;
                            let is_current_relay = g.relay.is_some()
                                && g.last_vpn_key.is_empty()
                                && g.state
                                    .active_dns
                                    .as_deref()
                                    .map(|a| a.eq_ignore_ascii_case(&failed_host))
                                    .unwrap_or(false);
                            let ok = is_current_relay
                                && !g.state.running_task
                                && g.state.config.smart_dns_enabled
                                && g.last_doh_failover
                                    .map(|t| t.elapsed() >= Duration::from_secs(20))
                                    .unwrap_or(true);
                            if ok {
                                g.last_doh_failover = Some(Instant::now());
                            }
                            ok
                        };
                        if can_failover {
                            let _ = switch_network_with_freeze(
                                &app_doh,
                                &s_doh,
                                SwitchReason::DnsFailed(failed_host),
                                false,
                            )
                            .await;
                        }
                    }
                });

                // Background GitHub Release updater: checks 3s after boot and every 30 minutes (0ms startup overhead).
                let app_upd = app_handle.clone();
                let s_upd = s_boot.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    loop {
                        if s_upd.exiting.load(Ordering::SeqCst) {
                            break;
                        }
                        check_and_store_update(&app_upd, &s_upd, true).await;
                        tokio::time::sleep(Duration::from_secs(1800)).await;
                    }
                });

                let (has_target, web_ai_on) = {
                    let g = s_boot.inner.lock().await;
                    (g.state.config.has_launch_target(), g.state.config.web_ai_enabled)
                };
                if web_ai_on {
                    let app_w = app_handle.clone();
                    let s_w = s_boot.clone();
                    tokio::spawn(async move {
                        sync_web_proxy(&app_w, &s_w).await;
                    });
                }
                if auto_on_boot && has_target {
                    run_full_launch(&app_handle, &s_boot, false).await;
                }

                watchdog_loop(app_handle, s_boot).await;
            });

            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "overlay" {
                    // Never allow OS/Alt+F4 to permanently destroy the pre-warmed overlay window!
                    if !shared_for_close.exiting.load(Ordering::SeqCst) {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                    return;
                }
                if window.label() != "main" {
                    return;
                }
                let minimize = shared_for_close.minimize_to_tray.load(Ordering::Relaxed);
                api.prevent_close();
                if minimize {
                    let _ = window.hide();
                } else {
                    let _ = window.hide();
                    trigger_clean_exit(window.app_handle().clone(), shared_for_close.clone());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_freeze_overlay_state,
            open_telegram,
            check_app_update,
            install_app_update,
            launch_antigravity,
            apply_patches_now,
            benchmark_dns_now,
            repair_dns_now,
            pick_ag_path,
            test_freeze_overlay,
            add_custom_dns,
            remove_custom_dns,
            select_best_dns,
            update_config,
            check_web_ai_now,
            open_external_url,
            clear_logs
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_url_validator_and_sha256_work() {
        assert!(validate_doh_url("https://dns.dagami.ru/dns-query").is_ok());
        assert!(validate_doh_url("https://").is_err());
        assert!(validate_doh_url("http://dns.dagami.ru/dns-query").is_err());
        assert!(validate_doh_url("https://dns.dagami.ru/dns query").is_err());
        assert!(validate_doh_url("https://127.0.0.1/dns-query").is_err());
        assert!(validate_doh_url("https://user:pass@dns.dagami.ru/dns-query").is_err());
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
