#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod freeze;
mod network;
mod patcher;
mod syswin;
mod webproxy;

use chrono::Local;
use config::{
    configure_wsl_networking, load_meta_cache, save_meta_cache, set_windows_autostart, AppConfig,
};
use freeze::{
    apply_acrylic_blur, find_antigravity_window, find_window_and_suspend, hide_overlay_hwnd,
    install_panic_resume_hook, mark_freeze_shutdown, nudge_window_awake, prepare_overlay_hwnd,
    reset_all_antigravity_external_tcp, reset_external_tcp_connections,
    resume_all_antigravity_processes, set_overlay_clickthrough, show_overlay_over,
    show_overlay_over_clickthrough, start_network_interface_watcher,
    stop_network_interface_watcher, suspend_antigravity_processes, TargetWindow, WinRect,
};
use network::{
    benchmark_all_doh, build_doh_client, check_external_geo, clean_stale_proxy,
    detect_active_vpn, extract_host, flush_dns_cache, has_basic_internet, has_gpo_nrpt_override,
    next_lower_mtu, optimize_tun_mtu, probe_antigravity_endpoint, probe_codex_endpoint,
    probe_direct_sni_fallbacks, probe_oauth_sni_fallback, probe_oauth_tls, probe_single_doh,
    probe_web_ai_services,
    remove_nrpt_rules, start_doh_relay, summarize_dns_failures, DnsProbeItem, DohRelayHandle,
    RelayProxyOverride, WebAiProbeItem,
};
use webproxy::{
    apply_system_pac, kill_orphaned_usque, parse_custom_proxy, probe_antigravity_node_health,
    probe_antigravity_pool, probe_codex_node_health, probe_codex_pool, probe_custom_proxies,
    probe_gemini_route_health, probe_warp_port_alive, probe_web_proxy_routes, remove_system_pac,
    split_bulk_proxy_input, start_web_proxy, CustomProxy, CustomProxyProbeItem, WebProxyHandle,
    WebProxyRoutes,
};
use patcher::{
    any_binary_needs_repatch, detect_running_clients, ensure_patches_with_paths,
    find_ag_files_with_paths, find_codex_files_with_paths, is_antigravity_running,
    is_safe_local_user_path, kill_antigravity, launch_antigravity_targets, launch_codex_targets,
    open_url_unelevated,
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
    check_system_health, clear_stale_env_proxy, clear_windows_notification, detect_system_language,
    ensure_dnscache_running, install_shutdown_hook, pick_executable_dialog, random_hex,
    resolve_effective_language, send_windows_notification, system32_exe, HealthReport, NotifyKind,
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
pub struct LogDiagnostic {
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiState {
    pub app_version: String,
    pub detected_language: String,
    pub effective_language: String,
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
    pub ag_proxy_port: Option<u16>,
    pub active_dns: Option<String>,
    pub last_dns_error: Option<String>,
    pub last_auto_heal: Option<String>,
    pub retry_prompt: Option<String>,
    pub log_diagnostic: Option<LogDiagnostic>,
    pub detected_ag2_path: Option<String>,
    pub detected_ide_path: Option<String>,
    pub detected_cli_path: Option<String>,
    pub ag2_path_valid: bool,
    pub ide_path_valid: bool,
    pub cli_path_valid: bool,
    pub codex_running: bool,
    pub codex_last_response_at: Option<String>,
    pub codex_last_response_ms: Option<u64>,
    pub codex_proxy_port: Option<u16>,
    pub detected_codex_desktop_path: Option<String>,
    pub detected_codex_cli_path: Option<String>,
    pub detected_codex_ide_path: Option<String>,
    pub codex_desktop_path_valid: bool,
    pub codex_cli_path_valid: bool,
    pub codex_ide_path_valid: bool,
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
    last_gemini_heal_check: Option<Instant>,
    last_ag_warp_check: Option<Instant>,
    last_codex_warp_check: Option<Instant>,
    last_patch_watch_check: Option<Instant>,
    last_diag_kind: Option<String>,
    last_diag_overlay_at: Option<Instant>,
    log_diagnostic_set_at: Option<Instant>,
    last_route_switch_at: Option<Instant>,
    retry_prompt_set_at: Option<Instant>,
    retry_prompt_log_total: u64,
    geo_blocked_hosts: HashSet<String>,
    tls_failed_hosts: HashSet<String>,
    tls_failed_ips: HashSet<Ipv4Addr>,
}

struct TrayMenuItems {
    show: MenuItem<tauri::Wry>,
    launch: MenuItem<tauri::Wry>,
    launch_codex: MenuItem<tauri::Wry>,
    rotate_node: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

fn apply_tray_language(items: &TrayMenuItems, language: &str) {
    match language {
        "zh" => {
            let _ = items.show.set_text("打开 LunaPatcher");
            let _ = items.launch.set_text("启动 Antigravity");
            let _ = items.launch_codex.set_text("启动 Codex");
            let _ = items.rotate_node.set_text("切换节点");
            let _ = items.quit.set_text("退出（清理 NRPT/PAC）");
        }
        "ru" => {
            let _ = items.show.set_text("Открыть LunaPatcher");
            let _ = items.launch.set_text("Запустить Antigravity");
            let _ = items.launch_codex.set_text("Запустить Codex");
            let _ = items.rotate_node.set_text("Сменить узел");
            let _ = items.quit.set_text("Выход (очистить NRPT)");
        }
        _ => {
            let _ = items.show.set_text("Open LunaPatcher");
            let _ = items.launch.set_text("Launch Antigravity");
            let _ = items.launch_codex.set_text("Launch Codex");
            let _ = items.rotate_node.set_text("Switch node");
            let _ = items.quit.set_text("Exit (clean NRPT/PAC)");
        }
    }
}

struct AppContext {
    inner: Mutex<SharedInner>,
    config_lock: Mutex<()>,
    net_lock: Mutex<()>,
    web_proxy_lock: Mutex<()>,
    freeze_lock: Mutex<()>,
    patch_lock: Mutex<()>,
    doh_fail_tx: UnboundedSender<String>,
    detected_lang: &'static str,
    is_en: AtomicBool,
    tray_items: OnceLock<TrayMenuItems>,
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
    fn copy(&self, is_en: bool) -> (String, String, String) {
        if is_en {
            return match self {
                SwitchReason::VpnConnected(name) => (
                    "VPN detected".into(),
                    format!("{} · switching to VPN mode", name),
                    format!("VPN connected ({})", name),
                ),
                SwitchReason::VpnDisconnected => (
                    "VPN disconnected".into(),
                    "Switching to Smart DNS / WARP".into(),
                    "VPN disconnected".into(),
                ),
                SwitchReason::DnsFailed(host) => (
                    "DNS not responding".into(),
                    format!("{} failed · picking backup DoH", host),
                    format!("DNS failure ({})", host),
                ),
                SwitchReason::GeoBlocked(_) => (
                    "Switching route".into(),
                    "Region error · picking a working DNS".into(),
                    "Region error (HTTP 400)".into(),
                ),
                SwitchReason::TlsTimeout(_) => (
                    "TLS connection failed".into(),
                    "Switching route & resetting stale sockets".into(),
                    "TLS handshake timeout".into(),
                ),
            };
        }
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

    fn retry_prompt(&self, is_en: bool) -> Option<&'static str> {
        if is_en {
            return match self {
                SwitchReason::GeoBlocked(_) => Some("HTTP 400 fixed — click Retry in Antigravity"),
                SwitchReason::TlsTimeout(_) => Some("TLS issue fixed — click Retry in Antigravity"),
                SwitchReason::DnsFailed(_) => Some("DNS switched — click Retry in Antigravity"),
                _ => None,
            };
        }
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

fn describe_log_diagnostic(kind: &str, is_en: bool) -> Option<(String, String)> {
    match kind {
        "no_subscription" => Some(if is_en {
            (
                "Google AI plan / account restriction".into(),
                "This Google account lacks AI Plus/Pro/Ultra or was restricted by Google TOS (not LunaPatcher)".into(),
            )
        } else {
            (
                "Нет подписки AI или ограничение аккаунта".into(),
                "У аккаунта нет Google AI Plus/Pro/Ultra либо он ограничен Google (TOS) — не ошибка патчера".into(),
            )
        }),
        "oauth_expired" => Some(if is_en {
            (
                "Google session expired".into(),
                "OAuth token expired — sign out and sign in to your Google account again in Antigravity".into(),
            )
        } else {
            (
                "Сессия Google истекла".into(),
                "Токен авторизации сброшен — выйдите и заново войдите в Google-аккаунт в Antigravity".into(),
            )
        }),
        "model_unavailable" => Some(if is_en {
            (
                "Google model servers overloaded (503)".into(),
                "Temporary Google backend capacity issue (not LunaPatcher) — wait a moment or switch model".into(),
            )
        } else {
            (
                "Перегрузка серверов Google (503)".into(),
                "Временная нехватка мощностей на стороне Google (не патчер) — подождите или смените модель".into(),
            )
        }),
        "context_budget" => Some(if is_en {
            (
                "Chat context overflow in Antigravity".into(),
                "History exceeded summarizer budget — open a new chat (or use /compact earlier next time)".into(),
            )
        } else {
            (
                "Переполнение контекста чата".into(),
                "История не поместилась в суммаризатор Antigravity — начните новый чат (или делайте /compact раньше)".into(),
            )
        }),
        _ => None,
    }
}

/// Shows a non-blocking, click-through frosted diagnostic overlay directly over Antigravity
/// (matching the Freeze Overlay visual style) and auto-hides it after `duration_ms`.
fn show_diagnostic_overlay(
    app: &AppHandle,
    shared: &AppState,
    title: String,
    subtitle: String,
    duration_ms: u64,
) {
    // Never interrupt an active freeze/thaw cycle.
    let Ok(_freeze_peek) = shared.freeze_lock.try_lock() else {
        return;
    };
    drop(_freeze_peek);

    let app_c = app.clone();
    let shared_c = shared.clone();
    tauri::async_runtime::spawn(async move {
        let overlay_hwnd = app_c
            .get_webview_window("overlay")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize)
            .unwrap_or(0);
        let Some(target) = tokio::task::spawn_blocking(move || find_antigravity_window(overlay_hwnd))
            .await
            .ok()
            .flatten()
        else {
            return;
        };
        if shared_c.exiting.load(Ordering::SeqCst) {
            return;
        }
        // Re-check freeze_lock after blocking window scan so we never overwrite an active freeze overlay.
        let Ok(_freeze_now) = shared_c.freeze_lock.try_lock() else {
            return;
        };
        drop(_freeze_now);
        let gen = shared_c.overlay_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let payload = FreezeOverlayPayload {
            seq: gen,
            visible: true,
            phase: "diag".into(),
            title,
            subtitle,
        };
        push_overlay_payload(&app_c, &shared_c, &payload);
        if let Some(w) = app_c.get_webview_window("overlay") {
            let _ = w.set_ignore_cursor_events(true);
            if let Ok(h) = w.hwnd() {
                let hwnd = h.0 as isize;
                prepare_overlay_hwnd(hwnd);
                show_overlay_over_clickthrough(hwnd, &target);
                let _ = w.show();
                apply_acrylic_blur(hwnd);
                show_overlay_over_clickthrough(hwnd, &target);
            }
        }
        tokio::time::sleep(Duration::from_millis(duration_ms)).await;
        if shared_c.overlay_gen.load(Ordering::SeqCst) == gen {
            fade_and_hide_overlay_async(app_c, shared_c);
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
        rewrite_ai_direct: proxy_ip.is_some() && (direct_sni_only || probe.sni_ai_rewrite),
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
        let port_was = g.state.codex_proxy_port.take();
        let ag_port_was = g.state.ag_proxy_port.take();
        if g.state.web_proxy_mode.take().is_some() || port_was.is_some() || ag_port_was.is_some() {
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

/// Ensures the WARP MASQUE + local selective proxy matches current config (Web-AI / Antigravity WARP / Codex) & VPN state.
fn parse_custom_proxy_fleet(cfg: &AppConfig) -> Vec<CustomProxy> {
    cfg.effective_custom_proxies()
        .iter()
        .filter_map(|s| parse_custom_proxy(s).ok())
        .collect()
}

fn format_custom_proxy_mode(fleet: &[CustomProxy]) -> String {
    match fleet.first() {
        Some(first) if fleet.len() > 1 => {
            format!("Свой прокси ({} · +{})", first.display_label(), fleet.len() - 1)
        }
        Some(first) => format!("Свой прокси ({})", first.display_label()),
        None => "WARP MASQUE".into(),
    }
}

#[derive(Debug, Clone, Serialize)]
struct RegionCheckReport {
    antigravity_ok: bool,
    antigravity_detail: String,
    gemini_ok: bool,
    gemini_detail: String,
    codex_ok: bool,
    codex_detail: String,
    country: Option<String>,
    ip: Option<String>,
}

fn format_warp_mode_label(ip: Ipv4Addr, via_warp: bool, pool_len: usize) -> String {
    let extras = pool_len.saturating_sub(1);
    if via_warp {
        if extras > 0 {
            format!("WARP MASQUE ({} · +{})", ip, extras)
        } else {
            format!("WARP MASQUE ({})", ip)
        }
    } else {
        format!("WARP Split ({})", ip)
    }
}

async fn sync_web_proxy(app: &AppHandle, shared: &AppState) {
    sync_web_proxy_ex(app, shared, false).await;
}

async fn sync_web_proxy_ex(app: &AppHandle, shared: &AppState, force_for_codex: bool) {
    let _guard = shared.web_proxy_lock.lock().await;

    let (
        web_ai_enabled,
        ag_wants_warp,
        custom_fleet,
        vpn_known,
        already_running,
        was_vpn_pass,
        warp_alive,
        preferred_ip,
    ) = {
        let g = shared.inner.lock().await;
        let fleet = parse_custom_proxy_fleet(&g.state.config);
        (
            g.state.config.web_ai_enabled,
            g.state.config.ag_transport == "warp",
            fleet,
            !g.last_vpn_key.is_empty(),
            g.web_proxy.is_some(),
            g.web_proxy.as_ref().is_some_and(|w| w.is_vpn_passthrough()),
            g.web_proxy.as_ref().is_some_and(|w| w.is_warp_alive()),
            g.relay.as_ref().and_then(|r| r.primary_proxy_ip),
        )
    };
    let proxy_needed = force_for_codex || web_ai_enabled || ag_wants_warp || !custom_fleet.is_empty();

    let vpn_active = vpn_known
        || tokio::task::spawn_blocking(|| detect_active_vpn().is_some())
            .await
            .unwrap_or(false);

    if shared.exiting.load(Ordering::SeqCst) || !proxy_needed {
        if already_running {
            stop_web_proxy_locked(Some(app), shared).await;
            let mut g = shared.inner.lock().await;
            push_log(&mut g, "[Веб-ИИ] Прокси остановлен, системный PAC очищен");
            emit_state(app, &g.state);
        }
        return;
    }

    if vpn_active {
        if already_running && !was_vpn_pass {
            // Keep the local loopback listener alive in direct-passthrough mode so already-running
            // Antigravity/Codex processes using HTTPS_PROXY=127.0.0.1:<port> keep working seamlessly via VPN!
            let wp_taken = {
                let mut g = shared.inner.lock().await;
                g.state.web_proxy_mode = None;
                g.state.ag_proxy_port = None;
                g.state.codex_proxy_port = None;
                push_log(&mut g, "[Сеть] WARP/PAC остановлен — прокси переведён в прямой проброс через VPN");
                emit_state(app, &g.state);
                g.web_proxy.take()
            };
            if let Some(wp) = wp_taken {
                wp.enter_vpn_passthrough().await;
                let mut g2 = shared.inner.lock().await;
                if !shared.exiting.load(Ordering::SeqCst) {
                    g2.web_proxy = Some(wp);
                } else {
                    drop(g2);
                    wp.stop().await;
                }
            }
        }
        return;
    }

    // Leaving VPN passthrough OR recovering from a dead `usque.exe` child: restart cleanly.
    if already_running && (was_vpn_pass || !warp_alive) {
        stop_web_proxy_locked(Some(app), shared).await;
    } else if already_running {
        // Already running cleanly: sync custom proxy, UI web_proxy_mode & Windows PAC (never block under mutex!).
        let (port_opt, clear_pac) = {
            let mut g = shared.inner.lock().await;
            let p = g.web_proxy.as_ref().map(|w| {
                w.set_custom_proxies(custom_fleet.clone());
                w.proxy_port
            });
            let need_clear = if g.state.config.web_ai_enabled {
                if let Some(wp) = g.web_proxy.as_ref() {
                    g.state.web_proxy_mode = Some(wp.mode_label().into());
                }
                false
            } else {
                g.state.web_proxy_mode = None;
                g.web_proxy.as_ref().is_some_and(|w| w.take_pac_active())
            };
            emit_state(app, &g.state);
            (p, need_clear)
        };
        if let Some(port) = port_opt {
            if web_ai_enabled {
                if tokio::task::spawn_blocking(move || apply_system_pac(port))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some()
                {
                    if let Some(wp) = shared.inner.lock().await.web_proxy.as_ref() {
                        wp.mark_pac_active();
                    }
                }
            } else if clear_pac {
                let _ = tokio::task::spawn_blocking(remove_system_pac).await;
            }
        }
        return;
    }

    {
        let mut g = shared.inner.lock().await;
        if web_ai_enabled {
            g.state.web_proxy_mode = Some("Запуск WARP MASQUE...".into());
            emit_state(app, &g.state);
        }
    }

    let res_dir = app.path().resource_dir().ok();
    match start_web_proxy(res_dir, preferred_ip).await {
        Ok((handle, detail)) => {
            let (still_wanted, apply_pac_now, live_fleet) = if shared.exiting.load(Ordering::SeqCst) {
                (false, false, Vec::new())
            } else {
                let g = shared.inner.lock().await;
                let fleet = parse_custom_proxy_fleet(&g.state.config);
                let wanted = (force_for_codex
                    || g.state.config.web_ai_enabled
                    || g.state.config.ag_transport == "warp"
                    || !fleet.is_empty())
                    && g.last_vpn_key.is_empty();
                (wanted, g.state.config.web_ai_enabled, fleet)
            };
            if !still_wanted {
                handle.stop().await;
                let mut g = shared.inner.lock().await;
                if g.web_proxy.is_none() && g.state.web_proxy_mode.take().is_some() {
                    emit_state(app, &g.state);
                }
                return;
            }
            handle.set_custom_proxies(live_fleet);
            let port = handle.proxy_port;
            if apply_pac_now {
                if let Err(e) = tokio::task::spawn_blocking(move || apply_system_pac(port))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
                {
                    let mut g = shared.inner.lock().await;
                    push_log(&mut g, format!("[Веб-ИИ] Предупреждение PAC: {}", e));
                } else {
                    handle.mark_pac_active();
                }
            }
            let mode = handle.mode_label().to_string();
            let (aborted_handle, old) = {
                let mut g = shared.inner.lock().await;
                let wanted_now = !shared.exiting.load(Ordering::SeqCst)
                    && (force_for_codex
                        || g.state.config.web_ai_enabled
                        || g.state.config.ag_transport == "warp"
                        || g.state.config.custom_proxy_url.is_some())
                    && g.last_vpn_key.is_empty();
                if !wanted_now {
                    if g.web_proxy.is_none() && g.state.web_proxy_mode.take().is_some() {
                        emit_state(app, &g.state);
                    }
                    (Some(handle), None)
                } else {
                    let old = g.web_proxy.replace(handle);
                    if g.state.config.web_ai_enabled {
                        g.state.web_proxy_mode = Some(mode);
                    }
                    g.state.codex_proxy_port = Some(port);
                    g.last_web_ai_check = Some(Instant::now());
                    push_log(&mut g, format!("[WARP] Локальный прокси 127.0.0.1:{} активен ({})", port, detail));
                    emit_state(app, &g.state);
                    (None, old)
                }
            };
            if let Some(h) = aborted_handle {
                // Async stop avoids blocking Tokio worker in Drop and avoids double remove_system_pac.
                h.stop().await;
                return;
            }
            if let Some(o) = old {
                o.stop().await;
            }
        }
        Err(e) => {
            let mut g = shared.inner.lock().await;
            g.state.web_proxy_mode = None;
            push_log(&mut g, format!("[WARP] Ошибка запуска прокси: {}", e));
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
) -> (Option<&'static str>, Option<&'static str>) {
    if !*seeded {
        seed_existing_log_cursors(cursor);
        *seeded = true;
        return (None, None);
    }

    let mut detected: Option<&'static str> = None;
    let mut user_diag: Option<&'static str> = None;
    let rank = |k: &str| -> u8 {
        match k {
            "proxy_53129" => 4,
            "geo_400" => 3,
            "tls_timeout" => 2,
            "ineligible" => 1,
            _ => 0,
        }
    };
    let diag_rank = |k: &str| -> u8 {
        match k {
            "no_subscription" => 4,
            "oauth_expired" => 3,
            "context_budget" => 2,
            "model_unavailable" => 1,
            _ => 0,
        }
    };
    let mut record = |kind: &'static str| {
        if detected.map(|d| rank(kind) > rank(d)).unwrap_or(true) {
            detected = Some(kind);
        }
    };
    let mut record_diag = |kind: &'static str| {
        if user_diag.map(|d| diag_rank(kind) > diag_rank(d)).unwrap_or(true) {
            user_diag = Some(kind);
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
                    let mut stream_drop_hits: u32 = 0;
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
                        // Catch SNI nodes that silently kill long SSE streams every ~30s ("Model unavailable, retrying...")
                        if line.contains("stream reading error: unexpected EOF")
                            || (!is_noise_tls
                                && is_critical_ai_host
                                && (line.contains("forcibly closed by the remote host")
                                    || line.contains("aborted by the software in your host machine")))
                        {
                            stream_drop_hits = stream_drop_hits.saturating_add(1);
                            if stream_drop_hits >= 2 {
                                record("tls_timeout");
                            }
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
                        // User-facing diagnostic decoding (shown in Overview + non-blocking frosted overlay over Antigravity):
                        if line.contains("no messages fit within the context token budget") {
                            record_diag("context_budget");
                        }
                        if line.contains("No capacity available")
                            || line.contains("Model unavailable")
                            || (line.contains("UNAVAILABLE")
                                && (line.contains("503") || line.contains("capacity")))
                        {
                            record_diag("model_unavailable");
                        }
                        if (line.contains("invalid_grant")
                            || line.contains("Token has been expired or revoked")
                            || line.contains("token has been expired or revoked")
                            || (line.contains("UNAUTHENTICATED") && is_critical_ai_host))
                            && !is_noise_tls
                        {
                            record_diag("oauth_expired");
                        }
                        let low_line = line.to_ascii_lowercase();
                        if !low_line.contains("aicode")
                            && !low_line.contains("falling back to ccpa")
                            && !low_line.contains("user location is not supported")
                            && (low_line.contains("no active subscription")
                                || low_line.contains("subscription required")
                                || low_line.contains("account has been suspended")
                                || low_line.contains("violated our terms")
                                || (line.contains("PERMISSION_DENIED")
                                    && (low_line.contains("terms")
                                        || low_line.contains("subscription")
                                        || low_line.contains("plan")
                                        || low_line.contains("suspended")
                                        || low_line.contains("disabled"))))
                        {
                            record_diag("no_subscription");
                        }
                    }
                }
            }
        }
    }
    (detected, user_diag)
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
        ag_transport,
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
            g.state.config.ag_transport.clone(),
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
        sync_web_proxy(app, shared).await;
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

    let custom_fleet = {
        let g = shared.inner.lock().await;
        parse_custom_proxy_fleet(&g.state.config)
    };

    // Primary Antigravity transport: personal custom proxy fleet (if set) OR WARP MASQUE (`usque.exe` + 3-node hot pool
    // behind transparent 127.0.0.56:443), with automatic fallback to Smart DNS if WARP fails.
    // Note: `force_benchmark` triggers a fresh WARP pool reprobe instead of kicking the user off WARP!
    if !custom_fleet.is_empty() || ag_transport == "warp" {
        {
            let mut g = shared.inner.lock().await;
            g.state.network_mode = if !custom_fleet.is_empty() {
                "Подключение своего прокси...".into()
            } else {
                "Запуск WARP MASQUE...".into()
            };
            g.state.last_dns_error = None;
            emit_state(app, &g.state);
        }
        sync_web_proxy(app, shared).await;

        let warp_ctx = {
            let mut g = shared.inner.lock().await;
            let force_reprobe = exclude_host.is_some() || force_benchmark;
            if exclude_host.is_some() {
                if let Some(cur_ip) = g.web_proxy.as_ref().and_then(|w| w.routes().antigravity).map(|r| r.ip) {
                    g.tls_failed_ips.insert(cur_ip);
                }
            }
            g.web_proxy.as_ref().map(|wp| {
                (
                    wp.proxy_port,
                    wp.ag_local_ip,
                    wp.probe_secret().to_string(),
                    wp.warp_port.is_some(),
                    wp.ag_pool(),
                    g.tls_failed_ips.clone(),
                    force_reprobe,
                )
            })
        };

        if let Some((port, Some(ag_local_ip), secret, has_warp, cur_pool, banned_ips, force_reprobe)) = warp_ctx {
            let (ready_mode, ready_pool) = if !custom_fleet.is_empty() {
                (Some(format_custom_proxy_mode(&custom_fleet)), Vec::new())
            } else {
                let pool = if !force_reprobe && !cur_pool.is_empty() {
                    cur_pool
                } else {
                    probe_antigravity_pool(port, &secret, has_warp, None, &banned_ips).await
                };
                if let Some(&first) = pool.first() {
                    (Some(format_warp_mode_label(first.ip, first.via_warp, pool.len())), pool)
                } else {
                    (None, Vec::new())
                }
            };

            if let Some(mode_str) = ready_mode {
                let warp_override = RelayProxyOverride {
                    proxy_ip: Some(ag_local_ip),
                    oauth_proxy_ip: None,
                    rewrite_ai_direct: false,
                    rewrite_oauth_direct: false,
                    direct_sni_only: true,
                    http1_only: false,
                };
                let warp_url = format!("sni://{}", ag_local_ip);
                let relay_res = match start_doh_relay(warp_url.clone(), None, warp_override.clone(), None).await {
                    Ok(h) => Ok(h),
                    Err(e) if e.contains("Порт 53") => {
                        stop_relay_async(shared).await;
                        start_doh_relay(warp_url, None, warp_override, None).await
                    }
                    Err(e) => Err(e),
                };

                if let Ok(handle) = relay_res {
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

                    let old_relay = {
                        let mut g = shared.inner.lock().await;
                        if let Some(wp) = g.web_proxy.as_ref() {
                            wp.set_custom_proxies(custom_fleet.clone());
                            if !ready_pool.is_empty() {
                                wp.set_ag_pool(ready_pool.clone());
                            }
                            wp.set_ag_via_warp(true);
                            wp.reset_warp_fail_streak();
                            wp.reset_ag_tunnels();
                        }
                        let old = g.relay.replace(handle);
                        g.state.ag_proxy_port = Some(443);
                        g.state.active_dns = Some(mode_str.clone());
                        g.state.last_dns_error = None;
                        g.state.network_mode = mode_str.clone();
                        g.consecutive_ping_fails = 0;
                        g.consecutive_oauth_fails = 0;
                        g.last_log_cursor = fresh_cursors;
                        g.log_cursor_seeded = true;
                        g.last_route_switch_at = Some(Instant::now());
                        g.last_ag_warp_check = Some(Instant::now());
                        g.state.health.port53_ok = true;
                        g.state.health.network_ok = true;
                        g.state.health.recompute_summary();
                        push_log(
                            &mut g,
                            format!("[WARP] Прозрачный туннель {} ({}:443, без DoH)", mode_str, ag_local_ip),
                        );
                        emit_state(app, &g.state);
                        old
                    };
                    if let Some(old) = old_relay {
                        old.stop().await;
                    }
                    let _ = tokio::task::spawn_blocking(|| {
                        flush_dns_cache();
                        reset_all_antigravity_external_tcp()
                    })
                    .await;
                    return (mode_str, false);
                }
            }
        }

        // Automatic fallback to Smart DNS when WARP MASQUE has no verified Antigravity route!
        let mut g = shared.inner.lock().await;
        if let Some(wp) = g.web_proxy.as_ref() {
            wp.set_ag_via_warp(false);
            wp.reset_ag_tunnels();
        }
        g.state.ag_proxy_port = None;
        push_log(
            &mut g,
            "[WARP] Не удалось поднять маршрут Antigravity через WARP — автоматический резерв на Smart DNS",
        );
        emit_state(app, &g.state);
    } else {
        {
            let mut g = shared.inner.lock().await;
            if let Some(wp) = g.web_proxy.as_ref() {
                wp.set_ag_via_warp(false);
                wp.reset_ag_tunnels();
            }
            g.state.ag_proxy_port = None;
        }
        if web_ai_enabled {
            let app_wp = app.clone();
            let shared_wp = shared.clone();
            tokio::spawn(async move {
                sync_web_proxy(&app_wp, &shared_wp).await;
            });
        }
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
                    {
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
                    }
                    let _cfg_guard = shared.config_lock.lock().await;
                    let cfg_snap = shared.inner.lock().await.state.config.clone();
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
                        {
                            let mut g = shared.inner.lock().await;
                            if g.state.config.best_doh_bootstrap_ip != chosen_bootstrap_ip {
                                g.state.config.best_doh_bootstrap_ip = chosen_bootstrap_ip.clone();
                            }
                            update_cached_sni_ips(&mut g.state.config, std::slice::from_ref(&probe));
                            push_log(
                                &mut g,
                                format!("Запомненный DNS прошёл HTTPS-проверку: {} ({})", probe.host, probe.reason),
                            );
                        }
                        let _cfg_guard = shared.config_lock.lock().await;
                        let cfg_snap = shared.inner.lock().await.state.config.clone();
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
            push_log(&mut g, format!("Выбран лучший маршрут: {} ({})", w.host, w.reason));
            emit_state(app, &g.state);
            drop(g);
            let _cfg_guard = shared.config_lock.lock().await;
            let cfg_snap = shared.inner.lock().await.state.config.clone();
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

    let is_en = shared.is_en.load(Ordering::Relaxed);
    let exclude_owned = reason.exclude_host().map(|s| s.to_string());
    let (title, subtitle, log_reason) = reason.copy(is_en);

    if !freeze_enabled {
        let (new_mode, is_warn) =
            setup_network_route(app, shared, force_benchmark, false, exclude_owned.as_deref(), false).await;
        let reset_n = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp)
            .await
            .unwrap_or(0);
        let retry_msg = if !is_warn { reason.retry_prompt(is_en) } else { None };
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
        reason.retry_prompt(is_en)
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
                notify_win(
                    shared,
                    if is_en { "VPN connected" } else { "VPN подключён" },
                    &if is_en {
                        format!("Switched route to {}", new_mode)
                    } else {
                        format!("Маршрут переключён на {}", new_mode)
                    },
                    NotifyKind::Info,
                );
            }
            SwitchReason::VpnDisconnected => {
                notify_win(
                    shared,
                    if is_en { "VPN disconnected" } else { "VPN отключён" },
                    &if is_en {
                        format!("Active route: {}", new_mode)
                    } else {
                        format!("Активный маршрут: {}", new_mode)
                    },
                    NotifyKind::Info,
                );
            }
            SwitchReason::DnsFailed(bad) => {
                notify_win(
                    shared,
                    if is_en { "Smart DNS switched" } else { "Smart DNS переключён" },
                    &if is_en {
                        format!("{} failed → {}", bad, new_mode)
                    } else {
                        format!("{} не отвечал → {}", bad, new_mode)
                    },
                    NotifyKind::Warn,
                );
            }
            SwitchReason::GeoBlocked(_) => {
                notify_win(
                    shared,
                    if is_en { "Route updated" } else { "Маршрут обновлён" },
                    &if is_en {
                        format!("Selected after region error: {}", new_mode)
                    } else {
                        format!("После ошибки региона выбран: {}", new_mode)
                    },
                    NotifyKind::Warn,
                );
            }
            SwitchReason::TlsTimeout(_) => {
                notify_win(
                    shared,
                    if is_en { "DNS switched after TLS timeout" } else { "Смена DNS после TLS timeout" },
                    &if is_en {
                        format!("Active route: {}", new_mode)
                    } else {
                        format!("Активный маршрут: {}", new_mode)
                    },
                    NotifyKind::Warn,
                );
            }
        }
    }

    (new_mode, is_warn)
}

async fn refresh_detected_paths(app: &AppHandle, shared: &AppState) {
    let (ag2_cfg, ide_cfg, cli_cfg, cd_cfg, cc_cfg, ci_cfg) = {
        let g = shared.inner.lock().await;
        (
            g.state.config.ag2_path.clone(),
            g.state.config.ide_path.clone(),
            g.state.config.cli_path.clone(),
            g.state.config.codex_desktop_path.clone(),
            g.state.config.codex_cli_path.clone(),
            g.state.config.codex_ide_path.clone(),
        )
    };
    let (files, cfiles) = tokio::task::spawn_blocking(move || {
        (
            find_ag_files_with_paths(ag2_cfg.as_deref(), ide_cfg.as_deref(), cli_cfg.as_deref()),
            find_codex_files_with_paths(cd_cfg.as_deref(), cc_cfg.as_deref(), ci_cfg.as_deref()),
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            find_ag_files_with_paths(None, None, None),
            find_codex_files_with_paths(None, None, None),
        )
    });

    let mut g = shared.inner.lock().await;
    g.state.detected_ag2_path = files.ag2_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_ide_path = files.ide_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_cli_path = files.cli_client.as_ref().map(|p| p.display().to_string());
    g.state.ag2_path_valid = files.ag2_client.is_some();
    g.state.ide_path_valid = files.ide_client.is_some();
    g.state.cli_path_valid = files.cli_client.is_some();
    g.state.detected_codex_desktop_path = cfiles.desktop_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_codex_cli_path = cfiles.cli_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_codex_ide_path = cfiles.ide_client.as_ref().map(|p| p.display().to_string());
    g.state.codex_desktop_path_valid = cfiles.desktop_client.is_some();
    g.state.codex_cli_path_valid = cfiles.cli_client.is_some();
    g.state.codex_ide_path_valid = cfiles.ide_client.is_some();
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
            let warp_ok = (g.state.config.ag_transport == "warp"
                || !g.state.config.effective_custom_proxies().is_empty())
                && g.relay.is_some()
                && g.state.ag_proxy_port.is_some()
                && g.web_proxy.as_ref().is_some_and(|w| w.is_warp_alive() && !w.is_vpn_passthrough());
            let dns_ok = g.state.config.ag_transport == "smart_dns"
                && g.relay.is_some()
                && g.state.config.smart_dns_enabled;
            (warp_ok || dns_ok)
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
            None,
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

async fn run_codex_launch(app: &AppHandle, shared: &AppState) {
    let (launch_desktop, launch_cli, launch_ide, desktop_path, cli_path, ide_path) = {
        let mut g = shared.inner.lock().await;
        push_log(&mut g, "[Codex] Подготовка сетевого обхода (WARP MASQUE + локальный прокси)...");
        emit_state(app, &g.state);
        (
            g.state.config.launch_codex_desktop,
            g.state.config.launch_codex_cli,
            g.state.config.launch_codex_ide,
            g.state.config.codex_desktop_path.clone(),
            g.state.config.codex_cli_path.clone(),
            g.state.config.codex_ide_path.clone(),
        )
    };

    // Check live VPN BEFORE starting proxy, and never mutate/persist the user's `web_ai_enabled` toggle!
    let vpn_active = tokio::task::spawn_blocking(|| detect_active_vpn().is_some())
        .await
        .unwrap_or(false);

    if !vpn_active {
        sync_web_proxy_ex(app, shared, true).await;
    }

    let proxy_port = {
        let mut g = shared.inner.lock().await;
        let port = if vpn_active {
            None
        } else {
            g.web_proxy.as_ref().map(|w| w.proxy_port)
        };
        g.state.codex_proxy_port = port;
        g.state.task_label = "Запуск Codex...".into();
        emit_state(app, &g.state);
        port
    };

    let launch_res = tokio::task::spawn_blocking(move || {
        launch_codex_targets(
            launch_desktop,
            launch_cli,
            launch_ide,
            desktop_path.as_deref(),
            cli_path.as_deref(),
            ide_path.as_deref(),
            proxy_port,
        )
    })
    .await
    .unwrap_or_else(|e| patcher::LaunchResult {
        launched: Vec::new(),
        errors: vec![format!("Ошибка запуска Codex: {}", e)],
    });

    let launched_ok = !launch_res.launched.is_empty();
    {
        let mut g = shared.inner.lock().await;
        for it in &launch_res.launched {
            push_log(
                &mut g,
                match proxy_port {
                    Some(p) => format!("[Codex] Запущен {} (через 127.0.0.1:{})", it, p),
                    None => format!("[Codex] Запущен {} (через VPN)", it),
                },
            );
        }
        if launched_ok {
            g.state.codex_running = true;
        }
        for err in &launch_res.errors {
            push_log(&mut g, format!("[Codex] {}", err));
        }
        if !launch_res.errors.is_empty() {
            notify_win(
                shared,
                "Ошибка запуска Codex",
                &launch_res.errors.join(" · "),
                NotifyKind::Error,
            );
        }
        g.state.running_task = false;
        g.state.task_label = "Готово".into();
        emit_state(app, &g.state);
    }

    let app_bg = app.clone();
    let s_bg = shared.clone();
    tokio::spawn(async move {
        let ping_ms = probe_codex_endpoint(proxy_port).await;
        let now_str = Local::now().format("%H:%M:%S").to_string();
        let mut g = s_bg.inner.lock().await;
        if let Some(ms) = ping_ms {
            g.state.codex_last_response_at = Some(now_str);
            g.state.codex_last_response_ms = Some(ms);
            push_log(&mut g, format!("[Codex] OpenAI API ответил за {} мс", ms));
        }
        emit_state(&app_bg, &g.state);
    });
}

async fn run_startup_health_check(app: &AppHandle, shared: &AppState) {
    let (relay_active, ag2_cfg, ide_cfg, cli_cfg, cd_cfg, cc_cfg, ci_cfg) = {
        let g = shared.inner.lock().await;
        (
            g.relay.is_some(),
            g.state.config.ag2_path.clone(),
            g.state.config.ide_path.clone(),
            g.state.config.cli_path.clone(),
            g.state.config.codex_desktop_path.clone(),
            g.state.config.codex_cli_path.clone(),
            g.state.config.codex_ide_path.clone(),
        )
    };
    let (files, cfiles) = tokio::task::spawn_blocking(move || {
        (
            find_ag_files_with_paths(ag2_cfg.as_deref(), ide_cfg.as_deref(), cli_cfg.as_deref()),
            find_codex_files_with_paths(cd_cfg.as_deref(), cc_cfg.as_deref(), ci_cfg.as_deref()),
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            find_ag_files_with_paths(None, None, None),
            find_codex_files_with_paths(None, None, None),
        )
    });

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

    let report = tokio::task::spawn_blocking(move || {
        check_system_health(relay_active, ide_found, net_ok, gpo_warn, zapret_running)
    })
    .await
    .unwrap_or_default();

    let mut g = shared.inner.lock().await;
    g.state.detected_ag2_path = files.ag2_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_ide_path = files.ide_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_cli_path = files.cli_client.as_ref().map(|p| p.display().to_string());
    g.state.ag2_path_valid = files.ag2_client.is_some();
    g.state.ide_path_valid = files.ide_client.is_some();
    g.state.cli_path_valid = files.cli_client.is_some();
    g.state.detected_codex_desktop_path = cfiles.desktop_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_codex_cli_path = cfiles.cli_client.as_ref().map(|p| p.display().to_string());
    g.state.detected_codex_ide_path = cfiles.ide_client.as_ref().map(|p| p.display().to_string());
    g.state.codex_desktop_path_valid = cfiles.desktop_client.is_some();
    g.state.codex_cli_path_valid = cfiles.cli_client.is_some();
    g.state.codex_ide_path_valid = cfiles.ide_client.is_some();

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
                    let _cfg_guard = shared.config_lock.lock().await;
                    let cfg_snap = {
                        let mut g = shared.inner.lock().await;
                        g.state.config.vpn_mtu = lower;
                        push_log(&mut g, format!("[Auto-Heal] TLS timeout на VPN — понижен MTU до {}", lower));
                        g.state.config.clone()
                    };
                    let _ = save_config_bg(cfg_snap).await;
                    drop(_cfg_guard);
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

    // Smart DNS or WARP mode (no VPN): ban active bad host/IP so failover picks a fresh route even when smart_dns_enabled is off.
    let ag_is_warp = shared.inner.lock().await.state.config.ag_transport == "warp";
    if smart_dns_enabled || ag_is_warp {
        {
            let mut g = shared.inner.lock().await;
            if let Some(ref bad_h) = active_dns {
                if !bad_h.contains(' ') {
                    g.tls_failed_hosts.insert(bad_h.to_lowercase());
                }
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

        let (gui_ok, cli_ok, ls_ok, codex_ok) = tokio::task::spawn_blocking(detect_running_clients)
            .await
            .unwrap_or((false, false, false, false));
        let ag_any = gui_ok || cli_ok;

        let (ag_proxy_port, codex_proxy_port) = {
            let g = shared.inner.lock().await;
            if g.last_vpn_key.is_empty() {
                (g.state.ag_proxy_port, g.web_proxy.as_ref().map(|w| w.proxy_port))
            } else {
                (None, None)
            }
        };
        let need_codex_probe = codex_ok
            || (codex_proxy_port.is_some()
                && shared.inner.lock().await.state.codex_last_response_at.is_none());

        let (ping_ms, oauth_ms, codex_ms) = tokio::join!(
            async {
                if ag_any {
                    probe_antigravity_endpoint().await
                } else {
                    None
                }
            },
            async {
                if ag_any {
                    probe_oauth_tls().await
                } else {
                    None
                }
            },
            async {
                if need_codex_probe {
                    probe_codex_endpoint(codex_proxy_port).await
                } else {
                    None
                }
            }
        );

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
            g.state.codex_running = codex_ok;
            g.state.codex_proxy_port = codex_proxy_port;
            if let Some(ms) = codex_ms {
                g.state.codex_last_response_at = Some(Local::now().format("%H:%M:%S").to_string());
                g.state.codex_last_response_ms = Some(ms);
            }
            if let Some(ms) = ping_ms {
                g.state.last_response_at = Some(Local::now().format("%H:%M:%S").to_string());
                g.state.last_response_ms = Some(ms);
                g.consecutive_ping_fails = 0;
                if !g.state.health.network_ok {
                    g.state.health.network_ok = true;
                    g.state.health.recompute_summary();
                }
            } else if ag_any
                && internet_ok
                && last_vpn_key.is_empty()
                && ((relay_active && smart_dns_enabled) || ag_proxy_port.is_some())
            {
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
                let is_en = shared.is_en.load(Ordering::Relaxed);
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
                drop(g);
                let (nt, nb) = if is_en {
                    ("Antigravity updated", "Patch re-applied automatically")
                } else {
                    ("Antigravity обновился", "Патч автоматически переприменён")
                };
                notify_win(&shared, nt, nb, NotifyKind::Info);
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
                let (k, d) = scan_ag_logs_for_errors(&mut cursor_snap, &mut seeded, started_at);
                (k, d, cursor_snap, seeded)
            })
            .await;
            let (err_kind, diag_kind) = if let Ok((k, d, next_cursor, next_seeded)) = scan_res {
                let mut g = shared.inner.lock().await;
                if g.route_gen == log_route_gen {
                    g.last_log_cursor = next_cursor;
                    g.log_cursor_seeded = next_seeded;
                    (k, d)
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };

            if let Some(dk) = diag_kind {
                let is_en = shared.is_en.load(Ordering::Relaxed);
                if let Some((title, subtitle)) = describe_log_diagnostic(dk, is_en) {
                    let show_overlay_now = {
                        let mut g = shared.inner.lock().await;
                        let same_recent = g.last_diag_kind.as_deref() == Some(dk)
                            && g.last_diag_overlay_at
                                .map(|t| t.elapsed() < Duration::from_secs(45))
                                .unwrap_or(false);
                        let at_str = Local::now().format("%H:%M:%S").to_string();
                        g.state.log_diagnostic = Some(LogDiagnostic {
                            kind: dk.to_string(),
                            title: title.clone(),
                            subtitle: subtitle.clone(),
                            at: at_str.clone(),
                        });
                        g.log_diagnostic_set_at = Some(Instant::now());
                        if !same_recent {
                            g.last_diag_kind = Some(dk.to_string());
                            g.last_diag_overlay_at = Some(Instant::now());
                            push_log(&mut g, format!("[Диагностика] {} — {}", title, subtitle));
                        }
                        emit_state(&app, &g.state);
                        (!same_recent, at_str)
                    };
                    let (show_overlay_now, diag_at) = show_overlay_now;
                    // Auto-clear Overview diagnostic banner after 20s so it never hangs permanently.
                    let app_clear = app.clone();
                    let shared_clear = shared.clone();
                    let dk_owned = dk.to_string();
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(20)).await;
                        let mut g = shared_clear.inner.lock().await;
                        let matches = g.state.log_diagnostic.as_ref().is_some_and(|d| {
                            d.kind == dk_owned && d.at == diag_at
                        });
                        if matches {
                            g.state.log_diagnostic = None;
                            g.log_diagnostic_set_at = None;
                            emit_state(&app_clear, &g.state);
                        }
                    });
                    if show_overlay_now && ag_any {
                        show_diagnostic_overlay(&app, &shared, title, subtitle, 6500);
                    }
                }
            }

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
                        } else if (smart_dns_enabled || g.state.config.ag_transport == "warp") && g.relay.is_some() {
                            let mut clear_best_doh = false;
                            if let Some(bad_host) = g.state.active_dns.clone() {
                                let is_doh_host = !bad_host.contains(' ');
                                if is_doh_host {
                                    g.geo_blocked_hosts.insert(bad_host.to_lowercase());
                                    if g.state
                                        .config
                                        .best_doh_url
                                        .as_deref()
                                        .map(|u| extract_host(u).eq_ignore_ascii_case(&bad_host))
                                        .unwrap_or(false)
                                    {
                                        g.state.config.best_doh_url = None;
                                        g.state.config.best_doh_bootstrap_ip = None;
                                        clear_best_doh = true;
                                    }
                                    for r in &mut g.state.dns_results {
                                        if r.host.eq_ignore_ascii_case(&bad_host) {
                                            r.ok = false;
                                            r.reason = "HTTP 400 (регион Google)".into();
                                        }
                                    }
                                }
                                push_log(
                                    &mut g,
                                    format!(
                                        "[Auto-Heal] {} получил HTTP 400 (регион) — меняю узел",
                                        bad_host
                                    ),
                                );
                            } else {
                                push_log(&mut g, "[Auto-Heal] В логах HTTP 400 (регион) — переподбор маршрута");
                            }
                            heal_note = Some("Ошибка 400 (регион): переключаюсь на другой зарубежный узел".into());
                            let can_reprobe = g
                                .last_geo_reprobe
                                .map(|t| t.elapsed() >= Duration::from_secs(12))
                                .unwrap_or(true);
                            if can_reprobe {
                                g.last_geo_reprobe = Some(Instant::now());
                                need_geo_reprobe = true;
                            }
                            drop(g);
                            if clear_best_doh {
                                let _cfg_guard = shared.config_lock.lock().await;
                                let cfg_s = shared.inner.lock().await.state.config.clone();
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
            } else if fresh_vpn_key.is_empty() {
                // 1) Stalled/crashed `usque.exe` auto-restart (e.g. after Windows sleep or Wi-Fi change):
                //    if WARP failed 2+ connects in a row or exited, immediately restart `usque` + hot pool!
                let warp_stalled = {
                    let g = shared.inner.lock().await;
                    g.state.config.custom_proxy_url.is_none()
                        && g.web_proxy.as_ref().is_some_and(|w| {
                            !w.is_vpn_passthrough() && (!w.is_warp_alive() || w.warp_fail_streak() >= 2)
                        })
                };
                if warp_stalled && has_basic_internet().await {
                    {
                        let mut g = shared.inner.lock().await;
                        push_log(&mut g, "[WARP] Туннель usque завис/отвалился (сон или смена сети) — авто-перезапуск...");
                        emit_state(&app, &g.state);
                    }
                    stop_web_proxy_async(Some(&app), &shared).await;
                    sync_web_proxy(&app, &shared).await;
                    let is_ag_warp = shared.inner.lock().await.state.config.ag_transport == "warp";
                    if is_ag_warp {
                        let _ = setup_network_route(&app, &shared, false, false, None, true).await;
                    }
                } else {
                    // 2) Proactive 60s background check of the active Antigravity WARP node BEFORE user hits an error!
                    let ag_check_ctx = {
                        let mut g = shared.inner.lock().await;
                        let due = g.state.config.ag_transport == "warp"
                            && g.state.config.custom_proxy_url.is_none()
                            && g.state.ag_proxy_port.is_some()
                            && g.last_ag_warp_check
                                .map(|t| t.elapsed() >= Duration::from_secs(60))
                                .unwrap_or(true);
                        if due {
                            g.last_ag_warp_check = Some(Instant::now());
                            g.web_proxy.as_ref().and_then(|wp| {
                                let pool = wp.ag_pool();
                                let cur = pool.first().copied().or(wp.routes().antigravity)?;
                                Some((
                                    wp.proxy_port,
                                    wp.probe_secret().to_string(),
                                    wp.warp_port,
                                    cur,
                                    pool,
                                ))
                            })
                        } else {
                            None
                        }
                    };
                    if let Some((port, secret, warp_port_opt, cur_target, cur_pool)) = ag_check_ctx {
                        let has_warp = warp_port_opt.is_some();
                        if has_basic_internet().await
                            && probe_antigravity_node_health(port, &secret, cur_target)
                                .await
                                .is_none()
                        {
                            // First verify `usque` itself did not become a zombie tunnel (alive PID but dead UDP).
                            let warp_dead = if cur_target.via_warp {
                                if let Some(wp) = warp_port_opt {
                                    !probe_warp_port_alive(wp).await
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            if warp_dead {
                                {
                                    let mut g = shared.inner.lock().await;
                                    push_log(&mut g, "[WARP] Фоновая проверка: MASQUE-туннель перестал отвечать — переподключение...");
                                    emit_state(&app, &g.state);
                                }
                                stop_web_proxy_async(Some(&app), &shared).await;
                                sync_web_proxy(&app, &shared).await;
                                let _ = setup_network_route(&app, &shared, false, false, None, true).await;
                                continue;
                            }
                            // Active WARP node degraded or got geo-400'd: silently rotate to healthy backup or re-probe pool!
                            let mut banned = HashSet::new();
                            banned.insert(cur_target.ip);
                            let mut next_pool: Vec<_> = cur_pool
                                .into_iter()
                                .filter(|r| r.ip != cur_target.ip)
                                .collect();
                            if next_pool.len() < 2 {
                                let fresh = probe_antigravity_pool(port, &secret, has_warp, None, &banned).await;
                                for r in fresh {
                                    if !next_pool.iter().any(|x| x.ip == r.ip) {
                                        next_pool.push(r);
                                    }
                                }
                            }
                            if let Some(&winner) = next_pool.first() {
                                let label = format_warp_mode_label(winner.ip, winner.via_warp, next_pool.len());
                                let mut g = shared.inner.lock().await;
                                if let Some(wp) = g.web_proxy.as_ref() {
                                    wp.set_ag_pool(next_pool);
                                    wp.reset_ag_tunnels();
                                }
                                g.state.network_mode = label.clone();
                                g.state.active_dns = Some(label.clone());
                                push_log(
                                    &mut g,
                                    format!(
                                        "[WARP] Фоновая проверка: {} деградировал → тихое переключение на {}",
                                        cur_target.ip, label
                                    ),
                                );
                                emit_state(&app, &g.state);
                            }
                        }
                    }

                    // 2b) Proactive 60s Codex WARP pool check / empty-pool recovery (detects OpenAI WAF 403 or dead nodes).
                    let codex_check_ctx = {
                        let mut g = shared.inner.lock().await;
                        let due = g.state.config.custom_proxy_url.is_none()
                            && g.last_codex_warp_check
                                .map(|t| t.elapsed() >= Duration::from_secs(60))
                                .unwrap_or(true);
                        if due {
                            g.last_codex_warp_check = Some(Instant::now());
                            g.web_proxy.as_ref().map(|wp| {
                                (
                                    wp.proxy_port,
                                    wp.probe_secret().to_string(),
                                    wp.warp_port.is_some(),
                                    wp.codex_pool(),
                                )
                            })
                        } else {
                            None
                        }
                    };
                    if let Some((port, secret, has_warp, cur_pool)) = codex_check_ctx {
                        if has_basic_internet().await {
                            let bad_top = match cur_pool.first().copied() {
                                None => Some(None),
                                Some(top) => {
                                    if probe_codex_node_health(port, &secret, top).await.is_none() {
                                        Some(Some(top.ip))
                                    } else {
                                        None
                                    }
                                }
                            };
                            if let Some(bad_ip_opt) = bad_top {
                                let mut next_pool: Vec<_> = cur_pool
                                    .into_iter()
                                    .filter(|r| bad_ip_opt.map(|b| r.ip != b).unwrap_or(true))
                                    .collect();
                                if next_pool.len() < 2 {
                                    let fresh = probe_codex_pool(port, &secret, has_warp).await;
                                    for r in fresh {
                                        if bad_ip_opt.map(|b| r.ip != b).unwrap_or(true)
                                            && !next_pool.iter().any(|x| x.ip == r.ip)
                                        {
                                            next_pool.push(r);
                                        }
                                    }
                                }
                                if let Some(&winner) = next_pool.first() {
                                    let mut g = shared.inner.lock().await;
                                    if let Some(wp) = g.web_proxy.as_ref() {
                                        wp.set_codex_pool(next_pool);
                                    }
                                    if let Some(bad_ip) = bad_ip_opt {
                                        push_log(
                                            &mut g,
                                            format!(
                                                "[WARP] Codex: узел {} деградировал/403 → переключён на {}",
                                                bad_ip, winner.ip
                                            ),
                                        );
                                        emit_state(&app, &g.state);
                                    }
                                }
                            }
                        }
                    }

                    // 3) Ensure Web-AI routes stay up every 90s when Web-AI is enabled.
                    if web_ai_on {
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
                                        sync_web_proxy(&app, &shared).await;
                                    }
                                    Some((port, secret, has_warp, pref_ip, cur)) => {
                                        let empty = HashSet::new();
                                        let need = (cur.web.is_none(), cur.gemini.is_none(), cur.notebook.is_none());
                                        let probed = probe_web_proxy_routes(port, &secret, has_warp, pref_ip, &empty, need).await;
                                        let merged = WebProxyRoutes {
                                            antigravity: cur.antigravity,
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

                        // 4) Silent background Gemini `/sorry` auto-heal every 15 minutes (before user opens browser).
                        let gem_heal_ctx = {
                            let mut g = shared.inner.lock().await;
                            let due = g.state.config.effective_custom_proxies().is_empty()
                                && g.last_gemini_heal_check
                                    .map(|t| t.elapsed() >= Duration::from_secs(900))
                                    .unwrap_or(false);
                            if due {
                                g.last_gemini_heal_check = Some(Instant::now());
                                g.web_proxy.as_ref().and_then(|wp| {
                                    let r = wp.routes();
                                    let cur_gem = r.gemini.or(r.notebook).or(r.web)?;
                                    Some((
                                        wp.proxy_port,
                                        wp.probe_secret().to_string(),
                                        wp.warp_port.is_some(),
                                        g.relay.as_ref().and_then(|x| x.primary_proxy_ip),
                                        cur_gem,
                                    ))
                                })
                            } else {
                                if g.last_gemini_heal_check.is_none() && g.web_proxy.is_some() {
                                    g.last_gemini_heal_check = Some(Instant::now());
                                }
                                None
                            }
                        };
                        if let Some((port, secret, has_warp, pref_ip, cur_gem)) = gem_heal_ctx {
                            if has_basic_internet().await
                                && !probe_gemini_route_health(port, &secret, cur_gem).await
                            {
                                let mut banned = HashSet::new();
                                banned.insert(cur_gem.ip);
                                let probed = probe_web_proxy_routes(
                                    port,
                                    &secret,
                                    has_warp,
                                    pref_ip,
                                    &banned,
                                    (false, true, false),
                                )
                                .await;
                                if let Some(fresh_gem) = probed.gemini {
                                    if fresh_gem != cur_gem {
                                        let mut g = shared.inner.lock().await;
                                        if let Some(wp) = g.web_proxy.as_ref() {
                                            let mut next_r = wp.routes();
                                            next_r.gemini = Some(fresh_gem);
                                            wp.set_routes(next_r);
                                            push_log(
                                                &mut g,
                                                format!(
                                                    "[Веб-ИИ] Gemini: узел {} получил /sorry → тихо заменён на {}",
                                                    cur_gem.ip, fresh_gem.ip
                                                ),
                                            );
                                            emit_state(&app, &g.state);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5) Background Electron update watcher even if user turned off full Auto-Heal:
        //    fast (<1ms) metadata check every 45s to detect Antigravity updates and re-apply patches cleanly.
        if !auto_heal && !shared.exiting.load(Ordering::SeqCst) {
            let patch_check_ctx = {
                let mut g = shared.inner.lock().await;
                let due = !g.state.running_task
                    && !g.meta_cache.is_empty()
                    && g.last_patch_watch_check
                        .map(|t| t.elapsed() >= Duration::from_secs(45))
                        .unwrap_or(true);
                if due {
                    g.last_patch_watch_check = Some(Instant::now());
                    Some((
                        g.meta_cache.clone(),
                        g.state.config.ag2_path.clone(),
                        g.state.config.ide_path.clone(),
                        g.state.config.cli_path.clone(),
                    ))
                } else {
                    None
                }
            };
            if let Some((cache_snap, ag2_p, ide_p, cli_p)) = patch_check_ctx {
                let changed = tokio::task::spawn_blocking(move || {
                    any_binary_needs_repatch(
                        &cache_snap,
                        ag2_p.as_deref(),
                        ide_p.as_deref(),
                        cli_p.as_deref(),
                    )
                })
                .await
                .unwrap_or(false);
                if changed {
                    let rep = run_ensure_patches_bg(&shared, false).await;
                    if rep.patched_now {
                        let is_en = shared.is_en.load(Ordering::Relaxed);
                        let mut g = shared.inner.lock().await;
                        g.state.patch_status = rep.status;
                        push_log(&mut g, "[Автопатч] Обнаружено обновление Antigravity — патч переприменён");
                        emit_state(&app, &g.state);
                        drop(g);
                        let (nt, nb) = if is_en {
                            ("Antigravity updated", "Patch re-applied automatically")
                        } else {
                            ("Antigravity обновился", "Патч автоматически переприменён")
                        };
                        notify_win(&shared, nt, nb, NotifyKind::Info);
                        if ag_any {
                            need_restart = true;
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
                        None,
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
        if g.state.log_diagnostic.is_some() {
            let expired = !ag_any
                || g.log_diagnostic_set_at
                    .map(|t| t.elapsed() >= Duration::from_secs(20))
                    .unwrap_or(true);
            if expired {
                g.state.log_diagnostic = None;
                g.log_diagnostic_set_at = None;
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

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero full-buffer clone: hashes 64B blocks in-place).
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
    let compress = |h: &mut [u32; 8], chunk: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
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
    };

    let (full_chunks, rem) = data.as_chunks::<64>();
    for chunk in full_chunks {
        compress(&mut h, chunk);
    }
    let mut tail = Vec::with_capacity(128);
    tail.extend_from_slice(rem);
    tail.push(0x80);
    while (tail.len() % 64) != 56 {
        tail.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in tail.as_chunks::<64>().0 {
        compress(&mut h, chunk);
    }
    let mut out = String::with_capacity(64);
    for v in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:08x}", v);
    }
    out
}

fn is_win_reparse_point(p: &std::path::Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        .unwrap_or(false)
}

/// Creates/hardens BOTH `%ProgramData%\LunaPatcher` AND `updates` as Administrator+SYSTEM-only (with pre+post
/// symlink/junction checks) so medium-integrity users can NEVER rename or hijack downloaded update binaries.
fn prepare_secure_update_dir() -> Result<PathBuf, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let root = PathBuf::from(base).join("LunaPatcher");
    let upd = root.join("updates");
    for p in [&root, &upd] {
        if is_win_reparse_point(p) {
            return Err("Папка обновлений является символической ссылкой или junction".into());
        }
    }
    fs::create_dir_all(&upd).map_err(|e| format!("Не удалось создать папку updates: {}", e))?;
    let icacls = system32_exe("icacls.exe");
    // Harden BOTH parent (`root`) and child (`upd`) so unprivileged owners cannot rename `updates`.
    for dir in [&root, &upd] {
        let status = std::process::Command::new(&icacls)
            .arg(dir)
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
    }
    // Re-check after hardening to eliminate pre-icacls TOCTOU symlink/junction swap.
    for p in [&root, &upd] {
        if is_win_reparse_point(p) {
            return Err("Обнаружена подмена папки обновлений".into());
        }
    }
    Ok(upd)
}

fn cleanup_stale_update_files() {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let upd = PathBuf::from(base).join("LunaPatcher").join("updates");
    if is_win_reparse_point(&upd) {
        return;
    }
    if let Ok(rd) = fs::read_dir(&upd) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                let low = name.to_ascii_lowercase();
                if low.starts_with("lunapatcher_") && low.ends_with(".exe") {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
}

fn github_update_client() -> Result<&'static reqwest::Client, String> {
    static CLI_RES: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    let res = CLI_RES.get_or_init(|| {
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
            .map_err(|e| format!("HTTP клиент обновления: {}", e))
    });
    res.as_ref().map_err(|e| e.clone())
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
        .ok()?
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
        let Some(ref expected) = info.expected_sha256 else {
            return Err("В релизе отсутствует контрольная сумма SHA-256 — скачайте обновление вручную".into());
        };
        let Some(ref raw_dl_url) = info.download_url else {
            return Err("Нет прямой ссылки на файл".into());
        };
        let dl_url = validate_github_release_url(raw_dl_url)?;
        let mut resp = github_update_client()?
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
        let expected_c = expected.clone();
        // Verify SHA-256 and write to hardened dir on a blocking thread (zero Tokio worker stall).
        let dest = tokio::task::spawn_blocking(move || -> Result<PathBuf, String> {
            use std::io::Write;
            let actual = sha256_hex(&bytes);
            if actual != expected_c {
                return Err("Контрольная сумма SHA-256 обновления не совпала!".into());
            }
            let upd_dir = prepare_secure_update_dir()?;
            cleanup_stale_update_files();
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
                let path_c = downloaded_path.clone();
                tokio::task::spawn_blocking(move || match std::env::current_exe() {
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
                            .env("LP_SRC", &path_c)
                            .env("LP_DST", &cur_exe)
                            .creation_flags(CREATE_NO_WINDOW)
                            .spawn()
                            .map(|_| ())
                            .map_err(|e| format!("Не удалось запустить замену exe: {}", e))
                    }
                    Err(e) => Err(format!("Не удалось определить путь к exe: {}", e)),
                })
                .await
                .unwrap_or_else(|e| Err(format!("Ошибка задачи: {}", e)))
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
            let is_hash_mismatch = err.contains("SHA-256 обновления не совпала");
            {
                let mut g = shared.inner.lock().await;
                g.state.updating_app = false;
                push_log(&mut g, format!("[Update] {}", err));
                emit_state(&app, &g.state);
            }
            if !is_hash_mismatch {
                let url = info.html_url.clone();
                let _ = tokio::task::spawn_blocking(move || open_url_unelevated(&url)).await;
            }
            Err(err)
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
async fn launch_codex(app: AppHandle, shared: State<'_, AppState>) -> Result<(), String> {
    {
        let mut g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Запуск уже выполняется".into());
        }
        if !g.state.config.has_codex_launch_target() {
            return Err("Сначала выберите клиент во вкладке «Codex»".into());
        }
        g.state.running_task = true;
        g.state.task_label = "Подготовка сети для Codex...".into();
        emit_state(&app, &g.state);
    }
    let s = shared.inner().clone();
    tokio::spawn(async move {
        run_codex_launch(&app, &s).await;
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
    let (is_smart_dns_mode, all_urls) = {
        let mut g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        g.geo_blocked_hosts.clear();
        g.tls_failed_hosts.clear();
        g.tls_failed_ips.clear();
        g.dns_retry_backoff_secs = 30;
        let smart_active =
            g.state.config.ag_transport == "smart_dns" && g.state.config.effective_custom_proxies().is_empty();
        (smart_active, g.state.config.all_doh_urls())
    };
    if is_smart_dns_mode {
        let _ = setup_network_route(&app, shared.inner(), true, false, None, true).await;
        let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    } else {
        // User is on WARP / custom proxy and clicked "Benchmark Smart DNS": refresh DNS list without disrupting WARP!
        let results = benchmark_all_doh(all_urls, true).await;
        let mut g = shared.inner.lock().await;
        let ok_n = results.iter().filter(|r| r.ok).count();
        update_cached_sni_ips(&mut g.state.config, &results);
        g.state.dns_results = results;
        push_log(&mut g, format!("[Smart DNS] Проверено серверов: {} рабочих (WARP не прерывался)", ok_n));
        emit_state(&app, &g.state);
    }
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn repair_dns_now(app: AppHandle, shared: State<'_, AppState>) -> Result<UiState, String> {
    {
        let _cfg_guard = shared.config_lock.lock().await;
        let cfg_snap = {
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
            push_log(&mut g, "[Починка DNS] Запуск комплексного восстановления DNS...");
            emit_state(&app, &g.state);
            g.state.config.clone()
        };
        let _ = save_config_bg(cfg_snap).await;
    }

    let (dnscache_res, proxy_fixes, reset_n) = {
        let _net_guard = shared.net_lock.lock().await;
        stop_relay_async(shared.inner()).await;
        tokio::task::spawn_blocking(|| {
            let dns_svc = ensure_dnscache_running();
            remove_nrpt_rules();
            let mut fixes = clean_stale_proxy();
            fixes.extend(clear_stale_env_proxy());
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

async fn rotate_node_impl(app: &AppHandle, shared: &AppState, from_tray: bool) -> Result<UiState, String> {
    let is_en = shared.is_en.load(Ordering::Relaxed);
    let (ag_transport, has_custom_proxy, vpn_active) = {
        let g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        (
            g.state.config.ag_transport.clone(),
            g.state
                .config
                .custom_proxy_url
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            !g.last_vpn_key.is_empty(),
        )
    };

    if vpn_active {
        let msg = if is_en {
            "External VPN is active — node rotation is not needed"
        } else {
            "Активен сторонний VPN — смена узла не требуется"
        };
        if from_tray {
            notify_win(shared, "LunaPatcher", msg, NotifyKind::Info);
        }
        return Err(msg.into());
    }

    // Custom proxies take priority over ag_transport (matching setup_network_route).
    if has_custom_proxy {
        let rotated_cp = {
            let mut g = shared.inner.lock().await;
            let next_lbl = g.web_proxy.as_ref().and_then(|wp| wp.rotate_custom_proxies());
            if let Some(lbl) = next_lbl {
                let fleet = g.web_proxy.as_ref().map(|wp| wp.custom_proxies()).unwrap_or_default();
                let mode = format_custom_proxy_mode(&fleet);
                g.state.network_mode = mode;
                g.state.last_dns_error = None;
                push_log(&mut g, format!("[Смена узла] Свой прокси → {}", lbl));
                emit_state(app, &g.state);
                Some(lbl)
            } else {
                None
            }
        };
        if let Some(lbl) = rotated_cp {
            let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
            if from_tray {
                let title = if is_en { "Proxy switched" } else { "Прокси переключён" };
                notify_win(shared, title, &lbl, NotifyKind::Info);
            }
            return Ok(shared.inner.lock().await.state.clone());
        }
        let msg = if is_en {
            "Only 1 personal proxy is configured — add more proxies for rotation or clear it to use WARP"
        } else {
            "Указан только 1 свой прокси — добавьте резервные для смены или очистите список для WARP"
        };
        if from_tray {
            notify_win(shared, "LunaPatcher", msg, NotifyKind::Info);
        }
        return Err(msg.into());
    }

    if ag_transport == "warp" {
        let rotated_summary = {
            let mut g = shared.inner.lock().await;
            let res = g.web_proxy.as_ref().map(|wp| {
                let has_warp = wp.warp_port.is_some();
                (has_warp, wp.rotate_pools())
            });
            if let Some((has_warp, (ag_head, ag_len, codex_head, _codex_len, true))) = res {
                let mut parts: Vec<String> = Vec::new();
                if let Some(first) = ag_head {
                    g.state.network_mode = format_warp_mode_label(first.ip, has_warp, ag_len);
                    parts.push(format!("Antigravity → {}", first.ip));
                }
                if let Some(cf) = codex_head {
                    parts.push(format!("Codex → {}", cf.ip));
                }
                g.state.last_dns_error = None;
                g.state.retry_prompt = None;
                let summary = parts.join(" · ");
                push_log(&mut g, format!("[Смена узла] {}", summary));
                emit_state(app, &g.state);
                Some(summary)
            } else {
                push_log(&mut g, "[Смена узла] В пуле мало узлов — подбираю свежие узлы WARP...");
                emit_state(app, &g.state);
                None
            }
        };

        if let Some(summary) = rotated_summary {
            let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
            if from_tray {
                let title = if is_en { "Node switched" } else { "Узел переключён" };
                notify_win(shared, title, &summary, NotifyKind::Info);
            }
            return Ok(shared.inner.lock().await.state.clone());
        }

        let _ = setup_network_route(app, shared, true, false, None, true).await;
        let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
        let st = shared.inner.lock().await.state.clone();
        if from_tray {
            let title = if is_en { "Node refreshed" } else { "Узел обновлён" };
            notify_win(shared, title, &st.network_mode, NotifyKind::Info);
        }
        return Ok(st);
    }

    // Smart DNS mode: rotate to next healthy DoH server from dns_results (or re-benchmark if < 2).
    let next_doh: Option<(String, Option<String>)> = {
        let g = shared.inner.lock().await;
        let cur = g.state.config.best_doh_url.as_deref();
        let healthy: Vec<(&str, Option<String>)> = g
            .state
            .dns_results
            .iter()
            .filter(|r| r.ok && !r.url.starts_with("sni://"))
            .map(|r| (r.url.as_str(), r.bootstrap_ip.clone()))
            .collect();
        if healthy.len() >= 2 {
            let cur_idx = cur
                .and_then(|c| healthy.iter().position(|(u, _)| *u == c))
                .unwrap_or(0);
            let (next_url, next_bip) = &healthy[(cur_idx + 1) % healthy.len()];
            Some(((*next_url).to_string(), next_bip.clone()))
        } else {
            None
        }
    };

    if let Some((next_url, next_bip)) = next_doh {
        let _cfg_guard = shared.config_lock.lock().await;
        let (cfg_to_save, host_label) = {
            let mut g = shared.inner.lock().await;
            let host = extract_host(&next_url);
            g.geo_blocked_hosts.remove(&host.to_lowercase());
            g.tls_failed_hosts.remove(&host.to_lowercase());
            g.tls_failed_ips.clear();
            g.state.config.best_doh_url = Some(next_url);
            g.state.config.best_doh_bootstrap_ip = next_bip;
            push_log(&mut g, format!("[Смена узла] Smart DNS → {}", host));
            emit_state(app, &g.state);
            (g.state.config.clone(), host)
        };
        let _ = save_config_bg(cfg_to_save).await;
        drop(_cfg_guard);
        let _ = setup_network_route(app, shared, false, false, None, true).await;
        let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
        if from_tray {
            let title = if is_en { "DNS server switched" } else { "DNS переключён" };
            notify_win(shared, title, &host_label, NotifyKind::Info);
        }
        return Ok(shared.inner.lock().await.state.clone());
    }

    let _ = setup_network_route(app, shared, true, true, None, true).await;
    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    let st = shared.inner.lock().await.state.clone();
    if from_tray {
        let title = if is_en { "DNS refreshed" } else { "DNS обновлён" };
        notify_win(shared, title, &st.network_mode, NotifyKind::Info);
    }
    Ok(st)
}

#[tauri::command]
async fn rotate_node_now(app: AppHandle, shared: State<'_, AppState>) -> Result<UiState, String> {
    rotate_node_impl(&app, shared.inner(), false).await
}

#[tauri::command]
async fn add_custom_proxies(app: AppHandle, shared: State<'_, AppState>, raw: String) -> Result<UiState, String> {
    let entries = split_bulk_proxy_input(&raw);
    if entries.is_empty() {
        return Err("Укажите прокси в формате socks5://host:port или http://host:port".into());
    }
    let mut valid: Vec<(String, String)> = Vec::new();
    let mut first_err: Option<String> = None;
    for item in entries {
        match parse_custom_proxy(&item) {
            Ok(parsed) => valid.push((item, parsed.display_label())),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if valid.is_empty() {
        return Err(first_err.unwrap_or_else(|| "Неверный формат прокси".into()));
    }

    let _cfg_guard = shared.config_lock.lock().await;
    let (next_cfg, added_labels) = {
        let g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        let mut next = g.state.config.clone();
        let mut fleet = next.effective_custom_proxies();
        let mut added: Vec<String> = Vec::new();
        for (u, lbl) in valid {
            if !fleet.iter().any(|x| x == &u) {
                if fleet.len() >= 16 {
                    break;
                }
                fleet.push(u);
                added.push(lbl);
            }
        }
        next.custom_proxy_urls = fleet;
        next.sync_custom_proxy_fields();
        (next, added)
    };
    save_config_bg(next_cfg.clone()).await?;
    {
        let mut g = shared.inner.lock().await;
        g.state.config.custom_proxy_urls = next_cfg.custom_proxy_urls;
        g.state.config.custom_proxy_url = next_cfg.custom_proxy_url;
        if added_labels.len() == 1 {
            push_log(&mut g, format!("Добавлен свой прокси: {}", added_labels[0]));
        } else if added_labels.len() > 1 {
            push_log(&mut g, format!("Добавлено своих прокси: {}", added_labels.len()));
        }
    }
    drop(_cfg_guard);
    let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn probe_custom_proxies_now(
    app: AppHandle,
    shared: State<'_, AppState>,
) -> Result<Vec<CustomProxyProbeItem>, String> {
    let urls = {
        let g = shared.inner.lock().await;
        g.state.config.effective_custom_proxies()
    };
    if urls.is_empty() {
        return Ok(Vec::new());
    }
    let results = probe_custom_proxies(urls).await;
    let mut ranked: Vec<&CustomProxyProbeItem> = results.iter().filter(|r| r.ok).collect();
    ranked.sort_by_key(|r| r.latency_ms.unwrap_or(u64::MAX));

    if let Some(fastest) = ranked.first() {
        let _cfg_guard = shared.config_lock.lock().await;
        let cfg_to_save = {
            let mut g = shared.inner.lock().await;
            let mut fleet = g.state.config.effective_custom_proxies();
            fleet.retain(|u| u != &fastest.url);
            fleet.insert(0, fastest.url.clone());
            g.state.config.custom_proxy_urls = fleet;
            g.state.config.sync_custom_proxy_fields();
            let parsed_fleet = parse_custom_proxy_fleet(&g.state.config);
            if let Some(wp) = g.web_proxy.as_ref() {
                wp.set_custom_proxies(parsed_fleet.clone());
                wp.reset_ag_tunnels();
            }
            if !parsed_fleet.is_empty() && g.last_vpn_key.is_empty() {
                g.state.network_mode = format_custom_proxy_mode(&parsed_fleet);
            }
            push_log(
                &mut g,
                format!(
                    "[Прокси] Проверено {}/{}: лучший {} ({} мс)",
                    ranked.len(),
                    results.len(),
                    fastest.label,
                    fastest.latency_ms.unwrap_or(0)
                ),
            );
            emit_state(&app, &g.state);
            g.state.config.clone()
        };
        let _ = save_config_bg(cfg_to_save).await;
        drop(_cfg_guard);
    } else {
        let mut g = shared.inner.lock().await;
        push_log(
            &mut g,
            format!("[Прокси] Проверено 0/{} рабочих — используется резерв WARP", results.len()),
        );
        emit_state(&app, &g.state);
    }
    Ok(results)
}

#[tauri::command]
async fn dismiss_log_diagnostic(app: AppHandle, shared: State<'_, AppState>) -> Result<UiState, String> {
    let mut g = shared.inner.lock().await;
    g.state.log_diagnostic = None;
    g.log_diagnostic_set_at = None;
    emit_state(&app, &g.state);
    Ok(g.state.clone())
}

#[tauri::command]
async fn remove_custom_proxy(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    let _cfg_guard = shared.config_lock.lock().await;
    let next_cfg = {
        let g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        let mut next = g.state.config.clone();
        let mut fleet = next.effective_custom_proxies();
        fleet.retain(|u| u != &url);
        next.custom_proxy_urls = fleet;
        next.custom_proxy_url = None;
        next.sync_custom_proxy_fields();
        next
    };
    save_config_bg(next_cfg.clone()).await?;
    {
        let mut g = shared.inner.lock().await;
        g.state.config.custom_proxy_urls = next_cfg.custom_proxy_urls;
        g.state.config.custom_proxy_url = next_cfg.custom_proxy_url;
        let label = parse_custom_proxy(&url)
            .map(|p| p.display_label())
            .unwrap_or_else(|_| "proxy".into());
        push_log(&mut g, format!("Удалён свой прокси: {}", label));
    }
    drop(_cfg_guard);
    let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn select_custom_proxy(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    let parsed = parse_custom_proxy(url.trim())?;
    let _cfg_guard = shared.config_lock.lock().await;
    let next_cfg = {
        let g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        let mut next = g.state.config.clone();
        let mut fleet = next.effective_custom_proxies();
        fleet.retain(|u| u != url.trim());
        fleet.insert(0, url.trim().to_string());
        next.custom_proxy_urls = fleet;
        next.sync_custom_proxy_fields();
        next
    };
    save_config_bg(next_cfg.clone()).await?;
    {
        let mut g = shared.inner.lock().await;
        g.state.config.custom_proxy_urls = next_cfg.custom_proxy_urls;
        g.state.config.custom_proxy_url = next_cfg.custom_proxy_url;
        push_log(&mut g, format!("Приоритетный свой прокси: {}", parsed.display_label()));
    }
    drop(_cfg_guard);
    let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn check_google_region_now(shared: State<'_, AppState>) -> Result<RegionCheckReport, String> {
    let (proxy_port, has_custom_fleet, vpn_active) = {
        let g = shared.inner.lock().await;
        let port = if g.last_vpn_key.is_empty() {
            g.web_proxy.as_ref().map(|w| w.proxy_port)
        } else {
            None
        };
        (port, !g.state.config.effective_custom_proxies().is_empty(), !g.last_vpn_key.is_empty())
    };

    let build_client = |use_proxy: bool, h1: bool| -> Option<reqwest::Client> {
        let mut b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(4000))
            .timeout(Duration::from_millis(6500))
            .pool_max_idle_per_host(0);
        if h1 {
            b = b.http1_only();
        }
        if use_proxy {
            if let Some(p) = proxy_port {
                if let Ok(px) = reqwest::Proxy::https(format!("http://127.0.0.1:{}", p)) {
                    b = b.proxy(px);
                }
            }
        }
        b.build().ok()
    };

    let cli_direct = build_client(false, false).ok_or_else(|| "HTTP client error".to_string())?;
    let cli_web = build_client(proxy_port.is_some(), true).unwrap_or_else(|| cli_direct.clone());
    let cli_trace = build_client(has_custom_fleet && proxy_port.is_some() && !vpn_active, true)
        .unwrap_or_else(|| cli_direct.clone());

    let (ag_res, gem_res, codex_res, trace_res) = tokio::join!(
        async {
            let started = Instant::now();
            match cli_direct
                .get("https://generativelanguage.googleapis.com/v1beta/models?key=LUNAPATCHER_GEO_CHECK")
                .send()
                .await
            {
                Ok(resp) => {
                    let ms = started.elapsed().as_millis();
                    let body = resp.text().await.unwrap_or_default();
                    if body.contains("User location is not supported") || body.contains("FAILED_PRECONDITION") {
                        (false, "RU / Geo blocked".to_string())
                    } else if body.contains("API_KEY_INVALID") || body.contains("INVALID_ARGUMENT") {
                        (true, format!("OK · {} ms", ms))
                    } else {
                        (false, format!("Unexpected ({} ms)", ms))
                    }
                }
                Err(_) => (false, "Unreachable".to_string()),
            }
        },
        async {
            let started = Instant::now();
            match cli_web
                .get("https://gemini.google.com/app")
                .header(
                    reqwest::header::USER_AGENT,
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
                )
                .send()
                .await
            {
                Ok(resp) => {
                    let ms = started.elapsed().as_millis();
                    let status = resp.status().as_u16();
                    let loc = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let body = resp.text().await.unwrap_or_default();
                    if loc.contains("/sorry/") || body.contains("/sorry/index") {
                        (false, "Google /sorry".to_string())
                    } else if loc.contains("location=unsupported") || body.contains("not supported in your country") {
                        (false, "Geo blocked".to_string())
                    } else if matches!(status, 200..=399) {
                        (true, format!("OK · {} ms", ms))
                    } else {
                        (false, format!("HTTP {}", status))
                    }
                }
                Err(_) => (false, "Unreachable".to_string()),
            }
        },
        async {
            let started = Instant::now();
            // Route Codex region probe through local `web_proxy` (same path Codex clients use) instead of direct.
            match cli_web
                .get("https://chatgpt.com/backend-api/codex/responses")
                .header(reqwest::header::USER_AGENT, "codex-cli")
                .send()
                .await
            {
                Ok(resp) => {
                    let ms = started.elapsed().as_millis();
                    let code = resp.status().as_u16();
                    if matches!(code, 200..=299 | 401 | 405) {
                        (true, format!("OK · {} ms", ms))
                    } else if code == 403 {
                        (false, "403 Geo/WAF".to_string())
                    } else {
                        (false, format!("HTTP {}", code))
                    }
                }
                Err(_) => (false, "Unreachable".to_string()),
            }
        },
        async {
            let mut country: Option<String> = None;
            let mut ip: Option<String> = None;
            if let Ok(resp) = cli_trace.get("https://1.1.1.1/cdn-cgi/trace").send().await {
                if let Ok(txt) = resp.text().await {
                    for line in txt.lines() {
                        if let Some(v) = line.strip_prefix("loc=") {
                            country = Some(v.trim().to_string());
                        } else if let Some(v) = line.strip_prefix("ip=") {
                            ip = Some(v.trim().to_string());
                        }
                    }
                }
            }
            (country, ip)
        }
    );

    Ok(RegionCheckReport {
        antigravity_ok: ag_res.0,
        antigravity_detail: ag_res.1,
        gemini_ok: gem_res.0,
        gemini_detail: gem_res.1,
        codex_ok: codex_res.0,
        codex_detail: codex_res.1,
        country: trace_res.0,
        ip: trace_res.1,
    })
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
            "codex_desktop" => g
                .state
                .config
                .codex_desktop_path
                .clone()
                .or_else(|| g.state.detected_codex_desktop_path.clone()),
            "codex_cli" => g
                .state
                .config
                .codex_cli_path
                .clone()
                .or_else(|| g.state.detected_codex_cli_path.clone()),
            "codex_ide" => g
                .state
                .config
                .codex_ide_path
                .clone()
                .or_else(|| g.state.detected_codex_ide_path.clone()),
            _ => g
                .state
                .config
                .ide_path
                .clone()
                .or_else(|| g.state.detected_ide_path.clone()),
        }
    };
    let is_en = shared.is_en.load(Ordering::Relaxed);
    let title = match (is_en, target.as_str()) {
        (true, "ag2") => "Select Antigravity 2.0 (Antigravity.exe)",
        (true, "cli") => "Select Antigravity CLI (agy.exe)",
        (true, "codex_desktop") => "Select Codex Desktop (Codex.exe)",
        (true, "codex_cli") => "Select Codex CLI (codex.exe / codex.cmd)",
        (true, "codex_ide") => "Select Codex IDE (Code.exe / Cursor.exe)",
        (true, _) => "Select Antigravity IDE (Antigravity IDE.exe)",
        (false, "ag2") => "Выберите Antigravity 2.0 (Antigravity.exe)",
        (false, "cli") => "Выберите Antigravity CLI (agy.exe)",
        (false, "codex_desktop") => "Выберите Codex Desktop (Codex.exe)",
        (false, "codex_cli") => "Выберите Codex CLI (codex.exe / codex.cmd)",
        (false, "codex_ide") => "Выберите IDE для Codex (Code.exe / Cursor.exe)",
        (false, _) => "Выберите Antigravity IDE (Antigravity IDE.exe)",
    };
    let picked = tokio::task::spawn_blocking(move || {
        pick_executable_dialog(hwnd, title, initial.as_deref(), is_en)
    })
    .await
    .map_err(|e| format!("Dialog error: {}", e))?;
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

        let is_en = s.is_en.load(Ordering::Relaxed);
        show_frost_overlay(
            &app_c,
            &s,
            &target,
            if is_en { "VPN detected" } else { "Обнаружен VPN" }.into(),
            if is_en { "Switching network mode" } else { "Перехожу в другой режим" }.into(),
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
        notify_win(
            &s,
            "LunaPatcher",
            if is_en {
                "Freeze overlay & notification test completed"
            } else {
                "Тест заморозки и уведомлений выполнен"
            },
            NotifyKind::Info,
        );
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
    let (next_cfg, was_active) = {
        let g = shared.inner.lock().await;
        let mut c = g.state.config.clone();
        c.custom_doh_urls.retain(|u| u != &url);
        let active = c.best_doh_url.as_deref() == Some(&url);
        if active {
            c.best_doh_url = None;
            c.best_doh_bootstrap_ip = None;
        }
        (c, active)
    };
    save_config_bg(next_cfg).await?;
    {
        let mut g = shared.inner.lock().await;
        g.state.config.custom_doh_urls.retain(|u| u != &url);
        if g.state.config.best_doh_url.as_deref() == Some(&url) {
            g.state.config.best_doh_url = None;
            g.state.config.best_doh_bootstrap_ip = None;
        }
        push_log(&mut g, format!("Удалён пользовательский DNS: {}", url));
        emit_state(&app, &g.state);
    }
    drop(_cfg_guard);
    if was_active {
        let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
    }
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn select_best_dns(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    let url = validate_doh_url(&url)?;
    let _cfg_guard = shared.config_lock.lock().await;
    let (next_cfg, selected_host, bip) = {
        let g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Дождитесь завершения текущего запуска".into());
        }
        if !g.state.config.all_doh_urls().iter().any(|u| u == &url) {
            return Err("Указанный DNS не найден в списке провайдеров".into());
        }
        let selected_host = extract_host(&url);
        let bip = g
            .state
            .dns_results
            .iter()
            .find(|r| r.url == url)
            .and_then(|r| r.bootstrap_ip.clone());
        let mut next = g.state.config.clone();
        next.ag_transport = "smart_dns".into();
        next.best_doh_url = Some(url.clone());
        next.best_doh_bootstrap_ip = bip.clone();
        (next, selected_host, bip)
    };
    save_config_bg(next_cfg).await?;
    {
        let mut g = shared.inner.lock().await;
        g.geo_blocked_hosts.remove(&selected_host.to_lowercase());
        g.tls_failed_hosts.remove(&selected_host.to_lowercase());
        g.tls_failed_ips.clear();
        g.dns_retry_backoff_secs = 30;
        g.state.config.ag_transport = "smart_dns".into();
        g.state.config.best_doh_url = Some(url);
        g.state.config.best_doh_bootstrap_ip = bip;
        push_log(&mut g, format!("Вручную выбран приоритетный DNS: {} (режим Smart DNS)", selected_host));
    }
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
    if !matches!(new_cfg.ag_transport.as_str(), "warp" | "smart_dns") {
        new_cfg.ag_transport = "warp".into();
    }
    if !matches!(new_cfg.language.as_str(), "auto" | "en" | "ru" | "zh") {
        new_cfg.language = "auto".into();
    }
    let mut validated_fleet: Vec<String> = Vec::new();
    for raw in &new_cfg.custom_proxy_urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        parse_custom_proxy(trimmed)?;
        if !validated_fleet.iter().any(|u| u == trimmed) && validated_fleet.len() < 16 {
            validated_fleet.push(trimmed.to_string());
        }
    }
    if let Some(raw) = new_cfg.custom_proxy_url.take() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            parse_custom_proxy(trimmed)?;
            if !validated_fleet.iter().any(|u| u == trimmed) && validated_fleet.len() < 16 {
                validated_fleet.insert(0, trimmed.to_string());
            }
        }
    }
    new_cfg.custom_proxy_urls = validated_fleet;
    new_cfg.sync_custom_proxy_fields();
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
    new_cfg.codex_desktop_path = clean_path(new_cfg.codex_desktop_path, "Codex Desktop")?;
    new_cfg.codex_cli_path = clean_path(new_cfg.codex_cli_path, "Codex CLI")?;
    new_cfg.codex_ide_path = clean_path(new_cfg.codex_ide_path, "Codex IDE")?;

    let _cfg_guard = shared.config_lock.lock().await;

    let (
        prev_autostart,
        prev_wsl_compat,
        prev_smart_dns,
        prev_ag_transport,
        prev_custom_proxy,
        prev_web_ai,
        prev_mtu,
        prev_ag2_path,
        prev_ide_path,
        prev_cli_path,
        prev_cd_path,
        prev_cc_path,
        prev_ci_path,
    ) = {
        let g = shared.inner.lock().await;
        (
            g.state.config.auto_start_windows,
            g.state.config.wsl_compat,
            g.state.config.smart_dns_enabled,
            g.state.config.ag_transport.clone(),
            g.state.config.effective_custom_proxies(),
            g.state.config.web_ai_enabled,
            g.state.config.vpn_mtu,
            g.state.config.ag2_path.clone(),
            g.state.config.ide_path.clone(),
            g.state.config.cli_path.clone(),
            g.state.config.codex_desktop_path.clone(),
            g.state.config.codex_cli_path.clone(),
            g.state.config.codex_ide_path.clone(),
        )
    };

    let autostart_changed = new_cfg.auto_start_windows != prev_autostart;
    if autostart_changed {
        let enable = new_cfg.auto_start_windows;
        tokio::task::spawn_blocking(move || set_windows_autostart(enable))
            .await
            .map_err(|e| format!("Ошибка автозапуска: {}", e))??;
    }

    let wsl_changed = new_cfg.wsl_compat != prev_wsl_compat;
    let wsl_note = if wsl_changed {
        let enable = new_cfg.wsl_compat;
        let msg = tokio::task::spawn_blocking(move || configure_wsl_networking(enable))
            .await
            .map_err(|e| format!("Ошибка настройки WSL: {}", e))??;
        Some(msg)
    } else {
        None
    };

    // Merge ONLY user-editable fields into current live config inside `inner` so concurrent DoH failovers are never clobbered.
    let cfg_to_save = {
        let g = shared.inner.lock().await;
        let mut merged = g.state.config.clone();
        merged.smart_dns_enabled = new_cfg.smart_dns_enabled;
        merged.ag_transport = new_cfg.ag_transport.clone();
        merged.language = new_cfg.language.clone();
        merged.custom_proxy_urls = new_cfg.custom_proxy_urls.clone();
        merged.custom_proxy_url = new_cfg.custom_proxy_url.clone();
        merged.sync_custom_proxy_fields();
        merged.web_ai_enabled = new_cfg.web_ai_enabled;
        merged.auto_start_windows = new_cfg.auto_start_windows;
        merged.auto_patch_and_launch = new_cfg.auto_patch_and_launch;
        merged.minimize_to_tray = new_cfg.minimize_to_tray;
        merged.auto_mtu = new_cfg.auto_mtu;
        merged.vpn_mtu = new_cfg.vpn_mtu;
        merged.auto_heal = new_cfg.auto_heal;
        merged.freeze_on_network_change = new_cfg.freeze_on_network_change;
        merged.notifications_enabled = new_cfg.notifications_enabled;
        merged.wsl_compat = new_cfg.wsl_compat;
        merged.ag2_path = new_cfg.ag2_path.clone();
        merged.ide_path = new_cfg.ide_path.clone();
        merged.cli_path = new_cfg.cli_path.clone();
        merged.launch_ag2 = new_cfg.launch_ag2;
        merged.launch_ide = new_cfg.launch_ide;
        merged.launch_cli = new_cfg.launch_cli;
        merged.codex_desktop_path = new_cfg.codex_desktop_path.clone();
        merged.codex_cli_path = new_cfg.codex_cli_path.clone();
        merged.codex_ide_path = new_cfg.codex_ide_path.clone();
        merged.launch_codex_desktop = new_cfg.launch_codex_desktop;
        merged.launch_codex_cli = new_cfg.launch_codex_cli;
        merged.launch_codex_ide = new_cfg.launch_codex_ide;
        merged
    };

    if let Err(e) = save_config_bg(cfg_to_save.clone()).await {
        if autostart_changed {
            let _ = tokio::task::spawn_blocking(move || set_windows_autostart(prev_autostart)).await;
        }
        if wsl_changed {
            let _ = tokio::task::spawn_blocking(move || configure_wsl_networking(prev_wsl_compat)).await;
        }
        return Err(e);
    }

    let eff_lang = resolve_effective_language(&cfg_to_save.language, shared.detected_lang);
    let is_en_now = eff_lang != "ru";
    shared.is_en.store(is_en_now, Ordering::Relaxed);
    if let Some(items) = shared.tray_items.get() {
        apply_tray_language(items, eff_lang);
    }

    shared
        .minimize_to_tray
        .store(cfg_to_save.minimize_to_tray, Ordering::Relaxed);
    shared
        .notifications_enabled
        .store(cfg_to_save.notifications_enabled, Ordering::Relaxed);

    let smart_dns_changed = cfg_to_save.smart_dns_enabled != prev_smart_dns;
    let transport_changed = cfg_to_save.ag_transport != prev_ag_transport;
    let custom_proxy_changed = cfg_to_save.effective_custom_proxies() != prev_custom_proxy;
    let web_ai_changed = cfg_to_save.web_ai_enabled != prev_web_ai;
    let mtu_changed = cfg_to_save.vpn_mtu != prev_mtu && cfg_to_save.auto_mtu;
    let new_mtu = cfg_to_save.vpn_mtu;
    let paths_changed = cfg_to_save.ag2_path != prev_ag2_path
        || cfg_to_save.ide_path != prev_ide_path
        || cfg_to_save.cli_path != prev_cli_path;
    let codex_paths_changed = cfg_to_save.codex_desktop_path != prev_cd_path
        || cfg_to_save.codex_cli_path != prev_cc_path
        || cfg_to_save.codex_ide_path != prev_ci_path;

    {
        let mut g = shared.inner.lock().await;
        // Re-preserve backend-managed DNS fields once more in case a failover committed during `save_config_bg`.
        let mut final_cfg = cfg_to_save;
        final_cfg.best_doh_url = g.state.config.best_doh_url.clone();
        final_cfg.best_doh_bootstrap_ip = g.state.config.best_doh_bootstrap_ip.clone();
        final_cfg.cached_sni_proxy_ips = g.state.config.cached_sni_proxy_ips.clone();
        final_cfg.custom_doh_urls = g.state.config.custom_doh_urls.clone();
        g.state.effective_language = eff_lang.to_string();
        g.state.config = final_cfg;
        if paths_changed {
            g.state.patch_status = "Не проверено".into();
        }
        if let Some(msg) = wsl_note {
            push_log(&mut g, format!("[WSL] {}", msg));
        } else {
            push_log(&mut g, "Настройки сохранены");
        }
        emit_state(&app, &g.state);
    }
    drop(_cfg_guard);

    if paths_changed || codex_paths_changed {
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

    if transport_changed || custom_proxy_changed {
        let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
        let _ = tokio::task::spawn_blocking(|| {
            flush_dns_cache();
            reset_all_antigravity_external_tcp()
        })
        .await;
    } else if smart_dns_changed {
        let (smart_dns_live, warp_or_custom_active) = {
            let g = shared.inner.lock().await;
            (
                g.state.config.smart_dns_enabled,
                g.state.config.ag_transport == "warp" || !g.state.config.effective_custom_proxies().is_empty(),
            )
        };
        if !smart_dns_live {
            if warp_or_custom_active {
                let mut g = shared.inner.lock().await;
                push_log(&mut g, "Резервный Smart DNS отключён (WARP / свой прокси продолжает работу)");
                emit_state(&app, &g.state);
            } else {
                let _net_guard = shared.net_lock.lock().await;
                let still_off = {
                    let g = shared.inner.lock().await;
                    !g.state.config.smart_dns_enabled
                        && g.state.config.ag_transport == "smart_dns"
                        && g.state.config.effective_custom_proxies().is_empty()
                };
                if still_off {
                    stop_relay_async(shared.inner()).await;
                    let mut g = shared.inner.lock().await;
                    g.state.ag_proxy_port = None;
                    g.state.last_dns_error = None;
                    if !g.state.network_mode.starts_with("VPN") {
                        g.state.network_mode = "Выключен (Smart DNS откл.)".into();
                    }
                    push_log(&mut g, "Smart DNS остановлен и NRPT-правила очищены");
                    emit_state(&app, &g.state);
                }
            }
        } else if !warp_or_custom_active {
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
        let proxy_needed = g.state.config.web_ai_enabled
            || g.state.config.ag_transport == "warp"
            || !g.state.config.effective_custom_proxies().is_empty();
        (
            proxy_needed && g.last_vpn_key.is_empty() && (g.web_proxy.is_none() || dead),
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
    let gem_failed = results
        .iter()
        .any(|r| matches!(r.id.as_str(), "gemini" | "stitch" | "aistudio") && !r.ok);
    let nb_failed = results.iter().any(|r| r.id == "notebooklm" && !r.ok);
    let web_failed = results
        .iter()
        .any(|r| !matches!(r.id.as_str(), "gemini" | "stitch" | "aistudio" | "notebooklm") && !r.ok);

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
            antigravity: cur.antigravity,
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
    "aistudio.google.com",
    "notebook.google.com",
    "notebooklm.google.com",
    "stitch.google.com",
    "flow.google.com",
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
    mark_freeze_shutdown();
    resume_all_antigravity_processes();
    stop_network_interface_watcher();
    remove_nrpt_rules();
    remove_system_pac();
    kill_orphaned_usque();
}

fn trigger_clean_exit(app: AppHandle, shared: AppState) {
    if shared.exiting.swap(true, Ordering::SeqCst) {
        return;
    }
    // Block any concurrent freeze immediately before resuming.
    mark_freeze_shutdown();
    tauri::async_runtime::spawn(async move {
        let _ = tokio::task::spawn_blocking(|| {
            resume_all_antigravity_processes();
            stop_network_interface_watcher();
        })
        .await;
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
        // Wait briefly for any in-flight freeze/net/proxy transitions to exit cleanly.
        let _freeze_guard = tokio::time::timeout(Duration::from_millis(1000), shared.freeze_lock.lock()).await;
        let _net_guard = tokio::time::timeout(Duration::from_millis(1500), shared.net_lock.lock()).await;
        let wp_guard = tokio::time::timeout(Duration::from_millis(1500), shared.web_proxy_lock.lock()).await;
        stop_relay_async(&shared).await;
        if wp_guard.is_ok() {
            stop_web_proxy_locked(None, &shared).await;
        } else {
            let _ = tokio::task::spawn_blocking(|| {
                remove_system_pac();
                kill_orphaned_usque();
            })
            .await;
        }
        // Final guaranteed resume right before exit so no process is ever left suspended.
        let _ = tokio::task::spawn_blocking(resume_all_antigravity_processes).await;
        app.exit(0);
    });
}

fn main() {
    let Some(_single_instance) = acquire_single_instance() else {
        return;
    };

    install_panic_resume_hook(shutdown_emergency_cleanup);
    resume_all_antigravity_processes();
    std::thread::spawn(cleanup_stale_update_files);

    let cfg = AppConfig::load();
    let detected_lang = detect_system_language();
    let init_eff_lang = resolve_effective_language(&cfg.language, detected_lang);
    let init_is_en = init_eff_lang != "ru";
    let disk_meta_cache = load_meta_cache();
    let auto_on_boot = cfg.auto_patch_and_launch;
    let init_minimize = cfg.minimize_to_tray;
    let init_notify = cfg.notifications_enabled;
    let is_autostart_arg = std::env::args().any(|a| a == "--autostart");

    let (doh_fail_tx, mut doh_fail_rx) = mpsc::unbounded_channel::<String>();
    let (net_change_tx, mut net_change_rx) = mpsc::unbounded_channel::<()>();

    let init_state = UiState {
        app_version: APP_VERSION.to_string(),
        detected_language: detected_lang.to_string(),
        effective_language: init_eff_lang.to_string(),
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
        ag_proxy_port: None,
        active_dns: None,
        last_dns_error: None,
        last_auto_heal: None,
        retry_prompt: None,
        log_diagnostic: None,
        detected_ag2_path: None,
        detected_ide_path: None,
        detected_cli_path: None,
        ag2_path_valid: false,
        ide_path_valid: false,
        cli_path_valid: false,
        codex_running: false,
        codex_last_response_at: None,
        codex_last_response_ms: None,
        codex_proxy_port: None,
        detected_codex_desktop_path: None,
        detected_codex_cli_path: None,
        detected_codex_ide_path: None,
        codex_desktop_path_valid: false,
        codex_cli_path_valid: false,
        codex_ide_path_valid: false,
        health: HealthReport::default(),
        dns_results: Vec::new(),
        logs: vec![if init_is_en {
            "LunaPatcher is ready".into()
        } else {
            "LunaPatcher готов к работе".into()
        }],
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
            last_gemini_heal_check: None,
            last_ag_warp_check: None,
            last_codex_warp_check: None,
            last_patch_watch_check: None,
            last_diag_kind: None,
            last_diag_overlay_at: None,
            log_diagnostic_set_at: None,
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
        detected_lang,
        is_en: AtomicBool::new(init_is_en),
        tray_items: OnceLock::new(),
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
            let tray_lang = init_eff_lang;
            let show_i = MenuItem::with_id(
                app,
                "show",
                match tray_lang {
                    "zh" => "打开 LunaPatcher",
                    "ru" => "Открыть LunaPatcher",
                    _ => "Open LunaPatcher",
                },
                true,
                None::<&str>,
            )?;
            let launch_i = MenuItem::with_id(
                app,
                "launch",
                match tray_lang {
                    "zh" => "启动 Antigravity",
                    "ru" => "Запустить Antigravity",
                    _ => "Launch Antigravity",
                },
                true,
                None::<&str>,
            )?;
            let launch_codex_i = MenuItem::with_id(
                app,
                "launch_codex",
                match tray_lang {
                    "zh" => "启动 Codex",
                    "ru" => "Запустить Codex",
                    _ => "Launch Codex",
                },
                true,
                None::<&str>,
            )?;
            let rotate_i = MenuItem::with_id(
                app,
                "rotate_node",
                match tray_lang {
                    "zh" => "切换节点",
                    "ru" => "Сменить узел",
                    _ => "Switch node",
                },
                true,
                None::<&str>,
            )?;
            let tg_i = MenuItem::with_id(app, "telegram", "Telegram (@LunaPatcherAG)", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(
                app,
                "quit",
                match tray_lang {
                    "zh" => "退出（清理 NRPT/PAC）",
                    "ru" => "Выход (очистить NRPT)",
                    _ => "Exit (clean NRPT/PAC)",
                },
                true,
                None::<&str>,
            )?;
            let menu = Menu::with_items(app, &[&show_i, &launch_i, &launch_codex_i, &rotate_i, &tg_i, &quit_i])?;
            let _ = shared_for_setup.tray_items.set(TrayMenuItems {
                show: show_i,
                launch: launch_i,
                launch_codex: launch_codex_i,
                rotate_node: rotate_i,
                quit: quit_i,
            });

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
                    "launch_codex" => {
                        let a = app.clone();
                        let s = s_tray.clone();
                        tauri::async_runtime::spawn(async move {
                            let can_launch = {
                                let mut g = s.inner.lock().await;
                                if g.state.running_task || !g.state.config.has_codex_launch_target() {
                                    false
                                } else {
                                    g.state.running_task = true;
                                    g.state.task_label = "Подготовка сети для Codex...".into();
                                    emit_state(&a, &g.state);
                                    true
                                }
                            };
                            if can_launch {
                                run_codex_launch(&a, &s).await;
                            } else {
                                restore_main_window(&a);
                            }
                        });
                    }
                    "rotate_node" => {
                        let a = app.clone();
                        let s = s_tray.clone();
                        tauri::async_runtime::spawn(async move {
                            let _ = rotate_node_impl(&a, &s, true).await;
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

                let (has_target, start_proxy_on_boot) = {
                    let g = s_boot.inner.lock().await;
                    (
                        g.state.config.has_launch_target(),
                        g.state.config.web_ai_enabled
                            || g.state.config.ag_transport == "warp"
                            || g.state.config.custom_proxy_url.is_some(),
                    )
                };
                if start_proxy_on_boot {
                    let app_w = app_handle.clone();
                    let s_w = s_boot.clone();
                    tokio::spawn(async move {
                        sync_web_proxy(&app_w, &s_w).await;
                    });
                }
                if auto_on_boot && has_target {
                    run_full_launch(&app_handle, &s_boot, false).await;
                }

                // Lightweight 2s process monitor: detects Antigravity/Codex open & full close almost instantly.
                let app_proc = app_handle.clone();
                let s_proc = s_boot.clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        if s_proc.exiting.load(Ordering::SeqCst) {
                            break;
                        }
                        let (gui_ok, cli_ok, ls_ok, codex_ok) =
                            tokio::task::spawn_blocking(detect_running_clients)
                                .await
                                .unwrap_or((false, false, false, false));
                        let ag_any = gui_ok || cli_ok;
                        let mut g = s_proc.inner.lock().await;
                        if g.state.running_task {
                            continue;
                        }
                        if g.state.ag_running != ag_any
                            || g.state.ls_running != ls_ok
                            || g.state.codex_running != codex_ok
                        {
                            g.state.ag_running = ag_any;
                            g.state.ls_running = ls_ok;
                            g.state.codex_running = codex_ok;
                            if !ag_any && g.state.retry_prompt.is_some() {
                                g.state.retry_prompt = None;
                                g.retry_prompt_set_at = None;
                            }
                            if !ag_any && g.state.log_diagnostic.is_some() {
                                g.state.log_diagnostic = None;
                                g.log_diagnostic_set_at = None;
                            }
                            emit_state(&app_proc, &g.state);
                        }
                    }
                });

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
            launch_codex,
            apply_patches_now,
            benchmark_dns_now,
            repair_dns_now,
            rotate_node_now,
            add_custom_proxies,
            remove_custom_proxy,
            select_custom_proxy,
            probe_custom_proxies_now,
            dismiss_log_diagnostic,
            check_google_region_now,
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
