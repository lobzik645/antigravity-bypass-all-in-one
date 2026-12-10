#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod freeze;
mod network;
mod patcher;
mod syswin;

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
    apply_nrpt_rules, benchmark_all_doh, build_doh_client, check_external_geo, clean_stale_proxy,
    detect_active_vpn, extract_host, flush_dns_cache, has_basic_internet, has_gpo_nrpt_override,
    next_lower_mtu, optimize_tun_mtu, probe_antigravity_endpoint, probe_direct_sni_fallbacks,
    probe_oauth_sni_fallback, probe_oauth_tls, probe_single_doh, probe_web_ai_services,
    probe_web_ai_sni_fallback, remove_nrpt_rules, start_doh_relay, summarize_dns_failures,
    DnsProbeItem, DohRelayHandle, RelayProxyOverride, WebAiProbeItem,
};
use patcher::{
    ensure_patches_with_paths, find_ag_files_with_paths, is_antigravity_running, kill_antigravity,
    launch_antigravity_targets, open_url_unelevated,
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
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime};
use syswin::{
    check_system_health, ensure_dnscache_running, install_shutdown_hook, pick_executable_dialog,
    send_windows_notification, HealthReport, NotifyKind,
};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinSet;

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
    pub active_dns: Option<String>,
    pub last_dns_error: Option<String>,
    pub last_auto_heal: Option<String>,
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
    last_route_switch_at: Option<Instant>,
    geo_blocked_hosts: HashSet<String>,
    tls_failed_hosts: HashSet<String>,
}

struct AppContext {
    inner: Mutex<SharedInner>,
    net_lock: Mutex<()>,
    freeze_lock: Mutex<()>,
    patch_lock: Mutex<()>,
    doh_fail_tx: UnboundedSender<String>,
    minimize_to_tray: AtomicBool,
    notifications_enabled: AtomicBool,
    exiting: AtomicBool,
    overlay_gen: AtomicU64,
    overlay_payload: StdMutex<FreezeOverlayPayload>,
    main_hwnd: AtomicIsize,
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
            let _ = w.eval(&format!(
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

    files.sort_by(|a, b| b.0.cmp(&a.0));
    files
}

fn seed_existing_log_cursors(cursor: &mut HashMap<PathBuf, u64>) {
    for (_, path) in collect_all_ag_log_files().into_iter().take(16) {
        if let Ok(meta) = fs::metadata(&path) {
            cursor.insert(path, meta.len());
        }
    }
}

fn relay_override_from_probe(
    probe: &DnsProbeItem,
    direct_sni_only: bool,
    web_ai_enabled: bool,
) -> RelayProxyOverride {
    let proxy_ip = probe.ip.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok());
    let rewrite_oauth_direct =
        proxy_ip.is_some() && (direct_sni_only || probe.sni_oauth_rewrite || probe.oauth_proxied);
    RelayProxyOverride {
        proxy_ip,
        oauth_proxy_ip: if rewrite_oauth_direct { proxy_ip } else { None },
        web_ai_proxy_ip: None,
        rewrite_ai_direct: proxy_ip.is_some()
            && (direct_sni_only || probe.sni_ai_rewrite || probe.ai_full_coverage),
        rewrite_oauth_direct,
        direct_sni_only,
        http1_only: probe.http1_only,
        web_ai_enabled,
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
        stop_relay_async(shared).await;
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
                    chosen_override = relay_override_from_probe(&winner, false, web_ai_enabled);
                    let mut g = shared.inner.lock().await;
                    g.state.config.best_doh_url = Some(winner.url.clone());
                    g.state.config.best_doh_bootstrap_ip = winner.bootstrap_ip.clone();
                    update_cached_sni_ips(&mut g.state.config, std::slice::from_ref(&winner));
                    let _ = g.state.config.save();
                    push_log(
                        &mut g,
                        format!(
                            "[Failover] Резервный DNS проверен по HTTPS: {} ({})",
                            winner.host, winner.reason
                        ),
                    );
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
                        chosen_override = relay_override_from_probe(&probe, false, web_ai_enabled);
                        let mut g = shared.inner.lock().await;
                        if g.state.config.best_doh_bootstrap_ip != chosen_bootstrap_ip {
                            g.state.config.best_doh_bootstrap_ip = chosen_bootstrap_ip.clone();
                        }
                        update_cached_sni_ips(&mut g.state.config, std::slice::from_ref(&probe));
                        let _ = g.state.config.save();
                        push_log(
                            &mut g,
                            format!("Запомненный DNS прошёл HTTPS-проверку: {} ({})", probe.host, probe.reason),
                        );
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
            chosen_override = relay_override_from_probe(&w, is_direct_sni, web_ai_enabled);
            if !is_direct_sni {
                g.state.config.best_doh_url = Some(w.url.clone());
                g.state.config.best_doh_bootstrap_ip = w.bootstrap_ip.clone();
            }
            let _ = g.state.config.save();
            push_log(&mut g, format!("Выбран лучший маршрут: {} ({})", w.host, w.reason));
        }
        emit_state(app, &g.state);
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

        // Split-proxy verification (runs in parallel, ~0.4-0.8s):
        // 1) If primary Smart DNS doesn't proxy `www.googleapis.com`, attach a dedicated verified OAuth SNI IP
        //    so first-launch `Get "https://www.googleapis.com/oauth2/v2/userinfo": TLS handshake timeout` NEVER happens!
        // 2) If Web AI is ON, verify primary IP or pick a dedicated Web AI SNI IP that passes ALL 6 Web AI services
        //    (ChatGPT, Claude, Gemini, NotebookLM, Grok, Copilot).
        let need_oauth_rescue = chosen_override.oauth_proxy_ip.is_none();
        let pref_web_ip = chosen_override.proxy_ip;
        let (oauth_rescue, web_ai_ip) = tokio::join!(
            async {
                if need_oauth_rescue {
                    probe_oauth_sni_fallback().await
                } else {
                    None
                }
            },
            async {
                if web_ai_enabled {
                    probe_web_ai_sni_fallback(pref_web_ip).await
                } else {
                    None
                }
            }
        );
        if let Some(oip) = oauth_rescue {
            chosen_override.oauth_proxy_ip = Some(oip);
            chosen_override.rewrite_oauth_direct = true;
        }
        if let Some(wip) = web_ai_ip {
            chosen_override.web_ai_proxy_ip = Some(wip);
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
                    let web_tag = if web_ai_enabled {
                        if let Some(wip) = chosen_override.web_ai_proxy_ip {
                            if Some(wip) != chosen_override.proxy_ip {
                                format!(" + Веб-ИИ ({})", wip)
                            } else {
                                " + Веб-ИИ".to_string()
                            }
                        } else {
                            " + Веб-ИИ".to_string()
                        }
                    } else {
                        String::new()
                    };
                    let oauth_tag = match (chosen_override.oauth_proxy_ip, chosen_override.proxy_ip) {
                        (Some(oip), Some(pip)) if oip != pip => format!(" + OAuth-SNI ({})", oip),
                        _ => String::new(),
                    };
                    push_log(
                        &mut g,
                        format!(
                            "Локальный DNS-релей запущен на {}:53 -> {} ({}{}{})",
                            bind, host, sni_tag, oauth_tag, web_tag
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
        SwitchReason::DnsFailed(bad) => {
            if !relay_now
                || !last_vpn_key.is_empty()
                || !active_dns_now
                    .as_deref()
                    .map(|a| a.eq_ignore_ascii_case(bad))
                    .unwrap_or(false)
            {
                return ("Уже переключено".into(), false);
            }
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
        if reset_n > 0 {
            let mut g = shared.inner.lock().await;
            push_log(&mut g, format!("[Net] Сброшено зависших TCP-сокетов: {}", reset_n));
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
    // Never pass await_geo=true while frozen (external IP check runs asynchronously after unfreeze).
    let (tx, rx) = oneshot::channel::<(String, bool)>();
    let app_route = app.clone();
    let shared_route = shared.clone();
    let excl_route = exclude_owned.clone();
    tokio::spawn(async move {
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
    // 1) Flush OS DNS cache
    // 2) Reset all stale EXTERNAL TCP sockets (SetTcpEntry DELETE_TCB, preserving 127.0.0.1 IPC!)
    // 3) Resume Antigravity processes & nudge window awake -> 0ms lag, fresh TLS sockets immediately!
    let target_hwnd = target_win.map(|t| t.hwnd).unwrap_or(0);
    let frozen_pids = guard.all_pids();
    let reset_count = tokio::task::spawn_blocking(move || {
        flush_dns_cache();
        let n = reset_external_tcp_connections(&frozen_pids);
        guard.resume_now();
        nudge_window_awake(target_hwnd);
        n
    })
    .await
    .unwrap_or(0);

    if target_win.is_some() {
        fade_and_hide_overlay_async(app.clone(), shared.clone());
    }

    {
        let mut g = shared.inner.lock().await;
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

    if !timed_out {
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
async fn run_full_launch(app: &AppHandle, shared: &AppState) {
    let (launch_ag2, launch_ide, launch_cli, ag2_path, ide_path, cli_path) = {
        let mut g = shared.inner.lock().await;
        if g.state.running_task {
            return;
        }
        if !g.state.config.has_launch_target() {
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

    let net_fut = setup_network_route(app, shared, false, false, None, false);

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
                    let mut g = shared.inner.lock().await;
                    g.state.config.vpn_mtu = lower;
                    let _ = g.state.config.save();
                    push_log(&mut g, format!("[Auto-Heal] TLS timeout на VPN — понижен MTU до {}", lower));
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

    // Smart DNS mode (no VPN): switch to a different verified DoH server + reset sockets + verify BOTH endpoints.
    if smart_dns_enabled {
        if let Some(ref bad_h) = active_dns {
            shared.inner.lock().await.tls_failed_hosts.insert(bad_h.to_lowercase());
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
            let retry_ok = g
                .last_dns_retry
                .map(|t| t.elapsed() >= Duration::from_secs(30))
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

            let (mut cursor_snap, mut seeded, started_at) = {
                let g = shared.inner.lock().await;
                (g.last_log_cursor.clone(), g.log_cursor_seeded, g.app_started_at)
            };
            let (err_kind, next_cursor, next_seeded) = tokio::task::spawn_blocking(move || {
                let k = scan_ag_logs_for_errors(&mut cursor_snap, &mut seeded, started_at);
                (k, cursor_snap, seeded)
            })
            .await
            .unwrap_or((None, HashMap::new(), true));
            {
                let mut g = shared.inner.lock().await;
                g.last_log_cursor = next_cursor;
                g.log_cursor_seeded = next_seeded;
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
                        } else if smart_dns_enabled && g.relay.is_some() {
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
                                    let _ = g.state.config.save();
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
                {
                    shared.inner.lock().await.last_dns_retry = Some(Instant::now());
                }
                let _ = setup_network_route(&app, &shared, false, false, None, true).await;
                let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
            } else if need_ping_failover && fresh_relay && fresh_vpn_key.is_empty() {
                let bad = fresh_active_dns.unwrap_or_else(|| "Smart DNS".into());
                let _ = switch_network_with_freeze(&app, &shared, SwitchReason::DnsFailed(bad), false).await;
            } else if need_tls_heal {
                if let Some(msg) = heal_tls_timeout(&app, &shared).await {
                    heal_note = Some(msg);
                }
            } else if need_geo_reprobe && fresh_vpn_key.is_empty() {
                let _ = switch_network_with_freeze(&app, &shared, SwitchReason::GeoBlocked(fresh_active_dns), false).await;
            }
        }

        if need_restart && ag_any {
            let (can_restart, l_ag2, l_ide, l_cli, ag2_p, ide_p, cli_p) = {
                let mut g = shared.inner.lock().await;
                let ok = g
                    .last_auto_restart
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

/// Checks GitHub Releases for a newer LunaPatcher build.
/// Requires at least one `.exe` release asset so legacy `.bat` releases (v4.0/v5.0) never falsely trigger!
async fn fetch_github_latest_update() -> Option<UpdateInfo> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .local_address(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;
    let resp = client
        .get(GITHUB_RELEASES_API)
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
        .unwrap_or(GITHUB_RELEASES_WEB)
        .to_string();

    let latest_ver = parse_semver(&tag)?;
    let current_ver = parse_semver(APP_VERSION).unwrap_or((1, 0, 0));
    if latest_ver <= current_ver {
        return None;
    }

    // Require an `.exe` release asset (preferring NSIS `*setup*.exe`, then standalone `LunaPatcher*.exe`).
    let assets = val.get("assets").and_then(|v| v.as_array())?;
    let mut best_setup: Option<(String, String)> = None;
    let mut best_exe: Option<(String, String)> = None;
    for a in assets {
        let Some(name) = a.get("name").and_then(|v| v.as_str()) else { continue };
        let Some(dl) = a.get("browser_download_url").and_then(|v| v.as_str()) else { continue };
        let low = name.to_lowercase();
        if !low.ends_with(".exe") {
            continue;
        }
        if low.contains("setup") || low.contains("installer") {
            best_setup = Some((name.to_string(), dl.to_string()));
            break;
        } else if best_exe.is_none() || low.contains("lunapatcher") {
            best_exe = Some((name.to_string(), dl.to_string()));
        }
    }

    let (asset_name, download_url, is_installer) = if let Some((n, u)) = best_setup {
        (Some(n), Some(u), true)
    } else if let Some((n, u)) = best_exe {
        (Some(n), Some(u), false)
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
        let Some(ref dl_url) = info.download_url else {
            return Err("Нет прямой ссылки на файл".into());
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .local_address(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| format!("HTTP client error: {}", e))?;
        let resp = client
            .get(dl_url)
            .header("User-Agent", format!("LunaPatcher/{}", APP_VERSION))
            .send()
            .await
            .map_err(|e| format!("Ошибка загрузки: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!("GitHub вернул HTTP {}", resp.status().as_u16()));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Ошибка чтения файла: {}", e))?;
        if bytes.len() < 1024 || &bytes[..2] != b"MZ" {
            return Err("Скачанный файл не является корректным Windows .exe".into());
        }
        let safe_ver: String = info
            .version
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
            .collect();
        let file_name = if info.is_installer {
            format!("LunaPatcher_setup_{}.exe", safe_ver)
        } else {
            format!("LunaPatcher_update_{}.exe", safe_ver)
        };
        let dest = std::env::temp_dir().join(file_name);
        fs::write(&dest, &bytes).map_err(|e| format!("Не удалось сохранить файл: {}", e))?;
        Ok(dest)
    }
    .await;

    match dl_result {
        Ok(downloaded_path) => {
            if info.is_installer {
                let path_c = downloaded_path.clone();
                let spawn_res = tokio::task::spawn_blocking(move || {
                    std::process::Command::new(&path_c)
                        .spawn()
                        .map_err(|e| format!("Не удалось запустить установщик: {}", e))
                })
                .await
                .map_err(|e| format!("Ошибка задачи: {}", e))?;

                if let Err(e) = spawn_res {
                    let mut g = shared.inner.lock().await;
                    g.state.updating_app = false;
                    push_log(&mut g, format!("[Update] {}", e));
                    emit_state(&app, &g.state);
                    return Err(e);
                }
            } else {
                // Standalone .exe replacement via brief detached cmd handoff after clean exit.
                let cur_exe = std::env::current_exe()
                    .map_err(|e| format!("Не удалось определить путь к exe: {}", e))?;
                let src_s = downloaded_path.display().to_string();
                let dst_s = cur_exe.display().to_string();
                let script = format!(
                    "ping 127.0.0.1 -n 3 >nul & copy /Y \"{}\" \"{}\" >nul & start \"\" \"{}\"",
                    src_s, dst_s, dst_s
                );
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                std::process::Command::new("cmd.exe")
                    .args(["/C", &script])
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .map_err(|e| format!("Не удалось запустить замену exe: {}", e))?;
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
        let g = shared.inner.lock().await;
        if g.state.running_task {
            return Err("Запуск уже выполняется".into());
        }
        if !g.state.config.has_launch_target() {
            return Err("Сначала выберите Antigravity 2.0, IDE или CLI во вкладке «Antigravity»".into());
        }
    }
    let s = shared.inner().clone();
    tokio::spawn(async move {
        run_full_launch(&app, &s).await;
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
        g.state.network_mode = "Починка DNS...".into();
        g.state.last_dns_error = None;
        g.state.config.best_doh_url = None;
        g.state.config.best_doh_bootstrap_ip = None;
        let _ = g.state.config.save();
        push_log(&mut g, "[Починка DNS] Запуск комплексного восстановления DNS...");
        emit_state(&app, &g.state);
    }

    stop_relay_async(shared.inner()).await;

    let (dnscache_res, proxy_fixes, reset_n) = tokio::task::spawn_blocking(|| {
        let dns_svc = ensure_dnscache_running();
        remove_nrpt_rules();
        let fixes = clean_stale_proxy();
        flush_dns_cache();
        let n = reset_all_antigravity_external_tcp();
        (dns_svc, fixes, n)
    })
    .await
    .unwrap_or_else(|e| (Err(format!("Ошибка задачи: {}", e)), Vec::new(), 0));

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

#[tauri::command]
async fn add_custom_dns(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    let clean = url.trim().to_string();
    if !clean.starts_with("https://") {
        return Err("Укажите DoH URL, начинающийся с https:// (например https://dns.dagami.ru/dns-query)".into());
    }
    let mut g = shared.inner.lock().await;
    if !g.state.config.custom_doh_urls.contains(&clean) {
        g.state.config.custom_doh_urls.push(clean.clone());
        g.state.config.save()?;
        push_log(&mut g, format!("Добавлен пользовательский DNS: {}", clean));
    }
    emit_state(&app, &g.state);
    Ok(g.state.clone())
}

#[tauri::command]
async fn remove_custom_dns(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    let mut g = shared.inner.lock().await;
    g.state.config.custom_doh_urls.retain(|u| u != &url);
    if g.state.config.best_doh_url.as_deref() == Some(&url) {
        g.state.config.best_doh_url = None;
        g.state.config.best_doh_bootstrap_ip = None;
    }
    g.state.config.save()?;
    push_log(&mut g, format!("Удалён пользовательский DNS: {}", url));
    emit_state(&app, &g.state);
    Ok(g.state.clone())
}

#[tauri::command]
async fn select_best_dns(app: AppHandle, shared: State<'_, AppState>, url: String) -> Result<UiState, String> {
    {
        let mut g = shared.inner.lock().await;
        let selected_host = extract_host(&url);
        g.geo_blocked_hosts.remove(&selected_host.to_lowercase());
        g.tls_failed_hosts.remove(&selected_host.to_lowercase());
        let bip = g
            .state
            .dns_results
            .iter()
            .find(|r| r.url == url)
            .and_then(|r| r.bootstrap_ip.clone());
        g.state.config.best_doh_url = Some(url.clone());
        g.state.config.best_doh_bootstrap_ip = bip;
        g.state.config.save()?;
        push_log(&mut g, format!("Вручную выбран приоритетный DNS: {}", selected_host));
    }
    let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
    let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn update_config(app: AppHandle, shared: State<'_, AppState>, mut new_cfg: AppConfig) -> Result<UiState, String> {
    if !matches!(new_cfg.vpn_mtu, 1280 | 1380 | 1420) {
        new_cfg.vpn_mtu = 1380;
    }
    let clean_opt = |v: Option<String>| {
        v.map(|s| s.trim().trim_matches('"').to_string())
            .filter(|s| !s.is_empty())
    };
    new_cfg.ag2_path = clean_opt(new_cfg.ag2_path);
    new_cfg.ide_path = clean_opt(new_cfg.ide_path);
    new_cfg.cli_path = clean_opt(new_cfg.cli_path);

    let (
        prev_autostart,
        prev_smart_dns,
        prev_web_ai,
        prev_mtu,
        prev_ag2_path,
        prev_ide_path,
        prev_cli_path,
        cur_best_doh,
        cur_best_bip,
        cur_cached_sni,
        cur_custom_doh,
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
            g.state.config.best_doh_url.clone(),
            g.state.config.best_doh_bootstrap_ip.clone(),
            g.state.config.cached_sni_proxy_ips.clone(),
            g.state.config.custom_doh_urls.clone(),
        )
    };

    // Preserve backend-managed DNS fields so toggling settings never clobbers a concurrent DoH failover!
    new_cfg.best_doh_url = cur_best_doh;
    new_cfg.best_doh_bootstrap_ip = cur_best_bip;
    new_cfg.cached_sni_proxy_ips = cur_cached_sni;
    new_cfg.custom_doh_urls = cur_custom_doh;

    if new_cfg.auto_start_windows != prev_autostart {
        let enable = new_cfg.auto_start_windows;
        tokio::task::spawn_blocking(move || set_windows_autostart(enable))
            .await
            .map_err(|e| format!("Ошибка автозапуска: {}", e))??;
    }

    let cfg_to_save = new_cfg.clone();
    tokio::task::spawn_blocking(move || cfg_to_save.save())
        .await
        .map_err(|e| format!("Ошибка сохранения: {}", e))??;

    shared
        .minimize_to_tray
        .store(new_cfg.minimize_to_tray, Ordering::Relaxed);
    shared
        .notifications_enabled
        .store(new_cfg.notifications_enabled, Ordering::Relaxed);

    let smart_dns_changed = new_cfg.smart_dns_enabled != prev_smart_dns;
    let smart_dns_now = new_cfg.smart_dns_enabled;
    let web_ai_changed = new_cfg.web_ai_enabled != prev_web_ai;
    let web_ai_now = new_cfg.web_ai_enabled;
    let mtu_changed = new_cfg.vpn_mtu != prev_mtu && new_cfg.auto_mtu;
    let new_mtu = new_cfg.vpn_mtu;
    let paths_changed = new_cfg.ag2_path != prev_ag2_path
        || new_cfg.ide_path != prev_ide_path
        || new_cfg.cli_path != prev_cli_path;

    {
        let mut g = shared.inner.lock().await;
        g.state.config = new_cfg;
        if paths_changed {
            g.state.patch_status = "Не проверено".into();
        }
        push_log(&mut g, "Настройки сохранены");
        emit_state(&app, &g.state);
    }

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
        if !smart_dns_now {
            let _net_guard = shared.net_lock.lock().await;
            stop_relay_async(shared.inner()).await;
            let mut g = shared.inner.lock().await;
            g.state.last_dns_error = None;
            if !g.state.network_mode.starts_with("VPN") {
                g.state.network_mode = "Выключен (Smart DNS откл.)".into();
            }
            push_log(&mut g, "Smart DNS остановлен и NRPT-правила очищены");
            emit_state(&app, &g.state);
        } else {
            let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
            let _ = tokio::task::spawn_blocking(reset_all_antigravity_external_tcp).await;
        }
    } else if web_ai_changed && smart_dns_now {
        let (relay_bind, vpn_active) = {
            let g = shared.inner.lock().await;
            (
                g.relay.as_ref().map(|r| r.bind_ip.clone()),
                !g.last_vpn_key.is_empty(),
            )
        };
        if web_ai_now && !vpn_active {
            // Re-run zero-gap relay setup so `web_ai_proxy_ip` is verified & attached immediately!
            let _ = setup_network_route(&app, shared.inner(), false, false, None, true).await;
            let mut g = shared.inner.lock().await;
            push_log(
                &mut g,
                "Обход Веб-ИИ включён (ChatGPT, Claude, Gemini, NotebookLM, Grok, Copilot)",
            );
            emit_state(&app, &g.state);
        } else if !web_ai_now {
            if let Some(bind_ip) = relay_bind {
                let _net_guard = shared.net_lock.lock().await;
                let res = tokio::task::spawn_blocking(move || apply_nrpt_rules(&bind_ip, false))
                    .await
                    .unwrap_or_else(|e| Err(format!("NRPT task error: {}", e)));
                let mut g = shared.inner.lock().await;
                match res {
                    Ok(()) => push_log(
                        &mut g,
                        "Обход Веб-ИИ отключён (NRPT оставлен только для Antigravity / Google AI)",
                    ),
                    Err(e) => push_log(&mut g, format!("Ошибка обновления NRPT для Веб-ИИ: {}", e)),
                }
                emit_state(&app, &g.state);
            }
        }
    }

    Ok(shared.inner.lock().await.state.clone())
}

#[tauri::command]
async fn check_web_ai_now() -> Result<Vec<WebAiProbeItem>, String> {
    Ok(probe_web_ai_services().await)
}

#[tauri::command]
async fn open_external_url(url: String) -> Result<(), String> {
    let clean = url.trim().to_string();
    if !clean.starts_with("https://") {
        return Err("Разрешены только https:// ссылки".into());
    }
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
        if let Ok(g) = shared.inner.try_lock() {
            if let Some(r) = g.relay.as_ref() {
                r.signal_stop();
            }
        }
        // Acquire net_lock (capped at 1.5s) so no in-flight apply_nrpt_rules can recreate NRPT after exit!
        let _net_guard = tokio::time::timeout(Duration::from_millis(1500), shared.net_lock.lock()).await;
        stop_relay_async(&shared).await;
        app.exit(0);
    });
}

fn main() {
    let Some(_single_instance) = acquire_single_instance() else {
        return;
    };

    install_panic_resume_hook();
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
        active_dns: None,
        last_dns_error: None,
        last_auto_heal: None,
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
            last_route_switch_at: None,
            geo_blocked_hosts: HashSet::new(),
            tls_failed_hosts: HashSet::new(),
        }),
        net_lock: Mutex::new(()),
        freeze_lock: Mutex::new(()),
        patch_lock: Mutex::new(()),
        doh_fail_tx,
        minimize_to_tray: AtomicBool::new(init_minimize),
        notifications_enabled: AtomicBool::new(init_notify),
        exiting: AtomicBool::new(false),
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
                            run_full_launch(&a, &s).await;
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
                // Clean up stale NRPT rules left over from an unexpected crash/reboot (<5ms native registry).
                {
                    let _net = s_boot.net_lock.lock().await;
                    let _ = tokio::task::spawn_blocking(remove_nrpt_rules).await;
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

                let (has_target, auto_start_web_ai) = {
                    let g = s_boot.inner.lock().await;
                    (
                        g.state.config.has_launch_target(),
                        g.state.config.smart_dns_enabled && g.state.config.web_ai_enabled,
                    )
                };
                if auto_on_boot && has_target {
                    run_full_launch(&app_handle, &s_boot).await;
                } else if auto_start_web_ai {
                    // Bring Smart DNS + Web AI online automatically on boot so ChatGPT/Claude/Gemini/Grok work immediately in browser!
                    let _ = setup_network_route(&app_handle, &s_boot, false, false, None, true).await;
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
