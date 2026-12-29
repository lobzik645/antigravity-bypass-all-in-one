use serde::Serialize;
use std::ffi::OsStr;
use std::net::{SocketAddr, TcpStream as StdTcpStream, UdpSocket as StdUdpSocket};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicIsize, AtomicU64, Ordering};
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::Duration;
use winreg::{enums::*, RegKey};

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_START: u32 = 0x0010;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
const SERVICE_AUTO_START: u32 = 2;
const ERROR_SERVICE_DISABLED: u32 = 1058;
const CREATE_NO_WINDOW: u32 = 0x08000000;

const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
const OFN_EXPLORER: u32 = 0x0008_0000;

const GWLP_WNDPROC: i32 = -4;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;
const WM_SETTINGCHANGE: u32 = 0x001A;
const HWND_BROADCAST: isize = 0xFFFF;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const COINIT_APARTMENTTHREADED: u32 = 0x2;

const NIM_ADD: u32 = 0x0000_0000;
const NIM_MODIFY: u32 = 0x0000_0001;
const NIM_DELETE: u32 = 0x0000_0002;
const NIF_ICON: u32 = 0x0000_0002;
const NIF_TIP: u32 = 0x0000_0004;
const NIF_INFO: u32 = 0x0000_0010;
const NIIF_INFO: u32 = 0x0000_0001;
const NIIF_WARNING: u32 = 0x0000_0002;
const NIIF_ERROR: u32 = 0x0000_0003;
const TOAST_UID: u32 = 0x4C55_9001;

#[repr(C)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct NotifyIconDataW {
    cb_size: u32,
    h_wnd: isize,
    u_id: u32,
    u_flags: u32,
    u_callback_message: u32,
    h_icon: isize,
    sz_tip: [u16; 128],
    dw_state: u32,
    dw_state_mask: u32,
    sz_info: [u16; 256],
    u_timeout_or_version: u32,
    sz_info_title: [u16; 64],
    dw_info_flags: u32,
    guid_item: Guid,
    h_balloon_icon: isize,
}

#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: isize,
    h_instance: isize,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: isize,
    lp_template_name: *const u16,
    pv_reserved: *mut std::ffi::c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn GetSystemWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn GetUserDefaultUILanguage() -> u16;
    fn GetUserPreferredUILanguages(
        dw_flags: u32,
        pul_num_languages: *mut u32,
        pwsz_languages_buffer: *mut u16,
        pcch_languages_buffer: *mut u32,
    ) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pv_reserved: *mut std::ffi::c_void, dw_coinit: u32) -> i32;
    fn CoUninitialize();
}

const MUI_LANGUAGE_NAME: u32 = 0x0000_0008;
const LANG_RUSSIAN_PRIMARY: u16 = 0x0019;
const LANG_CHINESE_PRIMARY: u16 = 0x0004;

fn classify_ui_lang_tag(tag: &str) -> &'static str {
    let low = tag.trim().to_ascii_lowercase();
    if low == "ru" || low.starts_with("ru-") || low.starts_with("ru_") {
        "ru"
    } else if low == "zh" || low.starts_with("zh-cn") || low.starts_with("zh-hans") || low.starts_with("zh-sg") {
        "zh"
    } else {
        "en"
    }
}

/// Accurately detects Windows Display Language via `GetUserPreferredUILanguages(MUI_LANGUAGE_NAME)`
/// (the #1 UI display language in Windows Settings, NOT keyboard layout or date format),
/// falling back to `GetUserDefaultUILanguage()`. Returns `"ru"` for Russian UI, `"en"` for US & all other locales.
pub fn detect_system_language() -> &'static str {
    unsafe {
        let mut num_langs: u32 = 0;
        let mut buf_len: u32 = 0;
        if GetUserPreferredUILanguages(
            MUI_LANGUAGE_NAME,
            &mut num_langs,
            std::ptr::null_mut(),
            &mut buf_len,
        ) != 0
            && buf_len > 1
            && buf_len <= 4096
        {
            let mut buf = vec![0u16; buf_len as usize];
            if GetUserPreferredUILanguages(
                MUI_LANGUAGE_NAME,
                &mut num_langs,
                buf.as_mut_ptr(),
                &mut buf_len,
            ) != 0
                && num_langs > 0
            {
                let first_end = buf.iter().position(|&c| c == 0).unwrap_or(0);
                if first_end > 0 {
                    let first_tag = String::from_utf16_lossy(&buf[..first_end]);
                    return classify_ui_lang_tag(&first_tag);
                }
            }
        }
        let primary = GetUserDefaultUILanguage() & 0x03FF;
        if primary == LANG_RUSSIAN_PRIMARY {
            "ru"
        } else if primary == LANG_CHINESE_PRIMARY {
            "zh"
        } else {
            "en"
        }
    }
}

pub fn resolve_effective_language(configured: &str, detected: &str) -> &'static str {
    match configured {
        "ru" => "ru",
        "zh" => "zh",
        "en" => "en",
        _ => match detected {
            "ru" => "ru",
            "zh" => "zh",
            _ => "en",
        },
    }
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut std::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

/// Resolves an executable inside `%SystemRoot%\System32` via `GetSystemDirectoryW` to prevent CWD/PATH hijacking.
pub fn system32_exe(rel_path: &str) -> PathBuf {
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let base = if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else {
        PathBuf::from(r"C:\Windows\System32")
    };
    base.join(rel_path)
}

/// Resolves an executable inside `%SystemRoot%` (e.g. `explorer.exe`) via `GetSystemWindowsDirectoryW`.
pub fn windows_exe(rel_path: &str) -> PathBuf {
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let base = if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else {
        PathBuf::from(r"C:\Windows")
    };
    base.join(rel_path)
}

/// Generates `n_bytes` of cryptographically strong random bytes as lowercase hex using Windows `BCryptGenRandom`.
pub fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        // Extremely unlikely fallback if CNG is unavailable: mix high-res time + pid.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1)
            .to_le_bytes();
        let p = std::process::id().to_le_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = t[i % t.len()] ^ p[i % p.len()] ^ ((i as u8).wrapping_mul(31));
        }
    }
    let mut out = String::with_capacity(n_bytes * 2);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> isize;
    fn OpenServiceW(sc_manager: isize, service_name: *const u16, access: u32) -> isize;
    fn QueryServiceStatus(service: isize, status: *mut ServiceStatus) -> i32;
    fn StartServiceW(service: isize, num_args: u32, args: *const *const u16) -> i32;
    fn ChangeServiceConfigW(
        service: isize,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path: *const u16,
        load_order_group: *const u16,
        tag_id: *mut u32,
        dependencies: *const u16,
        start_name: *const u16,
        password: *const u16,
        display_name: *const u16,
    ) -> i32;
    fn CloseServiceHandle(handle: isize) -> i32;
}

#[link(name = "comdlg32")]
extern "system" {
    fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
    fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
    fn CallWindowProcW(prev: isize, hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
    fn SendMessageTimeoutW(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: *const u16,
        flags: u32,
        timeout: u32,
        result: *mut usize,
    ) -> isize;
    fn DestroyIcon(hicon: isize) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
    fn ExtractIconExW(
        file: *const u16,
        index: i32,
        large: *mut isize,
        small: *mut isize,
        num: u32,
    ) -> u32;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn copy_wide_buf<const N: usize>(s: &str) -> [u16; N] {
    let mut buf = [0u16; N];
    for (i, ch) in s.encode_utf16().take(N.saturating_sub(1)).enumerate() {
        buf[i] = ch;
    }
    buf
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    pub dnscache_ok: bool,
    pub port53_ok: bool,
    pub ide_found: bool,
    pub network_ok: bool,
    pub gpo_nrpt_warning: bool,
    pub zapret_warning: bool,
    pub stale_env_proxy: Option<String>,
    pub summary: String,
    pub issues: Vec<String>,
}

impl Default for HealthReport {
    fn default() -> Self {
        Self {
            dnscache_ok: true,
            port53_ok: true,
            ide_found: true,
            network_ok: true,
            gpo_nrpt_warning: false,
            zapret_warning: false,
            stale_env_proxy: None,
            summary: "Проверка...".into(),
            issues: Vec::new(),
        }
    }
}

impl HealthReport {
    pub fn recompute_summary(&mut self) {
        let mut issues: Vec<String> = Vec::new();
        if !self.dnscache_ok {
            issues.push("Служба DNS Client (Dnscache) остановлена".into());
        }
        if !self.port53_ok {
            issues.push("Порт 53 на 127.0.0.53–55 занят другим процессом".into());
        }
        if let Some(ref stale) = self.stale_env_proxy {
            issues.push(format!(
                "Найден чужой хвост прокси в системе ({}) — нажмите «Починить»",
                stale
            ));
        }
        if self.zapret_warning && !self.network_ok {
            issues.push("Запущен Zapret / GoodbyeDPI (winws) — может конфликтовать с обходом".into());
        }
        if self.gpo_nrpt_warning {
            issues.push("Обнаружены GPO NRPT-политики — они могут перекрывать Smart DNS".into());
        }
        if !self.ide_found {
            issues.push("Antigravity не найден на ПК (укажите путь во вкладке Antigravity)".into());
        }
        if !self.network_ok {
            issues.push("Нет ответа от Google AI API".into());
        }
        self.summary = if issues.is_empty() {
            "Система исправна".into()
        } else {
            issues[0].clone()
        };
        self.issues = issues;
    }
}

pub fn is_dnscache_running() -> bool {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm == 0 {
            return false;
        }
        let name = to_wide_null("Dnscache");
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc == 0 {
            CloseServiceHandle(scm);
            return false;
        }
        let mut status: ServiceStatus = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status) != 0 && status.dw_current_state == SERVICE_RUNNING;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        ok
    }
}

/// Ensures Windows DNS Client (Dnscache) service is running, re-enabling it if it was Disabled.
pub fn ensure_dnscache_running() -> Result<bool, String> {
    if is_dnscache_running() {
        return Ok(false);
    }
    let started_win32 = unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm == 0 {
            false
        } else {
            let name = to_wide_null("Dnscache");
            let svc = OpenServiceW(
                scm,
                name.as_ptr(),
                SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG,
            );
            let ok = if svc != 0 {
                let mut r = StartServiceW(svc, 0, std::ptr::null()) != 0;
                if !r && GetLastError() == ERROR_SERVICE_DISABLED {
                    let _ = ChangeServiceConfigW(
                        svc,
                        SERVICE_NO_CHANGE,
                        SERVICE_AUTO_START,
                        SERVICE_NO_CHANGE,
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                    );
                    r = StartServiceW(svc, 0, std::ptr::null()) != 0;
                }
                CloseServiceHandle(svc);
                r
            } else {
                false
            };
            CloseServiceHandle(scm);
            ok
        }
    };

    if !started_win32 {
        let sc = system32_exe("sc.exe");
        let _ = Command::new(&sc)
            .args(["config", "Dnscache", "start=", "auto"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new(&sc)
            .args(["start", "Dnscache"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    for _ in 0..10 {
        std::thread::sleep(std::time::Duration::from_millis(180));
        if is_dnscache_running() {
            return Ok(true);
        }
    }
    Err("Не удалось запустить службу Dnscache".into())
}

/// Opens a native Windows file picker for selecting Antigravity / Codex executables.
pub fn pick_executable_dialog(
    owner_hwnd: isize,
    title: &str,
    initial_dir: Option<&str>,
    is_en: bool,
) -> Option<String> {
    let mut file_buf = vec![0u16; 4096];
    let filter_str = if is_en {
        "Executable files (*.exe;*.cmd)\0*.exe;*.cmd\0All files (*.*)\0*.*\0\0"
    } else {
        "Исполняемые файлы (*.exe;*.cmd)\0*.exe;*.cmd\0Все файлы (*.*)\0*.*\0\0"
    };
    let filter: Vec<u16> = filter_str.encode_utf16().collect();
    let title_w = to_wide_null(title);
    let init_w = initial_dir.and_then(|d| {
        let p = std::path::Path::new(d);
        let dir = if p.is_file() {
            p.parent()
        } else if p.is_dir() {
            Some(p)
        } else {
            None
        }?;
        Some(to_wide_null(&dir.to_string_lossy()))
    });

    // Only pass owner_hwnd if it belongs to the calling thread (cross-thread modal owner can deadlock Win32 UI),
    // and initialize STA COM for OFN_EXPLORER shell extensions.
    let safe_owner = if owner_hwnd != 0 {
        let owner_tid = unsafe { GetWindowThreadProcessId(owner_hwnd, std::ptr::null_mut()) };
        if owner_tid == unsafe { GetCurrentThreadId() } {
            owner_hwnd
        } else {
            0
        }
    } else {
        0
    };

    let mut ofn: OpenFileNameW = unsafe { std::mem::zeroed() };
    ofn.l_struct_size = std::mem::size_of::<OpenFileNameW>() as u32;
    ofn.hwnd_owner = safe_owner;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.n_filter_index = 1;
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_initial_dir = init_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    ofn.lpstr_title = title_w.as_ptr();
    ofn.flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;

    let com_hr = unsafe { CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED) };
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if com_hr == 0 || com_hr == 1 {
        unsafe { CoUninitialize() };
    }
    if ok == 0 {
        return None;
    }
    let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let path = String::from_utf16_lossy(&file_buf[..len]).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

pub fn is_port53_available() -> bool {
    for ip in ["127.0.0.53", "127.0.0.54", "127.0.0.55"] {
        if StdUdpSocket::bind(format!("{}:53", ip)).is_ok() {
            return true;
        }
    }
    false
}

/// Only matches dead loopback proxies on known Antigravity/AI-Unlocker/legacy LunaPatcher ports
/// so we NEVER delete a user's own stopped Clash/v2rayN/Hiddify/Fiddler proxy env vars.
fn extract_known_stale_loopback_port(val: &str) -> Option<u16> {
    const KNOWN_STALE_PORTS: &[u16] = &[53129, 18421];
    let trimmed = val.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("socks5://"))
        .or_else(|| trimmed.strip_prefix("socks5h://"))
        .unwrap_or(trimmed);
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port_s) = host_port.rsplit_once(':')?;
    let host_low = host.trim().to_ascii_lowercase();
    if host_low != "127.0.0.1" && host_low != "localhost" {
        return None;
    }
    let port: u16 = port_s.trim().parse().ok()?;
    if !KNOWN_STALE_PORTS.contains(&port) {
        return None;
    }
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    if StdTcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_err() {
        Some(port)
    } else {
        None
    }
}

pub fn broadcast_environment_change() {
    let env_w = to_wide_null("Environment");
    let mut res: usize = 0;
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_w.as_ptr(),
            SMTO_ABORTIFHUNG,
            1000,
            &mut res,
        );
    }
}

/// Detects leftover Antigravity/AI-Unlocker proxy env variables in `HKCU\Environment` (`AG_LS_PROXY`
/// or dead legacy ports `53129`/`18421`). Registry value names are case-insensitive on Windows.
pub fn detect_stale_env_proxy() -> Option<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let env = hkcu.open_subkey("Environment").ok()?;
    if let Ok(v) = env.get_value::<String, _>("AG_LS_PROXY") {
        let t = v.trim();
        if !t.is_empty() {
            return Some(format!("AG_LS_PROXY={}", t));
        }
    }
    for name in ["HTTPS_PROXY", "HTTP_PROXY"] {
        if let Ok(v) = env.get_value::<String, _>(name) {
            if let Some(dead_port) = extract_known_stale_loopback_port(&v) {
                return Some(format!("{}=127.0.0.1:{}", name, dead_port));
            }
        }
    }
    None
}

/// Cleans leftover `AG_LS_PROXY` and dead known-port `HTTP_PROXY`/`HTTPS_PROXY` entries from `HKCU\Environment`,
/// broadcasting `WM_SETTINGCHANGE` so Explorer and new shells pick up the removal immediately.
pub fn clear_stale_env_proxy() -> Vec<String> {
    let mut cleaned = Vec::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(env) = hkcu.open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE) else {
        return cleaned;
    };
    if let Ok(v) = env.get_value::<String, _>("AG_LS_PROXY") {
        if !v.trim().is_empty() && env.delete_value("AG_LS_PROXY").is_ok() {
            cleaned.push(format!("Удалена чужая переменная AG_LS_PROXY ({})", v.trim()));
        }
    }
    for name in ["HTTPS_PROXY", "HTTP_PROXY"] {
        if let Ok(v) = env.get_value::<String, _>(name) {
            if let Some(dead_port) = extract_known_stale_loopback_port(&v) {
                if env.delete_value(name).is_ok() {
                    cleaned.push(format!("Удалён мёртвый локальный прокси {} (127.0.0.1:{})", name, dead_port));
                }
            }
        }
    }
    if !cleaned.is_empty() {
        broadcast_environment_change();
    }
    cleaned
}

pub fn check_system_health(
    relay_active: bool,
    ide_found: bool,
    network_ok: bool,
    gpo_nrpt_warning: bool,
    zapret_warning: bool,
) -> HealthReport {
    let dnscache_ok = is_dnscache_running();
    let port53_ok = if relay_active { true } else { is_port53_available() };
    let stale_env_proxy = detect_stale_env_proxy();

    let mut rep = HealthReport {
        dnscache_ok,
        port53_ok,
        ide_found,
        network_ok,
        gpo_nrpt_warning,
        zapret_warning,
        stale_env_proxy,
        summary: String::new(),
        issues: Vec::new(),
    };
    rep.recompute_summary();
    rep
}

// ================= WINDOWS SHUTDOWN / REBOOT HOOK (WM_QUERYENDSESSION / WM_ENDSESSION) =================

static ORIG_WNDPROC: AtomicIsize = AtomicIsize::new(0);
static RESUME_CB: OnceLock<fn()> = OnceLock::new();
static END_SESSION_CB: OnceLock<fn()> = OnceLock::new();

extern "system" fn shutdown_subclass_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    if msg == WM_QUERYENDSESSION {
        // Safe to resume frozen processes on query; DO NOT delete NRPT here because shutdown might be cancelled!
        if let Some(cb) = RESUME_CB.get() {
            cb();
        }
    } else if msg == WM_ENDSESSION && wparam != 0 {
        // Confirmed shutdown/reboot: clean NRPT rules and resume everything (<5ms).
        if let Some(cb) = END_SESSION_CB.get() {
            cb();
        }
    }
    let prev = ORIG_WNDPROC.load(Ordering::SeqCst);
    if prev != 0 {
        unsafe { CallWindowProcW(prev, hwnd, msg, wparam, lparam) }
    } else {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }
}

pub fn install_shutdown_hook(main_hwnd: isize, on_query_resume: fn(), on_confirmed_shutdown: fn()) {
    if main_hwnd == 0 {
        return;
    }
    let hook_ptr = shutdown_subclass_proc as *const () as isize;
    let _ = RESUME_CB.set(on_query_resume);
    let _ = END_SESSION_CB.set(on_confirmed_shutdown);
    unsafe {
        let current = GetWindowLongPtrW(main_hwnd, GWLP_WNDPROC);
        // Guard against double-subclassing which would cause infinite WndProc recursion.
        if current == hook_ptr || ORIG_WNDPROC.load(Ordering::SeqCst) != 0 {
            return;
        }
        if current != 0 {
            ORIG_WNDPROC.store(current, Ordering::SeqCst);
        }
        let prev = SetWindowLongPtrW(main_hwnd, GWLP_WNDPROC, hook_ptr);
        if prev != 0 && prev != hook_ptr {
            ORIG_WNDPROC.store(prev, Ordering::SeqCst);
        }
    }
}

// ================= NATIVE WINDOWS TOAST / BALLOON NOTIFICATIONS =================

#[derive(Debug, Clone, Copy)]
pub enum NotifyKind {
    Info,
    Warn,
    Error,
}

static TOAST_GEN: AtomicU64 = AtomicU64::new(0);
static TOAST_ACTIVE: AtomicU64 = AtomicU64::new(0);
static TOAST_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();

fn toast_mutex() -> &'static StdMutex<()> {
    TOAST_LOCK.get_or_init(|| StdMutex::new(()))
}

fn load_app_small_icon() -> isize {
    let Ok(exe) = std::env::current_exe() else {
        return 0;
    };
    let wide: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut small: isize = 0;
    unsafe {
        ExtractIconExW(wide.as_ptr(), 0, std::ptr::null_mut(), &mut small, 1);
    }
    small
}

/// Displays a native Windows 10/11 notification serialized via mutex (zero race drops).
pub fn send_windows_notification(main_hwnd: isize, title: &str, body: &str, kind: NotifyKind) {
    if main_hwnd == 0 {
        return;
    }
    let gen = TOAST_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let title_s = title.to_string();
    let body_s = body.to_string();

    std::thread::spawn(move || {
        {
            let _guard = toast_mutex().lock();
            // Skip stale notification if a newer one superseded it before we acquired the lock.
            if TOAST_GEN.load(Ordering::SeqCst) != gen {
                return;
            }
            let hicon = load_app_small_icon();
            let flags = match kind {
                NotifyKind::Info => NIIF_INFO,
                NotifyKind::Warn => NIIF_WARNING,
                NotifyKind::Error => NIIF_ERROR,
            };

            let mut data: NotifyIconDataW = unsafe { std::mem::zeroed() };
            data.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
            data.h_wnd = main_hwnd;
            data.u_id = TOAST_UID;
            data.u_flags = NIF_TIP | NIF_INFO | if hicon != 0 { NIF_ICON } else { 0 };
            data.h_icon = hicon;
            data.sz_tip = copy_wide_buf("LunaPatcher");
            data.sz_info_title = copy_wide_buf(&title_s);
            data.sz_info = copy_wide_buf(&body_s);
            data.dw_info_flags = flags;
            data.u_timeout_or_version = 6000;

            let already_added = TOAST_ACTIVE.swap(1, Ordering::SeqCst) == 1;
            unsafe {
                if already_added {
                    if Shell_NotifyIconW(NIM_MODIFY, &data) == 0 {
                        let _ = Shell_NotifyIconW(NIM_ADD, &data);
                    }
                } else {
                    let _ = Shell_NotifyIconW(NIM_ADD, &data);
                }
                if hicon != 0 {
                    DestroyIcon(hicon);
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_secs(7));
        if TOAST_GEN.load(Ordering::SeqCst) == gen {
            let _guard = toast_mutex().lock();
            if TOAST_GEN.load(Ordering::SeqCst) == gen && TOAST_ACTIVE.swap(0, Ordering::SeqCst) == 1 {
                let mut del: NotifyIconDataW = unsafe { std::mem::zeroed() };
                del.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
                del.h_wnd = main_hwnd;
                del.u_id = TOAST_UID;
                unsafe {
                    let _ = Shell_NotifyIconW(NIM_DELETE, &del);
                }
            }
        }
    });
}

/// Removes any active toast icon cleanly on app exit so no ghost tray icon remains.
pub fn clear_windows_notification(main_hwnd: isize) {
    if main_hwnd == 0 {
        return;
    }
    TOAST_GEN.fetch_add(1, Ordering::SeqCst);
    let _guard = toast_mutex().lock();
    if TOAST_ACTIVE.swap(0, Ordering::SeqCst) == 1 {
        let mut del: NotifyIconDataW = unsafe { std::mem::zeroed() };
        del.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
        del.h_wnd = main_hwnd;
        del.u_id = TOAST_UID;
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &del);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_classification_defaults_global_locales_to_english() {
        assert_eq!(classify_ui_lang_tag("en-US"), "en");
        assert_eq!(classify_ui_lang_tag("en-GB"), "en");
        assert_eq!(classify_ui_lang_tag("de-DE"), "en");
        assert_eq!(classify_ui_lang_tag("fr-FR"), "en");
        assert_eq!(classify_ui_lang_tag("ja-JP"), "en");
        assert_eq!(classify_ui_lang_tag("zh-Hans-CN"), "zh");
        assert_eq!(classify_ui_lang_tag("zh-CN"), "zh");
        assert_eq!(classify_ui_lang_tag("zh-SG"), "zh");
        assert_eq!(classify_ui_lang_tag("zh-TW"), "en");
        assert_eq!(classify_ui_lang_tag("pt-BR"), "en");
        assert_eq!(classify_ui_lang_tag("uk-UA"), "en");
        assert_eq!(classify_ui_lang_tag(""), "en");

        assert_eq!(classify_ui_lang_tag("ru"), "ru");
        assert_eq!(classify_ui_lang_tag("ru-RU"), "ru");
        assert_eq!(classify_ui_lang_tag("RU-KZ"), "ru");

        assert_eq!(resolve_effective_language("auto", "en"), "en");
        assert_eq!(resolve_effective_language("auto", "ru"), "ru");
        assert_eq!(resolve_effective_language("auto", "zh"), "zh");
        assert_eq!(resolve_effective_language("en", "ru"), "en");
        assert_eq!(resolve_effective_language("ru", "en"), "ru");
        assert_eq!(resolve_effective_language("zh", "ru"), "zh");
    }
}
