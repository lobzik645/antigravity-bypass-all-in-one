use crate::config::normalize_cache_key;
use crate::syswin::{random_hex, system32_exe, windows_exe};
use chrono::Local;
use memchr::memmem;
use serde::Serialize;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use winreg::{enums::*, RegKey};

const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_DUPLICATE: u32 = 0x0002;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const SECURITY_IMPERSONATION: u32 = 2;
const TOKEN_PRIMARY: u32 = 1;
const LOGON_WITH_PROFILE: u32 = 0x0000_0001;
const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;

const BIN_PREFIX: [u8; 5] = [0x48, 0x85, 0xC0, 0x0F, 0x84];

static FILE_OP_SEQ: AtomicU64 = AtomicU64::new(1);

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: isize,
    h_std_output: isize,
    h_std_error: isize,
}

#[repr(C)]
struct ProcessInformation {
    h_process: isize,
    h_thread: isize,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn MoveFileExW(existing: *const u16, new_file: *const u16, flags: u32) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn CloseHandle(handle: isize) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn GetShellWindow() -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
    fn DuplicateTokenEx(
        existing_token: isize,
        desired_access: u32,
        token_attributes: *const std::ffi::c_void,
        impersonation_level: u32,
        token_type: u32,
        new_token: *mut isize,
    ) -> i32;
    fn CreateProcessWithTokenW(
        token: isize,
        logon_flags: u32,
        app_name: *const u16,
        cmd_line: *mut u16,
        creation_flags: u32,
        environment: *const u16,
        current_dir: *const u16,
        startup_info: *mut StartupInfoW,
        proc_info: *mut ProcessInformation,
    ) -> i32;
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err("Целевой файл является символической ссылкой".into());
        }
    }
    let seq = FILE_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = PathBuf::from(format!(
        "{}.{}.{}.{}.agtmp",
        dest.display(),
        std::process::id(),
        seq,
        random_hex(6)
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("создание временного файла: {}", e))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("запись временного файла: {}", e));
    }
    drop(f);

    let w_tmp = to_wide_null(tmp.as_os_str());
    let w_dest = to_wide_null(dest.as_os_str());
    let ok = unsafe {
        MoveFileExW(
            w_tmp.as_ptr(),
            w_dest.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    Ok(())
}

/// Keeps oldest original backup + 2 most recent backups sorted chronologically by filename timestamp.
fn prune_old_backups(bin_path: &Path) {
    let Some(parent) = bin_path.parent() else { return };
    let Some(base_name) = bin_path.file_name().and_then(|s| s.to_str()) else { return };
    let prefix = format!("{}.", base_name.to_lowercase());
    let Ok(rd) = fs::read_dir(parent) else { return };

    let mut backups: Vec<(String, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if let Some(n) = p.file_name().and_then(|s| s.to_str()) {
            let low = n.to_lowercase();
            if low.starts_with(&prefix) && low.ends_with(".orig") {
                backups.push((low, p));
            }
        }
    }
    if backups.len() <= 3 {
        return;
    }
    backups.sort_by(|a, b| a.0.cmp(&b.0));
    let drop_end = backups.len().saturating_sub(2);
    for (_, path) in &backups[1..drop_end] {
        let _ = fs::remove_file(path);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PatchReport {
    pub status: String,
    pub patched_now: bool,
    pub cache_changed: bool,
    pub details: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LaunchResult {
    pub launched: Vec<String>,
    pub errors: Vec<String>,
}

pub struct AgFiles {
    pub targets: Vec<PathBuf>,
    pub ag2_client: Option<PathBuf>,
    pub ide_client: Option<PathBuf>,
    pub cli_client: Option<PathBuf>,
}

pub fn ag2_default_dir() -> PathBuf {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    PathBuf::from(local).join("Programs").join("antigravity")
}

pub fn ag_ide_default_dir() -> PathBuf {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    PathBuf::from(local).join("Programs").join("Antigravity IDE")
}

/// Rejects UNC (`\\server\share`), device (`\\.\`, `\\?\`), relative, and control-char paths.
pub fn is_safe_local_user_path(raw: &str) -> bool {
    let s = raw.trim().trim_matches('"').trim();
    if s.is_empty() || s.len() > 512 {
        return false;
    }
    if s.starts_with(r"\\") || s.starts_with("//") || s.chars().any(|c| c.is_control()) {
        return false;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn clean_user_path(raw: Option<&str>) -> Option<PathBuf> {
    let s = raw?.trim().trim_matches('"').trim();
    if !is_safe_local_user_path(s) {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

fn push_unique_path(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list
        .iter()
        .any(|t| t.to_string_lossy().eq_ignore_ascii_case(&path.to_string_lossy()))
    {
        list.push(path);
    }
}

fn is_broad_shared_dir(dir: &Path) -> bool {
    let low = dir.to_string_lossy().replace('/', "\\").to_lowercase();
    let trimmed = low.trim_end_matches('\\');
    if trimmed.len() <= 3 {
        return true; // drive root like C:
    }
    const BROAD_SUFFIXES: &[&str] = &[
        "\\desktop",
        "\\downloads",
        "\\documents",
        "\\windows",
        "\\windows\\system32",
        "\\windows\\syswow64",
        "\\program files",
        "\\program files (x86)",
        "\\appdata\\roaming\\npm",
        "\\appdata\\local\\programs",
    ];
    if BROAD_SUFFIXES.iter().any(|s| trimmed.ends_with(s)) {
        return true;
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let prof_norm = profile.replace('/', "\\").to_lowercase();
        if trimmed == prof_norm.trim_end_matches('\\') {
            return true;
        }
    }
    false
}

fn resolve_exe_in_dir(dir: &Path, expected_names: &[&str], depth: usize) -> Option<PathBuf> {
    if depth > 3 || !dir.is_dir() {
        return None;
    }
    let Ok(rd) = fs::read_dir(dir) else { return None };
    let mut subdirs = Vec::new();
    for entry in rd.flatten() {
        if entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
            continue;
        }
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                let low = name.to_lowercase();
                if expected_names.iter().any(|&e| low == e) {
                    return Some(p);
                }
            }
        } else if p.is_dir() {
            let skip = p
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| matches!(n.to_lowercase().as_str(), "node_modules" | ".git" | "locales"))
                .unwrap_or(false);
            if !skip {
                subdirs.push(p);
            }
        }
    }
    for sub in subdirs {
        if let Some(found) = resolve_exe_in_dir(&sub, expected_names, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn resolve_custom_exe(raw: Option<&str>, expected_names: &[&str]) -> Option<PathBuf> {
    let p = clean_user_path(raw)?;
    if p.is_file() {
        let name = p.file_name()?.to_str()?.to_lowercase();
        if expected_names.iter().any(|&e| name == e) {
            return Some(p);
        }
        return None;
    }
    if p.is_dir() && !is_broad_shared_dir(&p) {
        return resolve_exe_in_dir(&p, expected_names, 0);
    }
    None
}

fn candidate_ag2_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push = |p: PathBuf| {
        if p.is_dir() && !is_broad_shared_dir(&p) {
            push_unique_path(&mut dirs, p);
        }
    };

    push(ag2_default_dir());

    // Official Antigravity 2.0 App NSIS registry key (verified on v2.38.0).
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey(r"Software\121a0be4-63bd-531e-acf8-fc3924c7e984") {
        if let Ok(loc) = key.get_value::<String, _>("InstallLocation") {
            let clean = loc.trim().trim_matches('"');
            if !clean.is_empty() {
                push(PathBuf::from(clean));
            }
        }
    }

    if let Ok(pf) = std::env::var("ProgramFiles") {
        push(PathBuf::from(pf).join("Antigravity"));
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        push(PathBuf::from(pf86).join("Antigravity"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        push(PathBuf::from(profile).join("scoop").join("apps").join("antigravity").join("current"));
    }

    let uninstall_roots = [
        (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];
    for (root, sub) in uninstall_roots {
        if let Ok(key) = RegKey::predef(root).open_subkey(sub) {
            for name in key.enum_keys().flatten() {
                if let Ok(app_key) = key.open_subkey(&name) {
                    let disp: String = app_key.get_value("DisplayName").unwrap_or_default();
                    let low = disp.to_lowercase();
                    if low.contains("antigravity")
                        && !low.contains("antigravity ide")
                        && !low.contains("control")
                        && !low.contains("lunapatcher")
                    {
                        if let Ok(loc) = app_key.get_value::<String, _>("InstallLocation") {
                            let clean = loc.trim().trim_matches('"');
                            if !clean.is_empty() {
                                push(PathBuf::from(clean));
                            }
                        }
                        if let Ok(uninst) = app_key.get_value::<String, _>("UninstallString") {
                            let clean = uninst.trim().trim_start_matches('"');
                            let exe_part = clean.split('"').next().unwrap_or(clean).trim();
                            if !exe_part.to_lowercase().contains("msiexec") {
                                if let Some(parent) = Path::new(exe_part).parent() {
                                    push(parent.to_path_buf());
                                }
                            }
                        }
                        if let Ok(icon) = app_key.get_value::<String, _>("DisplayIcon") {
                            let clean = icon.split(',').next().unwrap_or("").trim().trim_matches('"');
                            if let Some(parent) = Path::new(clean).parent() {
                                push(parent.to_path_buf());
                            }
                        }
                    }
                }
            }
        }
    }

    dirs
}

fn candidate_ide_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push = |p: PathBuf| {
        if p.is_dir() && !is_broad_shared_dir(&p) {
            push_unique_path(&mut dirs, p);
        }
    };

    push(ag_ide_default_dir());
    if let Ok(pf) = std::env::var("ProgramFiles") {
        push(PathBuf::from(pf).join("Antigravity IDE"));
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        push(PathBuf::from(pf86).join("Antigravity IDE"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        push(PathBuf::from(profile).join("scoop").join("apps").join("antigravity-ide").join("current"));
    }

    let uninstall_roots = [
        (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];
    for (root, sub) in uninstall_roots {
        if let Ok(key) = RegKey::predef(root).open_subkey(sub) {
            for name in key.enum_keys().flatten() {
                if let Ok(app_key) = key.open_subkey(&name) {
                    let disp: String = app_key.get_value("DisplayName").unwrap_or_default();
                    let low = disp.to_lowercase();
                    if low.contains("antigravity ide")
                        && !low.contains("control")
                        && !low.contains("lunapatcher")
                    {
                        if let Ok(loc) = app_key.get_value::<String, _>("InstallLocation") {
                            let clean = loc.trim().trim_matches('"');
                            if !clean.is_empty() {
                                push(PathBuf::from(clean));
                            }
                        }
                        if let Ok(icon) = app_key.get_value::<String, _>("DisplayIcon") {
                            let clean = icon.split(',').next().unwrap_or("").trim().trim_matches('"');
                            if let Some(parent) = Path::new(clean).parent() {
                                push(parent.to_path_buf());
                            }
                        }
                    }
                }
            }
        }
    }

    dirs
}

/// Discovers Antigravity CLI (`agy.exe`) from all official & common Windows install locations (skipping UNC PATHs).
fn auto_detect_cli() -> Option<PathBuf> {
    const CLI_NAMES: &[&str] = &["agy.exe", "antigravity-cli.exe", "agy.cmd"];
    let mut dirs = Vec::new();

    // Official default installer path: %LOCALAPPDATA%\agy\bin\agy.exe
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        dirs.push(PathBuf::from(&local).join("agy").join("bin"));
        dirs.push(PathBuf::from(&local).join("agy"));
        dirs.push(PathBuf::from(&local).join("Programs").join("Antigravity CLI"));
        dirs.push(PathBuf::from(&local).join("Microsoft").join("WinGet").join("Links"));
    }
    // IDE 2.6+ / VS Code extension-managed path: %USERPROFILE%\.gemini\bin\agy.exe
    if let Ok(profile) = std::env::var("USERPROFILE") {
        dirs.push(PathBuf::from(&profile).join(".gemini").join("bin"));
        dirs.push(PathBuf::from(&profile).join(".local").join("bin"));
        dirs.push(PathBuf::from(&profile).join(".antigravity").join("bin"));
        dirs.push(PathBuf::from(&profile).join("scoop").join("apps").join("agy").join("current"));
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for seg in path_env.split(';') {
            let trimmed = seg.trim().trim_matches('"');
            // Skip UNC network paths (\\server\...) which can stall for 5-20 seconds!
            if !trimmed.is_empty() && !trimmed.starts_with(r"\\") {
                dirs.push(PathBuf::from(trimmed));
            }
        }
    }

    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        for name in CLI_NAMES {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn walk_dir_find_targets(dir: &Path, targets: &mut Vec<PathBuf>, depth: usize) {
    if depth > 6 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            let skip = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| matches!(n.to_lowercase().as_str(), "node_modules" | ".git" | "locales"))
                .unwrap_or(false);
            if !skip {
                walk_dir_find_targets(&path, targets, depth + 1);
            }
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let low = name.to_lowercase();
            if ((low.starts_with("language_server") && low.ends_with(".exe"))
                || low == "agy.exe"
                || low == "antigravity-cli.exe")
                && !low.ends_with(".orig")
                && !low.ends_with(".agtmp")
            {
                push_unique_path(targets, path);
            }
        }
    }
}

pub fn find_ag_files_with_paths(
    ag2_path: Option<&str>,
    ide_path: Option<&str>,
    cli_path: Option<&str>,
) -> AgFiles {
    let mut targets = Vec::new();

    let ag2_dirs = candidate_ag2_dirs();
    let ide_dirs = candidate_ide_dirs();

    let mut auto_ag2: Option<PathBuf> = None;
    for dir in &ag2_dirs {
        walk_dir_find_targets(dir, &mut targets, 0);
        if auto_ag2.is_none() {
            auto_ag2 = resolve_exe_in_dir(dir, &["antigravity.exe"], 0);
        }
    }

    let mut auto_ide: Option<PathBuf> = None;
    for dir in &ide_dirs {
        walk_dir_find_targets(dir, &mut targets, 0);
        if auto_ide.is_none() {
            auto_ide = resolve_exe_in_dir(dir, &["antigravity ide.exe", "antigravity.exe"], 0);
        }
    }

    // Also include IDE 2.6+ / extension-managed %USERPROFILE%\.gemini\bin\agy.exe if present.
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let gemini_agy = PathBuf::from(profile).join(".gemini").join("bin").join("agy.exe");
        if gemini_agy.is_file() {
            push_unique_path(&mut targets, gemini_agy);
        }
    }

    let auto_cli = auto_detect_cli();
    if let Some(ref cli) = auto_cli {
        if cli.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(false) {
            push_unique_path(&mut targets, cli.clone());
        }
    }

    // Walk custom dirs safely (never recursively walking Desktop/Downloads/Windows/npm).
    for custom in [clean_user_path(ag2_path), clean_user_path(ide_path), clean_user_path(cli_path)]
        .into_iter()
        .flatten()
    {
        if custom.is_file() {
            if let Some(name) = custom.file_name().and_then(|n| n.to_str()) {
                let low = name.to_lowercase();
                if low.ends_with(".exe")
                    && !low.ends_with(".orig")
                    && !low.ends_with(".agtmp")
                    && (low == "agy.exe"
                        || low == "antigravity-cli.exe"
                        || low.starts_with("language_server"))
                {
                    push_unique_path(&mut targets, custom.clone());
                }
            }
        }
        let search_dir = if custom.is_dir() {
            Some(custom.as_path())
        } else {
            custom.parent()
        };
        if let Some(dir) = search_dir {
            if dir.is_dir() && !is_broad_shared_dir(dir) {
                walk_dir_find_targets(dir, &mut targets, 0);
            }
        }
    }

    let ag2_client = if clean_user_path(ag2_path).is_some() {
        resolve_custom_exe(ag2_path, &["antigravity.exe"])
    } else {
        auto_ag2
    };

    let ide_client = if clean_user_path(ide_path).is_some() {
        resolve_custom_exe(ide_path, &["antigravity ide.exe", "antigravity.exe"])
    } else {
        auto_ide
    };

    let cli_client = if clean_user_path(cli_path).is_some() {
        resolve_custom_exe(cli_path, &["agy.exe", "antigravity-cli.exe", "agy.cmd"])
    } else {
        auto_cli
    };

    AgFiles {
        targets,
        ag2_client,
        ide_client,
        cli_client,
    }
}

pub fn is_ag_gui_proc(name_low: &str) -> bool {
    matches!(
        name_low,
        "antigravity.exe" | "antigravity" | "antigravity ide.exe" | "antigravity ide"
    )
}

fn is_cli_process(name_low: &str) -> bool {
    matches!(name_low, "agy.exe" | "agy" | "antigravity-cli.exe")
}

/// Strictly matches Antigravity backend processes (`agy.exe` / `language_server*.exe` under Antigravity/.gemini/agy).
/// Never falls back to `_ => true` when exe path is missing, preventing accidental kills of Windsurf/Codeium servers.
pub fn is_ag_backend_proc(name_low: &str, exe_path_low: Option<&str>) -> bool {
    if is_cli_process(name_low) {
        return true;
    }
    if name_low.starts_with("language_server") && name_low.ends_with(".exe") {
        return matches!(
            exe_path_low,
            Some(p) if !p.is_empty() && (p.contains("antigravity") || p.contains(".gemini") || p.contains("\\agy\\"))
        );
    }
    false
}

/// Returns (gui_running, cli_running, ls_running) without accidentally matching Windsurf/Codeium language servers.
pub fn is_antigravity_running() -> (bool, bool, bool) {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        ProcessRefreshKind::new().with_exe(UpdateKind::OnlyIfNotSet),
    );
    let mut gui = false;
    let mut cli = false;
    let mut ls = false;
    for p in sys.processes().values() {
        let name = p.name().to_string_lossy().to_lowercase();
        if is_ag_gui_proc(&name) {
            gui = true;
        } else if is_cli_process(&name) {
            cli = true;
        } else {
            let exe_low = p.exe().map(|e| e.to_string_lossy().to_lowercase());
            if is_ag_backend_proc(&name, exe_low.as_deref()) {
                ls = true;
            }
        }
    }
    (gui, cli, ls)
}

pub fn kill_antigravity() -> usize {
    let self_pid = std::process::id();
    let mut sys = System::new();
    let refresh_kind = ProcessRefreshKind::new().with_exe(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, refresh_kind);

    let mut killed = 0usize;
    let kill_matching = |sys: &System| -> usize {
        let mut n = 0;
        for p in sys.processes().values() {
            if p.pid().as_u32() == self_pid {
                continue;
            }
            let name = p.name().to_string_lossy().to_lowercase();
            let exe_low = p.exe().map(|e| e.to_string_lossy().to_lowercase());
            if (is_ag_gui_proc(&name) || is_ag_backend_proc(&name, exe_low.as_deref())) && p.kill() {
                n += 1;
            }
        }
        n
    };

    killed += kill_matching(&sys);

    if killed > 0 {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(120));
            sys.refresh_processes_specifics(ProcessesToUpdate::All, refresh_kind);
            let again = kill_matching(&sys);
            if again == 0 {
                let still_alive = sys.processes().values().any(|p| {
                    let n = p.name().to_string_lossy().to_lowercase();
                    let e = p.exe().map(|x| x.to_string_lossy().to_lowercase());
                    is_ag_gui_proc(&n) || is_ag_backend_proc(&n, e.as_deref())
                });
                if !still_alive {
                    std::thread::sleep(Duration::from_millis(100));
                    break;
                }
            }
        }
    }
    killed
}

fn build_clean_env_block() -> Vec<u16> {
    let blocked = ["AG_LS_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];
    // Use vars_os() so unpaired UTF-16 surrogates never panic, and sort by uppercase UTF-16 as Windows requires.
    let mut vars: Vec<(Vec<u16>, Vec<u16>, Vec<u16>)> = std::env::vars_os()
        .filter(|(k, _)| {
            let ks = k.to_string_lossy();
            !blocked.iter().any(|b| ks.eq_ignore_ascii_case(b))
        })
        .map(|(k, v)| {
            let sort_key: Vec<u16> = k.to_string_lossy().to_uppercase().encode_utf16().collect();
            let kw: Vec<u16> = k.encode_wide().collect();
            let vw: Vec<u16> = v.encode_wide().collect();
            (sort_key, kw, vw)
        })
        .collect();
    vars.sort_by(|a, b| a.0.cmp(&b.0));

    let mut block: Vec<u16> = Vec::new();
    for (_, kw, vw) in vars {
        block.extend_from_slice(&kw);
        block.push(b'=' as u16);
        block.extend_from_slice(&vw);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// Spawns a process with Explorer's medium-integrity user token so launched apps/browsers never inherit Admin privileges.
fn spawn_unelevated_cmd(
    app: Option<&Path>,
    cmd_line: &str,
    work_dir: Option<&Path>,
    extra_flags: u32,
) -> Result<(), String> {
    unsafe {
        let shell_hwnd = GetShellWindow();
        if shell_hwnd == 0 {
            return Err("shell window not found".into());
        }
        let mut shell_pid: u32 = 0;
        GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
        if shell_pid == 0 {
            return Err("shell pid not found".into());
        }

        let h_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid);
        if h_proc == 0 {
            return Err("OpenProcess failed".into());
        }

        let mut h_tok: isize = 0;
        let ok_tok = OpenProcessToken(h_proc, TOKEN_DUPLICATE, &mut h_tok);
        CloseHandle(h_proc);
        if ok_tok == 0 || h_tok == 0 {
            return Err("OpenProcessToken failed".into());
        }

        let mut h_primary: isize = 0;
        let ok_dup = DuplicateTokenEx(
            h_tok,
            MAXIMUM_ALLOWED,
            std::ptr::null(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut h_primary,
        );
        CloseHandle(h_tok);
        if ok_dup == 0 || h_primary == 0 {
            return Err("DuplicateTokenEx failed".into());
        }

        let w_app = app.map(|p| to_wide_null(p.as_os_str()));
        let mut w_cmd = to_wide_null(OsStr::new(cmd_line));
        let w_dir = work_dir.map(|p| to_wide_null(p.as_os_str()));
        let env_block = build_clean_env_block();

        let mut si: StartupInfoW = std::mem::zeroed();
        si.cb = std::mem::size_of::<StartupInfoW>() as u32;
        let mut pi: ProcessInformation = std::mem::zeroed();

        let created = CreateProcessWithTokenW(
            h_primary,
            LOGON_WITH_PROFILE,
            w_app.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            w_cmd.as_mut_ptr(),
            CREATE_UNICODE_ENVIRONMENT | extra_flags,
            env_block.as_ptr(),
            w_dir.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            &mut si,
            &mut pi,
        );
        let last_err = if created == 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        CloseHandle(h_primary);

        if let Some(err) = last_err {
            return Err(format!("CreateProcessWithTokenW: {}", err));
        }

        if pi.h_thread != 0 {
            CloseHandle(pi.h_thread);
        }
        if pi.h_process != 0 {
            CloseHandle(pi.h_process);
        }
        Ok(())
    }
}

fn validate_https_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\''))
    {
        return Err("Недопустимые символы в URL".into());
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| "Некорректный URL".to_string())?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err("Разрешены только корректные https:// ссылки".into());
    }
    Ok(parsed.as_str().to_string())
}

/// Opens an external HTTPS URL strictly unelevated via Explorer's user token (never falls back to elevated browser).
pub fn open_url_unelevated(url: &str) -> Result<(), String> {
    let safe_url = validate_https_url(url)?;
    let explorer = windows_exe("explorer.exe");
    let cmd = format!("\"{}\" \"{}\"", explorer.display(), safe_url);
    spawn_unelevated_cmd(Some(&explorer), &cmd, None, 0)
        .map_err(|e| format!("Не удалось безопасно открыть браузер без прав администратора: {}", e))
}

fn validate_gui_safe_path(path: &Path) -> Result<String, String> {
    let s = path.to_string_lossy().to_string();
    if !is_safe_local_user_path(&s) || s.contains('"') {
        return Err("Путь содержит недопустимые символы для запуска".into());
    }
    Ok(s)
}

fn validate_cmd_safe_path(path: &Path) -> Result<String, String> {
    let s = validate_gui_safe_path(path)?;
    if s.chars()
        .any(|c| matches!(c, '&' | '|' | '>' | '<' | '^' | '%' | '!'))
    {
        return Err("Путь содержит недопустимые спецсимволы для cmd.exe".into());
    }
    Ok(s)
}

fn spawn_gui_clean(client: &Path) -> Result<String, String> {
    let safe_path = validate_gui_safe_path(client)?;
    let cmd = format!("\"{}\"", safe_path);
    spawn_unelevated_cmd(Some(client), &cmd, client.parent(), 0).map_err(|e| {
        format!(
            "Не удалось запустить {} без прав администратора (проверьте explorer.exe): {}",
            safe_path, e
        )
    })?;
    Ok(safe_path)
}

fn spawn_cli_clean(cli: &Path) -> Result<String, String> {
    let safe_cli = validate_cmd_safe_path(cli)?;
    let comspec_path = system32_exe("cmd.exe");
    let user_dir = std::env::var("USERPROFILE")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_dir());
    let work_dir = user_dir.as_deref().or_else(|| cli.parent());

    let cmd = format!("\"{}\" /D /V:OFF /K \"\"{}\"\"", comspec_path.display(), safe_cli);
    spawn_unelevated_cmd(Some(&comspec_path), &cmd, work_dir, CREATE_NEW_CONSOLE).map_err(|e| {
        format!(
            "Не удалось запустить CLI {} без прав администратора (проверьте explorer.exe): {}",
            safe_cli, e
        )
    })?;
    Ok(safe_cli)
}

pub fn launch_antigravity_targets(
    launch_ag2: bool,
    launch_ide: bool,
    launch_cli: bool,
    ag2_path: Option<&str>,
    ide_path: Option<&str>,
    cli_path: Option<&str>,
) -> LaunchResult {
    let mut res = LaunchResult {
        launched: Vec::new(),
        errors: Vec::new(),
    };

    if !launch_ag2 && !launch_ide && !launch_cli {
        res.errors.push("Сначала выберите Antigravity во вкладке «Antigravity»".into());
        return res;
    }

    let files = find_ag_files_with_paths(ag2_path, ide_path, cli_path);

    if launch_ag2 {
        match files.ag2_client {
            Some(ref p) => match spawn_gui_clean(p) {
                Ok(s) => res.launched.push(format!("Antigravity 2.0: {}", s)),
                Err(e) => res.errors.push(e),
            },
            None => {
                let msg = if let Some(custom) = clean_user_path(ag2_path) {
                    format!("Antigravity 2.0 не найден по пути: {}", custom.display())
                } else {
                    format!("Antigravity 2.0 (Antigravity.exe) не найден в {}", ag2_default_dir().display())
                };
                res.errors.push(msg);
            }
        }
    }

    if launch_ide {
        match files.ide_client {
            Some(ref p) => match spawn_gui_clean(p) {
                Ok(s) => res.launched.push(format!("Antigravity IDE: {}", s)),
                Err(e) => res.errors.push(e),
            },
            None => {
                let msg = if let Some(custom) = clean_user_path(ide_path) {
                    format!("Antigravity IDE не найден по пути: {}", custom.display())
                } else {
                    format!(
                        "Antigravity IDE не найден в {} — укажите путь во вкладке «Antigravity»",
                        ag_ide_default_dir().display()
                    )
                };
                res.errors.push(msg);
            }
        }
    }

    if launch_cli {
        match files.cli_client {
            Some(ref p) => match spawn_cli_clean(p) {
                Ok(s) => res.launched.push(format!("Antigravity CLI: {}", s)),
                Err(e) => res.errors.push(e),
            },
            None => {
                let msg = if let Some(custom) = clean_user_path(cli_path) {
                    format!("Antigravity CLI не найден по пути: {}", custom.display())
                } else {
                    "Antigravity CLI (agy.exe) не найден — укажите путь во вкладке «Antigravity»".into()
                };
                res.errors.push(msg);
            }
        }
    }

    res
}

/// SIMD-accelerated pattern scan using memchr::memmem (10-20x faster than scalar loops).
fn find_binary_patterns(d: &[u8]) -> Vec<usize> {
    let mut res = Vec::new();
    if d.len() < 16 {
        return res;
    }
    let limit = d.len() - 15;
    for i in memmem::find_iter(d, &BIN_PREFIX) {
        if i <= limit
            && d[i + 7] == 0x00
            && d[i + 8] == 0x00
            && d[i + 9] == 0x80
            && d[i + 10] == 0x78
            && d[i + 11] == 0x08
            && d[i + 12] == 0x00
            && d[i + 13] == 0x74
        {
            res.push(i + 9);
        }
    }
    res
}

fn has_binary_patch(d: &[u8]) -> bool {
    if d.len() < 16 {
        return false;
    }
    let limit = d.len() - 15;
    for i in memmem::find_iter(d, &BIN_PREFIX) {
        if i <= limit
            && d[i + 7] == 0x00
            && d[i + 8] == 0x00
            && d[i + 9] == 0xC6
            && d[i + 10] == 0x40
            && d[i + 11] == 0x08
            && d[i + 12] == 0x01
            && d[i + 13] == 0x90
            && d[i + 14] == 0x90
        {
            return true;
        }
    }
    false
}

fn find_ascii(d: &[u8], needle: &[u8]) -> Vec<usize> {
    if d.len() < needle.len() || needle.is_empty() {
        return Vec::new();
    }
    memmem::find_iter(d, needle).collect()
}

/// Nanosecond-resolution signature (size|mtime_nanos) so same-second same-length rewrites never collide.
fn file_meta_sig(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some(format!("{}|{}", meta.len(), mtime_ns))
}

enum ScanOutcome {
    ReadErr { name: String },
    NeedsPatch {
        path: PathBuf,
        name: String,
        pre_sig: Option<String>,
        bytes: Vec<u8>,
        bin_hits: Vec<usize>,
        str_hits: Vec<usize>,
    },
    AlreadyPatched {
        path: PathBuf,
        name: String,
        sig: Option<String>,
    },
    NoSignature { name: String },
}

fn scan_single_binary(bin_path: PathBuf) -> ScanOutcome {
    let name = bin_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("binary")
        .to_string();

    // Snapshot metadata BEFORE reading so a concurrent file swap cannot poison the patched cache.
    let pre_sig = file_meta_sig(&bin_path);
    let Ok(bytes) = fs::read(&bin_path) else {
        return ScanOutcome::ReadErr { name };
    };

    let bin_hits = find_binary_patterns(&bytes);
    let str_hits = find_ascii(&bytes, b"ineligible");

    if !bin_hits.is_empty() || !str_hits.is_empty() {
        return ScanOutcome::NeedsPatch {
            path: bin_path,
            name,
            pre_sig,
            bytes,
            bin_hits,
            str_hits,
        };
    }

    let has_inex = memmem::find(&bytes, b"inexigible").is_some();
    let has_bin = has_binary_patch(&bytes);
    if has_inex || has_bin {
        let post_sig = file_meta_sig(&bin_path);
        let sig = if pre_sig.is_some() && pre_sig == post_sig {
            pre_sig
        } else {
            None
        };
        ScanOutcome::AlreadyPatched {
            path: bin_path,
            name,
            sig,
        }
    } else {
        ScanOutcome::NoSignature { name }
    }
}

pub fn ensure_patches_with_paths(
    meta_cache: &mut HashMap<String, String>,
    force_scan: bool,
    ag2_path: Option<&str>,
    ide_path: Option<&str>,
    cli_path: Option<&str>,
) -> PatchReport {
    let files = find_ag_files_with_paths(ag2_path, ide_path, cli_path);
    if files.targets.is_empty() {
        return PatchReport {
            status: "Не найден".into(),
            patched_now: false,
            cache_changed: false,
            details: vec![
                "Бинарники Antigravity (language_server*.exe / agy.exe) не найдены — проверьте пути во вкладке «Antigravity»".into(),
            ],
        };
    }

    let mut details = Vec::new();
    let mut patched_any = false;
    let mut cache_changed = false;
    let mut ok_count = 0usize;
    let mut fail_count = 0usize;
    let mut to_scan = Vec::new();

    for bin_path in files.targets {
        let key = normalize_cache_key(&bin_path);
        if !force_scan {
            if let Some(sig) = file_meta_sig(&bin_path) {
                if meta_cache.get(&key) == Some(&sig) {
                    ok_count += 1;
                    continue;
                }
            }
        }
        to_scan.push(bin_path);
    }

    // Scan uncached binaries in parallel across OS threads using SIMD memmem.
    let outcomes: Vec<ScanOutcome> = if to_scan.len() <= 1 {
        to_scan.into_iter().map(scan_single_binary).collect()
    } else {
        std::thread::scope(|s| {
            let handles: Vec<_> = to_scan
                .into_iter()
                .map(|p| s.spawn(move || scan_single_binary(p)))
                .collect();
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        })
    };

    let mut killed = false;
    for outcome in outcomes {
        match outcome {
            ScanOutcome::ReadErr { name } => {
                fail_count += 1;
                details.push(format!("Ошибка чтения {}", name));
            }
            ScanOutcome::AlreadyPatched { path, name, sig } => {
                ok_count += 1;
                let key = normalize_cache_key(&path);
                if let Some(s) = sig {
                    if meta_cache.get(&key) != Some(&s) {
                        meta_cache.insert(key, s);
                        cache_changed = true;
                    }
                }
                details.push(format!("{} уже пропатчен", name));
            }
            ScanOutcome::NoSignature { name } => {
                fail_count += 1;
                details.push(format!("{}: сигнатуры не найдены", name));
            }
            ScanOutcome::NeedsPatch {
                path: bin_path,
                name,
                pre_sig,
                mut bytes,
                mut bin_hits,
                mut str_hits,
            } => {
                if !killed {
                    let n = kill_antigravity();
                    if n > 0 {
                        details.push(format!("Закрыто процессов Antigravity: {}", n));
                    }
                    killed = true;
                }

                // Re-verify file didn't change on disk (e.g. auto-update) between scan and kill.
                if pre_sig.is_some() && file_meta_sig(&bin_path) != pre_sig {
                    match fs::read(&bin_path) {
                        Ok(fresh) => {
                            bin_hits = find_binary_patterns(&fresh);
                            str_hits = find_ascii(&fresh, b"ineligible");
                            bytes = fresh;
                            if bin_hits.is_empty() && str_hits.is_empty() {
                                ok_count += 1;
                                details.push(format!("{} обновился и уже пропатчен", name));
                                continue;
                            }
                        }
                        Err(e) => {
                            fail_count += 1;
                            details.push(format!("Ошибка повторного чтения {}: {}", name, e));
                            continue;
                        }
                    }
                }

                let seq = FILE_OP_SEQ.fetch_add(1, Ordering::Relaxed);
                let stamp = Local::now().format("%Y%m%d-%H%M%S");
                let bak = PathBuf::from(format!("{}.{}-{:03}.orig", bin_path.display(), stamp, seq % 1000));
                if let Err(e) = fs::copy(&bin_path, &bak) {
                    fail_count += 1;
                    details.push(format!("Ошибка создания бэкапа {}: {}", name, e));
                    continue;
                }

                let patch_bytes: [u8; 6] = [0xC6, 0x40, 0x08, 0x01, 0x90, 0x90];
                for off in &bin_hits {
                    bytes[*off..*off + 6].copy_from_slice(&patch_bytes);
                }
                for off in &str_hits {
                    bytes[*off + 3] = b'x';
                }

                match atomic_write_file(&bin_path, &bytes) {
                    Ok(_) => {
                        prune_old_backups(&bin_path);
                        patched_any = true;
                        ok_count += 1;
                        if let Some(sig) = file_meta_sig(&bin_path) {
                            meta_cache.insert(normalize_cache_key(&bin_path), sig);
                            cache_changed = true;
                        }
                        details.push(format!(
                            "Пропатчен {} (ineligible→inexigible: {}, bin: {})",
                            name,
                            str_hits.len(),
                            bin_hits.len()
                        ));
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&bak);
                        fail_count += 1;
                        details.push(format!("Ошибка записи {}: {}", name, e));
                    }
                }
            }
        }
    }

    let status = if fail_count == 0 && ok_count > 0 {
        "Применены".into()
    } else if ok_count > 0 {
        "Частично".into()
    } else {
        "Ошибка".into()
    };

    PatchReport {
        status,
        patched_now: patched_any,
        cache_changed,
        details,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_validator_blocks_injection_and_non_https() {
        assert!(validate_https_url("https://chatgpt.com/").is_ok());
        assert!(validate_https_url("https://t.me/LunaPatcherAG").is_ok());
        assert!(validate_https_url("http://chatgpt.com/").is_err());
        assert!(validate_https_url("file:///C:/Windows/cmd.exe").is_err());
        assert!(validate_https_url("https://chatgpt.com/\" & calc").is_err());
        assert!(validate_https_url("https://chatgpt.com/\ncalc").is_err());
        assert!(validate_https_url("https://").is_err());

        assert!(validate_cmd_safe_path(Path::new(r"C:\Users\me\agy\agy.exe")).is_ok());
        assert!(validate_cmd_safe_path(Path::new(r"C:\bad&calc\agy.exe")).is_err());
        assert!(!is_ag_backend_proc("language_server_windows_x64.exe", None));
        assert!(!is_ag_backend_proc(
            "language_server_windows_x64.exe",
            Some(r"c:\users\me\appdata\local\programs\windsurf\language_server_windows_x64.exe")
        ));
        assert!(is_ag_backend_proc(
            "language_server_windows_x64.exe",
            Some(r"c:\users\me\appdata\local\programs\antigravity\language_server_windows_x64.exe")
        ));
    }
}
