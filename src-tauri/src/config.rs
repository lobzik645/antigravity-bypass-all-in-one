use crate::patcher::atomic_write_file;
use crate::syswin::system32_exe;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::{Mutex as StdMutex, OnceLock};
use std::{fs, path::PathBuf};
use winreg::{enums::*, RegKey};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const AUTOSTART_TASK_NAME: &str = "LunaPatcher";
const LEGACY_TASK_NAME: &str = "AntigravityControl";

/// Clean, live-verified Smart DNS DoH endpoints (dead/non-AI servers removed so there are no error walls).
/// Every entry was live-verified for Antigravity/Google AI proxying + Google region eligibility.
pub const DEFAULT_DOH_PROVIDERS: &[&str] = &[
    // Tier 1: Live-verified on RU ISP without VPN (Full AI + Google Geo OK)
    "https://dns.magicdns.ru/dns-query",
    "https://tamaev-gifts.xyz/dns-query",
    "https://luma.dagami.ru/dns-query",
    "https://dns.bezmezhau.com/dns-query",
    "https://cf.dns-ai.ru/dns-query",
    "https://dns.wlrus.cfd/dns-query",
    "https://sync.bezmezhau.com/dns-query",
    "https://d.webshiftvpn.ru/dns-query",
    "https://dns.zapret.moe/dns-query",
    // Tier 2: Live-verified foreign Smart DNS backups (work on EU/CIS & alternate RU ISPs)
    "https://dns.dagami.ru/dns-query",
    "https://free.pereval.top/dns-query",
    "https://5u35p8m9i7.cloudflare-gateway.com/dns-query",
    "https://dns.malw.link/dns-query",
];

static SAVE_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();

fn save_mutex() -> &'static StdMutex<()> {
    SAVE_LOCK.get_or_init(|| StdMutex::new(()))
}

fn default_true() -> bool {
    true
}

fn default_mtu() -> u32 {
    1380
}

fn default_ag_transport() -> String {
    "warp".into()
}

fn default_language() -> String {
    "auto".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub smart_dns_enabled: bool,
    #[serde(default = "default_ag_transport")]
    pub ag_transport: String, // "warp" (WARP MASQUE + fallback Smart DNS) | "smart_dns"
    #[serde(default = "default_language")]
    pub language: String, // "auto" | "en" | "ru" | "zh"
    #[serde(default)]
    pub custom_proxy_url: Option<String>,
    #[serde(default)]
    pub custom_proxy_urls: Vec<String>,
    #[serde(default = "default_true")]
    pub web_ai_enabled: bool,
    pub best_doh_url: Option<String>,
    #[serde(default)]
    pub best_doh_bootstrap_ip: Option<String>,
    #[serde(default)]
    pub cached_sni_proxy_ips: Vec<String>,
    pub custom_doh_urls: Vec<String>,
    pub auto_start_windows: bool,
    pub auto_patch_and_launch: bool,
    pub minimize_to_tray: bool,
    pub auto_mtu: bool,
    #[serde(default = "default_mtu")]
    pub vpn_mtu: u32,
    pub auto_heal: bool,
    #[serde(default = "default_true")]
    pub freeze_on_network_change: bool,
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    #[serde(default)]
    pub wsl_compat: bool,
    // Three distinct Google Antigravity editions on Windows:
    // 1) Antigravity 2.0 (standalone desktop app)
    // 2) Antigravity IDE (VS Code-based IDE)
    // 3) Antigravity CLI (agy terminal client)
    #[serde(default)]
    pub ag2_path: Option<String>,
    #[serde(default)]
    pub ide_path: Option<String>,
    #[serde(default)]
    pub cli_path: Option<String>,
    #[serde(default)]
    pub launch_ag2: bool,
    #[serde(default)]
    pub launch_ide: bool,
    #[serde(default)]
    pub launch_cli: bool,
    // OpenAI Codex clients on Windows (Desktop App, CLI, VS Code / Cursor IDE):
    #[serde(default)]
    pub codex_desktop_path: Option<String>,
    #[serde(default)]
    pub codex_cli_path: Option<String>,
    #[serde(default)]
    pub codex_ide_path: Option<String>,
    #[serde(default)]
    pub launch_codex_desktop: bool,
    #[serde(default)]
    pub launch_codex_cli: bool,
    #[serde(default)]
    pub launch_codex_ide: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            smart_dns_enabled: true,
            ag_transport: default_ag_transport(),
            language: default_language(),
            custom_proxy_url: None,
            custom_proxy_urls: Vec::new(),
            web_ai_enabled: true,
            best_doh_url: None,
            best_doh_bootstrap_ip: None,
            cached_sni_proxy_ips: Vec::new(),
            custom_doh_urls: Vec::new(),
            auto_start_windows: false,
            auto_patch_and_launch: false,
            minimize_to_tray: true,
            auto_mtu: true,
            vpn_mtu: 1380,
            auto_heal: true,
            freeze_on_network_change: true,
            notifications_enabled: true,
            wsl_compat: false,
            ag2_path: None,
            ide_path: None,
            cli_path: None,
            launch_ag2: false,
            launch_ide: false,
            launch_cli: false,
            codex_desktop_path: None,
            codex_cli_path: None,
            codex_ide_path: None,
            launch_codex_desktop: false,
            launch_codex_cli: false,
            launch_codex_ide: false,
        }
    }
}

impl AppConfig {
    pub fn has_launch_target(&self) -> bool {
        self.launch_ag2 || self.launch_ide || self.launch_cli
    }

    pub fn has_codex_launch_target(&self) -> bool {
        self.launch_codex_desktop || self.launch_codex_cli || self.launch_codex_ide
    }

    /// Returns normalized personal proxy fleet (deduplicated, preserving priority order;
    /// seamlessly migrates legacy single `custom_proxy_url` into the fleet).
    pub fn effective_custom_proxies(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for u in &self.custom_proxy_urls {
            let t = u.trim();
            if !t.is_empty() && !out.iter().any(|x| x == t) {
                out.push(t.to_string());
            }
        }
        if let Some(ref single) = self.custom_proxy_url {
            let t = single.trim();
            if !t.is_empty() && !out.iter().any(|x| x == t) {
                out.insert(0, t.to_string());
            }
        }
        out
    }

    /// Synchronizes `custom_proxy_urls` and legacy `custom_proxy_url` so both stay consistent.
    pub fn sync_custom_proxy_fields(&mut self) {
        let mut clean = self.effective_custom_proxies();
        clean.truncate(16);
        self.custom_proxy_url = clean.first().cloned();
        self.custom_proxy_urls = clean;
    }

    pub fn app_dir() -> PathBuf {
        let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".into());
        PathBuf::from(base).join("LunaPatcher")
    }

    pub fn legacy_app_dir() -> PathBuf {
        let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".into());
        PathBuf::from(base).join("AntigravityControl")
    }

    pub fn config_path() -> PathBuf {
        Self::app_dir().join("config.json")
    }

    pub fn meta_cache_path() -> PathBuf {
        Self::app_dir().join("meta_cache.json")
    }

    /// Migrates config & meta_cache seamlessly from legacy AntigravityControl -> LunaPatcher.
    pub fn migrate_legacy_if_needed() {
        let new_cfg = Self::config_path();
        if new_cfg.exists() {
            return;
        }
        let old_dir = Self::legacy_app_dir();
        let old_cfg = old_dir.join("config.json");
        if !old_cfg.exists() {
            return;
        }
        if let Some(parent) = new_cfg.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(raw) = fs::read_to_string(&old_cfg) {
            if let Ok(mut cfg) = serde_json::from_str::<Self>(&raw) {
                // Old config had only `ide_path`/`launch_ide` for Antigravity 2.0 — reset target choice so user
                // confirms among all 3 editions (2.0 / IDE / CLI) cleanly.
                if let Some(ref p) = cfg.ide_path {
                    let low = p.to_lowercase();
                    if low.ends_with("antigravity.exe") && !low.contains("antigravity ide") {
                        cfg.ag2_path = cfg.ide_path.take();
                    }
                }
                cfg.launch_ag2 = false;
                cfg.launch_ide = false;
                cfg.launch_cli = false;
                let _ = cfg.save();
                if cfg.auto_start_windows {
                    let _ = set_windows_autostart(true);
                }
            }
        }
        let old_cache = old_dir.join("meta_cache.json");
        let new_cache = Self::meta_cache_path();
        if old_cache.exists() && !new_cache.exists() {
            let _ = fs::copy(&old_cache, &new_cache);
        }
    }

    pub fn load() -> Self {
        Self::migrate_legacy_if_needed();
        let path = Self::config_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(mut cfg) = serde_json::from_str::<Self>(&raw) {
                if !matches!(cfg.vpn_mtu, 1280 | 1380 | 1420) {
                    cfg.vpn_mtu = 1380;
                }
                if !matches!(cfg.ag_transport.as_str(), "warp" | "smart_dns") {
                    cfg.ag_transport = default_ag_transport();
                }
                if !matches!(cfg.language.as_str(), "auto" | "en" | "ru" | "zh") {
                    cfg.language = default_language();
                }
                cfg.sync_custom_proxy_fields();
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let _guard = save_mutex().lock();
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        atomic_write_file(&path, json.as_bytes())
    }

    pub fn all_doh_urls(&self) -> Vec<String> {
        let mut urls: Vec<String> = self.custom_doh_urls.clone();
        for &u in DEFAULT_DOH_PROVIDERS {
            let s = u.to_string();
            if !urls.contains(&s) {
                urls.push(s);
            }
        }
        urls
    }
}

pub fn normalize_cache_key(path: &std::path::Path) -> String {
    path.to_string_lossy().to_lowercase()
}

pub fn load_meta_cache() -> HashMap<String, String> {
    let path = AppConfig::meta_cache_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return HashMap::new();
    };
    let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&raw) else {
        return HashMap::new();
    };
    // Normalize keys to lowercase and prune paths that no longer exist on disk.
    map.into_iter()
        .filter(|(k, _)| PathBuf::from(k).exists())
        .map(|(k, v)| (k.to_lowercase(), v))
        .collect()
}

pub fn save_meta_cache(cache: &HashMap<String, String>) {
    let _guard = save_mutex().lock();
    let path = AppConfig::meta_cache_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(cache) {
        let _ = atomic_write_file(&path, json.as_bytes());
    }
}

fn cleanup_legacy_autostart() {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        KEY_READ | KEY_WRITE,
    ) {
        let _ = key.delete_value(LEGACY_TASK_NAME);
        let _ = key.delete_value(AUTOSTART_TASK_NAME);
    }
    let _ = Command::new(system32_exe("schtasks.exe"))
        .args(["/Delete", "/TN", LEGACY_TASK_NAME, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

/// Uses Task Scheduler with /RL HIGHEST because Windows blocks requireAdministrator apps in HKCU\...\Run.
pub fn set_windows_autostart(enabled: bool) -> Result<(), String> {
    cleanup_legacy_autostart();

    let schtasks = system32_exe("schtasks.exe");
    if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let tr = format!("\"{}\" --autostart", exe.display());
        let out = Command::new(&schtasks)
            .args([
                "/Create",
                "/TN",
                AUTOSTART_TASK_NAME,
                "/TR",
                &tr,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Не удалось запустить schtasks: {}", e))?;

        if !out.status.success() {
            let code = out.status.code().unwrap_or(-1);
            return Err(format!(
                "Ошибка настройки задачи автозапуска Windows (код {})",
                code
            ));
        }
    } else {
        let _ = Command::new(&schtasks)
            .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    Ok(())
}

fn merge_wslconfig(existing: &str, enable: bool) -> String {
    let mut lines: Vec<String> = existing.lines().map(|l| l.to_string()).collect();
    if !enable {
        let mut out: Vec<String> = Vec::with_capacity(lines.len());
        let mut skip_marked = false;
        for line in lines {
            let trimmed = line.trim();
            if trimmed == "# LunaPatcher WSL2" {
                skip_marked = true;
                continue;
            }
            if skip_marked
                && (trimmed.eq_ignore_ascii_case("networkingMode=mirrored")
                    || trimmed.eq_ignore_ascii_case("dnsTunneling=true")
                    || trimmed.eq_ignore_ascii_case("autoProxy=true"))
            {
                continue;
            }
            skip_marked = false;
            out.push(line);
        }
        return out.join("\r\n");
    }

    let wanted = [
        ("networkingMode", "networkingMode=mirrored"),
        ("dnsTunneling", "dnsTunneling=true"),
        ("autoProxy", "autoProxy=true"),
    ];
    let mut in_wsl2 = false;
    let mut wsl2_idx: Option<usize> = None;
    let mut found_keys = [false; 3];
    for (idx, line) in lines.iter_mut().enumerate() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_wsl2 = t.eq_ignore_ascii_case("[wsl2]");
            if in_wsl2 && wsl2_idx.is_none() {
                wsl2_idx = Some(idx);
            }
            continue;
        }
        if in_wsl2 {
            let matched = t.split_once('=').and_then(|(k, _)| {
                let kt = k.trim();
                wanted
                    .iter()
                    .enumerate()
                    .find(|(_, (wk, _))| kt.eq_ignore_ascii_case(wk))
                    .map(|(wi, (_, wline))| (wi, *wline))
            });
            if let Some((wi, wline)) = matched {
                *line = wline.to_string();
                found_keys[wi] = true;
            }
        }
    }

    let mut missing: Vec<String> = Vec::new();
    for (wi, (_, wline)) in wanted.iter().enumerate() {
        if !found_keys[wi] {
            missing.push((*wline).to_string());
        }
    }
    if !missing.is_empty() {
        if let Some(sec_i) = wsl2_idx {
            let mut insert_at = sec_i + 1;
            while insert_at < lines.len() {
                let t = lines[insert_at].trim();
                if t.starts_with('[') && t.ends_with(']') {
                    break;
                }
                insert_at += 1;
            }
            lines.insert(insert_at, "# LunaPatcher WSL2".to_string());
            for (off, m) in missing.into_iter().enumerate() {
                lines.insert(insert_at + 1 + off, m);
            }
        } else {
            if !lines.is_empty() && !lines.last().map(|l| l.trim().is_empty()).unwrap_or(true) {
                lines.push(String::new());
            }
            lines.push("[wsl2]".to_string());
            lines.push("# LunaPatcher WSL2".to_string());
            lines.extend(missing);
        }
    }
    let mut out = lines.join("\r\n");
    if !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    out
}

/// Safely configures `%USERPROFILE%\.wslconfig` for WSL2 mirrored networking + DNS tunneling + autoProxy
/// so Antigravity/Codex/VS Code inside WSL share Windows NRPT & local proxy seamlessly.
pub fn configure_wsl_networking(enable: bool) -> Result<String, String> {
    let profile = std::env::var("USERPROFILE").map_err(|_| "USERPROFILE не найден".to_string())?;
    let path = PathBuf::from(profile).join(".wslconfig");
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let next = merge_wslconfig(&existing, enable);
    if !enable && next.trim().is_empty() {
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        return Ok("Настройки WSL (.wslconfig) очищены".into());
    }
    atomic_write_file(&path, next.as_bytes())?;
    if enable {
        Ok("WSL2 mirrored + DNS tunneling + autoProxy записаны в .wslconfig (выполните wsl --shutdown для применения)".into())
    } else {
        Ok("Параметры LunaPatcher удалены из .wslconfig".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wslconfig_merge_preserves_user_settings() {
        let base = "[wsl2]\r\nmemory=8GB\r\nprocessors=4\r\n";
        let enabled = merge_wslconfig(base, true);
        assert!(enabled.contains("memory=8GB"));
        assert!(enabled.contains("networkingMode=mirrored"));
        assert!(enabled.contains("dnsTunneling=true"));
        assert!(enabled.contains("autoProxy=true"));
        let disabled = merge_wslconfig(&enabled, false);
        assert!(disabled.contains("memory=8GB"));
        assert!(!disabled.contains("networkingMode=mirrored"));
    }
}
