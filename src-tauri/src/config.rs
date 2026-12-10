use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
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
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn save_mutex() -> &'static StdMutex<()> {
    SAVE_LOCK.get_or_init(|| StdMutex::new(()))
}

fn default_true() -> bool {
    true
}

fn default_mtu() -> u32 {
    1380
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub smart_dns_enabled: bool,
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
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            smart_dns_enabled: true,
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
            ag2_path: None,
            ide_path: None,
            cli_path: None,
            launch_ag2: false,
            launch_ide: false,
            launch_cli: false,
        }
    }
}

impl AppConfig {
    pub fn has_launch_target(&self) -> bool {
        self.launch_ag2 || self.launch_ide || self.launch_cli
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
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        fs::write(&tmp, &json).map_err(|e| e.to_string())?;
        if fs::rename(&tmp, &path).is_err() {
            fs::write(&path, &json).map_err(|e| e.to_string())?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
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
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        if fs::write(&tmp, &json).is_ok() && fs::rename(&tmp, &path).is_err() {
            let _ = fs::write(&path, &json);
            let _ = fs::remove_file(&tmp);
        }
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
    let _ = Command::new("schtasks")
        .args(["/Delete", "/TN", LEGACY_TASK_NAME, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

/// Uses Task Scheduler with /RL HIGHEST because Windows blocks requireAdministrator apps in HKCU\...\Run.
pub fn set_windows_autostart(enabled: bool) -> Result<(), String> {
    cleanup_legacy_autostart();

    if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let tr = format!("\"{}\" --autostart", exe.display());
        let out = Command::new("schtasks")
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
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    Ok(())
}
