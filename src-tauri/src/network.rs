use crate::syswin::system32_exe;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::ffi::c_void;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::sync::{watch, RwLock, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use winreg::{enums::*, RegKey};

static NRPT_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();
fn nrpt_mutex() -> &'static StdMutex<()> {
    NRPT_LOCK.get_or_init(|| StdMutex::new(()))
}

const CREATE_NO_WINDOW: u32 = 0x08000000;
const NRPT_COMMENT: &str = "LunaPatcherNRPT_v1";
const NRPT_REG_PATH: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const NRPT_GPO_PATH: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const DNS_CACHE_MAX_ENTRIES: usize = 512;
const DNS_MIN_TTL_SECS: u64 = 30;
const DNS_MAX_TTL_SECS: u64 = 90;
const DNS_RESPONSE_CLIENT_TTL_SECS: u32 = 30;

const AF_INET: u32 = 2;
const GAA_FLAG_SKIP_ALL_ADDRS: u32 = 0x000F;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const IF_OPER_STATUS_UP: i32 = 1;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_TUNNEL: u32 = 131;

pub const TEST_DOMAIN: &str = "daily-cloudcode-pa.googleapis.com";
pub const OAUTH_TEST_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

/// All Antigravity 2.0, IDE, CLI, Gemini & Google OAuth domains routed through local DoH relay via NRPT.
/// (Intentionally omits `accounts.google.com` to avoid Google security/CAPTCHA triggers on shared IPs.)
pub const TARGET_DOMAINS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "antigravity-pa.googleapis.com",
    "autopush-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "autopush-cloudcode-pa.sandbox.googleapis.com",
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "agentaicode.googleapis.com",
    "autopush-aicode.sandbox.googleapis.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "jetski-webchannel.googleapis.com",
    "www.googleapis.com",
    "oauth2.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "speech.googleapis.com",
    "antigravity.google",
    ".antigravity.google",
    "antigravity.google.com",
    "aistudio.google.com",
    "gemini.google.com",
    "stitch.google.com",
    "flow.google.com",
    "notebook.google.com",
    "notebooklm.google.com",
    "notebooklm.google",
    "geminiweb-pa.clients6.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "alkalimakersuiteapplets.pa.googleapis.com",
    "content-push.googleapis.com",
    "contribution.usercontent.google.com",
    // OpenAI / Codex (transparently handles MSIX Codex Desktop & CLI even when HTTPS_PROXY is stripped)
    "chatgpt.com",
    ".chatgpt.com",
    "openai.com",
    ".openai.com",
    "oaistatic.com",
    ".oaistatic.com",
    "oaiusercontent.com",
    ".oaiusercontent.com",
    // OpenAI / ChatGPT Voice (DOT / Realtime / LiveKit signaling & TURN-over-TLS)
    "livekit.cloud",
    ".livekit.cloud",
    "chatgpt.site",
    ".chatgpt.site",
    "chatgpt-team.site",
    ".chatgpt-team.site",
    "openai.org",
    ".openai.org",
    // Cursor / OpenCode (OpenRouter + Cursor APIs; omits Anthropic/Claude Code per design)
    "cursor.sh",
    ".cursor.sh",
    "cursor.com",
    ".cursor.com",
    "openrouter.ai",
    ".openrouter.ai",
];

/// Verified endpoints that reliably serve `www.googleapis.com` & `oauth2.googleapis.com`
/// (Google Frontend Anycast IPv4s first + SNI fallbacks — prevents first-launch OAuth EOF / TLS timeout!).
pub const OAUTH_SNI_FALLBACK_IPS: &[&str] = &[
    "142.250.74.10",  // Google Global Frontend Anycast (direct TLS 1.3 OK)
    "142.250.185.10", // Google Global Frontend Anycast
    "172.217.16.10",  // Google Global Frontend Anycast
    "188.130.251.99", // tamaev-gifts.xyz
    "91.218.247.249", // luma.dagami.ru
    "179.254.186.80", // dagami US
];

pub fn active_nrpt_domains() -> &'static [&'static str] {
    TARGET_DOMAINS
}

/// Built-in pool of live-verified SNI proxy IPs (NL/DE/US + RU-entry foreign-egress tunnels) used as
/// last-resort Direct SNI fallback when ALL DoH endpoints are blocked/throttled by ISP DPI.
/// Every candidate is verified live with Google's region-eligibility check before selection!
pub const FALLBACK_SNI_PROXY_IPS: &[&str] = &[
    "144.31.159.185",  // DE (pereval): daily+aicode+gemini OK
    "31.58.216.201",   // NL (bezmezhau): daily+aicode+gemini OK
    "144.31.159.214",  // DE (free.pereval.top): daily+aicode+gemini OK
    "144.31.159.229",  // DE (free.pereval.top): daily+aicode+gemini OK
    "143.20.64.55",    // NL (dns.bezmezhau.com): daily+aicode+gemini OK
    "188.130.251.99",  // DE (RU-entry foreign-egress): daily+aicode+gemini OK
    "109.120.187.249", // FI (dns.magicdns.ru): daily+aicode+gemini+NotebookLM+Stitch OK
    "46.183.16.7",     // NL (sync.bezmezhau.com): daily+aicode+gemini OK
    "179.254.186.80",  // US (dagami): daily+aicode+gemini OK
    "91.218.247.249",  // US (luma.dagami.ru): daily+aicode+gemini OK
    "191.217.212.117", // NL (wlrus)
    "31.31.207.68",    // NL (RU-entry foreign-egress)
    "152.228.98.30",   // BE/EU (cf.dns-ai.ru)
    "147.45.157.50",   // RU-entry foreign-egress backup
];

/// Only enforce non-Google-direct-IP check on the primary AI gate domain in the live relay;
/// secondary subdomains like `jetski-webchannel.googleapis.com` are legitimately passed direct by Smart DNS servers.
fn is_strict_proxied_domain(qname: &str) -> bool {
    let clean = qname.trim_end_matches('.').to_lowercase();
    clean == TEST_DOMAIN
}

/// Geo-sensitive AI domains that MUST be routed via a non-RU SNI proxy (never direct RU->Google),
/// even if the upstream Smart DNS server forgot to add them to its DNS rewrite zone!
fn is_ai_proxied_domain(qname: &str) -> bool {
    let clean = qname.trim_end_matches('.').to_lowercase();
    matches!(
        clean.as_str(),
        "daily-cloudcode-pa.googleapis.com"
            | "cloudcode-pa.googleapis.com"
            | "antigravity-pa.googleapis.com"
            | "autopush-cloudcode-pa.googleapis.com"
            | "daily-cloudcode-pa.sandbox.googleapis.com"
            | "autopush-cloudcode-pa.sandbox.googleapis.com"
            | "aicode.googleapis.com"
            | "businessaicode.googleapis.com"
            | "agentaicode.googleapis.com"
            | "autopush-aicode.sandbox.googleapis.com"
            | "generativelanguage.googleapis.com"
            | "aiplatform.googleapis.com"
            | "aisandbox-pa.googleapis.com"
            | "antigravity.google"
            | "antigravity.google.com"
            | "aistudio.google.com"
            | "gemini.google.com"
            | "stitch.google.com"
            | "flow.google.com"
            | "notebook.google.com"
            | "notebooklm.google.com"
            | "notebooklm.google"
            | "geminiweb-pa.clients6.google.com"
            | "alkalimakersuite-pa.clients6.google.com"
            | "alkalimakersuiteapplets.pa.googleapis.com"
            | "content-push.googleapis.com"
            | "contribution.usercontent.google.com"
            | "chatgpt.com"
            | "openai.com"
            | "oaistatic.com"
            | "oaiusercontent.com"
            | "livekit.cloud"
            | "chatgpt.site"
            | "chatgpt-team.site"
            | "openai.org"
            | "cursor.sh"
            | "cursor.com"
            | "openrouter.ai"
    ) || clean.ends_with(".antigravity.google")
        || clean.ends_with(".chatgpt.com")
        || clean.ends_with(".openai.com")
        || clean.ends_with(".oaistatic.com")
        || clean.ends_with(".oaiusercontent.com")
        || clean.ends_with(".livekit.cloud")
        || clean.ends_with(".chatgpt.site")
        || clean.ends_with(".chatgpt-team.site")
        || clean.ends_with(".openai.org")
        || clean.ends_with(".cursor.sh")
        || clean.ends_with(".cursor.com")
        || clean.ends_with(".openrouter.ai")
}

/// Google OAuth / profile endpoints prone to ISP DPI TLS drops on direct Google IPs.
fn is_oauth_proxied_domain(qname: &str) -> bool {
    let clean = qname.trim_end_matches('.').to_lowercase();
    matches!(clean.as_str(), "www.googleapis.com" | "oauth2.googleapis.com")
}

fn matches_domain_list(clean: &str, list: &[&str]) -> bool {
    list.iter().any(|&d| {
        if let Some(suffix) = d.strip_prefix('.') {
            clean == suffix || clean.ends_with(d)
        } else {
            clean == d
        }
    })
}

fn is_target_domain(qname: &str) -> bool {
    let clean = qname.trim_end_matches('.').to_lowercase();
    matches_domain_list(&clean, TARGET_DOMAINS)
}

/// Local relay auto-rewrite & resilience config:
/// - `oauth_proxy_ip`: dedicated verified SNI proxy for `www.googleapis.com` / `oauth2.googleapis.com`
///   when the primary Smart DNS doesn't proxy OAuth (prevents first-launch OAuth TLS handshake timeout!).
#[derive(Debug, Clone, Default)]
pub struct RelayProxyOverride {
    pub proxy_ip: Option<Ipv4Addr>,
    pub oauth_proxy_ip: Option<Ipv4Addr>,
    pub rewrite_ai_direct: bool,
    pub rewrite_oauth_direct: bool,
    pub direct_sni_only: bool,
    pub http1_only: bool,
}

static NRPT_GUID_SEQ: AtomicU64 = AtomicU64::new(1);
static RELAY_IP_CURSOR: AtomicUsize = AtomicUsize::new(0);
static SHARED_PROBE_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static SHARED_WEB_AI_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static IP_COUNTRY_CACHE: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIpForwardRow {
    dw_forward_dest: u32,
    dw_forward_mask: u32,
    dw_forward_policy: u32,
    dw_forward_next_hop: u32,
    dw_forward_if_index: u32,
    dw_forward_type: u32,
    dw_forward_proto: u32,
    dw_forward_age: u32,
    dw_forward_next_hop_as: u32,
    dw_forward_metric1: u32,
    dw_forward_metric2: u32,
    dw_forward_metric3: u32,
    dw_forward_metric4: u32,
    dw_forward_metric5: u32,
}

#[repr(C)]
struct IpAdapterAddressesHead {
    length: u32,
    if_index: u32,
    next: *mut IpAdapterAddressesHead,
    adapter_name: *mut u8,
    first_unicast: *mut c_void,
    first_anycast: *mut c_void,
    first_multicast: *mut c_void,
    first_dns: *mut c_void,
    dns_suffix: *mut u16,
    description: *mut u16,
    friendly_name: *mut u16,
    physical_address: [u8; 8],
    physical_address_len: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: i32,
}

#[link(name = "user32")]
extern "system" {
    fn SendMessageTimeoutW(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: *const u16,
        flags: u32,
        timeout: u32,
        result: *mut usize,
    ) -> isize;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(module_name: *const u16) -> isize;
    fn LoadLibraryW(module_name: *const u16) -> isize;
    fn GetProcAddress(module: isize, proc_name: *const u8) -> *const c_void;
}

#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetIpForwardTable(table: *mut c_void, size: *mut u32, order: i32) -> u32;
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *const c_void,
        addresses: *mut IpAdapterAddressesHead,
        size_pointer: *mut u32,
    ) -> u32;
}

fn broadcast_env_change() {
    let wide: Vec<u16> = "Environment\0".encode_utf16().collect();
    let mut res: usize = 0;
    unsafe {
        SendMessageTimeoutW(0xFFFF, 0x001A, 0, wide.as_ptr(), 0x0002, 1500, &mut res);
    }
}

pub fn flush_dns_cache() {
    unsafe {
        let _ = DnsFlushResolverCache();
    }
}

/// Calls undocumented-but-standard dnsapi.dll exports used by Windows PowerShell/CIM NRPT cmdlets
/// so Dnscache immediately reloads NRPT and forgets any previously unreachable loopback policy server.
fn notify_dnscache_policy_reload() {
    type DnsNotifyResolverFn = unsafe extern "system" fn(u32, *const c_void) -> u32;
    type FlushUnreachableFn = unsafe extern "system" fn() -> u32;

    unsafe {
        let dll_w: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
        let mut hmod = GetModuleHandleW(dll_w.as_ptr());
        if hmod == 0 {
            hmod = LoadLibraryW(dll_w.as_ptr());
        }
        if hmod != 0 {
            let p_notify = GetProcAddress(hmod, c"DnsNotifyResolver".as_ptr().cast());
            if !p_notify.is_null() {
                let f: DnsNotifyResolverFn = std::mem::transmute(p_notify);
                let _ = f(0, std::ptr::null());
            }
            let p_unreach = GetProcAddress(hmod, c"FlushDnsPolicyUnreachableStatus".as_ptr().cast());
            if !p_unreach.is_null() {
                let f: FlushUnreachableFn = std::mem::transmute(p_unreach);
                let _ = f();
            }
        }
    }
}

/// Returns true if Group Policy NRPT rules exist, which shadow local Dnscache NRPT rules on Windows.
pub fn has_gpo_nrpt_override() -> bool {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(key) = hklm.open_subkey(NRPT_GPO_PATH) {
        return key.enum_keys().flatten().next().is_some();
    }
    false
}

/// Replaces ALL `"http.proxy": "...53129..."` values in-place while preserving JSONC comments and formatting.
fn clean_proxy_in_jsonc(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut spans: Vec<(usize, usize)> = Vec::new();

    while i < len {
        if in_line_comment {
            if bytes[i] == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }

        if bytes[i] == b'"' {
            let key_start = i + 1;
            let mut j = key_start;
            while j < len {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'"' {
                    break;
                }
                j += 1;
            }
            if j >= len {
                break;
            }
            let key = &raw[key_start..j];
            i = j + 1;

            if key == "http.proxy" {
                let mut k = i;
                while k < len && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < len && bytes[k] == b':' {
                    k += 1;
                    while k < len && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < len && bytes[k] == b'"' {
                        let val_start = k + 1;
                        let mut v = val_start;
                        while v < len {
                            if bytes[v] == b'\\' {
                                v += 2;
                                continue;
                            }
                            if bytes[v] == b'"' {
                                break;
                            }
                            v += 1;
                        }
                        if v < len {
                            if raw[val_start..v].contains("53129") {
                                spans.push((val_start, v));
                            }
                            i = v + 1;
                        }
                    }
                }
            }
            continue;
        }

        i += 1;
    }

    if spans.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    for (s, e) in spans {
        out.push_str(&raw[cursor..s]);
        cursor = e;
    }
    out.push_str(&raw[cursor..]);
    Some(out)
}

pub fn clean_stale_proxy() -> Vec<String> {
    let mut fixed = Vec::new();
    let vars = ["AG_LS_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];
    let targets = [
        (HKEY_CURRENT_USER, r"Environment", "User"),
        (
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "Machine",
        ),
    ];

    for (root, subkey, scope) in targets {
        if let Ok(key) = RegKey::predef(root).open_subkey_with_flags(subkey, KEY_READ | KEY_WRITE) {
            for var in vars {
                if let Ok(val) = key.get_value::<String, _>(var) {
                    if (var == "AG_LS_PROXY" || val.contains("53129")) && key.delete_value(var).is_ok() {
                        fixed.push(format!("Удалена переменная {} {}", scope, var));
                    }
                }
            }
        }
    }

    // Clean VS Code settings.json for both Antigravity IDE (v2.x) and legacy Antigravity (v1.x).
    if let Ok(appdata) = std::env::var("APPDATA") {
        let base = PathBuf::from(appdata);
        for (label, folder) in [("Antigravity IDE", "Antigravity IDE"), ("Antigravity", "Antigravity")] {
            let settings = base.join(folder).join("User").join("settings.json");
            if let Ok(raw) = fs::read_to_string(&settings) {
                if raw.contains("53129") {
                    if let Some(cleaned) = clean_proxy_in_jsonc(&raw) {
                        if fs::write(&settings, cleaned).is_ok() {
                            fixed.push(format!("Очищен http.proxy в {}/settings.json", label));
                        }
                    }
                }
            }
        }
    }

    if let Ok(inet) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        KEY_READ | KEY_WRITE,
    ) {
        let enabled: u32 = inet.get_value("ProxyEnable").unwrap_or(0);
        let server: String = inet.get_value("ProxyServer").unwrap_or_default();
        if enabled == 1 && server.contains("53129") {
            let _ = inet.set_value("ProxyEnable", &0u32);
            fixed.push("Отключён WinProxy (53129)".into());
        }
    }

    if !fixed.is_empty() {
        broadcast_env_change();
    }
    fixed
}

#[derive(Debug, Clone, Serialize)]
pub struct VpnInfo {
    pub name: String,
    pub if_index: u32,
    pub current_mtu: u32,
    pub is_tun: bool,
    pub key: String,
}

unsafe fn read_pwstr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 512 && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[derive(Clone, Copy)]
struct DefaultRouteScore {
    is_split_half: bool,
    metric: u32,
}

/// Returns map of if_index -> best default-route score using properly 4-byte-aligned buffer.
fn default_route_scores() -> HashMap<u32, DefaultRouteScore> {
    let mut map: HashMap<u32, DefaultRouteScore> = HashMap::new();
    let half_mask = u32::from_ne_bytes([128, 0, 0, 0]);
    let mut size: u32 = 0;

    unsafe {
        let rc = GetIpForwardTable(std::ptr::null_mut(), &mut size, 0);
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return map;
        }
        let mut buf: Vec<u32> = Vec::new();
        let mut fetched = false;
        for _ in 0..3 {
            let words = ((size as usize).saturating_add(4096)).div_ceil(4);
            buf.resize(words, 0u32);
            let mut alloc_bytes = (buf.len() * 4) as u32;
            let rc2 = GetIpForwardTable(buf.as_mut_ptr() as *mut c_void, &mut alloc_bytes, 0);
            if rc2 == 0 {
                fetched = true;
                break;
            }
            if rc2 != ERROR_INSUFFICIENT_BUFFER {
                return map;
            }
            size = alloc_bytes.max(size.saturating_add(4096));
        }
        if !fetched || buf.is_empty() {
            return map;
        }
        let num = buf[0] as usize;
        let rows_ptr = buf.as_ptr().add(1) as *const MibIpForwardRow;
        let max_rows = ((buf.len() - 1) * 4) / std::mem::size_of::<MibIpForwardRow>();
        for i in 0..num.min(max_rows) {
            let row = *rows_ptr.add(i);
            let is_zero = row.dw_forward_dest == 0 && row.dw_forward_mask == 0;
            let is_half = (row.dw_forward_dest == 0 && row.dw_forward_mask == half_mask)
                || (row.dw_forward_dest == half_mask && row.dw_forward_mask == half_mask);
            if is_zero || is_half {
                let score = DefaultRouteScore {
                    is_split_half: is_half,
                    metric: row.dw_forward_metric1,
                };
                map.entry(row.dw_forward_if_index)
                    .and_modify(|prev| {
                        let better = (score.is_split_half && !prev.is_split_half)
                            || (score.is_split_half == prev.is_split_half && score.metric < prev.metric);
                        if better {
                            *prev = score;
                        }
                    })
                    .or_insert(score);
            }
        }
    }
    map
}

fn is_excluded_adapter(text: &str) -> bool {
    const EXCLUDED: &[&str] = &[
        "vethernet",
        "wsl",
        "hyper-v",
        "vmware",
        "virtualbox",
        "radmin",
        "hamachi",
        "zerotier",
        "docker",
        "teredo",
        "isatap",
        "6to4",
        "iphttps",
        "loopback",
        "npcap",
        "km-test",
        "bluetooth",
        "pppoe",
        "broadband",
        "высокоскоростн",
    ];
    let low = text.to_lowercase();
    EXCLUDED.iter().any(|ex| low.contains(ex))
}

fn matches_vpn_keyword(text: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "wintun", "wireguard", "tap-windows", "openvpn", "sing-box", "singbox", "vpn", "warp",
        "cloudflare", "amnezia", "hiddify", "nekobox", "happ", "outline", "mullvad", "proton",
        "v2ray", "xray", "tun", "tailscale", "clash", "mihomo", "nekoray", "throne", "v2rayn",
        "v2raytun", "flclash", "karing", "ikev2", "l2tp", "pptp", "sstp",
    ];
    if is_excluded_adapter(text) {
        return false;
    }
    let low = text.to_lowercase();
    KEYWORDS.iter().any(|k| {
        if *k == "tun" {
            low.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|tok| tok == "tun" || (tok.starts_with("tun") && tok[3..].chars().all(|c| c.is_ascii_digit())))
        } else {
            low.contains(k)
        }
    })
}

/// Pure native Win32 VPN/TUN adapter detector (< 2ms, properly aligned, route-metric-aware, PPPoE & LAN-VPN safe).
pub fn detect_active_vpn() -> Option<VpnInfo> {
    let route_scores = default_route_scores();
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = vec![0u64; (size as usize).div_ceil(8)];

    unsafe {
        let mut rc = GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_SKIP_ALL_ADDRS,
            std::ptr::null(),
            buf.as_mut_ptr() as *mut IpAdapterAddressesHead,
            &mut size,
        );
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(((size as usize) + 1024).div_ceil(8), 0);
            size = (buf.len() * 8) as u32;
            rc = GetAdaptersAddresses(
                AF_INET,
                GAA_FLAG_SKIP_ALL_ADDRS,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IpAdapterAddressesHead,
                &mut size,
            );
        }
        if rc != 0 {
            return None;
        }

        let mut cur = buf.as_ptr() as *const IpAdapterAddressesHead;
        let mut best_phys_metric: u32 = u32::MAX;
        // (score, explicit_vpn_keyword, info)
        let mut candidates: Vec<(DefaultRouteScore, bool, VpnInfo)> = Vec::new();

        while !cur.is_null() {
            let a = &*cur;
            if a.oper_status == IF_OPER_STATUS_UP && a.if_index != 0 {
                let name = read_pwstr(a.friendly_name);
                let desc = read_pwstr(a.description);
                let excluded = is_excluded_adapter(&name) || is_excluded_adapter(&desc);
                let route_opt = route_scores.get(&a.if_index).copied();
                let kw_match = !excluded && (matches_vpn_keyword(&name) || matches_vpn_keyword(&desc));
                let is_virtual_tun = !excluded && (a.if_type == IF_TYPE_PROP_VIRTUAL || a.if_type == IF_TYPE_TUNNEL);

                if a.if_type == IF_TYPE_PPP {
                    // Never treat home ISP PPPoE connections as VPN! Only match real Windows dial-up VPNs (IKEv2/L2TP/SSTP/PPTP).
                    if !excluded && kw_match && route_opt.is_some() {
                        let display = if !name.is_empty() { name } else { desc };
                        let score = route_opt.unwrap_or(DefaultRouteScore {
                            is_split_half: false,
                            metric: 0,
                        });
                        candidates.push((
                            score,
                            true,
                            VpnInfo {
                                key: format!("WIN:{}:{}", a.if_index, display),
                                name: display,
                                if_index: a.if_index,
                                current_mtu: a.mtu,
                                is_tun: false,
                            },
                        ));
                    } else if let Some(score) = route_opt {
                        if !score.is_split_half {
                            best_phys_metric = best_phys_metric.min(score.metric);
                        }
                    }
                } else if let Some(score) = route_opt {
                    if kw_match || is_virtual_tun {
                        let display = if !name.is_empty() { name } else { desc };
                        candidates.push((
                            score,
                            kw_match,
                            VpnInfo {
                                key: format!("TUN:{}:{}", a.if_index, display),
                                name: display,
                                if_index: a.if_index,
                                current_mtu: a.mtu,
                                is_tun: true,
                            },
                        ));
                    } else if !score.is_split_half {
                        best_phys_metric = best_phys_metric.min(score.metric);
                    }
                }
            }
            cur = a.next;
        }

        // Prefer split /1 TUN routes, then explicit VPN adapters, then lowest metric.
        candidates.sort_by(|(sa, ea, va), (sb, eb, vb)| {
            sb.is_split_half
                .cmp(&sa.is_split_half)
                .then_with(|| eb.cmp(ea))
                .then_with(|| sa.metric.cmp(&sb.metric))
                .then_with(|| va.if_index.cmp(&vb.if_index))
        });

        for (score, explicit_kw, info) in candidates {
            let beats_phys = if explicit_kw {
                score.metric <= best_phys_metric
            } else {
                // Unnamed virtual adapters must STRICTLY beat the physical NIC metric (or hold a /1 split route).
                score.metric < best_phys_metric
            };
            if !info.is_tun || score.is_split_half || beats_phys {
                return Some(info);
            }
        }
        None
    }
}

pub fn optimize_tun_mtu(vpn: &VpnInfo, target_mtu: u32) -> bool {
    if !vpn.is_tun || vpn.if_index == 0 {
        return false;
    }
    let clamped = match target_mtu {
        1280 | 1380 | 1420 => target_mtu,
        _ => 1380,
    };
    if vpn.current_mtu == clamped {
        return false;
    }
    let idx = vpn.if_index.to_string();
    let mtu_arg = format!("mtu={}", clamped);
    Command::new(system32_exe("netsh.exe"))
        .args(["interface", "ipv4", "set", "subinterface", &idx, &mtu_arg, "store=active"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Steps VPN TUN MTU downward (1420 -> 1380 -> 1280) when TLS handshake timeouts happen on VPN.
pub fn next_lower_mtu(current_mtu: u32) -> Option<u32> {
    if current_mtu > 1380 {
        Some(1380)
    } else if current_mtu > 1280 {
        Some(1280)
    } else {
        None
    }
}

fn is_our_nrpt_comment(comment: &str) -> bool {
    comment.starts_with("LunaPatcher") || comment.starts_with("Antigravity") || comment == NRPT_COMMENT
}

/// Pure native Windows Registry NRPT removal + Dnscache policy notification + cache flush.
/// Removes BOTH current LunaPatcher rules and legacy AntigravityControl rules.
pub fn remove_nrpt_rules() {
    let _guard = nrpt_mutex().lock().unwrap_or_else(|e| e.into_inner());
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut removed_any = false;
    if let Ok(cfg_key) = hklm.open_subkey_with_flags(NRPT_REG_PATH, KEY_READ | KEY_WRITE) {
        let mut to_delete = Vec::new();
        for sub_name in cfg_key.enum_keys().flatten() {
            if let Ok(rule_key) = cfg_key.open_subkey(&sub_name) {
                let comment: String = rule_key.get_value("Comment").unwrap_or_default();
                if is_our_nrpt_comment(&comment) {
                    to_delete.push(sub_name);
                }
            }
        }
        for sub_name in to_delete {
            if cfg_key.delete_subkey_all(&sub_name).is_ok() {
                removed_any = true;
            }
        }
    }
    if removed_any {
        notify_dnscache_policy_reload();
    }
    flush_dns_cache();
}

/// Zero-gap per-domain NRPT creation (matches Microsoft `Add-DnsClientNrptRule` format 1:1):
/// Windows Dnscache has a known bug where packing multiple domains into one `REG_MULTI_SZ Name` causes
/// only the first domain to match while domains #2..#N are silently ignored!
/// 1) Creates ONE GUID subkey per domain FIRST (with ConfigOptions=0x8 written LAST on each).
/// 2) Deletes all previous LunaPatcher/Antigravity GUIDs AFTER every new rule is complete (zero gap).
/// 3) Notifies Dnscache ONCE (`DnsNotifyResolver` + `FlushDnsPolicyUnreachableStatus`), waits 40ms, then flushes DNS cache.
pub fn apply_nrpt_rules(bind_ip: &str) -> Result<(), String> {
    let _guard = nrpt_mutex().lock().unwrap_or_else(|e| e.into_inner());
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (cfg_key, _) = hklm
        .create_subkey(NRPT_REG_PATH)
        .map_err(|e| format!("Реестр DnsPolicyConfig: {}", e))?;

    // Snapshot existing rules we own so we can delete them cleanly AFTER all new rules are written.
    let mut old_keys = Vec::new();
    for sub_name in cfg_key.enum_keys().flatten() {
        if let Ok(rule_key) = cfg_key.open_subkey(&sub_name) {
            let comment: String = rule_key.get_value("Comment").unwrap_or_default();
            if is_our_nrpt_comment(&comment) {
                old_keys.push(sub_name);
            }
        }
    }

    let domains = active_nrpt_domains();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1);
    let seq = NRPT_GUID_SEQ.fetch_add(1, Ordering::SeqCst);
    let batch_tag = ((ts ^ (seq << 16)) & 0xFFFF_FFFF) as u32;
    let mut created_guids: Vec<String> = Vec::with_capacity(domains.len());

    let write_res: Result<(), String> = (|| {
        for (idx, domain) in domains.iter().enumerate() {
            let new_guid = format!(
                "{{4C554E41-4E52-5054-{:04X}-{:08X}{:04X}}}",
                (seq & 0xFFFF) as u16,
                batch_tag,
                (idx as u16) + 1
            );
            let (rule_key, _) = cfg_key
                .create_subkey(&new_guid)
                .map_err(|e| format!("Создание NRPT правила ({}): {}", domain, e))?;
            created_guids.push(new_guid);

            let single_name: Vec<String> = vec![(*domain).to_string()];
            rule_key.set_value("Comment", &NRPT_COMMENT).map_err(|e| e.to_string())?;
            rule_key.set_value("DisplayName", &"LunaPatcher Smart DNS").map_err(|e| e.to_string())?;
            rule_key.set_value("IPSECCARestriction", &"").map_err(|e| e.to_string())?;
            rule_key.set_value("GenericDNSServers", &bind_ip).map_err(|e| e.to_string())?;
            rule_key.set_value("Name", &single_name).map_err(|e| e.to_string())?;
            rule_key.set_value("Version", &0x2u32).map_err(|e| e.to_string())?;
            // Write ConfigOptions last so Dnscache never reads a half-populated rule.
            rule_key.set_value("ConfigOptions", &0x8u32).map_err(|e| e.to_string())?;
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        for g in created_guids {
            let _ = cfg_key.delete_subkey_all(&g);
        }
        return Err(e);
    }

    let created_low: HashSet<String> = created_guids.iter().map(|g| g.to_lowercase()).collect();
    for old in old_keys {
        if !created_low.contains(&old.to_lowercase()) {
            let _ = cfg_key.delete_subkey_all(&old);
        }
    }

    notify_dnscache_policy_reload();
    std::thread::sleep(Duration::from_millis(40));
    flush_dns_cache();
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsProbeItem {
    pub url: String,
    pub host: String,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub ip: Option<String>,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_country: Option<String>,
    #[serde(skip)]
    pub ttfb_verified: bool,
    #[serde(skip)]
    pub oauth_ok: bool,
    #[serde(skip)]
    pub oauth_proxied: bool,
    #[serde(skip)]
    pub ai_full_coverage: bool,
    #[serde(skip)]
    pub proxy_geo_risky: bool,
    #[serde(skip)]
    pub sni_ai_rewrite: bool,
    #[serde(skip)]
    pub sni_oauth_rewrite: bool,
    #[serde(skip)]
    pub http1_only: bool,
}

fn is_invalid_proxy_ip(ip: &str) -> bool {
    let Ok(v4) = ip.parse::<Ipv4Addr>() else {
        return true;
    };
    let o = v4.octets();
    v4.is_unspecified()
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        // CGNAT 100.64.0.0/10 & benchmark/Clash fake-IP 198.18.0.0/15
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

fn is_google_direct_ip(ip: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "142.250.", "142.251.", "172.217.", "172.253.", "216.58.", "216.239.", "64.233.",
        "74.125.", "108.177.", "209.85.", "173.194.", "192.178.", "66.102.", "66.249.", "72.14.",
    ];
    PREFIXES.iter().any(|p| ip.starts_with(p))
}

fn build_a_query(domain: &str) -> Vec<u8> {
    let mut buf = vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for label in domain.split('.') {
        let b = label.as_bytes();
        buf.push(b.len() as u8);
        buf.extend_from_slice(b);
    }
    buf.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    buf
}

fn skip_dns_name(data: &[u8], mut pos: usize) -> Option<usize> {
    while pos < data.len() {
        let len = data[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        match len & 0xC0 {
            0xC0 => {
                if pos + 2 <= data.len() {
                    return Some(pos + 2);
                }
                return None;
            }
            0x00 => {
                let next = pos + 1 + (len as usize);
                if next > data.len() {
                    return None;
                }
                pos = next;
            }
            _ => return None, // RFC 1035 reserved label bits (01 / 10)
        }
    }
    None
}

fn parse_a_records(data: &[u8]) -> Vec<String> {
    let mut ips = Vec::new();
    if data.len() < 12 || (data[3] & 0x0F) != 0 {
        return ips;
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(data, pos) else { return ips };
        pos = next + 4;
        if pos > data.len() {
            return ips;
        }
    }
    for _ in 0..an {
        let Some(next) = skip_dns_name(data, pos) else { break };
        pos = next;
        if pos + 10 > data.len() {
            break;
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rclass = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(format!("{}.{}.{}.{}", data[pos], data[pos + 1], data[pos + 2], data[pos + 3]));
        }
        pos += rdlen;
    }
    ips
}

/// Extracts minimum answer TTL and rewrites answer TTLs in-place to <= max_ttl so Windows Dnscache never pins stale proxy IPs.
fn clamp_answer_ttls(data: &mut [u8], max_client_ttl: u32) -> u64 {
    if data.len() < 12 || (data[3] & 0x0F) != 0 {
        return DNS_MIN_TTL_SECS;
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(data, pos) else {
            return DNS_MIN_TTL_SECS;
        };
        pos = next + 4;
        if pos > data.len() {
            return DNS_MIN_TTL_SECS;
        }
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..an {
        let Some(next) = skip_dns_name(data, pos) else { break };
        pos = next;
        if pos + 10 > data.len() {
            break;
        }
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        if pos + 10 + rdlen > data.len() {
            break;
        }
        let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        let clamped = ttl.clamp(15, max_client_ttl);
        let bytes = clamped.to_be_bytes();
        data[pos + 4..pos + 8].copy_from_slice(&bytes);
        pos += 10 + rdlen;
    }
    min_ttl
        .map(|t| (t as u64).clamp(DNS_MIN_TTL_SECS, DNS_MAX_TTL_SECS))
        .unwrap_or(DNS_MIN_TTL_SECS)
}

fn parse_question(data: &[u8]) -> (String, u16, usize) {
    if data.len() < 17 {
        return (String::new(), 0, data.len());
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < data.len() {
        let len = data[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            pos += 2;
            break;
        }
        if pos + 1 + len > data.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&data[pos + 1..pos + 1 + len]).to_lowercase());
        pos += 1 + len;
    }
    let qtype = if pos + 4 <= data.len() {
        u16::from_be_bytes([data[pos], data[pos + 1]])
    } else {
        0
    };
    let q_end = (pos + 4).min(data.len());
    (labels.join("."), qtype, q_end)
}

fn build_empty_noerror(req: &[u8], q_end: usize) -> Vec<u8> {
    let end = q_end.clamp(12, req.len());
    let mut resp = req[..end].to_vec();
    resp[2] = (req[2] | 0x80) & 0xFD;
    resp[3] = 0x80;
    for b in &mut resp[6..12] {
        *b = 0;
    }
    resp
}

fn build_servfail(req: &[u8], q_end: usize) -> Vec<u8> {
    let end = q_end.clamp(12, req.len());
    let mut resp = req[..end].to_vec();
    resp[2] = (req[2] | 0x80) & 0xFD;
    resp[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
    for b in &mut resp[6..12] {
        *b = 0;
    }
    resp
}

/// Synthesizes a minimal RFC 1035 A-record DNS response pointing directly to a verified SNI proxy IPv4.
fn build_synthetic_a_response(req: &[u8], q_end: usize, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let end = q_end.clamp(12, req.len());
    let mut resp = Vec::with_capacity(end + 16);
    resp.extend_from_slice(&req[..end]);
    resp[2] = (req[2] | 0x80) & 0xF9; // QR=1, AA=0, TC=0, keep OPCODE & RD
    resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
    resp[4] = 0x00;
    resp[5] = 0x01; // QDCOUNT = 1
    resp[6] = 0x00;
    resp[7] = 0x01; // ANCOUNT = 1
    resp[8] = 0x00;
    resp[9] = 0x00; // NSCOUNT = 0
    resp[10] = 0x00;
    resp[11] = 0x00; // ARCOUNT = 0
    // Answer RR: pointer to question name (0xC00C), TYPE=A (1), CLASS=IN (1), TTL, RDLEN=4, IPv4
    resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    resp.extend_from_slice(&ttl.to_be_bytes());
    resp.extend_from_slice(&[0x00, 0x04]);
    resp.extend_from_slice(&ip.octets());
    resp
}

/// Extracts host and port from a DoH URL cleanly (handles `:8443`, `:2053`, query strings, uppercase, IPv6).
pub fn extract_host_and_port(url: &str) -> (String, u16) {
    if let Ok(parsed) = reqwest::Url::parse(url.trim()) {
        if let Some(host) = parsed.host_str() {
            let port = parsed.port_or_known_default().unwrap_or(443);
            return (host.trim_matches(['[', ']']).to_lowercase(), port);
        }
    }
    let trimmed = url.trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(trimmed);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_lowercase(), port);
        }
    }
    (authority.to_lowercase(), 443)
}

pub fn extract_host(url: &str) -> String {
    extract_host_and_port(url).0
}

fn base64url_encode_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

/// Live-verified bootstrap IPv4 fallbacks when ISP DNS blocks/poisons DoH hostname lookup.
fn bootstrap_ips_for_host(host: &str) -> &'static [&'static str] {
    match host {
        "tamaev-gifts.xyz" => &["188.130.251.99"],
        "luma.dagami.ru" => &["91.218.247.249"],
        "dns.bezmezhau.com" => &["31.58.216.201", "143.20.64.55"],
        "sync.bezmezhau.com" => &["185.236.10.189", "31.58.216.201", "178.18.158.197"],
        "dns.wlrus.cfd" => &["95.85.240.254", "138.124.254.134"],
        "cf.dns-ai.ru" => &["104.21.82.125", "172.67.157.232"],
        "d.webshiftvpn.ru" => &["31.31.207.68"],
        "dns.zapret.moe" => &["188.114.97.1", "188.114.96.1", "188.114.97.0"],
        "dns.dagami.ru" | "ad.dagami.ru" => &["48.102.213.179"],
        "free.pereval.top" | "pereval.portbuddy.tech" => &["153.80.200.170"],
        "5u35p8m9i7.cloudflare-gateway.com" => &["162.159.36.5", "162.159.36.20"],
        "dns.malw.link" => &["164.5.224.81", "179.254.166.171"],
        _ => &[],
    }
}

pub fn build_doh_client_ext(
    timeout_ms: u64,
    resolve_override: Option<(&str, IpAddr, u16)>,
    http1_only: bool,
) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .connect_timeout(Duration::from_millis(timeout_ms.min(2800)))
        .timeout(Duration::from_millis(timeout_ms))
        .pool_idle_timeout(Duration::from_secs(90));
    if http1_only {
        b = b.http1_only();
    }
    if let Some((host, ip, port)) = resolve_override {
        b = b.resolve(host, SocketAddr::new(ip, port));
    }
    b.build().unwrap_or_default()
}

pub fn build_doh_client(timeout_ms: u64, resolve_override: Option<(&str, IpAddr, u16)>) -> reqwest::Client {
    build_doh_client_ext(timeout_ms, resolve_override, false)
}

fn classify_reqwest_error(err: &reqwest::Error) -> String {
    let mut chain = format!("{:?} {}", err, err);
    let mut cur: Option<&(dyn Error + 'static)> = err.source();
    while let Some(src) = cur {
        chain.push(' ');
        chain.push_str(&src.to_string());
        cur = src.source();
    }
    let low = chain.to_lowercase();

    if low.contains("dns")
        || low.contains("failed to lookup")
        || low.contains("no such host")
        || low.contains("name or service")
        || low.contains("11001")
        || low.contains("11004")
    {
        return "Ошибка DNS-резолва хоста".into();
    }
    if err.is_timeout() || low.contains("timed out") || low.contains("timeout") {
        if err.is_connect() || low.contains("connect") {
            return "Таймаут подключения / DPI".into();
        }
        return "Таймаут ответа сервера".into();
    }
    if low.contains("tls")
        || low.contains("ssl")
        || low.contains("handshake")
        || low.contains("certificate")
        || low.contains("unexpected eof")
        || low.contains("connection reset")
        || low.contains("10054")
        || low.contains("10053")
        || low.contains("broken pipe")
    {
        return "Сброс TLS / DPI-фильтр".into();
    }
    if low.contains("refused") || low.contains("10061") {
        return "Соединение отклонено".into();
    }
    if low.contains("unreachable") || low.contains("10051") || low.contains("10065") {
        return "Нет маршрута до сервера".into();
    }
    if err.is_connect() {
        return "Нет соединения (:443)".into();
    }
    "Ошибка сетевого запроса".into()
}

fn check_doh_http_response(r: &reqwest::Response) -> Result<(), String> {
    let code = r.status().as_u16();
    if !r.status().is_success() {
        let msg = match code {
            403 => "HTTP 403 (доступ запрещён)".into(),
            405 => "HTTP 405 (POST откл.)".into(),
            429 => "HTTP 429 (лимит запросов)".into(),
            505 => "HTTP 505 (нужен HTTP/2)".into(),
            500..=599 => format!("HTTP {} (сбой сервера)", code),
            _ => format!("HTTP {}", code),
        };
        return Err(msg);
    }
    if let Some(ct) = r.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        let low = ct.to_lowercase();
        if low.contains("text/html") {
            return Err("Заглушка провайдера (HTML)".into());
        }
        if low.contains("text/plain") || low.contains("application/json") {
            return Err("Неверный тип ответа".into());
        }
    }
    Ok(())
}

/// Reads an HTTP response body up to `max_bytes`, failing if the server exceeds the cap (prevents OOM DoS).
async fn read_body_capped(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if (len as usize) > max_bytes {
            return Err("Слишком большой ответ".into());
        }
    }
    let mut out = Vec::with_capacity(max_bytes.min(4096));
    while let Some(chunk) = resp.chunk().await.map_err(|_| "Ошибка чтения ответа".to_string())? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err("Слишком большой ответ".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Sends an RFC 8484 DoH POST request and automatically falls back to RFC 8484 GET if POST is rejected.
async fn send_doh_query(client: &reqwest::Client, url: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    const MAX_DOH_PACKET_BYTES: usize = 4096;
    let post_res = client
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await;

    let first_err = match post_res {
        Ok(r) => match check_doh_http_response(&r) {
            Ok(()) => {
                let bytes = read_body_capped(r, MAX_DOH_PACKET_BYTES).await?;
                if bytes.len() >= 12 && (bytes[2] & 0x80) != 0 {
                    return Ok(bytes);
                }
                "Повреждённый DNS-пакет".to_string()
            }
            Err(http_err) => http_err,
        },
        Err(e) => classify_reqwest_error(&e),
    };

    let should_try_get = first_err.starts_with("HTTP 400")
        || first_err.starts_with("HTTP 403")
        || first_err.starts_with("HTTP 405")
        || first_err.starts_with("HTTP 415")
        || first_err.starts_with("HTTP 501")
        || first_err.starts_with("HTTP 505")
        || first_err == "Повреждённый DNS-пакет";

    if should_try_get {
        let sep = if url.contains('?') { '&' } else { '?' };
        let get_url = format!("{}{}dns={}", url, sep, base64url_encode_no_pad(query));
        if let Ok(r) = client
            .get(&get_url)
            .header("accept", "application/dns-message")
            .send()
            .await
        {
            if check_doh_http_response(&r).is_ok() {
                if let Ok(bytes) = read_body_capped(r, MAX_DOH_PACKET_BYTES).await {
                    if bytes.len() >= 12 && (bytes[2] & 0x80) != 0 {
                        return Ok(bytes);
                    }
                }
            }
        }
    }

    Err(first_err)
}

/// Measures actual TLS + HTTP TTFB to a specific Google hostname via a pinned SNI proxy IP.
async fn probe_sni_on_ip(ip_str: &str, host: &str, path: &str, accept_400_403: bool) -> Option<u64> {
    let ip: IpAddr = ip_str.parse().ok()?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .resolve(host, SocketAddr::new(ip, 443))
        .connect_timeout(Duration::from_millis(2400))
        .timeout(Duration::from_millis(3400))
        .build()
        .ok()?;
    let started = Instant::now();
    let res = client.get(format!("https://{}{}", host, path)).send().await.ok()?;
    let code = res.status().as_u16();
    let ok = if accept_400_403 {
        matches!(code, 200..=299 | 400 | 401 | 403 | 404)
    } else {
        matches!(code, 200..=299 | 401 | 404)
    };
    if ok {
        Some(started.elapsed().as_millis() as u64)
    } else {
        None
    }
}

fn is_google_sorry_or_geo_redirect(resp: &reqwest::Response) -> Option<&'static str> {
    let loc = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let low = loc.to_lowercase();
    if low.contains("google.com/sorry") || low.contains("/sorry/index") {
        return Some("Google /sorry (IP перегружен)");
    }
    if low.contains("location=unsupported") {
        return Some("Регион не поддерживается");
    }
    None
}

fn detect_web_ai_block_in_body(body_lower: &str) -> Option<&'static str> {
    if body_lower.contains("google.com/sorry")
        || body_lower.contains("/sorry/index")
        || body_lower.contains("unusual traffic from your computer")
        || body_lower.contains("подозрительный трафик")
    {
        return Some("Google /sorry (капча)");
    }
    if body_lower.contains("location=unsupported")
        || body_lower.contains("not available in your country")
        || body_lower.contains("unsupported_country")
        || body_lower.contains("unsupported country")
        || body_lower.contains("country is not supported")
    {
        return Some("Регион не поддерживается");
    }
    if body_lower.contains("you have been blocked")
        || body_lower.contains("error 1020")
        || body_lower.contains("access denied")
    {
        return Some("Блок WAF / IP (403)");
    }
    None
}

/// Shared Web-AI response check: rejects Google `/sorry`, geo-block redirects/pages, and non-challenge 403 WAF bans.
/// Allows `403` ONLY when Cloudflare serves an interactive browser JS challenge (`cf-mitigated: challenge`) with no block text.
pub(crate) async fn classify_web_ai_response(mut resp: reqwest::Response) -> (bool, u16, Option<&'static str>) {
    let code = resp.status().as_u16();
    if let Some(reason) = is_google_sorry_or_geo_redirect(&resp) {
        return (false, code, Some(reason));
    }
    let is_cf_challenge = resp
        .headers()
        .get("cf-mitigated")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("challenge"))
        .unwrap_or(false);

    if code == 200 || code == 403 {
        let mut prefix = Vec::with_capacity(4096);
        while prefix.len() < 4096 {
            match tokio::time::timeout(Duration::from_millis(600), resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    let take = (4096 - prefix.len()).min(chunk.len());
                    prefix.extend_from_slice(&chunk[..take]);
                }
                _ => break,
            }
        }
        let body_low = String::from_utf8_lossy(&prefix).to_lowercase();
        if let Some(reason) = detect_web_ai_block_in_body(&body_low) {
            return (false, code, Some(reason));
        }
    }

    if code == 403 {
        if is_cf_challenge {
            return (true, code, Some("CF-проверка (браузер OK)"));
        }
        return (false, code, Some("Блок WAF / региона (403)"));
    }
    if matches!(code, 200..=399) {
        (true, code, None)
    } else {
        (false, code, None)
    }
}

/// Finds the fastest live SNI proxy IP that completes TLS to `www.googleapis.com/oauth2/v2/userinfo`,
/// skipping IPs in `banned` (unless all candidates are banned).
pub async fn probe_oauth_sni_fallback(banned: &HashSet<Ipv4Addr>) -> Option<Ipv4Addr> {
    let mut candidates: Vec<Ipv4Addr> = OAUTH_SNI_FALLBACK_IPS
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .filter(|ip| !banned.contains(ip))
        .collect();
    if candidates.is_empty() {
        candidates = OAUTH_SNI_FALLBACK_IPS
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect();
    }
    let mut set = JoinSet::new();
    for v4 in candidates {
        set.spawn(async move {
            let ip_s = v4.to_string();
            let ms = probe_sni_on_ip(&ip_s, "www.googleapis.com", "/oauth2/v2/userinfo", true).await?;
            Some((v4, ms))
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some((v4, _))) = res {
            set.abort_all();
            return Some(v4);
        }
    }
    None
}

/// Measures actual TLS + HTTP TTFB to daily-cloudcode-pa.googleapis.com via a specific resolved proxy IP.
pub async fn measure_api_ttfb(ip_str: &str) -> Option<u64> {
    probe_sni_on_ip(ip_str, TEST_DOMAIN, "/", false).await
}

fn is_geo_blocked_country(cc: &str) -> bool {
    matches!(
        cc.to_ascii_uppercase().as_str(),
        "RU" | "BY" | "CN" | "IR" | "KP" | "SY" | "CU" | "VE"
    )
}

fn known_proxy_country(ip: &str) -> Option<&'static str> {
    match ip {
        // Known RU-entry Smart DNS relays (verified live via check_google_geo_via_ip for foreign egress!)
        "91.218.247.249" | "31.31.207.68" | "185.4.64.180" | "147.45.157.50" | "188.130.251.99" => Some("RU"),
        // Live-verified non-RU Smart DNS proxies
        "179.254.186.80" => Some("US"),
        "144.31.159.185" | "144.31.159.214" | "144.31.159.229" | "179.254.166.174" => Some("DE"),
        "191.217.212.117" | "31.58.216.201" | "143.20.64.55" | "46.183.16.27" | "46.183.16.7" => Some("NL"),
        "109.120.187.249" => Some("FI"),
        _ => None,
    }
}

/// Fast cached IP -> ISO country lookup. Checks instant known-IP table FIRST (0ms, immune to ipinfo 429!),
/// then falls back to `ipinfo.io/{ip}/country` and `api.country.is/{ip}`.
async fn lookup_ip_country(ip: &str) -> Option<String> {
    if let Some(known) = known_proxy_country(ip) {
        return Some(known.to_string());
    }
    let cache = IP_COUNTRY_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(cc) = cache.read().await.get(ip).cloned() {
        return Some(cc);
    }

    let client = reqwest::Client::builder()
        .no_proxy()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .connect_timeout(Duration::from_millis(1400))
        .timeout(Duration::from_millis(2000))
        .build()
        .ok();

    if let Some(cli) = client {
        if let Ok(resp) = cli.get(format!("https://ipinfo.io/{}/country", ip)).send().await {
            if resp.status().is_success() {
                if let Ok(raw) = read_body_capped(resp, 4096).await {
                    let cc = String::from_utf8_lossy(&raw).trim().to_ascii_uppercase();
                    if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
                        cache.write().await.insert(ip.to_string(), cc.clone());
                        return Some(cc);
                    }
                }
            }
        }
        // Fallback when ipinfo.io rate-limits (HTTP 429) or times out
        if let Ok(resp) = cli.get(format!("https://api.country.is/{}", ip)).send().await {
            if resp.status().is_success() {
                if let Ok(raw) = read_body_capped(resp, 16384).await {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                        if let Some(cc_raw) = val.get("country").and_then(|v| v.as_str()) {
                            let cc = cc_raw.trim().to_ascii_uppercase();
                            if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
                                cache.write().await.insert(ip.to_string(), cc.clone());
                                return Some(cc);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Checks AI domain coverage (`cloudcode-pa` + `aicode`).
/// Returns `(ai_full_coverage, needs_local_sni_ai_rewrite)`:
/// If upstream DoH returns direct Google IPs for `aicode`/`cloudcode-pa` (like `dns.wlrus.cfd` or `5u35p8m9i7`),
/// we probe `proxy_ip` directly with SNI `aicode.googleapis.com` — if the SNI proxy accepts it, our local
/// relay will transparently rewrite direct Google IPs to `proxy_ip`, achieving 100% full AI coverage!
async fn verify_ai_coverage_via_doh(
    url: &str,
    bootstrap_ip: Option<&str>,
    proxy_ip: &str,
    http1_only: bool,
) -> (bool, bool) {
    let (hostname, port) = extract_host_and_port(url);
    let override_ip = bootstrap_ip.and_then(|s| s.parse::<IpAddr>().ok());
    let cli = build_doh_client_ext(2000, override_ip.map(|ip| (hostname.as_str(), ip, port)), http1_only);
    let q_daily = build_a_query("daily-cloudcode-pa.googleapis.com");
    let q_aicode = build_a_query("aicode.googleapis.com");
    let (r_daily, r_aicode) = tokio::join!(
        send_doh_query(&cli, url, &q_daily),
        send_doh_query(&cli, url, &q_aicode)
    );
    let first_proxied_ip = |res: Result<Vec<u8>, String>| -> Option<String> {
        res.ok().and_then(|b| {
            parse_a_records(&b)
                .into_iter()
                .find(|ip| !is_invalid_proxy_ip(ip) && !is_google_direct_ip(ip))
        })
    };
    let daily_ip = first_proxied_ip(r_daily);
    let aicode_ip = first_proxied_ip(r_aicode);

    // Verify that the ACTUAL IPs returned by DoH for `daily-cloudcode-pa` and `aicode` actually work over HTTPS
    // (providers like sync.bezmezhau.com can return a healthy IP for generativelanguage while splitting
    // daily-cloudcode-pa / aicode onto dead or RU-rejected IPs!).
    if let (Some(dip), Some(aip)) = (daily_ip.as_deref(), aicode_ip.as_deref()) {
        let same_as_main = dip == proxy_ip && aip == proxy_ip;
        let (daily_ok, aicode_ok) = tokio::join!(
            probe_sni_on_ip(dip, "daily-cloudcode-pa.googleapis.com", "/", false),
            probe_sni_on_ip(aip, "aicode.googleapis.com", "/v1alpha:fetchConfig", true)
        );
        if daily_ok.is_some() && aicode_ok.is_some() {
            return (true, same_as_main);
        }
    }
    // Upstream DoH omitted or returned broken/direct-Google IPs for daily-cloudcode-pa / aicode ->
    // test our verified `proxy_ip` directly for BOTH and rewrite all AI domains to `proxy_ip`!
    let (p_daily, p_aicode) = tokio::join!(
        probe_sni_on_ip(proxy_ip, "daily-cloudcode-pa.googleapis.com", "/", false),
        probe_sni_on_ip(proxy_ip, "aicode.googleapis.com", "/v1alpha:fetchConfig", true)
    );
    if p_daily.is_some() && p_aicode.is_some() {
        return (true, true);
    }
    (false, false)
}

fn format_verified_reason(
    ttfb_ms: u64,
    country: Option<&str>,
    geo_risky: bool,
    ai_full: bool,
    oauth_proxied: bool,
    sni_rewrite: bool,
) -> String {
    let mut parts = vec![format!("{} мс", ttfb_ms)];
    if let Some(cc) = country {
        if geo_risky {
            parts.push(format!("{}!", cc));
        } else {
            parts.push(cc.to_string());
        }
    }
    if ai_full && oauth_proxied {
        parts.push(if sni_rewrite { "Full+SNI".into() } else { "Full".into() });
    } else if ai_full {
        parts.push(if sni_rewrite { "AI+SNI".into() } else { "AI+".into() });
    } else if oauth_proxied {
        parts.push("OAuth+".into());
    }
    parts.join(" · ")
}

/// Checks if a DoH candidate resolves `www.googleapis.com` and completes TLS to `/oauth2/v2/userinfo`.
/// Returns `(oauth_ok, oauth_proxied, needs_local_sni_oauth_rewrite)`:
/// If the DoH server returns a direct Google IP for `www.googleapis.com` (which Russian ISP DPI often drops!),
/// we test `proxy_ip` directly with SNI `www.googleapis.com` — if it succeeds, our local relay rewrites
/// `www.googleapis.com` & `oauth2.googleapis.com` to `proxy_ip`, eliminating DPI TLS drops!
async fn verify_oauth_via_doh(
    url: &str,
    bootstrap_ip: Option<&str>,
    proxy_ip: &str,
    http1_only: bool,
) -> (bool, bool, bool) {
    let (hostname, port) = extract_host_and_port(url);
    let override_ip = bootstrap_ip.and_then(|s| s.parse::<IpAddr>().ok());
    let doh_client = build_doh_client_ext(2000, override_ip.map(|ip| (hostname.as_str(), ip, port)), http1_only);
    let query = build_a_query("www.googleapis.com");
    if let Ok(bytes) = send_doh_query(&doh_client, url, &query).await {
        let ips = parse_a_records(&bytes);
        if let Some(ip_str) = ips.iter().find(|ip| !is_invalid_proxy_ip(ip)) {
            let proxied = !is_google_direct_ip(ip_str);
            if proxied {
                let ok = probe_sni_on_ip(ip_str, "www.googleapis.com", "/oauth2/v2/userinfo", true)
                    .await
                    .is_some();
                if ok {
                    return (true, true, false);
                }
            }
        }
    }
    // Upstream DoH either returned direct Google IP (DPI risk!) or failed -> test SNI proxy IP directly!
    if probe_sni_on_ip(proxy_ip, "www.googleapis.com", "/oauth2/v2/userinfo", true)
        .await
        .is_some()
    {
        return (true, true, true);
    }
    (false, false, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoogleGeoCheck {
    Allowed,
    GeoBlocked,
    Unknown,
}

/// Real Google region-eligibility probe via pinned SNI proxy IP.
/// - Supported egress (even behind a RU-entry tunnel like luma.dagami.ru / d.webshiftvpn.ru!)
///   returns HTTP 400 with `API_KEY_INVALID` / `INVALID_ARGUMENT` -> `Allowed`.
/// - Geo-blocked egress returns HTTP 400 with `FAILED_PRECONDITION` / `User location is not supported` -> `GeoBlocked`.
async fn check_google_geo_via_ip(ip_str: &str) -> GoogleGeoCheck {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return GoogleGeoCheck::Unknown;
    };
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .resolve("generativelanguage.googleapis.com", SocketAddr::new(ip, 443))
        .resolve("chatgpt.com", SocketAddr::new(ip, 443))
        .connect_timeout(Duration::from_millis(2200))
        .timeout(Duration::from_millis(3200))
        .build()
    else {
        return GoogleGeoCheck::Unknown;
    };
    let (gl_res, tr_res) = tokio::join!(
        client
            .get("https://generativelanguage.googleapis.com/v1beta/models?key=LUNAPATCHER_GEO_CHECK")
            .send(),
        client.get("https://chatgpt.com/cdn-cgi/trace").send()
    );
    // Check real egress country from Cloudflare trace FIRST (Google's GET /v1beta/models now returns
    // API_KEY_INVALID even from RU IPs, so trace catches RU/BY-egress nodes reliably).
    if let Ok(tr) = tr_res {
        if let Ok(raw) = read_body_capped(tr, 8192).await {
            let txt = String::from_utf8_lossy(&raw);
            for line in txt.lines() {
                if let Some(cc) = line.strip_prefix("loc=") {
                    if is_geo_blocked_country(cc.trim()) {
                        return GoogleGeoCheck::GeoBlocked;
                    }
                    break;
                }
            }
        }
    }
    let Ok(resp) = gl_res else {
        return GoogleGeoCheck::Unknown;
    };
    let Ok(raw) = read_body_capped(resp, 65536).await else {
        return GoogleGeoCheck::Unknown;
    };
    let body = String::from_utf8_lossy(&raw);
    if body.contains("User location is not supported") || body.contains("FAILED_PRECONDITION") {
        GoogleGeoCheck::GeoBlocked
    } else if body.contains("API_KEY_INVALID") || body.contains("INVALID_ARGUMENT") {
        GoogleGeoCheck::Allowed
    } else {
        GoogleGeoCheck::Unknown
    }
}

pub async fn probe_single_doh(
    client: reqwest::Client,
    url: String,
    allow_bootstrap: bool,
    verify_https: bool,
    saved_bootstrap_ip: Option<&str>,
) -> DnsProbeItem {
    let display_host = extract_host(&url);
    let (hostname, port) = extract_host_and_port(&url);
    let query = build_a_query(TEST_DOMAIN);
    let started = Instant::now();

    let mut used_bootstrap: Option<String> = None;
    let mut used_http1 = false;

    // If caller already knows a working bootstrap IP, try it FIRST (ALPN H2, then H1 fallback).
    let mut bytes_res: Option<Result<Vec<u8>, String>> = None;
    if let Some(sb) = saved_bootstrap_ip {
        if let Ok(ip_addr) = sb.parse::<IpAddr>() {
            let b_client = build_doh_client_ext(2400, Some((&hostname, ip_addr, port)), false);
            if let Ok(b) = send_doh_query(&b_client, &url, &query).await {
                used_bootstrap = Some(sb.to_string());
                bytes_res = Some(Ok(b));
            } else {
                let h1_client = build_doh_client_ext(2400, Some((&hostname, ip_addr, port)), true);
                if let Ok(b) = send_doh_query(&h1_client, &url, &query).await {
                    used_bootstrap = Some(sb.to_string());
                    used_http1 = true;
                    bytes_res = Some(Ok(b));
                }
            }
        }
    }

    let bytes_res = match bytes_res {
        Some(ok_res) => ok_res,
        None => match send_doh_query(&client, &url, &query).await {
            Ok(b) => Ok(b),
            Err(first_err) => {
                // Step 2: Retry over HTTP/1.1 via OS DNS (Cloudflare-fronted DoH like cf.dns-ai.ru / zapret.moe
                // often stalls on HTTP/2 ALPN under RU DPI + Zapret while succeeding over HTTP/1.1!).
                let h1_direct = build_doh_client_ext(2600, None, true);
                if let Ok(b) = send_doh_query(&h1_direct, &url, &query).await {
                    used_http1 = true;
                    Ok(b)
                } else if allow_bootstrap {
                    // Step 3: Try up to 3 bootstrap IPs IN PARALLEL (trying both H2 and H1 fallback per IP).
                    let bips: Vec<&str> = bootstrap_ips_for_host(&hostname)
                        .iter()
                        .copied()
                        .filter(|bip| Some(*bip) != saved_bootstrap_ip)
                        .take(3)
                        .collect();
                    let mut bset = JoinSet::new();
                    for bip in bips {
                        if let Ok(ip_addr) = bip.parse::<IpAddr>() {
                            let h_c = hostname.clone();
                            let u_c = url.clone();
                            let q_c = query.clone();
                            let bip_s = bip.to_string();
                            bset.spawn(async move {
                                let b_client = build_doh_client_ext(2400, Some((&h_c, ip_addr, port)), false);
                                if let Ok(b) = send_doh_query(&b_client, &u_c, &q_c).await {
                                    return Some((b, bip_s, false));
                                }
                                let h1_client = build_doh_client_ext(2400, Some((&h_c, ip_addr, port)), true);
                                send_doh_query(&h1_client, &u_c, &q_c)
                                    .await
                                    .ok()
                                    .map(|b| (b, bip_s, true))
                            });
                        }
                    }
                    let mut recovered: Option<(Vec<u8>, String, bool)> = None;
                    while let Some(res) = bset.join_next().await {
                        if let Ok(Some(hit)) = res {
                            recovered = Some(hit);
                            bset.abort_all();
                            break;
                        }
                    }
                    if let Some((b, bip, h1)) = recovered {
                        used_bootstrap = Some(bip);
                        used_http1 = h1;
                        Ok(b)
                    } else {
                        Err(first_err)
                    }
                } else {
                    Err(first_err)
                }
            }
        },
    };

    let bytes = match bytes_res {
        Ok(b) => b,
        Err(reason) => {
            return DnsProbeItem {
                url,
                host: display_host,
                ok: false,
                latency_ms: None,
                ip: None,
                reason,
                bootstrap_ip: None,
                proxy_country: None,
                ttfb_verified: false,
                oauth_ok: false,
                oauth_proxied: false,
                ai_full_coverage: false,
                proxy_geo_risky: false,
                sni_ai_rewrite: false,
                sni_oauth_rewrite: false,
                http1_only: false,
            };
        }
    };

    let ips = parse_a_records(&bytes);
    if ips.is_empty() {
        let rcode = bytes.get(3).map(|b| b & 0x0F).unwrap_or(0);
        let reason = match rcode {
            2 => "DNS SERVFAIL".into(),
            3 => "DNS NXDOMAIN".into(),
            5 => "DNS REFUSED".into(),
            _ => "Нет A-записи".into(),
        };
        return DnsProbeItem {
            url,
            host: display_host,
            ok: false,
            latency_ms: None,
            ip: None,
            reason,
            bootstrap_ip: used_bootstrap,
            proxy_country: None,
            ttfb_verified: false,
            oauth_ok: false,
            oauth_proxied: false,
            ai_full_coverage: false,
            proxy_geo_risky: false,
            sni_ai_rewrite: false,
            sni_oauth_rewrite: false,
            http1_only: used_http1,
        };
    }

    if ips.iter().any(|ip| is_invalid_proxy_ip(ip)) {
        let bad_ip = ips
            .iter()
            .find(|ip| is_invalid_proxy_ip(ip))
            .cloned()
            .unwrap_or_default();
        return DnsProbeItem {
            url,
            host: display_host,
            ok: false,
            latency_ms: None,
            ip: Some(bad_ip.clone()),
            reason: format!("Заглушка ({})", bad_ip),
            bootstrap_ip: used_bootstrap,
            proxy_country: None,
            ttfb_verified: false,
            oauth_ok: false,
            oauth_proxied: false,
            ai_full_coverage: false,
            proxy_geo_risky: false,
            sni_ai_rewrite: false,
            sni_oauth_rewrite: false,
            http1_only: used_http1,
        };
    }

    let proxy_ips: Vec<String> = ips
        .iter()
        .filter(|ip| !is_google_direct_ip(ip))
        .cloned()
        .collect();
    if proxy_ips.is_empty() {
        let first_ip = ips[0].clone();
        let reason = if is_invalid_proxy_ip(&first_ip) {
            format!("Заглушка ({})", first_ip)
        } else {
            format!("Прямой IP Google ({})", first_ip)
        };
        return DnsProbeItem {
            url,
            host: display_host,
            ok: false,
            latency_ms: None,
            ip: Some(first_ip),
            reason,
            bootstrap_ip: used_bootstrap,
            proxy_country: None,
            ttfb_verified: false,
            oauth_ok: false,
            oauth_proxied: false,
            ai_full_coverage: false,
            proxy_geo_risky: false,
            sni_ai_rewrite: false,
            sni_oauth_rewrite: false,
            http1_only: used_http1,
        };
    }

    // Parallel TCP:443 check across top 3 proxy IPs (2200ms cap) to avoid false timeouts on high-jitter links.
    let mut tcp_set = JoinSet::new();
    for cand_ip in proxy_ips.iter().take(3).cloned() {
        tcp_set.spawn(async move {
            let addr = format!("{}:443", cand_ip);
            let ok = tokio::time::timeout(Duration::from_millis(2200), TcpStream::connect(&addr))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
            if ok { Some(cand_ip) } else { None }
        });
    }
    let mut working_ip: Option<String> = None;
    while let Some(res) = tcp_set.join_next().await {
        if let Ok(Some(ip)) = res {
            working_ip = Some(ip);
            tcp_set.abort_all();
            break;
        }
    }

    let Some(ip) = working_ip else {
        let first_ip = proxy_ips[0].clone();
        return DnsProbeItem {
            url,
            host: display_host,
            ok: false,
            latency_ms: None,
            ip: Some(first_ip.clone()),
            reason: format!("Порт {}:443 недоступен", first_ip),
            bootstrap_ip: used_bootstrap,
            proxy_country: None,
            ttfb_verified: false,
            oauth_ok: false,
            oauth_proxied: false,
            ai_full_coverage: false,
            proxy_geo_risky: false,
            sni_ai_rewrite: false,
            sni_oauth_rewrite: false,
            http1_only: used_http1,
        };
    };

    if verify_https {
        let (
            ttfb_opt,
            (oauth_ok, oauth_proxied, sni_oauth_rewrite),
            (ai_full_coverage, sni_ai_rewrite),
            proxy_country,
            geo_check,
        ) = tokio::join!(
            measure_api_ttfb(&ip),
            verify_oauth_via_doh(&url, used_bootstrap.as_deref(), &ip, used_http1),
            verify_ai_coverage_via_doh(&url, used_bootstrap.as_deref(), &ip, used_http1),
            lookup_ip_country(&ip),
            check_google_geo_via_ip(&ip)
        );
        if geo_check == GoogleGeoCheck::GeoBlocked {
            return DnsProbeItem {
                url,
                host: display_host,
                ok: false,
                latency_ms: None,
                ip: Some(ip),
                reason: "HTTP 400 (регион Google)".into(),
                bootstrap_ip: used_bootstrap,
                proxy_country,
                ttfb_verified: false,
                oauth_ok: false,
                oauth_proxied: false,
                ai_full_coverage: false,
                proxy_geo_risky: true,
                sni_ai_rewrite: false,
                sni_oauth_rewrite: false,
                http1_only: used_http1,
            };
        }
        // If Google's live geo check explicitly confirmed ALLOWED, even a RU-entry tunnel (luma/webshiftvpn/tamaev) is NOT geo-risky!
        let proxy_geo_risky = match geo_check {
            GoogleGeoCheck::Allowed => false,
            GoogleGeoCheck::GeoBlocked => true,
            GoogleGeoCheck::Unknown => proxy_country
                .as_deref()
                .map(is_geo_blocked_country)
                .unwrap_or(false),
        };
        return match ttfb_opt {
            Some(ttfb_ms) => {
                let tag = format_verified_reason(
                    ttfb_ms,
                    proxy_country.as_deref(),
                    proxy_geo_risky,
                    ai_full_coverage,
                    oauth_proxied,
                    sni_ai_rewrite || sni_oauth_rewrite,
                );
                DnsProbeItem {
                    url,
                    host: display_host,
                    ok: true,
                    latency_ms: Some(ttfb_ms),
                    ip: Some(ip),
                    reason: tag,
                    bootstrap_ip: used_bootstrap,
                    proxy_country,
                    ttfb_verified: true,
                    oauth_ok,
                    oauth_proxied,
                    ai_full_coverage,
                    proxy_geo_risky,
                    sni_ai_rewrite,
                    sni_oauth_rewrite,
                    http1_only: used_http1,
                }
            }
            None => DnsProbeItem {
                url,
                host: display_host,
                ok: false,
                latency_ms: None,
                ip: Some(ip),
                reason: "Прокси не отвечает по HTTPS (TLS)".into(),
                bootstrap_ip: used_bootstrap,
                proxy_country,
                ttfb_verified: false,
                oauth_ok: false,
                oauth_proxied: false,
                ai_full_coverage: false,
                proxy_geo_risky,
                sni_ai_rewrite: false,
                sni_oauth_rewrite: false,
                http1_only: used_http1,
            },
        };
    }

    let ms = started.elapsed().as_millis() as u64;
    let suffix = if used_bootstrap.is_some() { " (bootstrap)" } else { "" };
    DnsProbeItem {
        url,
        host: display_host,
        ok: true,
        latency_ms: Some(ms),
        ip: Some(ip),
        reason: format!("TCP {} мс{}", ms, suffix),
        bootstrap_ip: used_bootstrap,
        proxy_country: None,
        ttfb_verified: false,
        oauth_ok: false,
        oauth_proxied: false,
        ai_full_coverage: false,
        proxy_geo_risky: false,
        sni_ai_rewrite: false,
        sni_oauth_rewrite: false,
        http1_only: used_http1,
    }
}

/// Probes direct SNI-proxy IP fallbacks (cached + built-in pool) when ALL DoH servers are blocked/down.
/// Tests real TLS + Google region eligibility (`generativelanguage`) + `aicode` + `www.googleapis.com`.
pub async fn probe_direct_sni_fallbacks(extra_ips: &[String]) -> Option<DnsProbeItem> {
    let mut seen = HashSet::new();
    let mut candidates: Vec<String> = Vec::new();
    for ip in extra_ips.iter().map(|s| s.as_str()).chain(FALLBACK_SNI_PROXY_IPS.iter().copied()) {
        let trimmed = ip.trim();
        if !trimmed.is_empty() && !is_invalid_proxy_ip(trimmed) && seen.insert(trimmed.to_string()) {
            candidates.push(trimmed.to_string());
        }
    }
    if candidates.is_empty() {
        return None;
    }

    let sem = Arc::new(Semaphore::new(6));
    let mut set = JoinSet::new();
    for ip in candidates {
        let permit_sem = sem.clone();
        set.spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            let (ttfb_opt, geo_check, aicode_opt, oauth_opt, country) = tokio::join!(
                measure_api_ttfb(&ip),
                check_google_geo_via_ip(&ip),
                probe_sni_on_ip(&ip, "aicode.googleapis.com", "/", false),
                probe_sni_on_ip(&ip, "www.googleapis.com", "/oauth2/v2/userinfo", true),
                lookup_ip_country(&ip)
            );
            let ttfb_ms = ttfb_opt?;
            if geo_check == GoogleGeoCheck::GeoBlocked {
                return None;
            }
            let geo_risky = match geo_check {
                GoogleGeoCheck::Allowed => false,
                GoogleGeoCheck::GeoBlocked => true,
                GoogleGeoCheck::Unknown => country.as_deref().map(is_geo_blocked_country).unwrap_or(false),
            };
            let ai_full = aicode_opt.is_some();
            let oauth_ok = oauth_opt.is_some();
            let tag = format!(
                "Direct SNI · {}",
                format_verified_reason(ttfb_ms, country.as_deref(), geo_risky, ai_full, oauth_ok, true)
            );
            Some(DnsProbeItem {
                url: format!("sni://{}", ip),
                host: format!("SNI-прокси {}", ip),
                ok: true,
                latency_ms: Some(ttfb_ms),
                ip: Some(ip),
                reason: tag,
                bootstrap_ip: None,
                proxy_country: country,
                ttfb_verified: true,
                oauth_ok,
                oauth_proxied: oauth_ok,
                ai_full_coverage: ai_full,
                proxy_geo_risky: geo_risky,
                sni_ai_rewrite: true,
                sni_oauth_rewrite: oauth_ok,
                http1_only: false,
            })
        });
    }

    let mut passed: Vec<DnsProbeItem> = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(item)) = res {
            passed.push(item);
        }
    }
    passed.sort_by(|a, b| {
        a.proxy_geo_risky
            .cmp(&b.proxy_geo_risky)
            .then_with(|| b.oauth_ok.cmp(&a.oauth_ok))
            .then_with(|| b.ai_full_coverage.cmp(&a.ai_full_coverage))
            .then_with(|| a.latency_ms.unwrap_or(9999).cmp(&b.latency_ms.unwrap_or(9999)))
    });
    passed.into_iter().next()
}

/// Summarizes why all DNS probes failed into (short_status, detailed_diagnostics).
pub fn summarize_dns_failures(results: &[DnsProbeItem]) -> (String, String) {
    if results.is_empty() {
        return (
            "DNS не проверены".into(),
            "Список DoH-серверов пуст. Добавьте сервер или нажмите «Починить».".into(),
        );
    }
    let total = results.len();
    let mut c_timeout = 0usize;
    let mut c_tls = 0usize;
    let mut c_dns = 0usize;
    let mut c_google = 0usize;
    let mut c_port = 0usize;
    let mut c_http = 0usize;
    let mut c_other = 0usize;

    for r in results.iter().filter(|i| !i.ok) {
        let low = r.reason.to_lowercase();
        if low.contains("таймаут") {
            c_timeout += 1;
        } else if low.contains("tls") || low.contains("https") || low.contains("dpi") || low.contains("заглуш") {
            c_tls += 1;
        } else if low.contains("резолв") || low.contains("nxdomain") || low.contains("servfail") || low.contains("refused") {
            c_dns += 1;
        } else if low.contains("прямой ip google") {
            c_google += 1;
        } else if low.contains(":443") || low.contains("отклонено") || low.contains("маршрут") {
            c_port += 1;
        } else if low.contains("http ") {
            c_http += 1;
        } else {
            c_other += 1;
        }
    }

    let mut buckets: Vec<(&str, &str, usize)> = vec![
        ("таймаут / DPI", "таймаут (DPI)", c_timeout),
        ("сброс TLS / HTTPS", "сброс TLS/HTTPS", c_tls),
        ("ошибка DNS-резолва", "ошибка DNS-резолва", c_dns),
        ("прямой IP Google", "прямой IP Google", c_google),
        ("порт 443 закрыт", "порт 443 закрыт", c_port),
        ("HTTP ошибки", "HTTP ошибка", c_http),
        ("сетевая ошибка", "прочие сбои", c_other),
    ];
    buckets.sort_by_key(|a| std::cmp::Reverse(a.2));

    let top_short = buckets
        .first()
        .filter(|b| b.2 > 0)
        .map(|b| b.0)
        .unwrap_or("нет ответа");

    let parts: Vec<String> = buckets
        .iter()
        .filter(|b| b.2 > 0)
        .take(3)
        .map(|b| format!("{} — {}", b.2, b.1))
        .collect();

    let short_mode = format!("DNS недоступны ({})", top_short);
    let hint = if c_dns >= c_timeout && c_dns > 0 {
        "Попробуйте «Починить» (сброс кэша/NRPT + bootstrap IP)."
    } else if c_timeout + c_tls > 0 {
        "Провайдер/DPI режет DoH или TLS. Нажмите «Починить» или включите VPN (TUN)."
    } else if c_google > 0 {
        "Серверы отдают прямой IP Google без проксирования AI. Включите VPN (TUN)."
    } else {
        "Нажмите «Починить» или включите VPN (TUN)."
    };

    let detail = format!("0/{} серверов: {}. {}", total, parts.join(", "), hint);
    (short_mode, detail)
}

/// Two-stage benchmark with bounded concurrency (avoids router/DPI bursts):
/// 1) Stage 1 (max 8 concurrent): DoH + bootstrap fallback + TCP:443 check across all servers.
/// 2) Stage 2 (max 6 concurrent): Real TLS + HTTP TTFB + live Google region check + SNI AI/OAuth capability
///    verification on ALL Stage-1 passing candidates (no top-10 unverified tail!).
pub async fn benchmark_all_doh(urls: Vec<String>, allow_bootstrap: bool) -> Vec<DnsProbeItem> {
    let client = build_doh_client(4000, None);
    let stage1_sem = Arc::new(Semaphore::new(8));

    let mut set = JoinSet::new();
    for u in urls {
        let cli = client.clone();
        let sem = stage1_sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            probe_single_doh(cli, u, allow_bootstrap, false, None).await
        });
    }

    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            results.push(item);
        }
    }

    results.sort_by(|a, b| match (a.ok, b.ok) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (true, true) => a.latency_ms.unwrap_or(9999).cmp(&b.latency_ms.unwrap_or(9999)),
        (false, false) => a.host.cmp(&b.host),
    });

    // Stage 2: verify ALL Stage-1 passing candidates (bounded to 6 concurrent) so ZERO unverified entries leak into pick_winner!
    let pass_indices: Vec<(usize, String, String, Option<String>, bool)> = results
        .iter()
        .enumerate()
        .filter_map(|(idx, r)| {
            if r.ok {
                r.ip.clone()
                    .map(|ip| (idx, ip, r.url.clone(), r.bootstrap_ip.clone(), r.http1_only))
            } else {
                None
            }
        })
        .collect();

    if !pass_indices.is_empty() {
        let stage2_sem = Arc::new(Semaphore::new(6));
        let mut ttfb_set = JoinSet::new();
        for (idx, ip, url, bip, h1) in pass_indices {
            let sem = stage2_sem.clone();
            ttfb_set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                let (
                    ttfb_opt,
                    (oauth_ok, oauth_proxied, sni_oauth_rewrite),
                    (ai_full_coverage, sni_ai_rewrite),
                    proxy_country,
                    geo_check,
                ) = tokio::join!(
                    measure_api_ttfb(&ip),
                    verify_oauth_via_doh(&url, bip.as_deref(), &ip, h1),
                    verify_ai_coverage_via_doh(&url, bip.as_deref(), &ip, h1),
                    lookup_ip_country(&ip),
                    check_google_geo_via_ip(&ip)
                );
                (
                    idx,
                    ttfb_opt,
                    oauth_ok,
                    oauth_proxied,
                    sni_oauth_rewrite,
                    ai_full_coverage,
                    sni_ai_rewrite,
                    proxy_country,
                    geo_check,
                )
            });
        }
        while let Some(res) = ttfb_set.join_next().await {
            let Ok((
                idx,
                ttfb_opt,
                oauth_ok,
                oauth_proxied,
                sni_oauth_rewrite,
                ai_full_coverage,
                sni_ai_rewrite,
                proxy_country,
                geo_check,
            )) = res
            else {
                continue;
            };
            if let Some(item) = results.get_mut(idx) {
                item.proxy_country = proxy_country;
                if geo_check == GoogleGeoCheck::GeoBlocked {
                    item.ok = false;
                    item.ttfb_verified = false;
                    item.oauth_ok = false;
                    item.oauth_proxied = false;
                    item.ai_full_coverage = false;
                    item.proxy_geo_risky = true;
                    item.sni_ai_rewrite = false;
                    item.sni_oauth_rewrite = false;
                    item.latency_ms = None;
                    item.reason = "HTTP 400 (регион Google)".into();
                    continue;
                }
                let geo_risky = match geo_check {
                    GoogleGeoCheck::Allowed => false,
                    GoogleGeoCheck::GeoBlocked => true,
                    GoogleGeoCheck::Unknown => item
                        .proxy_country
                        .as_deref()
                        .map(is_geo_blocked_country)
                        .unwrap_or(false),
                };
                item.proxy_geo_risky = geo_risky;
                match ttfb_opt {
                    Some(ttfb_ms) => {
                        item.ok = true;
                        item.ttfb_verified = true;
                        item.oauth_ok = oauth_ok;
                        item.oauth_proxied = oauth_proxied;
                        item.ai_full_coverage = ai_full_coverage;
                        item.sni_ai_rewrite = sni_ai_rewrite;
                        item.sni_oauth_rewrite = sni_oauth_rewrite;
                        item.latency_ms = Some(ttfb_ms);
                        item.reason = format_verified_reason(
                            ttfb_ms,
                            item.proxy_country.as_deref(),
                            geo_risky,
                            ai_full_coverage,
                            oauth_proxied,
                            sni_ai_rewrite || sni_oauth_rewrite,
                        );
                    }
                    None => {
                        item.ok = false;
                        item.ttfb_verified = false;
                        item.oauth_ok = false;
                        item.oauth_proxied = false;
                        item.ai_full_coverage = false;
                        item.sni_ai_rewrite = false;
                        item.sni_oauth_rewrite = false;
                        item.latency_ms = None;
                        item.reason = "Прокси не отвечает по HTTPS (TLS)".into();
                    }
                }
            }
        }

        // Priority: ok > ttfb_verified > geo-clean > oauth_ok > full AI coverage > oauth_proxied > lowest TTFB!
        results.sort_by(|a, b| match (a.ok, b.ok) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => b
                .ttfb_verified
                .cmp(&a.ttfb_verified)
                .then_with(|| a.proxy_geo_risky.cmp(&b.proxy_geo_risky))
                .then_with(|| b.oauth_ok.cmp(&a.oauth_ok))
                .then_with(|| b.ai_full_coverage.cmp(&a.ai_full_coverage))
                .then_with(|| b.oauth_proxied.cmp(&a.oauth_proxied))
                .then_with(|| a.latency_ms.unwrap_or(9999).cmp(&b.latency_ms.unwrap_or(9999))),
            (false, false) => a.host.cmp(&b.host),
        });
    }

    results
}

fn shared_probe_client() -> &'static reqwest::Client {
    SHARED_PROBE_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            .connect_timeout(Duration::from_millis(2600))
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap_or_default()
    })
}

pub async fn check_external_geo() -> Option<(String, String)> {
    let client = shared_probe_client();
    if let Ok(resp) = client.get("https://ipinfo.io/json").send().await {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let (Some(ip), Some(cc)) = (
                    val.get("ip").and_then(|v| v.as_str()),
                    val.get("country").and_then(|v| v.as_str()),
                ) {
                    return Some((ip.to_string(), cc.to_string()));
                }
            }
        }
    }
    // Fallback when ipinfo.io rate-limits a shared VPN exit IP (HTTP 429).
    if let Ok(resp) = client.get("https://api.country.is/").send().await {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let (Some(ip), Some(cc)) = (
                    val.get("ip").and_then(|v| v.as_str()),
                    val.get("country").and_then(|v| v.as_str()),
                ) {
                    return Some((ip.to_string(), cc.to_string()));
                }
            }
        }
    }
    None
}

/// Fast parallel internet reachability check (prevents false DNS failover/freeze during sleep wake or offline Wi-Fi).
pub async fn has_basic_internet() -> bool {
    let mut set = JoinSet::new();
    for target in ["77.88.8.8:443", "1.1.1.1:443", "8.8.8.8:443"] {
        set.spawn(async move {
            tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(target))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false)
        });
    }
    while let Some(res) = set.join_next().await {
        if matches!(res, Ok(true)) {
            set.abort_all();
            return true;
        }
    }
    false
}

pub async fn probe_antigravity_endpoint() -> Option<u64> {
    probe_antigravity_endpoint_via(None).await
}

pub async fn probe_antigravity_endpoint_via(proxy_port: Option<u16>) -> Option<u64> {
    // Use a fresh non-pooled probe so newly switched NRPT or local WARP proxy is honored immediately.
    let mut builder = reqwest::Client::builder()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .connect_timeout(Duration::from_millis(2800))
        .timeout(Duration::from_secs(4))
        .pool_max_idle_per_host(0);
    builder = if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{}", port)).ok()?;
        builder.proxy(proxy).http1_only()
    } else {
        builder.no_proxy()
    };
    let client = builder.build().ok()?;
    let started = Instant::now();
    let res = client.get(format!("https://{}/", TEST_DOMAIN)).send().await.ok()?;
    let code = res.status().as_u16();
    if matches!(code, 200..=299 | 401 | 404) {
        Some(started.elapsed().as_millis() as u64)
    } else {
        None
    }
}

/// Verifies that OpenAI / Codex API endpoint is reachable and not geo-blocked (HTTP 200/401 = OK, 403 = blocked).
pub async fn probe_codex_endpoint(proxy_port: Option<u16>) -> Option<u64> {
    let mut builder = reqwest::Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .connect_timeout(Duration::from_millis(3200))
        .timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(0);
    builder = if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{}", port)).ok()?;
        builder.proxy(proxy)
    } else {
        builder.no_proxy()
    };
    let client = builder.build().ok()?;
    let started = Instant::now();
    let res = client
        .get("https://api.openai.com/v1/models")
        .header(reqwest::header::USER_AGENT, "codex-cli")
        .send()
        .await
        .ok()?;
    let code = res.status().as_u16();
    if matches!(code, 200..=299 | 401) {
        Some(started.elapsed().as_millis() as u64)
    } else {
        None
    }
}

/// Verifies that TLS handshake to `https://www.googleapis.com/oauth2/v2/userinfo` succeeds (HTTP 401/200).
pub async fn probe_oauth_tls() -> Option<u64> {
    probe_oauth_tls_via(None).await
}

pub async fn probe_oauth_tls_via(proxy_port: Option<u16>) -> Option<u64> {
    let mut builder = reqwest::Client::builder()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .connect_timeout(Duration::from_millis(2800))
        .timeout(Duration::from_secs(4))
        .pool_max_idle_per_host(0);
    builder = if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{}", port)).ok()?;
        builder.proxy(proxy).http1_only()
    } else {
        builder.no_proxy()
    };
    let client = builder.build().ok()?;
    let started = Instant::now();
    let res = client.get(OAUTH_TEST_URL).send().await.ok()?;
    let code = res.status().as_u16();
    if matches!(code, 200..=299 | 400 | 401 | 403) {
        Some(started.elapsed().as_millis() as u64)
    } else {
        None
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WebAiProbeItem {
    pub id: String,
    pub name: String,
    pub host: String,
    pub url: String,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

fn shared_web_ai_client() -> &'static reqwest::Client {
    SHARED_WEB_AI_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            .connect_timeout(Duration::from_millis(3000))
            .timeout(Duration::from_millis(6500))
            .pool_max_idle_per_host(0)
            .build()
            .unwrap_or_default()
    })
}

/// Live end-to-end HTTPS check for all 6 Web AI services through our local WARP/PAC proxy (or direct/VPN when proxy_port is None).
pub async fn probe_web_ai_services(proxy_port: Option<u16>) -> Vec<WebAiProbeItem> {
    const TARGETS: &[(&str, &str, &str, &str)] = &[
        ("chatgpt", "ChatGPT", "chatgpt.com", "https://chatgpt.com/"),
        ("claude", "Claude", "claude.ai", "https://claude.ai/"),
        ("gemini", "Gemini", "gemini.google.com", "https://gemini.google.com/app"),
        (
            "notebooklm",
            "NotebookLM",
            "notebook.google.com",
            "https://notebook.google.com/",
        ),
        ("stitch", "Google Stitch", "stitch.google.com", "https://stitch.google.com/"),
        ("aistudio", "Google AI Studio", "aistudio.google.com", "https://aistudio.google.com/"),
        ("grok", "Grok", "grok.com", "https://grok.com/"),
        (
            "copilot",
            "Copilot",
            "copilot.microsoft.com",
            "https://copilot.microsoft.com/",
        ),
    ];

    let cli = if let Some(port) = proxy_port {
        reqwest::Proxy::https(format!("http://127.0.0.1:{}", port))
            .ok()
            .and_then(|p| {
                reqwest::Client::builder()
                    .proxy(p)
                    .http1_only()
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(Duration::from_millis(5500))
                    .timeout(Duration::from_millis(8500))
                    .pool_max_idle_per_host(0)
                    .build()
                    .ok()
            })
            .unwrap_or_else(|| shared_web_ai_client().clone())
    } else {
        shared_web_ai_client().clone()
    };
    let mut set = JoinSet::new();
    for (idx, &(id, name, host, url)) in TARGETS.iter().enumerate() {
        let cli_c = cli.clone();
        set.spawn(async move {
            let started = Instant::now();
            match cli_c
                .get(url)
                .header(
                    reqwest::header::USER_AGENT,
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
                )
                .send()
                .await
            {
                Ok(resp) => {
                    let ms = started.elapsed().as_millis() as u64;
                    let (ok, code, note) = classify_web_ai_response(resp).await;
                    let detail = match (ok, note) {
                        (true, Some(n)) => format!("{} · {} мс", n, ms),
                        (true, None) => format!("HTTP {} · {} мс", code, ms),
                        (false, Some(n)) => n.into(),
                        (false, None) => format!("HTTP {}", code),
                    };
                    (
                        idx,
                        WebAiProbeItem {
                            id: id.into(),
                            name: name.into(),
                            host: host.into(),
                            url: url.into(),
                            ok,
                            latency_ms: if ok { Some(ms) } else { None },
                            detail,
                        },
                    )
                }
                Err(e) => (
                    idx,
                    WebAiProbeItem {
                        id: id.into(),
                        name: name.into(),
                        host: host.into(),
                        url: url.into(),
                        ok: false,
                        latency_ms: None,
                        detail: classify_reqwest_error(&e),
                    },
                ),
            }
        });
    }

    let mut indexed = Vec::with_capacity(TARGETS.len());
    while let Some(res) = set.join_next().await {
        if let Ok(pair) = res {
            indexed.push(pair);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, item)| item).collect()
}

#[derive(Clone)]
struct CachedDns {
    packet: Vec<u8>,
    soft_refresh_at: Instant,
    hard_expire_at: Instant,
}

type DnsCache = Arc<RwLock<HashMap<String, CachedDns>>>;
type RefreshSet = Arc<RwLock<HashSet<String>>>;

pub struct DohRelayHandle {
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    pub bind_ip: String,
    pub primary_proxy_ip: Option<Ipv4Addr>,
    pub oauth_proxy_ip: Option<Ipv4Addr>,
}

impl DohRelayHandle {
    pub fn signal_stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let abort_h = handle.abort_handle();
            if tokio::time::timeout(Duration::from_millis(400), handle).await.is_err() {
                abort_h.abort();
            }
        }
    }
}

impl Drop for DohRelayHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn record_doh_failure(
    fail_streak: &AtomicU32,
    last_fail_notify_epoch: &AtomicU64,
    upstream_host: &str,
    on_doh_fail: &Option<UnboundedSender<String>>,
) {
    let count = fail_streak.fetch_add(1, Ordering::SeqCst) + 1;
    // Require 3 consecutive upstream failures to avoid false-positive failovers on brief Wi-Fi bursts.
    if count >= 3 {
        let now = unix_now_secs();
        let prev = last_fail_notify_epoch.load(Ordering::SeqCst);
        // Cooldown-based re-trigger (15s) instead of permanent one-shot AtomicBool.
        if now.saturating_sub(prev) >= 15
            && last_fail_notify_epoch
                .compare_exchange(prev, now, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            if let Some(tx) = on_doh_fail {
                let _ = tx.send(upstream_host.to_string());
            }
        }
    }
}

/// Returns Ok(packet) only for healthy DNS answers:
/// - Rejects SERVFAIL (2), REFUSED (5), and invalid/private sinkhole IPs on all domains.
/// - Automatically rewrites direct Google IPs on AI domains (`aicode`, `cloudcode-pa`, `antigravity-pa`, etc.)
///   and OAuth domains (`www.googleapis.com`, `oauth2.googleapis.com`) to the verified SNI proxy IP when
///   `proxy_override` is enabled — preventing RU geo-blocks and ISP DPI TLS cuts even when the Smart DNS
///   provider omitted those domains from its zone!
async fn fetch_doh_upstream(
    cli: &reqwest::Client,
    upstream: &str,
    raw_req: &[u8],
    qname: &str,
    qtype: u16,
    q_end: usize,
    proxy_override: &RelayProxyOverride,
) -> Option<Vec<u8>> {
    // Dedicated split-proxy routing (0ms local synthetic A-record):
    if qtype == 1 && is_oauth_proxied_domain(qname) {
        if let Some(oip) = proxy_override.oauth_proxy_ip {
            return Some(build_synthetic_a_response(
                raw_req,
                q_end,
                oip,
                DNS_RESPONSE_CLIENT_TTL_SECS,
            ));
        }
    }
    if qtype == 1 && proxy_override.rewrite_ai_direct && is_ai_proxied_domain(qname) {
        if let Some(ip) = proxy_override.proxy_ip {
            return Some(build_synthetic_a_response(
                raw_req,
                q_end,
                ip,
                DNS_RESPONSE_CLIENT_TTL_SECS,
            ));
        }
    }
    if proxy_override.direct_sni_only {
        if qtype == 1 && is_target_domain(qname) {
            if let Some(ip) = proxy_override.proxy_ip {
                return Some(build_synthetic_a_response(
                    raw_req,
                    q_end,
                    ip,
                    DNS_RESPONSE_CLIENT_TTL_SECS,
                ));
            }
        }
        return None;
    }

    let mut doh_body = raw_req.to_vec();
    if doh_body.len() >= 2 {
        doh_body[0] = 0;
        doh_body[1] = 0;
    }
    let out = send_doh_query(cli, upstream, &doh_body).await.ok()?;
    let rcode = out.get(3).map(|b| b & 0x0F).unwrap_or(2);
    if rcode == 2 || rcode == 5 {
        return None;
    }
    if rcode == 0 && qtype == 1 {
        let ips = parse_a_records(&out);
        if !ips.is_empty() {
            // Reject the entire answer if ANY A-record is private/loopback/sinkhole (prevents DNS rebinding).
            if ips.iter().any(|ip| is_invalid_proxy_ip(ip)) {
                return None;
            }
            let all_direct_google = ips.iter().all(|ip| is_google_direct_ip(ip));
            if all_direct_google {
                if let Some(proxy_ip) = proxy_override.proxy_ip {
                    let should_rewrite = (proxy_override.rewrite_ai_direct && is_ai_proxied_domain(qname))
                        || (proxy_override.rewrite_oauth_direct && is_oauth_proxied_domain(qname));
                    if should_rewrite {
                        return Some(build_synthetic_a_response(
                            raw_req,
                            q_end,
                            proxy_ip,
                            DNS_RESPONSE_CLIENT_TTL_SECS,
                        ));
                    }
                }
                if is_strict_proxied_domain(qname) {
                    return None;
                }
            }
        }
    }
    Some(out)
}

async fn store_dns_cache(cache: &DnsCache, key: String, mut packet: Vec<u8>, qtype: u16) -> Vec<u8> {
    if packet.len() < 12 || (packet[3] & 0x0F) != 0 {
        return packet;
    }
    // Extract real upstream TTL (30..=90s) BEFORE rewriting client answer TTL to 30s.
    let ttl_secs = clamp_answer_ttls(&mut packet, DNS_RESPONSE_CLIENT_TTL_SECS);
    // Never cache empty A-record answers.
    if qtype == 1 && parse_a_records(&packet).is_empty() {
        return packet;
    }
    let soft_secs = (ttl_secs * 7 / 10).max(15);
    let hard_secs = ttl_secs.clamp(DNS_MIN_TTL_SECS, DNS_MAX_TTL_SECS);

    let now = Instant::now();
    let mut guard = cache.write().await;
    if guard.len() >= DNS_CACHE_MAX_ENTRIES {
        guard.retain(|_, v| v.hard_expire_at > now);
        if guard.len() >= DNS_CACHE_MAX_ENTRIES {
            guard.clear();
        }
    }
    guard.insert(
        key,
        CachedDns {
            packet: packet.clone(),
            soft_refresh_at: now + Duration::from_secs(soft_secs),
            hard_expire_at: now + Duration::from_secs(hard_secs),
        },
    );
    packet
}

const HOT_PREWARM_DOMAINS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "www.googleapis.com",
];

/// Pre-warms hot Antigravity domains concurrently (capped at 500ms); skips OAuth if already served synthetically.
async fn prewarm_hot_domains(
    cli: reqwest::Client,
    upstream: String,
    cache: DnsCache,
    proxy_override: RelayProxyOverride,
) {
    if proxy_override.direct_sni_only {
        return;
    }
    let mut set = JoinSet::new();
    for &dom in HOT_PREWARM_DOMAINS {
        if proxy_override.oauth_proxy_ip.is_some() && is_oauth_proxied_domain(dom) {
            continue;
        }
        let c = cli.clone();
        let up = upstream.clone();
        let cache_c = cache.clone();
        let ov_c = proxy_override.clone();
        let dom_s = dom.to_string();
        set.spawn(async move {
            let query = build_a_query(&dom_s);
            let q_len = query.len();
            if let Some(resp) = fetch_doh_upstream(&c, &up, &query, &dom_s, 1, q_len, &ov_c).await {
                let _ = store_dns_cache(&cache_c, format!("{}:1", dom_s), resp, 1).await;
            }
        });
    }
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        while set.join_next().await.is_some() {}
    })
    .await;
}

/// Pre-warms remaining unique TARGET_DOMAINS in background (skips domains already answered synthetically at 0ms).
fn spawn_prewarm_cache(
    cli: reqwest::Client,
    upstream: String,
    cache: DnsCache,
    proxy_override: RelayProxyOverride,
    mut stop_rx: watch::Receiver<bool>,
) {
    if proxy_override.direct_sni_only {
        return;
    }
    tokio::spawn(async move {
        if *stop_rx.borrow() {
            return;
        }
        let mut seen: HashSet<String> = HOT_PREWARM_DOMAINS.iter().map(|s| s.to_string()).collect();
        let mut set = JoinSet::new();
        for &dom in TARGET_DOMAINS {
            let clean = dom.trim_start_matches('.').to_lowercase();
            if clean.is_empty() || !seen.insert(clean.clone()) {
                continue;
            }
            if proxy_override.oauth_proxy_ip.is_some() && is_oauth_proxied_domain(&clean) {
                continue;
            }
            let c = cli.clone();
            let up = upstream.clone();
            let cache_c = cache.clone();
            let ov_c = proxy_override.clone();
            set.spawn(async move {
                let query = build_a_query(&clean);
                let q_len = query.len();
                if let Some(resp) = fetch_doh_upstream(&c, &up, &query, &clean, 1, q_len, &ov_c).await {
                    let _ = store_dns_cache(&cache_c, format!("{}:1", clean), resp, 1).await;
                }
            });
        }
        if *stop_rx.borrow() {
            set.abort_all();
            return;
        }
        tokio::select! {
            _ = stop_rx.changed() => {
                set.abort_all();
            }
            _ = async {
                while set.join_next().await.is_some() {}
            } => {}
        }
    });
}

pub async fn start_doh_relay(
    upstream_url: String,
    bootstrap_ip: Option<String>,
    proxy_override: RelayProxyOverride,
    on_doh_fail: Option<UnboundedSender<String>>,
) -> Result<DohRelayHandle, String> {
    // Rotate loopback IP (.53 -> .54 -> .55) on each start so Windows Dnscache never carries stale unreachable state.
    const CANDIDATES: [&str; 3] = ["127.0.0.53", "127.0.0.54", "127.0.0.55"];
    let start_idx = RELAY_IP_CURSOR.fetch_add(1, Ordering::Relaxed) % CANDIDATES.len();
    let mut socket_opt = None;
    let mut chosen_ip = String::new();
    for offset in 0..CANDIDATES.len() {
        let cand = CANDIDATES[(start_idx + offset) % CANDIDATES.len()];
        if let Ok(sock) = UdpSocket::bind(format!("{}:53", cand)).await {
            socket_opt = Some(sock);
            chosen_ip = cand.to_string();
            break;
        }
    }
    let socket = socket_opt.ok_or_else(|| "Порт 53 на 127.0.0.53-55 занят".to_string())?;

    let (shutdown_tx, mut stop_rx) = watch::channel(false);
    let upstream = upstream_url.clone();
    let upstream_host = extract_host(&upstream_url);
    let (hostname, port) = extract_host_and_port(&upstream_url);
    let override_ip = bootstrap_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
    let client = build_doh_client_ext(
        3200,
        override_ip.map(|ip| (hostname.as_str(), ip, port)),
        proxy_override.http1_only,
    );
    let cache: DnsCache = Arc::new(RwLock::new(HashMap::new()));
    let refreshing: RefreshSet = Arc::new(RwLock::new(HashSet::new()));
    let fail_streak = Arc::new(AtomicU32::new(0));
    let last_fail_notify = Arc::new(AtomicU64::new(0));

    // Sole-owner UdpSocket pattern: replies travel through reply_tx -> socket drops in 0ms on shutdown!
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<(Vec<u8>, SocketAddr)>();
    let child_shutdown = stop_rx.clone();
    let cli_task = client.clone();
    let up_task = upstream.clone();
    let cache_task = cache.clone();
    let ov_task = proxy_override.clone();

    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut workers = JoinSet::new();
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
                Some((pkt, peer)) = reply_rx.recv() => {
                    let _ = socket.send_to(&pkt, peer).await;
                }
                res = socket.recv_from(&mut buf) => {
                    let (len, peer) = match res {
                        Ok(pair) => pair,
                        Err(e) => {
                            // On Windows UDP, ICMP port-unreachable surfaces as WSAECONNRESET (10054) — harmless.
                            if e.raw_os_error() != Some(10054) {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            continue;
                        }
                    };
                    if len < 12 {
                        continue;
                    }
                    while workers.try_join_next().is_some() {}
                    if workers.len() >= 64 {
                        let (_, _, q_end) = parse_question(&buf[..len]);
                        let _ = reply_tx.send((build_servfail(&buf[..len], q_end), peer));
                        continue;
                    }

                    let req = buf[..len].to_vec();
                    let tx = reply_tx.clone();
                    let cli = cli_task.clone();
                    let up = up_task.clone();
                    let host = upstream_host.clone();
                    let c = cache_task.clone();
                    let rf = refreshing.clone();
                    let ov = ov_task.clone();
                    let streak = fail_streak.clone();
                    let last_notif = last_fail_notify.clone();
                    let fail_tx = on_doh_fail.clone();
                    let mut stop_child = child_shutdown.clone();
                    let stop_swr = child_shutdown.clone();
                    workers.spawn(async move {
                        if *stop_child.borrow() {
                            return;
                        }
                        tokio::select! {
                            _ = stop_child.changed() => {}
                            _ = handle_dns_packet(req, peer, tx, cli, up, host, c, rf, ov, streak, last_notif, fail_tx, stop_swr) => {}
                        }
                    });
                }
            }
        }
        workers.abort_all();
        drop(socket);
    });

    // Construct handle BEFORE awaiting NRPT so cancellation or error always shuts down the UDP socket cleanly.
    let primary_proxy_ip = proxy_override.proxy_ip;
    let oauth_proxy_ip = proxy_override.oauth_proxy_ip;
    let prewarm_stop = shutdown_tx.subscribe();
    let handle = DohRelayHandle {
        shutdown_tx,
        task: Some(task),
        bind_ip: chosen_ip.clone(),
        primary_proxy_ip,
        oauth_proxy_ip,
    };

    // Run atomic NRPT update AND hot-domain pre-warm CONCURRENTLY (zero added latency -> 0ms cache hit on thaw!).
    let ip_for_nrpt = chosen_ip;
    let nrpt_fut = tokio::task::spawn_blocking(move || apply_nrpt_rules(&ip_for_nrpt));
    let prewarm_fut = prewarm_hot_domains(
        client.clone(),
        upstream.clone(),
        cache.clone(),
        proxy_override.clone(),
    );
    let (nrpt_join, _) = tokio::join!(nrpt_fut, prewarm_fut);
    let nrpt_res = match nrpt_join {
        Ok(r) => r,
        Err(e) => {
            handle.stop().await;
            return Err(format!("NRPT task error: {}", e));
        }
    };
    if let Err(e) = nrpt_res {
        handle.stop().await;
        return Err(format!("Не удалось применить NRPT-правила: {}", e));
    }

    // Background pre-warm for remaining target domains.
    spawn_prewarm_cache(client, upstream, cache, proxy_override, prewarm_stop);

    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
async fn handle_dns_packet(
    req: Vec<u8>,
    peer: SocketAddr,
    reply_tx: UnboundedSender<(Vec<u8>, SocketAddr)>,
    cli: reqwest::Client,
    upstream: String,
    upstream_host: String,
    cache: DnsCache,
    refreshing: RefreshSet,
    proxy_override: RelayProxyOverride,
    fail_streak: Arc<AtomicU32>,
    last_fail_notify: Arc<AtomicU64>,
    on_doh_fail: Option<UnboundedSender<String>>,
    stop_rx: watch::Receiver<bool>,
) {
    let (qname, qtype, q_end) = parse_question(&req);
    // Block AAAA (28) and HTTPS/SVCB (65) records so clients always connect over IPv4 without IPv6 blackholes.
    if qtype == 28 || qtype == 65 {
        let empty = build_empty_noerror(&req, q_end);
        let _ = reply_tx.send((empty, peer));
        return;
    }

    // Fast 0ms split-proxy answers for OAuth domains.
    if qtype == 1 && is_oauth_proxied_domain(&qname) {
        if let Some(oip) = proxy_override.oauth_proxy_ip {
            let synth = build_synthetic_a_response(&req, q_end, oip, DNS_RESPONSE_CLIENT_TTL_SECS);
            let _ = reply_tx.send((synth, peer));
            return;
        }
    }

    // Direct SNI-proxy fallback mode (0ms local answer when all DoH servers are blocked by ISP DPI).
    if proxy_override.direct_sni_only {
        if qtype == 1 && is_target_domain(&qname) {
            if let Some(ip) = proxy_override.proxy_ip {
                let synth = build_synthetic_a_response(&req, q_end, ip, DNS_RESPONSE_CLIENT_TTL_SECS);
                let _ = reply_tx.send((synth, peer));
                return;
            }
        }
        let empty = build_empty_noerror(&req, q_end);
        let _ = reply_tx.send((empty, peer));
        return;
    }

    let key = format!("{}:{}", qname, qtype);
    if !qname.is_empty() {
        let now = Instant::now();
        let hit = {
            let guard = cache.read().await;
            guard.get(&key).cloned()
        };
        if let Some(entry) = hit {
            if entry.hard_expire_at > now {
                let mut resp = entry.packet;
                resp[0] = req[0];
                resp[1] = req[1];
                let _ = reply_tx.send((resp, peer));

                // Stale-While-Revalidate: refresh in background, cancelled cleanly if relay shuts down!
                if now >= entry.soft_refresh_at {
                    let should_spawn = {
                        let mut rf = refreshing.write().await;
                        rf.insert(key.clone())
                    };
                    if should_spawn {
                        let cli_bg = cli.clone();
                        let up_bg = upstream.clone();
                        let req_bg = req.clone();
                        let cache_bg = cache.clone();
                        let rf_bg = refreshing.clone();
                        let ov_bg = proxy_override.clone();
                        let key_bg = key.clone();
                        let qname_bg = qname.clone();
                        let host_bg = upstream_host.clone();
                        let streak_bg = fail_streak.clone();
                        let notif_bg = last_fail_notify.clone();
                        let fail_tx_bg = on_doh_fail.clone();
                        let mut stop_bg = stop_rx.clone();
                        tokio::spawn(async move {
                            if *stop_bg.borrow() {
                                rf_bg.write().await.remove(&key_bg);
                                return;
                            }
                            tokio::select! {
                                _ = stop_bg.changed() => {}
                                res = fetch_doh_upstream(&cli_bg, &up_bg, &req_bg, &qname_bg, qtype, q_end, &ov_bg) => {
                                    if *stop_bg.borrow() {
                                        // Relay already stopped — never trigger stale failover after shutdown.
                                    } else if let Some(fresh) = res {
                                        streak_bg.store(0, Ordering::Relaxed);
                                        let _ = store_dns_cache(&cache_bg, key_bg.clone(), fresh, qtype).await;
                                    } else {
                                        record_doh_failure(&streak_bg, &notif_bg, &host_bg, &fail_tx_bg);
                                    }
                                }
                            }
                            rf_bg.write().await.remove(&key_bg);
                        });
                    }
                }
                return;
            }
        }
    }

    if let Some(raw_out) = fetch_doh_upstream(&cli, &upstream, &req, &qname, qtype, q_end, &proxy_override).await {
        fail_streak.store(0, Ordering::Relaxed);
        let mut out = if !qname.is_empty() {
            store_dns_cache(&cache, key, raw_out, qtype).await
        } else {
            let mut pkt = raw_out;
            let _ = clamp_answer_ttls(&mut pkt, DNS_RESPONSE_CLIENT_TTL_SECS);
            pkt
        };
        out[0] = req[0];
        out[1] = req[1];
        let _ = reply_tx.send((out, peer));
    } else {
        // Resilient fallback: if upstream DoH briefly times out, serve the verified SNI proxy IP for AI/OAuth
        // domains instead of returning SERVFAIL (`no such host`), while still tracking fail_streak for failover!
        if qtype == 1 {
            if let Some(proxy_ip) = proxy_override.proxy_ip {
                let can_fallback = is_ai_proxied_domain(&qname)
                    || (proxy_override.rewrite_oauth_direct && is_oauth_proxied_domain(&qname));
                if can_fallback {
                    let synth = build_synthetic_a_response(&req, q_end, proxy_ip, 15);
                    let _ = reply_tx.send((synth, peer));
                    record_doh_failure(&fail_streak, &last_fail_notify, &upstream_host, &on_doh_fail);
                    return;
                }
            }
        }
        // Always reply with SERVFAIL instead of silent drop so Windows Dnscache never blacklists our loopback IP!
        let sf = build_servfail(&req, q_end);
        let _ = reply_tx.send((sf, peer));
        record_doh_failure(&fail_streak, &last_fail_notify, &upstream_host, &on_doh_fail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_a_response_is_valid_rfc1035() {
        let mut req = build_a_query("aicode.googleapis.com");
        req[0] = 0xAB;
        req[1] = 0xCD;
        // Simulate trailing EDNS0 OPT bytes to verify truncation at q_end works cleanly.
        let (_, qtype, q_end) = parse_question(&req);
        assert_eq!(qtype, 1);
        req.extend_from_slice(&[0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        req[11] = 1; // ARCOUNT = 1 in query

        let ip = Ipv4Addr::new(191, 217, 212, 117);
        let mut resp = build_synthetic_a_response(&req, q_end, ip, 30);
        assert_eq!(resp[0], 0xAB);
        assert_eq!(resp[1], 0xCD);
        assert_ne!(resp[2] & 0x80, 0); // QR=1
        assert_eq!(resp[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT=1
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 0); // ARCOUNT=0
        assert_eq!(parse_a_records(&resp), vec!["191.217.212.117".to_string()]);

        let ttl = clamp_answer_ttls(&mut resp, 30);
        assert_eq!(ttl, 30);
        assert_eq!(parse_a_records(&resp), vec!["191.217.212.117".to_string()]);
    }

    #[test]
    fn domain_and_ip_classifiers_work() {
        assert!(is_ai_proxied_domain("aicode.googleapis.com."));
        assert!(is_ai_proxied_domain("antigravity-pa.googleapis.com"));
        assert!(is_ai_proxied_domain("sub.antigravity.google"));
        assert!(!is_ai_proxied_domain("www.googleapis.com"));
        assert!(is_oauth_proxied_domain("www.googleapis.com"));
        assert!(is_oauth_proxied_domain("oauth2.googleapis.com"));

        assert!(is_google_direct_ip("172.217.115.4"));
        assert!(is_google_direct_ip("142.250.74.10"));
        assert!(!is_google_direct_ip("191.217.212.117"));
        assert!(is_invalid_proxy_ip("0.0.0.0"));
        assert!(is_invalid_proxy_ip("127.0.0.1"));
        assert!(is_invalid_proxy_ip("198.18.0.5"));
        assert!(!is_invalid_proxy_ip("191.217.212.117"));
        assert!(!is_invalid_proxy_ip("91.218.247.249"));

        assert!(detect_web_ai_block_in_body("please visit google.com/sorry/index").is_some());
        assert!(detect_web_ai_block_in_body("мы зарегистрировали подозрительный трафик").is_some());
        assert!(detect_web_ai_block_in_body("sorry, you have been blocked by cloudflare").is_some());
        assert!(detect_web_ai_block_in_body("<html><title>ChatGPT</title></html>").is_none());

        let dup = "{\n  // comment\n  \"http.proxy\": \"http://127.0.0.1:53129\",\n  \"http.proxy\": \"http://127.0.0.1:53129\"\n}";
        let cleaned = clean_proxy_in_jsonc(dup).expect("should clean all occurrences");
        assert!(!cleaned.contains("53129"));
    }
}
