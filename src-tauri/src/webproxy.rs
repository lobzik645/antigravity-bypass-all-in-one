use crate::config::AppConfig;
use crate::network::classify_web_ai_response;
use crate::syswin::random_hex;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::os::windows::io::{AsRawHandle, AsRawSocket};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use winreg::{enums::*, RegKey};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const INTERNET_OPTION_REFRESH: u32 = 37;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
const REG_INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REG_PREV_PAC_VALUE: &str = "LunaPatcherPrevPAC";
const PAC_PATH: &str = "/lunapatcher.pac";
const PREFERRED_PROXY_PORT: u16 = 18421;
const MAX_CONCURRENT_CONNS: usize = 128;
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const RELAY_BUF_SIZE: usize = 65536;

#[repr(C)]
struct JobObjectBasicLimitInfo {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JobObjectExtendedLimitInfo {
    basic_limit_information: JobObjectBasicLimitInfo,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> isize;
    fn SetInformationJobObject(
        h_job: isize,
        job_object_information_class: u32,
        lp_job_object_information: *const c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(h_job: isize, h_process: isize) -> i32;
}

/// Assigns `usque.exe` child processes to a kernel Job Object with `KILL_ON_JOB_CLOSE` so crashes leave zero orphans.
fn assign_child_to_kill_job(child: &Child) {
    static JOB: OnceLock<isize> = OnceLock::new();
    let h_job = *JOB.get_or_init(|| unsafe {
        let j = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if j == 0 {
            return 0;
        }
        let mut info: JobObjectExtendedLimitInfo = std::mem::zeroed();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            j,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &info as *const _ as *const c_void,
            std::mem::size_of::<JobObjectExtendedLimitInfo>() as u32,
        ) == 0
        {
            return 0;
        }
        j
    });
    if h_job != 0 {
        unsafe {
            let _ = AssignProcessToJobObject(h_job, child.as_raw_handle() as isize);
        }
    }
}

const WARP_ENDPOINTS: &[&str] = &["162.159.198.1", "162.159.198.2"];
const WARP_MASQUE_PORTS: &[(u16, bool)] = &[
    (443, false),
    (1701, false),
    (2408, false),
    (500, false),
    (4500, false),
    (443, true), // HTTP/2 over TCP+TLS fallback if ISP blocks all QUIC/UDP ports
];
static LAST_GOOD_WARP_PORT: AtomicU16 = AtomicU16::new(0);
static LAST_GOOD_WARP_H2: AtomicBool = AtomicBool::new(false);

/// Global Google Frontend Anycast IPv4s that serve `oauth2.googleapis.com`, `www.googleapis.com`,
/// `jetski-webchannel.googleapis.com`, and `speech.googleapis.com` directly over WARP MASQUE
/// without needing `usque`'s local UDP:53 resolver (which fails with HTTP 503 on UDP:53-blocked / IPv6 networks).
const GOOGLE_FRONTEND_IPV4S: &[Ipv4Addr] = &[
    Ipv4Addr::new(142, 250, 74, 10),
    Ipv4Addr::new(142, 250, 185, 10),
    Ipv4Addr::new(172, 217, 16, 10),
];
const WARP_DNS_CACHE_TTL: Duration = Duration::from_secs(600);

/// Foreign SNI-proxy egress pool used behind WARP MASQUE (and direct+ClientHello-split fallback).
/// Behind WARP MASQUE, RU ISP DPI never sees the SNI or target IP, unlocking DE/US/NL nodes cleanly!
const PROXY_POOL_IPS: &[&str] = &[
    "144.31.159.185",  // DE (pereval): 380ms, daily+aicode+gemini OK
    "31.58.216.201",   // NL (bezmezhau): 382ms, daily+aicode+gemini OK
    "144.31.159.214",  // DE (free.pereval.top): 600ms, daily+aicode+gemini OK
    "144.31.159.229",  // DE (free.pereval.top): 683ms, daily+aicode+gemini OK
    "188.130.251.99",  // DE (RU-entry foreign-egress): 724ms, daily+aicode+gemini OK
    "143.20.64.55",    // NL (dns.bezmezhau.com): 868ms, daily+aicode+gemini OK
    "46.183.16.7",     // NL (sync.bezmezhau.com): 938ms, daily+aicode+gemini OK
    "179.254.186.80",  // US (dagami): 1201ms, daily+aicode+gemini OK
    "109.120.187.249", // FI (dns.magicdns.ru): daily+aicode+gemini+NotebookLM+Stitch OK
    "91.218.247.249",  // US (luma.dagami.ru): daily+aicode+gemini+ChatGPT OK
    "152.228.98.30",   // BE/EU (cf.dns-ai.ru): Web AI / Gemini backup
    "191.217.212.117", // NL (wlrus): Web AI / Gemini backup
    "31.31.207.68",    // NL (RU-entry foreign-egress): Web AI backup
];

const GEMINI_DOMAINS: &[&str] = &[
    "gemini.google.com",
    "aistudio.google.com",
    "stitch.google.com",
    "flow.google.com",
    "labs.google.com",
    "geminiweb-pa.clients6.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "alkalimakersuiteapplets.pa.googleapis.com",
    "content-push.googleapis.com",
    "contribution.usercontent.google.com",
];

const NOTEBOOK_DOMAINS: &[&str] = &[
    "notebook.google.com",
    "notebooklm.google.com",
    "notebooklm.google",
    "jules.google.com",
    "labs.google",
    "deepmind.google",
    "proactivebackend-pa.clients6.google.com",
];

const GENERAL_WEB_AI_DOMAINS: &[&str] = &[
    // ChatGPT / OpenAI / Sora / Voice (DOT / LiveKit)
    "chatgpt.com",
    "openai.com",
    "openai.org",
    "oaistatic.com",
    "oaiusercontent.com",
    "sora.com",
    "livekit.cloud",
    "chatgpt.site",
    "chatgpt-team.site",
    // Cursor & OpenCode (OpenRouter) — intentionally no Claude Code desktop/CLI integration
    "cursor.sh",
    "cursor.com",
    "openrouter.ai",
    // Claude Web (existing Web AI card)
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

#[repr(C)]
struct TcpKeepalive {
    onoff: u32,
    keepalivetime: u32,
    keepaliveinterval: u32,
}

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    fn WSAIoctl(
        s: usize,
        dw_io_control_code: u32,
        lpv_in_buffer: *const c_void,
        cb_in_buffer: u32,
        lpv_out_buffer: *mut c_void,
        cb_out_buffer: u32,
        lpcb_bytes_returned: *mut u32,
        lp_overlapped: *mut c_void,
        lp_completion_routine: *mut c_void,
    ) -> i32;
}

/// Enables TCP keepalive (30s idle, 10s interval) so long HTTP/2 SSE & WebSocket AI streams survive NAT/ISP drops.
fn enable_tcp_keepalive(stream: &TcpStream) {
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_KEEPALIVE: i32 = 0x0008;
    const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;
    let raw = stream.as_raw_socket() as usize;
    let on: u32 = 1;
    let ka = TcpKeepalive {
        onoff: 1,
        keepalivetime: 30_000,
        keepaliveinterval: 10_000,
    };
    let mut returned: u32 = 0;
    unsafe {
        let _ = setsockopt(raw, SOL_SOCKET, SO_KEEPALIVE, (&on as *const u32) as *const u8, 4);
        let _ = WSAIoctl(
            raw,
            SIO_KEEPALIVE_VALS,
            (&ka as *const TcpKeepalive) as *const c_void,
            std::mem::size_of::<TcpKeepalive>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CustomProxyKind {
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProxy {
    pub kind: CustomProxyKind,
    pub host: String,
    pub port: u16,
    pub auth: Option<(String, String)>,
}

impl CustomProxy {
    pub fn display_label(&self) -> String {
        let proto = match self.kind {
            CustomProxyKind::Http => "HTTP",
            CustomProxyKind::Socks5 => "SOCKS5",
        };
        format!("{} {}:{}", proto, self.host, self.port)
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Strict DNS hostname / IPv4 literal check (blocks CR/LF/whitespace/header injection in CONNECT requests).
fn is_valid_hostname(host: &str) -> bool {
    let b = host.as_bytes();
    if b.is_empty() || b.len() > 253 || b[0] == b'.' || b[0] == b'-' || b[b.len() - 1] == b'.' || b[b.len() - 1] == b'-' {
        return false;
    }
    let mut prev_dot = false;
    for &c in b {
        if c == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else if c.is_ascii_alphanumeric() || c == b'-' {
            prev_dot = false;
        } else {
            return false;
        }
    }
    true
}

/// Validates and parses an optional personal proxy (`socks5://[user:pass@]host:port` or `http://[user:pass@]host:port`).
pub fn parse_custom_proxy(raw: &str) -> Result<CustomProxy, String> {
    let clean = raw.trim();
    if clean.is_empty() || clean.len() > 256 || clean.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Некорректный адрес прокси".into());
    }
    let parsed = reqwest::Url::parse(clean)
        .map_err(|_| "Укажите прокси в формате socks5://host:port или http://host:port".to_string())?;
    let kind = match parsed.scheme().to_ascii_lowercase().as_str() {
        "http" => CustomProxyKind::Http,
        "socks5" | "socks5h" => CustomProxyKind::Socks5,
        _ => return Err("Поддерживаются только протоколы socks5:// и http://".into()),
    };
    let Some(host) = parsed.host_str() else {
        return Err("Укажите хост прокси-сервера".into());
    };
    let host_clean = host.trim_matches(['[', ']']).to_string();
    if host_clean.is_empty() {
        return Err("Укажите хост прокси-сервера".into());
    }
    let Some(port) = parsed.port() else {
        return Err("Укажите порт прокси, например socks5://1.2.3.4:1080".into());
    };
    let auth = if !parsed.username().is_empty() || parsed.password().is_some() {
        Some((
            percent_decode(parsed.username()),
            percent_decode(parsed.password().unwrap_or("")),
        ))
    } else {
        None
    };
    Ok(CustomProxy {
        kind,
        host: host_clean,
        port,
        auth,
    })
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3F) as usize] as char } else { '=' });
    }
    out
}

/// Extracts the SNI hostname from a TLS 1.0–1.3 ClientHello record (bounds-checked, zero allocation on miss).
fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32; // record(5) + handshake hdr(4) + legacy_version(2) + random(32)
    if pos >= buf.len() {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > buf.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= buf.len() {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > buf.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(buf.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let list_end = pos + elen;
            let mut p = pos + 2; // skip server_name_list length
            while p + 3 <= list_end {
                let name_type = buf[p];
                let name_len = u16::from_be_bytes([buf[p + 1], buf[p + 2]]) as usize;
                p += 3;
                if p + name_len > list_end {
                    break;
                }
                if name_type == 0x00 {
                    return std::str::from_utf8(&buf[p..p + name_len])
                        .ok()
                        .map(|s| s.to_ascii_lowercase())
                        .filter(|s| is_valid_hostname(s));
                }
                p += name_len;
            }
        }
        pos += elen;
    }
    None
}

/// Fast HTTP CONNECT handshake using `peek` + `read_exact` (avoids 1-byte syscall loops and zero over-read).
async fn http_connect_handshake(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    auth_hdr: &str,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n{}\r\n",
        target_host, target_port, target_host, target_port, auth_hdr
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("{} write: {}", label, e))?;

    let mut consumed = Vec::with_capacity(256);
    let mut peek_buf = [0u8; 1024];
    tokio::time::timeout(timeout, async {
        while consumed.len() < 4096 {
            let n = stream.peek(&mut peek_buf).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("{} EOF", label),
                ));
            }
            let prev_len = consumed.len();
            let search_start = prev_len.saturating_sub(3);
            let mut combined = Vec::with_capacity(prev_len - search_start + n);
            combined.extend_from_slice(&consumed[search_start..]);
            combined.extend_from_slice(&peek_buf[..n]);
            if let Some(pos) = combined.windows(4).position(|w| w == b"\r\n\r\n") {
                let need = (pos + 4).saturating_sub(prev_len - search_start);
                let mut take = vec![0u8; need];
                stream.read_exact(&mut take).await?;
                consumed.extend_from_slice(&take);
                return Ok(());
            }
            let to_read = n.min(4096 - prev_len);
            let mut take = vec![0u8; to_read];
            stream.read_exact(&mut take).await?;
            consumed.extend_from_slice(&take);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} header too large", label),
        ))
    })
    .await
    .map_err(|_| format!("{} timeout", label))?
    .map_err(|e| e.to_string())?;

    let head = String::from_utf8_lossy(&consumed);
    let first = head.lines().next().unwrap_or("");
    if first.split_whitespace().nth(1) == Some("200") {
        Ok(())
    } else {
        Err(format!("{} rejected: {}", label, first))
    }
}

async fn connect_via_custom_proxy(
    proxy: &CustomProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    if !is_valid_hostname(target_host) {
        return Err("Invalid target hostname".into());
    }
    let mut stream = tokio::time::timeout(
        Duration::from_millis(4000),
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await
    .map_err(|_| "Custom proxy connect timeout".to_string())?
    .map_err(|e| format!("Custom proxy connect: {}", e))?;
    let _ = stream.set_nodelay(true);
    enable_tcp_keepalive(&stream);

    match proxy.kind {
        CustomProxyKind::Http => {
            let auth_hdr = match &proxy.auth {
                Some((u, p)) => format!(
                    "Proxy-Authorization: Basic {}\r\n",
                    base64_encode(format!("{}:{}", u, p).as_bytes())
                ),
                None => String::new(),
            };
            http_connect_handshake(
                &mut stream,
                target_host,
                target_port,
                &auth_hdr,
                Duration::from_millis(4500),
                "HTTP proxy",
            )
            .await?;
            Ok(stream)
        }
        CustomProxyKind::Socks5 => {
            let methods: &[u8] = if proxy.auth.is_some() {
                &[0x05, 0x02, 0x00, 0x02]
            } else {
                &[0x05, 0x01, 0x00]
            };
            stream.write_all(methods).await.map_err(|e| e.to_string())?;
            let mut choice = [0u8; 2];
            tokio::time::timeout(Duration::from_millis(4000), stream.read_exact(&mut choice))
                .await
                .map_err(|_| "SOCKS5 greeting timeout".to_string())?
                .map_err(|e| e.to_string())?;
            if choice[0] != 0x05 || !matches!(choice[1], 0x00 | 0x02) {
                return Err("SOCKS5 auth method rejected".into());
            }
            if choice[1] == 0x02 {
                let Some((ref u, ref p)) = proxy.auth else {
                    return Err("SOCKS5 requires username/password".into());
                };
                if u.len() > 255 || p.len() > 255 {
                    return Err("SOCKS5 credentials too long".into());
                }
                let mut auth_buf = Vec::with_capacity(3 + u.len() + p.len());
                auth_buf.push(0x01);
                auth_buf.push(u.len() as u8);
                auth_buf.extend_from_slice(u.as_bytes());
                auth_buf.push(p.len() as u8);
                auth_buf.extend_from_slice(p.as_bytes());
                stream.write_all(&auth_buf).await.map_err(|e| e.to_string())?;
                let mut ares = [0u8; 2];
                tokio::time::timeout(Duration::from_millis(4000), stream.read_exact(&mut ares))
                    .await
                    .map_err(|_| "SOCKS5 auth timeout".to_string())?
                    .map_err(|e| e.to_string())?;
                if ares[1] != 0x00 {
                    return Err("SOCKS5 auth failed".into());
                }
            }
            let hb = target_host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                return Err("SOCKS5 invalid target host".into());
            }
            let mut req = Vec::with_capacity(7 + hb.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
            req.extend_from_slice(hb);
            req.extend_from_slice(&target_port.to_be_bytes());
            stream.write_all(&req).await.map_err(|e| e.to_string())?;
            let mut hdr = [0u8; 4];
            tokio::time::timeout(Duration::from_millis(4500), stream.read_exact(&mut hdr))
                .await
                .map_err(|_| "SOCKS5 connect timeout".to_string())?
                .map_err(|e| e.to_string())?;
            if hdr[0] != 0x05 || hdr[1] != 0x00 {
                return Err(format!("SOCKS5 connect failed (code {})", hdr[1]));
            }
            let skip = match hdr[3] {
                0x01 => 6usize,
                0x04 => 18usize,
                0x03 => {
                    let mut l = [0u8; 1];
                    tokio::time::timeout(Duration::from_millis(4500), stream.read_exact(&mut l))
                        .await
                        .map_err(|_| "SOCKS5 reply len timeout".to_string())?
                        .map_err(|e| e.to_string())?;
                    l[0] as usize + 2
                }
                _ => return Err("SOCKS5 unknown ATYP".into()),
            };
            let mut drain = vec![0u8; skip];
            tokio::time::timeout(Duration::from_millis(4500), stream.read_exact(&mut drain))
                .await
                .map_err(|_| "SOCKS5 reply body timeout".to_string())?
                .map_err(|e| e.to_string())?;
            Ok(stream)
        }
    }
}

const ANTIGRAVITY_DOMAINS: &[&str] = &[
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
    "antigravity.google.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DomainSlot {
    Antigravity,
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
    pub antigravity: Option<RouteTarget>,
    pub web: Option<RouteTarget>,
    pub gemini: Option<RouteTarget>,
    pub notebook: Option<RouteTarget>,
}

impl WebProxyRoutes {
    fn pick(&self, slot: DomainSlot) -> Option<RouteTarget> {
        match slot {
            DomainSlot::Antigravity => self.antigravity.or(self.gemini).or(self.web),
            DomainSlot::Gemini => self.gemini.or(self.notebook).or(self.web),
            DomainSlot::Notebook => self.notebook.or(self.gemini).or(self.web),
            DomainSlot::Web => self.web.or(self.notebook).or(self.gemini),
        }
    }

    pub(crate) fn any_ready(&self) -> bool {
        self.antigravity.is_some() || self.web.is_some() || self.gemini.is_some() || self.notebook.is_some()
    }

    fn uses_warp(&self) -> bool {
        [self.antigravity, self.web, self.gemini, self.notebook]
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
            "AG: {} · Web: {} · Gemini: {} · NotebookLM: {}",
            fmt(self.antigravity),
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

fn classify_web_ai_host(raw_host: &str) -> Option<DomainSlot> {
    let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if ANTIGRAVITY_DOMAINS.iter().any(|&d| host_matches(&host, d)) {
        return Some(DomainSlot::Antigravity);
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

pub(crate) fn notify_wininet_proxy_change() {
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
    if low == "http://127.0.0.1:18421/proxy.pac" {
        return true;
    }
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

/// Kills any orphaned `usque.exe` processes launched from LunaPatcher's directory (including portable folders).
pub fn kill_orphaned_usque() {
    let self_dir_low = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.to_string_lossy().replace('/', "\\").to_lowercase()));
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
                    let low = e.to_string_lossy().replace('/', "\\").to_lowercase();
                    low.contains("lunapatcher")
                        || low.contains("antigravity-control")
                        || self_dir_low
                            .as_deref()
                            .map(|d| !d.is_empty() && low.starts_with(d))
                            .unwrap_or(false)
                })
                .unwrap_or(false);
            if is_ours {
                let _ = p.kill();
            }
        }
    }
}

fn find_usque_binary(resource_dir: Option<&Path>) -> Option<PathBuf> {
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
                Duration::from_millis(700),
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

/// Reserves `count` distinct free loopback ports simultaneously before releasing listeners (prevents parallel port collisions).
fn reserve_free_loopback_ports(count: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
        if let Ok(l) = StdTcpListener::bind("127.0.0.1:0") {
            if let Ok(addr) = l.local_addr() {
                ports.push(addr.port());
                listeners.push(l);
            }
        }
    }
    drop(listeners);
    ports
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
    pub ag_local_ip: Option<Ipv4Addr>,
    probe_secret: String,
    routes: Arc<StdRwLock<WebProxyRoutes>>,
    ag_pool: Arc<StdRwLock<Vec<RouteTarget>>>,
    codex_pool: Arc<StdRwLock<Vec<RouteTarget>>>,
    custom_proxies: Arc<StdRwLock<Vec<CustomProxy>>>,
    warp_fail_streak: Arc<AtomicU32>,
    ag_via_warp: Arc<AtomicBool>,
    vpn_passthrough: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    ag_reset_tx: watch::Sender<u64>,
    task: Option<JoinHandle<()>>,
    ag_task: Option<JoinHandle<()>>,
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

    pub fn ag_pool(&self) -> Vec<RouteTarget> {
        self.ag_pool.read().ok().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn set_ag_pool(&self, pool: Vec<RouteTarget>) {
        if let Some(&first) = pool.first() {
            if let Ok(mut r) = self.routes.write() {
                r.antigravity = Some(first);
            }
        }
        if let Ok(mut g) = self.ag_pool.write() {
            *g = pool;
        }
    }

    pub fn codex_pool(&self) -> Vec<RouteTarget> {
        self.codex_pool.read().ok().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn set_codex_pool(&self, pool: Vec<RouteTarget>) {
        if let Ok(mut g) = self.codex_pool.write() {
            *g = pool;
        }
    }

    /// Rotates active Antigravity & Codex node pools to the next verified node (if >= 2 nodes exist)
    /// and resets open transparent tunnels so the very next request uses the new node.
    /// Returns `(ag_head, ag_len, codex_head, codex_len, rotated)`.
    pub fn rotate_pools(&self) -> (Option<RouteTarget>, usize, Option<RouteTarget>, usize, bool) {
        let mut rotated = false;
        let (ag_head, ag_len) = if let Ok(mut g) = self.ag_pool.write() {
            if rotate_pool_vec(&mut g) {
                rotated = true;
            }
            let head = g.first().copied();
            let len = g.len();
            drop(g);
            if let Some(first) = head {
                if let Ok(mut r) = self.routes.write() {
                    r.antigravity = Some(first);
                }
            }
            (head, len)
        } else {
            (None, 0)
        };
        let (codex_head, codex_len) = if let Ok(mut g) = self.codex_pool.write() {
            if rotate_pool_vec(&mut g) {
                rotated = true;
            }
            (g.first().copied(), g.len())
        } else {
            (None, 0)
        };
        if rotated {
            self.reset_ag_tunnels();
        }
        (ag_head, ag_len, codex_head, codex_len, rotated)
    }

    pub fn set_custom_proxies(&self, list: Vec<CustomProxy>) {
        if let Ok(mut g) = self.custom_proxies.write() {
            *g = list;
        }
    }

    pub fn custom_proxies(&self) -> Vec<CustomProxy> {
        self.custom_proxies
            .read()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Rotates personal proxy fleet left by 1 (if >= 2 proxies exist) and resets active tunnels.
    pub fn rotate_custom_proxies(&self) -> Option<String> {
        let next_label = if let Ok(mut g) = self.custom_proxies.write() {
            if g.len() >= 2 {
                g.rotate_left(1);
                g.first().map(|p| p.display_label())
            } else {
                None
            }
        } else {
            None
        };
        if next_label.is_some() {
            self.reset_ag_tunnels();
        }
        next_label
    }

    pub fn warp_fail_streak(&self) -> u32 {
        self.warp_fail_streak.load(Ordering::Relaxed)
    }

    pub fn reset_warp_fail_streak(&self) {
        self.warp_fail_streak.store(0, Ordering::Relaxed);
    }

    pub fn set_ag_via_warp(&self, enabled: bool) {
        self.ag_via_warp.store(enabled, Ordering::SeqCst);
    }

    /// Drops active transparent `127.0.0.56:443` Antigravity tunnels cleanly without touching `127.0.0.1` IPC.
    pub fn reset_ag_tunnels(&self) {
        let next = self.ag_reset_tx.borrow().wrapping_add(1);
        let _ = self.ag_reset_tx.send(next);
    }

    pub fn is_vpn_passthrough(&self) -> bool {
        self.vpn_passthrough.load(Ordering::SeqCst)
    }

    /// Switches to VPN direct-passthrough mode: stops `usque` and removes system PAC while keeping the local
    /// `127.0.0.1:<port>` listener alive so already-running Codex processes seamlessly use VPN.
    pub async fn enter_vpn_passthrough(&self) {
        self.vpn_passthrough.store(true, Ordering::SeqCst);
        self.ag_via_warp.store(false, Ordering::SeqCst);
        self.reset_ag_tunnels();
        let u = self.usque.clone();
        self.pac_cleaned.store(true, Ordering::SeqCst);
        let _ = tokio::task::spawn_blocking(move || {
            u.kill();
            remove_system_pac();
        })
        .await;
    }

    pub fn probe_secret(&self) -> &str {
        &self.probe_secret
    }

    pub fn mark_pac_active(&self) {
        self.pac_cleaned.store(false, Ordering::SeqCst);
    }

    pub fn take_pac_active(&self) -> bool {
        !self.pac_cleaned.swap(true, Ordering::SeqCst)
    }

    /// Returns `true` when WARP is not active or its `usque.exe` child process is still running.
    pub fn is_warp_alive(&self) -> bool {
        if self.vpn_passthrough.load(Ordering::SeqCst) {
            return true;
        }
        self.warp_port.is_none() || self.usque.is_alive()
    }

    pub fn mode_label(&self) -> &'static str {
        if self.vpn_passthrough.load(Ordering::Relaxed) {
            return "VPN (прямой проход)";
        }
        if !self.custom_proxies().is_empty() {
            return "Свой прокси + PAC";
        }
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
        self.reset_ag_tunnels();
        if let Some(h) = self.task.take() {
            let ah = h.abort_handle();
            if tokio::time::timeout(Duration::from_millis(350), h).await.is_err() {
                ah.abort();
            }
        }
        if let Some(h) = self.ag_task.take() {
            let ah = h.abort_handle();
            if tokio::time::timeout(Duration::from_millis(250), h).await.is_err() {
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
        if let Some(h) = self.ag_task.take() {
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
    let this_net = o[0] == 0;
    let cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let reserved = o[0] >= 240;
    !this_net
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_documentation()
        && !cgnat
        && !benchmark
        && !reserved
}

fn is_public_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_unicast_v4(v4),
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
                && v6.to_ipv4_mapped().map(is_public_unicast_v4).unwrap_or(true)
        }
    }
}

/// Resolves and connects directly to a non-AI public host (strictly blocking loopback/private IPs against SSRF)
/// so Codex CLI / Desktop / IDE using `HTTPS_PROXY=http://127.0.0.1:<port>` can still reach GitHub/npm/PyPI directly.
async fn connect_direct_public(host: &str, port: u16) -> Result<TcpStream, &'static str> {
    let addrs = tokio::time::timeout(
        Duration::from_millis(3000),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| "504")?
    .map_err(|_| "502")?;

    let mut had_any = false;
    let mut public_addrs: Vec<SocketAddr> = Vec::new();
    for a in addrs {
        had_any = true;
        if is_public_unicast_ip(a.ip()) {
            public_addrs.push(a);
        }
    }
    if had_any && public_addrs.is_empty() {
        return Err("403");
    }
    // Prefer IPv4 first to avoid broken ISP IPv6 stalls.
    public_addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    for addr in public_addrs.into_iter().take(3) {
        if let Ok(Ok(stream)) = tokio::time::timeout(
            Duration::from_millis(3200),
            TcpStream::connect(addr),
        )
        .await
        {
            return Ok(stream);
        }
    }
    Err("502")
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

fn is_direct_warp_google_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "www.googleapis.com"
            | "oauth2.googleapis.com"
            | "jetski-webchannel.googleapis.com"
            | "speech.googleapis.com"
    )
}

/// Non-geo-blocked OpenAI static CDN hosts (JS bundles/images for Codex Desktop) routed directly via WARP (~40ms).
fn is_direct_warp_cdn_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    host_matches(&clean, "oaistatic.com") || host_matches(&clean, "oaiusercontent.com")
}

/// Geo-sensitive OpenAI / Codex / Voice (LiveKit/DOT) hosts that benefit from the fastest 3-node hot pool.
fn is_openai_codex_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    host_matches(&clean, "chatgpt.com")
        || host_matches(&clean, "openai.com")
        || host_matches(&clean, "openai.org")
        || host_matches(&clean, "sora.com")
        || host_matches(&clean, "livekit.cloud")
        || host_matches(&clean, "chatgpt.site")
        || host_matches(&clean, "chatgpt-team.site")
}

/// Live L4 check that `usque` on `warp_port` actually tunnels TCP over MASQUE (catches zombie UDP sessions).
pub async fn probe_warp_port_alive(warp_port: u16) -> bool {
    tokio::time::timeout(
        Duration::from_millis(3200),
        connect_via_warp(warp_port, Ipv4Addr::new(1, 1, 1, 1), 443),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false)
}

async fn connect_via_warp(warp_port: u16, target_ip: Ipv4Addr, target_port: u16) -> Result<TcpStream, String> {
    connect_via_warp_host(warp_port, &target_ip.to_string(), target_port).await
}

type WarpIpv4CacheMap = HashMap<String, (Vec<Ipv4Addr>, Instant)>;

fn warp_ipv4_cache() -> &'static StdRwLock<WarpIpv4CacheMap> {
    static CACHE: OnceLock<StdRwLock<WarpIpv4CacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| StdRwLock::new(HashMap::new()))
}

fn shared_direct_doh_client() -> &'static reqwest::Client {
    static CLI: OnceLock<reqwest::Client> = OnceLock::new();
    CLI.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(2000))
            .connect_timeout(Duration::from_millis(1400))
            .build()
            .unwrap_or_default()
    })
}

fn parse_doh_json_ipv4s(body: &str) -> Vec<Ipv4Addr> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(answers) = val.get("Answer").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ans in answers {
        if ans.get("type").and_then(|t| t.as_u64()) != Some(1) {
            continue;
        }
        if let Some(ip) = ans
            .get("data")
            .and_then(|d| d.as_str())
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
        {
            if is_public_unicast_v4(ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Resolves a hostname to public IPv4 addresses via HTTPS DoH (routed over `usque` by IPv4 literal
/// so ISP UDP:53 blocks, NRPT `127.0.0.56` loops, and IPv6 AAAA stalls never break OAuth/CDN).
async fn resolve_public_ipv4_for_warp(host: &str, warp_port: Option<u16>) -> Vec<Ipv4Addr> {
    let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !is_valid_hostname(&key) {
        return Vec::new();
    }
    if let Ok(g) = warp_ipv4_cache().read() {
        if let Some((ips, ts)) = g.get(&key) {
            if ts.elapsed() < WARP_DNS_CACHE_TTL && !ips.is_empty() {
                return ips.clone();
            }
        }
    }

    let mut resolved = Vec::new();
    let urls = [
        format!("https://1.1.1.1/dns-query?name={}&type=A", key),
        format!("https://8.8.8.8/resolve?name={}&type=A", key),
    ];

    // Prefer DoH through WARP MASQUE (racing 1.1.1.1 & 8.8.8.8 concurrently for lowest latency),
    // then fall back to shared direct HTTPS DoH client if WARP is not running or failed.
    let mut clients: Vec<reqwest::Client> = Vec::with_capacity(2);
    if let Some(wp) = warp_port {
        if let Ok(px) = reqwest::Proxy::all(format!("http://127.0.0.1:{}", wp)) {
            if let Ok(c) = reqwest::Client::builder()
                .proxy(px)
                .timeout(Duration::from_millis(2200))
                .connect_timeout(Duration::from_millis(1600))
                .build()
            {
                clients.push(c);
            }
        }
    }
    clients.push(shared_direct_doh_client().clone());

    for cli in &clients {
        let mut set = JoinSet::new();
        for url in &urls {
            let c = cli.clone();
            let u = url.clone();
            set.spawn(async move {
                let resp = c.get(&u).header("Accept", "application/dns-json").send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let body = resp.text().await.ok()?;
                let ips = parse_doh_json_ipv4s(&body);
                if ips.is_empty() { None } else { Some(ips) }
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Some(ips)) = res {
                set.abort_all();
                resolved = ips;
                break;
            }
        }
        if !resolved.is_empty() {
            break;
        }
    }

    if !resolved.is_empty() {
        if let Ok(mut g) = warp_ipv4_cache().write() {
            if g.len() > 128 {
                g.clear();
            }
            g.insert(key.clone(), (resolved.clone(), Instant::now()));
        }
    }
    resolved
}

/// Connects to a direct-WARP hostname (`oauth2.googleapis.com`, `www.googleapis.com`, OpenAI CDN)
/// by resolving its public IPv4 via HTTPS DoH first and dialing `usque` by IPv4 literal.
/// Prevents `usque l4-http-proxy` HTTP 503 errors caused by blocked local UDP:53 / Quad9 IPv6.
async fn connect_direct_via_warp_ipv4(
    warp_port: u16,
    host: &str,
    port: u16,
) -> Result<TcpStream, String> {
    let mut ips = resolve_public_ipv4_for_warp(host, Some(warp_port)).await;
    if is_direct_warp_google_host(host) {
        for &gip in GOOGLE_FRONTEND_IPV4S {
            if !ips.contains(&gip) {
                ips.push(gip);
            }
        }
    }
    let mut last_err = String::new();
    for ip in ips.into_iter().take(3) {
        match connect_via_warp(warp_port, ip, port).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e,
        }
    }
    // Final fallback: let usque resolve directly via its `-d 1.1.1.1 -d 8.8.8.8` IPv4 DNS.
    connect_via_warp_host(warp_port, host, port)
        .await
        .map_err(|e| if last_err.is_empty() { e } else { last_err })
}

async fn connect_via_warp_host(warp_port: u16, target_host: &str, target_port: u16) -> Result<TcpStream, String> {
    if !is_valid_hostname(target_host) {
        return Err("Invalid WARP target hostname".into());
    }
    let mut stream = tokio::time::timeout(
        Duration::from_millis(2500),
        TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), warp_port)),
    )
    .await
    .map_err(|_| "WARP local timeout".to_string())?
    .map_err(|e| format!("WARP local connect: {}", e))?;
    let _ = stream.set_nodelay(true);

    http_connect_handshake(
        &mut stream,
        target_host,
        target_port,
        "",
        Duration::from_millis(4500),
        "WARP CONNECT",
    )
    .await?;
    Ok(stream)
}

fn promote_front<T: PartialEq>(lock: &StdRwLock<Vec<T>>, winner: &T) {
    if let Ok(mut w) = lock.write() {
        if let Some(pos) = w.iter().position(|x| x == winner) {
            let item = w.remove(pos);
            w.insert(0, item);
        }
    }
}

/// True full-duplex concurrent TCP relay (64 KiB buffers, zero HTTP/2 write-blocking deadlocks),
/// with accurate idle timeout and immediate cancellation on shutdown or tunnel reset.
async fn relay_with_idle_timeout(
    client: TcpStream,
    upstream: TcpStream,
    mut stop_rx: watch::Receiver<bool>,
    mut reset_rx: Option<watch::Receiver<u64>>,
) {
    if *stop_rx.borrow() {
        return;
    }
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let started = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let idle_limit_ms = TUNNEL_IDLE_TIMEOUT.as_millis() as u64;

    let act_c2u = last_activity_ms.clone();
    let c2u_fut = async move {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) => {
                    let _ = uw.shutdown().await;
                    break;
                }
                Ok(n) => {
                    act_c2u.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                    if uw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    act_c2u.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
                Err(_) => break,
            }
        }
    };

    let act_u2c = last_activity_ms.clone();
    let u2c_fut = async move {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            match ur.read(&mut buf).await {
                Ok(0) => {
                    let _ = cw.shutdown().await;
                    break;
                }
                Ok(n) => {
                    act_u2c.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    act_u2c.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
                Err(_) => break,
            }
        }
    };

    let idle_fut = async {
        loop {
            let now_ms = started.elapsed().as_millis() as u64;
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            let elapsed_idle = now_ms.saturating_sub(last_ms);
            if elapsed_idle >= idle_limit_ms {
                break;
            }
            let wait_ms = (idle_limit_ms - elapsed_idle).clamp(50, 30_000);
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        }
    };

    let reset_fut = async {
        match reset_rx.as_mut() {
            Some(rx) => {
                let _ = rx.changed().await;
            }
            None => std::future::pending::<()>().await,
        }
    };

    let stop_fut = async {
        loop {
            if *stop_rx.borrow() {
                break;
            }
            if stop_rx.changed().await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        biased;
        _ = stop_fut => {}
        _ = reset_fut => {}
        _ = idle_fut => {}
        _ = async { tokio::join!(c2u_fut, u2c_fut); } => {}
    }
}

async fn connect_via_custom_proxy_fleet(
    fleet: &Arc<StdRwLock<Vec<CustomProxy>>>,
    host: &str,
    port: u16,
) -> Option<TcpStream> {
    let list = fleet.read().ok().map(|g| g.clone()).unwrap_or_default();
    if list.is_empty() {
        return None;
    }
    for (idx, cp) in list.iter().enumerate() {
        if let Ok(stream) = connect_via_custom_proxy(cp, host, port).await {
            if idx > 0 {
                promote_front(fleet, cp);
            }
            return Some(stream);
        }
    }
    None
}

async fn connect_direct_ip(ip: Ipv4Addr, port: u16) -> Result<TcpStream, String> {
    tokio::time::timeout(
        Duration::from_millis(3000),
        TcpStream::connect(SocketAddr::new(IpAddr::V4(ip), port)),
    )
    .await
    .map_err(|_| "Direct SNI timeout".to_string())
    .and_then(|r| r.map_err(|e| e.to_string()))
}

async fn establish_connect_and_relay(
    mut client: TcpStream,
    mut upstream: TcpStream,
    leftover: &[u8],
    use_clienthello_split: bool,
    stop_rx: watch::Receiver<bool>,
) {
    let _ = upstream.set_nodelay(true);
    enable_tcp_keepalive(&upstream);
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    if !leftover.is_empty() {
        if !write_initial_tls(&mut upstream, leftover, use_clienthello_split).await {
            return;
        }
    } else if use_clienthello_split {
        let Some(hello) = read_tls_client_hello(&mut client).await else {
            return;
        };
        if !write_initial_tls(&mut upstream, &hello, true).await {
            return;
        }
    }
    relay_with_idle_timeout(client, upstream, stop_rx, None).await;
}

/// Shared proxy context passed to both HTTP CONNECT/PAC and transparent TLS-443 handlers.
#[derive(Clone)]
struct ProxyCtx {
    pac_body: Arc<String>,
    routes: Arc<StdRwLock<WebProxyRoutes>>,
    ag_pool: Arc<StdRwLock<Vec<RouteTarget>>>,
    codex_pool: Arc<StdRwLock<Vec<RouteTarget>>>,
    custom_proxies: Arc<StdRwLock<Vec<CustomProxy>>>,
    warp_fail_streak: Arc<AtomicU32>,
    ag_via_warp: Arc<AtomicBool>,
    vpn_passthrough: Arc<AtomicBool>,
    warp_port: Option<u16>,
    probe_secret: Arc<String>,
    tunnel_sem: Arc<Semaphore>,
}

async fn handle_proxy_client(
    mut client: TcpStream,
    ctx: ProxyCtx,
    stop_rx: watch::Receiver<bool>,
) {
    let _ = client.set_nodelay(true);
    enable_tcp_keepalive(&client);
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
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("GET")
        && (target.starts_with(PAC_PATH) || target.starts_with("/proxy.pac"))
    {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ctx.pac_body.len(),
            ctx.pac_body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return;
    }

    // Handle plain HTTP proxy requests (`GET http://host/path HTTP/1.1`) so browser HTTP->HTTPS redirects
    // and plain HTTP CLI calls don't fail with 405 Method Not Allowed.
    if !method.eq_ignore_ascii_case("CONNECT") {
        if let Ok(parsed) = reqwest::Url::parse(target) {
            if parsed.scheme().eq_ignore_ascii_case("http") {
                if let Some(host) = parsed.host_str() {
                    let port = parsed.port().unwrap_or(80);
                    if port == 80 {
                        let Ok(_permit) = ctx.tunnel_sem.clone().try_acquire_owned() else {
                            let _ = client.write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n").await;
                            return;
                        };
                        let slot_opt = classify_web_ai_host(host);
                        let mut upstream_opt: Option<TcpStream> = None;
                        if slot_opt.is_some() && !ctx.vpn_passthrough.load(Ordering::Relaxed) {
                            upstream_opt = connect_via_custom_proxy_fleet(&ctx.custom_proxies, host, 80).await;
                            if upstream_opt.is_none() {
                                if let Some(wp) = ctx.warp_port {
                                    upstream_opt = connect_direct_via_warp_ipv4(wp, host, 80).await.ok();
                                }
                            }
                        }
                        if upstream_opt.is_none() {
                            match connect_direct_public(host, 80).await {
                                Ok(s) => upstream_opt = Some(s),
                                Err("403") => {
                                    let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n").await;
                                    return;
                                }
                                Err(_) => {
                                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n").await;
                                    return;
                                }
                            }
                        }
                        if let Some(mut upstream) = upstream_opt {
                            let _ = upstream.set_nodelay(true);
                            let mut origin = parsed.path().to_string();
                            if let Some(q) = parsed.query() {
                                origin.push('?');
                                origin.push_str(q);
                            }
                            let mut out = format!("{} {} {}\r\n", method, origin, version);
                            for line in head_str.lines().skip(1) {
                                if line.is_empty() {
                                    break;
                                }
                                let low = line.to_ascii_lowercase();
                                if low.starts_with("proxy-connection:") || low.starts_with("proxy-authorization:") {
                                    continue;
                                }
                                out.push_str(line);
                                out.push_str("\r\n");
                            }
                            out.push_str("Connection: close\r\n\r\n");
                            if upstream.write_all(out.as_bytes()).await.is_ok() {
                                let leftover = &head_buf[header_end..];
                                if leftover.is_empty() || upstream.write_all(leftover).await.is_ok() {
                                    relay_with_idle_timeout(client, upstream, stop_rx, None).await;
                                }
                            }
                            return;
                        }
                    }
                }
            }
        }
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
    let Ok(_tunnel_permit) = ctx.tunnel_sem.clone().try_acquire_owned() else {
        let _ = client
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let leftover = &head_buf[header_end..];
    let probe_override = parse_probe_override(&head_str, &ctx.probe_secret);
    let slot_opt = classify_web_ai_host(host);
    let should_passthrough = probe_override.is_none()
        && (ctx.vpn_passthrough.load(Ordering::Relaxed)
            || match slot_opt {
                None => true,
                Some(DomainSlot::Antigravity) => !ctx.ag_via_warp.load(Ordering::Relaxed),
                _ => false,
            });

    if should_passthrough {
        let upstream = match connect_direct_public(host, port).await {
            Ok(s) => s,
            Err("403") => {
                let _ = client
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
        };
        establish_connect_and_relay(client, upstream, leftover, false, stop_rx).await;
        return;
    }

    let Some(slot) = slot_opt else {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    if probe_override.is_none() {
        if let Some(upstream) = connect_via_custom_proxy_fleet(&ctx.custom_proxies, host, port).await {
            establish_connect_and_relay(client, upstream, leftover, false, stop_rx).await;
            return;
        }
    }

    if probe_override.is_none() && (is_direct_warp_cdn_host(host) || is_direct_warp_google_host(host)) {
        if let Some(wp) = ctx.warp_port {
            if let Ok(upstream) = connect_direct_via_warp_ipv4(wp, host, port).await {
                ctx.warp_fail_streak.store(0, Ordering::Relaxed);
                establish_connect_and_relay(client, upstream, leftover, false, stop_rx).await;
                return;
            }
        }
    }

    let mut candidates: Vec<RouteTarget> = Vec::with_capacity(3);
    let is_codex_req = probe_override.is_none() && is_openai_codex_host(host);
    if let Some(ov) = probe_override {
        candidates.push(ov);
    } else {
        if is_codex_req {
            if let Ok(g) = ctx.codex_pool.read() {
                candidates.extend(g.iter().copied().take(3));
            }
        }
        if candidates.is_empty() {
            if let Some(r) = ctx.routes.read().ok().and_then(|g| g.pick(slot)) {
                candidates.push(r);
            }
        }
    }

    if candidates.is_empty() {
        let _ = client
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let mut used_direct_split = false;
    let mut connected_stream: Option<TcpStream> = None;
    let mut winning_idx: Option<usize> = None;

    for (idx, route) in candidates.iter().copied().enumerate() {
        let res = if route.via_warp {
            if let Some(wp) = ctx.warp_port {
                match connect_via_warp(wp, route.ip, port).await {
                    Ok(s) => {
                        ctx.warp_fail_streak.store(0, Ordering::Relaxed);
                        used_direct_split = false;
                        Ok(s)
                    }
                    Err(e) => {
                        if probe_override.is_none() {
                            ctx.warp_fail_streak.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e)
                    }
                }
            } else {
                used_direct_split = true;
                connect_direct_ip(route.ip, port).await
            }
        } else {
            used_direct_split = true;
            connect_direct_ip(route.ip, port).await
        };
        if let Ok(s) = res {
            connected_stream = Some(s);
            winning_idx = Some(idx);
            break;
        }
    }

    if is_codex_req {
        if let Some(win_i) = winning_idx {
            if win_i > 0 {
                if let Some(winner) = candidates.get(win_i) {
                    promote_front(&ctx.codex_pool, winner);
                }
            }
        }
    }

    let Some(upstream) = connected_stream else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    establish_connect_and_relay(client, upstream, leftover, used_direct_split, stop_rx).await;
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

/// Verifies an Antigravity route end-to-end with real HTTP/2 + TLS 1.3 through our local proxy:
/// 1) `daily-cloudcode-pa.googleapis.com` returns 200..=299 / 401 / 404
/// 2) `generativelanguage.googleapis.com` passes Google non-RU region eligibility (`API_KEY_INVALID`, NOT geo-blocked)
/// 3) `aicode.googleapis.com` is proxied and not geo-rejected (`Detected location: RU`).
pub async fn probe_antigravity_node_health(
    proxy_port: u16,
    probe_secret: &str,
    target: RouteTarget,
) -> Option<u64> {
    let sem = Arc::new(Semaphore::new(1));
    probe_antigravity_via_local_proxy(proxy_port, probe_secret, target, sem).await
}

async fn probe_antigravity_via_local_proxy(
    proxy_port: u16,
    probe_secret: &str,
    target: RouteTarget,
    sem: Arc<Semaphore>,
) -> Option<u64> {
    let _permit = sem.acquire_owned().await.ok()?;
    let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{}", proxy_port))
        .ok()?
        .basic_auth(
            &format!("{}|{}", probe_secret, target.ip),
            if target.via_warp { "warp" } else { "direct" },
        );
    // Test real HTTP/2 (ALPN h2) matching `language_server.exe` streaming requests so h2-broken nodes are filtered out.
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(4500))
        .timeout(Duration::from_millis(6500))
        .pool_max_idle_per_host(0)
        .build()
        .ok()?;
    let started = Instant::now();
    let api_resp = client
        .get("https://daily-cloudcode-pa.googleapis.com/")
        .send()
        .await
        .ok()?;
    if !matches!(api_resp.status().as_u16(), 200..=299 | 401 | 404) {
        return None;
    }
    let geo_resp = client
        .get("https://generativelanguage.googleapis.com/v1beta/models?key=LUNAPATCHER_GEO_CHECK")
        .send()
        .await
        .ok()?;
    let body = geo_resp.text().await.ok()?;
    if body.contains("User location is not supported") || body.contains("FAILED_PRECONDITION") {
        return None;
    }
    if !(body.contains("API_KEY_INVALID") || body.contains("INVALID_ARGUMENT")) {
        return None;
    }
    // Verify real egress country via Cloudflare trace (Google's GET /v1beta/models now returns
    // API_KEY_INVALID even from RU IPs, so trace catches RU/BY-egress nodes reliably).
    if let Ok(tr) = client.get("https://chatgpt.com/cdn-cgi/trace").send().await {
        if let Ok(txt) = tr.text().await {
            for line in txt.lines() {
                if let Some(cc) = line.strip_prefix("loc=") {
                    let up = cc.trim().to_ascii_uppercase();
                    if matches!(up.as_str(), "RU" | "BY" | "CN" | "IR" | "KP" | "SY" | "CU" | "VE") {
                        return None;
                    }
                    break;
                }
            }
        }
    }
    // Also verify `aicode.googleapis.com/v1alpha:fetchConfig` is proxied and not geo-rejected
    // (root `/` returns 404 even on broken/RU nodes; `/v1alpha:fetchConfig` catches real failures).
    if let Ok(ai_resp) = client
        .get("https://aicode.googleapis.com/v1alpha:fetchConfig")
        .send()
        .await
    {
        let code = ai_resp.status().as_u16();
        let ai_body = ai_resp.text().await.unwrap_or_default();
        if ai_body.contains("Detected location: RU")
            || ai_body.contains("LOCATION_NOT_ELIGIBLE")
            || ai_body.contains("location is not eligible")
        {
            return None;
        }
        if !matches!(code, 200..=299 | 401 | 403 | 404) {
            return None;
        }
    } else {
        return None;
    }
    Some(started.elapsed().as_millis() as u64)
}

/// Reads a complete initial TLS ClientHello record (handling split TCP reads & large PQ ClientHellos up to 16 KiB).
async fn read_tls_client_hello(client: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(n) = client.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf[0] != 0x16 {
                // Non-TLS initial bytes: pass through immediately without waiting.
                break;
            }
            if buf.len() >= 5 {
                let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                let total_needed = (5 + rec_len).min(16384);
                if buf.len() >= total_needed || buf.len() >= 16384 {
                    break;
                }
            }
        }
    })
    .await;
    if buf.is_empty() {
        None
    } else {
        Some(buf)
    }
}

async fn write_initial_tls(upstream: &mut TcpStream, hello: &[u8], split: bool) -> bool {
    if split && hello.len() >= 6 && hello[0] == 0x16 {
        if upstream.write_all(&hello[..2]).await.is_err() {
            return false;
        }
        let _ = upstream.flush().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        upstream.write_all(&hello[2..]).await.is_ok()
    } else {
        upstream.write_all(hello).await.is_ok()
    }
}

/// Transparent local TCP-443 forwarder (`127.0.0.56:443`) for Antigravity over WARP MASQUE or personal proxy:
/// - Reads the full TLS ClientHello record so SNI extraction never breaks on split/PQ ClientHellos.
/// - Enforces AI domain allowlist before forwarding through personal proxies (prevents local SSRF).
async fn handle_transparent_ag_client(
    mut client: TcpStream,
    ctx: ProxyCtx,
    stop_rx: watch::Receiver<bool>,
    mut reset_rx: watch::Receiver<u64>,
) {
    let _ = client.set_nodelay(true);
    enable_tcp_keepalive(&client);
    // Mark current reset generation as seen so only FUTURE `reset_ag_tunnels()` calls close this tunnel!
    let _ = *reset_rx.borrow_and_update();
    let Ok(_permit) = ctx.tunnel_sem.clone().try_acquire_owned() else {
        return;
    };

    let Some(hello) = read_tls_client_hello(&mut client).await else {
        return;
    };

    let mut upstream_opt: Option<(TcpStream, bool)> = None;
    let sni_opt = extract_tls_sni(&hello);
    let sni_slot = sni_opt.as_deref().and_then(classify_web_ai_host);

    // Path 0: VPN active — pass directly to public target over system VPN instead of dead `usque`/SNI pool.
    if ctx.vpn_passthrough.load(Ordering::Relaxed) {
        if let Some(ref sni) = sni_opt {
            if let Ok(s) = connect_direct_public(sni, 443).await {
                upstream_opt = Some((s, false));
            }
        }
        if upstream_opt.is_none() {
            return;
        }
    }

    // Path A: User-configured personal HTTP/SOCKS5 proxy fleet — ONLY for allowlisted AI domains (SSRF guard).
    if upstream_opt.is_none() && sni_slot.is_some() {
        if let Some(ref sni) = sni_opt {
            if let Some(s) = connect_via_custom_proxy_fleet(&ctx.custom_proxies, sni, 443).await {
                upstream_opt = Some((s, false));
            }
        }
    }

    // Path A2: Non-geo-blocked Google OAuth / WebChannel & OpenAI static CDN hosts go straight through WARP MASQUE.
    let is_direct_google = sni_opt.as_deref().map(is_direct_warp_google_host).unwrap_or(false);
    let is_direct_cdn = sni_opt.as_deref().map(is_direct_warp_cdn_host).unwrap_or(false);
    if upstream_opt.is_none() && (is_direct_google || is_direct_cdn) {
        if let Some(ref sni) = sni_opt {
            if let Some(wp) = ctx.warp_port {
                match connect_direct_via_warp_ipv4(wp, sni, 443).await {
                    Ok(s) => {
                        ctx.warp_fail_streak.store(0, Ordering::Relaxed);
                        upstream_opt = Some((s, false));
                    }
                    Err(_) => {
                        ctx.warp_fail_streak.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if upstream_opt.is_none() && is_direct_google {
                let mut fallback_ips = resolve_public_ipv4_for_warp(sni, None).await;
                for &gip in GOOGLE_FRONTEND_IPV4S {
                    if !fallback_ips.contains(&gip) {
                        fallback_ips.push(gip);
                    }
                }
                for ip in fallback_ips.into_iter().take(4) {
                    if let Ok(s) = connect_direct_ip(ip, 443).await {
                        upstream_opt = Some((s, true));
                        break;
                    }
                }
            }
        }
    }

    // Path B: Hot pool of up to 3 verified nodes with instant in-socket failover.
    if upstream_opt.is_none() && !is_direct_google {
        let is_codex_sni = sni_opt.as_deref().map(is_openai_codex_host).unwrap_or(false);
        let candidates: Vec<RouteTarget> = if let Some(slot @ (DomainSlot::Gemini | DomainSlot::Notebook)) = sni_slot {
            let mut c: Vec<RouteTarget> = Vec::with_capacity(4);
            if let Some(pref) = ctx.routes.read().ok().and_then(|g| g.pick(slot)) {
                c.push(pref);
            }
            if let Ok(g) = ctx.ag_pool.read() {
                for &t in g.iter() {
                    if !c.contains(&t) {
                        c.push(t);
                    }
                }
            }
            c
        } else if is_codex_sni {
            let mut c = ctx.codex_pool.read().ok().map(|g| g.clone()).unwrap_or_default();
            if c.is_empty() {
                if let Some(w) = ctx.routes.read().ok().and_then(|g| g.pick(DomainSlot::Web)) {
                    c.push(w);
                }
            }
            if c.is_empty() {
                c = ctx.ag_pool.read().ok().map(|g| g.clone()).unwrap_or_default();
            }
            c
        } else {
            let mut c = ctx.ag_pool.read().ok().map(|g| g.clone()).unwrap_or_default();
            if c.is_empty() {
                if let Some(fallback) = ctx.routes.read().ok().and_then(|g| g.pick(DomainSlot::Antigravity)) {
                    c.push(fallback);
                }
            }
            c
        };

        let mut winning_idx: Option<usize> = None;
        for (idx, target) in candidates.iter().copied().take(3).enumerate() {
            if target.via_warp {
                if let Some(wp) = ctx.warp_port {
                    match connect_via_warp(wp, target.ip, 443).await {
                        Ok(s) => {
                            ctx.warp_fail_streak.store(0, Ordering::Relaxed);
                            upstream_opt = Some((s, false));
                            winning_idx = Some(idx);
                            break;
                        }
                        Err(_) => {
                            ctx.warp_fail_streak.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                }
            }
            if let Ok(s) = connect_direct_ip(target.ip, 443).await {
                upstream_opt = Some((s, true));
                winning_idx = Some(idx);
                break;
            }
        }

        if upstream_opt.is_none() {
            if let Some(first) = candidates.first().copied() {
                if let Ok(s) = connect_direct_ip(first.ip, 443).await {
                    upstream_opt = Some((s, true));
                }
            }
        }

        // Promote winning backup node in the matching slot/pool (never overwrite Antigravity with Gemini/Notebook).
        if let Some(win_i) = winning_idx {
            if win_i > 0 {
                if let Some(&winner) = candidates.get(win_i) {
                    if is_codex_sni {
                        promote_front(&ctx.codex_pool, &winner);
                    } else if matches!(sni_slot, Some(DomainSlot::Gemini)) {
                        if let Ok(mut r_w) = ctx.routes.write() {
                            r_w.gemini = Some(winner);
                        }
                    } else if matches!(sni_slot, Some(DomainSlot::Notebook)) {
                        if let Ok(mut r_w) = ctx.routes.write() {
                            r_w.notebook = Some(winner);
                        }
                    } else {
                        promote_front(&ctx.ag_pool, &winner);
                        if let Ok(mut r_w) = ctx.routes.write() {
                            r_w.antigravity = Some(winner);
                        }
                    }
                }
            }
        }
    }

    let Some((mut upstream, used_direct_split)) = upstream_opt else {
        return;
    };
    let _ = upstream.set_nodelay(true);
    enable_tcp_keepalive(&upstream);

    if !write_initial_tls(&mut upstream, &hello, used_direct_split).await {
        return;
    }

    relay_with_idle_timeout(client, upstream, stop_rx, Some(reset_rx)).await;
}

/// Shared JoinSet collector that gathers up to `max_winners` fastest routes with a short post-first-win window.
async fn collect_fastest_targets(
    mut set: JoinSet<Option<(u64, RouteTarget)>>,
    max_winners: usize,
    hard_timeout: Duration,
    tail_window: Duration,
) -> Vec<RouteTarget> {
    let mut winners: Vec<(u64, RouteTarget)> = Vec::new();
    let mut first_win_deadline: Option<tokio::time::Instant> = None;
    let hard_deadline = tokio::time::Instant::now() + hard_timeout;

    loop {
        let deadline = first_win_deadline.map(|d| d.min(hard_deadline)).unwrap_or(hard_deadline);
        let next = tokio::select! {
            r = set.join_next() => r,
            _ = tokio::time::sleep_until(deadline) => None,
        };
        let Some(res) = next else { break };
        if let Ok(Some((ms, win))) = res {
            winners.push((ms, win));
            if winners.len() >= max_winners {
                break;
            }
            if first_win_deadline.is_none() {
                first_win_deadline = Some(tokio::time::Instant::now() + tail_window);
            }
        }
    }
    set.abort_all();
    winners.sort_by_key(|(ms, _)| *ms);
    winners.into_iter().map(|(_, t)| t).collect()
}

async fn race_antigravity_pool(
    proxy_port: u16,
    probe_secret: String,
    candidates: Vec<RouteTarget>,
    sem: Arc<Semaphore>,
    max_winners: usize,
) -> Vec<RouteTarget> {
    if candidates.is_empty() || max_winners == 0 {
        return Vec::new();
    }
    let mut set = JoinSet::new();
    for target in candidates {
        let sec = probe_secret.clone();
        let sem_c = sem.clone();
        set.spawn(async move {
            probe_antigravity_via_local_proxy(proxy_port, &sec, target, sem_c)
                .await
                .map(|ms| (ms, target))
        });
    }
    collect_fastest_targets(set, max_winners, Duration::from_secs(9), Duration::from_millis(650)).await
}

/// Probes up to 3 fastest Google-geo + HTTP/2 verified Antigravity routes (WARP MASQUE first, Direct ClientHello-split fallback).
pub async fn probe_antigravity_pool(
    proxy_port: u16,
    probe_secret: &str,
    warp_available: bool,
    preferred_ip: Option<Ipv4Addr>,
    banned: &HashSet<Ipv4Addr>,
) -> Vec<RouteTarget> {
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
    let fresh: Vec<Ipv4Addr> = ips.iter().copied().filter(|ip| !banned.contains(ip)).collect();
    let base_ips = if fresh.is_empty() { ips } else { fresh };
    let sec = probe_secret.to_string();
    let sem = Arc::new(Semaphore::new(6));

    if warp_available {
        let warp_cands: Vec<RouteTarget> = base_ips
            .iter()
            .copied()
            .map(|ip| RouteTarget { ip, via_warp: true })
            .collect();
        let pool = race_antigravity_pool(proxy_port, sec.clone(), warp_cands, sem.clone(), 3).await;
        if !pool.is_empty() {
            return pool;
        }
    }
    let direct_cands: Vec<RouteTarget> = base_ips
        .iter()
        .copied()
        .map(|ip| RouteTarget { ip, via_warp: false })
        .collect();
    race_antigravity_pool(proxy_port, sec, direct_cands, sem, 3).await
}

/// Probes an OpenAI/Codex node for real non-RU API eligibility (`api.openai.com/v1/models` -> 200/401) and returns TTFB ms.
async fn probe_codex_via_local_proxy(
    proxy_port: u16,
    probe_secret: &str,
    target: RouteTarget,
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
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(3500))
        .timeout(Duration::from_millis(5500))
        .pool_max_idle_per_host(0)
        .build()
        .ok()?;
    let started = Instant::now();
    // Probe the actual Codex backend endpoint (`405 Method Not Allowed` or `401` = unblocked; `403` = WAF/geo blocked!).
    let api = client
        .get("https://chatgpt.com/backend-api/codex/responses")
        .header(reqwest::header::USER_AGENT, "codex-cli")
        .send()
        .await
        .ok()?;
    if !matches!(api.status().as_u16(), 200..=299 | 401 | 405) {
        return None;
    }
    Some(started.elapsed().as_millis() as u64)
}

/// Live 1-node health check for the active Codex WARP node (proactively detects OpenAI WAF 403 or stalls).
pub async fn probe_codex_node_health(
    proxy_port: u16,
    probe_secret: &str,
    target: RouteTarget,
) -> Option<u64> {
    let sem = Arc::new(Semaphore::new(1));
    probe_codex_via_local_proxy(proxy_port, probe_secret, target, sem).await
}

/// Probes up to 3 fastest OpenAI/Codex routes sorted by real TTFB (independent of Copilot latency!).
pub async fn probe_codex_pool(
    proxy_port: u16,
    probe_secret: &str,
    warp_available: bool,
) -> Vec<RouteTarget> {
    let ips: Vec<Ipv4Addr> = PROXY_POOL_IPS
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .collect();
    let sem = Arc::new(Semaphore::new(6));

    let run = |via_warp: bool| {
        let ips_c = ips.clone();
        let sec = probe_secret.to_string();
        let sem_c = sem.clone();
        async move {
            let mut set = JoinSet::new();
            for ip in ips_c {
                let target = RouteTarget { ip, via_warp };
                let s = sec.clone();
                let sm = sem_c.clone();
                set.spawn(async move {
                    probe_codex_via_local_proxy(proxy_port, &s, target, sm)
                        .await
                        .map(|ms| (ms, target))
                });
            }
            collect_fastest_targets(set, 3, Duration::from_secs(7), Duration::from_millis(550)).await
        }
    };

    if warp_available {
        let w = run(true).await;
        if !w.is_empty() {
            return w;
        }
    }
    run(false).await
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

/// Dynamically resolves `gemini.google.com` across Smart DNS DoH providers to discover fresh
/// rotated SNI proxy IPs when all static `PROXY_POOL_IPS` are temporarily rate-limited by Google `/sorry`.
async fn discover_fresh_gemini_sni_ips(existing: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    const DISCOVERY_DOH: &[&str] = &[
        "https://dns.magicdns.ru/dns-query",
        "https://cf.dns-ai.ru/dns-query",
        "https://sync.bezmezhau.com/dns-query",
        "https://dns.bezmezhau.com/dns-query",
        "https://free.pereval.top/dns-query",
        "https://luma.dagami.ru/dns-query",
    ];
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for label in ["gemini", "google", "com"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);

    let Ok(cli) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(2600))
        .connect_timeout(Duration::from_millis(1600))
        .build()
    else {
        return Vec::new();
    };
    let mut set = JoinSet::new();
    for &url in DISCOVERY_DOH {
        let c = cli.clone();
        let q = query.clone();
        set.spawn(async move {
            let resp = c
                .post(url)
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .body(q)
                .send()
                .await
                .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let bytes = resp.bytes().await.ok()?;
            Some(parse_dns_a_records(&bytes))
        });
    }
    let mut found: Vec<Ipv4Addr> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let next = tokio::select! {
            r = set.join_next() => r,
            _ = tokio::time::sleep_until(deadline) => None,
        };
        let Some(res) = next else { break };
        if let Ok(Some(ips)) = res {
            for ip in ips {
                let o = ip.octets();
                let is_google = matches!(
                    (o[0], o[1]),
                    (142, 250 | 251) | (172, 217) | (64, 233) | (74, 125) | (216, 58)
                );
                if is_public_unicast_v4(ip)
                    && !is_google
                    && !existing.contains(&ip)
                    && !found.contains(&ip)
                {
                    found.push(ip);
                }
            }
        }
    }
    set.abort_all();
    found
}

fn skip_dns_name(pkt: &[u8], mut i: usize) -> Option<usize> {
    let mut hops = 0usize;
    while i < pkt.len() && hops < 128 {
        hops += 1;
        let len = pkt[i];
        if len == 0 {
            return Some(i + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if i + 2 <= pkt.len() { Some(i + 2) } else { None };
        }
        i = i.checked_add(len as usize + 1)?;
    }
    None
}

fn parse_dns_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut i = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, i) else {
            return out;
        };
        i = match next.checked_add(4) {
            Some(v) if v <= pkt.len() => v,
            _ => return out,
        };
    }
    // Parse strictly ANCOUNT Answer RRs (ignoring Authority & Additional glue records).
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, i) else {
            break;
        };
        i = next;
        if i + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
        let rdlen = u16::from_be_bytes([pkt[i + 8], pkt[i + 9]]) as usize;
        i += 10;
        if i + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(pkt[i], pkt[i + 1], pkt[i + 2], pkt[i + 3]));
        }
        i += rdlen;
    }
    out
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CustomProxyProbeItem {
    pub url: String,
    pub label: String,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub reason: String,
}

/// Splits pasted multiline/comma/semicolon/space-separated proxy lists cleanly.
pub fn split_bulk_proxy_input(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == '\n' || c == '\r' || c == ',' || c == ';' || c.is_whitespace()) {
        let t = part.trim();
        if !t.is_empty() && !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

/// Probes every custom SOCKS5/HTTP proxy (bounded to 8 concurrent) against BOTH Cloudflare trace egress country
/// and Google AI geo eligibility + latency so RU/BY proxies are never falsely marked OK.
pub async fn probe_custom_proxies(urls: Vec<String>) -> Vec<CustomProxyProbeItem> {
    let sem = Arc::new(Semaphore::new(8));
    let mut set = JoinSet::new();
    for (idx, raw_url) in urls.into_iter().enumerate() {
        let sem_c = sem.clone();
        set.spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let parsed = match parse_custom_proxy(&raw_url) {
                Ok(p) => p,
                Err(e) => {
                    return (
                        idx,
                        CustomProxyProbeItem {
                            url: raw_url,
                            label: "invalid".into(),
                            ok: false,
                            latency_ms: None,
                            reason: e,
                        },
                    );
                }
            };
            let label = parsed.display_label();
            // Step 1: fast TCP+proxy handshake check so connection/auth errors report clearly.
            let pre_stream = match connect_via_custom_proxy(&parsed, "generativelanguage.googleapis.com", 443).await {
                Ok(s) => s,
                Err(e) => {
                    return (
                        idx,
                        CustomProxyProbeItem {
                            url: raw_url,
                            label,
                            ok: false,
                            latency_ms: None,
                            reason: e,
                        },
                    );
                }
            };
            // Step 2: ephemeral local HTTP CONNECT bridge supporting both Google AI and Cloudflare trace checks.
            let Ok(listener) = TcpListener::bind(("127.0.0.1", 0)).await else {
                return (
                    idx,
                    CustomProxyProbeItem {
                        url: raw_url,
                        label,
                        ok: false,
                        latency_ms: None,
                        reason: "Local bridge bind failed".into(),
                    },
                );
            };
            let Ok(bridge_port) = listener.local_addr().map(|a| a.port()) else {
                return (
                    idx,
                    CustomProxyProbeItem {
                        url: raw_url,
                        label,
                        ok: false,
                        latency_ms: None,
                        reason: "Local bridge addr failed".into(),
                    },
                );
            };
            let parsed_bridge = parsed.clone();
            let bridge_task = tokio::spawn(async move {
                let mut pre_opt = Some(pre_stream);
                for _ in 0..2 {
                    let Ok(Ok((mut cli_s, _))) =
                        tokio::time::timeout(Duration::from_secs(6), listener.accept()).await
                    else {
                        break;
                    };
                    let mut buf = [0u8; 2048];
                    let mut filled = 0usize;
                    let mut ok_head = false;
                    while filled < buf.len() {
                        match tokio::time::timeout(Duration::from_secs(3), cli_s.read(&mut buf[filled..])).await {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => {
                                filled += n;
                                if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                                    ok_head = true;
                                    break;
                                }
                            }
                        }
                    }
                    if !ok_head {
                        continue;
                    }
                    let head = String::from_utf8_lossy(&buf[..filled]);
                    let target = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
                    let host = target.rsplit_once(':').map(|(h, _)| h).unwrap_or(target);
                    let up_res = if host == "generativelanguage.googleapis.com" {
                        if let Some(s) = pre_opt.take() {
                            Ok(s)
                        } else {
                            connect_via_custom_proxy(&parsed_bridge, host, 443).await
                        }
                    } else {
                        connect_via_custom_proxy(&parsed_bridge, host, 443).await
                    };
                    if let Ok(mut upstream) = up_res {
                        if cli_s
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .is_ok()
                        {
                            tokio::spawn(async move {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(6),
                                    tokio::io::copy_bidirectional(&mut cli_s, &mut upstream),
                                )
                                .await;
                            });
                        }
                    } else {
                        let _ = cli_s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    }
                }
            });

            let cli_opt = reqwest::Proxy::https(format!("http://127.0.0.1:{}", bridge_port))
                .ok()
                .and_then(|px| {
                    reqwest::Client::builder()
                        .proxy(px)
                        .http1_only()
                        .redirect(reqwest::redirect::Policy::none())
                        .connect_timeout(Duration::from_millis(4000))
                        .timeout(Duration::from_millis(6000))
                        .pool_max_idle_per_host(0)
                        .build()
                        .ok()
                });
            let req_start = Instant::now();
            let res = if let Some(cli) = cli_opt {
                let (gl_res, tr_res) = tokio::join!(
                    cli.get("https://generativelanguage.googleapis.com/v1beta/models?key=LUNAPATCHER_GEO_CHECK").send(),
                    cli.get("https://chatgpt.com/cdn-cgi/trace").send()
                );
                let ms = req_start.elapsed().as_millis() as u64;
                let mut trace_cc: Option<String> = None;
                if let Ok(tr) = tr_res {
                    if let Ok(txt) = tr.text().await {
                        for line in txt.lines() {
                            if let Some(cc) = line.strip_prefix("loc=") {
                                trace_cc = Some(cc.trim().to_ascii_uppercase());
                                break;
                            }
                        }
                    }
                }
                let trace_blocked = trace_cc
                    .as_deref()
                    .map(|cc| matches!(cc, "RU" | "BY" | "CN" | "IR" | "KP" | "SY" | "CU" | "VE"))
                    .unwrap_or(false);
                if trace_blocked {
                    CustomProxyProbeItem {
                        url: raw_url,
                        label,
                        ok: false,
                        latency_ms: Some(ms),
                        reason: format!("{} / Geo blocked", trace_cc.unwrap_or_else(|| "RU".into())),
                    }
                } else {
                    match gl_res {
                        Ok(resp) => {
                            let body = resp.text().await.unwrap_or_default();
                            if body.contains("User location is not supported") || body.contains("FAILED_PRECONDITION") {
                                CustomProxyProbeItem {
                                    url: raw_url,
                                    label,
                                    ok: false,
                                    latency_ms: Some(ms),
                                    reason: "RU / Geo blocked".into(),
                                }
                            } else if body.contains("API_KEY_INVALID") || body.contains("INVALID_ARGUMENT") {
                                let ok_tag = match trace_cc {
                                    Some(cc) => format!("Google AI OK ({})", cc),
                                    None => "Google AI OK".into(),
                                };
                                CustomProxyProbeItem {
                                    url: raw_url,
                                    label,
                                    ok: true,
                                    latency_ms: Some(ms),
                                    reason: ok_tag,
                                }
                            } else {
                                CustomProxyProbeItem {
                                    url: raw_url,
                                    label,
                                    ok: false,
                                    latency_ms: Some(ms),
                                    reason: "Unexpected response".into(),
                                }
                            }
                        }
                        Err(_) => CustomProxyProbeItem {
                            url: raw_url,
                            label,
                            ok: false,
                            latency_ms: None,
                            reason: "HTTPS timeout / failed".into(),
                        },
                    }
                }
            } else {
                CustomProxyProbeItem {
                    url: raw_url,
                    label,
                    ok: false,
                    latency_ms: None,
                    reason: "Client build error".into(),
                }
            };
            bridge_task.abort();
            (idx, res)
        });
    }
    let mut collected: Vec<(usize, CustomProxyProbeItem)> = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            collected.push(item);
        }
    }
    collected.sort_by_key(|(idx, _)| *idx);
    collected.into_iter().map(|(_, item)| item).collect()
}

/// Live 1-node health check for the active Gemini Web-AI route (detects `/sorry` or geo block proactively).
pub async fn probe_gemini_route_health(
    proxy_port: u16,
    probe_secret: &str,
    target: RouteTarget,
) -> bool {
    let sem = Arc::new(Semaphore::new(1));
    probe_target_via_local_proxy(proxy_port, probe_secret, target, "https://gemini.google.com/app", sem)
        .await
        .is_some()
}

async fn race_web_slots(
    proxy_port: u16,
    sec: &str,
    cands: &[RouteTarget],
    need: (bool, bool, bool),
    sem: &Arc<Semaphore>,
) -> (Option<RouteTarget>, Option<RouteTarget>, Option<RouteTarget>) {
    let (need_web, need_gem, need_nb) = need;
    tokio::join!(
        async {
            if need_web {
                race_slot(
                    proxy_port,
                    sec.to_string(),
                    cands.to_vec(),
                    &["https://chatgpt.com/", "https://copilot.microsoft.com/"],
                    sem.clone(),
                )
                .await
            } else {
                None
            }
        },
        async {
            if need_gem {
                race_slot(
                    proxy_port,
                    sec.to_string(),
                    cands.to_vec(),
                    &["https://gemini.google.com/app"],
                    sem.clone(),
                )
                .await
            } else {
                None
            }
        },
        async {
            if need_nb {
                race_slot(
                    proxy_port,
                    sec.to_string(),
                    cands.to_vec(),
                    &["https://notebooklm.google.com/", "https://notebook.google.com/"],
                    sem.clone(),
                )
                .await
            } else {
                None
            }
        },
    )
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

    let sem = Arc::new(Semaphore::new(8));
    let mut routes = WebProxyRoutes::default();

    // Stage 1: WARP MASQUE -> foreign SNI proxies.
    if warp_available {
        let warp_cands: Vec<RouteTarget> = base_ips
            .iter()
            .copied()
            .map(|ip| RouteTarget { ip, via_warp: true })
            .collect();
        let (w, g, n) = race_web_slots(proxy_port, probe_secret, &warp_cands, (need_web, need_gem, need_nb), &sem).await;
        routes.web = w;
        routes.gemini = g;
        routes.notebook = n;
    }

    // Stage 2: Direct SNI + ClientHello-split fallback for any missing slot.
    let miss = (need_web && routes.web.is_none(), need_gem && routes.gemini.is_none(), need_nb && routes.notebook.is_none());
    if miss.0 || miss.1 || miss.2 {
        let direct_cands: Vec<RouteTarget> = base_ips
            .iter()
            .copied()
            .map(|ip| RouteTarget { ip, via_warp: false })
            .collect();
        let (w, g, n) = race_web_slots(proxy_port, probe_secret, &direct_cands, miss, &sem).await;
        routes.web = routes.web.or(w);
        routes.gemini = routes.gemini.or(g);
        routes.notebook = routes.notebook.or(n);
    }

    // Stage 2.5: Dynamic fresh Gemini SNI discovery via DoH if static pool hit `/sorry`.
    if need_gem && routes.gemini.is_none() {
        let fresh_discovered = discover_fresh_gemini_sni_ips(&base_ips).await;
        if !fresh_discovered.is_empty() {
            let dyn_cands: Vec<RouteTarget> = fresh_discovered
                .into_iter()
                .map(|ip| RouteTarget { ip, via_warp: warp_available })
                .collect();
            routes.gemini = race_slot(
                proxy_port,
                probe_secret.to_string(),
                dyn_cands,
                &["https://gemini.google.com/app"],
                sem.clone(),
            )
            .await;
        }
    }

    // Stage 3: Per-slot retry of previously banned IPs (probing `/app` consistently for Gemini).
    let miss = (need_web && routes.web.is_none(), need_gem && routes.gemini.is_none(), need_nb && routes.notebook.is_none());
    if !excluded_ips.is_empty() && (miss.0 || miss.1 || miss.2) {
        let retry_cands: Vec<RouteTarget> = excluded_ips
            .iter()
            .copied()
            .map(|ip| RouteTarget { ip, via_warp: warp_available })
            .collect();
        let (w, g, n) = race_web_slots(proxy_port, probe_secret, &retry_cands, miss, &sem).await;
        routes.web = routes.web.or(w);
        routes.gemini = routes.gemini.or(g);
        routes.notebook = routes.notebook.or(n);
    }

    routes
}

struct TempUsqueGuard(Option<Child>);

impl TempUsqueGuard {
    fn take(&mut self) -> Option<Child> {
        self.0.take()
    }
    fn is_alive(&mut self) -> bool {
        self.0
            .as_mut()
            .map(|c| matches!(c.try_wait(), Ok(None)))
            .unwrap_or(false)
    }
}

impl Drop for TempUsqueGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            // Avoid blocking Tokio async workers when losing JoinSet tasks are aborted.
            std::thread::spawn(move || {
                let _ = c.kill();
                let _ = c.wait();
            });
        }
    }
}

async fn try_usque_candidate(
    usque_exe: PathBuf,
    cfg_path: PathBuf,
    wp: u16,
    connect_port: u16,
    http2: bool,
) -> Option<(Child, u16, u16, bool)> {
    let mode = if http2 { "http-proxy" } else { "l4-http-proxy" };
    let child = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(&usque_exe);
        cmd.args(["-c"]).arg(&cfg_path).arg(mode);
        if http2 {
            cmd.arg("--http2");
        }
        cmd.args([
            "-b",
            "127.0.0.1",
            "-p",
            &wp.to_string(),
            "-P",
            &connect_port.to_string(),
            "-k",
            "15s",
            "-d",
            "1.1.1.1",
            "-d",
            "8.8.8.8",
            "-d",
            "9.9.9.9",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
        let c = cmd.spawn().ok()?;
        assign_child_to_kill_job(&c);
        Some(c)
    })
    .await
    .ok()
    .flatten()?;
    let mut guard = TempUsqueGuard(Some(child));

    // Poll local HTTP proxy listener every 25ms (3x faster WARP readiness detection than 80ms).
    let mut listening = false;
    for _ in 0..48 {
        if !guard.is_alive() {
            return None;
        }
        if tokio::time::timeout(Duration::from_millis(100), TcpStream::connect(("127.0.0.1", wp)))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
        {
            listening = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if !listening || !guard.is_alive() {
        return None;
    }

    // REAL tunnel verification: prove MASQUE handshake succeeded and tunnels TCP to 1.1.1.1:443!
    let verified = tokio::time::timeout(
        Duration::from_millis(2400),
        connect_via_warp(wp, Ipv4Addr::new(1, 1, 1, 1), 443),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);

    if verified && guard.is_alive() {
        let child = guard.take()?;
        Some((child, wp, connect_port, http2))
    } else {
        None
    }
}

/// Starts `usque` on a live-verified MASQUE port (auto-bypassing ISP UDP:443 blocks via 1701/2408/500/4500/H2).
/// - Warm restart (cached known-good port): tries cached port directly first (~250ms).
/// - Cold start or cached port blocked: staggered parallel race (443 gets 250ms head start, then all backup
///   ports race simultaneously with pre-reserved distinct loopback ports -> wins in ~600ms instead of 3.2s!).
async fn start_verified_usque(usque_exe: &Path, cfg_path: &Path) -> Option<(Child, u16, u16, bool)> {
    let cached_port = LAST_GOOD_WARP_PORT.load(Ordering::Relaxed);
    let cached_h2 = LAST_GOOD_WARP_H2.load(Ordering::Relaxed);

    if cached_port != 0 {
        if let Some(&wp) = reserve_free_loopback_ports(1).first() {
            if let Some(win) = try_usque_candidate(
                usque_exe.to_path_buf(),
                cfg_path.to_path_buf(),
                wp,
                cached_port,
                cached_h2,
            )
            .await
            {
                return Some(win);
            }
        }
    }

    let candidates: Vec<(u16, bool)> = WARP_MASQUE_PORTS
        .iter()
        .copied()
        .filter(|&(p, h2)| cached_port == 0 || (p, h2) != (cached_port, cached_h2))
        .collect();
    let ports = reserve_free_loopback_ports(candidates.len());
    let mut set = JoinSet::new();
    for (idx, ((port, h2), wp)) in candidates.into_iter().zip(ports).enumerate() {
        let exe_c = usque_exe.to_path_buf();
        let cfg_c = cfg_path.to_path_buf();
        set.spawn(async move {
            // Give UDP:443 a brief 250ms head start on cold boot before racing alternate ports.
            if cached_port == 0 && idx > 0 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            try_usque_candidate(exe_c, cfg_c, wp, port, h2).await
        });
    }
    let winner = tokio::time::timeout(Duration::from_secs(5), async {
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
    while set.join_next().await.is_some() {}

    if let Some(ref win) = winner {
        LAST_GOOD_WARP_PORT.store(win.2, Ordering::Relaxed);
        LAST_GOOD_WARP_H2.store(win.3, Ordering::Relaxed);
    }
    winner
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
    let warp_note: String;

    if let Some(usque_exe) = find_usque_binary(resource_dir.as_deref()) {
        let ep = pick_reachable_warp_endpoint().await;
        let exe_c = usque_exe.clone();
        let cfg_res = tokio::task::spawn_blocking(move || ensure_warp_config_sync(&exe_c, ep))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        match cfg_res {
            Ok(cfg_path) => {
                if let Some((child, wp, connect_port, is_h2)) =
                    start_verified_usque(&usque_exe, &cfg_path).await
                {
                    if let Ok(mut g) = usque.0.lock() {
                        *g = Some(child);
                    }
                    warp_port = Some(wp);
                    warp_note = if is_h2 {
                        format!("WARP H2 ({}:{})", ep, connect_port)
                    } else {
                        format!("WARP MASQUE ({}:{})", ep, connect_port)
                    };
                } else {
                    warp_note = "WARP не ответил (все порты заблокированы) — резерв DPI-Split".into();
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
    let ag_pool = Arc::new(StdRwLock::new(Vec::<RouteTarget>::new()));
    let codex_pool = Arc::new(StdRwLock::new(Vec::<RouteTarget>::new()));
    let custom_proxies = Arc::new(StdRwLock::new(Vec::<CustomProxy>::new()));
    let warp_fail_streak = Arc::new(AtomicU32::new(0));
    let ag_via_warp = Arc::new(AtomicBool::new(false));
    let vpn_passthrough = Arc::new(AtomicBool::new(false));
    let (shutdown_tx, mut stop_rx) = watch::channel(false);
    let (ag_reset_tx, ag_reset_rx) = watch::channel(0u64);
    let pac_body = Arc::new(build_pac_script(proxy_port));
    let secret_arc = Arc::new(probe_secret.clone());
    let tunnel_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let accept_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS * 2));
    let proxy_ctx = ProxyCtx {
        pac_body,
        routes: routes.clone(),
        ag_pool: ag_pool.clone(),
        codex_pool: codex_pool.clone(),
        custom_proxies: custom_proxies.clone(),
        warp_fail_streak: warp_fail_streak.clone(),
        ag_via_warp: ag_via_warp.clone(),
        vpn_passthrough: vpn_passthrough.clone(),
        warp_port,
        probe_secret: secret_arc,
        tunnel_sem,
    };

    // Bind dedicated local transparent TLS-443 forwarder (127.0.0.56..=59:443) for Antigravity over WARP MASQUE.
    let mut ag_local_ip: Option<Ipv4Addr> = None;
    let mut ag_listener_opt: Option<TcpListener> = None;
    for oct in [56u8, 57, 58, 59] {
        let cand_ip = Ipv4Addr::new(127, 0, 0, oct);
        if let Ok(l) = TcpListener::bind(SocketAddr::new(IpAddr::V4(cand_ip), 443)).await {
            ag_local_ip = Some(cand_ip);
            ag_listener_opt = Some(l);
            break;
        }
    }

    let ag_task = ag_listener_opt.map(|ag_listener| {
        let ctx_ag = proxy_ctx.clone();
        let mut stop_ag = stop_rx.clone();
        let reset_ag = ag_reset_rx.clone();
        tokio::spawn(async move {
            loop {
                if *stop_ag.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stop_ag.changed() => {
                        if *stop_ag.borrow() {
                            break;
                        }
                    }
                    res = ag_listener.accept() => {
                        let (stream, _) = match res {
                            Ok(pair) => pair,
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let ctx_c = ctx_ag.clone();
                        let s_rx = stop_ag.clone();
                        let rst_rx = reset_ag.clone();
                        tokio::spawn(async move {
                            handle_transparent_ag_client(stream, ctx_c, s_rx, rst_rx).await;
                        });
                    }
                }
            }
        })
    });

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
                    let ctx_c = proxy_ctx.clone();
                    let client_stop = stop_rx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_proxy_client(stream, ctx_c, client_stop).await;
                    });
                }
            }
        }
    });

    // Construct handle BEFORE probing so cancelling `start_web_proxy` always cleans up `usque` + listener tasks!
    let handle = WebProxyHandle {
        proxy_port,
        warp_port,
        ag_local_ip,
        probe_secret: probe_secret.clone(),
        routes: routes.clone(),
        ag_pool: ag_pool.clone(),
        codex_pool: codex_pool.clone(),
        custom_proxies,
        warp_fail_streak,
        ag_via_warp,
        vpn_passthrough,
        shutdown_tx,
        ag_reset_tx,
        task: Some(task),
        ag_task,
        usque,
        pac_cleaned: AtomicBool::new(true), // PAC not applied yet; sync_web_proxy marks false once applied.
    };

    let empty_ban = HashSet::new();
    let (mut initial_routes, ag_winners, codex_winners) = tokio::join!(
        async {
            tokio::time::timeout(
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
            .unwrap_or_default()
        },
        async {
            tokio::time::timeout(
                Duration::from_secs(12),
                probe_antigravity_pool(
                    proxy_port,
                    &probe_secret,
                    warp_port.is_some(),
                    preferred_ip,
                    &empty_ban,
                ),
            )
            .await
            .unwrap_or_default()
        },
        async {
            tokio::time::timeout(
                Duration::from_secs(10),
                probe_codex_pool(proxy_port, &probe_secret, warp_port.is_some()),
            )
            .await
            .unwrap_or_default()
        }
    );
    initial_routes.antigravity = ag_winners.first().copied();
    handle.set_routes(initial_routes);
    handle.set_ag_pool(ag_winners);
    handle.set_codex_pool(codex_winners);

    let detail = if initial_routes.any_ready() {
        format!("{} · {}", warp_note, initial_routes.summary())
    } else {
        format!("{} · маршруты подбираются в фоне", warp_note)
    };
    Ok((handle, detail))
}

fn rotate_pool_vec(pool: &mut [RouteTarget]) -> bool {
    if pool.len() >= 2 {
        pool.rotate_left(1);
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_classification_and_pac_work() {
        assert_eq!(classify_web_ai_host("daily-cloudcode-pa.googleapis.com"), Some(DomainSlot::Antigravity));
        assert_eq!(classify_web_ai_host("generativelanguage.googleapis.com"), Some(DomainSlot::Antigravity));
        assert_eq!(classify_web_ai_host("gemini.google.com"), Some(DomainSlot::Gemini));
        assert_eq!(classify_web_ai_host("aistudio.google.com"), Some(DomainSlot::Gemini));
        assert_eq!(classify_web_ai_host("notebooklm.google.com"), Some(DomainSlot::Notebook));
        assert_eq!(classify_web_ai_host("notebook.google.com"), Some(DomainSlot::Notebook));
        assert_eq!(classify_web_ai_host("chatgpt.com"), Some(DomainSlot::Web));
        assert_eq!(classify_web_ai_host("cdn.oaistatic.com"), Some(DomainSlot::Web));
        assert!(is_direct_warp_google_host("www.googleapis.com"));
        assert!(is_direct_warp_google_host("oauth2.googleapis.com"));
        assert!(!is_direct_warp_google_host("daily-cloudcode-pa.googleapis.com"));
        assert!(is_direct_warp_cdn_host("cdn.oaistatic.com"));
        assert!(is_direct_warp_cdn_host("files.oaiusercontent.com"));
        assert!(!is_direct_warp_cdn_host("api.openai.com"));
        assert!(is_openai_codex_host("api.openai.com"));
        assert!(is_openai_codex_host("chatgpt.com"));
        assert!(!is_openai_codex_host("copilot.microsoft.com"));
        assert_eq!(classify_web_ai_host("accounts.google.com"), None);
        assert_eq!(classify_web_ai_host("evil.example.com"), None);

        let pac = build_pac_script(18421);
        assert!(pac.contains("PROXY 127.0.0.1:18421"));
        assert!(pac.contains("\"gemini.google.com\""));
        assert!(pac.contains("\"notebook.google.com\""));

        assert!(is_our_pac_url("http://127.0.0.1:18421/lunapatcher.pac"));
        assert!(is_our_pac_url("http://127.0.0.1:18421/proxy.pac"));
        assert!(!is_our_pac_url("http://127.0.0.1:7890/proxy.pac"));
        assert!(!is_our_pac_url("http://corp.local/lunapatcher.pac"));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(0, 1, 2, 3)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(240, 0, 0, 1)));

        // DNS A-record parser handles partially-compressed names & ignores Additional glue records.
        let mut dns_pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            // Question: example.com A IN (offset 12)
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01,
            // Answer: partially compressed "www" + ptr to offset 12 -> 1.2.3.4
            3, b'w', b'w', b'w', 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4,
            // Additional glue record -> 9.9.9.9 (must be ignored!)
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 9, 9, 9, 9,
        ];
        assert_eq!(parse_dns_a_records(&dns_pkt), vec![Ipv4Addr::new(1, 2, 3, 4)]);
        dns_pkt[7] = 0; // ANCOUNT = 0 -> no answers
        assert!(parse_dns_a_records(&dns_pkt).is_empty());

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
        assert!(!is_public_unicast_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_public_unicast_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_public_unicast_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        // Regression check: cloned watch receiver must mark current generation seen before select!
        let (tx, rx) = watch::channel(0u64);
        let _ = tx.send(1);
        let mut conn_rx = rx.clone();
        let _ = *conn_rx.borrow_and_update();
        assert!(!conn_rx.has_changed().unwrap_or(true));
        let _ = tx.send(2);
        assert!(conn_rx.has_changed().unwrap_or(false));

        // Custom proxy parser & base64 encoder checks (including percent-encoded credentials).
        let cp = parse_custom_proxy("socks5://alice%40mail:p%23ss%3A1@1.2.3.4:1080").expect("valid socks5");
        assert_eq!(cp.kind, CustomProxyKind::Socks5);
        assert_eq!(cp.host, "1.2.3.4");
        assert_eq!(cp.port, 1080);
        assert_eq!(cp.auth, Some(("alice@mail".into(), "p#ss:1".into())));
        assert!(parse_custom_proxy("http://proxy.example.com:8080").is_ok());
        assert!(parse_custom_proxy("ftp://1.2.3.4:21").is_err());
        assert!(parse_custom_proxy("socks5://1.2.3.4").is_err());
        assert_eq!(base64_encode(b"alice:sec"), "YWxpY2U6c2Vj");
        assert!(is_valid_hostname("api.openai.com"));
        assert!(!is_valid_hostname("evil.com\r\nX-Injected: 1"));
        assert!(!is_valid_hostname("bad host"));

        // Minimal valid TLS ClientHello with SNI "aicode.googleapis.com".
        let host = b"aicode.googleapis.com";
        let sni_ext_len = (2 + 1 + 2 + host.len()) as u16;
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x03];
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session_id len
        ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        ch.extend_from_slice(&[0x01, 0x00]); // compression
        let exts_len = 4 + sni_ext_len;
        ch.extend_from_slice(&exts_len.to_be_bytes());
        ch.extend_from_slice(&[0x00, 0x00]); // SNI ext type
        ch.extend_from_slice(&sni_ext_len.to_be_bytes());
        ch.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
        ch.push(0x00); // host_name type
        ch.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ch.extend_from_slice(host);
        assert_eq!(extract_tls_sni(&ch).as_deref(), Some("aicode.googleapis.com"));

        // Pool rotation helper checks.
        let n1 = RouteTarget { ip: Ipv4Addr::new(1, 1, 1, 1), via_warp: true };
        let n2 = RouteTarget { ip: Ipv4Addr::new(2, 2, 2, 2), via_warp: true };
        let n3 = RouteTarget { ip: Ipv4Addr::new(3, 3, 3, 3), via_warp: true };
        let mut one = vec![n1];
        assert!(!rotate_pool_vec(&mut one));
        let mut pool = vec![n1, n2, n3];
        assert!(rotate_pool_vec(&mut pool));
        assert_eq!(pool, vec![n2, n3, n1]);
        assert!(rotate_pool_vec(&mut pool));
        assert_eq!(pool, vec![n3, n1, n2]);

        // DoH JSON IPv4 parser checks (ignores CNAME/AAAA/loopback, keeps public unicast IPv4).
        let sample_doh = r#"{"Answer":[{"type":5,"data":"googleapis.l.google.com."},{"type":28,"data":"2a00:1450:4001::a"},{"type":1,"data":"127.0.0.56"},{"type":1,"data":"142.250.74.10"},{"type":1,"data":"142.250.74.10"}]}"#;
        assert_eq!(parse_doh_json_ipv4s(sample_doh), vec![Ipv4Addr::new(142, 250, 74, 10)]);

        // Bulk proxy list splitter & Voice LiveKit domain check.
        let bulk = split_bulk_proxy_input("socks5://1.1.1.1:1080\nhttp://2.2.2.2:8080, socks5://1.1.1.1:1080; http://3.3.3.3:3128");
        assert_eq!(bulk.len(), 3);
        assert!(is_openai_codex_host("turn.livekit.cloud"));
    }
}
