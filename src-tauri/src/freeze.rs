use crate::patcher::{is_ag_backend_proc, is_ag_gui_proc};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Mutex as StdMutex, OnceLock};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tokio::sync::mpsc::UnboundedSender;

const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const GW_HWNDPREV: u32 = 3;
const GWL_EXSTYLE: i32 = -20;
const WS_EX_TOPMOST: isize = 0x0000_0008;
const WS_EX_TRANSPARENT: isize = 0x0000_0020;
const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
const WS_EX_NOACTIVATE: isize = 0x0800_0000;
const HWND_TOP: isize = 0;
const HWND_TOPMOST: isize = -1;
const HWND_NOTOPMOST: isize = -2;
const SW_SHOWNA: i32 = 8;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_SHOWWINDOW: u32 = 0x0040;
const SWP_HIDEWINDOW: u32 = 0x0080;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_FRAMECHANGED: u32 = 0x0020;

const AF_INET_U16: u16 = 2;
const AF_INET_U32: u32 = 2;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MIB_TCP_STATE_CLOSED: u32 = 1;
const MIB_TCP_STATE_LISTEN: u32 = 2;
const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

const WCA_ACCENT_POLICY: u32 = 19;
const ACCENT_ENABLE_BLURBEHIND: i32 = 3;
const ACCENT_ENABLE_ACRYLICBLURBEHIND: i32 = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WinRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl WinRect {
    pub fn width(&self) -> i32 {
        self.right.saturating_sub(self.left).max(0)
    }

    pub fn height(&self) -> i32 {
        self.bottom.saturating_sub(self.top).max(0)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TargetWindow {
    pub hwnd: isize,
    pub rect: WinRect,
    pub insert_after: isize,
}

#[repr(C)]
struct AccentPolicy {
    accent_state: i32,
    accent_flags: u32,
    gradient_color: u32, // AABBGGRR
    animation_id: i32,
}

#[repr(C)]
struct WindowCompositionAttribData {
    attrib: u32,
    pv_data: *mut c_void,
    cb_data: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
struct MibTcpRow {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process_handle: isize) -> i32;
    fn NtResumeProcess(process_handle: isize) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn CloseHandle(handle: isize) -> i32;
    fn GetModuleHandleW(module_name: *const u16) -> isize;
    fn GetProcAddress(module: isize, proc_name: *const u8) -> *const c_void;
}

#[link(name = "user32")]
extern "system" {
    fn EnumWindows(cb: extern "system" fn(isize, isize) -> i32, lparam: isize) -> i32;
    fn IsWindowVisible(hwnd: isize) -> i32;
    fn IsIconic(hwnd: isize) -> i32;
    fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
    fn GetWindowRect(hwnd: isize, rect: *mut WinRect) -> i32;
    fn GetWindow(hwnd: isize, cmd: u32) -> isize;
    fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
    fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
    fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
    fn UpdateWindow(hwnd: isize) -> i32;
    fn InvalidateRect(hwnd: isize, rect: *const WinRect, erase: i32) -> i32;
    fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn SetWindowPos(
        hwnd: isize,
        insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
}

#[link(name = "dwmapi")]
extern "system" {
    fn DwmGetWindowAttribute(hwnd: isize, attr: u32, pv_attr: *mut c_void, cb_attr: u32) -> i32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn NotifyIpInterfaceChange(
        family: u16,
        callback: extern "system" fn(*const c_void, *const c_void, u32),
        caller_context: *const c_void,
        initial_notification: u8,
        notification_handle: *mut isize,
    ) -> u32;
    fn NotifyRouteChange2(
        family: u16,
        callback: extern "system" fn(*const c_void, *const c_void, u32),
        caller_context: *const c_void,
        initial_notification: u8,
        notification_handle: *mut isize,
    ) -> u32;
    fn CancelMibChangeNotify2(notification_handle: isize) -> u32;
    fn GetExtendedTcpTable(
        tcp_table: *mut c_void,
        size: *mut u32,
        order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn SetTcpEntry(tcp_row: *mut MibTcpRow) -> u32;
}

static FROZEN_PIDS: OnceLock<StdMutex<HashMap<u32, usize>>> = OnceLock::new();
static FREEZE_SHUTDOWN: AtomicBool = AtomicBool::new(false);
static NET_CHANGE_TX: OnceLock<UnboundedSender<()>> = OnceLock::new();
static NET_NOTIFY_HANDLE: AtomicIsize = AtomicIsize::new(0);
static ROUTE_NOTIFY_HANDLE: AtomicIsize = AtomicIsize::new(0);

/// Permanently blocks any new process freezes during shutdown/exit so no racing task can suspend Antigravity
/// after emergency resume runs.
pub fn mark_freeze_shutdown() {
    FREEZE_SHUTDOWN.store(true, Ordering::SeqCst);
}

fn frozen_registry() -> &'static StdMutex<HashMap<u32, usize>> {
    FROZEN_PIDS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn collect_ag_pids_split() -> (Vec<u32>, Vec<u32>) {
    let self_pid = std::process::id();
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        ProcessRefreshKind::new().with_exe(UpdateKind::Always),
    );
    let mut ide_pids = Vec::new();
    let mut ls_pids = Vec::new();
    for (pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == self_pid {
            continue;
        }
        let name = proc_.name().to_string_lossy().to_lowercase();
        if is_ag_gui_proc(&name) {
            ide_pids.push(pid_u32);
        } else {
            let exe_low = proc_.exe().map(|p| p.to_string_lossy().to_lowercase());
            if is_ag_backend_proc(&name, exe_low.as_deref()) {
                ls_pids.push(pid_u32);
            }
        }
    }
    (ide_pids, ls_pids)
}

/// Immediately drops stale EXTERNAL IPv4 TCP connections owned by Antigravity / language_server / agy
/// via Win32 SetTcpEntry(MIB_TCP_STATE_DELETE_TCB) while STRICTLY preserving loopback (127.0.0.0/8) IPC.
/// Forces Go net/http, gRPC, and Chromium to evict dead pooled sockets in 0ms and dial fresh over the new route!
pub fn reset_external_tcp_connections(pids: &[u32]) -> usize {
    if pids.is_empty() {
        return 0;
    }
    let mut size: u32 = 0;
    unsafe {
        let rc = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET_U32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return 0;
        }
        let mut buf: Vec<u32> = Vec::new();
        let mut fetched = false;
        for _ in 0..4 {
            let words = ((size as usize).saturating_add(4096)).div_ceil(4);
            buf.resize(words, 0u32);
            let mut alloc_bytes = (buf.len() * 4) as u32;
            let rc2 = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut alloc_bytes,
                0,
                AF_INET_U32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc2 == 0 {
                fetched = true;
                break;
            }
            if rc2 != ERROR_INSUFFICIENT_BUFFER {
                return 0;
            }
            size = alloc_bytes.max(size.saturating_add(4096));
        }
        if !fetched || buf.is_empty() {
            return 0;
        }

        let num = buf[0] as usize;
        let rows_ptr = buf.as_ptr().add(1) as *const MibTcpRowOwnerPid;
        let max_rows = ((buf.len() - 1) * 4) / std::mem::size_of::<MibTcpRowOwnerPid>();
        let mut reset_count = 0usize;

        for i in 0..num.min(max_rows) {
            let row = *rows_ptr.add(i);
            if !pids.contains(&row.dw_owning_pid) {
                continue;
            }
            if row.dw_state == MIB_TCP_STATE_CLOSED || row.dw_state == MIB_TCP_STATE_LISTEN {
                continue;
            }
            // CRITICAL: NEVER touch loopback IPC (127.x.x.x) between Antigravity IDE/App and language_server!
            if (row.dw_local_addr & 0xFF) == 127
                || (row.dw_remote_addr & 0xFF) == 127
                || row.dw_remote_addr == 0
            {
                continue;
            }

            let mut del = MibTcpRow {
                dw_state: MIB_TCP_STATE_DELETE_TCB,
                dw_local_addr: row.dw_local_addr,
                dw_local_port: row.dw_local_port,
                dw_remote_addr: row.dw_remote_addr,
                dw_remote_port: row.dw_remote_port,
            };
            if SetTcpEntry(&mut del) == 0 {
                reset_count += 1;
            }
        }
        reset_count
    }
}

/// Resets stale external TCP sockets for all currently running Antigravity 2.0 / IDE / CLI / language_server processes.
pub fn reset_all_antigravity_external_tcp() -> usize {
    let (mut ide_pids, ls_pids) = collect_ag_pids_split();
    ide_pids.extend(ls_pids);
    reset_external_tcp_connections(&ide_pids)
}

fn resume_pid(pid: u32) {
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if h != 0 {
            let _ = NtResumeProcess(h);
            CloseHandle(h);
        }
    }
}

/// Suspends `pid` and returns the open `PROCESS_SUSPEND_RESUME` handle so Windows cannot recycle the PID while frozen.
fn suspend_pid_keep_handle(pid: u32) -> Option<isize> {
    if pid == std::process::id() {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if h == 0 {
            return None;
        }
        if NtSuspendProcess(h) == 0 {
            Some(h)
        } else {
            CloseHandle(h);
            None
        }
    }
}

/// Resumes any tracked frozen PIDs AND any running Antigravity processes (panic-safe: never deadlocks on re-entry).
pub fn resume_all_antigravity_processes() {
    let mut lock_contended = false;
    match frozen_registry().try_lock() {
        Ok(mut reg) => {
            for (pid, count) in reg.drain() {
                for _ in 0..count.max(1) {
                    resume_pid(pid);
                }
            }
        }
        Err(std::sync::TryLockError::Poisoned(poisoned)) => {
            let mut reg = poisoned.into_inner();
            for (pid, count) in reg.drain() {
                for _ in 0..count.max(1) {
                    resume_pid(pid);
                }
            }
        }
        Err(std::sync::TryLockError::WouldBlock) => {
            // Avoid self-deadlock if panic occurred while holding FROZEN_PIDS; drain suspend counts in live scan below.
            lock_contended = true;
        }
    }
    let (ide_pids, ls_pids) = collect_ag_pids_split();
    let passes = if lock_contended { 4 } else { 1 };
    for pid in ide_pids.into_iter().chain(ls_pids) {
        for _ in 0..passes {
            resume_pid(pid);
        }
    }
}

pub fn install_panic_resume_hook(on_panic_cleanup: fn()) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        on_panic_cleanup();
        prev(info);
    }));
}

struct FrozenProc {
    pid: u32,
    handle: isize,
}

/// RAII guard: holds open handles preventing PID reuse, suspends backend first, and resumes GUI first for 0ms wake-up.
pub struct FreezeGuard {
    ide_procs: Vec<FrozenProc>,
    ls_procs: Vec<FrozenProc>,
}

impl FreezeGuard {
    pub fn count(&self) -> usize {
        self.ide_procs.len() + self.ls_procs.len()
    }

    pub fn all_pids(&self) -> Vec<u32> {
        let mut all = Vec::with_capacity(self.ide_procs.len() + self.ls_procs.len());
        all.extend(self.ls_procs.iter().map(|p| p.pid));
        all.extend(self.ide_procs.iter().map(|p| p.pid));
        all
    }

    pub fn resume_now(mut self) {
        self.resume_inner();
    }

    fn resume_inner(&mut self) {
        if self.ide_procs.is_empty() && self.ls_procs.is_empty() {
            return;
        }
        let ide_procs = std::mem::take(&mut self.ide_procs);
        let ls_procs = std::mem::take(&mut self.ls_procs);

        // Resume GUI/renderer processes FIRST via their pinned handles so the window responds immediately.
        for p in &ide_procs {
            unsafe {
                let _ = NtResumeProcess(p.handle);
                CloseHandle(p.handle);
            }
        }
        for p in &ls_procs {
            unsafe {
                let _ = NtResumeProcess(p.handle);
                CloseHandle(p.handle);
            }
        }

        let mut reg = frozen_registry().lock().unwrap_or_else(|e| e.into_inner());
        for p in ide_procs.iter().chain(ls_procs.iter()) {
            if let Some(c) = reg.get_mut(&p.pid) {
                if *c <= 1 {
                    reg.remove(&p.pid);
                } else {
                    *c -= 1;
                }
            }
        }
    }
}

impl Drop for FreezeGuard {
    fn drop(&mut self) {
        self.resume_inner();
    }
}

pub fn suspend_antigravity_processes_from(ide_raw: Vec<u32>, ls_raw: Vec<u32>) -> FreezeGuard {
    let mut ls_procs = Vec::new();
    let mut ide_procs = Vec::new();
    if FREEZE_SHUTDOWN.load(Ordering::SeqCst) {
        return FreezeGuard { ide_procs, ls_procs };
    }

    // Hold FROZEN_PIDS around each NtSuspendProcess (~50us) and check FREEZE_SHUTDOWN so exit can never race.
    for pid in ls_raw {
        let mut reg = frozen_registry().lock().unwrap_or_else(|e| e.into_inner());
        if FREEZE_SHUTDOWN.load(Ordering::SeqCst) {
            drop(reg);
            let mut g = FreezeGuard { ide_procs, ls_procs };
            g.resume_inner();
            return g;
        }
        if let Some(handle) = suspend_pid_keep_handle(pid) {
            *reg.entry(pid).or_insert(0) += 1;
            ls_procs.push(FrozenProc { pid, handle });
        }
    }
    for pid in ide_raw {
        let mut reg = frozen_registry().lock().unwrap_or_else(|e| e.into_inner());
        if FREEZE_SHUTDOWN.load(Ordering::SeqCst) {
            drop(reg);
            let mut g = FreezeGuard { ide_procs, ls_procs };
            g.resume_inner();
            return g;
        }
        if let Some(handle) = suspend_pid_keep_handle(pid) {
            *reg.entry(pid).or_insert(0) += 1;
            ide_procs.push(FrozenProc { pid, handle });
        }
    }

    FreezeGuard { ide_procs, ls_procs }
}

pub fn suspend_antigravity_processes() -> FreezeGuard {
    let (ide_raw, ls_raw) = collect_ag_pids_split();
    suspend_antigravity_processes_from(ide_raw, ls_raw)
}

/// Single-pass fast snapshot: finds both the visible Antigravity 2.0/IDE window and all PIDs at once (~5ms).
pub fn find_window_and_suspend(overlay_hwnd: isize) -> (Option<TargetWindow>, FreezeGuard) {
    let (ide_raw, ls_raw) = collect_ag_pids_split();
    if ide_raw.is_empty() && ls_raw.is_empty() {
        return (
            None,
            FreezeGuard {
                ide_procs: Vec::new(),
                ls_procs: Vec::new(),
            },
        );
    }
    let target = find_antigravity_window_for_pids(&ide_raw, overlay_hwnd);
    let guard = suspend_antigravity_processes_from(ide_raw, ls_raw);
    (target, guard)
}

/// Immediately wakes up the unfrozen window's message queue and forces a fresh compositor paint.
pub fn nudge_window_awake(target_hwnd: isize) {
    if target_hwnd == 0 {
        return;
    }
    unsafe {
        let _ = InvalidateRect(target_hwnd, std::ptr::null(), 0);
        let _ = PostMessageW(target_hwnd, 0, 0, 0);
    }
}

struct EnumCtx {
    ide_pids: Vec<u32>,
    best: Option<(i64, isize, WinRect)>,
}

extern "system" fn enum_ag_windows_cb(hwnd: isize, lparam: isize) -> i32 {
    unsafe {
        if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return 1;
        }
        let ctx = &mut *(lparam as *mut EnumCtx);
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if !ctx.ide_pids.contains(&pid) {
            return 1;
        }

        let mut rect = WinRect::default();
        let dwm_ok = DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            &mut rect as *mut WinRect as *mut c_void,
            std::mem::size_of::<WinRect>() as u32,
        );
        if dwm_ok != 0 && GetWindowRect(hwnd, &mut rect) == 0 {
            return 1;
        }

        let w = rect.width();
        let h = rect.height();
        if w < 220 || h < 160 {
            return 1;
        }

        let area = (w as i64) * (h as i64);
        let replace = match ctx.best {
            Some((best_area, _, _)) => area > best_area,
            None => true,
        };
        if replace {
            ctx.best = Some((area, hwnd, rect));
        }
    }
    1
}

/// Walks GW_HWNDPREV above `target_hwnd` skipping the overlay itself, invisible windows, and topmost windows.
fn find_insert_after_above(target_hwnd: isize, overlay_hwnd: isize) -> isize {
    unsafe {
        let mut cur = GetWindow(target_hwnd, GW_HWNDPREV);
        let mut hops = 0usize;
        while cur != 0 && hops < 256 {
            hops += 1;
            if cur != overlay_hwnd && IsWindowVisible(cur) != 0 {
                let ex = GetWindowLongPtrW(cur, GWL_EXSTYLE);
                if (ex & WS_EX_TOPMOST) == 0 {
                    let mut r = WinRect::default();
                    if GetWindowRect(cur, &mut r) != 0 && r.width() > 40 && r.height() > 40 {
                        return cur;
                    }
                }
            }
            cur = GetWindow(cur, GW_HWNDPREV);
        }
    }
    HWND_TOP
}

fn find_antigravity_window_for_pids(ide_pids: &[u32], overlay_hwnd: isize) -> Option<TargetWindow> {
    if ide_pids.is_empty() {
        return None;
    }
    let mut ctx = EnumCtx {
        ide_pids: ide_pids.to_vec(),
        best: None,
    };
    unsafe {
        EnumWindows(enum_ag_windows_cb, &mut ctx as *mut EnumCtx as isize);
    }
    let (_, hwnd, rect) = ctx.best?;
    let insert_after = find_insert_after_above(hwnd, overlay_hwnd);
    Some(TargetWindow {
        hwnd,
        rect,
        insert_after,
    })
}

pub fn find_antigravity_window(overlay_hwnd: isize) -> Option<TargetWindow> {
    let (ide_pids, _) = collect_ag_pids_split();
    find_antigravity_window_for_pids(&ide_pids, overlay_hwnd)
}

type SetWindowCompositionAttributeFn =
    unsafe extern "system" fn(isize, *mut WindowCompositionAttribData) -> i32;

/// Configures WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW once so overlay never steals focus or appears in Alt+Tab,
/// and applies native Windows Acrylic blur.
pub fn prepare_overlay_hwnd(hwnd: isize) {
    unsafe {
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let next = ex | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
        if next != ex {
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, next);
            SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
            );
        }
    }
    apply_acrylic_blur(hwnd);
}

/// Applies real Windows Acrylic frosted blur to the overlay HWND via dynamic lookup in user32.dll.
pub fn apply_acrylic_blur(hwnd: isize) {
    unsafe {
        let user32_w: Vec<u16> = "user32.dll\0".encode_utf16().collect();
        let hmod = GetModuleHandleW(user32_w.as_ptr());
        if hmod == 0 {
            return;
        }
        let proc_ptr = GetProcAddress(hmod, c"SetWindowCompositionAttribute".as_ptr().cast());
        if proc_ptr.is_null() {
            return;
        }
        let set_wca: SetWindowCompositionAttributeFn = std::mem::transmute(proc_ptr);

        // AABBGGRR: ~62% alpha dark frosted tint so pure white text stands out cleanly without any box/card.
        let mut policy = AccentPolicy {
            accent_state: ACCENT_ENABLE_ACRYLICBLURBEHIND,
            accent_flags: 2,
            gradient_color: 0x9E_14_10_0C,
            animation_id: 0,
        };
        let mut data = WindowCompositionAttribData {
            attrib: WCA_ACCENT_POLICY,
            pv_data: &mut policy as *mut AccentPolicy as *mut c_void,
            cb_data: std::mem::size_of::<AccentPolicy>(),
        };
        let ok = set_wca(hwnd, &mut data);
        if ok == 0 {
            let mut fallback = AccentPolicy {
                accent_state: ACCENT_ENABLE_BLURBEHIND,
                accent_flags: 2,
                gradient_color: 0,
                animation_id: 0,
            };
            let mut fb_data = WindowCompositionAttribData {
                attrib: WCA_ACCENT_POLICY,
                pv_data: &mut fallback as *mut AccentPolicy as *mut c_void,
                cb_data: std::mem::size_of::<AccentPolicy>(),
            };
            let _ = set_wca(hwnd, &mut fb_data);
        }
    }
}

/// Toggles WS_EX_TRANSPARENT without ever corrupting DirectComposition WebView2 with WS_EX_LAYERED!
pub fn set_overlay_clickthrough(overlay_hwnd: isize, clickthrough: bool) {
    unsafe {
        let ex = GetWindowLongPtrW(overlay_hwnd, GWL_EXSTYLE);
        let base = ex | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
        let next = if clickthrough {
            base | WS_EX_TRANSPARENT
        } else {
            base & !WS_EX_TRANSPARENT
        };
        if next != ex {
            SetWindowLongPtrW(overlay_hwnd, GWL_EXSTYLE, next);
            SetWindowPos(
                overlay_hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
            );
        }
    }
}

fn show_overlay_over_inner(overlay_hwnd: isize, target: &TargetWindow, clickthrough: bool) {
    set_overlay_clickthrough(overlay_hwnd, clickthrough);
    unsafe {
        if target.insert_after == HWND_TOP || target.insert_after == overlay_hwnd {
            // Brief TOPMOST -> NOTOPMOST pulse reliably raises above Antigravity without pinning over Alt+Tab windows!
            SetWindowPos(
                overlay_hwnd,
                HWND_TOPMOST,
                target.rect.left,
                target.rect.top,
                target.rect.width(),
                target.rect.height(),
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            SetWindowPos(
                overlay_hwnd,
                HWND_NOTOPMOST,
                target.rect.left,
                target.rect.top,
                target.rect.width(),
                target.rect.height(),
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        } else {
            SetWindowPos(
                overlay_hwnd,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE,
            );
            let ok = SetWindowPos(
                overlay_hwnd,
                target.insert_after,
                target.rect.left,
                target.rect.top,
                target.rect.width(),
                target.rect.height(),
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            if ok == 0 {
                SetWindowPos(
                    overlay_hwnd,
                    HWND_TOPMOST,
                    target.rect.left,
                    target.rect.top,
                    target.rect.width(),
                    target.rect.height(),
                    SWP_NOACTIVATE,
                );
                SetWindowPos(
                    overlay_hwnd,
                    HWND_NOTOPMOST,
                    target.rect.left,
                    target.rect.top,
                    target.rect.width(),
                    target.rect.height(),
                    SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
        }
        ShowWindow(overlay_hwnd, SW_SHOWNA);
        let _ = InvalidateRect(overlay_hwnd, std::ptr::null(), 0);
        let _ = UpdateWindow(overlay_hwnd);
    }
}

pub fn show_overlay_over(overlay_hwnd: isize, target: &TargetWindow) {
    show_overlay_over_inner(overlay_hwnd, target, false);
}

/// Positions the frosted overlay directly over Antigravity in non-blocking click-through mode
/// (used for live diagnostic hints without freezing or interrupting user input).
pub fn show_overlay_over_clickthrough(overlay_hwnd: isize, target: &TargetWindow) {
    show_overlay_over_inner(overlay_hwnd, target, true);
}

pub fn hide_overlay_hwnd(overlay_hwnd: isize) {
    unsafe {
        SetWindowPos(
            overlay_hwnd,
            HWND_NOTOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_HIDEWINDOW,
        );
    }
    set_overlay_clickthrough(overlay_hwnd, false);
}

extern "system" fn ip_interface_changed_cb(
    _caller_context: *const c_void,
    _row: *const c_void,
    _notification_type: u32,
) {
    if let Some(tx) = NET_CHANGE_TX.get() {
        let _ = tx.send(());
    }
}

/// Subscribes to instant Windows IP interface AND IPv4 route change notifications (VPN connect/disconnect < 50ms).
pub fn start_network_interface_watcher(tx: UnboundedSender<()>) {
    if NET_CHANGE_TX.set(tx).is_err() {
        return;
    }
    let mut iface_handle: isize = 0;
    let st1 = unsafe {
        NotifyIpInterfaceChange(
            AF_INET_U16,
            ip_interface_changed_cb,
            std::ptr::null(),
            0,
            &mut iface_handle,
        )
    };
    if st1 == 0 && iface_handle != 0 {
        NET_NOTIFY_HANDLE.store(iface_handle, Ordering::SeqCst);
    }

    let mut route_handle: isize = 0;
    let st2 = unsafe {
        NotifyRouteChange2(
            AF_INET_U16,
            ip_interface_changed_cb,
            std::ptr::null(),
            0,
            &mut route_handle,
        )
    };
    if st2 == 0 && route_handle != 0 {
        ROUTE_NOTIFY_HANDLE.store(route_handle, Ordering::SeqCst);
    }
}

/// Releases OS IP Helper change notifications cleanly on exit.
pub fn stop_network_interface_watcher() {
    let h1 = NET_NOTIFY_HANDLE.swap(0, Ordering::SeqCst);
    if h1 != 0 {
        unsafe {
            let _ = CancelMibChangeNotify2(h1);
        }
    }
    let h2 = ROUTE_NOTIFY_HANDLE.swap(0, Ordering::SeqCst);
    if h2 != 0 {
        unsafe {
            let _ = CancelMibChangeNotify2(h2);
        }
    }
}
