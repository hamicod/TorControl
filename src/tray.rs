//! System tray icon (green while the tunnel is on, red while off), minimize-to-tray helpers and
//! the right-click context menu (Tunnel/Proxy, Psiphon, Tor start/stop, full exit).

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DispatchMessageW, FindWindowExW, FindWindowW, GetCursorPos,
    GetWindowThreadProcessId, IsIconic, IsWindowVisible, PeekMessageW, PostMessageW, RegisterClassW,
    SetForegroundWindow, ShowWindow, TrackPopupMenu, TranslateMessage, MF_CHECKED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MSG, PM_REMOVE, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_NONOTIFY,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CONTEXTMENU, WM_LBUTTONDBLCLK, WM_NULL,
    WM_RBUTTONUP, WNDCLASSW,
};

use crate::controller::Command;

const WM_TRAY: u32 = WM_APP + 1;
const TRAY_CLASS: &str = "TorControlTrayWnd";
const MAIN_TITLE: &str = "Tor Control";

const MENU_TUNNEL: u32 = 101;
const MENU_PSIPHON: u32 = 102;
const MENU_TOR: u32 = 103;
const MENU_EXIT: u32 = 104;

const TRAY_GREEN: &[u8] = include_bytes!("../assets/tray_green.ico");
const TRAY_RED: &[u8] = include_bytes!("../assets/tray_red.ico");

static REPAINT_CTX: OnceLock<eframe::egui::Context> = OnceLock::new();
static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
static SHOW_MENU: AtomicBool = AtomicBool::new(false);

/// Shared live state used by the tray thread for icon colour, tooltip and menu check marks.
#[derive(Default)]
pub struct TrayState {
    pub tunnel_on: AtomicBool,
    pub psiphon_enabled: AtomicBool,
    pub tor_phase: AtomicU8, // 0 stopped, 1 connecting, 2 connected, 3 stopping, 4 error, 5 reconnecting
    pub tor_owned: AtomicBool,
    pub tor_external: AtomicBool,
    pub busy: AtomicBool,
    pub language_fa: AtomicBool,
}

impl TrayState {
    pub fn set_tunnel(&self, on: bool) {
        self.tunnel_on.store(on, Ordering::Relaxed);
    }
    pub fn set_psiphon(&self, on: bool) {
        self.psiphon_enabled.store(on, Ordering::Relaxed);
    }
    pub fn set_tor(&self, phase: u8, owned: bool, external: bool) {
        self.tor_phase.store(phase, Ordering::Relaxed);
        self.tor_owned.store(owned, Ordering::Relaxed);
        self.tor_external.store(external, Ordering::Relaxed);
    }
    pub fn set_busy(&self, busy: bool) {
        self.busy.store(busy, Ordering::Relaxed);
    }
    pub fn set_language(&self, persian: bool) {
        self.language_fa.store(persian, Ordering::Relaxed);
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Loads a 32x32 icon from the bytes of an .ico file.
fn icon_from_ico(bytes: &[u8]) -> isize {
    if bytes.len() < 22 {
        return 0;
    }
    let off = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]) as usize;
    if off >= bytes.len() {
        return 0;
    }
    let img = &bytes[off..];
    let hicon = unsafe {
        CreateIconFromResourceEx(img.as_ptr(), img.len() as u32, 1, 0x0003_0000, 32, 32, 0)
    };
    hicon as isize
}

/// Removes the tray icon (called when the app is exiting so no ghost icon is left behind).
pub fn remove() {
    let raw = TRAY_HWND.swap(0, Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let hwnd = raw as HWND;
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

/// Finds the main egui window belonging to this process.
pub fn main_window() -> HWND {
    unsafe {
        let title = wide(MAIN_TITLE);
        let mut hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        while !hwnd.is_null() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == std::process::id() {
                return hwnd;
            }
            hwnd = FindWindowExW(
                std::ptr::null_mut(),
                hwnd,
                std::ptr::null(),
                title.as_ptr(),
            );
        }
        std::ptr::null_mut()
    }
}

/// Hides the main window (used when it is minimized).
pub fn hide_main_window() {
    let hwnd = main_window();
    if !hwnd.is_null() {
        unsafe {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
}

/// Restores and focuses the main window (called from the tray double-click).
pub fn restore_main_window() {
    let hwnd = main_window();
    if !hwnd.is_null() {
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
        if let Some(ctx) = REPAINT_CTX.get() {
            ctx.request_repaint();
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_TRAY {
        let event = (lparam & 0xFFFF) as u32;
        if event == WM_LBUTTONDBLCLK {
            restore_main_window();
        } else if event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
            SHOW_MENU.store(true, Ordering::SeqCst);
        }
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn make_nid(hwnd: HWND, icon: isize, tip: &str) -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = icon as _;
    let tip_w: Vec<u16> = tip.encode_utf16().take(127).collect();
    nid.szTip[..tip_w.len()].copy_from_slice(&tip_w);
    nid
}

/// Spawns the tray thread. `state` is polled for icon/tooltip/menu state; menu clicks are sent as
/// controller commands through `cmd_tx`.
pub fn spawn(
    ctx: eframe::egui::Context,
    state: Arc<TrayState>,
    cmd_tx: Sender<Command>,
) {
    let _ = REPAINT_CTX.set(ctx);
    let _ = thread::Builder::new()
        .name("tor-tray".to_string())
        .spawn(move || tray_thread(state, cmd_tx));
}

fn show_context_menu(hwnd: HWND, state: &TrayState, cmd_tx: &Sender<Command>) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let tunnel_on = state.tunnel_on.load(Ordering::Relaxed);
        let psiphon_on = state.psiphon_enabled.load(Ordering::Relaxed);
        let phase = state.tor_phase.load(Ordering::Relaxed);
        let owned = state.tor_owned.load(Ordering::Relaxed);
        let external = state.tor_external.load(Ordering::Relaxed);
        let busy = state.busy.load(Ordering::Relaxed);
        let fa = state.language_fa.load(Ordering::Relaxed);

        let check = |on: bool| if on { MF_CHECKED } else { 0 };
        let on_off = |on: bool| match (fa, on) {
            (true, true) => "روشن",
            (true, false) => "خاموش",
            (false, true) => "ON",
            (false, false) => "OFF",
        };
        let tunnel_label = if fa {
            wide(&format!(
                "تونل / پروکسی (TUN میهومو): {}",
                on_off(tunnel_on)
            ))
        } else {
            wide(&format!(
                "Tunnel / Proxy (Mihomo TUN): {}",
                on_off(tunnel_on)
            ))
        };
        AppendMenuW(
            menu,
            MF_STRING | check(tunnel_on),
            MENU_TUNNEL as usize,
            tunnel_label.as_ptr(),
        );
        let psiphon_label = if fa {
            wide(&format!("سایفون روی تور: {}", on_off(psiphon_on)))
        } else {
            wide(&format!("Psiphon over Tor: {}", on_off(psiphon_on)))
        };
        AppendMenuW(
            menu,
            MF_STRING | check(psiphon_on),
            MENU_PSIPHON as usize,
            psiphon_label.as_ptr(),
        );
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());

        let stops_tor = if phase == 3 {
            true
        } else if phase == 0 || phase == 4 {
            owned || (external && phase != 0)
        } else {
            owned || external
        };
        let tor_label = if fa {
            if phase == 3 {
                wide("در حال توقف تور...")
            } else if stops_tor {
                wide("توقف تور")
            } else {
                wide("روشن‌کردن تور")
            }
        } else if phase == 3 {
            wide("Stopping Tor...")
        } else if stops_tor {
            wide("Stop Tor")
        } else {
            wide("Start Tor")
        };
        let tor_flags = MF_STRING | if busy || phase == 3 { MF_GRAYED } else { 0 };
        AppendMenuW(menu, tor_flags, MENU_TOR as usize, tor_label.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        let exit_label = if fa {
            wide("خروج از TorControl (پاک‌سازی کامل و بازگردانی)")
        } else {
            wide("Exit TorControl (full cleanup & restore)")
        };
        AppendMenuW(menu, MF_STRING, MENU_EXIT as usize, exit_label.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            (TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY) as u32,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);

        match cmd as u32 {
            MENU_TUNNEL => {
                let _ = cmd_tx.send(Command::SetTunnel(!tunnel_on));
            }
            MENU_PSIPHON => {
                let _ = cmd_tx.send(Command::SetPsiphon(!psiphon_on));
            }
            MENU_TOR => {
                if !busy && phase != 3 {
                    if stops_tor {
                        let _ = cmd_tx.send(Command::StopTor);
                    } else {
                        let _ = cmd_tx.send(Command::StartTor);
                    }
                }
            }
            MENU_EXIT => exit_completely(cmd_tx),
            _ => {}
        }
    }
}

/// Full cleanup: the controller restores/stops everything (tunnel engine, kill switch, Psiphon,
/// legacy system proxy if any, owned Tor, state/traffic files), then the main window is closed so
/// the process exits and the tray icon is removed.
fn exit_completely(cmd_tx: &Sender<Command>) {
    let (ack_tx, ack_rx) = mpsc::channel::<()>();
    if cmd_tx.send(Command::Shutdown(ack_tx)).is_ok() {
        let _ = ack_rx.recv_timeout(Duration::from_secs(40));
    }
    let hwnd = main_window();
    if !hwnd.is_null() {
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            let _ = PostMessageW(hwnd, 0x0010 /* WM_CLOSE */, 0, 0);
        }
    }
}

fn tray_thread(state: Arc<TrayState>, cmd_tx: Sender<Command>) {
    let icon_green = icon_from_ico(TRAY_GREEN);
    let icon_red = icon_from_ico(TRAY_RED);
    if icon_green == 0 || icon_red == 0 {
        return;
    }
    let class_w = wide(TRAY_CLASS);
    let title_w = wide("Tor Control Tray");
    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(tray_wnd_proc);
        wc.hInstance = hinstance;
        wc.lpszClassName = class_w.as_ptr();
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }
        TRAY_HWND.store(hwnd as isize, Ordering::SeqCst);

        let mut is_on: Option<bool> = None;
        let mut is_fa: Option<bool> = None;
        let mut added = false;
        let mut msg: MSG = std::mem::zeroed();
        loop {
            while PeekMessageW(&mut msg, hwnd, 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            // Minimize to tray: as soon as the main window becomes minimized, hide it from the
            // taskbar. It stays reachable through the tray icon; a double-click restores it.
            let main = main_window();
            if !main.is_null() && IsWindowVisible(main) != 0 && IsIconic(main) != 0 {
                ShowWindow(main, SW_HIDE);
            }
            if SHOW_MENU.swap(false, Ordering::SeqCst) {
                show_context_menu(hwnd, &state, &cmd_tx);
            }
            let on = state.tunnel_on.load(Ordering::Relaxed);
            let fa = state.language_fa.load(Ordering::Relaxed);
            if is_on != Some(on) || is_fa != Some(fa) {
                let icon = if on { icon_green } else { icon_red };
                let tip = match (fa, on) {
                    (true, true) => "Tor Control - تونل روشن (TUN میهومو، بسته)",
                    (true, false) => "Tor Control - تونل خاموش",
                    (false, true) => "Tor Control - tunnel ON (Mihomo TUN, fail-closed)",
                    (false, false) => "Tor Control - tunnel OFF",
                };
                let nid = make_nid(hwnd, icon, tip);
                if !added {
                    added = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
                } else {
                    Shell_NotifyIconW(NIM_MODIFY, &nid);
                }
                is_on = Some(on);
                is_fa = Some(fa);
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

#[allow(dead_code)]
fn _keep_c_void(_: *mut c_void) {}
