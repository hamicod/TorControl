//! Elevation helpers (the Mihomo TUN engine and the WFP kill switch need administrator rights).

use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::System::Services::{CloseServiceHandle, OpenSCManagerW, SC_MANAGER_CONNECT};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// True when the current process can open the service manager (i.e. runs elevated).
pub fn is_admin() -> bool {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            false
        } else {
            CloseServiceHandle(scm);
            true
        }
    }
}

/// Relaunches the current executable elevated. Returns true if the elevated process was started.
pub fn relaunch_elevated() -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb = wide("runas");
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    (r as isize) > 32
}
