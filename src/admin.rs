//! Elevation helpers (the Mihomo TUN engine, the WFP kill switch and firewall rules need
//! administrator rights).

use std::env;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// True when the current process token is elevated (administrator).
///
/// Opening the service manager with `SC_MANAGER_CONNECT` is NOT a valid check: that access
/// right is granted to standard users as well, so it made the app believe it was elevated and
/// skip the UAC relaunch. The token's `TokenElevation` flag is the authoritative answer.
pub fn is_admin() -> bool {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Test-only overrides that must survive the elevated relaunch. The UAC broker builds the
/// elevated process from the user's profile environment, so custom variables are not reliably
/// inherited; they are forwarded as `--tc-env=NAME=VALUE` arguments instead.
const RELAUNCH_ENV_VARS: &[&str] = &[
    "TOR_CONTROL_STATE_DIR",
    "TOR_CONTROL_INSTANCE_LOCK_PORT",
    "TOR_CONTROL_SOCKS_PORT",
    "TOR_CONTROL_TOR_EXE",
    "TOR_CONTROL_TORRC",
    "TOR_CONTROL_PSIPHON_EXE",
    "TOR_CONTROL_MIHOMO_EXE",
];

/// Applies the `--tc-env=NAME=VALUE` arguments forwarded by the unelevated parent before it
/// relaunched. Only the known test overrides are accepted. Must run before `AppConfig::load`.
pub fn absorb_relaunch_env() {
    for arg in env::args().skip(1) {
        let Some(pair) = arg.strip_prefix("--tc-env=") else {
            continue;
        };
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if RELAUNCH_ENV_VARS.contains(&name) {
            env::set_var(name, value);
        }
    }
}

/// Quotes one argument using the Windows command-line rules (CommandLineToArgvW compatible).
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            other => {
                out.extend(std::iter::repeat('\\').take(backslashes));
                out.push(other);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat('\\').take(backslashes * 2));
    out.push('"');
    out
}

/// Relaunches the current executable elevated (UAC `runas`). Returns true if the elevated
/// process was started. Test-only overrides are forwarded through `--tc-env=` so an elevated
/// test instance keeps using its isolated state directory instead of `%APPDATA%\TorControl`.
pub fn relaunch_elevated() -> bool {
    let Ok(exe) = env::current_exe() else {
        return false;
    };
    let mut params: Vec<String> = Vec::new();
    for name in RELAUNCH_ENV_VARS {
        if let Some(value) = env::var_os(name) {
            let value = value.to_string_lossy();
            params.push(quote_arg(&format!("--tc-env={name}={value}")));
        }
    }
    let params = params.join(" ");
    let params_w = if params.is_empty() {
        None
    } else {
        Some(wide(&params))
    };
    let verb = wide("runas");
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params_w.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    (r as isize) > 32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_arguments() {
        assert_eq!(quote_arg("--tc-env=A=B"), "--tc-env=A=B");
        assert_eq!(
            quote_arg("--tc-env=TOR_CONTROL_STATE_DIR=C:\\A B\\state"),
            "\"--tc-env=TOR_CONTROL_STATE_DIR=C:\\A B\\state\""
        );
        // Trailing backslashes must be doubled before the closing quote.
        assert_eq!(quote_arg("a b\\"), "\"a b\\\\\"");
        // Embedded quotes are escaped.
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
    }
}
