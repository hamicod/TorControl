//! Windows system proxy (WinINET / Internet Settings) management.
//!
//! Windows' built-in proxy configuration (`ProxyEnable` / `ProxyServer`) is an HTTP proxy setting.
//! WinINET's handling of `socks=` proxy entries is inconsistent across applications and WinHTTP
//! does not support SOCKS at all, so this app never advertises Tor's SOCKS port as an HTTP proxy.
//! Instead the system proxy points at the app's own localhost HTTP proxy (see `bridge.rs`), which
//! tunnels every destination through Tor's SOCKS5 port with Tor-side DNS resolution.
//!
//! Before anything is written, the complete previous state of the relevant values is captured as a
//! [`ProxySnapshot`]; turning the proxy off writes that snapshot back and tells WinINET to refresh.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY_CURRENT_USER, HKEY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
};

/// Registry location of the per-user WinINET proxy configuration.
const INTERNET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// Snapshot of the WinINET values this app touches. `None` means the value did not exist.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxySnapshot {
    #[serde(default)]
    pub proxy_enable: Option<u32>,
    #[serde(default)]
    pub proxy_server: Option<String>,
    #[serde(default)]
    pub proxy_override: Option<String>,
    #[serde(default)]
    pub autoconfig_url: Option<String>,
    #[serde(default)]
    pub autodetect: Option<u32>,
}

/// Wrapper that closes a registry key on drop.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn open_settings(access: u32) -> Result<Key, String> {
    let subkey = wide(INTERNET_SETTINGS_KEY);
    let mut hkey: HKEY = ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            access,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "cannot open Internet Settings registry key (error {rc})"
        ));
    }
    Ok(Key(hkey))
}

/// Reads one raw registry value. Returns `Ok(None)` if the value does not exist.
fn query_raw(key: &Key, name: &str) -> Result<Option<(REG_VALUE_TYPE, Vec<u8>)>, String> {
    let wname = wide(name);
    let mut value_type: REG_VALUE_TYPE = 0;
    let mut size: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            wname.as_ptr(),
            ptr::null(),
            &mut value_type,
            ptr::null_mut(),
            &mut size,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("cannot read '{name}' (error {rc})"));
    }

    let mut data = vec![0u8; size.max(1) as usize];
    let mut read_size = data.len() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            wname.as_ptr(),
            ptr::null(),
            &mut value_type,
            data.as_mut_ptr(),
            &mut read_size,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("cannot read '{name}' (error {rc})"));
    }
    data.truncate(read_size as usize);
    Ok(Some((value_type, data)))
}

fn read_dword(key: &Key, name: &str) -> Result<Option<u32>, String> {
    match query_raw(key, name)? {
        Some((REG_DWORD, data)) if data.len() >= 4 => {
            Ok(Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]])))
        }
        _ => Ok(None),
    }
}

fn read_sz(key: &Key, name: &str) -> Result<Option<String>, String> {
    match query_raw(key, name)? {
        Some((REG_SZ, data)) => {
            let units: Vec<u16> = data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            Ok(Some(String::from_utf16_lossy(&units[..end])))
        }
        _ => Ok(None),
    }
}

fn write_dword(key: &Key, name: &str, value: u32) -> Result<(), String> {
    let wname = wide(name);
    let data = value.to_le_bytes();
    let rc = unsafe {
        RegSetValueExW(
            key.0,
            wname.as_ptr(),
            0,
            REG_DWORD,
            data.as_ptr(),
            data.len() as u32,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("cannot write '{name}' (error {rc})"));
    }
    Ok(())
}

fn write_sz(key: &Key, name: &str, value: &str) -> Result<(), String> {
    let wname = wide(name);
    let data: Vec<u16> = OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let bytes = data.len() * std::mem::size_of::<u16>();
    let rc = unsafe {
        RegSetValueExW(
            key.0,
            wname.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr() as *const u8,
            bytes as u32,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("cannot write '{name}' (error {rc})"));
    }
    Ok(())
}

fn delete_value(key: &Key, name: &str) -> Result<(), String> {
    let wname = wide(name);
    let rc = unsafe { RegDeleteValueW(key.0, wname.as_ptr()) };
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("cannot delete '{name}' (error {rc})"))
    }
}

fn apply_field_dword(key: &Key, name: &str, value: Option<u32>) -> Result<(), String> {
    match value {
        Some(v) => write_dword(key, name, v),
        None => delete_value(key, name),
    }
}

fn apply_field_sz(key: &Key, name: &str, value: Option<&str>) -> Result<(), String> {
    match value {
        Some(v) => write_sz(key, name, v),
        None => delete_value(key, name),
    }
}

/// Tells WinINET (and listening applications) that the Internet Settings changed.
pub fn notify_wininet() {
    unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            ptr::null(),
            0,
        );
        InternetSetOptionW(ptr::null(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
    }
}

/// Reads the current WinINET proxy values that this app manages.
pub fn read_current() -> Result<ProxySnapshot, String> {
    let key = open_settings(KEY_QUERY_VALUE)?;
    Ok(ProxySnapshot {
        proxy_enable: read_dword(&key, "ProxyEnable")?,
        proxy_server: read_sz(&key, "ProxyServer")?,
        proxy_override: read_sz(&key, "ProxyOverride")?,
        autoconfig_url: read_sz(&key, "AutoConfigURL")?,
        autodetect: read_dword(&key, "AutoDetect")?,
    })
}

fn apply(snapshot: &ProxySnapshot) -> Result<(), String> {
    let key = open_settings(KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    // Write the destination first, then the bypass/auto flags, and enable the proxy unit last.
    apply_field_sz(&key, "ProxyServer", snapshot.proxy_server.as_deref())?;
    apply_field_sz(&key, "ProxyOverride", snapshot.proxy_override.as_deref())?;
    apply_field_sz(&key, "AutoConfigURL", snapshot.autoconfig_url.as_deref())?;
    apply_field_dword(&key, "AutoDetect", snapshot.autodetect)?;
    apply_field_dword(&key, "ProxyEnable", snapshot.proxy_enable)?;
    Ok(())
}

/// The `ProxyServer` value used while the app's bridge is active.
pub fn bridge_server(port: u16) -> String {
    format!("http=127.0.0.1:{port};https=127.0.0.1:{port}")
}

/// True if the registry still holds the exact proxy enable flag and server string we wrote.
pub fn applied_matches(current: &ProxySnapshot, applied_server: &str) -> bool {
    current.proxy_enable == Some(1) && current.proxy_server.as_deref() == Some(applied_server)
}

/// Points the Windows system proxy at the localhost bridge on `port`.
///
/// `base` is the user's original snapshot; the bypass list is rebuilt from it on every call so
/// that changing the direct-domain list never loses the user's own exceptions. `direct_domains`
/// contains normalized suffixes such as `ir` or `example.com`.
///
/// The caller is responsible for keeping `base` and for restoring it if this function fails.
pub fn enable_bridge(
    port: u16,
    base: &ProxySnapshot,
    direct_domains: &[String],
) -> Result<String, String> {
    let server = bridge_server(port);

    // Keep the user's bypass list, make sure local destinations never enter the tunnel, and
    // bypass every direct-domain suffix (the domain itself and all of its subdomains).
    let mut bypass = base.proxy_override.clone().unwrap_or_default();
    let mut tokens: Vec<String> = vec!["<local>".into(), "localhost".into(), "127.*".into()];
    for suffix in direct_domains {
        if suffix.is_empty() {
            continue;
        }
        tokens.push(format!("*.{suffix}"));
        tokens.push(suffix.clone());
    }
    for token in &tokens {
        let present = bypass
            .split(';')
            .any(|part| part.trim().eq_ignore_ascii_case(token));
        if !present {
            if !bypass.is_empty() && !bypass.ends_with(';') {
                bypass.push(';');
            }
            bypass.push_str(token);
        }
    }

    // A PAC URL or WPAD auto-detection would take precedence over our manual proxy, so they are
    // disabled while the proxy is on and restored from the snapshot when it is turned off.
    let target = ProxySnapshot {
        proxy_enable: Some(1),
        proxy_server: Some(server.clone()),
        proxy_override: Some(bypass),
        autoconfig_url: None,
        autodetect: Some(0),
    };

    apply(&target)?;
    notify_wininet();

    let verify = read_current()?;
    if !equivalent(&target, &verify) {
        return Err(format!(
            "Windows did not keep the proxy values that were written (wrote {}, found {})",
            describe_full(&target),
            describe_full(&verify)
        ));
    }
    Ok(server)
}

/// True when two snapshots describe the same effective proxy configuration.
///
/// Windows removes `AutoDetect` when a manual proxy is switched on via WinINET refresh, so an
/// absent `AutoDetect` and `AutoDetect = 0` both mean "auto-detect disabled" and are treated as
/// equal. All other values must match exactly.
fn equivalent(expected: &ProxySnapshot, actual: &ProxySnapshot) -> bool {
    fn autodetect(value: Option<u32>) -> Option<u32> {
        match value {
            Some(0) | None => None,
            other => other,
        }
    }
    expected.proxy_enable == actual.proxy_enable
        && expected.proxy_server == actual.proxy_server
        && expected.proxy_override == actual.proxy_override
        && expected.autoconfig_url == actual.autoconfig_url
        && autodetect(expected.autodetect) == autodetect(actual.autodetect)
}

fn describe_full(snapshot: &ProxySnapshot) -> String {
    format!(
        "enable={:?} server={:?} override={:?} autoconfig={:?} autodetect={:?}",
        snapshot.proxy_enable,
        snapshot.proxy_server,
        snapshot.proxy_override,
        snapshot.autoconfig_url,
        snapshot.autodetect
    )
}

/// Restores the exact WinINET values captured in `snapshot` and notifies Windows.
pub fn restore(snapshot: &ProxySnapshot) -> Result<(), String> {
    apply(snapshot)?;
    notify_wininet();

    let verify = read_current()?;
    if !equivalent(snapshot, &verify) {
        return Err(format!(
            "proxy settings did not verify after restore (expected {}, found {})",
            describe_full(snapshot),
            describe_full(&verify)
        ));
    }
    Ok(())
}

/// Human-readable summary of a snapshot, used in status messages.
pub fn describe(snapshot: &ProxySnapshot) -> String {
    match (snapshot.proxy_enable, snapshot.proxy_server.as_deref()) {
        (Some(1), Some(server)) if !server.is_empty() => {
            format!("earlier proxy server {server}")
        }
        _ => "proxy off, as before".to_string(),
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;

    #[test]
    #[ignore]
    fn live_enable_and_restore() {
        let snap = read_current().unwrap();
        let server = enable_bridge(19051, &snap, &["ir".into(), "example.com".into()])
            .expect("enable_bridge should verify");
        assert_eq!(server, bridge_server(19051));
        let after = read_current().unwrap();
        assert_eq!(after.proxy_enable, Some(1));
        assert_eq!(after.proxy_server.as_deref(), Some(server.as_str()));
        let bypass = after.proxy_override.unwrap_or_default();
        assert!(bypass.contains("*.ir"));
        assert!(bypass.contains("*.example.com"));
        restore(&snap).expect("restore should verify");
        let final_state = read_current().unwrap();
        assert!(equivalent(&snap, &final_state));
    }

    #[test]
    fn autodetect_none_and_zero_are_equivalent() {
        let a = ProxySnapshot {
            proxy_enable: Some(0),
            autodetect: None,
            ..Default::default()
        };
        let b = ProxySnapshot {
            proxy_enable: Some(0),
            autodetect: Some(0),
            ..Default::default()
        };
        let c = ProxySnapshot {
            proxy_enable: Some(0),
            autodetect: Some(1),
            ..Default::default()
        };
        assert!(equivalent(&a, &b));
        assert!(!equivalent(&a, &c));
    }
}
