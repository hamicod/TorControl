//! Psiphon-over-Tor tunnel management.
//!
//! Psiphon's console client (`psiphon-tunnel-core`) supports an upstream proxy for all of its
//! outbound connections (`UpstreamProxyURL`). When the Windows proxy is switched on, this app runs
//! the existing Psiphon client with `socks5://127.0.0.1:<tor socks port>` as that upstream, so
//! every Psiphon connection travels through Tor first and exits through a Psiphon egress server:
//!
//! ```text
//! apps -> WinINET -> localhost bridge -> Psiphon local SOCKS -> (Psiphon tunnel over Tor) -> Psiphon egress -> site
//! ```
//!
//! The destination therefore sees the Psiphon egress IP instead of a Tor exit node, while the
//! Psiphon client still only reaches its servers through Tor.
//!
//! This module only knows how to generate the client config, launch the client and probe its
//! local SOCKS proxy. Ownership, readiness waiting, supervision and cleanup live in `controller`.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::Value;

use crate::config::{AppConfig, PSIPHON_PORT_ATTEMPTS, PSIPHON_PREFERRED_PORT};

/// Prevents a console window from flashing when the Psiphon client is launched.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Bundled copy of the Psiphon console client configuration template.
const TEMPLATE_JSON: &str = include_str!("psiphon-template.json");

/// Finds a free localhost port for the Psiphon client's local SOCKS proxy.
pub fn find_free_port() -> Result<u16, String> {
    let mut last_error = None;
    for offset in 0..PSIPHON_PORT_ATTEMPTS {
        let port = PSIPHON_PREFERRED_PORT.saturating_add(offset);
        match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(listener) => {
                drop(listener);
                return Ok(port);
            }
            Err(e) => last_error = Some(e),
        }
    }
    Err(format!(
        "no free localhost port for Psiphon in {PSIPHON_PREFERRED_PORT}..{}: {}",
        PSIPHON_PREFERRED_PORT.saturating_add(PSIPHON_PORT_ATTEMPTS),
        last_error.map(|e| e.to_string()).unwrap_or_default()
    ))
}

/// Writes the Psiphon client config for `socks_port` with Tor's SOCKS port as upstream proxy.
///
/// Returns the path of the generated config file.
pub fn write_config(cfg: &AppConfig, socks_port: u16, egress_region: &str) -> Result<PathBuf, String> {
    let data_dir = cfg.psiphon_data_dir();
    fs::create_dir_all(&data_dir)
        .map_err(|e| format!("cannot create Psiphon data directory {}: {e}", data_dir.display()))?;
    // The Psiphon client expects forward slashes in Go-style paths; it also requires the
    // configured data root directory to exist beforehand.
    let data_root = data_dir.to_string_lossy().replace('\\', "/");

    let mut config: Value = serde_json::from_str(TEMPLATE_JSON)
        .map_err(|e| format!("bundled Psiphon config template is invalid: {e}"))?;
    let object = config
        .as_object_mut()
        .ok_or_else(|| "bundled Psiphon config template is not a JSON object".to_string())?;
    object.insert("DataRootDirectory".into(), Value::String(data_root));
    object.insert("LocalSocksProxyPort".into(), Value::from(socks_port));
    // 0 lets Psiphon pick a free port for its local HTTP proxy; only the SOCKS proxy is used.
    object.insert("LocalHttpProxyPort".into(), Value::from(0));
    // An empty region lets Psiphon pick the best reachable server anywhere (Auto).
    object.insert(
        "EgressRegion".into(),
        Value::String(egress_region.to_string()),
    );
    object.insert(
        "UpstreamProxyURL".into(),
        Value::String(format!("socks5://127.0.0.1:{}", cfg.socks_port)),
    );

    let path = cfg.psiphon_config_file();
    let json = serde_json::to_vec_pretty(&config)
        .map_err(|e| format!("cannot serialize Psiphon config: {e}"))?;
    fs::write(&path, json)
        .map_err(|e| format!("cannot write Psiphon config {}: {e}", path.display()))?;
    Ok(path)
}

/// Launches the Psiphon console client with the generated config.
///
/// The previous notice log is removed first so that it always describes the current attempt.
pub fn spawn(cfg: &AppConfig, config_path: &Path, log_path: &Path) -> Result<Child, String> {
    if !cfg.psiphon_exe.is_file() {
        return Err(format!(
            "Psiphon client not found: {}",
            cfg.psiphon_exe.display()
        ));
    }
    let _ = fs::remove_file(log_path);
    Command::new(&cfg.psiphon_exe)
        .arg("-config")
        .arg(config_path)
        .arg("-notices")
        .arg(log_path)
        .current_dir(&cfg.state_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("failed to launch Psiphon: {e}"))
}

/// Checks whether the Psiphon local SOCKS proxy can actually reach a destination, which is only
/// possible once the Psiphon tunnel (itself running over Tor) is established.
///
/// Only the SOCKS5 handshake and CONNECT are performed; no payload is sent.
pub fn tunnel_ready(socks_port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    match crate::tor::socks_connect(addr, "www.cloudflare.com", 443, timeout) {
        Ok(stream) => {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            true
        }
        Err(_) => false,
    }
}

/// Terminates a Psiphon process that was adopted from a previous session (no `Child` handle).
///
/// Psiphon has no graceful control channel we could use, so helper processes are terminated
/// directly. This is never used for Tor.
pub fn terminate_pid(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let ok = TerminateProcess(handle, 1) != 0;
        CloseHandle(handle);
        ok
    }
}

/// Reads the Psiphon notice log and returns the sorted, unique egress regions ("region":"XX")
/// that Psiphon actually tried or used. This is how the available countries are discovered.
pub fn scan_regions(log_path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(log_path) else {
        return Vec::new();
    };
    let mut set = std::collections::BTreeSet::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(pos) = rest.find("\"region\":\"") {
            rest = &rest[pos + 10..];
            if rest.len() >= 2 {
                let code = &rest[..2];
                if code.chars().all(|c| c.is_ascii_uppercase()) {
                    set.insert(code.to_string());
                }
            }
        }
    }
    set.into_iter().collect()
}