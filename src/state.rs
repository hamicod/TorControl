//! Persistence for ownership, proxy snapshots and crash recovery.
//!
//! The state file is stored at `%APPDATA%\TorControl\state.json`. It records:
//! - which Tor process this app started (so an owned Tor can be adopted or shut down cleanly),
//! - the user's WinINET proxy settings captured *before* the app changed them, and
//! - the proxy server string the app wrote, so a restart can tell whether the setting is still ours.
//!
//! If the app exits abnormally while the proxy is ON, this file lets the next launch restore the
//! previous settings instead of leaving the user's system pointed at a dead localhost bridge.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::winproxy::ProxySnapshot;

/// A Tor process launched by this application.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OwnedTor {
    pub pid: u32,
    pub control_port: u16,
    pub cookie_path: PathBuf,
    pub socks_port: u16,
    #[serde(default)]
    pub started_at: u64,
}

/// The Psiphon console client launched on top of Tor while the Windows proxy is on.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OwnedPsiphon {
    pub pid: u32,
    /// Localhost SOCKS5 port that the Psiphon client exposes to the proxy bridge.
    pub socks_port: u16,
    pub config_path: PathBuf,
    pub log_path: PathBuf,
}

/// The Mihomo engine launched by this app while the tunnel is enabled.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OwnedEngine {
    pub pid: u32,
    pub api_port: u16,
    #[serde(default)]
    pub dns_port: u16,
    /// Per-launch random secret used to prove ownership of the REST API.
    pub secret: String,
    pub home_dir: PathBuf,
    pub config_path: PathBuf,
    pub log_path: PathBuf,
    pub tun_name: String,
    /// Whether the sing-tun firewall rule already existed before this session started TUN.
    #[serde(default)]
    pub auto_rule_preexisting: bool,
    #[serde(default)]
    pub started_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistedState {
    /// Present while the Tor process started by this app is expected to be running.
    #[serde(default)]
    pub owned_tor: Option<OwnedTor>,
    /// Legacy: WinINET proxy snapshot left by older TorControl versions (restored once on start).
    #[serde(default)]
    pub proxy_snapshot: Option<ProxySnapshot>,
    /// Legacy: exact `ProxyServer` value written by older versions.
    #[serde(default)]
    pub applied_proxy_server: Option<String>,
    /// Present while the Psiphon client started by this app is expected to be running.
    #[serde(default)]
    pub owned_psiphon: Option<OwnedPsiphon>,
    /// Present while the Mihomo engine started by this app is expected to be running.
    #[serde(default)]
    pub owned_engine: Option<OwnedEngine>,
}

impl PersistedState {
    /// Loads state from disk. A missing file is a clean start; a corrupt file is moved aside.
    pub fn load(path: &Path) -> (Self, Option<String>) {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(_) => return (Self::default(), None),
        };
        match serde_json::from_slice::<PersistedState>(&bytes) {
            Ok(state) => (state, None),
            Err(err) => {
                let backup = path.with_extension("json.corrupt");
                let _ = fs::remove_file(&backup);
                let _ = fs::rename(path, &backup);
                (
                    Self::default(),
                    Some(format!(
                        "State file was unreadable ({err}); it was moved to {}.",
                        backup.display()
                    )),
                )
            }
        }
    }

    /// Saves atomically (write to a temporary file, then replace).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let parent = path
            .parent()
            .ok_or_else(|| "state path has no parent directory".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("cannot serialize state: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &json).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
        Ok(())
    }
}

/// Seconds since the Unix epoch, used only for diagnostics in the state file.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
