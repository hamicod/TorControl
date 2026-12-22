//! Paths, ports and test-only overrides for Tor Control.
//!
//! The portable build ships its runtime dependencies next to the executable:
//! `mihomo.exe`, `tor\tor.exe` (+ `geoip`/`geoip6`) and
//! `psiphon\psiphon-windows-amd64.exe`. The app resolves those bundled copies first and falls back
//! to the legacy machine-wide installations only when the bundled copy is missing or an explicit
//! test override is set.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::tor;

/// Legacy machine-wide Tor installation (fallback when the portable copy is not next to the exe).
pub const DEFAULT_TOR_EXE: &str =
    r"C:\NetworkAudit\Personal-Network-Infrastructure\tools\tor\expert-16.0.4\tor\tor.exe";

/// Legacy machine-wide Tor configuration (fallback when no portable torrc can be generated).
pub const DEFAULT_TORRC: &str =
    r"C:\NetworkAudit\Personal-Network-Infrastructure\configs\tor\torrc-active.conf";

/// Default SOCKS5 port used by the bundled Tor. Kept separate from the legacy external Tor
/// configuration (19050) so the two can run side by side without the app adopting the other
/// instance as its own.
pub const DEFAULT_SOCKS_PORT: u16 = 19060;

/// Localhost port held for the lifetime of the process to prevent two app instances.
pub const INSTANCE_LOCK_PORT: u16 = 19071;

/// Instance lock port, with a test-only environment override so an experimental build can run
/// next to the current release during isolated testing.
pub fn instance_lock_port() -> u16 {
    env::var("TOR_CONTROL_INSTANCE_LOCK_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(INSTANCE_LOCK_PORT)
}

/// Preferred localhost port for the Psiphon client's local SOCKS proxy.
pub const PSIPHON_PREFERRED_PORT: u16 = 19080;

/// How many consecutive ports starting at `PSIPHON_PREFERRED_PORT` may be tried.
pub const PSIPHON_PORT_ATTEMPTS: u16 = 20;

/// Runtime directory name under `%APPDATA%`.
const STATE_DIR_NAME: &str = "TorControl";

/// Generated portable Tor configuration (inside the per-user state directory).
const PORTABLE_TORRC_FILE: &str = "torrc-portable.conf";

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub tor_exe: PathBuf,
    pub torrc: PathBuf,
    pub socks_port: u16,
    pub state_dir: PathBuf,
    /// Psiphon console client that is run on top of Tor while the tunnel is on.
    pub psiphon_exe: PathBuf,
    /// Mihomo engine executable (bundled next to the app, or a test override).
    pub mihomo_exe: PathBuf,
}

impl AppConfig {
    /// Loads the default configuration. Environment variables are read only as test overrides
    /// (`TOR_CONTROL_TOR_EXE`, `TOR_CONTROL_TORRC`, `TOR_CONTROL_STATE_DIR`,
    /// `TOR_CONTROL_PSIPHON_EXE`, `TOR_CONTROL_MIHOMO_EXE`, `TOR_CONTROL_SOCKS_PORT`).
    pub fn load() -> Self {
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let state_dir = env_path("TOR_CONTROL_STATE_DIR").unwrap_or_else(default_state_dir);
        let portable_socks = env_socks_port();

        let legacy_tor_exe = PathBuf::from(DEFAULT_TOR_EXE);
        let legacy_torrc = PathBuf::from(DEFAULT_TORRC);
        let bundled_tor_exe = exe_dir.as_ref().map(|d| d.join("tor").join("tor.exe"));
        let bundled_tor_available = bundled_tor_exe.as_ref().map_or(false, |p| p.is_file());

        let tor_exe = env_path("TOR_CONTROL_TOR_EXE")
            .or_else(|| bundled_tor_exe.filter(|p| p.is_file()))
            .unwrap_or(legacy_tor_exe);

        // Environment override wins (used by tests and by callers with a custom torrc). Otherwise
        // prefer the portable setup whenever the bundled Tor is present or no legacy torrc exists:
        // the app generates a torrc whose DataDirectory, log and GeoIP files all live inside the
        // per-user state directory / the bundled runtime, so no machine-wide paths are required.
        let torrc_override = env_path("TOR_CONTROL_TORRC");
        let use_portable = torrc_override.is_none()
            && (bundled_tor_available || !legacy_torrc.is_file());
        let torrc = match torrc_override {
            Some(path) => path,
            None if use_portable => {
                let tor_dir = tor_exe
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| state_dir.join("tor"));
                let path = state_dir.join(PORTABLE_TORRC_FILE);
                let extra = tor_dir.join("torrc-extra.conf");
                if write_portable_torrc(&path, &state_dir, &tor_dir, portable_socks, &extra).is_err()
                    && legacy_torrc.is_file()
                {
                    legacy_torrc
                } else {
                    path
                }
            }
            None => legacy_torrc,
        };
        let socks_port = tor::parse_socks_port(&torrc)
            .or(Some(portable_socks))
            .unwrap_or(DEFAULT_SOCKS_PORT);

        let psiphon_exe = env_path("TOR_CONTROL_PSIPHON_EXE")
            .unwrap_or_else(|| default_psiphon_exe(exe_dir.as_deref()));
        let mihomo_exe = env_path("TOR_CONTROL_MIHOMO_EXE")
            .unwrap_or_else(|| default_mihomo_exe(exe_dir.as_deref()));

        Self {
            tor_exe,
            torrc,
            socks_port,
            state_dir,
            psiphon_exe,
            mihomo_exe,
        }
    }

    pub fn state_file(&self) -> PathBuf {
        self.state_dir.join("state.json")
    }

    /// Persisted user settings (Psiphon preference and routing rules).
    pub fn settings_file(&self) -> PathBuf {
        self.state_dir.join("settings.json")
    }

    /// Persisted traffic totals (survive restarts; cleared only by the reset button).
    pub fn traffic_file(&self) -> PathBuf {
        self.state_dir.join("traffic.json")
    }

    /// Private directory for the bundled Mihomo engine (config, cache, logs).
    pub fn engine_dir(&self) -> PathBuf {
        self.state_dir.join("mihomo")
    }

    pub fn engine_home_dir(&self) -> PathBuf {
        self.engine_dir().join("home")
    }

    /// Engine config file. It lives inside the `-d` home directory so Mihomo's REST API accepts
    /// it for `PUT /configs` reloads (paths outside the home directory are rejected as unsafe).
    pub fn engine_config_file(&self) -> PathBuf {
        self.engine_home_dir().join("config.yaml")
    }

    pub fn engine_log_file(&self) -> PathBuf {
        self.engine_dir().join("mihomo.log")
    }

    pub fn cookie_file(&self) -> PathBuf {
        self.state_dir.join("control_auth_cookie")
    }

    /// Generated Psiphon config used for the Psiphon-over-Tor tunnel.
    pub fn psiphon_config_file(&self) -> PathBuf {
        self.state_dir.join("psiphon-run.json")
    }

    /// Notice log written by the Psiphon console client.
    pub fn psiphon_log_file(&self) -> PathBuf {
        self.state_dir.join("psiphon.log")
    }

    /// Persistent Psiphon data directory (server list etc.).
    pub fn psiphon_data_dir(&self) -> PathBuf {
        self.state_dir.join("psiphon-data")
    }

    /// Tor notice log inside the per-user state directory.
    pub fn tor_log_file(&self) -> PathBuf {
        self.state_dir.join("tor").join("tor.log")
    }

    /// Application event log (startup, commands, phases, notices) shown in the Logs tab.
    pub fn app_log_file(&self) -> PathBuf {
        self.state_dir.join("app.log")
    }

    /// Cumulative per-process traffic usage shown in the Usage tab.
    pub fn usage_file(&self) -> PathBuf {
        self.state_dir.join("usage.json")
    }
}

/// Writes the managed portable torrc used with the bundled Tor. All writable paths (DataDirectory,
/// log, control cookie) stay inside `state_dir`; GeoIP files come from the bundled `tor` directory
/// when present. An optional `torrc-extra.conf` next to `tor.exe` is appended so users can add
/// Bridge/ClientTransportPlugin lines without editing app-managed files.
fn write_portable_torrc(
    path: &Path,
    state_dir: &Path,
    tor_dir: &Path,
    socks_port: u16,
    extra: &Path,
) -> Result<(), String> {
    let tor_state = state_dir.join("tor");
    fs::create_dir_all(&tor_state).map_err(|e| format!("cannot create {}: {e}", tor_state.display()))?;
    let data_dir = tor_state.join("data");

    let mut text = String::new();
    text.push_str("# Generated by TorControl for the bundled Tor runtime. Do not edit this file:\n");
    text.push_str("# it is rewritten on every launch. Extra options (for example Bridge lines) can be\n");
    text.push_str("# placed in torrc-extra.conf next to tor.exe; that file is appended below.\n");
    // Tor's `Log` directive does not accept quoted file paths, so the notice log is passed as a
    // --Log command-line argument by the launcher instead (command-line arguments handle spaces).
    text.push_str(&format!("DataDirectory {}\n", torrc_quote(&data_dir)));
    let geoip = tor_dir.join("geoip");
    if geoip.is_file() {
        text.push_str(&format!("GeoIPFile {}\n", torrc_quote(&geoip)));
    }
    let geoip6 = tor_dir.join("geoip6");
    if geoip6.is_file() {
        text.push_str(&format!("GeoIPv6File {}\n", torrc_quote(&geoip6)));
    }
    text.push_str(&format!("SocksPort 127.0.0.1:{socks_port}\n"));
    text.push_str("ClientUseIPv4 1\n");
    text.push_str("ClientUseIPv6 0\n");
    text.push_str("AvoidDiskWrites 0\n");
    text.push_str("ConfluxEnabled 0\n");
    if extra.is_file() {
        if let Ok(extra_text) = fs::read_to_string(extra) {
            text.push_str("\n# --- torrc-extra.conf ---\n");
            text.push_str(&extra_text);
            if !extra_text.ends_with('\n') {
                text.push('\n');
            }
        }
    }

    if fs::read_to_string(path).ok().as_deref() == Some(text.as_str()) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("conf.tmp");
    fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    Ok(())
}

/// Quotes a Windows path for torrc using forward slashes, which Tor accepts on Windows and which
/// avoids backslash-escape ambiguity inside quoted configuration values.
fn torrc_quote(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    format!("\"{}\"", normalized.replace('"', "\\\""))
}

fn env_path(name: &str) -> Option<PathBuf> {
    match env::var_os(name) {
        Some(value) if !value.is_empty() => Some(PathBuf::from(value)),
        _ => None,
    }
}

fn env_socks_port() -> u16 {
    env::var("TOR_CONTROL_SOCKS_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|port| *port != 0)
        .unwrap_or(DEFAULT_SOCKS_PORT)
}

fn default_state_dir() -> PathBuf {
    match env::var_os("APPDATA") {
        Some(base) if !base.is_empty() => PathBuf::from(base).join(STATE_DIR_NAME),
        _ => env::temp_dir().join(STATE_DIR_NAME),
    }
}

fn default_psiphon_exe(exe_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = exe_dir {
        let bundled = dir.join("psiphon").join("psiphon-windows-amd64.exe");
        if bundled.is_file() {
            return bundled;
        }
    }
    match env::var_os("LOCALAPPDATA") {
        Some(base) if !base.is_empty() => {
            PathBuf::from(base).join(r"Programs\Nova\psiphon-windows-amd64.exe")
        }
        _ => PathBuf::from(r"Programs\Nova\psiphon-windows-amd64.exe"),
    }
}

fn default_mihomo_exe(exe_dir: Option<&Path>) -> PathBuf {
    match exe_dir {
        Some(dir) => dir.join("mihomo.exe"),
        None => PathBuf::from("mihomo.exe"),
    }
}
