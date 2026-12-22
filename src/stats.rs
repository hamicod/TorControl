//! Shared traffic counters for the tunnel (bytes relayed by the local bridge).

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Traffic totals persisted across restarts. Only the reset button clears them.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SavedTraffic {
    #[serde(default)]
    pub down: u64,
    #[serde(default)]
    pub up: u64,
    /// The subset that left through the Tor/Psiphon egress (counted once, like the ISP).
    #[serde(default)]
    pub tunnel_down: u64,
    #[serde(default)]
    pub tunnel_up: u64,
}

pub fn load_traffic(path: &Path) -> SavedTraffic {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn save_traffic(
    path: &Path,
    down: u64,
    up: u64,
    tunnel_down: u64,
    tunnel_up: u64,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let saved = SavedTraffic {
        down,
        up,
        tunnel_down,
        tunnel_up,
    };
    let json = serde_json::to_vec(&saved).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Default)]
pub struct TrafficCounters {
    /// Bytes delivered from the tunnel to apps (download).
    pub down: AtomicU64,
    /// Bytes sent from apps into the tunnel (upload).
    pub up: AtomicU64,
    /// The part of `down`/`up` that was relayed through the Tor/Psiphon egress: the bytes
    /// that actually leave the machine once (and are billed by the ISP).
    pub tunnel_down: AtomicU64,
    pub tunnel_up: AtomicU64,
}

impl TrafficCounters {
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.down.load(Ordering::Relaxed),
            self.up.load(Ordering::Relaxed),
        )
    }

    pub fn tunnel_snapshot(&self) -> (u64, u64) {
        (
            self.tunnel_down.load(Ordering::Relaxed),
            self.tunnel_up.load(Ordering::Relaxed),
        )
    }

    pub fn reset(&self) {
        self.down.store(0, Ordering::Relaxed);
        self.up.store(0, Ordering::Relaxed);
        self.tunnel_down.store(0, Ordering::Relaxed);
        self.tunnel_up.store(0, Ordering::Relaxed);
    }
}

/// Formats a byte count with binary units.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Formats a transfer rate (bytes per second) with binary units.
pub fn format_speed(bytes_per_sec: f32) -> String {
    let v = bytes_per_sec.max(0.0);
    if v < 1024.0 {
        format!("{v:.0} B/s")
    } else if v < 1024.0 * 1024.0 {
        format!("{:.1} KB/s", v / 1024.0)
    } else if v < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB/s", v / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB/s", v / (1024.0 * 1024.0 * 1024.0))
    }
}
