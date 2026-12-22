//! Cumulative per-process traffic usage shown in the Usage tab.
//!
//! Mihomo reports bytes per open connection; the controller sums the growth of every
//! connection into one row per process. Totals and the counting start time are saved to
//! `usage.json` so they survive app restarts. The clear button empties the table and
//! restarts the counter clock from that moment.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct UsageTotals {
    /// Local timestamp (text) when counting started: first run or last clear.
    #[serde(default)]
    pub started: String,
    /// Per-process bytes: process name -> (download, upload).
    #[serde(default)]
    pub apps: BTreeMap<String, (u64, u64)>,
}

impl UsageTotals {
    pub fn load(path: &Path) -> Self {
        let mut usage: Self = fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        if usage.started.is_empty() {
            usage.started = crate::applog::local_timestamp();
        }
        usage
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    /// Adds a traffic delta to one process row (one row per process, never duplicated).
    pub fn add(&mut self, name: &str, down: u64, up: u64) {
        let entry = self.apps.entry(name.to_string()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(down);
        entry.1 = entry.1.saturating_add(up);
    }

    /// Empties the table and restarts the counter clock.
    pub fn clear(&mut self) {
        self.apps.clear();
        self.started = crate::applog::local_timestamp();
    }

    /// Rows sorted by total bytes, biggest first.
    pub fn sorted(&self) -> Vec<(String, u64, u64)> {
        let mut list: Vec<(String, u64, u64)> = self
            .apps
            .iter()
            .map(|(name, (down, up))| (name.clone(), *down, *up))
            .collect();
        list.sort_by_key(|(_, down, up)| std::cmp::Reverse(down + up));
        list
    }
}

#[cfg(test)]
mod tests {
    use super::UsageTotals;

    #[test]
    fn adds_into_single_row_and_sorts_by_total() {
        let mut usage = UsageTotals::default();
        usage.add("chrome.exe", 100, 10);
        usage.add("chrome.exe", 50, 5);
        usage.add("tor.exe", 400, 0);
        usage.add("svchost.exe", 1, 300);
        let rows = usage.sorted();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], ("tor.exe".to_string(), 400, 0));
        assert_eq!(rows[1], ("svchost.exe".to_string(), 1, 300));
        assert_eq!(rows[2], ("chrome.exe".to_string(), 150, 15));
    }

    #[test]
    fn clear_restarts_the_counter() {
        let mut usage = UsageTotals::default();
        usage.add("chrome.exe", 10, 10);
        usage.clear();
        assert!(usage.sorted().is_empty());
        assert!(!usage.started.is_empty());
    }
}
