//! Persisted user settings and rule-list normalization.
//!
//! Stored in `%APPDATA%\TorControl\settings.json` and used to generate the Mihomo YAML rules.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Settings {
    #[serde(default = "default_true")]
    pub psiphon_enabled: bool,
    /// Requested Psiphon egress region (ISO code, e.g. US). Empty means Auto.
    #[serde(default)]
    pub psiphon_region: String,
    /// Egress regions actually observed in Psiphon's notices (persisted so the list is available
    /// immediately on the next launch).
    #[serde(default)]
    pub known_regions: Vec<String>,
    /// Process image names routed only direct (bypass the tunnel).
    #[serde(default)]
    pub excluded_apps: Vec<String>,
    /// Process image names explicitly routed to the tunnel output (Egress: Tor/Psiphon).
    #[serde(default)]
    pub tor_apps: Vec<String>,
    /// Domain suffixes (lower-case, e.g. `ir`, `example.com`) that must connect directly.
    #[serde(default)]
    pub direct_domains: Vec<String>,
    /// Domain suffixes that must be rejected (REJECT) before any other rule.
    #[serde(default)]
    pub block_domains: Vec<String>,
    /// Policy for traffic that matches no other rule: `true` = tunnel (Egress), `false` = DIRECT.
    #[serde(default = "default_true")]
    pub default_tunnel: bool,
    /// UI language: `"en"` (English) or `"fa"` (Persian / Farsi).
    #[serde(default = "default_language")]
    pub language: String,
}

fn default_true() -> bool {
    true
}

fn default_language() -> String {
    "en".to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            psiphon_enabled: true,
            psiphon_region: String::new(),
            known_regions: Vec::new(),
            excluded_apps: Vec::new(),
            tor_apps: Vec::new(),
            direct_domains: Vec::new(),
            block_domains: Vec::new(),
            default_tunnel: true,
            language: default_language(),
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Self {
        fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
        Ok(())
    }
}

/// Normalizes a UI language code to `"fa"` (Persian) or `"en"` (English, fallback).
pub fn normalize_language(input: &str) -> String {
    let code = input.trim().to_ascii_lowercase();
    if code == "fa" || code == "persian" || code == "farsi" || code.starts_with("fa-") || code.starts_with("fa_") {
        "fa".to_string()
    } else {
        "en".to_string()
    }
}

/// Normalizes a region code. Anything that is not a two-letter code becomes Auto ("").
pub fn normalize_region(input: &str) -> String {
    let code = input.trim().to_ascii_uppercase();
    if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
        code
    } else {
        String::new()
    }
}

/// Human-readable country name for known ISO 3166-1 alpha-2 codes used by Psiphon.
pub fn country_name(code: &str) -> Option<&'static str> {
    Some(match code {
        "US" => "United States",
        "GB" => "United Kingdom",
        "CA" => "Canada",
        "DE" => "Germany",
        "NL" => "Netherlands",
        "FR" => "France",
        "SE" => "Sweden",
        "CH" => "Switzerland",
        "AT" => "Austria",
        "AU" => "Australia",
        "JP" => "Japan",
        "SG" => "Singapore",
        "IN" => "India",
        "AE" => "United Arab Emirates",
        "TR" => "Türkiye",
        "PL" => "Poland",
        "FI" => "Finland",
        "NO" => "Norway",
        "DK" => "Denmark",
        "BE" => "Belgium",
        "ES" => "Spain",
        "IT" => "Italy",
        "BR" => "Brazil",
        "ZA" => "South Africa",
        "KR" => "South Korea",
        "TW" => "Taiwan",
        "HK" => "Hong Kong",
        "IL" => "Israel",
        "RO" => "Romania",
        "CZ" => "Czechia",
        "HU" => "Hungary",
        "UA" => "Ukraine",
        "AR" => "Argentina",
        "MX" => "Mexico",
        "ID" => "Indonesia",
        "MY" => "Malaysia",
        "TH" => "Thailand",
        "PH" => "Philippines",
        "VN" => "Vietnam",
        "NZ" => "New Zealand",
        "IE" => "Ireland",
        "PT" => "Portugal",
        "GR" => "Greece",
        "BG" => "Bulgaria",
        "RS" => "Serbia",
        "LT" => "Lithuania",
        "LV" => "Latvia",
        "EE" => "Estonia",
        "SK" => "Slovakia",
        "SI" => "Slovenia",
        "HR" => "Croatia",
        "CL" => "Chile",
        "CO" => "Colombia",
        "PE" => "Peru",
        "PK" => "Pakistan",
        "BD" => "Bangladesh",
        "SA" => "Saudi Arabia",
        "QA" => "Qatar",
        "KW" => "Kuwait",
        "EG" => "Egypt",
        "NG" => "Nigeria",
        "KE" => "Kenya",
        _ => return None,
    })
}

/// Normalizes a user-entered application name (full path allowed) to a lower-case image name.
/// Names containing commas, quotes or control characters are rejected because they cannot be
/// represented safely in Mihomo rule lines.
pub fn normalize_app(input: &str) -> Option<String> {
    let trimmed = input.trim().trim_matches('"');
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    if base.is_empty() || base.len() > 120 {
        return None;
    }
    let mut lower = base.to_ascii_lowercase();
    if !lower.contains('.') {
        lower.push_str(".exe");
    }
    if lower
        .chars()
        .any(|c| c.is_control() || c == ',' || c == '\'' || c == '"' || c == '\n' || c == '\r')
    {
        return None;
    }
    Some(lower)
}

/// Normalizes a domain entry: strips scheme, path, port, leading `.` or `*.`, lower-cases.
pub fn normalize_domain(input: &str) -> Option<String> {
    let mut s = input.trim().trim_matches('"').to_ascii_lowercase();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    let s = s
        .split(['/', ':', '?', '#'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_string();
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    if s.split('.')
        .any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-'))
    {
        return None;
    }
    Some(s)
}

/// True when `host` equals `suffix` or is a subdomain of it.
pub fn host_matches(host: &str, suffix: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if suffix.is_empty() {
        return false;
    }
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

pub fn host_is_direct(host: &str, rules: &[String]) -> bool {
    rules.iter().any(|rule| host_matches(host, rule))
}

/// System and own processes that are not sent through the tunnel by default.
pub const INTERNAL_PROCESSES: &[&str] = &[
    "tor-control.exe",
    "tor.exe",
    "psiphon-windows-amd64.exe",
    "psiphon.exe",
    "mihomo.exe",
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "sihost.exe",
    "explorer.exe",
    "ctfmon.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "searchindexer.exe",
    "runtimebroker.exe",
    "applicationframehost.exe",
    "textinputhost.exe",
    "dllhost.exe",
    "wmiprvse.exe",
    "backgroundtaskhost.exe",
    "lockapp.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "audiodg.exe",
    "msiexec.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
    "usoclient.exe",
    "compattelrunner.exe",
    "vmtoolsd.exe",
    "vmwaretray.exe",
    "vmacthlp.exe",
];

/// System and own processes that are never tunneled by default.
pub fn is_internal_process(name_lower: &str) -> bool {
    INTERNAL_PROCESSES.iter().any(|p| *p == name_lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_matches() {
        assert_eq!(
            normalize_app(r"C:\Program Files\Telegram\Telegram.exe"),
            Some("telegram.exe".into())
        );
        assert_eq!(normalize_app("chrome"), Some("chrome.exe".into()));
        assert_eq!(normalize_app("weird,name.exe"), None);
        assert_eq!(normalize_domain(".ir"), Some("ir".into()));
        assert_eq!(normalize_domain("*.Example.com"), Some("example.com".into()));
        assert_eq!(
            normalize_domain("https://www.foo.com/x"),
            Some("www.foo.com".into())
        );
        assert_eq!(normalize_domain("bad domain"), None);
        assert!(host_matches("example.ir", "ir"));
        assert!(host_matches("shop.example.com", "example.com"));
        assert!(host_matches("example.com", "example.com"));
        assert!(!host_matches("notexample.com", "example.com"));
        assert!(!host_matches("example.com", "ir"));
    }

    #[test]
    fn default_settings_are_tunnel_default() {
        let s = Settings::default();
        assert!(s.psiphon_enabled);
        assert!(s.default_tunnel);
        assert!(s.block_domains.is_empty());
        assert!(s.tor_apps.is_empty());
        assert_eq!(s.language, "en");
        assert_eq!(normalize_language("fa"), "fa");
        assert_eq!(normalize_language("fa-IR"), "fa");
        assert_eq!(normalize_language("en"), "en");
        assert_eq!(normalize_language("de"), "en");
    }
}
