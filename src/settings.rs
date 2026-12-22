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
    /// Home IP (residential proxy) egress selected on the main screen.
    #[serde(default)]
    pub home_ip_enabled: bool,
    /// Proxy type of the home IP endpoint: `"socks5"` or `"http"`.
    #[serde(default = "default_home_kind")]
    pub home_ip_kind: String,
    /// `host:port` of the residential proxy.
    #[serde(default)]
    pub home_ip_server: String,
    #[serde(default)]
    pub home_ip_user: String,
    #[serde(default)]
    pub home_ip_pass: String,
    /// Route the proxy connection itself through Tor (chain Tor → home IP).
    #[serde(default)]
    pub home_ip_chain_tor: bool,
    /// One-time flag: the built-in defaults were already merged into the lists, so a
    /// user who removes them keeps them removed.
    #[serde(default)]
    pub seeded_defaults: bool,
    /// One-time flag for the default ad/tracker block list.
    #[serde(default)]
    pub seeded_ad_defaults: bool,
    /// One-time flag for the extended domestic direct-domain defaults.
    #[serde(default)]
    pub seeded_domestic_defaults_v2: bool,
    /// One-time flag for the extended ad/tracker block defaults.
    #[serde(default)]
    pub seeded_ad_defaults_v2: bool,
    /// LAN sharing: expose the tunnel as a proxy on the local network.
    #[serde(default)]
    pub share_enabled: bool,
    #[serde(default = "default_share_port")]
    pub share_port: u16,
    #[serde(default)]
    pub share_user: String,
    #[serde(default)]
    pub share_pass: String,
}

fn default_share_port() -> u16 {
    // Outside the Psiphon port range (19080-19099) so the two never collide.
    19075
}

fn default_true() -> bool {
    true
}

fn default_language() -> String {
    "en".to_string()
}

fn default_home_kind() -> String {
    "socks5".to_string()
}

impl Default for Settings {
    fn default() -> Self {
        let mut settings = Self {
            psiphon_enabled: true,
            psiphon_region: String::new(),
            known_regions: Vec::new(),
            excluded_apps: Vec::new(),
            tor_apps: Vec::new(),
            direct_domains: Vec::new(),
            block_domains: Vec::new(),
            default_tunnel: true,
            language: default_language(),
            home_ip_enabled: false,
            home_ip_kind: default_home_kind(),
            home_ip_server: String::new(),
            home_ip_user: String::new(),
            home_ip_pass: String::new(),
            home_ip_chain_tor: false,
            seeded_defaults: false,
            seeded_ad_defaults: false,
            seeded_domestic_defaults_v2: false,
            seeded_ad_defaults_v2: false,
            share_enabled: false,
            share_port: default_share_port(),
            share_user: String::new(),
            share_pass: String::new(),
        };
        settings.seed_defaults();
        settings
    }
}

impl Settings {
    /// Merges the built-in defaults into the lists exactly once. Afterwards they are
    /// ordinary entries: the user can remove them and they stay removed.
    /// Returns true when something was seeded (the caller should save).
    pub fn seed_defaults(&mut self) -> bool {
        let mut changed = false;
        if !self.seeded_defaults {
            self.seeded_defaults = true;
            changed = true;
            for p in INTERNAL_PROCESSES {
                if !self.excluded_apps.iter().any(|a| a.eq_ignore_ascii_case(p)) {
                    self.excluded_apps.push(p.to_string());
                }
            }
            for d in BUILTIN_DIRECT_DOMAINS
                .iter()
                .chain(DOMESTIC_DIRECT_DEFAULTS_V2.iter())
            {
                if !self.direct_domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                    self.direct_domains.push(d.to_string());
                }
            }
        }
        if !self.seeded_ad_defaults {
            self.seeded_ad_defaults = true;
            changed = true;
            for d in AD_DEFAULT_DOMAINS {
                if !self.block_domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                    self.block_domains.push(d.to_string());
                }
            }
        }
        // One-time migrations for settings files created by older builds: only the newly
        // introduced defaults are merged, so entries the user already removed stay removed.
        if !self.seeded_domestic_defaults_v2 {
            self.seeded_domestic_defaults_v2 = true;
            changed = true;
            for d in DOMESTIC_DIRECT_DEFAULTS_V2 {
                if !self.direct_domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                    self.direct_domains.push(d.to_string());
                }
            }
        }
        if !self.seeded_ad_defaults_v2 {
            self.seeded_ad_defaults_v2 = true;
            changed = true;
            for d in AD_DEFAULT_DOMAINS_V2 {
                if !self.block_domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                    self.block_domains.push(d.to_string());
                }
            }
        }
        changed
    }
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

/// A resolved home-IP (residential) proxy endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeProxy {
    /// `"socks5"` or `"http"`.
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    pub chain_tor: bool,
}

/// Resolves the home-IP proxy from the settings, accepting whatever format the vendor
/// provided: `host:port`, `host:port:user:pass`, `socks5://host:port`,
/// `http://user:pass@host:port` and `https://...`. Explicit user/password fields win over
/// credentials embedded in the address.
pub fn resolve_home_proxy(s: &Settings) -> Option<HomeProxy> {
    let raw = s.home_ip_server.trim();
    if raw.is_empty() {
        return None;
    }
    let mut kind = if s.home_ip_kind.eq_ignore_ascii_case("http") {
        "http".to_string()
    } else {
        "socks5".to_string()
    };
    let mut rest = raw.to_string();
    if let Some((scheme, tail)) = rest.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        kind = if scheme.starts_with("http") {
            "http".to_string()
        } else {
            "socks5".to_string()
        };
        rest = tail.to_string();
    }
    let mut user = s.home_ip_user.trim().to_string();
    let mut pass = s.home_ip_pass.trim().to_string();
    if let Some(pos) = rest.rfind('@') {
        let creds = rest[..pos].to_string();
        rest = rest[pos + 1..].to_string();
        if let Some((u, p)) = creds.split_once(':') {
            if user.is_empty() {
                user = u.to_string();
            }
            if pass.is_empty() {
                pass = p.to_string();
            }
        }
    }
    let rest = rest.trim_end_matches('/');
    // host:port:user:pass (vendor "proxy list" style)
    let parts: Vec<&str> = rest.split(':').collect();
    let (host, port) = match parts.as_slice() {
        [host, port, u, p, ..] if !host.is_empty() => {
            if user.is_empty() {
                user = u.to_string();
            }
            if pass.is_empty() {
                pass = p.to_string();
            }
            (host.to_string(), port.parse::<u16>().ok()?)
        }
        [host, port] => (host.to_string(), port.parse::<u16>().ok()?),
        _ => return None,
    };
    let host = host.trim_matches(|c| c == '[' || c == ']').to_string();
    if host.is_empty() || port == 0 {
        return None;
    }
    Some(HomeProxy {
        kind,
        host,
        port,
        user,
        pass,
        chain_tor: s.home_ip_chain_tor,
    })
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
    "mpdefendercoreservice.exe",
    "mpcmdrun.exe",
    "smartscreen.exe",
    "sgrmbroker.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "usocoreworker.exe",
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

/// Domains that always bypass the tunnel, whatever the user settings say: the whole
/// Iranian TLD plus domestic financial/trading sites (banks, brokers, market data).
/// Matched as suffixes, so every subdomain is included too.
pub const BUILTIN_DIRECT_DOMAINS: &[&str] = &[
    "ir",
    "tgju.org",
    "emofid.com",
    "agah.com",
    "kian.trade",
    "irfarabi.com",
    "parsianbroker.com",
    "exirbroker.com",
    "irbroker.com",
    "irbroker2.com",
];

/// Popular domestic (Iranian) services outside the `.ir` TLD, added as a one-time migration for
/// settings files created before this list existed. Ordinary editable entries afterwards.
pub const DOMESTIC_DIRECT_DEFAULTS_V2: &[&str] = &[
    "aparat.com",
    "digikala.com",
    "filimo.com",
    "telewebion.com",
    "varzesh3.com",
    "torob.com",
    "sheypoor.com",
    "digiato.com",
    "eitaa.com",
    "bale.ai",
    "zarinpal.com",
    "jabama.com",
    "neshan.org",
];

/// Common ad/tracker domains seeded into the block list: they are rejected entirely,
/// so their traffic never consumes bandwidth. Ordinary entries - removable.
pub const AD_DEFAULT_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googletagservices.com",
    "googleadservices.com",
    "adservice.google.com",
    "c.pub.network",
    "adnxs.com",
    "scorecardresearch.com",
];

/// Additional mainstream ad, tracking and telemetry domains, merged once for settings files
/// created before the expanded list existed. Ordinary editable entries afterwards.
pub const AD_DEFAULT_DOMAINS_V2: &[&str] = &[
    "2mdn.net",
    "adform.net",
    "adroll.com",
    "ads.tiktok.com",
    "ads.twitter.com",
    "adsafeprotected.com",
    "adsrvr.org",
    "advertising.com",
    "amazon-adsystem.com",
    "analytics.tiktok.com",
    "app-measurement.com",
    "appsflyer.com",
    "bidswitch.net",
    "casalemedia.com",
    "clarity.ms",
    "contextweb.com",
    "criteo.com",
    "criteo.net",
    "demdex.net",
    "exelator.com",
    "flashtalking.com",
    "gumgum.com",
    "hotjar.com",
    "indexww.com",
    "lijit.com",
    "mathtag.com",
    "media.net",
    "mgid.com",
    "mixpanel.com",
    "moatads.com",
    "omtrdc.net",
    "openx.net",
    "outbrain.com",
    "pubmatic.com",
    "px.ads.linkedin.com",
    "quantserve.com",
    "revcontent.com",
    "rubiconproject.com",
    "sharethrough.com",
    "simpli.fi",
    "snap.licdn.com",
    "spotxchange.com",
    "stackadapt.com",
    "static.ads-twitter.com",
    "taboola.com",
    "tapad.com",
    "teads.tv",
    "tremorhub.com",
    "turn.com",
    "yieldmo.com",
    "zedo.com",
];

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
    fn resolves_home_proxy_in_vendor_formats() {
        let mut s = Settings::default();
        assert_eq!(resolve_home_proxy(&s), None);
        // Plain host:port keeps the selected type.
        s.home_ip_server = "1.2.3.4:8080".into();
        let p = resolve_home_proxy(&s).unwrap();
        assert_eq!((p.kind.as_str(), p.host.as_str(), p.port), ("socks5", "1.2.3.4", 8080));
        // Full URL: scheme and credentials are taken from the URL.
        s.home_ip_server = "http://u1:p1@5.6.7.8:3128".into();
        let p = resolve_home_proxy(&s).unwrap();
        assert_eq!(
            (p.kind.as_str(), p.host.as_str(), p.port, p.user.as_str(), p.pass.as_str()),
            ("http", "5.6.7.8", 3128, "u1", "p1")
        );
        // Vendor list style host:port:user:pass.
        s.home_ip_server = "9.9.9.9:1080:user2:pass2".into();
        let p = resolve_home_proxy(&s).unwrap();
        assert_eq!((p.port, p.user.as_str(), p.pass.as_str()), (1080, "user2", "pass2"));
        // Explicit fields win over URL credentials.
        s.home_ip_server = "socks5://urluser:urlpass@1.1.1.1:1080".into();
        s.home_ip_user = "fielduser".into();
        assert_eq!(resolve_home_proxy(&s).unwrap().user, "fielduser");
        // Invalid input resolves to nothing.
        s.home_ip_server = "no-port-here".into();
        assert_eq!(resolve_home_proxy(&s), None);
    }

    #[test]
    fn default_settings_are_tunnel_default() {
        let s = Settings::default();
        assert!(s.psiphon_enabled);
        assert!(s.default_tunnel);
        assert!(s.tor_apps.is_empty());
        // Ad/tracker domains are seeded into the (editable) block list.
        assert!(s.block_domains.iter().any(|d| d == "doubleclick.net"));
        assert!(s.block_domains.iter().any(|d| d == "taboola.com"));
        // Domestic services outside .ir are seeded as direct.
        assert!(s.direct_domains.iter().any(|d| d == "aparat.com"));
        assert!(s.direct_domains.iter().any(|d| d == "digikala.com"));
        assert!(s.seeded_domestic_defaults_v2);
        assert!(s.seeded_ad_defaults_v2);
        // Every default is valid and unique within its list.
        let mut seen_direct = std::collections::HashSet::new();
        for d in &s.direct_domains {
            assert_eq!(normalize_domain(d).as_deref(), Some(d.as_str()));
            assert!(seen_direct.insert(d.as_str()), "duplicate direct default {d}");
        }
        let mut seen_block = std::collections::HashSet::new();
        for d in &s.block_domains {
            assert_eq!(normalize_domain(d).as_deref(), Some(d.as_str()));
            assert!(seen_block.insert(d.as_str()), "duplicate block default {d}");
        }
        assert_eq!(s.language, "en");
        assert_eq!(normalize_language("fa"), "fa");
        assert_eq!(normalize_language("fa-IR"), "fa");
        assert_eq!(normalize_language("en"), "en");
        assert_eq!(normalize_language("de"), "en");
    }

    #[test]
    fn extended_defaults_migrate_once_and_keep_removals() {
        // Settings written by an older build: old flags set, new flags absent, and the user
        // had removed an old default from each list.
        let json = r#"{
            "seeded_defaults": true,
            "seeded_ad_defaults": true,
            "direct_domains": ["ir"],
            "block_domains": ["doubleclick.net"]
        }"#;
        let mut s: Settings = serde_json::from_str(json).unwrap();
        assert!(!s.seeded_domestic_defaults_v2);
        assert!(!s.seeded_ad_defaults_v2);
        assert!(s.seed_defaults());
        assert!(s.direct_domains.iter().any(|d| d == "aparat.com"));
        assert!(s.block_domains.iter().any(|d| d == "taboola.com"));
        // Previously removed defaults are not resurrected; only the new lists are merged.
        assert!(!s.direct_domains.iter().any(|d| d == "tgju.org"));
        assert!(!s.block_domains.iter().any(|d| d == "googlesyndication.com"));
        // The migration never runs twice.
        let before = s.direct_domains.clone();
        assert!(!s.seed_defaults());
        assert_eq!(s.direct_domains, before);
        s.direct_domains.retain(|d| d != "aparat.com");
        assert!(!s.seed_defaults());
        assert!(!s.direct_domains.iter().any(|d| d == "aparat.com"));
    }
}
