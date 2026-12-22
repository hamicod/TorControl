//! Self-update support.
//!
//! The updater asks the public GitHub Releases API for the latest TorControl release, compares
//! its version with the running build, downloads the `TorControl-Setup-*.exe` asset into a
//! private temporary folder, verifies its size and SHA-256 digest (published by GitHub for every
//! uploaded asset), and – only after the user confirms and the app has shut down cleanly – runs a
//! detached PowerShell helper that waits for this process to exit and then starts the installer
//! silently in its proper per-machine location. The installer relaunches the new version.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/hamicod/TorControl/releases/latest";

/// Information about an available newer release.
#[derive(Clone, Debug, PartialEq)]
pub struct UpdateInfo {
    pub version: String,
    pub tag: String,
    pub asset_name: String,
    pub download_url: String,
    pub size: u64,
    /// Lower-case hex SHA-256 of the Setup executable.
    pub sha256: String,
    pub notes: String,
}

/// Messages sent from updater worker threads to the UI.
#[derive(Debug)]
pub enum UpdateEvent {
    Checked(Result<Option<UpdateInfo>, String>),
    Progress { downloaded: u64, total: u64 },
    Downloaded(Result<PathBuf, String>),
}

/// Update state shown in the header and the confirmation dialog.
#[derive(Clone, Debug)]
pub enum UpdateStatus {
    Idle,
    Checking,
    UpToDate,
    Available(UpdateInfo),
    Downloading {
        info: UpdateInfo,
        downloaded: u64,
        total: u64,
    },
    Ready {
        info: UpdateInfo,
    },
    Failed {
        message: String,
        info: Option<UpdateInfo>,
    },
}

impl UpdateStatus {
    pub fn info(&self) -> Option<&UpdateInfo> {
        match self {
            UpdateStatus::Available(info)
            | UpdateStatus::Downloading { info, .. }
            | UpdateStatus::Ready { info, .. } => Some(info),
            UpdateStatus::Failed { info, .. } => info.as_ref(),
            _ => None,
        }
    }

    /// True while downloading or after verification (the installer is about to run).
    pub fn is_busy(&self) -> bool {
        matches!(
            self,
            UpdateStatus::Downloading { .. } | UpdateStatus::Ready { .. }
        )
    }

    pub fn available_version(&self) -> Option<&str> {
        match self {
            UpdateStatus::Available(info)
            | UpdateStatus::Downloading { info, .. }
            | UpdateStatus::Ready { info, .. } => Some(info.version.as_str()),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Version handling
// ---------------------------------------------------------------------------------------------

/// Parses the numeric `major.minor.patch...` prefix of a version/tag. A leading `v` is ignored
/// and any pre-release/build suffix (`-beta.1`, `+abc`) is dropped.
pub fn parse_version(value: &str) -> Vec<u64> {
    let trimmed = value.trim();
    let trimmed = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = trimmed
        .split(['-', '+', ' '])
        .next()
        .unwrap_or("")
        .trim();
    core.split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

/// Semantic "remote is newer than current" comparison.
pub fn is_newer(remote: &str, current: &str) -> bool {
    let a = parse_version(remote);
    let b = parse_version(current);
    let len = a.len().max(b.len());
    for i in 0..len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

fn normalize_version(tag: &str) -> String {
    let t = tag.trim();
    t.strip_prefix('v')
        .or_else(|| t.strip_prefix('V'))
        .unwrap_or(t)
        .to_string()
}

/// Picks the Setup executable from a GitHub release JSON payload.
fn parse_release_json(
    json: &str,
    current_version: &str,
) -> Result<Option<UpdateInfo>, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("invalid update response: {e}"))?;
    if value.get("draft").and_then(|v| v.as_bool()).unwrap_or(false)
        || value
            .get("prerelease")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        return Ok(None);
    }
    let tag = value
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "update response has no release tag".to_string())?;
    if !is_newer(tag, current_version) {
        return Ok(None);
    }
    let notes = value
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let assets = value
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "release has no assets".to_string())?;
    let mut candidates: Vec<&serde_json::Value> = assets
        .iter()
        .filter(|asset| {
            let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let lower = name.to_ascii_lowercase();
            lower.contains("setup") && lower.ends_with(".exe")
        })
        .collect();
    // Prefer the canonical name used by our release script.
    candidates.sort_by_key(|asset| {
        let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name.to_ascii_lowercase().starts_with("torcontrol-setup") {
            0
        } else {
            1
        }
    });
    let asset = candidates
        .first()
        .ok_or_else(|| "release has no Setup executable".to_string())?;
    let asset_name = asset
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let download_url = asset
        .get("browser_download_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if download_url.is_empty() {
        return Err("Setup asset has no download URL".to_string());
    }
    let size = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let digest = asset
        .get("digest")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let sha256 = digest
        .strip_prefix("sha256:")
        .or_else(|| digest.strip_prefix("SHA256:"))
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Setup asset has no SHA-256 digest".to_string());
    }
    Ok(Some(UpdateInfo {
        version: normalize_version(tag),
        tag: tag.to_string(),
        asset_name,
        download_url,
        size,
        sha256,
        notes,
    }))
}

// ---------------------------------------------------------------------------------------------
// SHA-256 (pure Rust, no extra dependencies)
// ---------------------------------------------------------------------------------------------

struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                Self::compress(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buffer_len != 56 {
            self.update(&[0x00]);
        }
        // Append the 64-bit big-endian message length (bypassing update to keep total_len).
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        Self::compress(&mut self.state, &block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finish();
    let mut s = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finish();
    let mut s = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    Ok(s)
}

// ---------------------------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------------------------

/// Private folder for downloaded installers and helper scripts.
pub fn update_dir() -> PathBuf {
    match env::var_os("LOCALAPPDATA") {
        Some(base) if !base.is_empty() => PathBuf::from(base)
            .join("Temp")
            .join("TorControl")
            .join("update"),
        _ => env::temp_dir().join("TorControl").join("update"),
    }
}

fn safe_asset_name(asset_name: &str) -> String {
    let base = Path::new(asset_name)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if cleaned.is_empty() || !cleaned.to_ascii_lowercase().ends_with(".exe") {
        "TorControl-Setup.exe".to_string()
    } else {
        cleaned
    }
}

// ---------------------------------------------------------------------------------------------
// WinHTTP
// ---------------------------------------------------------------------------------------------

fn parse_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let url = url.trim();
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("unsupported URL scheme".to_string());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err("invalid URL".to_string());
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| "invalid URL port".to_string())?;
            (host, port)
        }
        None => (authority, default_port),
    };
    if host.is_empty()
        || host.contains(':')
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#'))
    {
        return Err("invalid URL host".to_string());
    }
    Ok((https, host.to_string(), port, path.to_string()))
}

/// Result of a (possibly resumed) HTTPS GET.
#[cfg(windows)]
struct HttpOutcome {
    /// Total bytes of the resource on disk after the request (offset + received).
    bytes: u64,
}

#[cfg(windows)]
fn http_get(
    url: &str,
    max_bytes: u64,
    sink: impl FnMut(&[u8]) -> Result<(), String>,
    progress: impl FnMut(u64, u64),
) -> Result<u64, String> {
    http_get_from(url, 0, max_bytes, || Ok(()), sink, progress).map(|outcome| outcome.bytes)
}

/// Performs an HTTPS GET. When `resume_from > 0` a `Range: bytes=<offset>-` header is sent; if
/// the server ignores it and answers `200 OK`, `on_reset` is invoked before any body bytes are
/// delivered so the caller can discard its partial file.
#[cfg(windows)]
fn http_get_from(
    url: &str,
    resume_from: u64,
    max_bytes: u64,
    mut on_reset: impl FnMut() -> Result<(), String>,
    mut sink: impl FnMut(&[u8]) -> Result<(), String>,
    mut progress: impl FnMut(u64, u64),
) -> Result<HttpOutcome, String> {
    use std::ptr;
    use windows_sys::Win32::Networking::WinInet::{
        HttpQueryInfoW, InternetCloseHandle, InternetOpenUrlW, InternetOpenW,
        InternetQueryDataAvailable, InternetReadFile, InternetSetOptionW,
        HTTP_QUERY_CONTENT_LENGTH, HTTP_QUERY_FLAG_NUMBER, HTTP_QUERY_STATUS_CODE,
        INTERNET_FLAG_NO_CACHE_WRITE, INTERNET_FLAG_NO_UI, INTERNET_FLAG_RELOAD,
        INTERNET_FLAG_SECURE, INTERNET_OPEN_TYPE_DIRECT, INTERNET_OPEN_TYPE_PRECONFIG,
        INTERNET_OPTION_CONNECT_TIMEOUT, INTERNET_OPTION_IGNORE_OFFLINE,
        INTERNET_OPTION_RECEIVE_TIMEOUT, INTERNET_OPTION_SEND_TIMEOUT,
    };

    struct Handle(*mut core::ffi::c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    InternetCloseHandle(self.0);
                }
            }
        }
    }
    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn dbg(msg: &str) {
        if env::var_os("TOR_CONTROL_UPDATE_DEBUG").is_some() {
            let ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            eprintln!("[update {ms}] {msg}");
        }
    }
    fn last_err(what: &str) -> String {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        format!("{what} failed (Windows error {code})")
    }

    let url = url.trim();
    // Only https is accepted for update checks and downloads, so a redirect can never downgrade
    // the connection to plain HTTP.
    if !url.starts_with("https://") {
        return Err("updates require an https URL".to_string());
    }
    // Validate the URL shape before handing it to WinINet.
    parse_url(url)?;
    let agent = wide(&format!("TorControl/{}", CURRENT_VERSION));
    // Use the system proxy configuration when present (WinINet); when the tunnel is active the
    // request simply flows through the TUN adapter.
    let access = if env::var_os("TOR_CONTROL_UPDATE_DIRECT").is_some() {
        INTERNET_OPEN_TYPE_DIRECT
    } else {
        INTERNET_OPEN_TYPE_PRECONFIG
    };
    unsafe {
        dbg(&format!("open session (access={access}) url={url}"));
        let session = InternetOpenW(agent.as_ptr(), access, ptr::null(), ptr::null(), 0);
        if session.is_null() {
            return Err(last_err("InternetOpen"));
        }
        let session = Handle(session);
        let set_u32 = |option: u32, value: u32| {
            InternetSetOptionW(
                session.0,
                option,
                &value as *const u32 as *const core::ffi::c_void,
                std::mem::size_of::<u32>() as u32,
            );
        };
        set_u32(INTERNET_OPTION_CONNECT_TIMEOUT, 10_000);
        set_u32(INTERNET_OPTION_SEND_TIMEOUT, 15_000);
        set_u32(INTERNET_OPTION_RECEIVE_TIMEOUT, 25_000);
        set_u32(INTERNET_OPTION_IGNORE_OFFLINE, 1);

        let url_w = wide(url);
        let mut headers_text = String::from(
            "Accept: application/vnd.github+json\r\n\
             User-Agent: TorControl\r\n\
             X-GitHub-Api-Version: 2022-11-28\r\n",
        );
        if resume_from > 0 {
            headers_text.push_str(&format!("Range: bytes={resume_from}-\r\n"));
        }
        let headers = wide(&headers_text);
        let flags = INTERNET_FLAG_RELOAD
            | INTERNET_FLAG_NO_CACHE_WRITE
            | INTERNET_FLAG_NO_UI
            | INTERNET_FLAG_SECURE;
        dbg(&format!("GET url={url} resume_from={resume_from}"));
        let request = InternetOpenUrlW(
            session.0,
            url_w.as_ptr(),
            headers.as_ptr(),
            (headers.len() - 1) as u32,
            flags,
            0,
        );
        if request.is_null() {
            return Err(last_err("InternetOpenUrl"));
        }
        let request = Handle(request);

        let mut status: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        if HttpQueryInfoW(
            request.0,
            HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
            &mut status as *mut u32 as *mut core::ffi::c_void,
            &mut status_len,
            ptr::null_mut(),
        ) == 0
        {
            return Err(last_err("HttpQueryInfo"));
        }
        let resumed = resume_from > 0 && status == 206;
        if status == 200 {
            if resume_from > 0 {
                // The server ignored the Range request and is sending the whole file again.
                on_reset()?;
            }
        } else if !resumed {
            return Err(format!("server returned HTTP {status}"));
        }
        let offset = if resumed { resume_from } else { 0 };
        let mut total: u64 = 0;
        let mut content_len: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        if HttpQueryInfoW(
            request.0,
            HTTP_QUERY_CONTENT_LENGTH | HTTP_QUERY_FLAG_NUMBER,
            &mut content_len as *mut u32 as *mut core::ffi::c_void,
            &mut len,
            ptr::null_mut(),
        ) != 0
        {
            total = offset + content_len as u64;
        }
        dbg(&format!(
            "status={status} resumed={resumed} offset={offset} content_length={content_len}; reading"
        ));
        let mut buf = vec![0u8; 64 * 1024];
        let mut received: u64 = 0;
        loop {
            let mut read: u32 = 0;
            let want = buf.len() as u32;
            if InternetReadFile(
                request.0,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                want,
                &mut read,
            ) == 0
            {
                return Err(last_err("InternetReadFile"));
            }
            if read == 0 {
                break;
            }
            received = received.saturating_add(read as u64);
            let have = offset + received;
            if have > max_bytes {
                return Err("download is larger than expected".to_string());
            }
            sink(&buf[..read as usize])?;
            // `total` stays 0 when the server did not send Content-Length; the caller then falls
            // back to the size reported by the release metadata.
            progress(have, total);
        }
        dbg(&format!("EOF at {offset}+{received} bytes"));
        Ok(HttpOutcome {
            bytes: offset + received,
        })
    }
}

#[cfg(not(windows))]
fn http_get(
    _url: &str,
    _max_bytes: u64,
    _sink: impl FnMut(&[u8]) -> Result<(), String>,
    _progress: impl FnMut(u64, u64),
) -> Result<u64, String> {
    Err("automatic updates require Windows".to_string())
}

// ---------------------------------------------------------------------------------------------
// Check + download
// ---------------------------------------------------------------------------------------------

pub fn check_for_update() -> Result<Option<UpdateInfo>, String> {
    let mut body = Vec::new();
    let limit = 1024 * 1024;
    http_get(
        RELEASES_LATEST_URL,
        limit,
        |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        },
        |_, _| {},
    )?;
    let text = String::from_utf8(body).map_err(|_| "update response is not valid UTF-8".to_string())?;
    parse_release_json(&text, CURRENT_VERSION)
}

pub fn spawn_check(tx: Sender<UpdateEvent>) {
    thread::spawn(move || {
        let result = check_for_update();
        let _ = tx.send(UpdateEvent::Checked(result));
    });
}

/// Streams the asset to `<update_dir>/<name>.part`, verifies size, PE header and SHA-256, then
/// atomically moves it to `<update_dir>/<name>`. Interrupted transfers are resumed with an HTTP
/// `Range` request from the bytes already on disk and retried a few times when no progress is
/// possible, so a slow or flaky connection does not throw away a long download.
pub fn download_and_verify(
    info: &UpdateInfo,
    mut progress: impl FnMut(u64, u64),
) -> Result<PathBuf, String> {
    const MAX_ATTEMPTS: u32 = 10;
    const MAX_STALLS: u32 = 3;
    const MAX_VERIFY_FAILURES: u32 = 2;

    let dir = update_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let name = safe_asset_name(&info.asset_name);
    let final_path = dir.join(&name);
    let part_path = dir.join(format!("{name}.part"));

    let max_bytes = if info.size > 0 {
        info.size + 1024
    } else {
        256 * 1024 * 1024
    };
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&part_path)
        .map_err(|e| format!("cannot create {}: {e}", part_path.display()))?;
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    let mut attempts: u32 = 0;
    let mut stalls: u32 = 0;
    let mut verify_failures: u32 = 0;

    loop {
        attempts += 1;
        // Keep a partial file left by an interrupted download (this run or a previous one), but
        // drop anything that is larger than the release metadata allows.
        let mut existing = file.metadata().map(|m| m.len()).unwrap_or(0);
        if existing > max_bytes || (info.size > 0 && existing > info.size) {
            let _ = file.set_len(0);
            existing = 0;
        }
        let mut high_water = existing;
        let mut transfer_error: Option<String> = None;
        // A previous attempt may already have fetched every expected byte; go straight to
        // verification in that case.
        if !(info.size > 0 && existing == info.size) {
            let seek_to = if existing > 0 { SeekFrom::End(0) } else { SeekFrom::Start(0) };
            file.seek(seek_to)
                .map_err(|e| format!("cannot seek update file: {e}"))?;
            let mut emit = |downloaded: u64, reported_total: u64| {
                high_water = high_water.max(downloaded);
                let total = if reported_total > 0 {
                    reported_total
                } else if info.size > 0 {
                    info.size
                } else {
                    downloaded.max(1)
                };
                let now = Instant::now();
                if downloaded >= total
                    || now.duration_since(last_emit) >= Duration::from_millis(120)
                {
                    last_emit = now;
                    progress(downloaded, total);
                }
            };
            let file_cell = std::cell::RefCell::new(file);
            let result = {
                let file_ref = &file_cell;
                http_get_from(
                    &info.download_url,
                    existing,
                    max_bytes,
                    || {
                        let mut f = file_ref.borrow_mut();
                        f.set_len(0)
                            .map_err(|e| format!("cannot truncate update file: {e}"))?;
                        f.seek(SeekFrom::Start(0))
                            .map_err(|e| format!("cannot seek update file: {e}"))?;
                        Ok(())
                    },
                    |chunk| {
                        file_ref
                            .borrow_mut()
                            .write_all(chunk)
                            .map_err(|e| format!("cannot write update file: {e}"))
                    },
                    &mut emit,
                )
            };
            file = file_cell.into_inner();
            if let Err(err) = result {
                transfer_error = Some(err);
            }
        }
        let _ = file.flush();
        let have = file.metadata().map(|m| m.len()).unwrap_or(0);

        if let Some(err) = transfer_error {
            if high_water > existing {
                stalls = 0;
            } else {
                stalls += 1;
            }
            if stalls >= MAX_STALLS || attempts >= MAX_ATTEMPTS {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(err);
            }
            // Report what is safely on disk while waiting to retry.
            progress(have, if info.size > 0 { info.size } else { have.max(1) });
            thread::sleep(Duration::from_millis(500 + 700 * u64::from(stalls)));
            continue;
        }

        if info.size > 0 && have != info.size {
            if high_water > existing {
                stalls = 0;
            } else {
                stalls += 1;
            }
            if stalls >= MAX_STALLS || attempts >= MAX_ATTEMPTS {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(format!(
                    "download size mismatch (got {have}, expected {})",
                    info.size
                ));
            }
            thread::sleep(Duration::from_millis(500 + 700 * u64::from(stalls)));
            continue;
        }

        let verified: Result<(), String> = (|| {
            file.flush()
                .map_err(|e| format!("cannot flush update file: {e}"))?;
            let mut magic = [0u8; 2];
            {
                use std::io::Read as _;
                let mut f = File::open(&part_path)
                    .map_err(|e| format!("cannot re-open update file: {e}"))?;
                f.read_exact(&mut magic)
                    .map_err(|_| "update file is empty".to_string())?;
            }
            if &magic != b"MZ" {
                return Err("downloaded file is not a Windows executable".to_string());
            }
            let digest = sha256_file(&part_path)?;
            if digest != info.sha256 {
                return Err("SHA-256 verification failed for the downloaded update".to_string());
            }
            Ok(())
        })();
        match verified {
            Ok(()) => {
                drop(file);
                if final_path.exists() {
                    let _ = fs::remove_file(&final_path);
                }
                fs::rename(&part_path, &final_path)
                    .map_err(|e| format!("cannot finalize update file: {e}"))?;
                return Ok(final_path);
            }
            Err(err) => {
                // The partial data is corrupt (for example from an interrupted older attempt):
                // discard it and try once more from a clean slate before giving up.
                verify_failures += 1;
                if verify_failures >= MAX_VERIFY_FAILURES || attempts >= MAX_ATTEMPTS {
                    drop(file);
                    let _ = fs::remove_file(&part_path);
                    return Err(err);
                }
                let _ = file.set_len(0);
                let _ = file.seek(SeekFrom::Start(0));
                stalls = 0;
                progress(0, if info.size > 0 { info.size } else { 1 });
                continue;
            }
        }
    }
}

pub fn spawn_download(tx: Sender<UpdateEvent>, info: UpdateInfo) {
    thread::spawn(move || {
        let progress_tx = tx.clone();
        let result = download_and_verify(&info, move |downloaded, total| {
            let _ = progress_tx.send(UpdateEvent::Progress { downloaded, total });
        });
        let _ = tx.send(UpdateEvent::Downloaded(result));
    });
}

// ---------------------------------------------------------------------------------------------
// Detached installer helper
// ---------------------------------------------------------------------------------------------

/// Starts a hidden PowerShell helper that waits for this process (`pid`) to exit and then runs
/// the verified installer silently. The Inno Setup installer requests elevation itself when the
/// app is not elevated; when the app is elevated the helper inherits that token.
pub fn launch_installer_after_exit(installer: &Path, pid: u32) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;

    if !installer.is_file() {
        return Err("the downloaded installer no longer exists".to_string());
    }
    let dir = update_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let script_path = dir.join(format!("run-update-{pid}.ps1"));
    let quote = |s: &str| s.replace('\'', "''");
    let installer_ps = quote(&installer.to_string_lossy());
    let script = format!(
        "\u{feff}$ErrorActionPreference = 'SilentlyContinue'\r\n\
         $target = {pid}\r\n\
         $proc = Get-Process -Id $target -ErrorAction SilentlyContinue\r\n\
         if ($proc) {{ try {{ $proc.WaitForExit(45000) | Out-Null }} catch {{}} }}\r\n\
         if (Get-Process -Id $target -ErrorAction SilentlyContinue) {{\r\n\
           try {{ Stop-Process -Id $target -Force -ErrorAction SilentlyContinue }} catch {{}}\r\n\
           Start-Sleep -Milliseconds 600\r\n\
         }}\r\n\
         Start-Process -FilePath '{installer_ps}' -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/CLOSEAPPLICATIONS','/RELAUNCH=1'\r\n\
         Start-Sleep -Seconds 2\r\n\
         Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue\r\n"
    );
    fs::write(&script_path, script)
        .map_err(|e| format!("cannot write update helper: {e}"))?;

    let powershell = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .map(|root| {
            root.join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        })
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    let mut command = std::process::Command::new(powershell);
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-WindowStyle",
        "Hidden",
        "-File",
    ]);
    command.arg(&script_path);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    command
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("cannot start update helper: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Longer than one 64-byte block.
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    #[ignore]
    fn live_check_reaches_github() {
        let result = check_for_update();
        println!("live update check: {result:?}");
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    #[ignore]
    fn live_download_and_digest_verify_latest_release_asset() {
        // Streams the latest release's zip asset and checks its SHA-256 against the digest
        // published by GitHub. `download_and_verify` itself is not used here because it only
        // accepts the Setup executable (MZ header), while the zip starts with "PK".
        let mut body = Vec::new();
        http_get(
            RELEASES_LATEST_URL,
            1024 * 1024,
            |chunk| {
                body.extend_from_slice(chunk);
                Ok(())
            },
            |_, _| {},
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let assets = value["assets"].as_array().unwrap();
        let asset = assets
            .iter()
            .find(|a| {
                let n = a["name"].as_str().unwrap_or("");
                n.ends_with(".zip") && a["digest"].as_str().unwrap_or("").starts_with("sha256:")
            })
            .expect("release must have a zipped asset with a digest");
        let url = asset["browser_download_url"].as_str().unwrap();
        let size = asset["size"].as_u64().unwrap();
        let expected = asset["digest"]
            .as_str()
            .unwrap()
            .trim_start_matches("sha256:")
            .to_string();
        let mut hasher = Sha256::new();
        let mut received: u64 = 0;
        http_get_from(
            url,
            0,
            size + 1024,
            || Ok(()),
            |chunk| {
                hasher.update(chunk);
                received += chunk.len() as u64;
                Ok(())
            },
            |_, _| {},
        )
        .unwrap();
        assert_eq!(received, size);
        let digest = hasher.finish();
        let mut actual = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(actual, "{byte:02x}");
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn version_comparison() {
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(is_newer("v0.2.1", "0.2.0"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("v1.0", "0.9.9"));
        assert!(!is_newer("v0.2.0", "0.2.0"));
        assert!(!is_newer("v0.1.9", "0.2.0"));
        assert!(!is_newer("garbage", "0.1.0"));
        assert_eq!(parse_version("v0.2.0-rc1"), vec![0, 2, 0]);
    }

    #[test]
    fn parses_release_asset_with_digest() {
        let json = r#"{
            "tag_name": "v0.2.0",
            "draft": false,
            "prerelease": false,
            "body": "notes",
            "assets": [
                {"name": "TorControl-portable.zip", "size": 123, "browser_download_url": "https://example.com/a.zip", "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                {"name": "TorControl-Setup-0.2.0.exe", "size": 456, "browser_download_url": "https://example.com/setup.exe", "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
            ]
        }"#;
        let info = parse_release_json(json, "0.1.0").unwrap().unwrap();
        assert_eq!(info.version, "0.2.0");
        assert_eq!(info.asset_name, "TorControl-Setup-0.2.0.exe");
        assert_eq!(info.download_url, "https://example.com/setup.exe");
        assert_eq!(info.size, 456);
        assert!(parse_release_json(json, "0.2.0").unwrap().is_none());
    }

    #[test]
    fn rejects_missing_digest_and_unsafe_asset_names() {
        let json = r#"{
            "tag_name": "v9.0.0",
            "assets": [
                {"name": "TorControl-Setup.exe", "size": 10, "browser_download_url": "https://example.com/s.exe"}
            ]
        }"#;
        assert!(parse_release_json(json, "0.1.0").is_err());
        assert_eq!(safe_asset_name("..\\..\\evil.exe"), "evil.exe");
        assert_eq!(safe_asset_name("setup.msi"), "TorControl-Setup.exe");
    }

    #[test]
    fn url_parsing() {
        assert_eq!(
            parse_url("https://api.github.com/repos/a/b/releases/latest").unwrap(),
            (
                true,
                "api.github.com".to_string(),
                443,
                "/repos/a/b/releases/latest".to_string()
            )
        );
        assert_eq!(
            parse_url("http://example.com:8080/file.exe").unwrap(),
            (false, "example.com".to_string(), 8080, "/file.exe".to_string())
        );
        assert!(parse_url("file:///c:/x.exe").is_err());
        assert!(parse_url("https://user:pass@example.com/x").is_err());
    }
}
