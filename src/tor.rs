//! Tor process discovery, ownership-safe launching, control-port status and graceful shutdown.
//!
//! Design notes:
//! - The existing Tor installation is always started with `-f <torrc>`.
//! - A launched Tor additionally receives a private control port with cookie authentication so the
//!   app can read the real bootstrap progress (`GETINFO status/bootstrap-phase`) and ask Tor to
//!   exit cleanly (`SIGNAL SHUTDOWN`). No forced process termination is ever used.
//! - Ownership is recorded in `state.json` (PID + control port + cookie path). A Tor process that
//!   the app did not launch is treated as external: it is shown, but never stopped.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Prevents a console window from flashing when Tor is launched from the GUI app.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// ---------------------------------------------------------------------------------------------
// Configuration helpers
// ---------------------------------------------------------------------------------------------

/// Extracts the first explicit `SocksPort` TCP port from a torrc file, if present.
pub fn parse_socks_port(torrc: &Path) -> Option<u16> {
    let text = fs::read_to_string(torrc).ok()?;
    let mut found = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        if !key.eq_ignore_ascii_case("SocksPort") {
            continue;
        }
        let Some(value) = parts.next() else { continue };
        // Accept "9050", "127.0.0.1:9050", "[::1]:9050". Skip "auto", "unix:...", "0".
        let port_text = value.rsplit(':').next().unwrap_or(value);
        if let Ok(port) = port_text.parse::<u16>() {
            if port != 0 {
                found = Some(port);
                break;
            }
        }
    }
    found
}

/// Finds a free localhost TCP port for Tor's control connection.
pub fn find_free_port() -> Result<u16, String> {
    let listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();
    Ok(port)
}

// ---------------------------------------------------------------------------------------------
// Process inspection
// ---------------------------------------------------------------------------------------------

fn snapshot_processes() -> Vec<(u32, String)> {
    let mut processes = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
            return processes;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                processes.push((entry.th32ProcessID, name));
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
    processes
}

/// Full image path of a running process, or `None` if the process does not exist / is inaccessible.
pub fn process_image(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buffer = vec![0u16; 32 * 1024];
        let mut len = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(
            &buffer[..len as usize],
        )))
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

/// True if `pid` is alive and its image is the configured Tor executable.
pub fn pid_matches_exe(pid: u32, exe: &Path) -> bool {
    match process_image(pid) {
        Some(image) => same_path(&image, exe),
        None => false,
    }
}

/// PIDs of running processes started from the configured Tor executable.
pub fn find_processes_by_exe(exe: &Path) -> Vec<u32> {
    let file_name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tor.exe");
    let mut pids = Vec::new();
    for (pid, name) in snapshot_processes() {
        if pid == 0 || !name.eq_ignore_ascii_case(file_name) {
            continue;
        }
        if pid_matches_exe(pid, exe) {
            pids.push(pid);
        }
    }
    pids
}

// ---------------------------------------------------------------------------------------------
// Launching Tor
// ---------------------------------------------------------------------------------------------

/// Launches Tor with the required `-f <torrc>` plus a private authenticated control port.
pub fn spawn_tor(
    exe: &Path,
    torrc: &Path,
    control_port: u16,
    cookie_path: &Path,
    log_file: &Path,
) -> Result<Child, String> {
    if !exe.is_file() {
        return Err(format!("Tor executable not found: {}", exe.display()));
    }
    if !torrc.is_file() {
        return Err(format!("Tor configuration not found: {}", torrc.display()));
    }
    if let Some(parent) = cookie_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    if let Some(parent) = log_file.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    // A leftover cookie from an earlier run must never be mistaken for this process's cookie.
    let _ = fs::remove_file(cookie_path);
    // Forward slashes keep the path valid for Tor's option parser; the whole value is passed as
    // one command-line argument so spaces need no torrc quoting.
    let log_value = format!(
        "notice file {}",
        log_file.to_string_lossy().replace('\\', "/")
    );

    Command::new(exe)
        .arg("-f")
        .arg(torrc)
        .arg("--ControlPort")
        .arg(format!("127.0.0.1:{control_port}"))
        .arg("--CookieAuthentication")
        .arg("1")
        .arg("--CookieAuthFile")
        .arg(cookie_path)
        .arg("--Log")
        .arg(log_value)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("failed to launch Tor: {e}"))
}

// ---------------------------------------------------------------------------------------------
// Tor control protocol
// ---------------------------------------------------------------------------------------------

struct ControlClient {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl ControlClient {
    fn connect(port: u16, cookie_path: &Path, timeout: Duration) -> Result<Self, String> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| format!("control port 127.0.0.1:{port} unreachable: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_nodelay(true);

        let cookie = fs::read(cookie_path).map_err(|e| {
            format!(
                "cannot read control cookie {}: {e}",
                cookie_path.display()
            )
        })?;
        if cookie.is_empty() {
            return Err("Tor control cookie is empty".to_string());
        }
        let hex: String = cookie.iter().map(|b| format!("{b:02x}")).collect();

        let mut client = Self {
            stream,
            buffer: Vec::new(),
        };
        client.command(&format!("AUTHENTICATE {hex}"))?;
        Ok(client)
    }

    fn read_line(&mut self) -> Result<String, String> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buffer.drain(..=pos).collect();
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if self.buffer.len() > 64 * 1024 {
                return Err("control reply line too long".to_string());
            }
            let mut chunk = [0u8; 1024];
            let n = self
                .stream
                .read(&mut chunk)
                .map_err(|e| format!("control read failed: {e}"))?;
            if n == 0 {
                return Err("control connection closed".to_string());
            }
            self.buffer.extend_from_slice(&chunk[..n]);
        }
    }

    fn command(&mut self, command: &str) -> Result<Vec<String>, String> {
        self.stream
            .write_all(command.as_bytes())
            .and_then(|_| self.stream.write_all(b"\r\n"))
            .and_then(|_| self.stream.flush())
            .map_err(|e| format!("control write failed: {e}"))?;
        self.read_reply()
    }

    /// Reads a complete Tor control reply (possibly multi-line) and returns the payload lines.
    fn read_reply(&mut self) -> Result<Vec<String>, String> {
        let mut lines = Vec::new();
        loop {
            let line = self.read_line()?;
            if line.len() < 4 {
                return Err(format!("malformed control reply: {line:?}"));
            }
            let (code_text, rest) = line.split_at(3);
            let code: u16 = code_text
                .parse()
                .map_err(|_| format!("malformed control reply: {line:?}"))?;
            let mut chars = rest.chars();
            let separator = chars
                .next()
                .ok_or_else(|| format!("malformed control reply: {line:?}"))?;
            let body = chars.as_str().to_string();
            match separator {
                ' ' => {
                    if (200..300).contains(&code) {
                        lines.push(body);
                        return Ok(lines);
                    }
                    return Err(format!("Tor control error {code}: {body}"));
                }
                '-' | '+' => lines.push(body),
                _ => return Err(format!("malformed control reply: {line:?}")),
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct BootstrapInfo {
    pub progress: u8,
    /// Raw `TAG=...` value, kept for diagnostics and tests.
    #[allow(dead_code)]
    pub tag: String,
    /// Raw `SUMMARY="..."` value, kept for diagnostics and tests.
    #[allow(dead_code)]
    pub summary: String,
}

/// Asks Tor for its current bootstrap phase over the authenticated control port.
pub fn query_bootstrap(
    control_port: u16,
    cookie_path: &Path,
    timeout: Duration,
) -> Result<BootstrapInfo, String> {
    let mut client = ControlClient::connect(control_port, cookie_path, timeout)?;
    let lines = client.command("GETINFO status/bootstrap-phase")?;
    let payload = lines
        .iter()
        .find_map(|line| line.strip_prefix("status/bootstrap-phase="))
        .unwrap_or("");
    Ok(parse_bootstrap(payload))
}

fn parse_bootstrap(payload: &str) -> BootstrapInfo {
    let progress = payload
        .split_whitespace()
        .find_map(|token| token.strip_prefix("PROGRESS="))
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or(0);
    let tag = payload
        .split_whitespace()
        .find_map(|token| token.strip_prefix("TAG="))
        .unwrap_or("")
        .to_string();
    let summary = payload
        .split_once("SUMMARY=")
        .map(|(_, rest)| rest.trim().trim_matches('"').to_string())
        .unwrap_or_default();
    BootstrapInfo {
        progress,
        tag,
        summary,
    }
}

/// Asks Tor's GeoIP database for the two-letter country code of `ip` (lowercase, e.g. "us").
/// Returns `None` when the control port is unreachable or the address is not in the database.
pub fn query_country(
    control_port: u16,
    cookie_path: &Path,
    ip: &str,
    timeout: Duration,
) -> Option<String> {
    let mut client = ControlClient::connect(control_port, cookie_path, timeout).ok()?;
    let lines = client.command(&format!("GETINFO ip-to-country/{ip}")).ok()?;
    let prefix = format!("ip-to-country/{ip}=");
    lines
        .iter()
        .find_map(|line| line.strip_prefix(&prefix))
        .map(|cc| cc.trim().to_lowercase())
        .filter(|cc| cc.len() == 2 && cc != "??")
}

/// Sends `SIGNAL SHUTDOWN` so Tor exits on its own. Returns an error if Tor cannot be reached.
pub fn request_shutdown(
    control_port: u16,
    cookie_path: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let mut client = ControlClient::connect(control_port, cookie_path, timeout)?;
    client.command("SIGNAL SHUTDOWN")?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// SOCKS5 client helpers (used for readiness probes and by the local HTTP bridge)
// ---------------------------------------------------------------------------------------------

/// Cheap liveness probe: completes a SOCKS5 "no authentication" greeting with the endpoint.
pub fn socks_handshake(socks_port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    matches!(stream.read_exact(&mut reply), Ok(())) && reply == [0x05, 0x00]
}

fn socks_reply_text(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

/// Opens a TCP tunnel through the SOCKS5 proxy at `socks_addr` to `host:port`.
///
/// Host names are always sent to the proxy as domain names (ATYP 3) so the destination DNS is
/// resolved by the proxy (Tor), never locally. IP literals use the matching ATYP.
pub fn socks_connect(
    socks_addr: SocketAddr,
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&socks_addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let _ = stream.set_nodelay(true);

    // Greeting: SOCKS5, one method, "no authentication".
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting[0] != 0x05 || greeting[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SOCKS5 proxy rejected the no-auth method ({greeting:02x?})"),
        ));
    }

    // CONNECT request.
    let mut request = Vec::with_capacity(32);
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(v4) = bare.parse::<Ipv4Addr>() {
        request.push(0x01);
        request.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = bare.parse::<Ipv6Addr>() {
        request.push(0x04);
        request.extend_from_slice(&v6.octets());
    } else {
        let bytes = bare.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination host name is empty or too long",
            ));
        }
        request.push(0x03);
        request.push(bytes.len() as u8);
        request.extend_from_slice(bytes);
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;

    // Reply: VER REP RSV ATYP BND.ADDR BND.PORT
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 reply version",
        ));
    }
    if head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 connect failed: {}", socks_reply_text(head[1])),
        ));
    }
    let address_len = match head[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            len[0] as usize
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 reply address type",
            ))
        }
    };
    let mut remainder = vec![0u8; address_len + 2];
    stream.read_exact(&mut remainder)?;

    // The tunnel is now a transparent byte stream.
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

/// Readiness probe for a Tor process we do not own (no control port): verify that the SOCKS5
/// endpoint can actually establish a circuit. Only the SOCKS CONNECT is performed; no payload is
/// sent to the destination.
pub fn socks_probe_ready(socks_port: u16, timeout: Duration) -> bool {
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    match socks_connect(socks_addr, "check.torproject.org", 443, timeout) {
        Ok(stream) => {
            let _ = stream.shutdown(Shutdown::Both);
            true
        }
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------------------------
// Socket-owner verification (used to prove which process is the configured external Tor)
// ---------------------------------------------------------------------------------------------

/// Returns the owning PIDs of IPv4 TCP sockets currently LISTENing on `port`.
pub fn pids_listening_on(port: u16) -> Vec<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    const AF_INET: u32 = 2;
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
    }
    if size < 4 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    let code = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if code != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    unsafe {
        let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let base = buf.as_ptr().add(4);
        for i in 0..count {
            let row_ptr = base.add(i * row_size) as *const MIB_TCPROW_OWNER_PID;
            if 4 + (i + 1) * row_size > buf.len() {
                break;
            }
            let row = std::ptr::read_unaligned(row_ptr);
            let local_port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
            if local_port == port {
                out.push(row.dwOwningPid);
            }
        }
    }
    out
}

/// Counts distinct remote IPv4 hosts with an ESTABLISHED TCP connection to `port` on this
/// machine, ignoring loopback, unspecified and this machine's own LAN address. Used to show how
/// many devices are currently using LAN sharing.
pub fn count_share_clients(port: u16, local_ip: Option<&str>) -> usize {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL};
    if port == 0 {
        return 0;
    }
    const AF_INET: u32 = 2;
    let mut size: u32 = 0;
    unsafe {
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size < 4 {
        return 0;
    }
    let mut buf = vec![0u8; size as usize];
    let code = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if code != 0 {
        return 0;
    }
    count_share_clients_in_table(&buf, port, local_ip.and_then(|ip| ip.parse().ok()))
}

fn count_share_clients_in_table(buf: &[u8], port: u16, local_ip: Option<std::net::Ipv4Addr>) -> usize {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB,
    };
    if buf.len() < 4 {
        return 0;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let base = buf.as_ptr() as usize + 4;
    let end = buf.as_ptr() as usize + buf.len();
    let mut remotes = std::collections::HashSet::new();
    for i in 0..count {
        let row_start = base + i * row_size;
        if row_start + row_size > end {
            break;
        }
        let row = unsafe { std::ptr::read_unaligned(row_start as *const MIB_TCPROW_OWNER_PID) };
        let local_port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
        if local_port != port || row.dwState != MIB_TCP_STATE_ESTAB as u32 {
            continue;
        }
        // Addresses are stored in network byte order in memory; `to_ne_bytes` reads those
        // bytes back in the same order.
        let remote = std::net::Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
        if remote.is_loopback()
            || remote.is_unspecified()
            || local_ip.map_or(false, |own| own == remote)
        {
            continue;
        }
        remotes.insert(remote);
    }
    remotes.len()
}

/// Force-terminates a PID. Only used for an external Tor process that was verified to be the
/// configured tor.exe and the owner of the configured SOCKS port (no control channel exists for
/// an externally launched Tor).
pub fn terminate_verified_pid(pid: u32) -> bool {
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

#[cfg(test)]
mod tests {
    use super::count_share_clients_in_table;
    use std::net::Ipv4Addr;
    use windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID;

    fn row(state: u32, port: u16, remote: Ipv4Addr) -> MIB_TCPROW_OWNER_PID {
        MIB_TCPROW_OWNER_PID {
            dwState: state,
            dwLocalAddr: 0,
            dwLocalPort: (port.to_be() as u32) & 0xffff,
            dwRemoteAddr: u32::from_ne_bytes(remote.octets()),
            dwRemotePort: 0,
            dwOwningPid: 42,
        }
    }

    fn table(rows: &[MIB_TCPROW_OWNER_PID]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(rows.len() as u32).to_ne_bytes());
        let bytes = unsafe {
            std::slice::from_raw_parts(
                rows.as_ptr() as *const u8,
                rows.len() * std::mem::size_of::<MIB_TCPROW_OWNER_PID>(),
            )
        };
        buf.extend_from_slice(bytes);
        buf
    }

    #[test]
    fn counts_distinct_established_remote_hosts_per_port() {
        const ESTAB: u32 = 5;
        const TIME_WAIT: u32 = 8;
        let own = Ipv4Addr::new(192, 168, 1, 10);
        let rows = [
            row(ESTAB, 19075, Ipv4Addr::new(192, 168, 1, 50)),
            // Same device, second browser connection: counted once.
            row(ESTAB, 19075, Ipv4Addr::new(192, 168, 1, 50)),
            row(ESTAB, 19075, Ipv4Addr::new(192, 168, 1, 51)),
            // Loopback, own address and unspecified are not remote devices.
            row(ESTAB, 19075, Ipv4Addr::LOCALHOST),
            row(ESTAB, 19075, own),
            row(ESTAB, 19075, Ipv4Addr::UNSPECIFIED),
            // Other ports and non-established connections are ignored.
            row(ESTAB, 19080, Ipv4Addr::new(192, 168, 1, 52)),
            row(TIME_WAIT, 19075, Ipv4Addr::new(192, 168, 1, 53)),
        ];
        let buf = table(&rows);
        assert_eq!(count_share_clients_in_table(&buf, 19075, Some(own)), 2);
        assert_eq!(count_share_clients_in_table(&buf, 19080, Some(own)), 1);
        assert_eq!(count_share_clients_in_table(&buf, 19999, Some(own)), 0);
        // A table truncated after the first row must not panic or over-count.
        let one_row = 4 + std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        assert_eq!(count_share_clients_in_table(&buf[..one_row], 19075, Some(own)), 1);
        assert_eq!(count_share_clients_in_table(&buf[..3], 19075, Some(own)), 0);
    }
}
