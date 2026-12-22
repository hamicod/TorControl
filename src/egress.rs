//! Best-effort egress IP probe and latency measurement.
//!
//! The app has no HTTP client of its own; this module opens a plain-HTTP request to a
//! text echo service through the active egress (Tor, Psiphon or the home-IP proxy) and
//! parses the returned address. Used only to label the status circle - failures are silent.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::settings::{resolve_home_proxy, Settings};

/// Echo services tried in order (plain HTTP, text/plain body with the address).
const ECHO_HOSTS: &[&str] = &["checkip.amazonaws.com", "ifconfig.me", "icanhazip.com"];

/// Returns the public IP as seen by an echo service reached through `socks_port`.
pub fn probe_ip(socks_port: u16, timeout: Duration) -> Option<String> {
    for host in ECHO_HOSTS {
        if let Some(ip) = fetch_ip(socks_port, host, timeout) {
            return Some(ip);
        }
    }
    None
}

fn fetch_ip(socks_port: u16, host: &str, timeout: Duration) -> Option<String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    let mut stream = crate::tor::socks_connect(addr, host, 80, timeout).ok()?;
    let request = format!(
        "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: TorControl\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut raw = Vec::new();
    (&mut stream).take(16 * 1024).read_to_end(&mut raw).ok()?;
    parse_body_ip(&raw)
}

fn parse_body_ip(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let body = text.split("\r\n\r\n").nth(1)?;
    body.lines()
        .map(str::trim)
        .find(|line| line.parse::<Ipv4Addr>().is_ok())
        .map(str::to_string)
}

/// The home-IP proxy endpoint (residential proxy), with authentication details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxySpec {
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
}

impl ProxySpec {
    pub fn from_settings(s: &Settings) -> Option<Self> {
        let home = resolve_home_proxy(s)?;
        Some(Self {
            kind: home.kind,
            host: home.host,
            port: home.port,
            user: home.user,
            pass: home.pass,
        })
    }

    fn display(&self) -> String {
        format!("{}://{}:{}", self.kind, self.host, self.port)
    }
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn connect_proxy(spec: &ProxySpec, timeout: Duration) -> io::Result<TcpStream> {
    let target = format!("{}:{}", spec.host, spec.port);
    let addr = target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "proxy host did not resolve"))?;
    let stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Opens a TCP tunnel to `host:port` through the given proxy (SOCKS5 or HTTP CONNECT,
/// with optional username/password authentication).
pub fn open_via_proxy(
    spec: &ProxySpec,
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut stream = connect_proxy(spec, timeout)?;
    if spec.kind == "http" {
        let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if !spec.user.is_empty() {
            req.push_str(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64(format!("{}:{}", spec.user, spec.pass).as_bytes())
            ));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes())?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
            stream.read_exact(&mut byte)?;
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        let ok = head.starts_with("HTTP/1.")
            && head.split_whitespace().nth(1).map_or(false, |code| code == "200");
        if !ok {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "HTTP proxy refused CONNECT ({}): {}",
                    spec.display(),
                    head.lines().next().unwrap_or("")
                ),
            ));
        }
        return Ok(stream);
    }
    // SOCKS5 greeting: offer "no auth" and, with credentials, "username/password".
    let methods: &[u8] = if spec.user.is_empty() {
        &[0x05, 0x01, 0x00]
    } else {
        &[0x05, 0x02, 0x00, 0x02]
    };
    stream.write_all(methods)?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply)?;
    if reply[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a SOCKS5 proxy", spec.display()),
        ));
    }
    match reply[1] {
        0x00 => {}
        0x02 if !spec.user.is_empty() => {
            let (u, p) = (spec.user.as_bytes(), spec.pass.as_bytes());
            let mut auth = vec![0x01, u.len() as u8];
            auth.extend_from_slice(u);
            auth.push(p.len() as u8);
            auth.extend_from_slice(p);
            stream.write_all(&auth)?;
            let mut r = [0u8; 2];
            stream.read_exact(&mut r)?;
            if r[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 authentication rejected (check username/password)",
                ));
            }
        }
        method => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SOCKS5 proxy rejected the offered auth method ({method:#04x})"),
            ))
        }
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 connect to {host}:{port} failed ({:#04x})", head[1]),
        ));
    }
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip)?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip)?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip)?;
        }
        _ => {}
    }
    Ok(stream)
}

/// Public IP as seen when leaving through the home-IP proxy.
pub fn probe_ip_via_proxy(spec: &ProxySpec, timeout: Duration) -> Option<String> {
    for host in ECHO_HOSTS {
        let Ok(mut stream) = open_via_proxy(spec, host, 80, timeout) else {
            continue;
        };
        let request =
            format!("GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: TorControl\r\nConnection: close\r\n\r\n");
        if stream.write_all(request.as_bytes()).is_err() {
            continue;
        }
        let mut raw = Vec::new();
        if (&mut stream).take(16 * 1024).read_to_end(&mut raw).is_err() {
            continue;
        }
        if let Some(ip) = parse_body_ip(&raw) {
            return Some(ip);
        }
    }
    None
}

/// Round-trip latency in milliseconds through the home-IP proxy (TCP connect + tunnel).
pub fn latency_via_proxy(spec: &ProxySpec, timeout: Duration) -> Option<f64> {
    let started = Instant::now();
    let stream = open_via_proxy(spec, "1.1.1.1", 80, timeout).ok()?;
    drop(stream);
    Some(started.elapsed().as_secs_f64() * 1000.0)
}
