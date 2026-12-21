//! Best-effort egress IP probe.
//!
//! The app has no HTTP client of its own; this module opens a plain-HTTP request to a
//! text echo service through the active SOCKS5 egress (Tor or Psiphon) and parses the
//! returned address. Used only to label the status circle - failures are silent.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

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
    let text = String::from_utf8_lossy(&raw);
    let body = text.split("\r\n\r\n").nth(1)?;
    body.lines()
        .map(str::trim)
        .find(|line| line.parse::<Ipv4Addr>().is_ok())
        .map(str::to_string)
}
