//! Utility helpers (port of src/utils.c / utils.h).

use crate::config::{self, CONFIG_MAX_CLIENTS};
use crate::status;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI32, Ordering};

/// Worker ID for this process (0-based); SUPERVISOR_WORKER_ID (-1) for the
/// supervisor. Mirrors the C `worker_id` global.
pub const SUPERVISOR_WORKER_ID: i32 = -1;
pub static WORKER_ID: AtomicI32 = AtomicI32::new(SUPERVISOR_WORKER_ID);

pub fn set_worker_id(id: i32) {
    WORKER_ID.store(id, Ordering::SeqCst);
}

pub fn worker_id() -> i32 {
    WORKER_ID.load(Ordering::SeqCst)
}

pub const HTTP_URL_BUFFER_SIZE: usize = 2048;
pub const CONFIG_MAX_WORKERS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Fatal = 0, // Always shown
    Error = 1, // Critical failures that prevent functionality
    Warn = 2,  // Recoverable issues or unexpected conditions
    Info = 3,  // Important operational events (default verbosity)
    Debug = 4, // Detailed diagnostic information
}

/// Monotonic time in milliseconds.
pub fn get_time_ms() -> i64 {
    #[cfg(unix)]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) != 0 {
                if libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) != 0 {
                    return 0;
                }
            }
        }
        ts.tv_sec as i64 * 1000 + ts.tv_nsec as i64 / 1_000_000
    }
    #[cfg(not(unix))]
    {
        use std::time::Instant;
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let start = START.get_or_init(Instant::now);
        start.elapsed().as_millis() as i64
    }
}

/// Realtime (wall clock) time in milliseconds since the Unix epoch.
pub fn get_realtime_ms() -> i64 {
    #[cfg(unix)]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            if libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) != 0 {
                return 0;
            }
        }
        ts.tv_sec as i64 * 1000 + ts.tv_nsec as i64 / 1_000_000
    }
    #[cfg(not(unix))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// Logger. Shows the message if the current verbosity is above `level`.
/// Mirrors C logger(): "[Supervisor] "/"[Worker N] " prefix, 1 KiB clamp,
/// guaranteed trailing newline, stdout flush, ring-buffer capture.
pub fn logger(level: LogLevel, message: &str) {
    let current_level = status::effective_log_level();
    if current_level < level {
        return;
    }

    let prefix = match worker_id() {
        SUPERVISOR_WORKER_ID => "[Supervisor] ".to_string(),
        id => format!("[Worker {id}] "),
    };

    // Compose, clamped to a 1 KiB buffer like the C implementation.
    let mut buf = String::with_capacity(1024);
    buf.push_str(&prefix);
    buf.push_str(message);
    // Truncate at char boundary near 1020 bytes to mimic the fixed buffer.
    if buf.len() > 1020 {
        let mut cut = 1020;
        while cut > 0 && !buf.is_char_boundary(cut) {
            cut -= 1;
        }
        buf.truncate(cut);
    }
    if !buf.ends_with('\n') {
        buf.push('\n');
    }

    // Flush immediately: syslogd/journald timestamps drift otherwise.
    {
        use std::io::Write;
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        let _ = lock.write_all(buf.as_bytes());
        let _ = lock.flush();
    }

    status::add_log_entry(level, &buf);
}

/// Set socket receive buffer size (delegates to platform).
pub use crate::platform::set_socket_rcvbuf as utils_set_socket_rcvbuf;

/// Bind socket to upstream interface if configured.
pub fn bind_to_upstream_interface(fd: i32, ifname: Option<&str>) {
    if let Some(name) = ifname {
        if !name.is_empty() && crate::platform::platform_bind_to_device(fd, name) < 0 {
            logger(
                LogLevel::Error,
                &format!("Failed to bind to upstream interface {name}"),
            );
        }
    }
}

/// First configured name in order of priority, None if there is none.
fn first_ifname(names: &[&Option<String>]) -> Option<String> {
    for n in names {
        if let Some(s) = n {
            if !s.is_empty() {
                return Some(s.clone());
            }
        }
    }
    None
}

/// Priority: override_fcc > override > upstream_interface_fcc > upstream_interface
pub fn get_upstream_interface_for_fcc(
    r#override: Option<&str>,
    override_fcc: Option<&str>,
) -> Option<String> {
    let cfg = config::config();
    let o_fcc = override_fcc.filter(|s| !s.is_empty()).map(|s| s.to_string());
    let o = r#override.filter(|s| !s.is_empty()).map(|s| s.to_string());
    first_ifname(&[
        &o_fcc,
        &o,
        &Some(cfg.upstream_interface_fcc.clone()),
        &Some(cfg.upstream_interface.clone()),
    ])
}

/// Priority: override > upstream_interface_rtsp > upstream_interface
pub fn get_upstream_interface_for_rtsp(r#override: Option<&str>) -> Option<String> {
    let cfg = config::config();
    let o = r#override.filter(|s| !s.is_empty()).map(|s| s.to_string());
    first_ifname(&[
        &o,
        &Some(cfg.upstream_interface_rtsp.clone()),
        &Some(cfg.upstream_interface.clone()),
    ])
}

/// Priority: override > upstream_interface_multicast > upstream_interface
pub fn get_upstream_interface_for_multicast(r#override: Option<&str>) -> Option<String> {
    let cfg = config::config();
    let o = r#override.filter(|s| !s.is_empty()).map(|s| s.to_string());
    first_ifname(&[
        &o,
        &Some(cfg.upstream_interface_multicast.clone()),
        &Some(cfg.upstream_interface.clone()),
    ])
}

/// Priority: override > upstream_interface_http > upstream_interface
pub fn get_upstream_interface_for_http(r#override: Option<&str>) -> Option<String> {
    let cfg = config::config();
    let o = r#override.filter(|s| !s.is_empty()).map(|s| s.to_string());
    first_ifname(&[
        &o,
        &Some(cfg.upstream_interface_http.clone()),
        &Some(cfg.upstream_interface.clone()),
    ])
}

/// Get local IPv4 address for FCC packets (host byte order).
/// Uses the FCC upstream interface, else the first non-loopback IPv4 address.
pub fn get_local_ip_for_fcc(r#override: Option<&str>, override_fcc: Option<&str>) -> u32 {
    let ifname = get_upstream_interface_for_fcc(r#override, override_fcc);
    let interfaces = match if_addrs::get_if_addrs() {
        Ok(list) => list,
        Err(e) => {
            logger(LogLevel::Error, &format!("getifaddrs failed: {e}"));
            return 0;
        }
    };

    let mut local_ip: u32 = 0;

    // If specific interface is configured, get its IPv4 address
    if let Some(name) = &ifname {
        if !name.is_empty() {
            for ifa in &interfaces {
                if let IpAddr::V4(v4) = ifa.ip() {
                    if &ifa.name == name {
                        local_ip = u32::from(v4);
                        logger(
                            LogLevel::Debug,
                            &format!(
                                "FCC: Using local IP from interface {name}: {}.{}.{}.{}",
                                (local_ip >> 24) & 0xFF,
                                (local_ip >> 16) & 0xFF,
                                (local_ip >> 8) & 0xFF,
                                local_ip & 0xFF
                            ),
                        );
                        break;
                    }
                }
            }
        }
    }

    // Fallback: first non-loopback IPv4 address
    if local_ip == 0 {
        for ifa in &interfaces {
            if let IpAddr::V4(v4) = ifa.ip() {
                let ip = u32::from(v4);
                if (ip >> 24) != 127 {
                    local_ip = ip;
                    logger(
                        LogLevel::Debug,
                        &format!(
                            "FCC: Using first non-loopback IP from interface {}: {}.{}.{}.{}",
                            ifa.name,
                            (local_ip >> 24) & 0xFF,
                            (local_ip >> 16) & 0xFF,
                            (local_ip >> 8) & 0xFF,
                            local_ip & 0xFF
                        ),
                    );
                    break;
                }
            }
        }
    }

    if local_ip == 0 {
        logger(LogLevel::Warn, "FCC: Could not determine local IP address");
    }
    local_ip
}

/// Check if a host string is a bare IPv6 literal that needs brackets.
pub fn host_needs_brackets(host: &str) -> bool {
    !host.is_empty() && !host.starts_with('[') && host.contains(':')
}

/// Format a host for use inside a URL authority or Host header.
pub fn format_host_for_url(host: &str, out: &mut String) -> bool {
    if host.is_empty() {
        return false;
    }
    if host_needs_brackets(host) {
        out.push('[');
        out.push_str(host);
        out.push(']');
    } else {
        out.push_str(host);
    }
    true
}

/// Format a host[:port] authority; port omitted when equal to default_port.
pub fn format_host_port_for_url(host: &str, port: i32, default_port: i32, out: &mut String) -> bool {
    let mut bracketed = String::new();
    if !format_host_for_url(host, &mut bracketed) {
        return false;
    }
    out.push_str(&bracketed);
    if !(default_port > 0 && port == default_port) {
        out.push_str(&format!(":{port}"));
    }
    true
}

/// JSON-escape a string (same rules as the C implementation):
/// ", \\, \b, \f, \n, \r, \t; <,>,& become \u00XX; control bytes \u00XX.
pub fn json_escape_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for &b in value.as_bytes() {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            b'\x08' => out.push_str("\\b"),
            b'\x0c' => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b'<' => out.push_str("\\u003c"),
            b'>' => out.push_str("\\u003e"),
            b'&' => out.push_str("\\u0026"),
            0x00..=0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            _ => out.push(b as char),
        }
    }
    out
}

/// Parse a "host[:port]" string supporting "[IPv6]:port", bracketed and bare
/// IPv6 literals, hostnames, and IPv4. A bare string with more than one ':'
/// is treated as an IPv6 literal without port.
/// Returns (host_without_brackets, Option<port>).
pub fn parse_host_port(input: &str) -> Result<(String, Option<i32>), ()> {
    let mut port_str: Option<&str> = None;

    let host = if let Some(rest) = input.strip_prefix('[') {
        let closing = rest.find(']').ok_or(())?;
        let host = &rest[..closing];
        if host.is_empty() {
            return Err(());
        }
        let after = &rest[closing + 1..];
        if let Some(p) = after.strip_prefix(':') {
            port_str = Some(p);
        } else if !after.is_empty() {
            return Err(());
        }
        host.to_string()
    } else if let Some(first_colon) = input.find(':') {
        if input[first_colon + 1..].contains(':') {
            // Multiple colons: bare IPv6 literal without port
            input.to_string()
        } else {
            let host = &input[..first_colon];
            if host.is_empty() {
                return Err(());
            }
            port_str = Some(&input[first_colon + 1..]);
            host.to_string()
        }
    } else {
        if input.is_empty() {
            return Err(());
        }
        input.to_string()
    };

    let mut port: Option<i32> = None;
    if let Some(p) = port_str {
        if !p.is_empty() {
            let parsed: i64 = p.parse().map_err(|_| ())?;
            if parsed <= 0 || parsed > 65535 {
                return Err(());
            }
            port = Some(parsed as i32);
        }
    }

    Ok((host, port))
}

fn url_match_pct_escape(b: &[u8], hi: u8, lo: u8) -> bool {
    b.len() >= 3
        && b[0] == b'%'
        && b[1] == hi
        && (b[2] == lo || b[2] == lo + (b'a' - b'A'))
}

/// Normalize a percent-encoded bracketed IPv6 authority in place.
/// Returns: Some(new_authority) if normalized, None if nothing to do,
/// Err if malformed.
pub fn url_normalize_encoded_ipv6_authority(authority: &str) -> Result<Option<String>, ()> {
    // Host part after any userinfo, before first '/', '?' or '#'
    let authority_end = authority
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(authority.len());
    let authority_slice = &authority[..authority_end];
    let host = match authority_slice.rfind('@') {
        Some(at) => &authority_slice[at + 1..],
        None => authority_slice,
    };
    let host_bytes = host.as_bytes();
    if host_bytes.len() < 3 || !url_match_pct_escape(host_bytes, b'5', b'B') {
        return Ok(None);
    }

    let mut decoded = Vec::with_capacity(host_bytes.len());
    let mut i = 0;
    while i < host_bytes.len() {
        let b = &host_bytes[i..];
        let c: u8 = if url_match_pct_escape(b, b'5', b'B') {
            i += 3;
            b'['
        } else if url_match_pct_escape(b, b'5', b'D') {
            i += 3;
            b']'
        } else if url_match_pct_escape(b, b'3', b'A') {
            i += 3;
            b':'
        } else {
            let c = b[0];
            i += 1;
            c
        };
        decoded.push(c);
    }
    let decoded_str = String::from_utf8_lossy(&decoded).into_owned();

    // Validate "[IPv6]" with an optional ":port" suffix
    let closing = decoded_str
        .find(']')
        .ok_or(())?;
    if closing == 1 {
        return Err(());
    }
    let addr = &decoded_str[1..closing];
    if addr.contains('[') {
        return Err(());
    }
    // inet_pton(AF_INET6) validation
    {
        let mut probe = String::new();
        format_host_for_url(addr, &mut probe);
        let probe = probe.trim_start_matches('[').trim_end_matches(']');
        match probe.parse::<std::net::Ipv6Addr>() {
            Ok(_) => {}
            Err(_) => return Err(()),
        }
    }
    let after = &decoded_str[closing + 1..];
    if let Some(p) = after.strip_prefix(':') {
        if p.is_empty() || !p.as_bytes()[0].is_ascii_digit() {
            return Err(());
        }
        let port: i64 = p.parse().map_err(|_| ())?;
        if port <= 0 || port > 65535 {
            return Err(());
        }
    } else if !after.is_empty() {
        return Err(());
    }

    // Rebuild: authority prefix (before host) + decoded host + rest
    let host_offset = authority_slice.len() - host.len();
    let mut result = String::with_capacity(authority.len() + decoded_str.len());
    result.push_str(&authority[..host_offset]);
    result.push_str(&decoded_str);
    result.push_str(&authority[authority_end..]);
    Ok(Some(result))
}

/// Format an IP address from a socket address in numeric form.
pub fn sockaddr_format_ip(addr: &std::net::SocketAddr) -> String {
    addr.ip().to_string()
}

/// Build base URL for proxy based on request headers and config.
/// Priority: XFF headers (if enabled) > Host header > get_server_address().
/// When use-relative-path-in-m3u is enabled, returns a root-relative base path.
pub fn build_proxy_base_url(
    host_header: Option<&str>,
    x_forwarded_host: Option<&str>,
    x_forwarded_proto: Option<&str>,
) -> Option<String> {
    let cfg = config::config();

    if cfg.use_relative_path_in_m3u {
        let prefix: &str = if cfg.app_path_prefix.is_empty() {
            ""
        } else {
            &cfg.app_path_prefix
        };
        return Some(format!("{prefix}/"));
    }

    // Extract protocol from config.hostname if configured
    let mut proto = "http".to_string();
    if let Some(hostname) = &cfg.hostname {
        if !hostname.is_empty() {
            if let Ok((protocol, _, _, _)) = crate::http::parse_url_components(hostname) {
                if !protocol.is_empty() {
                    proto = protocol;
                }
            }
        }
    }

    let mut host: Option<&str> = None;
    let xff_host = x_forwarded_host.filter(|h| !h.is_empty());
    let xff_proto = x_forwarded_proto.filter(|p| !p.is_empty());
    if cfg.xff {
        if let Some(xh) = xff_host {
            host = Some(xh);
            if let Some(xp) = xff_proto {
                proto = xp.to_string();
            }
        } else if let Some(hh) = host_header.filter(|h| !h.is_empty()) {
            host = Some(hh);
            if let Some(xp) = xff_proto {
                proto = xp.to_string();
            }
        }
    } else if let Some(hh) = host_header.filter(|h| !h.is_empty()) {
        host = Some(hh);
    }

    if let Some(host_str) = host {
        // Normalize host: a bare IPv6 literal (no brackets) must be bracketed.
        let normalized_host;
        let host_val = if !host_str.starts_with('[') {
            if let Some(first_colon) = host_str.find(':') {
                if host_str[first_colon + 1..].contains(':') {
                    normalized_host = format_host_for_url(host_str, &mut String::new())
                        .then(|| {
                            let mut s = String::new();
                            let _ = format_host_for_url(host_str, &mut s);
                            s
                        })
                        .unwrap_or_else(|| host_str.to_string());
                    normalized_host.as_str()
                } else {
                    host_str
                }
            } else {
                host_str
            }
        } else {
            host_str
        };

        let prefix: &str = if cfg.app_path_prefix.is_empty() {
            ""
        } else {
            &cfg.app_path_prefix
        };
        Some(format!("{proto}://{host_val}{prefix}/"))
    } else {
        crate::m3u::get_server_address()
    }
}

pub const CONFIG_MAX_CLIENTS_VALUE: usize = CONFIG_MAX_CLIENTS;
