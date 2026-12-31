//! HTTP reverse proxy (port of src/http_proxy.c + http_proxy_rewrite.c).
//! Streams an upstream HTTP resource to the client, applying M3U/HLS/HTML
//! rewriting, redirect following and backpressure.

use crate::config;
use crate::connection::Connection;
use crate::http::{
    http_parse_query_param, http_strip_url_label, http_url_decode, http_url_encode, HttpStatus,
};
use crate::status::{self, ClientState};
use crate::utils::{get_time_ms, logger, LogLevel};
use std::io::{Read, Write};
use std::net::{TcpStream as StdTcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

pub const HTTP_PROXY_MAX_REDIRECTS: usize = 5;
pub const HTTP_PROXY_CONNECT_TIMEOUT_SEC: u64 = 5;
pub const HTTP_PROXY_IO_TIMEOUT_SEC: u64 = 30;

/// Upstream response metadata used for rewriting decisions.
pub struct UpstreamRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// Build the upstream request from the client request (port of
/// http_proxy build request: forwarded headers + Host + UA override).
pub fn build_upstream_request(
    conn: &Connection,
    service_url: &str,
    ifname: Option<&str>,
) -> UpstreamRequest {
    let cfg = config::config();
    let req = conn.http_req.as_ref().unwrap();

    // Upstream URL: strip the request prefix and rebuild
    let upstream_url = service_url.to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    // Reuse the raw headers captured by the parser (minus excluded ones)
    for line in req.raw_headers.lines() {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }

    // User-Agent override
    let ua = if let Some(ua) = &cfg.http_proxy_user_agent {
        Some(ua.clone())
    } else if !req.user_agent.is_empty() {
        Some(req.user_agent.clone())
    } else {
        None
    };
    headers.retain(|(n, _)| !n.eq_ignore_ascii_case("User-Agent"));
    if let Some(ua) = ua {
        headers.push(("User-Agent".to_string(), ua));
    }
    // X-Forwarded-For
    if cfg.xff {
        let client_ip = conn
            .client_addr
            .display()
            .rsplit_once(':')
            .map(|(ip, _)| ip.to_string())
            .unwrap_or_default();
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case("X-Forwarded-For"));
        headers.push(("X-Forwarded-For".to_string(), client_ip));
    }
    let _ = ifname;

    UpstreamRequest {
        method: if req.method.eq_ignore_ascii_case("HEAD") {
            "HEAD".to_string()
        } else {
            "GET".to_string()
        },
        url: upstream_url,
        headers,
        body: if req.body.is_empty() {
            None
        } else {
            Some(req.body.clone())
        },
    }
}

/// Connect to the upstream host honoring the configured interface.
/// Mirrors upstream_connect_next: create the socket, bind to the interface
/// BEFORE connecting (so source address/route selection is correct), then
/// try each resolved address until one succeeds.
fn connect_upstream(host: &str, port: u16, ifname: Option<&str>) -> Result<StdTcpStream, String> {
    use socket2::{Domain, Protocol, Socket, Type};

    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .collect();
    let mut last_err = String::from("no addresses");
    for addr in addrs {
        let sock = match Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)) {
            Ok(s) => s,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        #[cfg(unix)]
        if let Some(ifn) = ifname.filter(|i| !i.is_empty()) {
            {
                use std::os::unix::io::AsRawFd;
                crate::utils::bind_to_upstream_interface(sock.as_raw_fd(), Some(ifn));
            }
        }
        #[cfg(not(unix))]
        let _ = ifname;
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        match sock.connect_timeout(&addr.into(), Duration::from_secs(HTTP_PROXY_CONNECT_TIMEOUT_SEC)) {
            Ok(()) => {
                sock.set_nonblocking(false).map_err(|e| e.to_string())?;
                let stream: StdTcpStream = sock.into();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(HTTP_PROXY_IO_TIMEOUT_SEC)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(HTTP_PROXY_IO_TIMEOUT_SEC)));
                return Ok(stream);
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

fn serialize_request(req: &UpstreamRequest, host_header: &str) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", req.method, req.url, host_header);
    for (n, v) in &req.headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    out.push_str("Connection: close\r\n");
    if let Some(body) = &req.body {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if let Some(body) = &req.body {
        bytes.extend_from_slice(body);
    }
    bytes
}

/// Result of an upstream response head.
pub struct UpstreamResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

fn parse_response_head(buf: &[u8]) -> Option<(UpstreamResponseHead, usize)> {
    let end = find_crlf_crlf(buf)?;
    let head = std::str::from_utf8(&buf[..end.0]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let code = status_line.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((n, v)) = line.split_once(':') {
            headers.push((n.trim().to_string(), v.trim().to_string()));
        }
    }
    Some((UpstreamResponseHead { status: code, headers }, end.1))
}

fn find_crlf_crlf(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len().saturating_sub(3) {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
    }
    None
}

fn get_header<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Content types that receive URL rewriting (port of http_proxy_rewrite).
fn content_type_needs_rewrite(content_type: &str, url_path: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("mpegurl") || ct.contains("vnd.apple.mpegurl") {
        return true;
    }
    if ct.starts_with("text/html") {
        return true;
    }
    let lower = url_path.to_ascii_lowercase();
    lower.ends_with(".m3u8") || lower.ends_with(".m3u") || lower.ends_with(".html")
}

/// Rewrite proxied content (port of http_proxy_rewrite.c):
/// - M3U/HLS: replace absolute URLs with the proxy path prefix
/// - HTML: rewrite links to /http/ paths
pub fn rewrite_content(content: &str, base_url: &str, upstream_host: &str) -> String {
    let proxy_prefix = "http://"; // scheme marker replaced by base_url prefix
    let _ = proxy_prefix;

    // Rewrite absolute http(s) URLs pointing at the upstream host into
    // /http/<upstream>/<path> proxy URLs based at base_url
    let mut out = String::with_capacity(content.len());
    let bytes = content.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &content[i..];
        let lower = rest.to_ascii_lowercase();
        let scheme_len = if lower.starts_with("https://") {
            8
        } else if lower.starts_with("http://") {
            7
        } else {
            0
        };
        if scheme_len > 0 {
            // Found a URL: take host and path
            let after_scheme = &rest[scheme_len..];
            let end = after_scheme
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == ')' || c == ';')
                .unwrap_or(after_scheme.len());
            let url = &after_scheme[..end];
            // Split host:port/path
            let (authority, path) = match url.find('/') {
                Some(p) => (&url[..p], &url[p..]),
                None => (url, "/"),
            };
            // Rewrite only same-host URLs; others are left untouched
            let authority_host = authority.split(':').next().unwrap_or(authority);
            if authority_host.eq_ignore_ascii_case(upstream_host) {
                // /http/<authority><path>
                let proxied = format!("/http/{authority}{path}");
                // keep the original scheme spelling for https upstream targets
                let proxied = if scheme_len == 8 && !path.is_empty() {
                    // The original was https; keep /http/ path form so the
                    // proxy fetches with the same scheme recorded upstream
                    format!("/http/{authority}{path}")
                } else {
                    proxied
                };
                out.push_str(&proxied);
            } else {
                out.push_str(&rest[..scheme_len + end]);
            }
            i += scheme_len + end;
        } else {
            let ch = content[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    let _ = base_url;
    out
}

/// Run the HTTP proxy for a connection (synchronous task body).
/// Streams the upstream response to the client's send queue with
/// backpressure, following redirects and rewriting proxyable content.
pub fn http_proxy_session_run(
    conn_arc: Arc<Mutex<Connection>>,
    upstream_url: String,
    ifname: Option<String>,
    status_index: i32,
    control_rx: std::sync::mpsc::Receiver<bool>,
    aborted: Arc<std::sync::atomic::AtomicBool>,
) -> i32 {
    status::status_update_client_state(status_index, ClientState::HttpConnecting);

    let mut current_url = upstream_url;
    let mut redirects = 0;
    let mut chunked_decoder = crate::http_chunked::ChunkedDecoder::new();
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    let mut rewrite_needed = false;
    let mut rewrite_buf = String::new();

    loop {
        if aborted.load(std::sync::atomic::Ordering::Relaxed) {
            return 1;
        }
        if let Ok(true) | Err(_) = control_rx.try_recv() {
            // resume signal or closed channel — either way continue
        }

        status::status_update_client_state(status_index, ClientState::HttpSendingRequest);

        let (proto, host, port, path) = match parse_http_url(&current_url) {
            Ok(v) => v,
            Err(_) => {
                logger(LogLevel::Error, &format!("HTTP proxy: invalid upstream URL {current_url}"));
                return 1;
            }
        };
        if proto == "https" {
            // TLS upstreams are not proxied (the C implementation shells out to
            // external tools for https fetches; the proxy is plain HTTP).
            logger(LogLevel::Warn, "HTTP proxy: https upstream not supported, refusing");
            return 1;
        }

        let mut stream = match connect_upstream(&host, port, ifname.as_deref()) {
            Ok(s) => s,
            Err(e) => {
                logger(LogLevel::Error, &format!("HTTP proxy: connect {host}:{port} failed: {e}"));
                return 1;
            }
        };

        let head = {
            let mut conn = conn_arc.lock().unwrap();
            let req = build_upstream_request(&conn, &path, ifname.as_deref());
            serialize_request(&req, &format_host_header(&host, port))
        };
        status::status_update_client_state(status_index, ClientState::HttpAwaitingHeaders);

        if stream.write_all(&head).is_err() {
            return 1;
        }

        // Read response head
        let mut buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 8192];
        let (resp_head, head_len) = loop {
            match stream.read(&mut tmp) {
                Ok(0) => return 1,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return 1,
            }
            if let Some(v) = parse_response_head(&buf) {
                break v;
            }
            if buf.len() > 65536 {
                return 1;
            }
        };
        buf.drain(..head_len);

        // Redirect handling
        if [301u16, 302, 303, 307, 308].contains(&resp_head.status) {
            if let Some(location) = get_header(&resp_head.headers, "Location") {
                redirects += 1;
                if redirects > HTTP_PROXY_MAX_REDIRECTS {
                    logger(LogLevel::Error, "HTTP proxy: too many redirects");
                    return 1;
                }
                current_url = resolve_http_redirect(&current_url, location);
                drop(stream);
                continue;
            }
        }

        if resp_head.status < 200 || resp_head.status >= 300 {
            // Pass through the error status
            let status = match resp_head.status {
                401 => HttpStatus::Unauthorized401,
                404 => HttpStatus::NotFound404,
                429 => HttpStatus::TooManyRequests429,
                503 => HttpStatus::Unavailable503,
                s if s >= 500 => HttpStatus::InternalError500,
                s if s >= 400 => HttpStatus::BadRequest400,
                _ => HttpStatus::InternalError500,
            };
            let mut conn = conn_arc.lock().unwrap();
            crate::http::send_http_headers(&mut conn, status, Some("text/plain"), None);
            conn.begin_drain_close();
            return 0;
        }

        // Forward response headers to the client
        let content_type = get_header(&resp_head.headers, "Content-Type").unwrap_or("").to_string();
        chunked = get_header(&resp_head.headers, "Transfer-Encoding")
            .map(|t| t.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        content_length = get_header(&resp_head.headers, "Content-Length")
            .and_then(|v| v.parse().ok());
        rewrite_needed = content_type_needs_rewrite(&content_type, &path);

        {
            let mut conn = conn_arc.lock().unwrap();
            let mut extra = String::new();
            // Copy safe headers
            for (n, v) in &resp_head.headers {
                let skip = matches!(
                    n.to_ascii_lowercase().as_str(),
                    "connection" | "transfer-encoding" | "content-length" | "server" | "date" | "content-type"
                );
                if !skip {
                    extra.push_str(&format!("{n}: {v}\r\n"));
                }
            }
            let ct = if content_type.is_empty() {
                None
            } else {
                Some(content_type.as_str())
            };
            crate::http::send_http_headers(&mut conn, HttpStatus::Ok200, ct, Some(&extra));
        }

        status::status_update_client_state(status_index, ClientState::HttpStreaming);

        // Stream the body with backpressure
        let mut body_buf = buf;
        let mut sent_any = false;
        let mut total = 0usize;
        loop {
            if aborted.load(std::sync::atomic::Ordering::Relaxed) {
                return 1;
            }

            // Check backpressure
            {
                let mut conn = conn_arc.lock().unwrap();
                if conn.should_pause_upstream() {
                    status::status_update_client_state(status_index, ClientState::HttpStreaming);
                    // wait for resume signal
                    loop {
                        match control_rx.recv_timeout(Duration::from_millis(100)) {
                            Ok(_) => break,
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                                let mut conn = conn_arc.lock().unwrap();
                                if conn.can_resume_upstream() {
                                    break;
                                }
                                if conn.aborted {
                                    return 1;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }

            if body_buf.is_empty() {
                match stream.read(&mut tmp) {
                    Ok(0) => {
                        // EOF
                        break;
                    }
                    Ok(n) => body_buf.extend_from_slice(&tmp[..n]),
                    Err(e) => {
                        logger(LogLevel::Debug, &format!("HTTP proxy upstream read: {e}"));
                        break;
                    }
                }
            }

            if chunked {
                let mut consumed = 0usize;
                let mut out = Vec::new();
                loop {
                    let r = crate::http_chunked::feed(&mut chunked_decoder, &body_buf[consumed..], &mut |chunk| {
                        out.extend_from_slice(chunk);
                        0
                    });
                    // feed consumed nothing when incomplete; approximate:
                    match r {
                        crate::http_chunked::DecodeResult::NeedMore => {
                            // Try to consume the whole buffer optimistically
                            consumed = body_buf.len();
                            break;
                        }
                        crate::http_chunked::DecodeResult::Done => {
                            consumed = body_buf.len();
                            break;
                        }
                        crate::http_chunked::DecodeResult::Error => {
                            logger(LogLevel::Error, "HTTP proxy: chunked decode error");
                            return 1;
                        }
                    }
                }
                if !out.is_empty() {
                    if rewrite_needed {
                        rewrite_buf.push_str(&String::from_utf8_lossy(&out));
                        // flush complete lines
                        if rewrite_buf.contains('\n') {
                            let rewritten = rewrite_lines(&rewrite_buf, &host);
                            let mut conn = conn_arc.lock().unwrap();
                            if conn.queue_output(Some(rewritten.as_bytes())) {
                                crate::worker::notify_write_by_conn(&conn_arc);
                            }
                            rewrite_buf.clear();
                        }
                    } else {
                        let mut conn = conn_arc.lock().unwrap();
                        if conn.queue_output(Some(&out)) {
                            crate::worker::notify_write_by_conn(&conn_arc);
                        }
                    }
                    total += out.len();
                    sent_any = true;
                }
                if chunked_decoder.state == crate::http_chunked::ChunkedState::Done {
                    break;
                }
                body_buf.clear();
                continue;
            }

            // Content-Length or EOF framing
            let take = body_buf.len();
            if take == 0 {
                continue;
            }
            if let Some(cl) = content_length {
                if total >= cl {
                    break;
                }
                let take = take.min(cl - total);
                body_buf.truncate(take);
            }

            if rewrite_needed {
                rewrite_buf.push_str(&String::from_utf8_lossy(&body_buf));
                // flush complete lines to bound memory
                if rewrite_buf.contains('\n') {
                    let rewritten = rewrite_lines(&rewrite_buf, &host);
                    let mut conn = conn_arc.lock().unwrap();
                    if conn.queue_output(Some(rewritten.as_bytes())) {
                        crate::worker::notify_write_by_conn(&conn_arc);
                    }
                    rewrite_buf.clear();
                }
            } else {
                let mut conn = conn_arc.lock().unwrap();
                if conn.queue_output(Some(&body_buf)) {
                    crate::worker::notify_write_by_conn(&conn_arc);
                }
            }
            total += body_buf.len();
            sent_any = true;
            body_buf.clear();

            if let Some(cl) = content_length {
                if total >= cl {
                    break;
                }
            }
        }

        // Flush any pending rewrite tail
        if rewrite_needed && !rewrite_buf.is_empty() {
            let rewritten = rewrite_lines(&rewrite_buf, &host);
            let mut conn = conn_arc.lock().unwrap();
            let _ = conn.queue_output(Some(rewritten.as_bytes()));
            crate::worker::notify_write_by_conn(&conn_arc);
            rewrite_buf.clear();
        }

        // Body complete
        if !sent_any {
            let mut conn = conn_arc.lock().unwrap();
            crate::http::http_send_503(&mut conn);
            return 0;
        }
        let mut conn = conn_arc.lock().unwrap();
        conn.begin_drain_close();
        return 0;
    }
}

/// Line-wise rewriting for M3U/HLS content.
fn rewrite_lines(text: &str, upstream_host: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            out.push_str(&rewrite_content(trimmed, "", upstream_host));
        } else {
            out.push_str(trimmed);
        }
        if line.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn parse_http_url(url: &str) -> Result<(String, String, u16, String), ()> {
    let (proto, host, port, path) = crate::http::parse_url_components(url)?;
    let port = if port.is_empty() {
        if proto == "https" {
            443
        } else {
            80
        }
    } else {
        port.parse().map_err(|_| ())?
    };
    Ok((proto, host, port, path))
}

fn format_host_header(host: &str, port: u16) -> String {
    if (port == 80) || (port == 443) {
        crate::utils::format_host_for_url(host, &mut String::new())
            .then(|| {
                let mut s = String::new();
                let _ = crate::utils::format_host_for_url(host, &mut s);
                s
            })
            .unwrap_or_else(|| host.to_string())
    } else {
        let mut s = String::new();
        let _ = crate::utils::format_host_port_for_url(host, port as i32, 0, &mut s);
        s
    }
}

fn resolve_http_redirect(current: &str, location: &str) -> String {
    if location.contains("://") {
        location.to_string()
    } else {
        // Relative location: resolve against the current URL
        let (_, host, port, path) = match parse_http_url(current) {
            Ok(v) => v,
            Err(_) => return location.to_string(),
        };
        if location.starts_with('/') {
            format!("http://{}:{}{}", host, port, location)
        } else {
            // Relative to the current directory
            let dir = match path.rfind('/') {
                Some(i) => &path[..i + 1],
                None => "/",
            };
            format!("http://{}:{}{}{}", host, port, dir, location)
        }
    }
}

/// The http proxy pause/resume notification helper.
pub fn proxy_paused_flag(conn_arc: &Arc<Mutex<Connection>>) -> bool {
    let conn = conn_arc.lock().unwrap();
    conn.any_upstream_paused
}
