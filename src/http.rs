//! HTTP core (port of src/http.c, http_headers.c, http_chunked_decoder.c
//! and the vendored picohttpparser request parsing).

use crate::config;
use crate::connection::Connection;
use crate::utils::{json_escape_string, logger, LogLevel};
use std::fmt::Write as _;

/// Maximum URL buffer size shared across the HTTP/RTSP pipeline.
pub const HTTP_URL_BUFFER_SIZE: usize = 2048;
/// Maximum Cookie header value retained for r2h-token extraction.
pub const HTTP_COOKIE_BUFFER_SIZE: usize = 4096;
/// Maximum number of headers accepted (overflow is a parse error).
pub const HTTP_HEADERS_MAX: usize = 128;
pub const HTTP_REQUEST_BODY_MAX_SIZE: usize = 4 * 1024 * 1024;
pub const INBUF_SIZE: usize = 8192;
/// Max sanitized download filename (excluding NUL), including the .ts suffix.
pub const HTTP_DOWNLOAD_FILENAME_MAX: usize = 180;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpStatus {
    Ok200,
    NoContent204,
    NotModified304,
    BadRequest400,
    Unauthorized401,
    NotFound404,
    TooManyRequests429,
    InternalError500,
    Unavailable503,
}

impl HttpStatus {
    pub fn line(self) -> &'static str {
        match self {
            HttpStatus::Ok200 => "200 OK",
            HttpStatus::NoContent204 => "204 No Content",
            HttpStatus::NotModified304 => "304 Not Modified",
            HttpStatus::BadRequest400 => "400 Bad Request",
            HttpStatus::Unauthorized401 => "401 Unauthorized",
            HttpStatus::NotFound404 => "404 Not Found",
            HttpStatus::TooManyRequests429 => "429 Too Many Requests",
            HttpStatus::InternalError500 => "500 Internal Server Error",
            HttpStatus::Unavailable503 => "503 Service Unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpParseState {
    Headers,
    Body,
    Complete,
}

/// One parsed header line (name may be None for folded continuation lines).
#[derive(Debug, Clone)]
pub struct PhrHeader {
    pub name: Option<String>,
    pub value: String,
}

/// HTTP request structure (http_request_t).
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub hostname: String,
    pub user_agent: String,
    pub accept: String,
    pub if_none_match: String,
    pub x_forwarded_for: String,
    pub x_forwarded_host: String,
    pub x_forwarded_proto: String,
    pub x_request_snapshot: bool,
    pub cookie: String,
    pub access_control_request_method: String,
    pub access_control_request_headers: String,
    pub parse_state: HttpParseState,
    pub content_length: i64,
    pub body: Vec<u8>,
    /// Raw headers for proxying (all headers except Host/Connection etc.)
    pub raw_headers: String,
}

impl Default for HttpRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpRequest {
    pub fn new() -> Self {
        Self {
            method: String::new(),
            url: String::new(),
            hostname: String::new(),
            user_agent: String::new(),
            accept: String::new(),
            if_none_match: String::new(),
            x_forwarded_for: String::new(),
            x_forwarded_host: String::new(),
            x_forwarded_proto: String::new(),
            x_request_snapshot: false,
            cookie: String::new(),
            access_control_request_method: String::new(),
            access_control_request_headers: String::new(),
            parse_state: HttpParseState::Headers,
            content_length: -1,
            body: Vec::new(),
            raw_headers: String::new(),
        }
    }

    /// Truncate-to-size copy mirroring http_headers_copy_token().
    fn token(dest_size: usize, src: &[u8]) -> String {
        let len = src.len().min(dest_size.saturating_sub(1));
        String::from_utf8_lossy(&src[..len]).into_owned()
    }
}

// ── picohttpparser-equivalent request parsing ─────────────────────────

enum ParseResult {
    NeedMore,
    Error,
    Complete(usize, String, String, i32, Vec<PhrHeader>),
}

fn parse_token(buf: &[u8], start: usize, delim: u8) -> Option<(usize, usize)> {
    // Token: bytes except CR, LF, NUL and delimiter (picohttpparser rule)
    let mut i = start;
    while i < buf.len() {
        let c = buf[i];
        if c == b'\r' || c == b'\n' || c == 0 || c == delim {
            return Some((start, i));
        }
        i += 1;
    }
    None
}

fn parse_http_version(buf: &[u8], start: usize) -> Result<(usize, i32), ()> {
    // "HTTP/1.x"
    let rest = buf.get(start..).ok_or(())?;
    if rest.len() < 8 {
        // Might still arrive; incomplete unless it can never match
        let prefix = &rest[..rest.len().min(8)];
        if "HTTP/1.x".as_bytes().starts_with(prefix) {
            return Err(());
        }
        return Err(());
    }
    if &rest[..7] != b"HTTP/1." {
        return Err(());
    }
    let minor = match rest[7] {
        b'0' => 0,
        b'1' => 1,
        _ => return Err(()),
    };
    Ok((start + 8, minor))
}

fn get_token_to_eol(buf: &[u8], start: usize) -> Result<(usize, String), ()> {
    let mut i = start;
    loop {
        if i >= buf.len() {
            // Could still complete with more data
            return Err(());
        }
        let c = buf[i];
        if c == b'\r' {
            if i + 1 >= buf.len() {
                return Err(());
            }
            if buf[i + 1] != b'\n' {
                return Err(());
            }
            let value = String::from_utf8_lossy(&buf[start..i]).into_owned();
            return Ok((i + 2, value));
        } else if c == b'\n' {
            let value = String::from_utf8_lossy(&buf[start..i]).into_owned();
            return Ok((i + 1, value));
        } else if c == 0 {
            return Err(());
        }
        i += 1;
    }
}

fn trim_trailing_sp_htab(s: &str) -> &str {
    s.trim_end_matches([' ', '\t'])
}

fn parse_headers_slice(buf: &[u8], mut pos: usize) -> Result<(usize, Vec<PhrHeader>), bool> {
    // Ok = complete, Err(true) = need more, Err(false) = error
    let mut headers: Vec<PhrHeader> = Vec::new();
    loop {
        if pos >= buf.len() {
            return Err(true);
        }
        if buf[pos] == b'\r' {
            if pos + 1 >= buf.len() {
                return Err(true);
            }
            if buf[pos + 1] != b'\n' {
                return Err(false);
            }
            return Ok((pos + 2, headers));
        } else if buf[pos] == b'\n' {
            return Ok((pos + 1, headers));
        }
        if headers.len() >= HTTP_HEADERS_MAX {
            return Err(false);
        }

        let is_continuation = !headers.is_empty() && (buf[pos] == b' ' || buf[pos] == b'\t');
        if !is_continuation {
            // name up to ':' (SP before colon is preserved per MSFA2006-33)
            let name_range = match parse_token(buf, pos, b':') {
                Some(r) => r,
                None => return Err(false),
            };
            if name_range.1 == name_range.0 {
                return Err(false);
            }
            let mut p = name_range.1 + 1; // skip ':'
            if p > buf.len() {
                return Err(true);
            }
            // skip leading spaces/tabs
            while p < buf.len() && (buf[p] == b' ' || buf[p] == b'\t') {
                p += 1;
            }
            let (next_pos, raw_value) = match get_token_to_eol(buf, p) {
                Ok(v) => v,
                Err(_) => {
                    // Distinguish incomplete from error: if we ran out of data
                    // it's incomplete; a NUL byte inside is an error.
                    if p >= buf.len() {
                        return Err(true);
                    }
                    return Err(false);
                }
            };
            let value = trim_trailing_sp_htab(&raw_value).to_string();
            headers.push(PhrHeader {
                name: Some(String::from_utf8_lossy(&buf[name_range.0..name_range.1]).into_owned()),
                value,
            });
            pos = next_pos;
        } else {
            // Continuation line: value extends the previous header
            let p = pos;
            let (next_pos, raw_value) = match get_token_to_eol(buf, p) {
                Ok(v) => v,
                Err(_) => {
                    if p >= buf.len() {
                        return Err(true);
                    }
                    return Err(false);
                }
            };
            let value = trim_trailing_sp_htab(&raw_value).to_string();
            let last = headers.last_mut().unwrap();
            // picohttpparser joins with the previous line's content; the value
            // simply extends across the fold.
            last.value.push(' ');
            last.value.push_str(value.trim());
            pos = next_pos;
        }
    }
}

/// Parse an HTTP request head. Returns Ok(None) when more data is needed.
pub fn phr_parse_request_head(buf: &[u8]) -> Result<Option<(usize, String, String, i32, Vec<PhrHeader>)>, ()> {
    let mut pos = 0;
    // skip first empty line (some clients add CRLF after POST content)
    if buf.len() > pos && buf[pos] == b'\r' {
        if pos + 1 >= buf.len() {
            return Ok(None);
        }
        if buf[pos + 1] != b'\n' {
            return Err(());
        }
        pos += 2;
    } else if buf.len() > pos && buf[pos] == b'\n' {
        pos += 1;
    }

    // request line
    let (m0, m1) = match parse_token(buf, pos, b' ') {
        Some(r) => r,
        None => {
            // incomplete if buffer ends before delimiter
            if !buf[pos..].contains(&b' ') {
                return Ok(None);
            }
            return Err(());
        }
    };
    pos = m1;
    let mut method = String::from_utf8_lossy(&buf[m0..m1]).into_owned();
    let _ = &mut method;
    // skip spaces
    loop {
        if pos >= buf.len() {
            return Ok(None);
        }
        pos += 1;
        if pos >= buf.len() || buf[pos] != b' ' {
            break;
        }
    }
    // path token
    let path_start = pos;
    let mut p = pos;
    let mut path_end = None;
    while p < buf.len() {
        if buf[p] == b' ' {
            path_end = Some(p);
            break;
        }
        if buf[p] == b'\r' || buf[p] == b'\n' || buf[p] == 0 {
            return Err(());
        }
        p += 1;
    }
    let path_end = match path_end {
        Some(e) => e,
        None => return Ok(None),
    };
    let path = String::from_utf8_lossy(&buf[path_start..path_end]).into_owned();
    pos = path_end;
    // skip spaces
    loop {
        if pos >= buf.len() {
            return Ok(None);
        }
        pos += 1;
        if pos >= buf.len() || buf[pos] != b' ' {
            break;
        }
    }
    let (pos2, minor) = match parse_http_version(buf, pos) {
        Ok(v) => v,
        Err(_) => {
            // Could be incomplete if buffer short
            if buf.len() - pos < 8 {
                return Ok(None);
            }
            return Err(());
        }
    };
    pos = pos2;
    if method.is_empty() || path.is_empty() {
        return Err(());
    }
    // line ending
    if pos < buf.len() && buf[pos] == b'\r' {
        if pos + 1 >= buf.len() {
            return Ok(None);
        }
        if buf[pos + 1] != b'\n' {
            return Err(());
        }
        pos += 2;
    } else if pos < buf.len() && buf[pos] == b'\n' {
        pos += 1;
    } else if pos >= buf.len() {
        return Ok(None);
    } else {
        return Err(());
    }

    let (consumed, headers) = match parse_headers_slice(buf, pos) {
        Ok(v) => v,
        Err(true) => return Ok(None),
        Err(false) => return Err(()),
    };

    Ok(Some((consumed, method, path, minor, headers)))
}

/// Public wrapper used by the unix socket path: consume one parsed header.
pub fn consume_header_public(req: &mut HttpRequest, header: &PhrHeader) {
    consume_header(req, header);
}

/// Find the end of the HTTP head in a raw buffer: returns (head_end, body_start).
pub fn find_headers_end_offset(buf: &[u8]) -> Option<(usize, usize)> {
    find_headers_end(buf)
}

fn find_headers_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if buf[i] == b'\n' {
            if i + 1 < buf.len() && buf[i + 1] == b'\n' {
                return Some((i + 1, i + 2));
            }
            if i + 2 < buf.len() && buf[i + 1] == b'\r' && buf[i + 2] == b'\n' {
                return Some((i + 3, i + 3));
            }
        }
    }
    None
}

// ── Header helpers (http_headers.c) ───────────────────────────────────

pub fn header_name_is(header: &PhrHeader, name: &str) -> bool {
    header
        .name
        .as_ref()
        .map(|n| n.eq_ignore_ascii_case(name))
        .unwrap_or(false)
}

/// Last header whose name matches (case-insensitive). Skips folded lines.
pub fn headers_find<'a>(headers: &'a [PhrHeader], name: &str) -> Option<&'a PhrHeader> {
    headers
        .iter()
        .filter(|h| h.name.is_some() && header_name_is(h, name))
        .last()
}

pub fn headers_get_long(headers: &[PhrHeader], name: &str) -> Option<i64> {
    let header = headers_find(headers, name)?;
    let tmp = &header.value;
    if tmp.is_empty() || tmp.len() >= 32 {
        return None;
    }
    // strtol semantics
    let trimmed = tmp.trim_start();
    let (sign, digits) = if let Some(r) = trimmed.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (1i64, r)
    } else {
        (1i64, trimmed)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: i64 = digits.parse().ok()?;
    Some(sign * value)
}

/// Length of the header block excluding the final blank line terminator.
pub fn headers_without_final_blank_line(buf: &[u8], consumed: usize) -> usize {
    if consumed == 0 {
        return consumed;
    }
    if consumed >= 2 && buf[consumed - 2] == b'\r' && buf[consumed - 1] == b'\n' {
        return consumed - 2;
    }
    if buf[consumed - 1] == b'\n' {
        return consumed - 1;
    }
    consumed
}

// ── Request consumption (port of http.c) ─────────────────────────────

fn append_raw_header(req: &mut HttpRequest, header: &PhrHeader) {
    let value = &header.value;
    if value.is_empty() {
        return;
    }
    let name = match &header.name {
        Some(n) => n,
        None => return,
    };
    let line = format!("{name}: {value}\r\n");
    if req.raw_headers.len() + line.len() >= 4096 {
        return;
    }
    req.raw_headers.push_str(&line);
}

fn header_is_forwarded(header: &PhrHeader) -> bool {
    const EXCLUDED: [&str; 8] = [
        "Host",
        "Connection",
        "Content-Length",
        "Transfer-Encoding",
        "Accept-Encoding",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
    ];
    for e in EXCLUDED {
        if header_name_is(header, e) {
            return false;
        }
    }
    true
}

fn filter_cookie(cookie_header: &str, exclude_name: &str) -> Result<String, ()> {
    let exclude_len = exclude_name.len();
    let mut out = String::new();
    let mut first = true;
    let mut pos = cookie_header;
    while !pos.is_empty() {
        let trimmed = pos.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() {
            break;
        }
        pos = trimmed;
        let cookie = match pos.find(';') {
            Some(i) => {
                let c = &pos[..i];
                pos = &pos[i + 1..];
                c
            }
            None => {
                let c = pos;
                pos = "";
                c
            }
        };
        let mut should_exclude = false;
        if cookie.len() > exclude_len
            && cookie.as_bytes()[exclude_len] == b'='
            && cookie[..exclude_len].eq_ignore_ascii_case(exclude_name)
        {
            should_exclude = true;
        }
        if !should_exclude && !cookie.is_empty() {
            if !first {
                out.push_str("; ");
            }
            out.push_str(cookie);
            first = false;
        }
    }
    Ok(out)
}

fn save_raw_header(req: &mut HttpRequest, header: &PhrHeader) {
    if !header_is_forwarded(header) {
        return;
    }
    let token_cfg = config::config().r2h_token;
    let is_cookie = header_name_is(header, "Cookie");
    let is_ua = header_name_is(header, "User-Agent");
    match token_cfg {
        Some(token) if !token.is_empty() && (is_cookie || is_ua) => {
            let filtered = if is_cookie {
                filter_cookie(&header.value, "r2h-token")
            } else {
                let mut buf = String::new();
                match filter_user_agent_token(&header.value, &mut buf) {
                    Ok(()) => Ok(buf),
                    Err(_) => Err(()),
                }
            };
            match filtered {
                Ok(f) if !f.is_empty() => {
                    let h = PhrHeader {
                        name: header.name.clone(),
                        value: f,
                    };
                    append_raw_header(req, &h);
                }
                Ok(_) => {} // header held nothing but the token
                Err(_) => {
                    logger(
                        LogLevel::Warn,
                        &format!(
                            "Dropping {} header after r2h-token filtering failed",
                            header.name.as_deref().unwrap_or("")
                        ),
                    );
                }
            }
        }
        _ => append_raw_header(req, header),
    }
}

fn consume_header(req: &mut HttpRequest, header: &PhrHeader) {
    if header.name.is_none() {
        return;
    }
    save_raw_header(req, header);

    if header_name_is(header, "Host") {
        req.hostname = HttpRequest::token(256, header.value.as_bytes());
    } else if header_name_is(header, "User-Agent") {
        req.user_agent = HttpRequest::token(256, header.value.as_bytes());
    } else if header_name_is(header, "Accept") {
        req.accept = HttpRequest::token(256, header.value.as_bytes());
    } else if header_name_is(header, "If-None-Match") {
        req.if_none_match = HttpRequest::token(256, header.value.as_bytes());
    } else if header_name_is(header, "X-Request-Snapshot") {
        req.x_request_snapshot = header.value.as_bytes().first() == Some(&b'1');
    } else if header_name_is(header, "X-Forwarded-For") {
        let bytes = header.value.as_bytes();
        let comma = bytes.iter().position(|&b| b == b',');
        let mut ip_len = comma.unwrap_or(bytes.len());
        while ip_len > 0 && (bytes[ip_len - 1] == b' ' || bytes[ip_len - 1] == b'\t') {
            ip_len -= 1;
        }
        req.x_forwarded_for = HttpRequest::token(64, &bytes[..ip_len]);
    } else if header_name_is(header, "X-Forwarded-Host") {
        req.x_forwarded_host = HttpRequest::token(256, header.value.as_bytes());
    } else if header_name_is(header, "X-Forwarded-Proto") {
        req.x_forwarded_proto = HttpRequest::token(16, header.value.as_bytes());
    } else if header_name_is(header, "Content-Length") {
        let cl = headers_get_long(std::slice::from_ref(header), "Content-Length");
        match cl {
            Some(v) if v >= 0 && v <= i32::MAX as i64 => req.content_length = v,
            _ => req.content_length = 0,
        }
    } else if header_name_is(header, "Cookie") {
        req.cookie = HttpRequest::token(HTTP_COOKIE_BUFFER_SIZE, header.value.as_bytes());
    } else if header_name_is(header, "Access-Control-Request-Method") {
        req.access_control_request_method = HttpRequest::token(64, header.value.as_bytes());
    } else if header_name_is(header, "Access-Control-Request-Headers") {
        req.access_control_request_headers = HttpRequest::token(512, header.value.as_bytes());
    }
}

/// Incremental HTTP request parsing. Consumes parsed data from `inbuf`.
/// Returns 0 = need more data, 1 = request complete, -1 = parse error.
pub fn http_parse_request(inbuf: &mut Vec<u8>, req: &mut HttpRequest) -> i32 {
    if req.parse_state == HttpParseState::Headers {
        match phr_parse_request_head(inbuf) {
            Ok(None) => {
                if inbuf.len() >= INBUF_SIZE {
                    return -1; // Headers do not fit in the input buffer
                }
                return 0;
            }
            Ok(Some((consumed, method, path, _minor, headers))) => {
                req.method = HttpRequest::token(16, method.as_bytes());
                req.url = HttpRequest::token(HTTP_URL_BUFFER_SIZE, path.as_bytes());
                for h in &headers {
                    consume_header(req, h);
                }
                inbuf.drain(..consumed);
                if req.content_length > 0 {
                    req.parse_state = HttpParseState::Body;
                } else {
                    req.parse_state = HttpParseState::Complete;
                    return 1;
                }
            }
            Err(()) => return -1,
        }
    }

    if req.parse_state == HttpParseState::Body {
        let body_size = req.content_length as usize;
        if body_size > HTTP_REQUEST_BODY_MAX_SIZE {
            return -1; // Body too large
        }
        let remaining = body_size - req.body.len();
        let to_copy = inbuf.len().min(remaining);
        if to_copy > 0 {
            req.body.extend_from_slice(&inbuf[..to_copy]);
            inbuf.drain(..to_copy);
        }
        if req.body.len() >= body_size {
            req.parse_state = HttpParseState::Complete;
            return 1;
        }
        return 0;
    }

    0
}

// ── URL decode / encode ──────────────────────────────────────────────

/// Decode percent-encoded sequences. Returns Err on invalid encoding.
pub fn http_url_decode(s: &str) -> Result<String, ()> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let hi = (bytes[i + 1] as char).to_digit(16).unwrap() as u16;
                let lo = (bytes[i + 2] as char).to_digit(16).unwrap() as u16;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            } else {
                return Err(());
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    // The C version writes decoded bytes into the original buffer, so the
    // result may be arbitrary bytes. Rust Strings must stay valid UTF-8;
    // invalid sequences are preserved lossily like the rest of the port.
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Same as http_url_decode() for values passed on in upstream requests:
/// decoded control characters are an error.
pub fn http_url_decode_text(s: &str) -> Result<String, ()> {
    let decoded = http_url_decode(s)?;
    if decoded.bytes().any(|b| b.is_ascii_control()) {
        return Err(());
    }
    Ok(decoded)
}

/// URL encode (RFC 3986): unreserved + '/' are not encoded.
pub fn http_url_encode(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.' || c == b'~' || c == b'/' {
            out.push(c as char);
        } else {
            out.push('%');
            out.push(HEX[(c >> 4) as usize] as char);
            out.push(HEX[(c & 0x0f) as usize] as char);
        }
    }
    out
}

// ── Download filename sanitization ───────────────────────────────────

fn filename_forbidden_char(c: u8) -> bool {
    c < 0x20
        || c == 0x7f
        || c == b'/'
        || c == b'\\'
        || c == b':'
        || c == b'*'
        || c == b'?'
        || c == b'"'
        || c == b'<'
        || c == b'>'
        || c == b'|'
}

fn utf8_char_len(c: u8) -> usize {
    if c & 0x80 == 0 {
        1
    } else if c & 0xE0 == 0xC0 {
        2
    } else if c & 0xF0 == 0xE0 {
        3
    } else if c & 0xF8 == 0xF0 {
        4
    } else {
        0
    }
}

fn filename_has_ts_suffix(name: &str) -> bool {
    name.len() >= 3 && name[name.len() - 3..].eq_ignore_ascii_case(".ts")
}

pub fn http_sanitize_download_filename(input: &str) -> Option<String> {
    let mut tmp = Vec::with_capacity(HTTP_DOWNLOAD_FILENAME_MAX + 8);
    let mut pending_sep = true;
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() && tmp.len() < HTTP_DOWNLOAD_FILENAME_MAX {
        let c = bytes[i];
        if filename_forbidden_char(c) {
            if !pending_sep && tmp.len() + 1 <= HTTP_DOWNLOAD_FILENAME_MAX {
                tmp.push(b'_');
                pending_sep = true;
            }
            i += 1;
            continue;
        }
        let char_len = utf8_char_len(c);
        if char_len == 0 {
            i += 1;
            continue;
        }
        if tmp.len() + char_len > HTTP_DOWNLOAD_FILENAME_MAX {
            break;
        }
        tmp.extend_from_slice(&bytes[i..i + char_len]);
        i += char_len;
        pending_sep = c == b'_' || c == b' ' || c == b'.';
    }

    while !tmp.is_empty() {
        let tail = tmp[tmp.len() - 1];
        if tail == b'_' || tail == b'.' || tail == b' ' {
            tmp.pop();
        } else {
            break;
        }
    }
    if tmp.is_empty() {
        return None;
    }

    let name = String::from_utf8_lossy(&tmp).into_owned();
    if !filename_has_ts_suffix(&name) {
        let mut name = name;
        if name.len() + 3 >= HTTP_DOWNLOAD_FILENAME_MAX + 8 {
            // truncate to leave room (mirrors the C size dance)
            let keep = HTTP_DOWNLOAD_FILENAME_MAX - 3;
            let mut cut = keep;
            while cut > 0 && !name.is_char_boundary(cut) {
                cut -= 1;
            }
            name.truncate(cut);
        }
        name.push_str(".ts");
        return Some(name);
    }
    Some(name)
}

fn is_rfc5987_attr_char(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || c == b'!'
        || c == b'#'
        || c == b'$'
        || c == b'&'
        || c == b'+'
        || c == b'-'
        || c == b'.'
        || c == b'^'
        || c == b'_'
        || c == b'`'
        || c == b'|'
        || c == b'~'
}

/// Build a Content-Disposition header line including the trailing CRLF.
pub fn http_build_content_disposition_header(filename: &str) -> Option<String> {
    if filename.is_empty() {
        return None;
    }
    let mut ascii = String::new();
    let mut has_non_ascii = false;
    let mut ascii_has_alnum = false;
    for &c in filename.as_bytes() {
        if c >= 0x80 {
            has_non_ascii = true;
            if ascii.len() + 1 < HTTP_DOWNLOAD_FILENAME_MAX + 8 {
                ascii.push('_');
            }
        } else if c != b'"' {
            if ascii.len() + 1 < HTTP_DOWNLOAD_FILENAME_MAX + 8 {
                ascii.push(c as char);
            }
            if c.is_ascii_alphanumeric() {
                ascii_has_alnum = true;
            }
        }
    }
    if !ascii_has_alnum {
        ascii = "download.ts".to_string();
    }

    if !has_non_ascii {
        return Some(format!(
            "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
        ));
    }

    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::new();
    for &c in filename.as_bytes() {
        if is_rfc5987_attr_char(c) {
            encoded.push(c as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(c >> 4) as usize] as char);
            encoded.push(HEX[(c & 0x0f) as usize] as char);
        }
    }
    Some(format!(
        "Content-Disposition: attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}\r\n"
    ))
}

/// Build a Set-Cookie header for the configured r2h-token.
pub fn http_build_r2h_token_cookie_header(path: &str) -> Option<String> {
    let token = config::config().r2h_token?;
    if token.is_empty() {
        return None;
    }
    let encoded = http_url_encode(&token);
    let path = if path.is_empty() { "/" } else { path };
    Some(format!(
        "Set-Cookie: r2h-token={encoded}; Path={path}; HttpOnly; SameSite=Strict\r\n"
    ))
}

// ── Query parameters ─────────────────────────────────────────────────

fn find_query_param<'a>(query: &'a str, param_name: &str) -> Option<&'a str> {
    let mut pos = query;
    while !pos.is_empty() {
        if pos.len() > param_name.len()
            && pos[..param_name.len()].eq_ignore_ascii_case(param_name)
            && pos.as_bytes()[param_name.len()] == b'='
        {
            return Some(pos);
        }
        match pos.find('&') {
            Some(i) => pos = &pos[i + 1..],
            None => break,
        }
    }
    None
}

/// Parse a query/form parameter (case-insensitive name), URL-decoded.
pub fn http_parse_query_param(query_string: &str, param_name: &str) -> Option<String> {
    let param_start = find_query_param(query_string, param_name)?;
    let value_start = &param_start[param_name.len() + 1..];
    let value_end = value_start.find('&').unwrap_or(value_start.len());
    let raw = &value_start[..value_end];
    http_url_decode(raw).ok()
}

/// Copy query string excluding a specific parameter (case-insensitive).
pub fn http_filter_query_param(query_string: &str, exclude_param: &str) -> Result<String, ()> {
    let exclude_len = exclude_param.len();
    let mut out = String::new();
    let mut first = true;
    let mut pos = query_string;
    while !pos.is_empty() {
        let param = match pos.find('&') {
            Some(i) => {
                let p = &pos[..i];
                pos = &pos[i + 1..];
                p
            }
            None => {
                let p = pos;
                pos = "";
                p
            }
        };
        let mut should_exclude = false;
        if param.len() > exclude_len
            && param.as_bytes()[exclude_len] == b'='
            && param[..exclude_len].eq_ignore_ascii_case(exclude_param)
        {
            should_exclude = true;
        }
        if !should_exclude && !param.is_empty() {
            if !first {
                out.push('&');
            }
            out.push_str(param);
            first = false;
        }
    }
    Ok(out)
}

// ── URL $label handling ──────────────────────────────────────────────

/// Find $label suffix at the end of a URL (a trailing "$..." not followed
/// by '{'). Returns byte offset of the '$'.
pub fn http_find_url_label(url: &str) -> Option<usize> {
    let bytes = url.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut p = bytes.len();
    while p > 0 {
        p -= 1;
        if bytes[p] == b'$' {
            if p + 1 == bytes.len() {
                continue; // '$' at the very end
            }
            if bytes[p + 1] == b'{' {
                continue; // ${placeholder}
            }
            return Some(p);
        }
    }
    None
}

/// Strip $label suffix from the end of a URL.
pub fn http_strip_url_label(url: &mut String) {
    if let Some(pos) = http_find_url_label(url) {
        url.truncate(pos);
    }
}

// ── User-Agent token filter ──────────────────────────────────────────

/// Filter User-Agent header to remove R2HTOKEN/xxx pattern.
pub fn filter_user_agent_token(user_agent: &str, output: &mut String) -> Result<(), ()> {
    // case-insensitive find of "R2HTOKEN/"
    let hay = user_agent.as_bytes();
    let needle = b"R2HTOKEN/";
    let mut token_start = None;
    for i in 0..hay.len().saturating_sub(needle.len() - 1) {
        if hay[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            token_start = Some(i);
            break;
        }
    }
    let token_start = match token_start {
        Some(i) => i,
        None => {
            output.push_str(user_agent);
            return Ok(());
        }
    };

    let mut token_end = token_start + needle.len();
    while token_end < hay.len() && hay[token_end] != b' ' && hay[token_end] != b'\t' {
        token_end += 1;
    }

    let has_leading_space =
        token_start > 0 && (hay[token_start - 1] == b' ' || hay[token_start - 1] == b'\t');
    let has_trailing_space = token_end < hay.len() && (hay[token_end] == b' ' || hay[token_end] == b'\t');

    let prefix_end = if has_leading_space && has_trailing_space {
        token_start - 1
    } else if has_leading_space {
        token_start - 1
    } else {
        token_start
    };

    let mut suffix_start = token_end;
    if !has_leading_space && has_trailing_space {
        suffix_start += 1;
    }

    output.push_str(&user_agent[..prefix_end]);
    output.push_str(&user_agent[suffix_start..]);
    Ok(())
}

// ── Responses ────────────────────────────────────────────────────────

fn http_send_error(conn: &mut Connection, status: HttpStatus, extra_headers: Option<&str>, body: &str) {
    send_http_headers(conn, status, Some("text/html; charset=utf-8"), extra_headers);
    http_send_body(conn, Some(body.as_bytes()));
}

pub fn http_send_400(conn: &mut Connection) {
    http_send_error(conn, HttpStatus::BadRequest400, None, "<!doctype html><title>400</title>Bad Request");
}

pub fn http_send_404(conn: &mut Connection) {
    http_send_error(conn, HttpStatus::NotFound404, None, "<!doctype html><title>404</title>Not Found");
}

pub fn http_send_500(conn: &mut Connection) {
    http_send_error(
        conn,
        HttpStatus::InternalError500,
        None,
        "<!doctype html><title>500</title>Internal Server Error",
    );
}

pub fn http_send_503(conn: &mut Connection) {
    http_send_error(
        conn,
        HttpStatus::Unavailable503,
        None,
        "<!doctype html><title>503</title>Service Unavailable",
    );
}

pub fn http_send_401(conn: &mut Connection) {
    http_send_error(
        conn,
        HttpStatus::Unauthorized401,
        Some("WWW-Authenticate: Bearer\r\n"),
        "<!doctype html><title>401</title>Unauthorized",
    );
}

pub fn http_send_429(conn: &mut Connection, retry_after_sec: i32) {
    let retry_after_sec = retry_after_sec.max(1);
    http_send_error(
        conn,
        HttpStatus::TooManyRequests429,
        Some(&format!("Retry-After: {retry_after_sec}\r\n")),
        "<!doctype html><title>429</title>Too Many Requests",
    );
}

// ── URL component parsing ────────────────────────────────────────────

/// Parse URL and extract components (protocol, host, port, path).
pub fn parse_url_components(url: &str) -> Result<(String, String, String, String), ()> {
    if url.is_empty() {
        return Err(());
    }
    let mut p = url;

    let mut protocol = String::new();
    if let Some(idx) = p.find("://") {
        let scheme = &p[..idx];
        if scheme.len() < 16 {
            protocol = scheme.to_string();
        }
        p = &p[idx + 3..];
    }

    let path_start = p.find('/');
    let (host_part, path) = match path_start {
        Some(i) => (&p[..i], &p[i..]),
        None => (p, ""),
    };
    // path truncated to 2047 chars in C
    let path = if path.len() >= 2048 {
        String::from_utf8_lossy(&path.as_bytes()[..2047]).into_owned()
    } else {
        path.to_string()
    };

    let mut host = String::new();
    let mut port = String::new();

    if p.starts_with('[') {
        let bracket_end = match p.find(']') {
            Some(i) if i < host_part.len() => i,
            _ => return Err(()),
        };
        host = p[1..bracket_end].to_string();
        let after = &p[bracket_end + 1..];
        if !after.is_empty() && after.starts_with(':') && bracket_end + 1 < host_part.len() {
            port = after[1..].to_string();
        }
    } else {
        let first_colon = p.find(':');
        if let Some(fc) = first_colon {
            if fc < host_part.len() {
                if p[fc + 1..].find(':').map(|s| s + fc + 1).map(|i| i < host_part.len()).unwrap_or(false) {
                    // Multiple colons = IPv6 without brackets, no port
                    host = host_part.to_string();
                } else {
                    host = p[..fc].to_string();
                    port = p[fc + 1..host_part.len()].to_string();
                }
            } else {
                host = host_part.to_string();
            }
        } else {
            host = host_part.to_string();
        }
    }

    Ok((protocol, host, port, path))
}

/// Match Host header against expected hostname (case-insensitive, ignore port).
pub fn http_match_host_header(request_host_header: &str, expected_host: &str) -> i32 {
    let request = match crate::utils::parse_host_port(request_host_header) {
        Ok((h, _)) => h,
        Err(_) => return 0,
    };
    let expected = match crate::utils::parse_host_port(expected_host) {
        Ok((h, _)) => h,
        Err(_) => return 0,
    };
    if request.eq_ignore_ascii_case(&expected) {
        1
    } else {
        0
    }
}

// ── ETag handling ────────────────────────────────────────────────────

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    if if_none_match.is_empty() || etag.is_empty() {
        return false;
    }
    if if_none_match == "*" {
        return true;
    }
    let mut p = if_none_match;
    while !p.is_empty() {
        p = p.trim_start_matches([' ', '\t', ',']);
        if p.is_empty() {
            break;
        }
        let token_end = p.find(',').unwrap_or(p.len());
        let token = p[..token_end].trim_end_matches([' ', '\t']);
        p = &p[token_end..];
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            return true;
        }
        let mut candidate = token;
        if candidate.len() > 2 && candidate.starts_with("W/") {
            candidate = candidate[2..].trim_start_matches([' ', '\t']);
        }
        if candidate.len() > 2 && candidate.starts_with('"') && candidate.ends_with('"') {
            candidate = &candidate[1..candidate.len() - 1];
        }
        if candidate == etag {
            return true;
        }
    }
    false
}

/// Check If-None-Match and send 304 Not Modified if it matches.
/// Returns true when a 304 was sent.
pub fn http_check_etag_and_send_304(c: &mut Connection, etag: Option<&str>, content_type: Option<&str>) -> bool {
    let etag = match etag {
        Some(e) if !e.is_empty() => e,
        _ => return false,
    };
    let if_none_match = match c.http_req.as_ref() {
        Some(req) if !req.if_none_match.is_empty() => req.if_none_match.clone(),
        _ => return false,
    };
    if !etag_matches(&if_none_match, etag) {
        return false;
    }
    let extra = format!("ETag: \"{etag}\"\r\nContent-Length: 0\r\nCache-Control: no-cache\r\n");
    send_http_headers(c, HttpStatus::NotModified304, content_type, Some(&extra));
    connection_queue_output_and_flush(c, None);
    true
}

/// Build ETag/Cache-Control headers block.
pub fn http_build_etag_headers(
    content_length: usize,
    etag: Option<&str>,
    additional_headers: Option<&str>,
) -> Option<String> {
    let mut out = String::new();
    write!(out, "Content-Length: {content_length}\r\n").ok()?;
    if let Some(e) = etag {
        write!(out, "ETag: \"{e}\"\r\nCache-Control: no-cache\r\n").ok()?;
    }
    if let Some(add) = additional_headers {
        if !add.is_empty() {
            write!(out, "{add}\r\n").ok()?;
        }
    }
    Some(out)
}

// ── Response transmission ────────────────────────────────────────────

/// Send HTTP response headers via the connection output queue.
pub fn send_http_headers(
    c: &mut Connection,
    status: HttpStatus,
    content_type: Option<&str>,
    extra_headers: Option<&str>,
) {
    let mut headers = String::with_capacity(4096);
    let _ = write!(headers, "HTTP/1.1 {}\r\n", status.line());

    // Content-Type (skip for 304 responses which have no body)
    if status != HttpStatus::NotModified304 {
        if let Some(ct) = content_type {
            if !ct.is_empty() {
                let _ = write!(headers, "Content-Type: {ct}\r\n");
            }
        }
    }

    if content_type == Some("text/event-stream") {
        headers.push_str("Cache-Control: no-cache\r\nConnection: keep-alive\r\n");
    } else {
        headers.push_str("Connection: close\r\n");
    }

    // Set-Cookie for r2h-token if needed (token was provided via URL query)
    if c.should_set_r2h_cookie {
        let token_cfg = config::config().r2h_token;
        if let Some(token) = token_cfg {
            if !token.is_empty() {
                let cookie_path = {
                    let cfg = config::config();
                    if !cfg.app_path_prefix.is_empty() {
                        cfg.app_path_prefix.clone()
                    } else {
                        "/".to_string()
                    }
                };
                if let Some(cookie) = http_build_r2h_token_cookie_header(&cookie_path) {
                    headers.push_str(&cookie);
                }
                c.should_set_r2h_cookie = false; // Only set once
            } else {
                c.should_set_r2h_cookie = false;
            }
        } else {
            c.should_set_r2h_cookie = false;
        }
    }

    {
        let cfg = config::config();
        if let Some(origin) = &cfg.cors_allow_origin {
            if !origin.is_empty() {
                let _ = write!(headers, "Access-Control-Allow-Origin: {origin}\r\n");
            }
        }
    }

    if let Some(extra) = extra_headers {
        if !extra.is_empty() {
            headers.push_str(extra);
        }
    }

    headers.push_str("\r\n");

    connection_queue_output(c, Some(headers.as_bytes()));
    c.headers_sent = true;
}

/// True when the response must not carry content (HEAD request).
fn http_response_omits_body(c: &Connection) -> bool {
    c.request_is_head
        || c.http_req
            .as_ref()
            .map(|r| r.method.eq_ignore_ascii_case("HEAD"))
            .unwrap_or(false)
}

/// Queue the response body and close the connection once flushed.
pub fn http_send_body(c: &mut Connection, body: Option<&[u8]>) {
    let body = if http_response_omits_body(c) { None } else { body };
    connection_queue_output_and_flush(c, body);
}

/// Queue a whole file for sendfile()-based transmission.
#[cfg(unix)]
pub fn http_send_file_body(c: &mut Connection, file_fd: &std::fs::File, file_size: usize) -> bool {
    use std::os::unix::io::AsRawFd;
    http_send_file_body_unix(c, file_fd.as_raw_fd(), file_size)
}

#[cfg(not(unix))]
pub fn http_send_file_body(c: &mut Connection, file_fd: &std::fs::File, file_size: usize) -> bool {
    let _ = (file_fd, file_size);
    c.state = crate::connection::ConnState::Closing;
    false
}

#[cfg(unix)]
fn http_send_file_body_unix(c: &mut Connection, fd_raw: i32, file_size: usize) -> bool {
    if http_response_omits_body(c) {
        connection_queue_output_and_flush(c, None);
        return true;
    }
    let dup_fd = unsafe { libc::dup(fd_raw) };
    if dup_fd < 0 {
        logger(LogLevel::Error, "Failed to dup fd for file transmission");
        c.state = crate::connection::ConnState::Closing;
        return false;
    }
    if c.queue_file(dup_fd, 0, file_size).is_err() {
        logger(LogLevel::Error, "Failed to queue file for transmission");
        unsafe { libc::close(dup_fd) };
        c.state = crate::connection::ConnState::Closing;
        return false;
    }
    true
}

/// Queue data to the connection output buffer.
pub fn connection_queue_output(c: &mut Connection, data: Option<&[u8]>) -> bool {
    c.queue_output(data)
}

/// Queue data and flush immediately (state -> closing after queueing).
pub fn connection_queue_output_and_flush(c: &mut Connection, data: Option<&[u8]>) -> bool {
    let ok = c.queue_output(data);
    c.state = crate::connection::ConnState::Closing;
    crate::worker::notify_write(c.id);
    ok
}

/// JSON escape helper re-export for embedded web.
pub fn escape_json(value: &str) -> String {
    json_escape_string(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_request() {
        let raw = b"GET /udp/239.1.1.1:5000 HTTP/1.1\r\nHost: x\r\n\r\n";
        let r = phr_parse_request_head(raw).unwrap().unwrap();
        assert_eq!(r.1, "GET");
        assert_eq!(r.2, "/udp/239.1.1.1:5000");
        assert_eq!(r.4.len(), 1);
        assert_eq!(r.4[0].name.as_deref(), Some("Host"));
        assert_eq!(r.4[0].value, "x");
    }

    #[test]
    fn parses_incomplete_request() {
        assert!(phr_parse_request_head(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap().is_none());
    }

    #[test]
    fn parses_folded_header() {
        let raw = b"GET / HTTP/1.1\r\nX-A: 1\r\n 2\r\n\r\n";
        let r = phr_parse_request_head(raw).unwrap().unwrap();
        assert_eq!(r.4.len(), 1);
        assert_eq!(r.4[0].value, "1 2");
    }

    #[test]
    fn parses_body() {
        let raw = b"POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        let mut buf = raw.to_vec();
        let mut req = HttpRequest::new();
        let r = http_parse_request(&mut buf, &mut req);
        assert_eq!(r, 1);
        assert_eq!(req.body, b"hello");
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_too_many_headers() {
        let mut raw = String::from("GET / HTTP/1.1\r\n");
        for i in 0..200 {
            raw.push_str(&format!("X-H{i}: v\r\n"));
        }
        raw.push_str("\r\n");
        assert!(phr_parse_request_head(raw.as_bytes()).is_err());
    }

    #[test]
    fn url_encode_decode_roundtrip() {
        assert_eq!(http_url_encode("a b/c~d_e"), "a%20b/c~d_e");
        assert_eq!(http_url_decode("a%20b%2Fc").unwrap(), "a b/c");
        assert!(http_url_decode("a%2").is_err());
        assert!(http_url_decode("a%zz").is_err());
    }

    #[test]
    fn etag_match_cases() {
        assert!(etag_matches("\"abc\"", "abc"));
        assert!(etag_matches("W/\"abc\"", "abc"));
        assert!(etag_matches("\"a\", \"b\"", "b"));
        assert!(etag_matches("*", "anything"));
        assert!(!etag_matches("\"x\"", "y"));
    }

    #[test]
    fn query_param_case_insensitive() {
        assert_eq!(http_parse_query_param("a=1&PLAYSEEK=2024", "playseek").unwrap(), "2024");
        assert!(http_parse_query_param("a=1", "b").is_none());
    }

    #[test]
    fn label_find_strip() {
        let mut u = "rtp://1.2.3.4:5000$cctv1".to_string();
        assert_eq!(http_find_url_label(&u), Some(18));
        http_strip_url_label(&mut u);
        assert_eq!(u, "rtp://1.2.3.4:5000");
        let mut p = "x${a}".to_string();
        assert_eq!(http_find_url_label(&p), None);
        http_strip_url_label(&mut p);
        assert_eq!(p, "x${a}");
    }

    #[test]
    fn ua_token_filter() {
        let mut out = String::new();
        filter_user_agent_token("Mozilla R2HTOKEN/abc rest", &mut out).unwrap();
        assert_eq!(out, "Mozilla rest");
        let mut out = String::new();
        filter_user_agent_token("R2HTOKEN/abc suffix", &mut out).unwrap();
        assert_eq!(out, "suffix");
        let mut out = String::new();
        filter_user_agent_token("prefix R2HTOKEN/abc", &mut out).unwrap();
        assert_eq!(out, "prefix");
    }

    #[test]
    fn parse_url_components_cases() {
        let (p, h, port, path) = parse_url_components("https://example.org:8443/prefix").unwrap();
        assert_eq!((p.as_str(), h.as_str(), port.as_str(), path.as_str()), ("https", "example.org", "8443", "/prefix"));
        let (_, h, _, _) = parse_url_components("http://[2001:db8::1]:8080/x").unwrap();
        assert_eq!(h, "2001:db8::1");
        let (_, h, port, _) = parse_url_components("10.0.0.1:5140").unwrap();
        assert_eq!((h.as_str(), port.as_str()), ("10.0.0.1", "5140"));
    }

    #[test]
    fn chunked_roundtrip() {
        let mut d = crate::http_chunked::ChunkedDecoder::new();
        let data = b"5\r\nhello\r\n0\r\n\r\n";
        let mut emitted = Vec::new();
        let r = crate::http_chunked::feed(&mut d, data, &mut |chunk| {
            emitted.extend_from_slice(chunk);
            0
        });
        assert_eq!(r, crate::http_chunked::DecodeResult::Done);
        assert_eq!(emitted, b"hello");
    }

    #[test]
    fn sanitize_filename() {
        assert_eq!(http_sanitize_download_filename("频道/a:b?.ts").unwrap(), "频道_a_b_.ts");
        assert!(http_sanitize_download_filename("///").is_none());
        assert_eq!(http_sanitize_download_filename("abc").unwrap(), "abc.ts");
    }
}
