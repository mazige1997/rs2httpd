//! Media service creation and lookup (port of src/service.c / service.h).

use crate::fcc::FccType;
use crate::http::{http_parse_query_param, http_strip_url_label, http_url_decode, http_url_decode_text, HTTP_URL_BUFFER_SIZE};
use crate::url_template::{url_template_has_placeholders, url_template_resolve, SeekParseResult};
use crate::utils::{logger, LogLevel};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

pub const HTTP_ADDR_COMPONENT_SIZE: usize = 256;
pub const HTTP_PORT_COMPONENT_SIZE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceType {
    Mrtp,
    Rtsp,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceSource {
    Inline,
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeekMode {
    Passthrough,
    Range,
}

pub const SEEK_MODE_DEFAULT_WINDOW_SECONDS: i32 = 3600;
pub const SEEK_MODE_MAX_WINDOW_SECONDS: i32 = 86400;

/// Seek parameters (seek_config_t).
#[derive(Debug, Clone)]
pub struct SeekConfig {
    pub param_name: Option<String>,
    pub param_value: Option<String>,
    pub begin_offset_seconds: i32,
    pub end_offset_seconds: i32,
    pub mode: SeekMode,
    pub mode_tz_explicit: bool,
    pub mode_tz_offset_seconds: i32,
    pub mode_window_seconds: i32,
    pub tz_explicit: bool,
    pub tz_offset_seconds: i32,
}

/// A media service (service_t). Addresses are stored as parsed SocketAddr.
#[derive(Debug, Clone)]
pub struct Service {
    pub url: String,
    pub msrc: Option<String>,
    pub service_type: ServiceType,
    pub source: ServiceSource,
    /// Resolved multicast address (addr)
    pub addr: Option<std::net::SocketAddr>,
    /// Resolved source address (msrc_addr)
    pub msrc_addr: Option<std::net::SocketAddr>,
    /// Resolved FCC server address (fcc_addr)
    pub fcc_addr: Option<std::net::SocketAddr>,
    pub fcc_type: FccType,
    pub fec_port: u16,
    pub rtp_url: Option<String>,
    pub rtsp_url: Option<String>,
    pub http_url: Option<String>,
    pub seek: SeekConfig,
    pub user_agent: Option<String>,
    pub ifname: Option<String>,
    pub ifname_fcc: Option<String>,
}

// ── Global services list + hashmap ───────────────────────────────────

static SERVICES: RwLock<Vec<Arc<Service>>> = RwLock::new(Vec::new());
static SERVICE_MAP: Mutex<Option<HashMap<String, Arc<Service>>>> = Mutex::new(None);

// Inline M3U buffer collected from [services] config sections
static INLINE_M3U: Mutex<String> = Mutex::new(String::new());

pub fn inline_m3u_reset() {
    INLINE_M3U.lock().unwrap().clear();
}

pub fn inline_m3u_has_content() -> bool {
    !INLINE_M3U.lock().unwrap().is_empty()
}

pub fn inline_m3u_append(line: &str) {
    let mut buf = INLINE_M3U.lock().unwrap();
    buf.push_str(line);
    buf.push('\n');
}

/// Create services from the collected inline M3U and release the buffer.
pub fn inline_m3u_flush() {
    let mut buf = INLINE_M3U.lock().unwrap();
    if !buf.is_empty() {
        crate::m3u::m3u_parse_and_create_services(&buf, Some("inline"));
        buf.clear();
    }
}

pub fn service_hashmap_init() {
    let mut map = SERVICE_MAP.lock().unwrap();
    if map.is_some() {
        logger(LogLevel::Warn, "Service hashmap already initialized");
        return;
    }
    *map = Some(HashMap::new());
    logger(LogLevel::Debug, "Service hashmap initialized");
}

fn service_hashmap_free() {
    let mut map = SERVICE_MAP.lock().unwrap();
    *map = None;
}

pub fn service_hashmap_add(service: Arc<Service>) {
    let mut map = SERVICE_MAP.lock().unwrap();
    if map.is_none() {
        logger(LogLevel::Error, "Service hashmap not initialized");
        return;
    }
    if let Some(old) = map.as_mut().unwrap().insert(service.url.clone(), service.clone()) {
        logger(
            LogLevel::Warn,
            &format!("Service URL already exists in hashmap (replaced): {}", old.url),
        );
    }
}

fn service_hashmap_remove(url: &str) {
    let mut map = SERVICE_MAP.lock().unwrap();
    if let Some(m) = map.as_mut() {
        m.remove(url);
    }
}

pub fn service_hashmap_get(url: &str) -> Option<Arc<Service>> {
    let map = SERVICE_MAP.lock().unwrap();
    map.as_ref().and_then(|m| m.get(url).cloned())
}

pub fn services_list() -> Vec<Arc<Service>> {
    SERVICES.read().unwrap().clone()
}

/// Append a service to the global list (used by M3U parsing).
pub fn services_list_for_append() -> impl std::ops::DerefMut<Target = Vec<Arc<Service>>> {
    SERVICES.write().unwrap()
}

/// Replace the global services list (service_replace_all).
pub fn service_replace_all(new_services: Vec<Arc<Service>>) {
    service_free_all();
    *SERVICES.write().unwrap() = new_services;
    service_hashmap_init();
    for s in services_list() {
        service_hashmap_add(s);
    }
}

/// Free all services (service_free_all).
pub fn service_free_all() {
    service_hashmap_free();
    SERVICES.write().unwrap().clear();
}

/// Free services from external M3U (service_free_external).
pub fn service_free_external() {
    let mut list = SERVICES.write().unwrap();
    let mut freed = 0;
    list.retain(|s| {
        if s.source == ServiceSource::External {
            service_hashmap_remove(&s.url);
            freed += 1;
            false
        } else {
            true
        }
    });
    logger(LogLevel::Info, &format!("Freed {freed} external M3U services"));
}

pub fn service_clone_all() -> Vec<Arc<Service>> {
    services_list()
}

/// Clone a service (deep copy; Arc makes this cheap, all fields immutable).
pub fn service_clone(service: &Arc<Service>) -> Option<Arc<Service>> {
    Some(service.clone())
}

// ── URL parsing helpers ──────────────────────────────────────────────

/// Split "addr[:port]" or "[ipv6][:port]"; port empty when absent.
fn parse_address_port(input: &str) -> Result<(String, String), ()> {
    if let Some(rest) = input.strip_prefix('[') {
        let close = rest.find(']').ok_or(())?;
        let addr = &rest[..close];
        let after = &rest[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p,
            None if after.is_empty() => "",
            None => return Err(()),
        };
        if addr.len() >= HTTP_ADDR_COMPONENT_SIZE || port.len() >= HTTP_PORT_COMPONENT_SIZE {
            return Err(());
        }
        Ok((addr.to_string(), port.to_string()))
    } else {
        match input.rfind(':') {
            Some(i) => {
                let addr = &input[..i];
                let port = &input[i + 1..];
                if addr.len() >= HTTP_ADDR_COMPONENT_SIZE || port.len() >= HTTP_PORT_COMPONENT_SIZE {
                    return Err(());
                }
                Ok((addr.to_string(), port.to_string()))
            }
            None => {
                if input.len() >= HTTP_ADDR_COMPONENT_SIZE {
                    return Err(());
                }
                Ok((input.to_string(), String::new()))
            }
        }
    }
}

#[derive(Debug, Default)]
struct RtpUrlComponents {
    multicast_addr: String,
    multicast_port: String,
    source_addr: String,
    source_port: String,
    fcc_addr: String,
    fcc_port: String,
    has_source: bool,
    has_fcc: bool,
    fcc_type: FccType,
    fec_port: u16,
}

/// Parse "[source@]multicast[:port][/][?query]".
fn parse_rtp_url_components(url_part: &str) -> Result<RtpUrlComponents, ()> {
    let mut components = RtpUrlComponents {
        fcc_type: FccType::Telecom,
        ..Default::default()
    };

    let decoded = http_url_decode(url_part)?;

    let (main_part, query) = match decoded.find('?') {
        Some(i) => (&decoded[..i], Some(&decoded[i + 1..])),
        None => (decoded.as_str(), None),
    };

    if let Some(query) = query {
        if let Some(fcc_value) = http_parse_query_param(query, "fcc") {
            if fcc_value.is_empty() {
                return Err(());
            }
            let (addr, port) = parse_address_port(&fcc_value)?;
            components.fcc_addr = addr;
            components.fcc_port = port;
            components.has_fcc = true;
        }

        // Unrecognized fcc-type and fec values keep the defaults
        if let Some(fcc_type_value) = http_parse_query_param(query, "fcc-type") {
            if fcc_type_value.eq_ignore_ascii_case("huawei") {
                components.fcc_type = FccType::Huawei;
            }
        }

        if let Some(fec_port_value) = http_parse_query_param(query, "fec") {
            if let Ok(port) = fec_port_value.parse::<i64>() {
                if port > 0 && port <= 65535 {
                    components.fec_port = port as u16;
                }
            }
        }
    }

    // Accept a trailing slash
    let main_part = main_part.strip_suffix('/').unwrap_or(main_part);

    let (source_part, multicast_part) = match main_part.rfind('@') {
        Some(i) => (&main_part[..i], &main_part[i + 1..]),
        None => ("", main_part),
    };

    let mut multicast_part = multicast_part;
    if !source_part.is_empty() {
        let (addr, port) = parse_address_port(source_part)?;
        components.source_addr = addr;
        components.source_port = port;
        components.has_source = true;
    } else {
        multicast_part = main_part;
    }

    if multicast_part.is_empty() {
        return Err(());
    }
    let (addr, port) = parse_address_port(multicast_part)?;
    components.multicast_addr = addr;
    components.multicast_port = port;

    if components.multicast_port.is_empty() {
        components.multicast_port = "1234".to_string();
    }

    Ok(components)
}

/// Resolve a UDP endpoint (SOCK_DGRAM), using the first result.
fn resolve_address(description: &str, addr: &str, port: &str) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let target = if port.is_empty() {
        format!("{addr}:0")
    } else {
        format!("{addr}:{port}")
    };
    match target.to_socket_addrs() {
        Ok(mut addrs) => {
            let first = addrs.next();
            if addrs.next().is_some() {
                logger(
                    LogLevel::Warn,
                    &format!("{description} address {addr} is ambiguous (multiple results)"),
                );
            }
            first
        }
        Err(e) => {
            logger(
                LogLevel::Error,
                &format!("Cannot resolve {description} address {addr}:{port}. GAI: {e}"),
            );
            None
        }
    }
}

// ── Query parameter extraction ───────────────────────────────────────

fn find_query_param_ci(query: &str, param_name: &str) -> Option<(usize, usize)> {
    // Returns (param_start, param_name_len) ranges in `query`
    let mut search_from = 0;
    let name_lower = param_name.to_ascii_lowercase();
    let q_lower = query.to_ascii_lowercase();
    while let Some(rel) = q_lower[search_from..].find(&name_lower) {
        let p = search_from + rel;
        let leading_ok = p == 1 || (p > 0 && query.as_bytes()[p - 1] == b'&');
        let trailing_ok = query.as_bytes().get(p + param_name.len()) == Some(&b'=');
        if leading_ok && trailing_ok {
            return Some((p, param_name.len()));
        }
        search_from = p + 1;
    }
    None
}

/// Remove one query param (and duplicates) and return its decoded value.
/// `query_with_qmark` includes the leading '?'. Returns
/// Ok(None) when absent, Ok(Some(value)) when present, Err on decode failure.
pub fn service_extract_query_param(query_with_qmark: &mut String, param_name: &str) -> Result<Option<String>, ()> {
    let mut found_value: Option<String> = None;
    let mut rc: i32 = 0;

    loop {
        let Some(qs) = query_with_qmark.strip_prefix('?').map(|_| 1usize) else {
            break;
        };
        let _ = qs;
        let match_pos = match find_query_param_ci(query_with_qmark, param_name) {
            Some((p, _)) => p,
            None => break,
        };
        let value_start = match_pos + param_name.len() + 1;
        let value_end = query_with_qmark[value_start..]
            .find('&')
            .map(|i| i + value_start)
            .unwrap_or(query_with_qmark.len());
        let value_len = value_end - value_start;

        if rc == 0 {
            let value = query_with_qmark[value_start..value_end].to_string();
            // URL decode (control chars are an error for upstream values)
            match http_url_decode_text(&value) {
                Ok(decoded) => {
                    found_value = Some(decoded);
                    rc = 1;
                }
                Err(_) => {
                    logger(
                        LogLevel::Error,
                        &format!("Failed to decode query param '{param_name}'"),
                    );
                    rc = -1;
                }
            }
        } else {
            logger(
                LogLevel::Warn,
                &format!("Duplicate query param '{param_name}' stripped to avoid upstream leak"),
            );
        }

        // Remove param (first: keep "?"; else remove including preceding '&')
        if match_pos == 1 {
            if value_end < query_with_qmark.len() && query_with_qmark.as_bytes()[value_end] == b'&' {
                query_with_qmark.replace_range(match_pos..value_end + 1, "");
            } else {
                query_with_qmark.clear();
            }
        } else {
            let amp = match_pos - 1;
            if value_end < query_with_qmark.len() && query_with_qmark.as_bytes()[value_end] == b'&' {
                query_with_qmark.replace_range(amp..value_end, "");
            } else {
                query_with_qmark.truncate(amp);
            }
        }
    }

    if rc == -1 {
        return Err(());
    }
    if rc == 0 {
        return Ok(None);
    }
    Ok(found_value)
}

/// Extract the seek time value: every occurrence removed; first non-template
/// value wins.
fn extract_seek_value(query: &mut String, seek: &mut SeekConfig) -> Result<(), ()> {
    let param_name = match &seek.param_name {
        Some(n) => n.clone(),
        None => return Ok(()),
    };
    loop {
        let match_pos = match find_query_param_ci(query, &param_name) {
            Some((p, _)) => p,
            None => break,
        };
        let value_start = match_pos + param_name.len() + 1;
        let value_end = query[value_start..]
            .find('&')
            .map(|i| i + value_start)
            .unwrap_or(query.len());
        let raw = query[value_start..value_end].to_string();

        let decoded = match http_url_decode_text(&raw) {
            Ok(d) => d,
            Err(_) => {
                logger(
                    LogLevel::Error,
                    &format!("Failed to decode {} parameter value", param_name),
                );
                return Err(());
            }
        };

        let take = match &seek.param_value {
            None => true,
            Some(existing) => {
                let existing_is_template = existing.contains('{') || existing.contains('}');
                let new_is_template = decoded.contains('{') || decoded.contains('}');
                existing_is_template && !new_is_template
            }
        };
        if take {
            seek.param_value = Some(decoded);
        }

        // remove
        if match_pos == 1 {
            if value_end < query.len() && query.as_bytes()[value_end] == b'&' {
                query.replace_range(match_pos..value_end + 1, "");
            } else {
                query.clear();
            }
        } else {
            let amp = match_pos - 1;
            if value_end < query.len() && query.as_bytes()[value_end] == b'&' {
                query.replace_range(amp..value_end, "");
            } else {
                query.truncate(amp);
            }
        }
    }
    Ok(())
}

/// Parse r2h-seek-mode value.
fn parse_seek_mode_value(value: &str, seek: &mut SeekConfig) {
    if value.is_empty() || value.eq_ignore_ascii_case("passthrough") {
        return;
    }
    if !value[..5.min(value.len())].eq_ignore_ascii_case("range") {
        logger(
            LogLevel::Warn,
            &format!("Unrecognized r2h-seek-mode value '{value}', falling back to passthrough"),
        );
        return;
    }
    let rest = &value[5..];
    if rest.is_empty() {
        seek.mode = SeekMode::Range;
        return;
    }
    if !rest.starts_with('(') {
        logger(
            LogLevel::Warn,
            &format!(
                "Invalid r2h-seek-mode value '{value}' (expected 'range(...)' or 'range'), falling back to passthrough"
            ),
        );
        return;
    }
    let inner_all = &rest[1..];
    let close = match inner_all.rfind(')') {
        Some(c) if c == inner_all.len() - 1 => c,
        Some(_) => {
            logger(
                LogLevel::Warn,
                &format!(
                    "Invalid r2h-seek-mode value '{value}' (trailing characters after ')'), falling back to passthrough"
                ),
            );
            return;
        }
        None => {
            logger(
                LogLevel::Warn,
                &format!("Invalid r2h-seek-mode value '{value}' (missing ')'), falling back to passthrough"),
            );
            return;
        }
    };
    // C uses strchr (first ')') and requires it to be the last char
    let close = inner_all.find(')').unwrap();
    if close != inner_all.len() - 1 {
        logger(
            LogLevel::Warn,
            &format!(
                "Invalid r2h-seek-mode value '{value}' (trailing characters after ')'), falling back to passthrough"
            ),
        );
        return;
    }
    let inner = &inner_all[..close];
    if inner.len() >= 64 {
        logger(
            LogLevel::Warn,
            &format!("r2h-seek-mode '{value}' too long, falling back to passthrough"),
        );
        return;
    }
    if inner.is_empty() {
        seek.mode = SeekMode::Range;
        return;
    }

    let mut tz_explicit = false;
    let mut tz_seconds = 0i32;
    let mut window_seconds = SEEK_MODE_DEFAULT_WINDOW_SECONDS;

    let (tz_part, secs_part) = match inner.find('/') {
        Some(i) => (Some(&inner[..i]), Some(&inner[i + 1..])),
        None => {
            if inner.len() >= 3 && inner[..3].eq_ignore_ascii_case("UTC") {
                (Some(inner), None)
            } else {
                (None, Some(inner))
            }
        }
    };

    if let Some(tz) = tz_part.filter(|t| !t.is_empty()) {
        match crate::timezone::parse_exact_utc_offset(tz) {
            Ok(seconds) => {
                tz_seconds = seconds;
                tz_explicit = true;
            }
            Err(_) => {
                logger(
                    LogLevel::Warn,
                    &format!("Invalid TZ '{tz}' in r2h-seek-mode, falling back to passthrough"),
                );
                return;
            }
        }
    }

    if let Some(secs) = secs_part.filter(|s| !s.is_empty()) {
        match secs.parse::<i64>() {
            Ok(w) if w > 0 && w <= SEEK_MODE_MAX_WINDOW_SECONDS as i64 => {
                window_seconds = w as i32;
            }
            _ => {
                logger(
                    LogLevel::Warn,
                    &format!(
                        "Invalid window seconds '{secs}' in r2h-seek-mode (must be 1-{SEEK_MODE_MAX_WINDOW_SECONDS}), falling back to passthrough"
                    ),
                );
                return;
            }
        }
    }

    seek.mode = SeekMode::Range;
    seek.mode_tz_explicit = tz_explicit;
    seek.mode_tz_offset_seconds = tz_seconds;
    seek.mode_window_seconds = window_seconds;
}

fn parse_seek_offset_component(value: &str) -> Result<i32, ()> {
    if value.is_empty() {
        return Err(());
    }
    let v: i64 = value.parse().map_err(|_| ())?;
    if v < i32::MIN as i64 || v > i32::MAX as i64 {
        return Err(());
    }
    Ok(v as i32)
}

fn parse_seek_offset_value(value: &str) -> Result<(i32, i32), ()> {
    match value.find(',') {
        None => {
            let b = parse_seek_offset_component(value)?;
            Ok((b, b))
        }
        Some(i) => {
            if value[i + 1..].contains(',') {
                return Err(());
            }
            let b = parse_seek_offset_component(&value[..i])?;
            let e = parse_seek_offset_component(&value[i + 1..])?;
            Ok((b, e))
        }
    }
}

/// Take the seek parameters out of the query starting at the '?'.
fn extract_seek_config(query_with_qmark: &mut String, seek: &mut SeekConfig) -> Result<(), ()> {
    seek.mode_window_seconds = SEEK_MODE_DEFAULT_WINDOW_SECONDS;

    let mut name = match service_extract_query_param(query_with_qmark, "r2h-seek-name") {
        Ok(Some(n)) => Some(n),
        Ok(None) => None,
        Err(_) => None,
    };

    if let Ok(Some(buf)) = service_extract_query_param(query_with_qmark, "r2h-seek-offset") {
        match parse_seek_offset_value(&buf) {
            Ok((b, e)) => {
                seek.begin_offset_seconds = b;
                seek.end_offset_seconds = e;
            }
            Err(_) => logger(LogLevel::Warn, "Invalid r2h-seek-offset value, ignoring"),
        }
    }

    if let Ok(Some(buf)) = service_extract_query_param(query_with_qmark, "r2h-seek-mode") {
        parse_seek_mode_value(&buf, seek);
    }

    if let Ok(Some(buf)) = service_extract_query_param(query_with_qmark, "r2h-seek-tz") {
        match crate::timezone::parse_exact_utc_offset(&buf) {
            Ok(offset) => {
                seek.tz_explicit = true;
                seek.tz_offset_seconds = offset;
            }
            Err(_) => logger(
                LogLevel::Warn,
                &format!(
                    "Invalid r2h-seek-tz value '{buf}' (expected UTC, UTC+N or UTC-N), ignoring"
                ),
            ),
        }
    }

    // Without r2h-seek-name use playseek, then tvdr, spelled as in the URL
    let mut has_name = name.is_some();
    if !has_name && !query_with_qmark.is_empty() {
        for known in ["playseek", "tvdr"] {
            if let Some((pos, _)) = find_query_param_ci(query_with_qmark, known) {
                // exact spelling as it appears in the URL
                let end = query_with_qmark[pos..]
                    .find(['=', '&'])
                    .map(|i| i + pos)
                    .unwrap_or(query_with_qmark.len());
                name = Some(query_with_qmark[pos..end].to_string());
                has_name = true;
                break;
            }
        }
    }

    if !has_name {
        return Ok(());
    }

    seek.param_name = name;
    extract_seek_value(query_with_qmark, seek)?;

    logger(
        LogLevel::Debug,
        &format!(
            "Seek parameter {}: {} (offset {:+},{:+} s, mode {})",
            seek.param_name.as_deref().unwrap_or(""),
            seek.param_value.as_deref().unwrap_or("none"),
            seek.begin_offset_seconds,
            seek.end_offset_seconds,
            if seek.mode == SeekMode::Range { "range" } else { "passthrough" }
        ),
    );
    Ok(())
}

fn extract_ifname(query: &mut String, param_name: &str) -> Option<String> {
    match service_extract_query_param(query, param_name) {
        Ok(Some(v)) => Some(v),
        _ => None,
    }
}

fn extract_common_params(query: &mut String, service: &mut Service) {
    service.ifname = extract_ifname(query, "r2h-ifname");
    service.ifname_fcc = extract_ifname(query, "r2h-ifname-fcc");
    let _ = service_extract_query_param(query, "r2h-token");
    let _ = service_extract_query_param(query, "r2h-filename");
}

/// Append r2h-seek-tz=UTC to a proxy URL unless already present.
/// Returns Ok(true) appended, Ok(false) already present, Err too long.
pub fn service_append_seek_tz_utc(url: &mut String) -> Result<bool, ()> {
    const PARAM: &str = "r2h-seek-tz=UTC";
    let insert_pos = url.find('#').unwrap_or(url.len());
    let head = &url[..insert_pos];
    let query_start = head.find('?');

    if let Some(qs) = query_start {
        let query = &head[qs..];
        if find_query_param_ci(query, "r2h-seek-tz").is_some() {
            return Ok(false);
        }
    }

    let has_query = query_start.is_some();
    // Separator ('?' or '&'), skipping the '&' after a bare '?'
    let need_separator = !(has_query && query_start == Some(insert_pos - 1));
    let insert_len = PARAM.len() + if need_separator { 1 } else { 0 };

    if url.len() + insert_len >= HTTP_URL_BUFFER_SIZE {
        logger(LogLevel::Error, "URL too long to append r2h-seek-tz");
        return Err(());
    }

    let mut insertion = String::new();
    if need_separator {
        insertion.push(if has_query { '&' } else { '?' });
    }
    insertion.push_str(PARAM);
    url.insert_str(insert_pos, &insertion);
    Ok(true)
}

// ── Seek value parsing (service_parse_seek_value) ────────────────────

fn is_valid_seek_time_value(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    crate::timezone::parse_to_utc(value, 0, 0).is_ok()
}

fn find_seek_range_separator(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' {
            let begin_candidate = &value[..i];
            if !begin_candidate.is_empty() && begin_candidate.len() < 128 && is_valid_seek_time_value(begin_candidate) {
                let end_candidate = &value[i + 1..];
                if end_candidate.is_empty() || is_valid_seek_time_value(end_candidate) {
                    // In "<time>-0530" the tail also parses as a timestamp, but
                    // the whole value is a single time with a ±HHMM suffix.
                    if end_candidate.len() == 4 && is_valid_seek_time_value(value) {
                        return None;
                    }
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn parse_seek_time(
    text: &str,
    tz_offset_seconds: i32,
    offset_seconds: i32,
) -> Result<(i64, TmUtcParts, bool), ()> {
    use crate::timeutil;
    if text.is_empty() {
        return Err(());
    }
    let utc = crate::timezone::parse_to_utc(text, tz_offset_seconds, offset_seconds)?;
    // A time that states its own zone parses the same under any time zone
    let mut tz_applied = false;
    if let Ok(unshifted) = crate::timezone::parse_to_utc(text, 0, offset_seconds) {
        if unshifted != utc {
            tz_applied = true;
        }
    }
    let tm_utc = timeutil::gmtime(utc).ok_or(())?;
    let local = utc + tz_offset_seconds as i64;
    let tm_local = timeutil::gmtime(local).ok_or(())?;
    Ok((
        utc,
        TmUtcParts {
            tm_utc,
            tm_local,
        },
        tz_applied,
    ))
}

#[derive(Debug, Clone, Default)]
pub struct TmUtcParts {
    pub tm_utc: crate::timeutil::TmUtc,
    pub tm_local: crate::timeutil::TmUtc,
}

/// Analyze a seek parameter once (service_parse_seek_value).
pub fn service_parse_seek_value(seek: &SeekConfig, user_agent: Option<&str>) -> SeekParseResult {
    let mut result = SeekParseResult::default();
    result.seek_begin_offset_seconds = seek.begin_offset_seconds;
    result.seek_end_offset_seconds = seek.end_offset_seconds;
    result.now_utc = crate::timezone::now_utc();

    // r2h-seek-tz takes precedence over the User-Agent TZ/ marker.
    if seek.tz_explicit {
        result.tz_offset_seconds = seek.tz_offset_seconds;
    } else if let Some(ua) = user_agent {
        if let Ok(offset) = crate::timezone::parse_from_user_agent(ua) {
            result.tz_offset_seconds = offset;
        }
    }

    let param_value = match &seek.param_value {
        Some(v) if !v.is_empty() => v.clone(),
        _ => return result,
    };

    result.has_seek = true;
    if let Some(sep) = find_seek_range_separator(&param_value) {
        result.has_range_separator = true;
        result.begin_str = param_value[..sep].to_string();
        result.end_str = param_value[sep + 1..].to_string();
    } else {
        result.begin_str = param_value.clone();
    }
    result.has_begin = !result.begin_str.is_empty();
    result.has_end = !result.end_str.is_empty();

    if let Ok((utc, parts, tz_applied)) =
        parse_seek_time(&result.begin_str, result.tz_offset_seconds, seek.begin_offset_seconds)
    {
        result.begin_parsed = true;
        result.begin_utc = utc;
        result.begin_tm_utc = parts.tm_utc;
        result.begin_tm_local = parts.tm_local;
        result.tz_applied |= tz_applied;
    }
    if let Ok((utc, parts, tz_applied)) =
        parse_seek_time(&result.end_str, result.tz_offset_seconds, seek.end_offset_seconds)
    {
        result.end_parsed = true;
        result.end_utc = utc;
        result.end_tm_utc = parts.tm_utc;
        result.end_tm_local = parts.tm_local;
        result.tz_applied |= tz_applied;
    }

    // Recent-clock optimization: opt-in via r2h-seek-mode=range(...)
    if seek.mode == SeekMode::Range && result.begin_parsed {
        let tz = if seek.mode_tz_explicit {
            seek.mode_tz_offset_seconds
        } else {
            result.tz_offset_seconds
        };
        if let Ok(begin_utc) = crate::timezone::parse_to_utc(&result.begin_str, tz, seek.begin_offset_seconds) {
            if begin_utc <= result.now_utc
                && result.now_utc - begin_utc < seek.mode_window_seconds as i64
            {
                if let Some(tm) = crate::timeutil::gmtime(begin_utc) {
                    result.is_recent = true;
                    result.recent_clock_tm_utc = tm;
                }
            }
        }
    }

    result
}

fn convert_seek_time(text: &str, tz_offset_seconds: i32, offset_seconds: i32) -> String {
    if text.is_empty() {
        return text.to_string();
    }
    match crate::timezone::convert_time_with_offset(text, tz_offset_seconds, offset_seconds) {
        Ok(s) => s,
        Err(_) => text.to_string(),
    }
}

fn format_seek_value(parse_result: &SeekParseResult) -> String {
    let begin_utc = convert_seek_time(
        &parse_result.begin_str,
        parse_result.tz_offset_seconds,
        parse_result.seek_begin_offset_seconds,
    );
    let end_utc = convert_seek_time(
        &parse_result.end_str,
        parse_result.tz_offset_seconds,
        parse_result.seek_end_offset_seconds,
    );
    let out = format!(
        "{}{}{}",
        begin_utc,
        if parse_result.has_range_separator { "-" } else { "" },
        end_utc
    );
    logger(LogLevel::Debug, &format!("UTC seek parameter: '{out}'"));
    out
}

/// Format a recent seek begin time for RTSP PLAY Range clock headers.
/// Returns Ok(Some(value)) formatted, Ok(None) not applicable.
pub fn service_format_recent_seek_range(parse_result: &SeekParseResult) -> Result<Option<String>, ()> {
    if !parse_result.is_recent || !parse_result.begin_parsed {
        return Ok(None);
    }
    let t = &parse_result.recent_clock_tm_utc;
    Ok(Some(format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )))
}

/// Resolve upstream URL by template substitution or query-append.
pub fn service_resolve_upstream_url(
    url: &str,
    seek_param_name: Option<&str>,
    parse_result: &SeekParseResult,
) -> Result<String, ()> {
    if url_template_has_placeholders(url) {
        return url_template_resolve(url, parse_result);
    }

    let mut output = url.to_string();
    if output.len() >= HTTP_URL_BUFFER_SIZE {
        logger(LogLevel::Error, "Upstream URL too long");
        return Err(());
    }

    let seek_param_name = match seek_param_name {
        Some(n) if !n.is_empty() => n,
        _ => return Ok(output),
    };
    if !parse_result.has_seek {
        return Ok(output);
    }

    let value = format_seek_value(parse_result);
    let sep = if url.contains('?') { '&' } else { '?' };
    output.push(sep);
    output.push_str(seek_param_name);
    output.push('=');
    // A raw space would break the upstream request line
    for c in value.chars() {
        if c == ' ' {
            output.push_str("%20");
        } else {
            output.push(c);
        }
    }
    if output.len() >= HTTP_URL_BUFFER_SIZE {
        logger(LogLevel::Error, "URL too long to append seek parameter");
        return Err(());
    }
    Ok(output)
}

// ── Service creation from URLs ───────────────────────────────────────

fn normalize_service_url<'a>(
    url: &'a str,
    path_prefix: &str,
    url_prefix: &str,
    scheme: &str,
) -> Option<&'a str> {
    let rest = if url.starts_with(path_prefix) {
        &url[path_prefix.len()..]
    } else if url.starts_with(url_prefix) {
        &url[url_prefix.len()..]
    } else {
        return None;
    };
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    if scheme.len() + rest.len() >= HTTP_URL_BUFFER_SIZE {
        return None;
    }
    Some(rest)
}

fn create_unicast_service(
    typ: ServiceType,
    url: &str,
    path_prefix: &str,
    scheme: &str,
) -> Option<Service> {
    let rest = normalize_service_url(url, path_prefix, scheme, scheme)?;
    let mut upstream_url = format!("{scheme}{rest}");
    // Accept percent-encoded IPv6 brackets (%5B...%5D) in the authority
    let authority = upstream_url[scheme.len()..].to_string();
    match crate::utils::url_normalize_encoded_ipv6_authority(&authority) {
        Ok(Some(new_authority)) => {
            upstream_url = format!("{}{}", &upstream_url[..scheme.len()], new_authority);
        }
        Ok(None) => {}
        Err(_) => {
            logger(
                LogLevel::Error,
                &format!("Invalid or too long {scheme} URL: {url}"),
            );
            return None;
        }
    }

    let mut service = Service {
        url: url.to_string(),
        service_type: typ,
        ..Default::default()
    };

    if let Some(qpos) = upstream_url.find('?') {
        let mut query = upstream_url[qpos..].to_string();
        if extract_seek_config(&mut query, &mut service.seek).is_err() {
            logger(LogLevel::Error, &format!("Invalid seek parameters in {scheme} URL: {url}"));
            return None;
        }
        extract_common_params(&mut query, &mut service);
        // Rebuild the URL with consumed params
        upstream_url = format!("{}{}", &upstream_url[..qpos], query);
    }

    if typ == ServiceType::Rtsp {
        service.rtsp_url = Some(upstream_url.clone());
    } else {
        service.http_url = Some(upstream_url.clone());
    }

    logger(
        LogLevel::Debug,
        &format!("Created service: {url} -> {upstream_url}"),
    );
    Some(service)
}

pub fn service_create_from_http_url(http_url: &str) -> Option<Service> {
    create_unicast_service(ServiceType::Http, http_url, "/http/", "http://")
}

pub fn service_create_from_rtsp_url(http_url: &str) -> Option<Service> {
    create_unicast_service(ServiceType::Rtsp, http_url, "/rtsp/", "rtsp://")
}

pub fn service_create_from_udpxy_url(url: &str) -> Option<Service> {
    if url.starts_with("/rtp/") || url.starts_with("/udp/") {
        return service_create_from_rtp_url(url);
    }
    if url.starts_with("/rtsp/") {
        return service_create_from_rtsp_url(url);
    }
    if url.starts_with("/http/") {
        return service_create_from_http_url(url);
    }
    logger(
        LogLevel::Debug,
        &format!("Invalid URL format (must start with /rtp/, /udp/, /rtsp/, or /http/): {url}"),
    );
    None
}

pub fn service_create_from_rtp_url(http_url: &str) -> Option<Service> {
    let rest = normalize_service_url(http_url, "/rtp/", "rtp://", "rtp://")
        .or_else(|| normalize_service_url(http_url, "/udp/", "udp://", "rtp://"))?;
    let mut rtp_url = format!("rtp://{rest}");

    let mut service = Service {
        url: http_url.to_string(),
        service_type: ServiceType::Mrtp,
        ..Default::default()
    };

    if let Some(qpos) = rtp_url.find('?') {
        let mut query = rtp_url[qpos..].to_string();
        extract_common_params(&mut query, &mut service);
        rtp_url = format!("{}{}", &rtp_url[..qpos], query);
    }
    service.rtp_url = Some(rtp_url.clone());

    // The URL part after the scheme holds components; $label was stripped
    let url_part = &rtp_url["rtp://".len()..];
    let components = match parse_rtp_url_components(url_part) {
        Ok(c) => c,
        Err(_) => {
            logger(LogLevel::Error, &format!("Failed to parse RTP URL components: {http_url}"));
            return None;
        }
    };

    service.fcc_type = components.fcc_type;
    service.fec_port = components.fec_port;

    service.addr = resolve_address("multicast", &components.multicast_addr, &components.multicast_port);
    service.rtp_url = Some(rtp_url);

    if components.has_source {
        service.msrc = Some(components.source_addr.clone());
        service.msrc_addr = resolve_address("source", &components.source_addr, &components.source_port);
        if service.msrc_addr.is_none() {
            return None;
        }
    }

    if components.has_fcc {
        service.fcc_addr = resolve_address("FCC", &components.fcc_addr, &components.fcc_port);
        if service.fcc_addr.is_none() {
            return None;
        }
        // FCC packets carry 4-byte IPv4 addresses; no known IPv6 variant.
        let fcc_is_v4 = service
            .fcc_addr
            .map(|a| a.is_ipv4())
            .unwrap_or(false);
        let mcast_is_v4 = service.addr.map(|a| a.is_ipv4()).unwrap_or(false);
        if !fcc_is_v4 || !mcast_is_v4 {
            logger(
                LogLevel::Warn,
                &format!(
                    "FCC is IPv4-only (protocol limitation), ignoring fcc={}:{} and falling back to plain multicast",
                    components.fcc_addr, components.fcc_port
                ),
            );
            service.fcc_addr = None;
        }
    }

    logger(LogLevel::Debug, &format!("Created RTP service from URL: {http_url}"));
    Some(service)
}

// ── Query merge (service_create_with_query_merge) ────────────────────

struct QueryParam<'a> {
    text: &'a str,
    name_len: usize,
}

fn next_param<'a>(cursor: &mut &'a str) -> Option<QueryParam<'a>> {
    if cursor.is_empty() {
        return None;
    }
    let text = *cursor;
    let len = text.find('&').unwrap_or(text.len());
    let name_len = text[..len].find('=').unwrap_or(len);
    *cursor = if len < text.len() { &text[len + 1..] } else { "" };
    Some(QueryParam { text: &text[..len], name_len })
}

fn same_param_name(a: &QueryParam, b: &QueryParam) -> bool {
    a.name_len == b.name_len && a.text[..a.name_len] == b.text[..b.name_len]
}

fn query_has_param(query: &str, param: &QueryParam, end: Option<usize>) -> bool {
    let mut cursor = query;
    while let Some(other) = next_param(&mut cursor) {
        if let Some(e) = end {
            // other.text is a subslice; approximate position check by offset
            let offset = unsafe { other.text.as_ptr().offset_from(query.as_ptr()) } as usize;
            if offset >= e {
                return false;
            }
        }
        if same_param_name(&other, param) {
            return true;
        }
    }
    false
}

/// Merge query strings (without the leading '?') with override semantics.
fn merge_query_strings(base_query: &str, override_query: &str) -> String {
    let mut out = String::new();
    let mut append = |param: &QueryParam, out: &mut String| {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(param.text);
    };

    let mut cursor = base_query;
    while let Some(param) = next_param(&mut cursor) {
        if !query_has_param(override_query, &param, None) {
            append(&param, &mut out);
        } else {
            // First base occurrence emits all override instances
            let is_first = !query_has_param(base_query, &param, {
                let offset = unsafe { param.text.as_ptr().offset_from(base_query.as_ptr()) } as usize;
                Some(offset)
            });
            if is_first {
                let mut ocursor = override_query;
                while let Some(other) = next_param(&mut ocursor) {
                    if same_param_name(&other, &param) {
                        append(&other, &mut out);
                    }
                }
            }
        }
    }

    let mut ocursor = override_query;
    while let Some(param) = next_param(&mut ocursor) {
        if !query_has_param(base_query, &param, None) {
            append(&param, &mut out);
        }
    }
    out
}

/// Append a configured r2h-* parameter to the merged URL unless the request
/// carries its own.
fn append_configured_param(url: &mut String, request_query: &str, name: &str, value: &str) -> Result<(), ()> {
    if find_query_param_ci(request_query, name).is_some() {
        return Ok(());
    }
    let sep = if url.contains('?') { '&' } else { '?' };
    url.push(sep);
    url.push_str(name);
    url.push('=');
    url.push_str(value);
    if url.len() >= HTTP_URL_BUFFER_SIZE {
        return Err(());
    }
    Ok(())
}

/// Create a new service derived from a configured service, applying any
/// request-side query parameters with request-wins precedence.
pub fn service_create_with_query_merge(
    configured_service: &Arc<Service>,
    request_url: &str,
    expected_type: ServiceType,
) -> Option<Service> {
    if configured_service.service_type != expected_type {
        logger(LogLevel::Error, "Invalid parameters for query merge");
        return None;
    }

    let base_url = match expected_type {
        ServiceType::Rtsp => configured_service.rtsp_url.as_deref(),
        ServiceType::Http => configured_service.http_url.as_deref(),
        ServiceType::Mrtp => configured_service.rtp_url.as_deref(),
    };
    let base_url = match base_url {
        Some(u) => u,
        None => {
            logger(LogLevel::Error, "Configured service has no upstream URL");
            return None;
        }
    };

    let request_query = match request_url.find('?') {
        Some(i) => Some(&request_url[i..]),
        None => {
            // No query: deep clone of the configured service
            return Some((**configured_service).clone());
        }
    };
    let request_query = request_query.unwrap();

    let base_len = base_url.find('?').unwrap_or(base_url.len());
    if base_len + 1 >= HTTP_URL_BUFFER_SIZE {
        logger(LogLevel::Error, "Upstream URL too long for merging");
        return None;
    }
    let base_query = if base_len < base_url.len() { &base_url[base_len + 1..] } else { "" };
    let mut merged_url = format!("{}?{}", &base_url[..base_len], merge_query_strings(base_query, &request_query[1..]));

    // Put back configured r2h-* parameters the request does not override
    let seek = &configured_service.seek;
    let mut failed = false;
    if let Some(pn) = &seek.param_name {
        if append_configured_param(&mut merged_url, request_query, "r2h-seek-name", pn).is_err() {
            failed = true;
        }
    }
    if seek.begin_offset_seconds != 0 || seek.end_offset_seconds != 0 {
        let value = format!("{},{}", seek.begin_offset_seconds, seek.end_offset_seconds);
        if append_configured_param(&mut merged_url, request_query, "r2h-seek-offset", &value).is_err() {
            failed = true;
        }
    }
    if seek.mode == SeekMode::Range {
        let value = if seek.mode_tz_explicit {
            format!(
                "range(UTC{:+}/{})",
                seek.mode_tz_offset_seconds / 3600,
                seek.mode_window_seconds
            )
        } else {
            format!("range(/{})", seek.mode_window_seconds)
        };
        if append_configured_param(&mut merged_url, request_query, "r2h-seek-mode", &value).is_err() {
            failed = true;
        }
    }
    if seek.tz_explicit {
        let value = format!("UTC{:+}", seek.tz_offset_seconds / 3600);
        if append_configured_param(&mut merged_url, request_query, "r2h-seek-tz", &value).is_err() {
            failed = true;
        }
    }
    if let Some(ifn) = &configured_service.ifname {
        if append_configured_param(&mut merged_url, request_query, "r2h-ifname", ifn).is_err() {
            failed = true;
        }
    }
    if let Some(ifn) = &configured_service.ifname_fcc {
        if append_configured_param(&mut merged_url, request_query, "r2h-ifname-fcc", ifn).is_err() {
            failed = true;
        }
    }

    if failed || merged_url.len() >= HTTP_URL_BUFFER_SIZE {
        logger(
            LogLevel::Error,
            &format!(
                "Merged {} URL too long",
                match expected_type {
                    ServiceType::Rtsp => "RTSP",
                    ServiceType::Http => "HTTP",
                    ServiceType::Mrtp => "RTP",
                }
            ),
        );
        return None;
    }

    logger(LogLevel::Debug, &format!("Creating service with merged URL: {merged_url}"));

    let mut service = match expected_type {
        ServiceType::Rtsp => service_create_from_rtsp_url(&merged_url)?,
        ServiceType::Http => service_create_from_http_url(&merged_url)?,
        ServiceType::Mrtp => service_create_from_rtp_url(&merged_url)?,
    };
    // The request URL keeps its $label stripped for matching, but the service
    // URL records the merged request
    let mut url_labelless = request_url.to_string();
    http_strip_url_label(&mut url_labelless);
    service.url = url_labelless;
    Some(service)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udpxy_url() {
        let s = service_create_from_udpxy_url("/udp/239.1.1.1:5000").unwrap();
        assert_eq!(s.service_type, ServiceType::Mrtp);
        assert_eq!(s.addr.unwrap().to_string(), "239.1.1.1:5000");
        let s = service_create_from_udpxy_url("/rtp/239.1.1.1:5000@10.0.0.2:0").unwrap();
        assert_eq!(s.msrc.as_deref(), Some("10.0.0.2"));
    }

    #[test]
    fn udpxy_url_fcc() {
        let s = service_create_from_udpxy_url("/udp/239.1.1.1:5000?fcc=10.0.0.1:8020&fcc-type=huawei&fec=65000").unwrap();
        assert_eq!(s.fcc_addr.unwrap().to_string(), "10.0.0.1:8020");
        assert_eq!(s.fcc_type, FccType::Huawei);
        assert_eq!(s.fec_port, 65000);
    }

    #[test]
    fn rtsp_url_query_extraction() {
        let s = service_create_from_rtsp_url("/rtsp/1.2.3.4:554/live?playseek=20250101120000-20250101130000&r2h-token=x").unwrap();
        assert_eq!(s.service_type, ServiceType::Rtsp);
        assert_eq!(s.rtsp_url.as_deref(), Some("rtsp://1.2.3.4:554/live"));
        assert_eq!(s.seek.param_name.as_deref(), Some("playseek"));
        assert_eq!(s.seek.param_value.as_deref(), Some("20250101120000-20250101130000"));
        assert!(s.r2h_token_stripped());
    }

    #[test]
    fn query_merge() {
        let configured = service_create_from_rtsp_url("/rtsp/1.2.3.4:554/live?a=1&b=2").unwrap();
        let merged = service_create_with_query_merge(&Arc::new(configured), "/rtsp/1.2.3.4:554/live?a=9&c=3", ServiceType::Rtsp).unwrap();
        let url = merged.rtsp_url.unwrap();
        assert!(url.starts_with("rtsp://1.2.3.4:554/live?"));
        assert!(url.contains("a=9"), "override wins: {url}");
        assert!(url.contains("b=2"), "base kept: {url}");
        assert!(url.contains("c=3"), "appended: {url}");
        assert!(!url.contains("a=1"), "base a replaced: {url}");
    }

    #[test]
    fn seek_parse() {
        let s = service_create_from_rtsp_url("/rtsp/1.2.3.4/live?playseek=20250101120000-20250101130000").unwrap();
        let r = service_parse_seek_value(&s.seek, Some("Test TZ/UTC+8"));
        assert!(r.has_seek && r.has_range_separator);
        assert!(r.begin_parsed && r.end_parsed);
        assert_eq!(r.tz_offset_seconds, 8 * 3600);
    }
}

impl Service {
    fn r2h_token_stripped(&self) -> bool {
        // helper used by tests to assert token removal
        self.rtsp_url
            .as_ref()
            .map(|u| !u.contains("r2h-token"))
            .unwrap_or(false)
    }
}

impl Default for SeekConfig {
    fn default() -> Self {
        Self {
            param_name: None,
            param_value: None,
            begin_offset_seconds: 0,
            end_offset_seconds: 0,
            mode: SeekMode::Passthrough,
            mode_tz_explicit: false,
            mode_tz_offset_seconds: 0,
            mode_window_seconds: SEEK_MODE_DEFAULT_WINDOW_SECONDS,
            tz_explicit: false,
            tz_offset_seconds: 0,
        }
    }
}

impl Default for Service {
    fn default() -> Self {
        Self {
            url: String::new(),
            msrc: None,
            service_type: ServiceType::Mrtp,
            source: ServiceSource::Inline,
            addr: None,
            msrc_addr: None,
            fcc_addr: None,
            fcc_type: FccType::Telecom,
            fec_port: 0,
            rtp_url: None,
            rtsp_url: None,
            http_url: None,
            seek: SeekConfig::default(),
            user_agent: None,
            ifname: None,
            ifname_fcc: None,
        }
    }
}
