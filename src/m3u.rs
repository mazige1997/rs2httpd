//! M3U playlist parsing/generation and external reload
//! (port of src/m3u.c / m3u.h).

use crate::config;
use crate::epg;
use crate::http::{http_find_url_label, http_strip_url_label, http_url_encode};
use crate::http_fetch;
use crate::service::{self, ServiceSource};
use crate::url_template::{url_template_analyze, url_template_has_placeholders};
use crate::utils::{logger, LogLevel};
use md5::{Digest, Md5};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const MAX_M3U_LINE: usize = 4096;
const MAX_SERVICE_NAME: usize = 256;
const MAX_URL_LENGTH: usize = 2048;
const MAX_M3U_CONTENT: usize = 10 * 1024 * 1024;
const M3U_BASE_URL_PLACEHOLDER: &str = "{BASE_URL}";

/// M3U cache for state tracking and the transformed playlist (m3u_cache_t).
#[derive(Default)]
pub struct M3uCache {
    pub retry_count: i32,
    pub next_retry_time: i64,
    /// Transformed M3U playlist content
    pub transformed_m3u: Vec<u8>,
    /// Marks end of inline content
    pub transformed_m3u_inline_end: usize,
    /// MD5 of the transformed playlist, recomputed only when it changes
    pub transformed_m3u_digest: [u8; 16],
    pub transformed_m3u_digest_valid: bool,
}

static M3U_CACHE: Mutex<M3uCache> = Mutex::new(M3uCache {
    retry_count: 0,
    next_retry_time: 0,
    transformed_m3u: Vec::new(),
    transformed_m3u_inline_end: 0,
    transformed_m3u_digest: [0; 16],
    transformed_m3u_digest_valid: false,
});

static FETCH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

pub fn m3u_get_cache() -> std::sync::MutexGuard<'static, M3uCache> {
    M3U_CACHE.lock().unwrap()
}

pub fn is_header(line: &str) -> bool {
    line.starts_with("#EXTM3U")
}

fn copy_attribute_value(p: &str) -> Option<String> {
    let p = p.trim_start();
    if let Some(rest) = p.strip_prefix('"') {
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    } else {
        let end = p.find(char::is_whitespace).unwrap_or(p.len());
        Some(p[..end].to_string())
    }
}

/// Extract an attribute from an EXTINF line, e.g. catchup-source="rtsp://..."
fn extract_attribute(line: &str, attr_name: &str) -> Option<String> {
    let pattern = format!("{attr_name}=");
    let idx = line.find(&pattern)?;
    copy_attribute_value(&line[idx + pattern.len()..])
}

/// Extract the EPG URL (x-tvg-url or url-tvg) from an #EXTM3U line.
fn extract_tvg_url(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for name in ["x-tvg-url=", "url-tvg="] {
        if let Some(idx) = lower.find(name) {
            if let Some(v) = copy_attribute_value(&line[idx + name.len()..]) {
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn is_http_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn is_private_ipv4(ip_str: &str) -> bool {
    use std::net::Ipv4Addr;
    match ip_str.parse::<Ipv4Addr>() {
        Ok(ip) => {
            let ip = u32::from(ip);
            (ip & 0xFF000000) == 0x0A000000
                || (ip & 0xFFF00000) == 0xAC100000
                || (ip & 0xFFFF0000) == 0xC0A80000
                || (ip & 0xFFC00000) == 0x64400000
                || (ip & 0xFFFF0000) == 0xA9FE0000
        }
        Err(_) => false,
    }
}

const ADDR_RANK_PRIVATE_IPV4: i32 = 0;
const ADDR_RANK_PUBLIC_IPV4: i32 = 1;
const ADDR_RANK_UPSTREAM_IPV4: i32 = 2;
const ADDR_RANK_IPV6: i32 = 3;
const ADDR_RANK_UPSTREAM_IPV6: i32 = 4;
const ADDR_RANK_NONE: i32 = 5;

fn is_upstream_interface(ifname: &str) -> bool {
    let cfg = config::config();
    [
        &cfg.upstream_interface,
        &cfg.upstream_interface_fcc,
        &cfg.upstream_interface_rtsp,
        &cfg.upstream_interface_multicast,
        &cfg.upstream_interface_http,
    ]
    .iter()
    .any(|u| !u.is_empty() && u.as_str() == ifname)
}

/// Pick the interface address clients are most likely to reach, else localhost.
fn select_local_host() -> String {
    let mut best_rank = ADDR_RANK_NONE;
    let mut host = "localhost".to_string();

    let interfaces = match if_addrs::get_if_addrs() {
        Ok(list) => list,
        Err(_) => {
            logger(LogLevel::Warn, "Failed to get network interfaces, using localhost");
            return host;
        }
    };

    for ifa in &interfaces {
        if ifa.is_loopback() {
            continue;
        }
        let addr = ifa.ip();
        let is_upstream = is_upstream_interface(&ifa.name);
        let rank = match addr {
            std::net::IpAddr::V4(v4) => {
                let s = v4.to_string();
                if is_upstream {
                    ADDR_RANK_UPSTREAM_IPV4
                } else if is_private_ipv4(&s) {
                    ADDR_RANK_PRIVATE_IPV4
                } else {
                    ADDR_RANK_PUBLIC_IPV4
                }
            }
            std::net::IpAddr::V6(v6) => {
                // Link-local addresses are unusable without a zone ID
                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    continue;
                }
                if is_upstream {
                    ADDR_RANK_UPSTREAM_IPV6
                } else {
                    ADDR_RANK_IPV6
                }
            }
        };
        if rank < best_rank {
            best_rank = rank;
            host = addr.to_string();
        }
    }
    host
}

/// Get server address as complete URL (get_server_address).
pub fn get_server_address() -> Option<String> {
    let cfg = config::config();
    let mut server_port = "5140".to_string();

    // Unix socket listeners do not provide a usable HTTP authority
    for ba in config::bind_addresses() {
        if ba.typ == config::BindType::Tcp {
            if let Some(service) = ba.service {
                server_port = service;
                break;
            }
        }
    }

    let mut protocol = String::new();
    let mut host: String;
    let mut port = String::new();
    let mut path = String::new();

    match &cfg.hostname {
        None => {
            host = select_local_host();
        }
        Some(h) if h.is_empty() => {
            host = select_local_host();
        }
        Some(h) => match crate::http::parse_url_components(h) {
            Ok((p, hh, pp, pa)) => {
                protocol = p;
                host = hh;
                port = pp;
                path = pa;
            }
            Err(_) => {
                protocol.clear();
                port.clear();
                path.clear();
                host = h.clone();
            }
        },
    }

    if protocol.is_empty() {
        protocol = "http".to_string();
        if port.is_empty() {
            port = server_port;
        }
    }

    let mut host_formatted = String::new();
    if !crate::utils::format_host_for_url(&host, &mut host_formatted) {
        return None;
    }

    let is_default_port = port.is_empty()
        || (protocol == "http" && port == "80")
        || (protocol == "https" && port == "443");
    let mut url = format!(
        "{}://{}{}",
        protocol,
        host_formatted,
        if is_default_port { String::new() } else { format!(":{port}") }
    );
    if url.len() >= 2048 {
        return None;
    }

    let url_path = if !path.is_empty() {
        path
    } else {
        "/".to_string()
    };
    let url_path = if !cfg.app_path_prefix.is_empty() {
        cfg.app_path_prefix.clone()
    } else {
        url_path
    };

    // Append path with trailing slash
    if url.len() + url_path.len() + 1 >= 2048 {
        logger(LogLevel::Error, "Server address is too long");
        return None;
    }
    url.push_str(&url_path);
    if !url_path.ends_with('/') {
        url.push('/');
    }
    Some(url)
}

/// Extract service name from EXTINF line (text after the last comma).
fn extract_service_name(line: &str) -> Option<String> {
    let comma_pos = line.rfind(',')?;
    let name_start = &line[comma_pos + 1..];
    let name = name_start.trim_start();
    if name.is_empty() {
        return None;
    }
    let name = name.trim_end();
    if name.len() >= MAX_SERVICE_NAME {
        return Some(name[..MAX_SERVICE_NAME - 1].to_string());
    }
    Some(name.to_string())
}

fn rewrite_catchup_mode_for_proxy(input_line: &str) -> String {
    match input_line.find("catchup=\"append\"") {
        None => input_line.to_string(),
        Some(idx) => {
            let mut out = String::with_capacity(input_line.len());
            out.push_str(&input_line[..idx]);
            out.push_str("catchup=\"default\"");
            out.push_str(&input_line[idx + "catchup=\"append\"".len()..]);
            out
        }
    }
}

/// Extract dynamic query parameters (containing { or }) from URL.
fn extract_dynamic_params(url: &str) -> Option<String> {
    let query_start = url.find('?')?;
    let mut result = String::new();
    let mut first_param = true;
    let mut param_start = query_start + 1;
    let bytes = url.as_bytes();

    while param_start < bytes.len() {
        let param_end = url[param_start..]
            .find('&')
            .map(|i| i + param_start)
            .unwrap_or(url.len());
        if let Some(eq) = url[param_start..param_end].find('=').map(|i| i + param_start) {
            let value_start = eq + 1;
            let has_placeholder = url[value_start..param_end]
                .bytes()
                .any(|b| b == b'{' || b == b'}' || b == b'$');
            if has_placeholder {
                if result.len() + (param_end - param_start) + 2 > MAX_URL_LENGTH {
                    logger(LogLevel::Warn, "Dynamic params exceed buffer size, truncating");
                    break;
                }
                if !first_param {
                    result.push('&');
                }
                result.push_str(&url[param_start..param_end]);
                first_param = false;
            }
        }
        if param_end >= bytes.len() {
            break;
        }
        param_start = param_end + 1;
    }

    if result.is_empty() {
        None
    } else {
        Some(result)
    }
}

fn extract_catchup_template_query(url: &str) -> Option<String> {
    let analysis = url_template_analyze(url).ok()?;
    if !analysis.needs_begin && !analysis.needs_end {
        return None;
    }

    let begin_value = if !analysis.begin_template.is_empty() {
        analysis.begin_template.clone()
    } else if analysis.needs_begin {
        "${utc}".to_string()
    } else {
        String::new()
    };
    let end_value = if !analysis.end_template.is_empty() {
        analysis.end_template.clone()
    } else if analysis.needs_end {
        "${utcend}".to_string()
    } else {
        String::new()
    };
    let seek_param_name = if !analysis.seek_param_name.is_empty() {
        analysis.seek_param_name.clone()
    } else {
        "playseek".to_string()
    };

    if analysis.needs_end {
        let query = format!("{seek_param_name}={begin_value}-{end_value}");
        if query.len() >= MAX_URL_LENGTH {
            logger(LogLevel::Warn, "Catchup template query exceeds buffer size");
            return None;
        }
        return Some(query);
    }

    let query = format!("{seek_param_name}={begin_value}");
    if query.len() >= MAX_URL_LENGTH {
        logger(LogLevel::Warn, "Catchup template query exceeds buffer size");
        return None;
    }
    Some(query)
}

fn build_appended_catchup_url(base_url: &str, catchup_source: &str) -> Option<String> {
    if catchup_source.is_empty() {
        return None;
    }
    let separator = if base_url.contains('?') { "&" } else { "?" };
    let suffix = if catchup_source.starts_with('?') || catchup_source.starts_with('&') {
        &catchup_source[1..]
    } else {
        catchup_source
    };
    let out = format!("{base_url}{separator}{suffix}");
    if out.len() >= MAX_URL_LENGTH {
        logger(LogLevel::Warn, "Appended catchup URL exceeds buffer size");
        return None;
    }
    Some(out)
}

/// Extract actual URL from http://host:port/protocol/actual_url format.
fn extract_wrapped_url(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return None;
    }
    let scheme_end = url.find("://")?;
    let mut host_start = scheme_end + 3;

    // For IPv6, skip to closing bracket first
    let search_from = if url[host_start..].starts_with('[') {
        match url[host_start..].find(']') {
            Some(i) => host_start + i,
            None => return None,
        }
    } else {
        host_start
    };

    let path_start = url[search_from..].find('/')? + search_from;
    let mut path_start = path_start + 1;

    let cfg = config::config();
    if !cfg.app_path_route.is_empty() {
        let prefix = &cfg.app_path_route;
        if url[path_start..].starts_with(prefix)
            && url.as_bytes().get(path_start + prefix.len()) == Some(&b'/')
        {
            path_start += prefix.len() + 1;
        }
    }

    let protocol_end = url[path_start..].find('/')? + path_start;
    let protocol = &url[path_start..protocol_end];
    if protocol.len() >= 16 {
        return None;
    }
    let protocol = protocol.to_ascii_lowercase();
    if !["rtp", "udp", "rtsp", "http"].contains(&protocol.as_str()) {
        return None;
    }

    let rest = &url[protocol_end + 1..];
    if protocol.len() + 3 + rest.len() >= MAX_URL_LENGTH {
        return None;
    }
    Some(format!("{protocol}://{rest}"))
}

fn build_service_url(service_name: &str, query_params: Option<&str>) -> Option<String> {
    let has_query_params = query_params.map(|q| !q.is_empty()).unwrap_or(false);
    let cfg = config::config();
    let has_r2h_token = cfg.r2h_token.as_deref().map(|t| !t.is_empty()).unwrap_or(false);

    let encoded_name = http_url_encode(service_name);
    let encoded_token = if has_r2h_token {
        http_url_encode(cfg.r2h_token.as_deref().unwrap_or(""))
    } else {
        String::new()
    };

    let mut out = String::new();
    out.push_str(M3U_BASE_URL_PLACEHOLDER);
    out.push_str(&encoded_name);
    if has_query_params {
        out.push('?');
        out.push_str(query_params.unwrap());
    }
    if has_r2h_token {
        out.push_str(if has_query_params { "&r2h-token=" } else { "?r2h-token=" });
        out.push_str(&encoded_token);
    }

    if out.len() >= MAX_URL_LENGTH + MAX_SERVICE_NAME {
        logger(LogLevel::Error, &format!("Service URL too long: {service_name}"));
        return None;
    }
    Some(out)
}

fn is_url_recognizable(url: &str) -> bool {
    extract_wrapped_url(url).is_some()
        || url.starts_with("rtp://")
        || url.starts_with("udp://")
        || url.starts_with("rtsp://")
        || url.starts_with("http://")
}

fn m3u_line_looks_like_url(line: &str) -> bool {
    line.starts_with('/') || line.contains("://")
}

fn append_m3u_line(cache: &mut M3uCache, line: &str) -> bool {
    let len = line.len();
    if cache.transformed_m3u.len() + len + 2 > MAX_M3U_CONTENT {
        logger(LogLevel::Error, "Transformed M3U too large");
        return false;
    }
    cache.transformed_m3u.extend_from_slice(line.as_bytes());
    cache.transformed_m3u.push(b'\n');
    cache.transformed_m3u_digest_valid = false;
    true
}

/// Find a unique service name by adding numeric suffix if needed.
fn find_unique_service_name(service_name: &str) -> String {
    let services = service::services_list();
    let mut max_suffix: i64 = 0;
    let mut base_exists = false;

    for existing in &services {
        if existing.url == service_name {
            base_exists = true;
        }
        if existing.url.starts_with(service_name)
            && existing.url.as_bytes().get(service_name.len()) == Some(&b'/')
        {
            let suffix_str = &existing.url[service_name.len() + 1..];
            if let Ok(suffix_num) = suffix_str.parse::<i64>() {
                if suffix_num > 0 && suffix_num < 1000 && suffix_num > max_suffix {
                    max_suffix = suffix_num;
                }
            }
        }
    }

    if !base_exists && max_suffix == 0 {
        return service_name.to_string();
    }

    let next_suffix = if max_suffix > 0 { max_suffix + 1 } else { 2 };
    let test_name = format!("{service_name}/{next_suffix}");
    if test_name.len() >= MAX_SERVICE_NAME {
        return test_name[..MAX_SERVICE_NAME - 1].to_string();
    }
    test_name
}

/// Create a service from name and URL; returns the unique name used.
fn create_service_from_url(
    service_name: &str,
    url: &str,
    source: ServiceSource,
    strip_url_label: bool,
) -> Option<String> {
    let normalized_url = match extract_wrapped_url(url) {
        Some(u) => u,
        None => {
            if url.len() >= MAX_URL_LENGTH {
                logger(LogLevel::Warn, &format!("URL too long in M3U entry: {service_name}"));
                return None;
            }
            url.to_string()
        }
    };

    let mut normalized_url = normalized_url;
    if strip_url_label {
        http_strip_url_label(&mut normalized_url);
    }

    let unique_name = find_unique_service_name(service_name);
    logger(
        LogLevel::Debug,
        &format!("Creating service from M3U: {service_name} -> {unique_name} {normalized_url}"),
    );

    let mut new_service = if normalized_url.starts_with("rtp://") || normalized_url.starts_with("udp://") {
        service::service_create_from_rtp_url(&normalized_url)
    } else if normalized_url.starts_with("rtsp://") {
        service::service_create_from_rtsp_url(&normalized_url)
    } else if normalized_url.starts_with("http://") {
        service::service_create_from_http_url(&normalized_url)
    } else {
        logger(LogLevel::Warn, &format!("Unsupported URL format in M3U: {normalized_url}"));
        None
    }?;

    new_service.url = unique_name.clone();
    new_service.source = source;
    let arc = std::sync::Arc::new(new_service);

    // Add to global services list (append) and hashmap
    {
        let mut list = crate::service::services_list_for_append();
        list.push(arc.clone());
    }
    service::service_hashmap_add(arc);

    logger(
        LogLevel::Debug,
        &format!(
            "Service created: {unique_name} [{}]",
            if source == ServiceSource::Inline { "inline" } else { "external" }
        ),
    );

    Some(unique_name)
}

#[derive(Default)]
struct M3uEntry {
    line: String,
    name: String,
    catchup_source: String,
    active: bool,
    url_count: usize,
}

/// Start a new entry from an #EXTINF line.
fn parse_extinf(line: &str, entry: &mut M3uEntry) {
    *entry = M3uEntry::default();

    let base_name = match extract_service_name(line) {
        Some(n) => n,
        None => {
            logger(LogLevel::Warn, "Failed to extract service name from EXTINF line");
            return;
        }
    };

    // Service name is "group-title/name"
    let group_title = extract_attribute(line, "group-title");
    let group_room = MAX_SERVICE_NAME.saturating_sub(base_name.len() + 1);
    if group_room > 1 {
        if let Some(gt) = group_title.filter(|g| !g.is_empty()) {
            let mut gt = gt;
            if gt.len() >= group_room {
                // Do not cut a UTF-8 sequence in half
                let mut cut = group_room - 1;
                while cut > 0 && !gt.is_char_boundary(cut) {
                    cut -= 1;
                }
                gt.truncate(cut);
                logger(LogLevel::Warn, &format!("Group title truncated for service: {base_name}"));
            }
            entry.name = format!("{gt}/{base_name}");
        } else {
            entry.name = base_name;
        }
    } else {
        entry.name = base_name;
    }

    entry.catchup_source = extract_attribute(line, "catchup-source").unwrap_or_default();
    entry.line = line.to_string();
    entry.active = true;
}

/// Create the catchup service of an entry and write its #EXTINF line.
fn append_extinf(cache: &mut M3uCache, entry: &M3uEntry, url: &str, service_name: &str, source: ServiceSource) {
    let mut catchup_url: Option<String> = None;
    let catchup_source = &entry.catchup_source;

    if !catchup_source.is_empty() {
        let mut cu = catchup_source.clone();
        // A source that is not a URL of its own is a suffix for the live URL
        if !is_url_recognizable(&cu) {
            cu = match build_appended_catchup_url(url, &cu) {
                Some(u) => u,
                None => String::new(),
            };
        }
        if !cu.is_empty() {
            catchup_url = Some(cu);
        }
    }

    let catchup_name = catchup_url.clone().and_then(|cu| {
        let name = format!("{service_name}/catchup");
        if name.len() >= MAX_SERVICE_NAME + 20 {
            return None;
        }
        create_service_from_url(&name, &cu, source, false)
    });

    let Some(catchup_name) = catchup_name else {
        append_m3u_line(cache, &entry.line);
        return;
    };

    let rewritten = rewrite_catchup_mode_for_proxy(&entry.line);
    let query = catchup_url.as_deref().and_then(extract_catchup_template_query);
    let value_idx = rewritten.find("catchup-source=\"");

    if let (Some(vi), Some(proxy_url)) = (value_idx, build_service_url(&catchup_name, query.as_deref())) {
        let value_start = vi + "catchup-source=\"".len();
        // value runs to the closing quote
        let rest_from_quote = rewritten[value_start..]
            .find('"')
            .map(|i| value_start + i)
            .unwrap_or(rewritten.len());
        let mut final_line = String::new();
        final_line.push_str(&rewritten[..value_start]);
        final_line.push_str(&proxy_url);
        final_line.push_str(&rewritten[rest_from_quote..]);
        append_m3u_line(cache, &final_line);
    } else {
        append_m3u_line(cache, &rewritten);
    }
}

/// Create the service for a URL line and write the line pointing to it.
fn process_url_line(cache: &mut M3uCache, entry: &mut M3uEntry, line: &str, source: ServiceSource) {
    let first_url = entry.url_count == 0;
    entry.url_count += 1;
    let label_pos = http_find_url_label(line);
    let label: &str = match label_pos {
        Some(p) => &line[p..],
        None => "",
    };

    let mut service_name: Option<String> = None;
    if is_url_recognizable(line) {
        // "$label" becomes "/label"
        let name = format!(
            "{}{}{}",
            entry.name,
            if !label.is_empty() && label.len() > 1 { "/" } else { "" },
            if !label.is_empty() { &label[1..] } else { "" }
        );
        if name.len() < MAX_SERVICE_NAME {
            service_name = create_service_from_url(&name, line, source, true);
        }
    } else {
        logger(LogLevel::Debug, &format!("Preserving unrecognizable URL: {line}"));
    }

    let Some(service_name) = service_name else {
        if first_url {
            let l = entry.line.clone();
            append_m3u_line(cache, &l);
        }
        append_m3u_line(cache, line);
        return;
    };

    let mut url = line.to_string();
    http_strip_url_label(&mut url);

    if first_url {
        let l = entry.line.clone();
        append_extinf(cache, entry, &url, &service_name, source);
    }

    let query = extract_dynamic_params(&url);
    if let Some(mut proxy_url) = build_service_url(&service_name, query.as_deref()) {
        // The raw $label stays the last part of the URL, after any query
        proxy_url.push_str(label);
        append_m3u_line(cache, &proxy_url);
    } else {
        append_m3u_line(cache, line);
    }
}

/// Read the next line without its terminator and trailing whitespace.
fn read_lines(content: &str) -> impl Iterator<Item = &str> {
    content.lines()
}

/// Parse M3U content and create services (m3u_parse_and_create_services).
pub fn m3u_parse_and_create_services(content: &str, source_url: Option<&str>) {
    let source = match source_url {
        None => ServiceSource::Inline,
        Some("inline") => ServiceSource::Inline,
        Some(u) => {
            if u.starts_with("file://") {
                ServiceSource::External
            } else {
                ServiceSource::External
            }
        }
    };
    let is_remote = source == ServiceSource::External
        && !source_url
            .unwrap_or("")
            .starts_with("file://");

    let mut cache = m3u_get_cache();
    let mut entry = M3uEntry::default();
    let mut pending_gap = false;
    let mut entry_count = 0usize;

    let content = content.strip_prefix('\u{feff}').unwrap_or(content);

    logger(
        LogLevel::Info,
        &format!("Parsing M3U content from: {}", source_url.unwrap_or("inline")),
    );

    for line in read_lines(content) {
        // Truncate long lines like the fixed-size C buffer
        let mut line: String = line.into();
        if line.len() >= MAX_M3U_LINE {
            let mut cut = MAX_M3U_LINE - 1;
            while cut > 0 && !line.is_char_boundary(cut) {
                cut -= 1;
            }
            line.truncate(cut);
        }
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('#') {
            if pending_gap {
                append_m3u_line(&mut cache, "");
                pending_gap = false;
            }

            if is_header(line) {
                if let Some(tvg_url) = extract_tvg_url(line) {
                    if is_remote && !is_http_url(&tvg_url) {
                        logger(
                            LogLevel::Warn,
                            &format!(
                                "Ignoring EPG URL of remote M3U, only http:// and https:// are allowed: {tvg_url}"
                            ),
                        );
                    } else {
                        logger(LogLevel::Info, &format!("Found EPG URL in M3U header: {tvg_url}"));
                        epg::epg_set_url(&tvg_url);
                    }
                }
            } else if line.starts_with("#EXTINF:") {
                parse_extinf(line, &mut entry);
            } else {
                append_m3u_line(&mut cache, line);
            }
            continue;
        }

        // After the first URL, only URL-looking lines are accepted as
        // additional sources of the same entry
        if entry.active && (entry.url_count == 0 || m3u_line_looks_like_url(line)) {
            process_url_line(&mut cache, &mut entry, line, source);
            pending_gap = true;
            entry_count += 1;
        }
    }

    if pending_gap {
        append_m3u_line(&mut cache, "");
    }

    if source == ServiceSource::Inline {
        cache.transformed_m3u_inline_end = cache.transformed_m3u.len();
    }

    logger(
        LogLevel::Info,
        &format!(
            "Parsed {entry_count} M3U entries, generated transformed playlist ({} bytes)",
            cache.transformed_m3u.len()
        ),
    );
}

/// Generate complete M3U playlist for a request (m3u_generate_playlist).
pub fn m3u_generate_playlist(base_url: &str) -> Option<String> {
    let cache = m3u_get_cache();
    if cache.transformed_m3u.is_empty() {
        return None;
    }
    let (has_epg, is_gzipped) = {
        let guard = epg::epg_get_cache();
        match guard {
            Some(e) => (e.url.is_some(), e.is_gzipped),
            None => (false, false),
        }
    };

    let cfg = config::config();
    let encoded_token = cfg
        .r2h_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .map(http_url_encode);

    let src = std::str::from_utf8(&cache.transformed_m3u).ok()?;
    let mut result = String::with_capacity(src.len() + base_url.len() * 2 + 128);

    if has_epg {
        result.push_str(&format!(
            "#EXTM3U x-tvg-url=\"{}epg.xml{}{}{}\"\n\n",
            base_url,
            if is_gzipped { ".gz" } else { "" },
            if encoded_token.is_some() { "?r2h-token=" } else { "" },
            encoded_token.as_deref().unwrap_or("")
        ));
    } else {
        result.push_str("#EXTM3U\n\n");
    }

    // Replace {BASE_URL} placeholders
    let mut rest = src;
    while let Some(idx) = rest.find(M3U_BASE_URL_PLACEHOLDER) {
        result.push_str(&rest[..idx]);
        result.push_str(base_url);
        rest = &rest[idx + M3U_BASE_URL_PLACEHOLDER.len()..];
    }
    result.push_str(rest);

    Some(result)
}

/// Compute the ETag of the response m3u_generate_playlist() would produce.
pub fn m3u_get_etag(base_url: &str) -> Option<String> {
    let mut cache = m3u_get_cache();
    if cache.transformed_m3u.is_empty() {
        return None;
    }

    if !cache.transformed_m3u_digest_valid {
        let mut hasher = Md5::new();
        hasher.update(&cache.transformed_m3u);
        cache.transformed_m3u_digest = hasher.finalize().into();
        cache.transformed_m3u_digest_valid = true;
    }

    let flags: u8 = {
        let guard = epg::epg_get_cache();
        match guard {
            Some(e) => ((e.url.is_some() as u8) << 0) | ((e.is_gzipped as u8) << 1),
            None => 0,
        }
    };

    let cfg = config::config();
    let mut hasher = Md5::new();
    hasher.update(cache.transformed_m3u_digest);
    hasher.update([flags]);
    // md5_update_string distinguishes NULL from empty
    match &cfg.r2h_token {
        Some(t) => {
            hasher.update([1u8]);
            hasher.update(t.as_bytes());
            hasher.update([0u8]);
        }
        None => {
            hasher.update([0u8]);
        }
    }
    hasher.update([1u8]);
    hasher.update(base_url.as_bytes());
    hasher.update([0u8]);
    let digest = hasher.finalize();

    Some(hex_encode(&digest))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Reset the transformed M3U playlist buffer (m3u_reset_transformed_playlist).
pub fn reset_transformed_playlist() {
    let mut cache = m3u_get_cache();
    cache.transformed_m3u.clear();
    cache.transformed_m3u_inline_end = 0;
    cache.transformed_m3u_digest_valid = false;
}

/// Cache snapshot for rollback (m3u_cache_snapshot).
pub fn m3u_cache_snapshot() -> Option<M3uCache> {
    let cache = m3u_get_cache();
    Some(M3uCache {
        retry_count: cache.retry_count,
        next_retry_time: cache.next_retry_time,
        transformed_m3u: cache.transformed_m3u.clone(),
        transformed_m3u_inline_end: cache.transformed_m3u_inline_end,
        transformed_m3u_digest: cache.transformed_m3u_digest,
        transformed_m3u_digest_valid: cache.transformed_m3u_digest_valid,
    })
}

pub fn m3u_cache_restore_snapshot(snapshot: M3uCache) {
    let mut cache = m3u_get_cache();
    *cache = snapshot;
}

/// Truncate the playlist to its inline content before an external reload.
fn m3u_reset_external_playlist(cache: &mut M3uCache) {
    if cache.transformed_m3u_inline_end < cache.transformed_m3u.len() {
        cache.transformed_m3u.truncate(cache.transformed_m3u_inline_end);
        cache.transformed_m3u_digest_valid = false;
    }
}

/// Start an async external M3U reload (m3u_reload_external_async).
pub fn m3u_reload_external_async() -> bool {
    let url = match config::config().external_m3u_url {
        Some(u) => u,
        None => {
            logger(LogLevel::Debug, "No external M3U URL configured, skipping async reload");
            return false;
        }
    };

    logger(LogLevel::Debug, &format!("Starting async reload of external M3U: {url}"));

    if FETCH_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        return true;
    }

    std::thread::spawn(move || {
        let url_for_cb = url.clone();
        http_fetch::http_fetch_start_async(&url, Box::new(move |content| {
            FETCH_IN_FLIGHT.store(false, Ordering::SeqCst);
            m3u_reload_async_callback(content, &url_for_cb);
        }));
    });
    true
}

fn m3u_reload_async_callback(content: Option<Vec<u8>>, url: &str) {
    let content = match content {
        Some(c) => c,
        None => {
            let mut cache = m3u_get_cache();
            let delay_sec = {
                let mut rc = cache.retry_count;
                let mut nrt = cache.next_retry_time;
                let d = http_fetch::http_fetch_schedule_retry(&mut rc, &mut nrt);
                cache.retry_count = rc;
                cache.next_retry_time = nrt;
                d
            };
            if delay_sec > 0 {
                logger(
                    LogLevel::Error,
                    &format!(
                        "Async external M3U fetch failed: {url}, will retry in {delay_sec} seconds (retry {}/8)",
                        cache.retry_count
                    ),
                );
            } else {
                logger(
                    LogLevel::Error,
                    &format!(
                        "Async external M3U fetch failed: {url}, max retries (8) exceeded, will wait for next update interval"
                    ),
                );
            }
            return;
        }
    };

    let content = String::from_utf8_lossy(&content).into_owned();

    // Replace the external services and their part of the playlist
    service::service_free_external();
    {
        let mut cache = m3u_get_cache();
        m3u_reset_external_playlist(&mut cache);
    }
    m3u_parse_and_create_services(&content, Some(url));

    if epg::epg_get_cache().map(|e| e.url.is_some()).unwrap_or(false) {
        epg::epg_fetch_async();
    }

    {
        let mut cache = m3u_get_cache();
        cache.retry_count = 0;
        cache.next_retry_time = 0;
    }

    logger(LogLevel::Info, "External M3U reloaded successfully (async)");
}
