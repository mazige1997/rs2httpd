//! Embedded web assets serving (port of src/embedded_web.c).
//! Includes the generated asset table from scripts/extract_web_assets.py.

use crate::config;
use crate::connection::Connection;
use crate::http::{
    connection_queue_output_and_flush, http_build_etag_headers, http_check_etag_and_send_304, http_send_body,
    http_send_404, http_send_500, http_url_encode, send_http_headers, HttpStatus,
};
use crate::utils::{json_escape_string, logger, LogLevel};

pub mod data {
    include!("embedded_web_data.rs");
}

use data::EMBEDDED_FILES;

fn find_embedded_file(path: &str) -> Option<&'static data::EmbeddedFile> {
    EMBEDDED_FILES.iter().find(|f| f.path == path)
}

fn build_public_path(page_path: &str) -> String {
    let cfg = config::config();
    let prefix = if !cfg.app_path_prefix.is_empty() {
        cfg.app_path_prefix.as_str()
    } else {
        ""
    };
    let path = if !page_path.is_empty() { page_path } else { "/" };
    format!("{prefix}{path}")
}

fn build_manifest_start_url(page_path: &str) -> Option<String> {
    let public_path = build_public_path(page_path);
    let token = config::config().r2h_token;
    match token.filter(|t| !t.is_empty()) {
        None => Some(public_path),
        Some(token) => {
            let encoded = http_url_encode(&token);
            let start_url = format!("{public_path}?r2h-token={encoded}");
            if start_url.len() >= crate::utils::HTTP_URL_BUFFER_SIZE {
                return None;
            }
            Some(start_url)
        }
    }
}

/// Handle GET <page>.webmanifest (handle_web_app_manifest).
pub fn handle_web_app_manifest(c: &mut Connection, player_page: bool) {
    let cfg = config::config();
    let page_path = if player_page {
        cfg.player_page_path.clone()
    } else {
        cfg.status_page_path.clone()
    };
    let (name, short_name, english_name, english_short_name) = if player_page {
        (
            "rtp2httpd \\u64ad\\u653e\\u5668",
            "R2H \\u64ad\\u653e\\u5668",
            "rtp2httpd Player",
            "R2H Player",
        )
    } else {
        ("rtp2httpd \\u9762\\u677f", "R2H \\u9762\\u677f", "rtp2httpd Status", "R2H Status")
    };
    let theme_color = if player_page { "#050b18" } else { "#090b1a" };
    let background_color = theme_color;

    let Some(public_path) = Some(build_public_path(&page_path)) else {
        http_send_500(c);
        return;
    };
    let Some(start_url) = build_manifest_start_url(&page_path) else {
        http_send_500(c);
        return;
    };
    let icon_192_path = build_public_path("/assets/icon-192.png");
    let icon_512_path = build_public_path("/assets/icon-512.png");

    let escaped_public_path = json_escape_string(&public_path);
    let escaped_start_url = json_escape_string(&start_url);
    let escaped_icon_192 = json_escape_string(&icon_192_path);
    let escaped_icon_512 = json_escape_string(&icon_512_path);

    let manifest = format!(
        "{{\n  \"lang\": \"zh-Hans\",\n  \"dir\": \"ltr\",\n  \"name\": \"{name}\",\n  \"short_name\": \"{short_name}\",\n  \"name_localized\": {{\n    \"zh-Hans\": \"{name}\",\n    \"zh-Hant\": \"{name}\",\n    \"en\": \"{english_name}\"\n  }},\n  \"short_name_localized\": {{\n    \"zh-Hans\": \"{short_name}\",\n    \"zh-Hant\": \"{short_name}\",\n    \"en\": \"{english_short_name}\"\n  }},\n  \"id\": \"{escaped_public_path}\",\n  \"scope\": \"{escaped_public_path}\",\n  \"start_url\": \"{escaped_start_url}\",\n  \"display\": \"standalone\",\n  \"theme_color\": \"{theme_color}\",\n  \"background_color\": \"{background_color}\",\n  \"icons\": [\n    {{\"src\": \"{escaped_icon_192}\", \"sizes\": \"192x192\", \"type\": \"image/png\"}},\n    {{\"src\": \"{escaped_icon_512}\", \"sizes\": \"512x512\", \"type\": \"image/png\"}}\n  ]\n}}\n"
    );

    let extra = format!(
        "Content-Length: {}\r\nCache-Control: no-cache\r\n",
        manifest.len()
    );
    send_http_headers(
        c,
        HttpStatus::Ok200,
        Some("application/manifest+json; charset=utf-8"),
        Some(&extra),
    );
    http_send_body(c, Some(manifest.as_bytes()));
}

fn html_attr_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("&quot;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Inject the <base> tag and runtime config into HTML pages
/// (handle_embedded_html).
fn handle_embedded_html(c: &mut Connection, file: &'static data::EmbeddedFile) {
    let cfg = config::config();
    let prefix = cfg.app_path_prefix.clone();
    let escaped_prefix = json_escape_string(&prefix);
    let escaped_base = html_attr_escape(&prefix);
    let log_level = crate::status::effective_log_level() as i32;

    let injection = format!(
        "<base href=\"{escaped_base}/\">\n<script>window.__RTP2HTTPD_CONFIG__={{\"appPathPrefix\":\"{escaped_prefix}\",\"logLevel\":{log_level}}};</script>\n"
    );

    let content = match std::str::from_utf8(file.data) {
        Ok(text) => text,
        Err(_) => {
            http_send_500(c);
            return;
        }
    };
    let output = match content.find("<head>") {
        Some(idx) => {
            let head_end = idx + "<head>".len();
            let mut out = String::with_capacity(content.len() + injection.len());
            out.push_str(&content[..head_end]);
            out.push_str(&injection);
            out.push_str(&content[head_end..]);
            out
        }
        None => format!("{injection}{content}"),
    };

    let extra = format!(
        "Content-Length: {}\r\nCache-Control: no-cache\r\n",
        output.len()
    );
    send_http_headers(c, HttpStatus::Ok200, Some(file.mime_type), Some(&extra));
    http_send_body(c, Some(output.as_bytes()));
}

/// Handle an embedded static file request (handle_embedded_file).
pub fn handle_embedded_file(c: &mut Connection, path: &str) {
    let Some(file) = find_embedded_file(path) else {
        http_send_404(c);
        return;
    };

    if !file.gzip_encoded && file.mime_type.starts_with("text/html") {
        handle_embedded_html(c, file);
        return;
    }

    let mut extra = String::with_capacity(512);
    if file.gzip_encoded {
        extra.push_str("Content-Encoding: gzip\r\n");
    }

    if file.has_hash {
        // Hashed files: immutable long-term caching
        extra.push_str(&format!(
            "Content-Length: {}\r\nCache-Control: public, max-age=31536000, immutable\r\n",
            file.data.len()
        ));
        send_http_headers(c, HttpStatus::Ok200, Some(file.mime_type), Some(&extra));
        http_send_body(c, Some(file.data));
    } else {
        // Non-hashed files (HTML): ETag negotiation
        if http_check_etag_and_send_304(c, file.etag, Some(file.mime_type)) {
            return;
        }
        let headers = http_build_etag_headers(file.data.len(), file.etag, None).unwrap_or_default();
        extra.push_str(&headers);
        send_http_headers(c, HttpStatus::Ok200, Some(file.mime_type), Some(&extra));
        http_send_body(c, Some(file.data));
    }
}
