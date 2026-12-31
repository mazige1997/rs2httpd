//! Access logging (port of src/access_log.c).
//! nginx-style $variable format written to a file, reopened on SIGHUP.

use crate::config;
use crate::connection::Connection;
use crate::service::{Service, ServiceType};
use crate::utils::{logger, LogLevel};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

static ACCESS_LOG: Mutex<Option<(PathBuf, File)>> = Mutex::new(None);

/// Open (or reopen) the access log file.
pub fn access_log_open() -> bool {
    let path = match config::config().access_log {
        Some(p) if !p.is_empty() => p,
        _ => {
            *ACCESS_LOG.lock().unwrap() = None;
            return true;
        }
    };
    match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => {
            *ACCESS_LOG.lock().unwrap() = Some((PathBuf::from(&path), f));
            true
        }
        Err(e) => {
            logger(LogLevel::Error, &format!("Failed to open access log {path}: {e}"));
            false
        }
    }
}

/// Reopen after rotation (SIGHUP).
pub fn access_log_reopen() {
    let path = {
        let guard = ACCESS_LOG.lock().unwrap();
        guard.as_ref().map(|(p, _)| p.clone())
    };
    if let Some(p) = path {
        if let Ok(f) = OpenOptions::new().create(true).append(true).open(&p) {
            *ACCESS_LOG.lock().unwrap() = Some((p, f));
            logger(LogLevel::Info, "Access log reopened");
        }
    }
}

pub fn access_log_cleanup() {
    *ACCESS_LOG.lock().unwrap() = None;
}

fn current_time_iso8601() -> String {
    let ms = crate::utils::get_realtime_ms();
    let tm = crate::timeutil::gmtime(ms / 1000).unwrap_or_default();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        tm.year,
        tm.month,
        tm.day,
        tm.hour,
        tm.minute,
        tm.second,
        ms % 1000
    )
}

fn service_type_name(t: ServiceType) -> &'static str {
    match t {
        ServiceType::Mrtp => "mcast",
        ServiceType::Rtsp => "rtsp",
        ServiceType::Http => "http",
    }
}

/// Format a log record from the format string.
fn format_record(
    format: &str,
    client_addr: &str,
    service_url: &str,
    service_type: &str,
    upstream_url: &str,
) -> String {
    let mut out = String::with_capacity(format.len() + 128);
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        // Read the variable name
        let mut var = String::new();
        while let Some(&n) = chars.peek() {
            if n.is_ascii_alphanumeric() || n == '_' {
                var.push(n);
                chars.next();
            } else {
                break;
            }
        }
        match var.as_str() {
            "client_addr" => out.push_str(client_addr),
            "time_iso8601" => out.push_str(&current_time_iso8601()),
            "service_url" => out.push_str(service_url),
            "service_type" => out.push_str(service_type),
            "upstream_url" => out.push_str(upstream_url),
            "" => out.push('$'),
            _ => {}
        }
    }
    out
}

/// Write an access log line when a streaming client registers
/// (access_log_write_connection).
pub fn access_log_write_connection(conn: &Connection, service: &Service, status_index: i32) {
    let cfg = config::config();
    let Some(path) = &cfg.access_log else {
        return;
    };
    let _ = path;
    let format = cfg
        .log_format
        .clone()
        .unwrap_or_else(|| crate::config::DEFAULT_ACCESS_LOG_FORMAT.to_string());

    let client_addr = conn.client_addr.display();
    let service_url = {
        let mut url = String::from("/");
        if let Some(req) = &conn.http_req {
            url.push_str(&req.url);
        } else {
            url.push_str(&service.url);
        }
        url
    };
    let upstream_url = service
        .rtsp_url
        .as_deref()
        .or(service.rtp_url.as_deref())
        .or(service.http_url.as_deref())
        .unwrap_or("");
    let record = format_record(
        &format,
        &client_addr,
        &service_url,
        service_type_name(service.service_type),
        upstream_url,
    );

    let mut guard = ACCESS_LOG.lock().unwrap();
    if let Some((_, f)) = guard.as_mut() {
        let _ = writeln!(f, "{record}");
    }
}
