//! Status JSON API and SSE (port of the status.c handlers).

use crate::connection::{Connection, ConnState};
use crate::http::{http_parse_query_param, send_http_headers, HttpStatus};
use crate::status::{
    self, client_state_name, extract_client_ip, snapshot_client, ClientState, STATUS_EVENT_SSE_UPDATE,
    STATUS_MAX_CLIENTS, STATUS_MAX_LOG_ENTRIES, STATUS_MAX_WORKERS, SSE_BUFFER_SIZE,
};
use crate::utils::{get_realtime_ms, get_time_ms, json_escape_string, logger, worker_id, LogLevel, SUPERVISOR_WORKER_ID};
use std::fmt::Write as _;

/// Send {"success":true,"message":...} or {"success":false,"error":...}.
fn api_reply(c: &mut Connection, status: HttpStatus, success: bool, text: &str) {
    let key = if success { "message" } else { "error" };
    let response = format!("{{\"success\":{},\"{}\":\"{}\"}}", success, key, text);
    send_http_headers(c, status, Some("application/json"), None);
    crate::http::http_send_body(c, Some(response.as_bytes()));
}

/// Check the request method, answering when it is not allowed.
fn api_method_allowed(c: &mut Connection, method: &str, alternative: Option<&str>) -> bool {
    let current = c
        .http_req
        .as_ref()
        .map(|r| r.method.clone())
        .unwrap_or_default();
    if current.eq_ignore_ascii_case(method)
        || alternative.map(|a| current.eq_ignore_ascii_case(a)).unwrap_or(false)
    {
        return true;
    }
    let msg = format!(
        "Method not allowed. Use {}{}{}",
        method,
        if alternative.is_some() { " or " } else { "" },
        alternative.unwrap_or("")
    );
    api_reply(c, HttpStatus::BadRequest400, false, &msg);
    false
}

/// Read a form parameter from the request body.
fn api_body_param(c: &mut Connection, name: &str) -> Option<String> {
    let body = c.http_req.as_ref().map(|r| r.body.clone()).unwrap_or_default();
    let text = String::from_utf8_lossy(&body).into_owned();
    if text.is_empty() {
        api_reply(c, HttpStatus::BadRequest400, false, "Missing request body");
        return None;
    }
    match http_parse_query_param(&text, name) {
        Some(v) => Some(v),
        None => {
            api_reply(
                c,
                HttpStatus::BadRequest400,
                false,
                &format!("Missing '{name}' parameter in request body"),
            );
            None
        }
    }
}

/// Handle POST/DELETE <status>/api/disconnect (handle_disconnect_client).
pub fn handle_disconnect_client(c: &mut Connection) {
    if !api_method_allowed(c, "POST", Some("DELETE")) {
        return;
    }
    let client_id_str = match api_body_param(c, "client_id") {
        Some(v) => v,
        None => return,
    };

    if client_id_str.is_empty() {
        api_reply(c, HttpStatus::BadRequest400, false, "Empty client_id");
        return;
    }

    let s = match status::shared() {
        Some(s) => s,
        None => {
            api_reply(c, HttpStatus::Ok200, false, "Client not found or already disconnected");
            return;
        }
    };

    let mut found = false;
    for i in 0..STATUS_MAX_CLIENTS {
        let client = &s.clients[i];
        if let Some((payload, _owner_pid, generation)) = status::snapshot_client(client) {
            logger(
                LogLevel::Debug,
                &format!(
                    "Checking client slot {i}: active=1, client_id={}, to match={client_id_str}",
                    payload.client_id()
                ),
            );
            if payload.client_id() == client_id_str {
                client.disconnect_requested.store(generation, std::sync::atomic::Ordering::Release);
                found = client.active.load(std::sync::atomic::Ordering::Acquire) != 0
                    && client.generation.load(std::sync::atomic::Ordering::Acquire) == generation;
                if !found {
                    continue;
                }
                // Block the client IP temporarily
                block_client_addr(&payload.client_addr());
                status::status_trigger_event(STATUS_EVENT_DISCONNECT_REQUEST);
                break;
            }
        }
    }

    if found {
        api_reply(c, HttpStatus::Ok200, true, "Disconnect request sent");
    } else {
        api_reply(c, HttpStatus::Ok200, false, "Client not found or already disconnected");
    }
}

use crate::status::STATUS_EVENT_DISCONNECT_REQUEST;

fn block_client_addr(client_addr: &str) {
    let Some(s) = status::shared() else {
        return;
    };
    let Some(ip) = extract_client_ip(client_addr) else {
        return;
    };
    let now_ms = get_time_ms();
    let expires_at_ms = now_ms + status::STATUS_DISCONNECT_IP_BLOCK_MS;

    lock_guard(&s.blocked_ip_owner_pid);
    let mut match_index: i32 = -1;
    let mut free_index: i32 = -1;
    let mut oldest_index: usize = 0;
    for i in 0..status::STATUS_MAX_BLOCKED_IPS {
        let entry_ip = read_ip(&s.blocked_ips[i].ip);
        let expired = s.blocked_ips[i].expires_at_ms <= now_ms;
        if !entry_ip.is_empty() && !expired && entry_ip.eq_ignore_ascii_case(&ip) {
            match_index = i as i32;
            break;
        }
        if free_index < 0 && (entry_ip.is_empty() || expired) {
            free_index = i as i32;
        }
        if s.blocked_ips[i].expires_at_ms < s.blocked_ips[oldest_index].expires_at_ms {
            oldest_index = i;
        }
    }
    let idx = if match_index < 0 {
        if free_index >= 0 {
            free_index as usize
        } else {
            oldest_index
        }
    } else {
        match_index as usize
    };
    unsafe {
        let entry = &s.blocked_ips[idx];
        let bytes = ip.as_bytes();
        let n = bytes.len().min(status::STATUS_BLOCKED_IP_LEN - 1);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), entry.ip.as_ptr() as *mut u8, n);
        *(entry.ip.as_ptr() as *mut u8).add(n) = 0;
        std::ptr::copy_nonoverlapping(
            &expires_at_ms as *const i64 as *const u8,
            (&s.blocked_ips[idx].expires_at_ms) as *const i64 as *mut u8,
            8,
        );
    }
    unlock_guard(&s.blocked_ip_owner_pid);
    logger(
        LogLevel::Info,
        &format!(
            "Temporarily blocking client IP {ip} for {} ms after disconnect",
            status::STATUS_DISCONNECT_IP_BLOCK_MS
        ),
    );
}

fn read_ip(bytes: &[u8]) -> String {
    let v: Vec<u8> = bytes.iter().copied().take_while(|&b| b != 0).collect();
    String::from_utf8_lossy(&v).into_owned()
}

fn lock_guard(guard: &std::sync::atomic::AtomicU32) {
    let pid = std::process::id();
    loop {
        let mut expected = 0u32;
        match guard.compare_exchange_weak(
            expected,
            pid,
            std::sync::atomic::Ordering::Acquire,
            std::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(_) => std::thread::sleep(std::time::Duration::from_micros(100)),
        }
    }
}

fn unlock_guard(guard: &std::sync::atomic::AtomicU32) {
    let pid = std::process::id();
    let mut expected = pid;
    let _ = guard.compare_exchange(
        expected,
        0,
        std::sync::atomic::Ordering::Release,
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Handle POST <status>/api/clear-logs (handle_clear_logs).
pub fn handle_clear_logs(c: &mut Connection) {
    if !api_method_allowed(c, "POST", None) {
        return;
    }
    #[cfg(unix)]
    {
        if !status::send_clear_logs_event() {
            api_reply(c, HttpStatus::Unavailable503, false, "Failed to queue log clear request");
            return;
        }
    }
    #[cfg(not(unix))]
    {
        // Windows fallback: clear directly (single process)
        if let Some(s) = status::shared() {
            for i in 0..STATUS_MAX_LOG_ENTRIES {
                s.log_entries[i].sequence.store(0, std::sync::atomic::Ordering::Relaxed);
            }
            s.log_sequence.store(0, std::sync::atomic::Ordering::Release);
            let epoch = s.log_epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
            if epoch == 0 {
                s.log_epoch.store(1, std::sync::atomic::Ordering::Release);
            }
        }
    }
    status::status_trigger_event(STATUS_EVENT_SSE_UPDATE);
    api_reply(c, HttpStatus::Ok200, true, "Logs cleared");
}

/// Handle PUT/PATCH <status>/api/log-level (handle_set_log_level).
pub fn handle_set_log_level(c: &mut Connection) {
    if !api_method_allowed(c, "PUT", Some("PATCH")) {
        return;
    }
    let level_str = match api_body_param(c, "level") {
        Some(v) => v,
        None => return,
    };
    let new_level = crate::config::atoi(&level_str);
    if !(0..=4).contains(&new_level) {
        api_reply(c, HttpStatus::BadRequest400, false, "Invalid log level (must be 0-4)");
        return;
    }
    status::status_set_log_level(new_level as i32);
    api_reply(
        c,
        HttpStatus::Ok200,
        true,
        &format!("Log level changed to {}", status::log_level_name(status::num_to_level(new_level as i32))),
    );
}

/// Handle POST <status>/api/reload-config (handle_reload_config).
pub fn handle_reload_config(c: &mut Connection) {
    signal_supervisor(c, Signal::Hup, "Configuration reload triggered");
}

/// Handle POST <status>/api/restart-workers (handle_restart_workers).
pub fn handle_restart_workers(c: &mut Connection) {
    signal_supervisor(c, Signal::Usr1, "Worker restart triggered");
}

enum Signal {
    Hup,
    Usr1,
}

fn signal_supervisor(c: &mut Connection, signal: Signal, success_message: &str) {
    if !api_method_allowed(c, "POST", None) {
        return;
    }
    // Signal the supervisor process (its pid is our parent)
    #[cfg(unix)]
    {
        let sig = match signal {
            Signal::Hup => libc::SIGHUP,
            Signal::Usr1 => libc::SIGUSR1,
        };
        let ppid = unsafe { libc::getppid() };
        let r = unsafe { libc::kill(ppid, sig) };
        if r == 0 {
            api_reply(c, HttpStatus::Ok200, true, success_message);
        } else {
            api_reply(
                c,
                HttpStatus::InternalError500,
                false,
                "Failed to send signal to supervisor",
            );
        }
    }
    #[cfg(not(unix))]
    {
        // Windows thread model: trigger in-process reload/restart directly
        match signal {
            Signal::Hup => {
                crate::worker::request_reload();
                api_reply(c, HttpStatus::Ok200, true, success_message);
            }
            Signal::Usr1 => {
                crate::worker::request_restart_workers();
                api_reply(c, HttpStatus::Ok200, true, success_message);
            }
        }
    }
}

/// Initialize an SSE connection (status_handle_sse_init).
pub fn status_handle_sse_init(c: &mut Connection) {
    send_http_headers(c, HttpStatus::Ok200, Some("text/event-stream"), None);
    c.sse_sent_initial = false;
    c.sse_last_log_epoch = 0;
    c.sse_last_log_sequence = 0;
    c.next_sse_ts = get_time_ms();
    c.state = ConnState::Sse;
    send_sse_update(c);
}

/// Send an SSE update to one connection (send_sse_update).
pub fn send_sse_update(c: &mut Connection) {
    let mut payload = String::with_capacity(4096);
    if build_sse_json(c, &mut payload) {
        if crate::http::connection_queue_output(c, Some(payload.as_bytes())) {
            crate::worker::notify_write(c.id);
        }
    }
}

fn build_sse_json(c: &mut Connection, buffer: &mut String) -> bool {
    let s = match status::shared() {
        Some(s) => s,
        None => return false,
    };

    let mut total_bytes = 0u64;
    let mut total_bw = 0u64;
    let mut streams_count = 0usize;
    let mut worker_active_bytes = [0u64; STATUS_MAX_WORKERS];
    let mut worker_bandwidth_sum = [0u64; STATUS_MAX_WORKERS];
    let mut worker_active_clients = [0u32; STATUS_MAX_WORKERS];

    let current_time = get_realtime_ms();
    let uptime_ms = current_time - s.server_start_time;
    let cfg = crate::config::config();
    let version = crate::VERSION;

    let _ = write!(
        buffer,
        "data: {{\"serverStartTime\":{},\"uptimeMs\":{},\"currentLogLevel\":{},\"version\":\"{}\",\"maxClients\":{},\"clients\":[",
        s.server_start_time,
        uptime_ms,
        s.current_log_level.load(std::sync::atomic::Ordering::SeqCst),
        version,
        cfg.maxclients
    );

    let mut first_client = true;
    for i in 0..STATUS_MAX_CLIENTS {
        if let Some((client, owner_pid, _gen)) = snapshot_client(&s.clients[i]) {
            if client.service_url().is_empty() {
                continue;
            }
            if !first_client {
                buffer.push(',');
            }
            first_client = false;
            let duration_ms = current_time - client.connect_time;
            let _ = write!(
                buffer,
                "{{\"clientId\":\"{}\",\"workerPid\":{},\"durationMs\":{},\"clientAddr\":\"{}\",\"serviceUrl\":\"{}\",\"state\":{},\"bytesSent\":{},\"currentBandwidth\":{},\"queueBytes\":{},\"queueLimitBytes\":{},\"queueBytesHighwater\":{},\"droppedBytes\":{},\"slow\":{}}}",
                json_escape_string(&client.client_id()),
                owner_pid,
                duration_ms,
                json_escape_string(&client.client_addr()),
                json_escape_string(&client.service_url()),
                client.state,
                client.bytes_sent,
                client.current_bandwidth,
                client.queue_bytes,
                client.queue_limit_bytes,
                client.queue_bytes_highwater,
                client.dropped_bytes,
                client.slow_active
            );
            streams_count += 1;
            total_bytes += client.bytes_sent;
            total_bw += client.current_bandwidth as u64;
            let wi = client.worker_index;
            if wi >= 0 && (wi as usize) < STATUS_MAX_WORKERS {
                worker_active_clients[wi as usize] += 1;
                worker_active_bytes[wi as usize] += client.bytes_sent;
                worker_bandwidth_sum[wi as usize] += client.current_bandwidth as u64;
            }
        }
    }

    let mut total_bytes_sent = total_bytes;
    for i in 0..STATUS_MAX_WORKERS {
        total_bytes_sent += s.client_bytes_cumulative[i].load(std::sync::atomic::Ordering::Relaxed);
    }
    let _ = write!(
        buffer,
        "],\"totalClients\":{},\"totalBytesSent\":{},\"totalBandwidth\":{},\"workers\":[",
        streams_count, total_bytes_sent, total_bw
    );

    let mut first_worker_entry = true;
    for i in 0..(cfg.workers as usize).min(STATUS_MAX_WORKERS) {
        let ws = &s.worker_stats[i];
        if !first_worker_entry {
            buffer.push(',');
        }
        first_worker_entry = false;
        let w_pool_total = ws.pool_total_buffers.load(std::sync::atomic::Ordering::Relaxed);
        let w_pool_free = ws.pool_free_buffers.load(std::sync::atomic::Ordering::Relaxed);
        let w_pool_used = w_pool_total.saturating_sub(w_pool_free);
        let w_ctrl_total = ws.control_pool_total_buffers.load(std::sync::atomic::Ordering::Relaxed);
        let w_ctrl_free = ws.control_pool_free_buffers.load(std::sync::atomic::Ordering::Relaxed);
        let w_ctrl_used = w_ctrl_total.saturating_sub(w_ctrl_free);
        let w_active = worker_active_clients[i];
        let w_bandwidth = worker_bandwidth_sum[i];
        let w_total_bytes = s.client_bytes_cumulative[i].load(std::sync::atomic::Ordering::Relaxed)
            + worker_active_bytes[i];
        let util = if w_pool_total > 0 {
            100.0 * w_pool_used as f64 / w_pool_total as f64
        } else {
            0.0
        };
        let ctrl_util = if w_ctrl_total > 0 {
            100.0 * w_ctrl_used as f64 / w_ctrl_total as f64
        } else {
            0.0
        };
        let _ = write!(
            buffer,
            "{{\"id\":{},\"pid\":{},\"activeClients\":{},\"totalBandwidth\":{},\"totalBytes\":{},\"send\":{{\"total\":{},\"eagain\":{},\"enobufs\":{},\"batch\":{}}},\"pool\":{{\"total\":{},\"free\":{},\"used\":{},\"max\":{},\"expansions\":{},\"exhaustions\":{},\"shrinks\":{},\"utilization\":{util:.1}}},\"controlPool\":{{\"total\":{},\"free\":{},\"used\":{},\"max\":{},\"expansions\":{},\"exhaustions\":{},\"shrinks\":{},\"utilization\":{ctrl_util:.1}}}}}",
            i,
            ws.worker_pid.load(std::sync::atomic::Ordering::SeqCst),
            w_active,
            w_bandwidth,
            w_total_bytes,
            ws.total_sends.load(std::sync::atomic::Ordering::Relaxed),
            ws.eagain_count.load(std::sync::atomic::Ordering::Relaxed),
            ws.enobufs_count.load(std::sync::atomic::Ordering::Relaxed),
            ws.batch_sends.load(std::sync::atomic::Ordering::Relaxed),
            w_pool_total,
            w_pool_free,
            w_pool_used,
            ws.pool_max_buffers.load(std::sync::atomic::Ordering::Relaxed),
            ws.pool_expansions.load(std::sync::atomic::Ordering::Relaxed),
            ws.pool_exhaustions.load(std::sync::atomic::Ordering::Relaxed),
            ws.pool_shrinks.load(std::sync::atomic::Ordering::Relaxed),
            w_ctrl_total,
            w_ctrl_free,
            w_ctrl_used,
            ws.control_pool_max_buffers.load(std::sync::atomic::Ordering::Relaxed),
            ws.control_pool_expansions.load(std::sync::atomic::Ordering::Relaxed),
            ws.control_pool_exhaustions.load(std::sync::atomic::Ordering::Relaxed),
            ws.control_pool_shrinks.load(std::sync::atomic::Ordering::Relaxed),
        );
    }
    buffer.push(']');

    let current_log_epoch = s.log_epoch.load(std::sync::atomic::Ordering::Acquire);
    let current_log_sequence = s.log_sequence.load(std::sync::atomic::Ordering::Acquire);
    let full_logs = !c.sse_sent_initial
        || current_log_epoch != c.sse_last_log_epoch
        || current_log_sequence < c.sse_last_log_sequence
        || current_log_sequence - c.sse_last_log_sequence > STATUS_MAX_LOG_ENTRIES as u32;
    let mut first_sequence: u32 = 0;
    if full_logs {
        first_sequence = if current_log_sequence > STATUS_MAX_LOG_ENTRIES as u32 {
            current_log_sequence - STATUS_MAX_LOG_ENTRIES as u32 + 1
        } else if current_log_sequence > 0 {
            1
        } else {
            0
        };
    } else if current_log_sequence > c.sse_last_log_sequence {
        first_sequence = c.sse_last_log_sequence + 1;
    }
    let logs_mode = if full_logs {
        "full"
    } else if first_sequence != 0 {
        "incremental"
    } else {
        "none"
    };

    let _ = write!(buffer, ",\"logsMode\":\"{logs_mode}\",\"logs\":[");

    let mut first_log = true;
    let mut sequence = first_sequence;
    while sequence > 0 && sequence <= current_log_sequence {
        let entry = &s.log_entries[((sequence - 1) as usize) % STATUS_MAX_LOG_ENTRIES];
        let seq_before = entry.sequence.load(std::sync::atomic::Ordering::Acquire);
        if seq_before != sequence {
            sequence += 1;
            continue;
        }
        let timestamp = entry.timestamp;
        let level = entry.level;
        let msg = read_entry_message(entry);
        std::sync::atomic::fence(std::sync::atomic::Ordering::AcqRel);
        if entry.sequence.load(std::sync::atomic::Ordering::Acquire) != sequence {
            sequence += 1;
            continue;
        }
        if !first_log {
            buffer.push(',');
        }
        first_log = false;
        let _ = write!(
            buffer,
            "{{\"timestamp\":{},\"level\":{},\"levelName\":\"{}\",\"message\":\"{}\"}}",
            timestamp,
            level,
            status::log_level_name(status::num_to_level(level)),
            json_escape_string(&msg)
        );
        sequence += 1;
    }

    buffer.push_str("]}\n\n");

    c.sse_sent_initial = true;
    c.sse_last_log_epoch = current_log_epoch;
    c.sse_last_log_sequence = current_log_sequence;
    true
}

fn read_entry_message(entry: &status::LogEntry) -> String {
    let bytes: Vec<u8> = entry
        .message
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Once per second, trigger an SSE update (status_handle_sse_heartbeat).
pub fn status_handle_sse_heartbeat(c: &mut Connection, now: i64) {
    if c.next_sse_ts > now {
        return;
    }
    status::status_trigger_event(STATUS_EVENT_SSE_UPDATE);
    c.next_sse_ts = now + 1000;
}
