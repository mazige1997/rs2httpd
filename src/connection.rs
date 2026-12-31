//! Connection state machine and request routing (port of src/connection.c).
//!
//! Each client connection runs as a tokio task on the worker's runtime; the
//! send queue, backpressure watermarks, request routing, token validation and
//! Host checks mirror the C implementation.

use crate::buffer_pool::{self, BufferRef, BUFFER_POOL_BUFFER_SIZE};
use crate::config;
use crate::http::*;
use crate::m3u;
use crate::send_queue::{SendQueue, SendStatus};
use crate::service::{Service, ServiceType};
use crate::status;
use crate::stream::{stream_context, StreamContext};
use crate::utils::{logger, get_time_ms, LogLevel};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const CONNECTION_TCP_USER_TIMEOUT_MS: i32 = 10000;
pub const CONNECTION_TCP_KEEPALIVE_IDLE_SEC: i32 = 30;
pub const CONNECTION_TCP_KEEPALIVE_INTVL_SEC: i32 = 5;
pub const CONNECTION_TCP_KEEPALIVE_CNT: i32 = 3;
const CONN_QUEUE_MIN_BUFFERS: usize = 64;
/// Logical queue budget is independent of eagerly allocated packet buffers.
const CONN_QUEUE_BASE_BUFFERS: usize = 1024;
const CONN_QUEUE_BURST_FACTOR: f64 = 3.0;
const CONN_QUEUE_BURST_FACTOR_CONGESTED: f64 = 1.5;
const CONN_QUEUE_BURST_FACTOR_DRAIN: f64 = 1.0;
const CONN_QUEUE_EWMA_ALPHA: f64 = 0.2;
const CONN_QUEUE_SLOW_FACTOR: f64 = 1.5;
const CONN_QUEUE_SLOW_EXIT_FACTOR: f64 = 1.1;
const CONN_QUEUE_SLOW_DEBOUNCE_MS: i64 = 3000;
const CONN_QUEUE_HIGH_UTIL_THRESHOLD: f64 = 0.85;
const CONN_QUEUE_DRAIN_UTIL_THRESHOLD: f64 = 0.95;
const CONN_QUEUE_SLOW_LIMIT_RATIO: f64 = 0.9;
const CONN_QUEUE_SLOW_EXIT_LIMIT_RATIO: f64 = 0.75;
const CONN_QUEUE_SLOW_CLAMP_FACTOR: f64 = 0.8;

/// Backpressure watermarks: HWM = 75% of limit, LWM = 50% of limit.
const CONN_FLOW_CONTROL_HWM_NUM: usize = 3;
const CONN_FLOW_CONTROL_HWM_DEN: usize = 4;
const CONN_FLOW_CONTROL_LWM_NUM: usize = 1;
const CONN_FLOW_CONTROL_LWM_DEN: usize = 2;

const fn conn_hwm(limit: usize) -> usize {
    limit * CONN_FLOW_CONTROL_HWM_NUM / CONN_FLOW_CONTROL_HWM_DEN
}
const fn conn_lwm(limit: usize) -> usize {
    limit * CONN_FLOW_CONTROL_LWM_NUM / CONN_FLOW_CONTROL_LWM_DEN
}
const CONN_FLOW_CONTROL_MIN_LIMIT_BYTES: usize = CONN_QUEUE_MIN_BUFFERS * BUFFER_POOL_BUFFER_SIZE;
const CONN_FLOW_CONTROL_MIN_HWM_BYTES: usize = conn_hwm(CONN_FLOW_CONTROL_MIN_LIMIT_BYTES);
const CONN_FLOW_CONTROL_MIN_LWM_BYTES: usize = conn_lwm(CONN_FLOW_CONTROL_MIN_LIMIT_BYTES);

const WRITE_BUDGET_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    ReadRequest,
    Route,
    Sse,
    Streaming,
    Closing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferClass {
    Control,
    Media,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteStatus {
    Idle,
    Pending,
    Blocked,
    Closed,
}

#[derive(Debug, Clone)]
pub enum ClientAddr {
    Tcp(SocketAddr),
    Unix,
    Unknown,
}

impl ClientAddr {
    pub fn is_tcp(&self) -> bool {
        matches!(self, ClientAddr::Tcp(_))
    }
    pub fn display(&self) -> String {
        match self {
            ClientAddr::Tcp(addr) => {
                let ip = addr.ip().to_string();
                if ip.contains(':') {
                    format!("[{ip}]:{}", addr.port())
                } else {
                    format!("{ip}:{}", addr.port())
                }
            }
            ClientAddr::Unix => "localhost".to_string(),
            ClientAddr::Unknown => "unknown".to_string(),
        }
    }
}

/// Per-connection HTTP/connection state (connection_t).
pub struct Connection {
    pub fd: i32,
    pub state: ConnState,
    /// Input buffer for request parsing (inbuf)
    pub inbuf: Vec<u8>,
    pub send_queue: SendQueue,
    pub buffer_class: BufferClass,
    pub http_req: Option<HttpRequest>,
    pub request_is_head: bool,
    pub headers_sent: bool,
    pub service: Option<Service>,
    pub stream: StreamContext,
    pub streaming: bool,
    // SSE
    pub next_sse_ts: i64,
    pub sse_sent_initial: bool,
    pub sse_last_log_epoch: u32,
    pub sse_last_log_sequence: u32,
    // status tracking
    pub status_index: i32,
    pub client_addr: ClientAddr,
    // Backpressure and monitoring
    pub queue_limit_bytes: usize,
    pub queue_bytes_highwater: usize,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub stream_registered: bool,
    pub queue_avg_bytes: f64,
    pub slow_active: bool,
    pub slow_candidate_since: i64,
    pub any_upstream_paused: bool,
    pub should_set_r2h_cookie: bool,
    /// Abort flag used by the owning task to exit (disconnect via API).
    pub aborted: bool,
    /// Monotonic id for logging
    pub id: u64,
}

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

impl Connection {
    pub fn new(fd: i32, client_addr: ClientAddr) -> Arc<Mutex<Connection>> {
        // Socket options: nodelay, keepalive, user timeout, nosigpipe
        #[cfg(unix)]
        unsafe {
            if client_addr.is_tcp() {
                let on: libc::c_int = 1;
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    &on as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                #[cfg(target_os = "linux")]
                {
                    let t = CONNECTION_TCP_USER_TIMEOUT_MS;
                    libc::setsockopt(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_USER_TIMEOUT,
                        &t as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
                crate::platform::platform_set_tcp_keepalive(
                    fd,
                    CONNECTION_TCP_KEEPALIVE_IDLE_SEC,
                    CONNECTION_TCP_KEEPALIVE_INTVL_SEC,
                    CONNECTION_TCP_KEEPALIVE_CNT,
                );
            }
        }
        crate::platform::platform_set_nosigpipe(fd);

        let conn = Arc::new(Mutex::new(Connection {
            fd,
            state: ConnState::ReadRequest,
            inbuf: Vec::with_capacity(INBUF_SIZE),
            send_queue: SendQueue::new(),
            buffer_class: BufferClass::Control,
            http_req: Some(HttpRequest::new()),
            request_is_head: false,
            headers_sent: false,
            service: None,
            stream: StreamContext::new(),
            streaming: false,
            next_sse_ts: 0,
            sse_sent_initial: false,
            sse_last_log_epoch: 0,
            sse_last_log_sequence: 0,
            status_index: -1,
            client_addr,
            queue_limit_bytes: 0,
            queue_bytes_highwater: 0,
            dropped_packets: 0,
            dropped_bytes: 0,
            stream_registered: false,
            queue_avg_bytes: 0.0,
            slow_active: false,
            slow_candidate_since: 0,
            any_upstream_paused: false,
            should_set_r2h_cookie: false,
            aborted: false,
            id: NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed),
        }));
        conn
    }

    /// Queue bytes backed by pool buffers (connection_queue_output).
    pub fn queue_output(&mut self, data: Option<&[u8]>) -> bool {
        let data = match data {
            Some(d) if !d.is_empty() => d,
            _ => return true,
        };
        let mut src = data;
        while !src.is_empty() {
            let buf_ref = self.alloc_output_buffer();
            let buf_ref = match buf_ref {
                Some(b) => b,
                None => {
                    logger(
                        LogLevel::Warn,
                        &format!(
                            "connection_queue_output: Buffer pool exhausted, cannot queue {} bytes",
                            src.len()
                        ),
                    );
                    return false;
                }
            };
            let chunk_size = src.len().min(BUFFER_POOL_BUFFER_SIZE);
            unsafe {
                // Copy into the pool buffer's full storage window
                let slice = buf_ref.storage_slice_mut();
                slice[..chunk_size].copy_from_slice(&src[..chunk_size]);
            }
            buf_ref.set_size(chunk_size);
            if self.queue_buffer(&buf_ref).is_err() {
                logger(
                    LogLevel::Warn,
                    &format!(
                        "connection_queue_output: Send queue full, cannot queue {} bytes",
                        src.len()
                    ),
                );
                return false;
            }
            src = &src[chunk_size..];
        }
        true
    }

    fn alloc_output_buffer(&self) -> Option<BufferRef> {
        if self.buffer_class == BufferClass::Control {
            if let Some(b) = buffer_pool::buffer_pool_alloc_control() {
                return Some(b);
            }
        }
        buffer_pool::buffer_pool_alloc()
    }

    /// Queue a buffer reference with backpressure (connection_queue_buffer).
    pub fn queue_buffer(&mut self, buf_ref: &BufferRef) -> Result<(), ()> {
        if buf_ref.payload_len() == 0 {
            return Ok(());
        }
        let now_ms = get_time_ms();
        let limit_bytes = self.update_queue_limit(now_ms);
        let queued_bytes = self.queue_bytes();
        let projected_bytes = queued_bytes + buf_ref.capacity();

        self.queue_limit_bytes = limit_bytes;

        if projected_bytes > limit_bytes {
            self.dropped_packets += 1;
            self.dropped_bytes += buf_ref.payload_len() as u64;

            if self.dropped_packets == 1 || self.dropped_packets % 200 == 0 {
                logger(
                    LogLevel::Debug,
                    &format!(
                        "Backpressure: dropping {} bytes for client fd={} (queued={} limit={} drops={})",
                        buf_ref.payload_len(),
                        self.fd,
                        queued_bytes,
                        limit_bytes,
                        self.dropped_packets
                    ),
                );
            }
            return Err(());
        }

        if self.send_queue.add(buf_ref).is_err() {
            return Err(());
        }

        if queued_bytes > self.queue_bytes_highwater {
            self.queue_bytes_highwater = queued_bytes;
        }

        if self.send_queue.should_flush() || stream_context::stream_startup_flush_due(&self.stream, now_ms) {
            crate::worker::notify_write(self.id);
        }
        Ok(())
    }

    /// Queue a file for sendfile transmission (connection_queue_file).
    pub fn queue_file(&mut self, file_fd: i32, file_offset: i64, file_size: usize) -> Result<(), ()> {
        if file_fd < 0 || file_size == 0 {
            return Err(());
        }
        if self.send_queue.add_file(file_fd, file_offset, file_size).is_err() {
            return Err(());
        }
        // Always flush immediately for file sends (no batching)
        crate::worker::notify_write(self.id);
        self.state = ConnState::Closing;
        Ok(())
    }

    pub fn queue_bytes(&self) -> usize {
        self.send_queue.memory_bytes
    }

    // ── Dynamic queue limit computation ──────────────────────────────

    fn compute_limit_bytes(fair_bytes: usize, burst_factor: f64) -> usize {
        let mut limit_bytes = (fair_bytes as f64 * burst_factor) as usize;
        // pool caps
        let (_total_buffers, _num_free, max_buffers, _low_watermark) = buffer_pool::media_pool_state();
        if max_buffers > 0 {
            let global_cap = max_buffers * BUFFER_POOL_BUFFER_SIZE;
            let reserve = CONN_QUEUE_MIN_BUFFERS * BUFFER_POOL_BUFFER_SIZE;
            if global_cap > reserve {
                let hard_cap = global_cap - reserve;
                if limit_bytes > hard_cap {
                    limit_bytes = hard_cap;
                }
            } else if limit_bytes > global_cap {
                limit_bytes = global_cap;
            }
        }
        if limit_bytes < BUFFER_POOL_BUFFER_SIZE * 4 {
            limit_bytes = BUFFER_POOL_BUFFER_SIZE * 4;
        }
        limit_bytes
    }

    fn queue_limit_inputs() -> (usize, f64) {
        let active = buffer_pool::send_buffer_active_streams().max(1);
        let (total_buffers, num_free, max_buffers, low_watermark) = buffer_pool::media_pool_state();
        let mut base_buffers = CONN_QUEUE_BASE_BUFFERS;
        if max_buffers > 0 && base_buffers > max_buffers {
            base_buffers = max_buffers;
        }
        let total = total_buffers.max(base_buffers);
        let mut share_buffers = total / active;
        if share_buffers < CONN_QUEUE_MIN_BUFFERS {
            share_buffers = CONN_QUEUE_MIN_BUFFERS;
        }
        let fair_bytes = share_buffers * BUFFER_POOL_BUFFER_SIZE;

        let mut utilization = 0.0;
        if max_buffers > 0 {
            let used_buffers = total_buffers.saturating_sub(num_free);
            utilization = used_buffers as f64 / max_buffers as f64;
        }

        let mut burst_factor = CONN_QUEUE_BURST_FACTOR;
        if max_buffers > 0 && (total_buffers >= max_buffers || utilization >= CONN_QUEUE_HIGH_UTIL_THRESHOLD) {
            burst_factor = CONN_QUEUE_BURST_FACTOR_CONGESTED;
        }
        if num_free < low_watermark / 2 || (max_buffers > 0 && utilization >= CONN_QUEUE_DRAIN_UTIL_THRESHOLD) {
            burst_factor = CONN_QUEUE_BURST_FACTOR_DRAIN;
        }
        (fair_bytes, burst_factor)
    }

    fn apply_slow_clamp(burst_factor: f64, slow_active: bool) -> f64 {
        if slow_active && burst_factor > CONN_QUEUE_SLOW_CLAMP_FACTOR {
            CONN_QUEUE_SLOW_CLAMP_FACTOR
        } else {
            burst_factor
        }
    }

    fn compute_queue_limit(&self) -> usize {
        let (fair_bytes, burst_factor) = Self::queue_limit_inputs();
        let burst_factor = Self::apply_slow_clamp(burst_factor, self.slow_active);
        Self::compute_limit_bytes(fair_bytes, burst_factor)
    }

    fn update_queue_limit(&mut self, now_ms: i64) -> usize {
        let (fair_bytes, burst_factor_in) = Self::queue_limit_inputs();

        let queue_mem_bytes = self.queue_bytes() as f64;
        if self.queue_avg_bytes <= 0.0 {
            self.queue_avg_bytes = queue_mem_bytes;
        } else {
            self.queue_avg_bytes =
                (1.0 - CONN_QUEUE_EWMA_ALPHA) * self.queue_avg_bytes + CONN_QUEUE_EWMA_ALPHA * queue_mem_bytes;
        }

        let bursted_bytes = Self::compute_limit_bytes(fair_bytes, burst_factor_in);

        let mut slow_threshold = fair_bytes as f64 * CONN_QUEUE_SLOW_FACTOR;
        let limit_based_threshold = bursted_bytes as f64 * CONN_QUEUE_SLOW_LIMIT_RATIO;
        if slow_threshold > limit_based_threshold {
            slow_threshold = limit_based_threshold;
        }

        let mut slow_exit_threshold = fair_bytes as f64 * CONN_QUEUE_SLOW_EXIT_FACTOR;
        let limit_exit_threshold = bursted_bytes as f64 * CONN_QUEUE_SLOW_EXIT_LIMIT_RATIO;
        if slow_exit_threshold > limit_exit_threshold {
            slow_exit_threshold = limit_exit_threshold;
        }
        if slow_exit_threshold >= slow_threshold {
            slow_exit_threshold = slow_threshold * CONN_QUEUE_SLOW_EXIT_LIMIT_RATIO;
        }

        if self.queue_avg_bytes > slow_threshold {
            if self.slow_candidate_since == 0 {
                self.slow_candidate_since = now_ms;
            } else if !self.slow_active
                && now_ms >= self.slow_candidate_since
                && now_ms - self.slow_candidate_since >= CONN_QUEUE_SLOW_DEBOUNCE_MS
            {
                self.slow_active = true;
            }
        } else {
            self.slow_candidate_since = 0;
        }

        if self.slow_active && self.queue_avg_bytes < slow_exit_threshold {
            self.slow_active = false;
            self.slow_candidate_since = 0;
        }

        let burst_factor = Self::apply_slow_clamp(burst_factor_in, self.slow_active);
        Self::compute_limit_bytes(fair_bytes, burst_factor)
    }

    pub fn report_queue(&mut self) {
        if self.status_index < 0 {
            return;
        }
        status::status_update_client_queue(
            self.status_index,
            self.queue_bytes() as u64,
            self.queue_limit_bytes as u64,
            self.queue_bytes_highwater as u64,
            self.dropped_bytes,
            self.slow_active,
        );
    }

    pub fn should_pause_upstream(&mut self) -> bool {
        let queued = self.queue_bytes();
        if queued < CONN_FLOW_CONTROL_MIN_HWM_BYTES {
            return false;
        }
        self.queue_limit_bytes = self.compute_queue_limit();
        queued >= conn_hwm(self.queue_limit_bytes)
    }

    pub fn can_resume_upstream(&mut self) -> bool {
        let queued = self.queue_bytes();
        if queued <= CONN_FLOW_CONTROL_MIN_LWM_BYTES {
            return true;
        }
        self.queue_limit_bytes = self.compute_queue_limit();
        queued <= conn_lwm(self.queue_limit_bytes)
    }

    pub fn recompute_any_upstream_paused(&mut self) {
        self.any_upstream_paused = self.stream.any_upstream_paused();
    }

    pub fn begin_drain_close(&mut self) {
        if self.state == ConnState::Closing {
            return;
        }
        self.state = ConnState::Closing;
        crate::worker::notify_write(self.id);
    }

    /// Drain the send queue to the socket (connection_handle_write).
    /// Synchronous, non-blocking — mirrors the C implementation.
    pub fn handle_write(&mut self) -> WriteStatus {
        if self.send_queue.is_empty() {
            if self.state == ConnState::Closing {
                return WriteStatus::Closed;
            }
            return WriteStatus::Idle;
        }

        let mut total_sent = 0usize;
        loop {
            let budget = WRITE_BUDGET_BYTES.saturating_sub(total_sent).max(1);
            let ret = self.send_queue.send(self.fd, budget);
            match ret {
                SendStatus::Ok(bytes_sent) => {
                    total_sent += bytes_sent;
                    self.stream.total_bytes_sent += bytes_sent as u64;
                }
                SendStatus::WouldBlock => {
                    if total_sent > 0 {
                        stream_context::stream_on_client_drain(&mut self.stream);
                    }
                    return WriteStatus::Blocked;
                }
                SendStatus::Error => {
                    self.state = ConnState::Closing;
                    return WriteStatus::Closed;
                }
            }

            if self.send_queue.is_empty() {
                if self.state == ConnState::Closing {
                    return WriteStatus::Closed;
                }
                if total_sent > 0 {
                    stream_context::stream_on_client_drain(&mut self.stream);
                }
                return WriteStatus::Idle;
            }

            // Keep one writable client from starving input, timers and others.
            if total_sent >= WRITE_BUDGET_BYTES {
                stream_context::stream_on_client_drain(&mut self.stream);
                return WriteStatus::Pending;
            }

            // Guard against spinning: last round sent 0 bytes without EAGAIN
            if let SendStatus::Ok(0) = ret {
                return WriteStatus::Blocked;
            }
        }
    }
}

// ── r2h-token validation ─────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenSource {
    None,
    Query,
    Cookie,
    Ua,
}

fn parse_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    let mut p = cookie_header;
    while !p.is_empty() {
        let trimmed = p.trim_start_matches([' ', '\t']);
        p = trimmed;
        if p.is_empty() {
            break;
        }
        if p.len() > name.len()
            && p[..name.len()].eq_ignore_ascii_case(name)
            && p.as_bytes()[name.len()] == b'='
        {
            let value_start = &p[name.len() + 1..];
            let value_end = value_start.find(';').unwrap_or(value_start.len());
            let value = value_start[..value_end].trim_end_matches([' ', '\t']);
            return Some(value.to_string());
        }
        match p.find(';') {
            Some(i) => p = &p[i + 1..],
            None => break,
        }
    }
    None
}

fn extract_r2h_token_from_ua(user_agent: &str) -> Option<String> {
    // case-sensitive strstr in C; keep exact match
    let idx = user_agent.find("R2HTOKEN/")?;
    let value_start = &user_agent[idx + "R2HTOKEN/".len()..];
    let value_len = value_start
        .find([' ', '\t'])
        .unwrap_or(value_start.len());
    if value_len == 0 {
        return None;
    }
    Some(value_start[..value_len].to_string())
}

fn validate_r2h_token(
    req: &HttpRequest,
    query_start: Option<&str>,
    raw_query_start: Option<&str>,
) -> TokenSource {
    let token_cfg = config::config().r2h_token.unwrap_or_default();

    // Source 1: URL query parameter (highest priority)
    if let Some(qs) = query_start {
        if let Some(token_value) = http_parse_query_param(&qs[1..], "r2h-token") {
            if token_value == token_cfg {
                logger(LogLevel::Debug, "r2h-token validated (source: query)");
                return TokenSource::Query;
            }
            // Retry with raw (unstripped) query in case token contains '$'
            if let Some(rqs) = raw_query_start {
                if token_cfg.contains('$') {
                    if let Some(raw_token) = http_parse_query_param(&rqs[1..], "r2h-token") {
                        if raw_token == token_cfg {
                            logger(LogLevel::Debug, "r2h-token validated (source: query, raw)");
                            return TokenSource::Query;
                        }
                    }
                }
            }
            logger(LogLevel::Warn, "r2h-token mismatch (source: query)");
            return TokenSource::None;
        }
    }

    // Source 2: Cookie header
    if !req.cookie.is_empty() {
        if let Some(token_value) = parse_cookie_value(&req.cookie, "r2h-token") {
            let decoded = match http_url_decode(&token_value) {
                Ok(d) => d,
                Err(_) => {
                    logger(LogLevel::Warn, "r2h-token invalid URL encoding (source: cookie)");
                    return TokenSource::None;
                }
            };
            if decoded == token_cfg {
                logger(LogLevel::Debug, "r2h-token validated (source: cookie)");
                return TokenSource::Cookie;
            }
            logger(LogLevel::Warn, "r2h-token mismatch (source: cookie)");
            return TokenSource::None;
        }
    }

    // Source 3: User-Agent with R2HTOKEN/xxx format
    if !req.user_agent.is_empty() {
        if let Some(token_value) = extract_r2h_token_from_ua(&req.user_agent) {
            if token_value == token_cfg {
                logger(LogLevel::Debug, "r2h-token validated (source: user-agent)");
                return TokenSource::Ua;
            }
            logger(LogLevel::Warn, "r2h-token mismatch (source: user-agent)");
            return TokenSource::None;
        }
    }

    logger(LogLevel::Warn, "Client request rejected: r2h-token not found");
    TokenSource::None
}

// ── Request routing ──────────────────────────────────────────────────

fn strip_app_path_prefix(url: &str) -> Result<String, ()> {
    let prefix = &config::config().app_path_prefix;
    let prefix = prefix.as_str();
    if !url.starts_with(prefix) {
        return Err(());
    }
    let rest = &url[prefix.len()..];
    if !rest.is_empty() && !rest.starts_with('?') && !rest.starts_with('/') {
        return Err(());
    }
    let result = if rest.starts_with('/') {
        rest.to_string()
    } else {
        format!("/{rest}")
    };
    if result.len() >= HTTP_URL_BUFFER_SIZE {
        return Err(());
    }
    Ok(result)
}

fn check_host_header(req: &HttpRequest) -> Result<bool, ()> {
    let hostname_cfg = config::config().hostname;
    let hostname_cfg = match hostname_cfg {
        Some(h) if !h.is_empty() => h,
        _ => return Ok(false),
    };

    let (protocol, expected_host, _, _) = match parse_url_components(&hostname_cfg) {
        Ok(v) => v,
        Err(_) => {
            logger(
                LogLevel::Error,
                &format!("Failed to parse configured hostname: {hostname_cfg}"),
            );
            return Err(());
        }
    };

    if req.hostname.is_empty() {
        logger(
            LogLevel::Warn,
            &format!(
                "Client request rejected: missing Host header (expected: {expected_host})"
            ),
        );
        return Err(());
    }

    if http_match_host_header(&req.hostname, &expected_host) != 1 {
        logger(
            LogLevel::Warn,
            &format!(
                "Client request rejected: Host header mismatch (got: {}, expected: {expected_host})",
                req.hostname
            ),
        );
        return Err(());
    }

    logger(LogLevel::Debug, &format!("Host header validated: {}", req.hostname));
    Ok(!protocol.is_empty())
}

fn send_cors_preflight(c: &mut Connection) {
    let req = c.http_req.as_ref().unwrap();
    let mut headers = String::with_capacity(1024);
    let allow_methods = if req.access_control_request_method.is_empty() {
        "GET, HEAD, OPTIONS"
    } else {
        &req.access_control_request_method
    };
    headers.push_str(&format!("Access-Control-Allow-Methods: {allow_methods}\r\n"));
    if !req.access_control_request_headers.is_empty() {
        headers.push_str(&format!(
            "Access-Control-Allow-Headers: {}\r\n",
            req.access_control_request_headers
        ));
    }
    headers.push_str("Access-Control-Max-Age: 86400\r\nContent-Length: 0\r\n");

    send_http_headers(c, HttpStatus::NoContent204, None, Some(&headers));
    connection_queue_output_and_flush(c, None);
}

fn handle_playlist_request(c: &mut Connection) {
    let req = c.http_req.as_ref().unwrap();
    let base_url = crate::utils::build_proxy_base_url(
        Some(&req.hostname),
        Some(&req.x_forwarded_host),
        Some(&req.x_forwarded_proto),
    );
    let base_url = match base_url {
        Some(b) => b,
        None => {
            logger(LogLevel::Error, "Failed to build base URL for M3U generation");
            http_send_404(c);
            return;
        }
    };

    let etag = match m3u::m3u_get_etag(&base_url) {
        Some(e) => e,
        None => {
            http_send_404(c);
            return;
        }
    };

    if http_check_etag_and_send_304(c, Some(&etag), Some("audio/x-mpegurl")) {
        return;
    }

    let playlist = match m3u::m3u_generate_playlist(&base_url) {
        Some(p) => p,
        None => {
            http_send_404(c);
            return;
        }
    };
    let playlist_len = playlist.len();

    let extra = http_build_etag_headers(playlist_len, Some(&etag), None).unwrap_or_default();
    send_http_headers(c, HttpStatus::Ok200, Some("audio/x-mpegurl"), Some(&extra));
    http_send_body(c, Some(playlist.as_bytes()));
}

fn handle_epg_request(c: &mut Connection, requested_gz: bool) {
    let epg = crate::epg::epg_get_cache();
    let (data_fd, data_size, is_gzipped, etag_valid, etag) = match epg {
        Some(e) if e.data_fd >= 0 && e.data_size > 0 => (
            e.data_fd,
            e.data_size,
            e.is_gzipped,
            e.etag_valid,
            e.etag.clone(),
        ),
        _ => {
            http_send_404(c);
            return;
        }
    };

    let etag_opt = if etag_valid { Some(etag.as_str()) } else { None };

    let (content_type, content_encoding): (&str, Option<&str>) = if requested_gz {
        if !is_gzipped {
            http_send_404(c);
            return;
        }
        ("application/gzip", None)
    } else {
        if is_gzipped {
            ("application/xml", Some("Content-Encoding: gzip"))
        } else {
            ("application/xml", None)
        }
    };

    if http_check_etag_and_send_304(c, etag_opt, Some(content_type)) {
        return;
    }

    let extra = http_build_etag_headers(data_size, etag_opt, content_encoding).unwrap_or_default();
    send_http_headers(c, HttpStatus::Ok200, Some(content_type), Some(&extra));

    #[cfg(unix)]
    {
        use std::os::unix::io::FromRawFd;
        let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(data_fd) });
        http_send_file_body(c, &file, data_size);
    }
    #[cfg(not(unix))]
    {
        let _ = data_fd;
        http_send_503(c);
    }
}

fn route_status_api(c: &mut Connection, name: &str) {
    match name {
        "disconnect" => crate::status_api::handle_disconnect_client(c),
        "log-level" => crate::status_api::handle_set_log_level(c),
        "clear-logs" => crate::status_api::handle_clear_logs(c),
        "reload-config" => crate::status_api::handle_reload_config(c),
        "restart-workers" => crate::status_api::handle_restart_workers(c),
        _ => http_send_404(c),
    }
}

/// Serve built-in pages and endpoints (route_builtin).
fn route_builtin(c: &mut Connection, path: &str) -> bool {
    let cfg = config::config();
    let status_route = cfg.status_page_route.clone();
    let separator = if !status_route.is_empty() { "/" } else { "" };
    let status_sse_route = format!("{status_route}{separator}sse");
    let status_api_prefix = format!("{status_route}{separator}api/");
    let player_route = cfg.player_page_route.clone();

    if path == "status.webmanifest" {
        crate::embedded_web::handle_web_app_manifest(c, false);
        return true;
    }
    if path == "player.webmanifest" {
        crate::embedded_web::handle_web_app_manifest(c, true);
        return true;
    }
    if path == status_route {
        crate::embedded_web::handle_embedded_file(c, "/status.html");
        return true;
    }
    if path == player_route {
        crate::embedded_web::handle_embedded_file(c, "/player.html");
        return true;
    }
    if path == "playlist.m3u" {
        handle_playlist_request(c);
        return true;
    }
    if path == "epg.xml.gz" {
        handle_epg_request(c, true);
        return true;
    }
    if path == "epg.xml" {
        handle_epg_request(c, false);
        return true;
    }
    if path == status_sse_route {
        crate::status_api::status_handle_sse_init(c);
        return true;
    }
    if let Some(rest) = path.strip_prefix(&status_api_prefix) {
        route_status_api(c, rest);
        return true;
    }
    false
}

/// Create the service instance for a request (create_request_service).
fn create_request_service(c: &mut Connection, url: &str, decoded_path: &str) -> Option<Service> {
    let configured = crate::service::service_hashmap_get(decoded_path);
    let service = if let Some(configured) = configured {
        logger(LogLevel::Info, &format!("Service matched: {}", configured.url));
        match crate::service::service_create_with_query_merge(&configured, url, configured.service_type) {
            Some(s) => s,
            None => {
                logger(LogLevel::Error, "Failed to merge query params for service");
                http_send_500(c);
                return None;
            }
        }
    } else {
        let udpxy = config::config().udpxy;
        match if udpxy {
            crate::service::service_create_from_udpxy_url(url)
        } else {
            None
        } {
            Some(s) => s,
            None => {
                http_send_404(c);
                return None;
            }
        }
    };

    let mut service = service;
    let ua = c.http_req.as_ref().unwrap().user_agent.clone();
    if !ua.is_empty() {
        service.user_agent = Some(ua);
    }
    Some(service)
}

/// Answer a HEAD request without starting media (start_head_request).
fn start_head_request(c: &mut Connection, service: Service) {
    if service.service_type == ServiceType::Rtsp {
        logger(LogLevel::Info, "RTSP HEAD request detected, starting metadata probe");
        if stream_context::init_rtsp_metadata_probe(c, service.clone()) {
            c.streaming = true;
            c.service = Some(service);
            c.state = ConnState::Streaming;
            return;
        }
        stream_context::cleanup_stream(c);
        http_send_503(c);
    } else {
        logger(LogLevel::Info, "Multicast HEAD request detected, returning static metadata");
        stream_context::metadata_init(&mut c.stream, &service);
        crate::stream::stream_send_http_headers(c, "video/mp2t", None);
        connection_queue_output_and_flush(c, None);
    }
}

/// Detect snapshot requests (detect_snapshot_request).
fn detect_snapshot_request(c: &Connection, query: Option<&str>) -> i32 {
    let cfg = config::config();
    if !cfg.video_snapshot {
        return 0;
    }
    let req = c.http_req.as_ref().unwrap();
    if req.x_request_snapshot {
        logger(
            LogLevel::Info,
            &format!("Snapshot request detected via X-Request-Snapshot header for URL: {}", req.url),
        );
        return 2;
    }
    if req.accept.contains("image/jpeg") {
        logger(
            LogLevel::Info,
            &format!("Snapshot request detected via Accept header for URL: {}", req.url),
        );
        return 2;
    }
    if let Some(q) = query {
        if let Some(value) = http_parse_query_param(&q[1..], "snapshot") {
            if value == "1" {
                logger(
                    LogLevel::Info,
                    &format!("Snapshot request detected via query parameter for URL: {}", req.url),
                );
                return 1;
            }
        }
    }
    0
}

fn build_display_url(decoded_path: &str, query: Option<&str>) -> String {
    let mut out = format!("/{decoded_path}");
    if let Some(q) = query {
        if let Ok(filtered) = http_filter_query_param(&q[1..], "r2h-token") {
            if !filtered.is_empty() {
                out.push('?');
                out.push_str(&filtered);
            }
        }
    }
    out
}

/// Register the client and start streaming (start_stream).
fn start_stream(
    c: &mut Connection,
    service: Service,
    client_addr: &str,
    decoded_path: &str,
    query: Option<&str>,
) {
    let snapshot = detect_snapshot_request(c, query) != 0;

    if !matches!(c.client_addr, ClientAddr::Unknown) {
        let display_url = build_display_url(decoded_path, query);
        match status::status_register_client(client_addr, &display_url) {
            Some(idx) => {
                c.status_index = idx as i32;
            }
            None => {
                http_send_503(c);
                return;
            }
        }
        crate::access_log::access_log_write_connection(c, &service, c.status_index);
    }

    // Response headers are sent lazily: with the first media data, after the
    // JPEG conversion of a snapshot, or as a 503 on timeout.
    if stream_context::init_for_worker(c, service, c.status_index, snapshot).is_err() {
        stream_context::cleanup_stream(c);
        if !c.headers_sent {
            http_send_503(c);
        }
        c.state = ConnState::Closing;
        return;
    }

    if !snapshot && !c.stream_registered {
        buffer_pool::send_buffer_register_stream_client();
        c.stream_registered = true;
    }
    c.streaming = true;
    c.state = ConnState::Streaming;
    c.buffer_class = BufferClass::Media;
}

fn route_service(
    c: &mut Connection,
    url: &str,
    path: &str,
    path_len: usize,
    query: Option<&str>,
    client_addr: &str,
) {
    let raw_path = &path[..path_len];
    let decoded_path = match http_url_decode(raw_path) {
        Ok(d) => d,
        Err(_) => {
            logger(LogLevel::Warn, "Failed to URL decode service path");
            http_send_400(c);
            return;
        }
    };
    let mut decoded_path = decoded_path;
    // A percent-encoded $label only becomes visible after decoding
    http_strip_url_label(&mut decoded_path);

    let service = match create_request_service(c, url, &decoded_path) {
        Some(s) => s,
        None => return,
    };

    let method_head = c
        .http_req
        .as_ref()
        .map(|r| r.method.eq_ignore_ascii_case("HEAD"))
        .unwrap_or(false);

    if method_head && service.service_type != ServiceType::Http {
        start_head_request(c, service);
    } else {
        start_stream(c, service, client_addr, &decoded_path, query);
    }
}

/// Route a complete HTTP request and start the matching handler (route_request).
pub fn route_request(c: &mut Connection) {
    let req = match c.http_req.as_ref() {
        Some(r) => r.clone(),
        None => return,
    };

    let mut labelless_url = req.url.clone();
    http_strip_url_label(&mut labelless_url);

    let mut client_addr = c.client_addr.display();
    logger(
        LogLevel::Info,
        &format!(
            "New client {} requested URL: {} (method: {})",
            client_addr, labelless_url, req.method
        ),
    );

    let behind_proxy = if labelless_url.starts_with('/') {
        match check_host_header(&req) {
            Ok(b) => b,
            Err(_) => {
                http_send_400(c);
                return;
            }
        }
    } else {
        http_send_400(c);
        return;
    };

    let xff_enabled = config::config().xff;
    if (behind_proxy || xff_enabled) && !req.x_forwarded_for.is_empty() {
        logger(LogLevel::Info, &format!("X-Forwarded-For accepted: {}", req.x_forwarded_for));
        client_addr = req.x_forwarded_for.clone();
    }

    // Reject reconnects from an IP that was just force-disconnected
    if let Some(retry_after_sec) = status::status_client_addr_is_blocked(&client_addr) {
        logger(
            LogLevel::Info,
            &format!("Rejecting client {client_addr}: IP temporarily blocked after disconnect"),
        );
        http_send_429(c, retry_after_sec);
        return;
    }

    let url = match strip_app_path_prefix(&labelless_url) {
        Ok(u) => u,
        Err(_) => {
            http_send_404(c);
            return;
        }
    };

    // CORS preflight is answered before the token check
    {
        let cfg = config::config();
        if cfg.cors_allow_origin.as_deref().map(|o| !o.is_empty()).unwrap_or(false)
            && req.method.eq_ignore_ascii_case("OPTIONS")
        {
            send_cors_preflight(c);
            return;
        }
    }

    let path = &url[1..];
    let query = path.find('?').map(|i| &path[i..]);
    let path_no_query = match query {
        Some(q) => &path[..path.len() - q.len()],
        None => path,
    };
    let mut path_len = path_no_query.len();
    if path_len > 0 && path_no_query.ends_with('/') {
        path_len -= 1;
    }

    // Static assets do not require the token
    if path_no_query.starts_with("assets/") {
        let asset_path = format!("/{}", &path_no_query[..path_len]);
        crate::embedded_web::handle_embedded_file(c, &asset_path);
        return;
    }

    {
        let token_cfg = config::config().r2h_token;
        if let Some(token) = token_cfg {
            if !token.is_empty() {
                let source = validate_r2h_token(&req, query, req.url.find('?').map(|i| &req.url[i..]));
                if source == TokenSource::None {
                    http_send_401(c);
                    return;
                }
                // Set cookie only when token was provided via URL query (first visit)
                c.should_set_r2h_cookie = source == TokenSource::Query;
            }
        }
    }

    if !route_builtin(c, &path_no_query[..path_len]) {
        route_service(c, &url, &path_no_query, path_len, query, &client_addr);
    }
}

/// Release the parsed request once no asynchronous handler borrows it.
pub fn connection_release_request(c: &mut Connection) {
    if let Some(req) = c.http_req.take() {
        c.request_is_head = req.method.eq_ignore_ascii_case("HEAD");
    }
}

/// Read+parse loop for the client socket. Returns on close/error.
pub async fn connection_read_task(conn: Arc<Mutex<Connection>>, mut stream: tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; INBUF_SIZE];
    loop {
        {
            let c = conn.lock().unwrap();
            if c.state == ConnState::Closing || c.aborted {
                return;
            }
        }
        let n = match stream.read(&mut buf).await {
            Ok(0) => {
                let mut c = conn.lock().unwrap();
                c.state = ConnState::Closing;
                return;
            }
            Ok(n) => n,
            Err(_) => {
                let mut c = conn.lock().unwrap();
                c.state = ConnState::Closing;
                return;
            }
        };

        {
            let mut c = conn.lock().unwrap();
            c.inbuf.extend_from_slice(&buf[..n]);

            if c.state == ConnState::ReadRequest {
                let mut inbuf = std::mem::take(&mut c.inbuf);
                let mut req = c.http_req.take().unwrap_or_else(HttpRequest::new);
                let parse_result = http_parse_request(&mut inbuf, &mut req);
                c.inbuf = inbuf;
                c.http_req = Some(req);

                match parse_result {
                    1 => {
                        // Request complete, route it
                        c.state = ConnState::Route;
                        // Routing is fully synchronous; run it under the lock.
                        route_request(&mut c);
                        if c.headers_sent && !c.stream.has_http_proxy() {
                            connection_release_request(&mut c);
                        }
                        if c.state == ConnState::Closing {
                            return;
                        }
                    }
                    -1 => {
                        c.state = ConnState::Closing;
                        return;
                    }
                    _ => {}
                }
            } else {
                // Discard input during streaming (discard_client_input):
                // reads above already consumed it.
            }
        }
    }
}

/// Write drain task: drives the send queue when notified, waiting on socket
/// writability via a duplicated fd registered in the tokio runtime.
#[cfg(unix)]
pub async fn connection_write_task(conn: Arc<Mutex<Connection>>, dup_fd: i32) {
    use tokio::io::unix::AsyncFd;
    use std::os::unix::io::FromRawFd;

    let notify = crate::worker::write_notify_for(conn.lock().unwrap().id);
    let async_fd = match AsyncFd::with_interest(
        unsafe { std::os::fd::OwnedFd::from_raw_fd(dup_fd) },
        tokio::io::Interest::WRITABLE,
    ) {
        Ok(fd) => fd,
        Err(_) => return,
    };

    loop {
        {
            let c = conn.lock().unwrap();
            if c.aborted || (c.state == ConnState::Closing && c.send_queue.is_empty()) {
                return;
            }
        }
        // Wait for notification that output may be pending
        notify.notified().await;

        loop {
            {
                let c = conn.lock().unwrap();
                if c.aborted || (c.state == ConnState::Closing && c.send_queue.is_empty()) {
                    return;
                }
            }
            let status = {
                let mut c = conn.lock().unwrap();
                c.handle_write()
            };
            match status {
                WriteStatus::Idle | WriteStatus::Closed => break,
                WriteStatus::Blocked | WriteStatus::Pending => {
                    // Wait until the socket is writable (same socket via dup)
                    let mut guard = match async_fd.writable().await {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    guard.clear_ready();
                }
            }
        }
    }
}

#[cfg(not(unix))]
pub async fn connection_write_task(conn: Arc<Mutex<Connection>>, dup_fd: i32) {
    let _ = dup_fd;
    let notify = crate::worker::write_notify_for(conn.lock().unwrap().id);
    loop {
        {
            let c = conn.lock().unwrap();
            if c.aborted || (c.state == ConnState::Closing && c.send_queue.is_empty()) {
                return;
            }
        }
        notify.notified().await;
        let status = {
            let mut c = conn.lock().unwrap();
            c.handle_write()
        };
        if matches!(status, WriteStatus::Idle | WriteStatus::Closed) {
            continue;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Registry of live connections used by the worker tick loop.
pub struct ConnectionRegistry {
    pub connections: HashMap<u64, Arc<Mutex<Connection>>>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self {
            connections: HashMap::new(),
        }
    }
}
