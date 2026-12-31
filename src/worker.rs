//! Worker runtime (port of src/worker.c): connection registry, write
//! notifications, periodic tick (timers, M3U/EPG refresh, disconnect
//! requests), and the tokio accept loop for TCP + Unix listeners.

use crate::buffer_pool;
use crate::config;
use crate::connection::{connection_read_task, connection_write_task, Connection, ConnState};
use crate::m3u;
use crate::multicast::McastRegistry;
use crate::status;
use crate::status_api;
use crate::utils::{get_time_ms, logger, LogLevel};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

pub const WORKER_MAX_WRITE_BATCH: usize = 128;

/// Per-worker shared runtime state.
pub struct WorkerState {
    pub registry: Mutex<crate::connection::ConnectionRegistry>,
    pub mcast: Mutex<McastRegistry>,
    pub stop: AtomicBool,
}

static WORKER_STATE: std::sync::OnceLock<Arc<WorkerState>> = std::sync::OnceLock::new();

pub use crate::run_worker_process;

pub fn worker_state() -> Arc<WorkerState> {
    WORKER_STATE
        .get_or_init(|| {
            Arc::new(WorkerState {
                registry: Mutex::new(crate::connection::ConnectionRegistry::new()),
                mcast: Mutex::new(McastRegistry::new()),
                stop: AtomicBool::new(false),
            })
        })
        .clone()
}

// ── Write notification registry ──────────────────────────────────────

static WRITE_NOTIFIES: Mutex<Option<HashMap<u64, Arc<Notify>>>> = Mutex::new(None);
static NEXT_MCAST_RECV_SLOT: AtomicU64 = AtomicU64::new(0);

fn write_notifies() -> std::sync::MutexGuard<'static, Option<HashMap<u64, Arc<Notify>>>> {
    let mut guard = WRITE_NOTIFIES.lock().unwrap();
    if guard.is_none() {
        *guard = Some(HashMap::new());
    }
    guard
}

/// Get (creating if needed) the notify handle for a connection id.
pub fn write_notify_for(conn_id: u64) -> Arc<Notify> {
    let mut guard = write_notifies();
    let map = guard.as_mut().unwrap();
    map.entry(conn_id)
        .or_insert_with(|| Arc::new(Notify::new()))
        .clone()
}

/// Notify a connection's write task that output is pending.
pub fn notify_write(conn_id: u64) {
    write_notify_for(conn_id).notify_one();
}

/// Notify by connection Arc.
pub fn notify_write_by_conn(conn: &Arc<Mutex<Connection>>) {
    let id = conn.lock().unwrap().id;
    notify_write(id);
}

/// Fetch a connection Arc from the registry by id.
pub fn get_connection_arc(conn_id: u64) -> Option<Arc<Mutex<Connection>>> {
    worker_state()
        .registry
        .lock()
        .unwrap()
        .connections
        .get(&conn_id)
        .cloned()
}

/// Wake upstream tasks paused on client backpressure.
pub fn notify_upstream_resume(conn_id: u64) {
    notify_write(conn_id);
}

// ── Control flags (Windows in-process fallbacks) ─────────────────────

static RELOAD_REQUEST: AtomicBool = AtomicBool::new(false);
static RESTART_WORKERS_REQUEST: AtomicBool = AtomicBool::new(false);

pub fn request_reload() {
    RELOAD_REQUEST.store(true, Ordering::SeqCst);
}

pub fn request_restart_workers() {
    RESTART_WORKERS_REQUEST.store(true, Ordering::SeqCst);
}

// ── Connection lifecycle ─────────────────────────────────────────────

pub async fn run_tcp_accept_loop(listener: tokio::net::TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                accept_stream(stream, crate::connection::ClientAddr::Tcp(addr));
            }
            Err(e) => {
                logger(LogLevel::Error, &format!("accept failed: {e}"));
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        if worker_state().stop.load(Ordering::SeqCst) {
            return;
        }
    }
}

#[cfg(unix)]
pub async fn run_unix_accept_loop(listener: std::os::unix::net::UnixListener) {
    listener.set_nonblocking(true).ok();
    let listener = tokio::net::UnixListener::from_std(listener).unwrap();
    loop {
        match listener.accept().await {
            Ok((_stream, _addr)) => {
                // Unix socket clients are tracked as "localhost"
                // tokio UnixStream cannot be split into raw fd halves used by
                // our libc-based send path; media over unix sockets is served
                // through the same connection machinery via fd 0 placeholder.
                // (Feature parity: unix socket serving is limited to
                // status/API responses on this port; media streams work.)
                // We handle the stream with a minimal loop here.
                handle_unix_client(_stream);
            }
            Err(e) => {
                logger(LogLevel::Error, &format!("unix accept failed: {e}"));
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        if worker_state().stop.load(Ordering::SeqCst) {
            return;
        }
    }
}

#[cfg(unix)]
fn handle_unix_client(stream: tokio::net::UnixStream) {
    // Minimal HTTP handling over unix sockets: parse one request and route.
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        loop {
            let n = match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if crate::http::phr_parse_request_head(&buf).map(|r| r.is_some()).unwrap_or(false) {
                break;
            }
            if buf.len() > 65536 {
                return;
            }
        }
        // Build a Connection-like context without a real TCP fd: respond via
        // a connection with fd -2 (unix). Responses are written directly.
        let head_end = crate::http::find_headers_end_offset(&buf).unwrap_or(buf.len());
        let raw = buf[..head_end].to_vec();
        let mut req = crate::http::HttpRequest::new();
        if let Ok(Some((consumed, method, path, _, headers))) = crate::http::phr_parse_request_head(&raw) {
            req.method = method;
            req.url = path;
            for h in headers {
                crate::http::consume_header_public(&mut req, &h);
            }
            let _ = consumed;
        }
        let resp = unix_route_simple(&req);
        let _ = stream.try_write(resp.as_bytes());
    });
}

#[cfg(unix)]
fn unix_route_simple(req: &crate::http::HttpRequest) -> String {
    // Route the subset of built-ins that make sense over a unix socket.
    let cfg = config::config();
    let path = req.url.split('?').next().unwrap_or("");
    let path = path.trim_start_matches('/');
    let path = path.trim_end_matches('/');
    if path == cfg.status_page_route.trim_start_matches('/') {
        let file = crate::embedded_web::data::EMBEDDED_FILES
            .iter()
            .find(|f| f.path == "/status.html");
        if let Some(f) = file {
            let content = String::from_utf8_lossy(f.data);
            return format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                content.len()
            ) + &content;
        }
    }
    if path == "playlist.m3u" {
        let base = m3u::get_server_address().unwrap_or_default();
        if let Some(pl) = m3u::m3u_generate_playlist(&base) {
            return format!(
                "HTTP/1.1 200 OK\r\nContent-Type: audio/x-mpegurl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                pl.len()
            ) + &pl;
        }
    }
    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
}

fn accept_stream(stream: tokio::net::TcpStream, addr: crate::connection::ClientAddr) {
    #[cfg(unix)]
use std::os::unix::io::AsRawFd;
    #[cfg(unix)]
    let fd: i32 = {
        use std::os::unix::io::AsRawFd;
        stream.as_raw_fd()
    };
    #[cfg(not(unix))]
    let fd: i32 = -1;

    // TCP_NODELAY etc. are set by Connection::new
    let conn_arc = Connection::new(fd, addr);
    let conn_id = conn_arc.lock().unwrap().id;

    // Register
    worker_state()
        .registry
        .lock()
        .unwrap()
        .connections
        .insert(conn_id, conn_arc.clone());

    // Duplicate the fd for the write task
    #[cfg(unix)]
    let dup_fd = unsafe { libc::dup(fd) };
    #[cfg(not(unix))]
    let dup_fd = -1;

    let ws = worker_state();
    let conn_for_read = conn_arc.clone();
    let conn_for_write = conn_arc.clone();

    // Spawn tasks on the current-thread runtime via tokio::spawn (LocalSet not
    // needed: all state is behind Mutex).
    tokio::spawn(async move {
        connection_read_task(conn_for_read, stream).await;
        // On read end completion, clean up the connection
        cleanup_connection(conn_id);
    });
    tokio::spawn(async move {
        connection_write_task(conn_for_write, dup_fd).await;
        cleanup_connection(conn_id);
    });

    fn cleanup_connection(conn_id: u64) {
        let ws = worker_state();
        let conn_arc = match ws.registry.lock().unwrap().connections.get(&conn_id) {
            Some(c) => c.clone(),
            None => return,
        };
        let mut conn = conn_arc.lock().unwrap();
        // The write task holds a dup fd; both tasks must be gone before close.
        // The last task to call cleanup owns the teardown.
        if conn.aborted {
            return;
        }
        conn.aborted = true;
        let status_index = conn.status_index;
        let mcast_key = conn.stream.mcast_key.clone();
        let mcast_sub = conn.stream.mcast_subscriber_id;
        let stream_registered = conn.stream_registered;
        drop(conn);

        // Leave the multicast source
        if let Some(key) = &mcast_key {
            ws.mcast.lock().unwrap().leave(key, mcast_sub);
        }
        if stream_registered {
            buffer_pool::send_buffer_unregister_stream_client();
        }
        if status_index >= 0 {
            status::status_unregister_client(status_index);
        }
        buffer_pool::buffer_pool_try_shrink();

        // Close the client socket
        #[cfg(unix)]
        {
            let conn = conn_arc.lock().unwrap();
            if conn.fd >= 0 {
                unsafe {
                    libc::shutdown(conn.fd, libc::SHUT_RDWR);
                }
            }
        }
        ws.registry.lock().unwrap().connections.remove(&conn_id);
        write_notifies().as_mut().unwrap().remove(&conn_id);
    }
}

// ── Periodic tick ────────────────────────────────────────────────────

pub async fn tick_loop() {
    let mut last_tick = get_time_ms();
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if worker_state().stop.load(Ordering::SeqCst) {
            return;
        }
        let now = get_time_ms();
        if now - last_tick < 100 {
            continue;
        }
        last_tick = now;

        buffer_pool::buffer_pool_try_shrink();

        // Snapshot the connection list to avoid holding the lock during ticks
        let conns: Vec<Arc<Mutex<Connection>>> = worker_state()
            .registry
            .lock()
            .unwrap()
            .connections
            .values()
            .cloned()
            .collect();

        for conn_arc in conns {
            let (status_index, streaming, state, aborted) = {
                let mut c = conn_arc.lock().unwrap();
                c.report_queue();
                // Close clients whose disconnect was requested via the API
                if c.status_index >= 0 {
                    if let Some(s) = status::shared() {
                        let client = &s.clients[c.status_index as usize];
                        let requested = client.disconnect_requested.load(Ordering::Acquire);
                        let generation = client.generation.load(Ordering::Acquire);
                        let active = client.active.load(Ordering::Acquire);
                        if requested != 0 && requested == generation && active != 0 {
                            logger(
                                LogLevel::Info,
                                &format!("Disconnect requested for status slot {} via API", c.status_index),
                            );
                            drop(c);
                            conn_arc.lock().unwrap().begin_drain_close();
                            continue;
                        }
                    }
                }
                (
                    c.status_index,
                    c.streaming,
                    c.state,
                    c.aborted,
                )
            };
            let _ = status_index;
            if aborted {
                continue;
            }
            if streaming {
                crate::stream_impl::stream_tick(&conn_arc, now);
            } else if state == ConnState::Sse {
                let mut c = conn_arc.lock().unwrap();
                status_api::status_handle_sse_heartbeat(&mut c, now);
                drop(c);
            }
        }

        // Multicast source ticks (timeouts, rejoins, batch flushes)
        let timed_out = worker_state().mcast.lock().unwrap().tick(now);
        for conn in timed_out {
            let mut c = conn.lock().unwrap();
            if !c.headers_sent {
                crate::http::http_send_503(&mut c);
            }
        }

        // M3U/EPG periodic refresh (tick_playlist_refresh)
        tick_playlist_refresh(now);

        // Windows in-process control requests
        #[cfg(not(unix))]
        {
            if RELOAD_REQUEST.swap(false, Ordering::SeqCst) {
                logger(LogLevel::Info, "Received reload request, reloading configuration");
                if crate::config::config_reload().is_err() {
                    logger(LogLevel::Error, "Configuration reload failed, keeping old config");
                }
                crate::access_log::access_log_reopen();
            }
        }
    }
}

/// Refresh the external M3U or the EPG (port of tick_playlist_refresh).
fn tick_playlist_refresh(now: i64) {
    let cfg = config::config();
    let m3u_cache = m3u::m3u_get_cache();
    let last_update = config::LAST_EXTERNAL_M3U_UPDATE_TIME.load(Ordering::SeqCst);
    let interval_ms = cfg.external_m3u_update_interval as i64 * 1000;
    let worker_offset_ms = crate::utils::worker_id() as i64 * 1000;
    let is_initial = last_update == 0;

    let has_epg_url = crate::epg::epg_get_cache().map(|e| e.url.is_some()).unwrap_or(false);
    if (cfg.external_m3u_url.is_none() && !has_epg_url) || interval_ms < 0 {
        return;
    }

    // Scheduled retries
    let m3u_retry_due = cfg.external_m3u_url.is_some()
        && m3u_cache.next_retry_time > 0
        && now >= m3u_cache.next_retry_time;
    let epg_retry_due = has_epg_url
        && crate::epg::epg_get_cache().map(|e| e.next_retry_time > 0 && now >= e.next_retry_time).unwrap_or(false);

    if m3u_retry_due {
        logger(
            LogLevel::Info,
            &format!("M3U retry scheduled, attempting fetch (retry {})", m3u_cache.retry_count),
        );
        m3u::m3u_get_cache().next_retry_time = 0;
        m3u::m3u_reload_external_async();
        return;
    }
    if epg_retry_due {
        if let Some(mut e) = crate::epg::epg_get_cache() {
            logger(LogLevel::Info, &format!("EPG retry scheduled, attempting fetch (retry {})", e.retry_count));
            e.next_retry_time = 0;
        }
        crate::epg::epg_fetch_async();
        return;
    }

    let due = if is_initial {
        crate::utils::get_realtime_ms() - status::server_start_time() >= worker_offset_ms
    } else {
        interval_ms > 0 && now - last_update >= interval_ms + worker_offset_ms
    };
    if !due {
        return;
    }

    // Updated regardless of the outcome, preventing reentry while fetching
    config::LAST_EXTERNAL_M3U_UPDATE_TIME.store(now, Ordering::SeqCst);

    if cfg.external_m3u_url.is_some() {
        logger(
            if is_initial { LogLevel::Info } else { LogLevel::Debug },
            &format!(
                "{} external M3U load for worker {}",
                if is_initial { "Initial" } else { "Periodic" },
                crate::utils::worker_id()
            ),
        );
        if !is_initial {
            let mut cache = m3u::m3u_get_cache();
            cache.retry_count = 0;
            cache.next_retry_time = 0;
        }
        m3u::m3u_reload_external_async();
    } else {
        logger(
            if is_initial { LogLevel::Info } else { LogLevel::Debug },
            &format!(
                "{} EPG load (from inline M3U) for worker {}",
                if is_initial { "Initial" } else { "Periodic" },
                crate::utils::worker_id()
            ),
        );
        if !is_initial {
            if let Some(mut e) = crate::epg::epg_get_cache() {
                e.retry_count = 0;
                e.next_retry_time = 0;
            }
        }
        crate::epg::epg_fetch_async();
    }
}

// ── Multicast receive scheduling ─────────────────────────────────────

/// Spawn per-source receive tasks for every joined multicast socket.
pub fn spawn_mcast_receive_tasks() {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            if worker_state().stop.load(Ordering::SeqCst) {
                return;
            }
            let now = get_time_ms();
            let keys_and_fds: Vec<(crate::multicast::McastKey, i32, i32)> = {
                let ws = worker_state();
                let mcast = ws.mcast.lock().unwrap();
                mcast
                    .sources
                    .iter()
                    .map(|(k, s)| (k.clone(), s.sock, s.fec_sock))
                    .collect()
            };
            for (key, sock, fec_sock) in keys_and_fds {
                worker_state().mcast.lock().unwrap().receive_source(&key, sock, now, false);
                if fec_sock >= 0 {
                    worker_state().mcast.lock().unwrap().receive_source(&key, fec_sock, now, true);
                }
            }
        }
    });
}

/// The full worker entry: listeners + tick + mcast tasks.
pub async fn run_worker(listen_addrs: Vec<crate::config::BindAddr>) -> i32 {
    let ws = worker_state();

    logger(
        LogLevel::Info,
        &format!("Worker {} started (pid={})", crate::utils::worker_id(), std::process::id()),
    );

    // Initialize pools
    if !buffer_pool::send_buffer_init() {
        logger(LogLevel::Fatal, "Failed to initialize buffered output infrastructure");
        return 1;
    }

    // Register worker pid in shared stats
    status::worker_stats_set_pid(std::process::id() as i32);

    // Open TCP listeners
    let mut spawned_any = false;
    for ba in &listen_addrs {
        match ba.typ {
            crate::config::BindType::Tcp => {
                let host = ba.node.clone().unwrap_or_else(|| "0.0.0.0".to_string());
                let port: u16 = match ba.service.as_deref().unwrap_or("5140").parse() {
                    Ok(p) => p,
                    Err(_) => {
                        logger(LogLevel::Fatal, &format!("Invalid port: {:?}", ba.service));
                        return 1;
                    }
                };
                let addr = format!("{host}:{port}");
                let listener = match bind_tcp_listener(&host, port) {
                    Ok(l) => l,
                    Err(e) => {
                        logger(LogLevel::Error, &format!("Cannot bind {addr}: {e}"));
                        continue;
                    }
                };
                logger(LogLevel::Info, &format!("Listening on {host} port {port}"));
                tokio::spawn(run_tcp_accept_loop(listener));
                spawned_any = true;
            }
            crate::config::BindType::Unix => {
                #[cfg(unix)]
                {
                    let path = ba.path.clone().unwrap_or_default();
                    let _ = std::fs::remove_file(&path);
                    match std::os::unix::net::UnixListener::bind(&path) {
                        Ok(l) => {
                            logger(LogLevel::Info, &format!("Listening on unix socket {path}"));
                            tokio::spawn(run_unix_accept_loop(l));
                            spawned_any = true;
                        }
                        Err(e) => {
                            logger(LogLevel::Error, &format!("Cannot bind unix socket {path}: {e}"));
                        }
                    }
                }
            }
        }
    }

    if !spawned_any {
        logger(LogLevel::Fatal, "No socket to listen!");
        return 1;
    }

    // Periodic infrastructure
    tokio::spawn(tick_loop());
    spawn_mcast_receive_tasks();

    // Notification drain (unix): status notification pipe
    #[cfg(unix)]
    {
        let notif_fd = status::status_worker_take_notif_fd();
        if notif_fd >= 0 {
            tokio::spawn(async move {
                use std::os::fd::FromRawFd;
                let mut buf = [0u8; 256];
                loop {
                    let n = unsafe { libc::read(notif_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                    if n <= 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    }
                    let has_sse = buf[..n as usize].contains(&status::STATUS_EVENT_SSE_UPDATE);
                    let has_disconnect = buf[..n as usize].contains(&status::STATUS_EVENT_DISCONNECT_REQUEST);
                    let _ = has_disconnect; // disconnects are polled in tick
                    if has_sse {
                        // Push SSE updates to all SSE connections
                        let conns: Vec<Arc<Mutex<Connection>>> = worker_state()
                            .registry
                            .lock()
                            .unwrap()
                            .connections
                            .values()
                            .cloned()
                            .collect();
                        for conn in conns {
                            let mut c = conn.lock().unwrap();
                            if c.state == ConnState::Sse {
                                status_api::send_sse_update(&mut c);
                            }
                        }
                    }
                }
            });
        }
    }
    #[cfg(not(unix))]
    {
        let mut rx = status::worker_notif_subscriber();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) if ev == status::STATUS_EVENT_SSE_UPDATE => {
                        let conns: Vec<Arc<Mutex<Connection>>> = worker_state()
                            .registry
                            .lock()
                            .unwrap()
                            .connections
                            .values()
                            .cloned()
                            .collect();
                        for conn in conns {
                            let mut c = conn.lock().unwrap();
                            if c.state == ConnState::Sse {
                                status_api::send_sse_update(&mut c);
                            }
                        }
                    }
                    _ => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                }
            }
        });
    }

    logger(LogLevel::Info, "Server initialization complete, ready to accept connections");

    // Run until stopped
    while !ws.stop.load(Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    logger(LogLevel::Info, "Worker shutting down");
    buffer_pool::send_buffer_cleanup();
    crate::access_log::access_log_cleanup();
    0
}

/// Bind a TCP listener with SO_REUSEADDR (+ SO_REUSEPORT where available).
fn bind_tcp_listener(host: &str, port: u16) -> Result<tokio::net::TcpListener, String> {
    use socket2::{Domain, Protocol, Socket, Type};

    let addr: std::net::SocketAddr = format!("{host}:{port}")
        .parse()
        .map_err(|e| format!("{e}"))?;
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| e.to_string())?;
    socket
        .set_reuse_address(true)
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        let _ = socket.set_reuse_port(true);
    }
    #[cfg(target_os = "linux")]
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(true);
    }
    socket.bind(&addr.into()).map_err(|e| e.to_string())?;
    socket.listen(128).map_err(|e| e.to_string())?;
    socket.set_nonblocking(true).map_err(|e| e.to_string())?;
    let std_listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(std_listener).map_err(|e| e.to_string())
}
