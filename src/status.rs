//! Status tracking shared memory (port of src/status.h / status.c).
//!
//! The supervisor allocates one shared mapping before forking workers
//! (anonymous MAP_SHARED on Unix; leaked Box on the Windows thread
//! fallback). All counters use atomics or seqlock-guarded volatile payload
//! access so cross-process readers see consistent snapshots, mirroring the
//! C implementation's lock-free protocol.

use crate::utils::{get_realtime_ms, get_time_ms, logger, worker_id, LogLevel, SUPERVISOR_WORKER_ID};
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

pub const STATUS_MAX_CLIENTS: usize = crate::config::CONFIG_MAX_CLIENTS; // 256
pub const STATUS_MAX_WORKERS: usize = crate::config::CONFIG_MAX_WORKERS; // 32
pub const STATUS_MAX_LOG_ENTRIES: usize = 100;
pub const STATUS_LOG_ENTRY_LEN: usize = 1024;
pub const SSE_BUFFER_SIZE: usize = 262144; // 256k
pub const STATUS_MAX_BLOCKED_IPS: usize = 64;
pub const STATUS_BLOCKED_IP_LEN: usize = 64;
pub const STATUS_DISCONNECT_IP_BLOCK_MS: i64 = 5000;

/// Event types for worker notification.
pub const STATUS_EVENT_SSE_UPDATE: u8 = 1;
pub const STATUS_EVENT_DISCONNECT_REQUEST: u8 = 2;

/// Client state types for status display (values shared with the web UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ClientState {
    Connecting = 0,
    FccInit = 1,
    FccRequested = 2,
    FccUnicastPending = 3,
    FccUnicastActive = 4,
    FccMcastRequested = 5,
    FccMcastActive = 6,
    RtspInit = 7,
    RtspConnecting = 8,
    RtspConnected = 9,
    RtspSendingOptions = 10,
    RtspAwaitingOptions = 11,
    RtspSendingDescribe = 12,
    RtspAwaitingDescribe = 13,
    RtspDescribed = 14,
    RtspSendingSetup = 15,
    RtspAwaitingSetup = 16,
    RtspSetup = 17,
    RtspSendingPlay = 18,
    RtspAwaitingPlay = 19,
    RtspPlaying = 20,
    RtspReconnecting = 21,
    RtspSendingTeardown = 22,
    RtspAwaitingTeardown = 23,
    RtspTeardownComplete = 24,
    HttpConnecting = 26,
    HttpSendingRequest = 27,
    HttpAwaitingHeaders = 28,
    HttpStreaming = 29,
    Error = 30,
    Disconnected = 31,
}

pub fn client_state_name(state: ClientState) -> &'static str {
    match state {
        ClientState::Connecting => "CONNECTING",
        ClientState::FccInit => "FCC_INIT",
        ClientState::FccRequested => "FCC_REQUESTED",
        ClientState::FccUnicastPending => "FCC_UNICAST_PENDING",
        ClientState::FccUnicastActive => "FCC_UNICAST_ACTIVE",
        ClientState::FccMcastRequested => "FCC_MCAST_REQUESTED",
        ClientState::FccMcastActive => "FCC_MCAST_ACTIVE",
        ClientState::RtspInit => "RTSP_INIT",
        ClientState::RtspConnecting => "RTSP_CONNECTING",
        ClientState::RtspConnected => "RTSP_CONNECTED",
        ClientState::RtspSendingOptions => "RTSP_SENDING_OPTIONS",
        ClientState::RtspAwaitingOptions => "RTSP_AWAITING_OPTIONS",
        ClientState::RtspSendingDescribe => "RTSP_SENDING_DESCRIBE",
        ClientState::RtspAwaitingDescribe => "RTSP_AWAITING_DESCRIBE",
        ClientState::RtspDescribed => "RTSP_DESCRIBED",
        ClientState::RtspSendingSetup => "RTSP_SENDING_SETUP",
        ClientState::RtspAwaitingSetup => "RTSP_AWAITING_SETUP",
        ClientState::RtspSetup => "RTSP_SETUP",
        ClientState::RtspSendingPlay => "RTSP_SENDING_PLAY",
        ClientState::RtspAwaitingPlay => "RTSP_AWAITING_PLAY",
        ClientState::RtspPlaying => "RTSP_PLAYING",
        ClientState::RtspReconnecting => "RTSP_RECONNECTING",
        ClientState::RtspSendingTeardown => "RTSP_SENDING_TEARDOWN",
        ClientState::RtspAwaitingTeardown => "RTSP_AWAITING_TEARDOWN",
        ClientState::RtspTeardownComplete => "RTSP_TEARDOWN_COMPLETE",
        ClientState::HttpConnecting => "HTTP_CONNECTING",
        ClientState::HttpSendingRequest => "HTTP_SENDING_REQUEST",
        ClientState::HttpAwaitingHeaders => "HTTP_AWAITING_HEADERS",
        ClientState::HttpStreaming => "HTTP_STREAMING",
        ClientState::Error => "ERROR",
        ClientState::Disconnected => "DISCONNECTED",
    }
}

// Fixed-size string storage helpers (NUL-terminated bytes like the C struct)

/// Per-client payload (client_stats_payload_t).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ClientStatsPayload {
    pub client_id: [u8; 128],
    pub worker_index: i32,
    pub connect_time: i64,
    pub client_addr: [u8; 128],
    pub service_url: [u8; 256],
    pub state: i32,
    pub bytes_sent: u64,
    pub current_bandwidth: u32,
    pub queue_bytes: u64,
    pub queue_limit_bytes: u64,
    pub queue_bytes_highwater: u64,
    pub dropped_bytes: u64,
    pub slow_active: i32,
}

impl ClientStatsPayload {
    /// Read a NUL-terminated fixed string field.
    fn fixed_str(bytes: &[u8]) -> String {
        let v: Vec<u8> = bytes.iter().copied().take_while(|&b| b != 0).collect();
        String::from_utf8_lossy(&v).into_owned()
    }

    fn set_fixed(bytes: &mut [u8], value: &str) {
        let src = value.as_bytes();
        let n = src.len().min(bytes.len() - 1);
        bytes[..n].copy_from_slice(&src[..n]);
        bytes[n] = 0;
        for b in bytes[n + 1..].iter_mut() {
            *b = 0;
        }
    }

    pub fn client_id(&self) -> String {
        Self::fixed_str(&self.client_id)
    }
    pub fn set_client_id(&mut self, value: &str) {
        Self::set_fixed(&mut self.client_id, value);
    }
    pub fn client_addr(&self) -> String {
        Self::fixed_str(&self.client_addr)
    }
    pub fn set_client_addr(&mut self, value: &str) {
        Self::set_fixed(&mut self.client_addr, value);
    }
    pub fn service_url(&self) -> String {
        Self::fixed_str(&self.service_url)
    }
    pub fn set_service_url(&mut self, value: &str) {
        Self::set_fixed(&mut self.service_url, value);
    }

    pub fn state(&self) -> ClientState {
        match self.state {
            1 => ClientState::FccInit,
            2 => ClientState::FccRequested,
            3 => ClientState::FccUnicastPending,
            4 => ClientState::FccUnicastActive,
            5 => ClientState::FccMcastRequested,
            6 => ClientState::FccMcastActive,
            7 => ClientState::RtspInit,
            8 => ClientState::RtspConnecting,
            9 => ClientState::RtspConnected,
            10 => ClientState::RtspSendingOptions,
            11 => ClientState::RtspAwaitingOptions,
            12 => ClientState::RtspSendingDescribe,
            13 => ClientState::RtspAwaitingDescribe,
            14 => ClientState::RtspDescribed,
            15 => ClientState::RtspSendingSetup,
            16 => ClientState::RtspAwaitingSetup,
            17 => ClientState::RtspSetup,
            18 => ClientState::RtspSendingPlay,
            19 => ClientState::RtspAwaitingPlay,
            20 => ClientState::RtspPlaying,
            21 => ClientState::RtspReconnecting,
            22 => ClientState::RtspSendingTeardown,
            23 => ClientState::RtspAwaitingTeardown,
            24 => ClientState::RtspTeardownComplete,
            26 => ClientState::HttpConnecting,
            27 => ClientState::HttpSendingRequest,
            28 => ClientState::HttpAwaitingHeaders,
            29 => ClientState::HttpStreaming,
            30 => ClientState::Error,
            31 => ClientState::Disconnected,
            _ => ClientState::Connecting,
        }
    }
}

impl Default for ClientStatsPayload {
    fn default() -> Self {
        Self {
            client_id: [0; 128],
            worker_index: -1,
            connect_time: 0,
            client_addr: [0; 128],
            service_url: [0; 256],
            state: ClientState::Disconnected as i32,
            bytes_sent: 0,
            current_bandwidth: 0,
            queue_bytes: 0,
            queue_limit_bytes: 0,
            queue_bytes_highwater: 0,
            dropped_bytes: 0,
            slow_active: 0,
        }
    }
}

/// Per-client statistics stored in shared memory.
#[repr(C)]
pub struct ClientStats {
    pub owner_pid: AtomicU32,      // 0 if free, otherwise owning worker PID
    pub active: AtomicU32,         // 1 once payload is fully published
    pub generation: AtomicU32,     // incremented whenever the slot is reused
    pub disconnect_requested: AtomicU32, // requested generation, 0 if none
    pub data_version: AtomicU32,   // odd while payload statistics are being updated
    pub payload: ClientStatsPayload,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlockedIpEntry {
    pub ip: [u8; STATUS_BLOCKED_IP_LEN],
    pub expires_at_ms: i64,
}

impl Default for BlockedIpEntry {
    fn default() -> Self {
        Self {
            ip: [0; STATUS_BLOCKED_IP_LEN],
            expires_at_ms: 0,
        }
    }
}

/// Log entry structure for the circular buffer.
#[repr(C)]
pub struct LogEntry {
    pub sequence: AtomicU32, // 0 while invalid/writing
    pub timestamp: i64,
    pub level: i32,
    pub message: [u8; STATUS_LOG_ENTRY_LEN],
}

/// Per-worker statistics (each worker writes only its own slot).
#[repr(C)]
#[derive(Default)]
pub struct WorkerStats {
    pub worker_pid: AtomicI32,
    pub client_id_counter: AtomicU64,
    pub total_sends: AtomicU64,
    pub eagain_count: AtomicU64,
    pub enobufs_count: AtomicU64,
    pub batch_sends: AtomicU64,
    pub pool_total_buffers: AtomicU64,
    pub pool_free_buffers: AtomicU64,
    pub pool_max_buffers: AtomicU64,
    pub pool_expansions: AtomicU64,
    pub pool_exhaustions: AtomicU64,
    pub pool_shrinks: AtomicU64,
    pub control_pool_total_buffers: AtomicU64,
    pub control_pool_free_buffers: AtomicU64,
    pub control_pool_max_buffers: AtomicU64,
    pub control_pool_expansions: AtomicU64,
    pub control_pool_exhaustions: AtomicU64,
    pub control_pool_shrinks: AtomicU64,
}

/// Shared memory structure for status information.
#[repr(C)]
pub struct StatusShared {
    pub client_admission_owner_pid: AtomicU32,
    pub client_bytes_cumulative: [AtomicU64; STATUS_MAX_WORKERS],
    pub server_start_time: i64,
    pub current_log_level: AtomicI32,
    pub log_epoch: AtomicU32,
    pub log_sequence: AtomicU32,
    pub log_entries: [LogEntry; STATUS_MAX_LOG_ENTRIES],
    pub worker_stats: [WorkerStats; STATUS_MAX_WORKERS],
    pub clients: [ClientStats; STATUS_MAX_CLIENTS],
    pub blocked_ip_owner_pid: AtomicU32,
    pub blocked_ips: [BlockedIpEntry; STATUS_MAX_BLOCKED_IPS],
}

unsafe impl Send for StatusShared {}
unsafe impl Sync for StatusShared {}

static STATUS_SHARED: AtomicPtr<StatusShared> = AtomicPtr::new(std::ptr::null_mut());
static STATUS_PROCESS_PID: AtomicU32 = AtomicU32::new(0);

// Worker notification pipes (created before fork on Unix)
#[cfg(unix)]
static NOTIF_READ_FDS: Mutex<[i32; STATUS_MAX_WORKERS]> =
    Mutex::new([-1; STATUS_MAX_WORKERS]);
#[cfg(unix)]
static NOTIF_WRITE_FDS: Mutex<[i32; STATUS_MAX_WORKERS]> =
    Mutex::new([-1; STATUS_MAX_WORKERS]);

// Log/control event socketpairs (Unix)
#[cfg(unix)]
static LOG_EVENT_RECV_FD: AtomicI32 = AtomicI32::new(-1);
#[cfg(unix)]
static LOG_EVENT_SEND_FD: AtomicI32 = AtomicI32::new(-1);
#[cfg(unix)]
static CONTROL_EVENT_RECV_FD: AtomicI32 = AtomicI32::new(-1);
#[cfg(unix)]
static CONTROL_EVENT_SEND_FD: AtomicI32 = AtomicI32::new(-1);

// Windows fallback: tokio broadcast channel for worker notifications
#[cfg(not(unix))]
static WORKER_NOTIF_TX: std::sync::OnceLock<tokio::sync::broadcast::Sender<u8>> =
    std::sync::OnceLock::new();

pub fn shared() -> Option<&'static StatusShared> {
    let ptr = STATUS_SHARED.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &*ptr })
    }
}

fn process_pid() -> u32 {
    STATUS_PROCESS_PID.load(Ordering::Relaxed)
}

fn close_fd(fd: &mut i32) {
    #[cfg(unix)]
    if *fd >= 0 {
        unsafe {
            libc::close(*fd);
        }
        *fd = -1;
    }
    #[cfg(not(unix))]
    {
        *fd = -1;
    }
}

fn set_nonblocking(fd: i32) {
    #[cfg(unix)]
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

#[cfg(unix)]
fn create_event_socketpair(recv_fd: &AtomicI32, send_fd: &AtomicI32) -> bool {
    let mut fds = [0i32; 2];
    unsafe {
        if libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) < 0 {
            return false;
        }
    }
    set_nonblocking(fds[0]);
    set_nonblocking(fds[1]);
    recv_fd.store(fds[0], Ordering::SeqCst);
    send_fd.store(fds[1], Ordering::SeqCst);
    true
}

#[cfg(unix)]
fn create_notification_pipes() -> bool {
    let mut reads = NOTIF_READ_FDS.lock().unwrap();
    let mut writes = NOTIF_WRITE_FDS.lock().unwrap();
    for i in 0..STATUS_MAX_WORKERS {
        let mut fds = [0i32; 2];
        unsafe {
            if libc::pipe(fds.as_mut_ptr()) < 0 {
                return false;
            }
        }
        set_nonblocking(fds[0]);
        set_nonblocking(fds[1]);
        reads[i] = fds[0];
        writes[i] = fds[1];
    }
    true
}

/// Initialize status tracking. Called once by the supervisor before forking.
pub fn status_init() -> bool {
    STATUS_PROCESS_PID.store(std::process::id(), Ordering::SeqCst);

    // Allocate zero-filled shared memory
    let layout = std::alloc::Layout::new::<StatusShared>();
    #[cfg(unix)]
    let shared: &'static mut StatusShared = unsafe {
        let ptr = libc::mmap(
            std::ptr::null_mut(),
            std::mem::size_of::<StatusShared>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if ptr == libc::MAP_FAILED {
            logger(LogLevel::Error, "Failed to map shared memory");
            return false;
        }
        let typed = ptr as *mut StatusShared;
        std::ptr::write_bytes(typed as *mut u8, 0, std::mem::size_of::<StatusShared>());
        &mut *typed
    };
    #[cfg(not(unix))]
    let shared: &'static mut StatusShared = unsafe {
        let boxed: *mut StatusShared = Box::into_raw(Box::new(unsafe { std::mem::zeroed() }));
        &mut *boxed
    };

    #[cfg(unix)]
    {
        if !create_event_socketpair(&LOG_EVENT_RECV_FD, &LOG_EVENT_SEND_FD)
            || !create_event_socketpair(&CONTROL_EVENT_RECV_FD, &CONTROL_EVENT_SEND_FD)
        {
            logger(LogLevel::Error, "Failed to create status event socketpair");
            return false;
        }
        if !create_notification_pipes() {
            logger(LogLevel::Error, "Failed to create worker notification pipes");
            return false;
        }
    }

    shared.server_start_time = get_realtime_ms();
    shared
        .current_log_level
        .store(crate::config::verbosity(), Ordering::SeqCst);
    shared.log_epoch.store(1, Ordering::SeqCst);
    for i in 0..STATUS_MAX_CLIENTS {
        shared.clients[i].payload.worker_index = -1;
    }
    for i in 0..STATUS_MAX_WORKERS {
        shared.worker_stats[i].worker_pid.store(-1, Ordering::SeqCst);
    }

    // logger() starts using the shared state as soon as this is set
    STATUS_SHARED.store(shared as *mut StatusShared, Ordering::Release);
    logger(LogLevel::Info, "Status tracking initialized");
    true
}

/// Cleanup status tracking for this process.
pub fn status_cleanup() {
    status_supervisor_drain_logs();
    #[cfg(unix)]
    {
        let mut recv = LOG_EVENT_RECV_FD.load(Ordering::SeqCst);
        close_fd(&mut recv);
        LOG_EVENT_RECV_FD.store(recv, Ordering::SeqCst);
        let mut send = LOG_EVENT_SEND_FD.load(Ordering::SeqCst);
        close_fd(&mut send);
        LOG_EVENT_SEND_FD.store(send, Ordering::SeqCst);
        let mut recv = CONTROL_EVENT_RECV_FD.load(Ordering::SeqCst);
        close_fd(&mut recv);
        CONTROL_EVENT_RECV_FD.store(recv, Ordering::SeqCst);
        let mut send = CONTROL_EVENT_SEND_FD.load(Ordering::SeqCst);
        close_fd(&mut send);
        CONTROL_EVENT_SEND_FD.store(send, Ordering::SeqCst);
        {
            let mut reads = NOTIF_READ_FDS.lock().unwrap();
            for fd in reads.iter_mut() {
                close_fd(fd);
            }
        }
        {
            let mut writes = NOTIF_WRITE_FDS.lock().unwrap();
            for fd in writes.iter_mut() {
                close_fd(fd);
            }
        }
        let ptr = STATUS_SHARED.swap(std::ptr::null_mut(), Ordering::AcqRel);
        if !ptr.is_null() {
            unsafe {
                libc::munmap(ptr as *mut libc::c_void, std::mem::size_of::<StatusShared>());
            }
        }
    }
    #[cfg(not(unix))]
    {
        STATUS_SHARED.store(std::ptr::null_mut(), Ordering::Release);
    }
    logger(LogLevel::Debug, "Status tracking cleaned up");
}

/// Post-fork worker initialization: refresh PID and close supervisor-only fds.
pub fn status_worker_init() {
    STATUS_PROCESS_PID.store(std::process::id(), Ordering::SeqCst);
    #[cfg(unix)]
    {
        let mut fd = LOG_EVENT_RECV_FD.load(Ordering::SeqCst);
        close_fd(&mut fd);
        LOG_EVENT_RECV_FD.store(-1, Ordering::SeqCst);
        let mut fd = CONTROL_EVENT_RECV_FD.load(Ordering::SeqCst);
        close_fd(&mut fd);
        CONTROL_EVENT_RECV_FD.store(-1, Ordering::SeqCst);
    }
}

/// Take over this worker's notification pipe read end (called after fork).
#[cfg(unix)]
pub fn status_worker_take_notif_fd() -> i32 {
    let wid = worker_id();
    if wid < 0 || wid as usize >= STATUS_MAX_WORKERS {
        return -1;
    }
    let mut reads = NOTIF_READ_FDS.lock().unwrap();
    let notif_fd = reads[wid as usize];
    reads[wid as usize] = -1;
    for fd in reads.iter_mut() {
        close_fd(fd);
    }
    notif_fd
}

#[cfg(not(unix))]
pub fn status_worker_take_notif_fd() -> i32 {
    -1
}

#[cfg(not(unix))]
pub fn worker_notif_subscriber() -> tokio::sync::broadcast::Receiver<u8> {
    let tx = WORKER_NOTIF_TX.get_or_init(|| {
        let (tx, _) = tokio::sync::broadcast::channel(4096);
        tx
    });
    tx.subscribe()
}

/// Trigger an event notification for all workers (best effort).
pub fn status_trigger_event(event_type: u8) {
    if shared().is_none() {
        return;
    }
    let workers = crate::config::config().workers as usize;
    #[cfg(unix)]
    {
        let writes = NOTIF_WRITE_FDS.lock().unwrap();
        for (i, fd) in writes.iter().enumerate() {
            if i >= workers {
                break;
            }
            if *fd >= 0 {
                unsafe {
                    libc::write(*fd, &event_type as *const u8 as *const libc::c_void, 1);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Some(tx) = WORKER_NOTIF_TX.get() {
            let _ = tx.send(event_type);
        }
    }
}

/// Change the effective log level of the supervisor and all workers.
pub fn status_set_log_level(level: i32) {
    if let Some(s) = shared() {
        s.current_log_level.store(level, Ordering::SeqCst);
    }
}

/// Effective log level: shared memory value when available, else configured.
pub fn effective_log_level() -> LogLevel {
    let value = match shared() {
        Some(s) => s.current_log_level.load(Ordering::SeqCst),
        None => crate::config::verbosity(),
    };
    match value {
        0 => LogLevel::Fatal,
        1 => LogLevel::Error,
        2 => LogLevel::Warn,
        3 => LogLevel::Info,
        _ => LogLevel::Debug,
    }
}

// ── Shared guards (PID-owned spinlocks; supervisor can release a dead owner)

fn lock_shared_guard(guard: &AtomicU32) {
    let mut expected_owner: u32 = 0;
    loop {
        match guard.compare_exchange_weak(
            expected_owner,
            process_pid(),
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(cur) => {
                expected_owner = 0;
                std::thread::sleep(std::time::Duration::from_micros(100));
                let _ = cur;
            }
        }
    }
}

fn unlock_shared_guard(guard: &AtomicU32, owner_pid: u32) {
    let mut expected_owner = owner_pid;
    let _ = guard.compare_exchange(
        expected_owner,
        0,
        Ordering::Release,
        Ordering::Relaxed,
    );
}

/// Extract the IP (or "localhost") from a status client address string.
pub fn extract_client_ip(client_addr: &str) -> Option<String> {
    if client_addr.is_empty() || client_addr == "unknown" {
        return None;
    }

    let ip: String = if let Some(rest) = client_addr.strip_prefix('[') {
        match rest.find(']') {
            Some(end) => {
                let s = &rest[..end];
                if s.is_empty() {
                    return None;
                }
                s.to_string()
            }
            None => return None,
        }
    } else {
        let first_colon = client_addr.find(':');
        let last_colon = client_addr.rfind(':');
        if first_colon.is_some() && first_colon == last_colon {
            client_addr[..first_colon.unwrap()].to_string()
        } else {
            client_addr.to_string()
        }
    };

    // Normalize IPv4-mapped IPv6 so ::ffff:1.2.3.4 matches 1.2.3.4
    let mut ip = ip;
    if ip.len() >= 7 && ip[..7].eq_ignore_ascii_case("::ffff:") && !ip[7..].contains(':') {
        ip = ip[7..].to_string();
    }

    if ip.is_empty() {
        None
    } else {
        Some(ip)
    }
}

/// Block new connections from a client address for
/// STATUS_DISCONNECT_IP_BLOCK_MS. Re-blocking refreshes expiry.
fn block_client_addr(client_addr: &str) {
    let ip = match extract_client_ip(client_addr) {
        Some(ip) if ip.len() < STATUS_BLOCKED_IP_LEN => ip,
        _ => return,
    };

    let now_ms = get_time_ms();
    let expires_at_ms = now_ms + STATUS_DISCONNECT_IP_BLOCK_MS;

    let s = shared().unwrap();
    lock_shared_guard(&s.blocked_ip_owner_pid);
    let mut match_index: i32 = -1;
    let mut free_index: i32 = -1;
    let mut oldest_index: usize = 0;

    for i in 0..STATUS_MAX_BLOCKED_IPS {
        let entry_ip = {
            let bytes: Vec<u8> = s.blocked_ips[i]
                .ip
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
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

    let match_index = if match_index < 0 {
        if free_index >= 0 {
            free_index as usize
        } else {
            oldest_index
        }
    } else {
        match_index as usize
    };

    let entry = &s.blocked_ips[match_index];
    let bytes = ip.as_bytes();
    let n = bytes.len().min(STATUS_BLOCKED_IP_LEN - 1);
    unsafe {
        let dst = entry.ip.as_ptr() as *mut u8;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, n);
        *dst.add(n) = 0;
        std::ptr::copy_nonoverlapping(
            &expires_at_ms as *const i64 as *const u8,
            (&s.blocked_ips[match_index].expires_at_ms) as *const i64 as *mut u8,
            8,
        );
    }
    unlock_shared_guard(&s.blocked_ip_owner_pid, process_pid());

    logger(
        LogLevel::Info,
        &format!(
            "Temporarily blocking client IP {ip} for {STATUS_DISCONNECT_IP_BLOCK_MS} ms after disconnect"
        ),
    );
}

/// Check whether the IP in a client address string is currently blocked.
/// Returns remaining block seconds when blocked.
pub fn status_client_addr_is_blocked(client_addr: &str) -> Option<i32> {
    let ip = match extract_client_ip(client_addr) {
        Some(ip) => ip,
        None => return None,
    };

    let s = shared()?;
    let now_ms = get_time_ms();
    let mut blocked = false;
    let mut remaining_sec = 0;

    lock_shared_guard(&s.blocked_ip_owner_pid);
    for i in 0..STATUS_MAX_BLOCKED_IPS {
        let entry_ip = {
            let bytes: Vec<u8> = s.blocked_ips[i]
                .ip
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        if entry_ip.is_empty() || !entry_ip.eq_ignore_ascii_case(&ip) {
            continue;
        }
        let remaining_ms = s.blocked_ips[i].expires_at_ms - now_ms;
        if remaining_ms <= 0 {
            // Expired entry: clear it
            unsafe {
                let dst = s.blocked_ips[i].ip.as_ptr() as *mut u8;
                *dst = 0;
                let zero: i64 = 0;
                std::ptr::copy_nonoverlapping(
                    &zero as *const i64 as *const u8,
                    (&s.blocked_ips[i].expires_at_ms) as *const i64 as *mut u8,
                    8,
                );
            }
            break;
        }
        blocked = true;
        remaining_sec = ((remaining_ms + 999) / 1000) as i32;
        break;
    }
    unlock_shared_guard(&s.blocked_ip_owner_pid, process_pid());

    if blocked {
        Some(remaining_sec.max(1))
    } else {
        None
    }
}

// ── Client slots ─────────────────────────────────────────────────────

fn client_capacity_is_available(s: &StatusShared) -> bool {
    let mut reserved_slots = 0u32;
    for client_index in 0..STATUS_MAX_CLIENTS {
        if s.clients[client_index].owner_pid.load(Ordering::Acquire) != 0 {
            reserved_slots += 1;
        }
    }
    (reserved_slots as i64) < crate::config::config().maxclients as i64
}

/// Register a new streaming client connection in shared memory.
/// Returns the client slot index or None at capacity.
pub fn status_register_client(client_addr_str: &str, service_url: &str) -> Option<usize> {
    let s = shared()?;
    let pid = process_pid();

    lock_shared_guard(&s.client_admission_owner_pid);
    let mut status_index: Option<usize> = None;
    if client_capacity_is_available(s) {
        for i in 0..STATUS_MAX_CLIENTS {
            let expected = 0u32;
            match s.clients[i].owner_pid.compare_exchange(
                expected,
                pid,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    status_index = Some(i);
                    break;
                }
                Err(_) => continue,
            }
        }
    }
    unlock_shared_guard(&s.client_admission_owner_pid, pid);

    let idx = match status_index {
        Some(i) => i,
        None => {
            if s.clients.iter().all(|c| c.owner_pid.load(Ordering::Acquire) != 0) {
                logger(LogLevel::Warn, "Maximum client limit reached");
            } else {
                logger(LogLevel::Error, "No free client slots in status tracking");
            }
            return None;
        }
    };

    let client = &s.clients[idx];
    // reset_client_payload
    unsafe {
        let dst = &client.payload as *const ClientStatsPayload as *mut ClientStatsPayload;
        std::ptr::write_bytes(dst as *mut u8, 0, std::mem::size_of::<ClientStatsPayload>());
        (*dst).worker_index = -1;
        (*dst).state = ClientState::Disconnected as i32;
    }
    client.disconnect_requested.store(0, Ordering::Relaxed);
    client.data_version.store(0, Ordering::Relaxed);

    let generation = client.generation.fetch_add(1, Ordering::AcqRel) + 1;
    if generation == 0 {
        client.generation.fetch_add(1, Ordering::AcqRel);
    }

    {
        // payload writes: use write_begin/end protocol for consistency
        client.data_version.fetch_add(1, Ordering::AcqRel);
        let payload = &client.payload as *const ClientStatsPayload as *mut ClientStatsPayload;
        unsafe {
            (*payload).worker_index = worker_id();
            (*payload).connect_time = get_realtime_ms();
            (*payload).state = ClientState::Connecting as i32;
            let addr_bytes = client_addr_str.as_bytes();
            let n = addr_bytes.len().min(127);
            std::ptr::copy_nonoverlapping(
                addr_bytes.as_ptr(),
                (*payload).client_addr.as_mut_ptr(),
                n,
            );
            (*payload).client_addr[n] = 0;

            // Unique client ID: "IP:port-workerN-seqM"
            let seq = if worker_id() >= 0 && (worker_id() as usize) < STATUS_MAX_WORKERS {
                s.worker_stats[worker_id() as usize]
                    .client_id_counter
                    .fetch_add(1, Ordering::Relaxed)
            } else {
                0
            };
            let cid = format!("{}-worker{}-seq{}", client_addr_str, worker_id(), seq);
            let cid_bytes = cid.as_bytes();
            let cn = cid_bytes.len().min(127);
            std::ptr::copy_nonoverlapping(cid_bytes.as_ptr(), (*payload).client_id.as_mut_ptr(), cn);
            (*payload).client_id[cn] = 0;

            let url_bytes = service_url.as_bytes();
            let un = url_bytes.len().min(255);
            std::ptr::copy_nonoverlapping(url_bytes.as_ptr(), (*payload).service_url.as_mut_ptr(), un);
            (*payload).service_url[un] = 0;
        }
        client.data_version.fetch_add(1, Ordering::Release);
    }

    client.active.store(1, Ordering::Release);

    // Trigger event notification for new client
    status_trigger_event(STATUS_EVENT_SSE_UPDATE);

    Some(idx)
}

/// Unregister a streaming client connection from shared memory.
fn shared_mut() -> Option<*mut StatusShared> {
    let ptr = STATUS_SHARED.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

pub fn status_unregister_client(status_index: i32) {
    if status_index < 0 || status_index as usize >= STATUS_MAX_CLIENTS {
        return;
    }
    let s = match shared() {
        Some(s) => s,
        None => return,
    };
    let client = &s.clients[status_index as usize];
    if client.owner_pid.load(Ordering::Acquire) != process_pid() {
        return;
    }
    if client.active.swap(0, Ordering::AcqRel) == 0 {
        return;
    }

    // Accumulate this client's bytes_sent in its single-writer worker shard.
    let payload = unsafe { &*(std::ptr::addr_of!(client.payload) as *const ClientStatsPayload) };
    let client_worker_index = payload.worker_index;
    let bytes_sent = payload.bytes_sent;

    if client_worker_index >= 0 && (client_worker_index as usize) < STATUS_MAX_WORKERS {
        s.client_bytes_cumulative[client_worker_index as usize]
            .fetch_add(bytes_sent, Ordering::Relaxed);
    }

    unsafe {
        let base = shared_mut().unwrap();
        let dst: *mut ClientStatsPayload = std::ptr::addr_of_mut!((*base).clients[status_index as usize].payload);
        std::ptr::write_bytes(dst as *mut u8, 0, std::mem::size_of::<ClientStatsPayload>());
        (*dst).worker_index = -1;
        (*dst).state = ClientState::Disconnected as i32;
    }
    client.disconnect_requested.store(0, Ordering::Relaxed);
    client.data_version.store(0, Ordering::Relaxed);
    client.owner_pid.store(0, Ordering::SeqCst);

    status_trigger_event(STATUS_EVENT_SSE_UPDATE);
}

fn owned_client(status_index: i32) -> Option<&'static ClientStats> {
    if status_index < 0 || status_index as usize >= STATUS_MAX_CLIENTS {
        return None;
    }
    let s = shared()?;
    let client = &s.clients[status_index as usize];
    if client.owner_pid.load(Ordering::Acquire) != process_pid()
        || client.active.load(Ordering::Acquire) == 0
    {
        return None;
    }
    Some(client)
}

pub fn status_update_client_bytes(status_index: i32, bytes_sent: u64, current_bandwidth: u32) {
    let client = match owned_client(status_index) {
        Some(c) => c,
        None => return,
    };
    client.data_version.fetch_add(1, Ordering::AcqRel);
    unsafe {
        let base = shared_mut().unwrap();
        let payload: *mut ClientStatsPayload =
            std::ptr::addr_of_mut!((*base).clients[status_index as usize].payload);
        (*payload).bytes_sent = bytes_sent;
        (*payload).current_bandwidth = current_bandwidth;
    }
    client.data_version.fetch_add(1, Ordering::Release);
}

pub fn status_update_client_state(status_index: i32, state: ClientState) {
    let client = match owned_client(status_index) {
        Some(c) => c,
        None => return,
    };
    client.data_version.fetch_add(1, Ordering::AcqRel);
    unsafe {
        let base = shared_mut().unwrap();
        let payload: *mut ClientStatsPayload =
            std::ptr::addr_of_mut!((*base).clients[status_index as usize].payload);
        payload.write_volatile(ClientStatsPayload {
            state: state as i32,
            ..std::ptr::read(payload)
        });
    }
    client.data_version.fetch_add(1, Ordering::Release);

    status_trigger_event(STATUS_EVENT_SSE_UPDATE);
}

pub fn status_update_client_queue(
    status_index: i32,
    queue_bytes: u64,
    queue_limit_bytes: u64,
    queue_bytes_highwater: u64,
    dropped_bytes: u64,
    slow_active: bool,
) {
    let client = match owned_client(status_index) {
        Some(c) => c,
        None => return,
    };
    client.data_version.fetch_add(1, Ordering::AcqRel);
    unsafe {
        let base = shared_mut().unwrap();
        let payload: *mut ClientStatsPayload =
            std::ptr::addr_of_mut!((*base).clients[status_index as usize].payload);
        (*payload).queue_bytes = queue_bytes;
        (*payload).queue_limit_bytes = queue_limit_bytes;
        (*payload).queue_bytes_highwater = queue_bytes_highwater;
        (*payload).dropped_bytes = dropped_bytes;
        (*payload).slow_active = slow_active as i32;
    }
    client.data_version.fetch_add(1, Ordering::Release);
}

/// Snapshot a client slot consistently (port of snapshot_client).
/// Returns (payload, owner_pid, generation) or None.
pub fn snapshot_client(
    client: &ClientStats,
) -> Option<(ClientStatsPayload, u32, u32)> {
    for _attempt in 0..3 {
        if client.active.load(Ordering::Acquire) == 0 {
            return None;
        }
        let version_before = client.data_version.load(Ordering::Acquire);
        if version_before & 1 != 0 {
            continue;
        }
        let generation_before = client.generation.load(Ordering::Acquire);
        let owner_pid = client.owner_pid.load(Ordering::Relaxed);
        let snapshot = unsafe {
            std::ptr::read_volatile(std::ptr::addr_of!(client.payload))
        };
        std::sync::atomic::fence(Ordering::AcqRel);
        let version_after = client.data_version.load(Ordering::Acquire);
        let generation_after = client.generation.load(Ordering::Acquire);
        if version_before == version_after
            && version_after & 1 == 0
            && generation_before == generation_after
            && client.active.load(Ordering::Acquire) != 0
        {
            return Some((snapshot, owner_pid, generation_after));
        }
    }
    None
}

/// Reclaim every client slot and guard owned by a dead worker.
pub fn status_reap_worker(dead_pid: u32, worker_index: i32) {
    let s = match shared() {
        Some(s) => s,
        None => return,
    };
    let mut reclaimed = 0;
    for i in 0..STATUS_MAX_CLIENTS {
        let client = &s.clients[i];
        if client.owner_pid.load(Ordering::Acquire) != dead_pid {
            continue;
        }
        if client.active.swap(0, Ordering::AcqRel) != 0 {
            let payload = unsafe { std::ptr::read_volatile(std::ptr::addr_of!(client.payload)) };
            let client_worker_index = payload.worker_index;
            if client_worker_index >= 0 && (client_worker_index as usize) < STATUS_MAX_WORKERS {
                s.client_bytes_cumulative[client_worker_index as usize]
                    .fetch_add(payload.bytes_sent, Ordering::Relaxed);
            }
        }
        unsafe {
            let base = shared_mut().unwrap();
            let dst: *mut ClientStatsPayload = std::ptr::addr_of_mut!((*base).clients[i].payload);
            std::ptr::write_bytes(dst as *mut u8, 0, std::mem::size_of::<ClientStatsPayload>());
            (*dst).worker_index = -1;
            (*dst).state = ClientState::Disconnected as i32;
        }
        client.disconnect_requested.store(0, Ordering::Relaxed);
        client.data_version.store(0, Ordering::Relaxed);
        client.owner_pid.store(0, Ordering::SeqCst);
        reclaimed += 1;
    }

    // A guard left behind by a crash would hang every other worker.
    unlock_shared_guard(&s.client_admission_owner_pid, dead_pid);
    unlock_shared_guard(&s.blocked_ip_owner_pid, dead_pid);

    if worker_index >= 0
        && (worker_index as usize) < STATUS_MAX_WORKERS
        && s.worker_stats[worker_index as usize].worker_pid.load(Ordering::SeqCst) == dead_pid as i32
    {
        // zero the slot
        unsafe {
            let base = shared_mut().unwrap();
            let slot: *mut WorkerStats =
                std::ptr::addr_of_mut!((*base).worker_stats[worker_index as usize]);
            std::ptr::write_bytes(slot as *mut u8, 0, std::mem::size_of::<WorkerStats>());
        }
    }

    if reclaimed > 0 {
        logger(
            LogLevel::Info,
            &format!(
                "Reclaimed {reclaimed} status client slot(s) from worker {worker_index} (pid {dead_pid})"
            ),
        );
        status_trigger_event(STATUS_EVENT_SSE_UPDATE);
    }
}

// ── Log ring buffer ──────────────────────────────────────────────────

fn invalidate_log_ring(s: &StatusShared) {
    for i in 0..STATUS_MAX_LOG_ENTRIES {
        s.log_entries[i].sequence.store(0, Ordering::Relaxed);
    }
}

fn clear_log_ring(s: &StatusShared) {
    invalidate_log_ring(s);
    s.log_sequence.store(0, Ordering::Release);
    let epoch = s.log_epoch.fetch_add(1, Ordering::AcqRel) + 1;
    if epoch == 0 {
        s.log_epoch.store(1, Ordering::Release);
    }
}

fn append_log_entry(s: &StatusShared, timestamp: i64, level: LogLevel, message: &str) {
    let mut sequence = s.log_sequence.load(Ordering::Relaxed);
    if sequence == u32::MAX {
        clear_log_ring(s);
        sequence = 0;
    }
    sequence += 1;
    let idx = ((sequence - 1) as usize) % STATUS_MAX_LOG_ENTRIES;
    unsafe {
        let base = shared_mut().unwrap();
        let entry_ptr: *mut LogEntry = std::ptr::addr_of_mut!((*base).log_entries[idx]);
        (*entry_ptr).sequence.store(0, Ordering::Release);
        (*entry_ptr).timestamp = timestamp;
        (*entry_ptr).level = level as i32;
        let bytes = message.as_bytes();
        let n = bytes.len().min(STATUS_LOG_ENTRY_LEN - 1);
        let dst = (*entry_ptr).message.as_ptr() as *mut u8;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, n);
        *dst.add(n) = 0;
        (*entry_ptr).sequence.store(sequence, Ordering::Release);
    }
    s.log_sequence.store(sequence, Ordering::Release);
}

/// Add a log entry (called by logger). Supervisor writes directly; workers
/// forward a datagram to the supervisor.
pub fn add_log_entry(level: LogLevel, message: &str) {
    let s = match shared() {
        Some(s) => s,
        None => return,
    };

    if worker_id() == SUPERVISOR_WORKER_ID {
        append_log_entry(s, get_realtime_ms(), level, message);
        status_trigger_event(STATUS_EVENT_SSE_UPDATE);
        return;
    }

    #[cfg(unix)]
    {
        let send_fd = LOG_EVENT_SEND_FD.load(Ordering::SeqCst);
        if send_fd < 0 {
            return;
        }
        // status_log_event_t { type, timestamp, level, message }
        #[repr(C)]
        struct LogEvent {
            typ: u32,
            timestamp: i64,
            level: i32,
            message: [u8; STATUS_LOG_ENTRY_LEN],
        }
        let mut event = LogEvent {
            typ: 1, // STATUS_LOG_EVENT_ADD
            timestamp: get_realtime_ms(),
            level: level as i32,
            message: [0; STATUS_LOG_ENTRY_LEN],
        };
        let bytes = message.as_bytes();
        let n = bytes.len().min(STATUS_LOG_ENTRY_LEN - 1);
        event.message[..n].copy_from_slice(&bytes[..n]);
        unsafe {
            libc::send(
                send_fd,
                &event as *const LogEvent as *const libc::c_void,
                std::mem::size_of::<LogEvent>(),
                libc::MSG_DONTWAIT,
            );
        }
    }
    #[cfg(not(unix))]
    {
        // Windows fallback: append directly (single process, shared address space)
        append_log_entry(s, get_realtime_ms(), level, message);
        status_trigger_event(STATUS_EVENT_SSE_UPDATE);
    }
}

/// Drain worker log/control datagrams in the supervisor.
pub fn status_supervisor_drain_logs() {
    let s = match shared() {
        Some(s) => s,
        None => return,
    };
    if worker_id() != SUPERVISOR_WORKER_ID {
        return;
    }

    #[cfg(unix)]
    {
        let mut changed = false;
        let recv_fd = LOG_EVENT_RECV_FD.load(Ordering::SeqCst);
        if recv_fd >= 0 {
            #[repr(C)]
            struct LogEvent {
                typ: u32,
                timestamp: i64,
                level: i32,
                message: [u8; STATUS_LOG_ENTRY_LEN],
            }
            loop {
                let mut event = LogEvent {
                    typ: 0,
                    timestamp: 0,
                    level: 0,
                    message: [0; STATUS_LOG_ENTRY_LEN],
                };
                let received = unsafe {
                    libc::recv(
                        recv_fd,
                        &mut event as *mut LogEvent as *mut libc::c_void,
                        std::mem::size_of::<LogEvent>(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if received < 0 {
                    break;
                }
                if received as usize != std::mem::size_of::<LogEvent>() {
                    continue;
                }
                if event.typ == 1 {
                    let len = event.message.iter().position(|&b| b == 0).unwrap_or(STATUS_LOG_ENTRY_LEN);
                    let msg = String::from_utf8_lossy(&event.message[..len]).into_owned();
                    append_log_entry(s, event.timestamp, num_to_level(event.level), &msg);
                    changed = true;
                }
            }
        }

        let ctrl_fd = CONTROL_EVENT_RECV_FD.load(Ordering::SeqCst);
        if ctrl_fd >= 0 {
            #[repr(C)]
            struct ControlEvent {
                typ: u32,
            }
            loop {
                let mut event = ControlEvent { typ: 0 };
                let received = unsafe {
                    libc::recv(
                        ctrl_fd,
                        &mut event as *mut ControlEvent as *mut libc::c_void,
                        std::mem::size_of::<ControlEvent>(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if received < 0 {
                    break;
                }
                if received as usize != std::mem::size_of::<ControlEvent>() {
                    continue;
                }
                if event.typ == 1 {
                    clear_log_ring(s);
                    changed = true;
                }
            }
        }

        if changed {
            status_trigger_event(STATUS_EVENT_SSE_UPDATE);
        }
    }
}

/// Queue a clear-logs control event from a worker to the supervisor.
#[cfg(unix)]
pub fn send_clear_logs_event() -> bool {
    let send_fd = CONTROL_EVENT_SEND_FD.load(Ordering::SeqCst);
    if send_fd < 0 {
        return false;
    }
    #[repr(C)]
    struct ControlEvent {
        typ: u32,
    }
    let event = ControlEvent { typ: 1 };
    let r = unsafe {
        libc::send(
            send_fd,
            &event as *const ControlEvent as *const libc::c_void,
            std::mem::size_of::<ControlEvent>(),
            libc::MSG_DONTWAIT,
        )
    };
    r as usize == std::mem::size_of::<ControlEvent>()
}

pub fn num_to_level(v: i32) -> LogLevel {
    match v {
        0 => LogLevel::Fatal,
        1 => LogLevel::Error,
        2 => LogLevel::Warn,
        3 => LogLevel::Info,
        _ => LogLevel::Debug,
    }
}

pub fn log_level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Fatal => "FATAL",
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
    }
}

/// Bump a counter in this worker's shared stats, if available.
pub fn worker_stats_inc(field: fn(&WorkerStats) -> &AtomicU64) {
    if let Some(s) = shared() {
        let wid = worker_id();
        if wid >= 0 && (wid as usize) < STATUS_MAX_WORKERS {
            field(&s.worker_stats[wid as usize]).fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub fn worker_stats_set_pid(pid: i32) {
    if let Some(s) = shared() {
        let wid = worker_id();
        if wid >= 0 && (wid as usize) < STATUS_MAX_WORKERS {
            s.worker_stats[wid as usize].worker_pid.store(pid, Ordering::SeqCst);
        }
    }
}

pub fn server_start_time() -> i64 {
    shared().map(|s| s.server_start_time).unwrap_or(0)
}
