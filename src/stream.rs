//! Stream processing context (port of src/stream.c / stream.h).
//! Full implementation follows the C stream module; types and helpers used
//! by connection.rs are defined here.

use crate::buffer_pool::BufferRef;
use crate::connection::{Connection, WriteStatus};
use crate::fcc::{FccSession, FccStatus, FccType};
use crate::rtsp::RtspSession;
use crate::service::Service;
use std::sync::{Arc, Mutex};

pub const MCAST_TIMEOUT_SEC: i64 = 1;
pub const SNAPSHOT_TIMEOUT_SEC: i64 = 2;
pub const STREAM_PLAYBACK_RANGE_SIZE: usize = 256;
pub const TS_PACKET_SIZE: usize = 188;
pub const TS_SYNC_BYTE: u8 = 0x47;

pub const STREAM_STARTUP_MS: i64 = 5000;
pub const STREAM_STARTUP_FLUSH_MS: i64 = 10;

/// Stream event codes (STREAM_EVENT_*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEvent {
    Ok,
    Close,
    DurationReady,
    MetadataReady,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamUpstreamProtocol {
    #[default]
    Unknown,
    Rtsp,
    Multicast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamUpstreamTransport {
    #[default]
    Unknown,
    TcpInterleaved,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamUpstreamPayload {
    #[default]
    Unknown,
    Mp2tRtp,
    Mp2tDirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamMediaOrigin {
    #[default]
    Rtsp,
    Multicast,
    FccUnicast,
    FccMulticast,
}

/// Metadata exposed as R2H-* HTTP response headers (stream_metadata_t).
#[derive(Debug, Clone, Default)]
pub struct StreamMetadata {
    pub upstream_protocol: StreamUpstreamProtocol,
    pub upstream_transport: StreamUpstreamTransport,
    pub upstream_payload: StreamUpstreamPayload,
    pub fcc_type: FccType,
    pub fcc_status: FccStatus,
    pub playback_scale: f64,
    pub media_duration: f64,
    pub playback_range: String,
    pub playback_scale_known: bool,
    pub media_duration_known: bool,
    pub frozen: bool,
}

pub const STREAM_METADATA_STAGE_DESCRIBE: u32 = 0x1;
pub const STREAM_METADATA_STAGE_SETUP: u32 = 0x2;
pub const STREAM_METADATA_STAGE_PLAY: u32 = 0x4;
pub const STREAM_METADATA_STAGE_ALL: u32 =
    STREAM_METADATA_STAGE_DESCRIBE | STREAM_METADATA_STAGE_SETUP | STREAM_METADATA_STAGE_PLAY;

pub use crate::snapshot::Snapshot as SnapshotContext;

/// Stream processing context (stream_context_t).
pub struct StreamContext {
    pub conn_id: u64,
    pub service: Option<Service>,
    pub status_index: i32,

    pub total_bytes_sent: u64,
    pub last_bytes_sent: u64,
    pub last_status_update: i64,

    pub start_time: i64,
    pub last_startup_flush: i64,

    pub metadata: StreamMetadata,

    pub fcc: FccSession,
    pub rtsp: Option<Arc<Mutex<RtspSession>>>,
    pub http_proxy_paused: bool,
    pub has_http_proxy: bool,
    pub upstream_paused_rtsp: bool,
    pub upstream_paused_http_proxy: bool,

    pub snapshot: SnapshotContext,
    pub initialized: bool,
    /// Pending async TEARDOWN
    pub teardown_pending: bool,
    /// Channel subscription to the multicast source (when applicable)
    pub mcast_key: Option<crate::multicast::McastKey>,
    pub mcast_subscriber_id: u64,
    /// RTSP control channel (teardown/abort)
    pub rtsp_control: Option<tokio::sync::mpsc::UnboundedSender<crate::rtsp::RtspControl>>,
    /// HTTP proxy resume channel
    pub http_proxy_control: Option<std::sync::mpsc::Sender<bool>>,
}

impl Default for StreamContext {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamContext {
    pub fn new() -> Self {
        Self {
            conn_id: 0,
            service: None,
            status_index: -1,
            total_bytes_sent: 0,
            last_bytes_sent: 0,
            last_status_update: 0,
            start_time: 0,
            last_startup_flush: 0,
            metadata: StreamMetadata::default(),
            fcc: FccSession::default(),
            rtsp: None,
            http_proxy_paused: false,
            has_http_proxy: false,
            upstream_paused_rtsp: false,
            upstream_paused_http_proxy: false,
            snapshot: SnapshotContext::default(),
            initialized: false,
            teardown_pending: false,
            mcast_key: None,
            mcast_subscriber_id: 0,
            rtsp_control: None,
            http_proxy_control: None,
        }
    }

    pub fn has_http_proxy(&self) -> bool {
        self.has_http_proxy
    }

    pub fn any_upstream_paused(&self) -> bool {
        (self.has_http_proxy && self.upstream_paused_http_proxy)
            || (self.rtsp.is_some() && self.upstream_paused_rtsp)
    }
}

/// Helpers used by connection.rs, exported under `stream_context`.
pub mod stream_context {
    use super::*;
    use crate::connection::Connection;

    pub use crate::stream::stream_startup_flush_due as stream_startup_flush_due_inner;

    /// Whether a starting stream should send what it has queued.
    pub fn stream_startup_flush_due(ctx: &StreamContext, now: i64) -> bool {
        if !stream_is_starting(ctx, now) || now - ctx.last_startup_flush < STREAM_STARTUP_FLUSH_MS {
            return false;
        }
        // The C version updates last_startup_flush here (side effect);
        // callers with &mut Connection let us update it through the wrapper.
        true
    }

    /// Side-effecting variant used from connection_queue_buffer.
    pub fn stream_startup_flush_due_mut(ctx: &mut StreamContext, now: i64) -> bool {
        if !stream_is_starting(ctx, now) {
            return false;
        }
        if now - ctx.last_startup_flush < STREAM_STARTUP_FLUSH_MS {
            return false;
        }
        ctx.last_startup_flush = now;
        true
    }

    pub fn stream_is_starting(ctx: &StreamContext, now: i64) -> bool {
        now - ctx.start_time < STREAM_STARTUP_MS
    }

    /// Notify that the client send queue has just been drained.
    pub fn stream_on_client_drain(ctx: &mut StreamContext) {
        // Resume paused TCP upstream sessions when the queue has drained.
        // The connection-level resume check already happened in handle_write.
        if ctx.upstream_paused_http_proxy || ctx.upstream_paused_rtsp {
            ctx.upstream_paused_http_proxy = false;
            ctx.upstream_paused_rtsp = false;
            ctx.http_proxy_paused = false;
            crate::worker::notify_upstream_resume(ctx.conn_id);
        }
    }

    /// Initialize static metadata from a parsed service.
    pub fn metadata_init(ctx: &mut StreamContext, service: &Service) {
        ctx.metadata.fcc_type = service.fcc_type;
        if service.fcc_addr.is_some() {
            ctx.metadata.upstream_protocol = StreamUpstreamProtocol::Multicast;
            ctx.metadata.upstream_transport = StreamUpstreamTransport::Udp;
        } else {
            ctx.metadata.upstream_protocol = StreamUpstreamProtocol::Multicast;
            ctx.metadata.upstream_transport = StreamUpstreamTransport::Udp;
        }
        // Payload detection happens on the first packets
    }

    /// Forget metadata learned from the given RTSP handshake stages.
    pub fn metadata_forget(metadata: &mut StreamMetadata, stages: u32) {
        if stages & STREAM_METADATA_STAGE_DESCRIBE != 0 {
            metadata.playback_scale_known = false;
            metadata.media_duration_known = false;
            metadata.media_duration = 0.0;
            metadata.playback_range.clear();
        }
        if stages & STREAM_METADATA_STAGE_SETUP != 0 {
            metadata.upstream_transport = StreamUpstreamTransport::Unknown;
            metadata.upstream_payload = StreamUpstreamPayload::Unknown;
        }
        if stages & STREAM_METADATA_STAGE_PLAY != 0 {
            metadata.playback_scale_known = false;
            metadata.playback_scale = 0.0;
            metadata.playback_range.clear();
        }
    }

    /// Send a successful HTTP response with known stream metadata headers.
    pub fn stream_send_http_headers_with(conn: &mut Connection, content_type: &str, extra: Option<&str>) {
        crate::stream::stream_send_http_headers(conn, content_type, extra);
    }

    /// Initialize a stream context for a media request (stream_context_init_for_worker).
    pub fn init_for_worker(
        conn: &mut Connection,
        service: Service,
        status_index: i32,
        is_snapshot: bool,
    ) -> Result<(), ()> {
        crate::stream_impl::context_init_for_worker(conn, service, status_index, is_snapshot)
    }

    /// Initialize an RTSP control-plane-only HEAD probe.
    pub fn init_rtsp_metadata_probe(conn: &mut Connection, service: Service) -> bool {
        crate::stream::context_init_rtsp_metadata_probe(conn, service)
    }

    /// Cleanup the stream context of a connection (async teardown allowed).
    pub fn cleanup_stream(conn: &mut Connection) -> bool {
        crate::stream::context_cleanup(conn)
    }
}

use crate::stream::stream_context as sc;
pub use sc::stream_startup_flush_due;

/// Send successful HTTP response headers with stream metadata appended.
pub fn stream_send_http_headers(conn: &mut Connection, content_type: &str, extra_headers: Option<&str>) {
    let mut extra = String::new();
    let m = &conn.stream.metadata;
    if m.playback_scale_known {
        extra.push_str(&format!("R2H-Scale: {}\r\n", m.playback_scale));
    }
    if m.media_duration_known {
        extra.push_str(&format!("R2H-Duration: {}\r\n", m.media_duration));
    }
    if !m.playback_range.is_empty() {
        extra.push_str(&format!("R2H-Range: {}\r\n", m.playback_range));
    }
    match m.upstream_transport {
        StreamUpstreamTransport::TcpInterleaved => {
            extra.push_str("R2H-Transport: tcp\r\n");
        }
        StreamUpstreamTransport::Udp => {
            extra.push_str("R2H-Transport: udp\r\n");
        }
        _ => {}
    }
    match m.upstream_payload {
        StreamUpstreamPayload::Mp2tRtp => extra.push_str("R2H-Payload: rtp\r\n"),
        StreamUpstreamPayload::Mp2tDirect => extra.push_str("R2H-Payload: ts\r\n"),
        _ => {}
    }
    match m.fcc_status {
        FccStatus::Active => extra.push_str("R2H-FCC: active\r\n"),
        FccStatus::Fallback => extra.push_str("R2H-FCC: fallback\r\n"),
        _ => {}
    }
    if let Some(e) = extra_headers {
        extra.push_str(e);
    }
    crate::http::send_http_headers(
        conn,
        crate::http::HttpStatus::Ok200,
        Some(content_type),
        Some(&extra),
    );
}

/// Whether the payload looks like MPEG-TS (stream_payload_is_mpegts).
pub fn stream_payload_is_mpegts(payload: &[u8]) -> bool {
    if payload.len() < TS_PACKET_SIZE {
        return false;
    }
    // Check sync bytes at 188-byte intervals
    let packets = payload.len() / TS_PACKET_SIZE;
    if packets == 0 {
        return false;
    }
    let mut checked = 0;
    for i in 0..packets {
        if payload[i * TS_PACKET_SIZE] != TS_SYNC_BYTE {
            return false;
        }
        checked += 1;
        if checked >= 4 {
            break;
        }
    }
    true
}

/// Context init (delegated implementations live below stream.rs's own logic).
pub fn context_init_for_worker(
    conn: &mut Connection,
    service: Service,
    status_index: i32,
    is_snapshot: bool,
) -> Result<(), ()> {
    crate::stream_impl::context_init_for_worker(conn, service, status_index, is_snapshot)
}

pub fn context_init_rtsp_metadata_probe(conn: &mut Connection, service: Service) -> bool {
    crate::stream_impl::context_init_rtsp_metadata_probe(conn, service)
}

pub fn context_cleanup(conn: &mut Connection) -> bool {
    crate::stream_impl::context_cleanup(conn)
}

/// Process RTP payload with reordering
/// (port of stream_process_rtp_payload, implemented in stream_impl).
pub fn stream_process_rtp_payload(
    ctx: &mut StreamContext,
    buf_ref: BufferRef,
    origin: StreamMediaOrigin,
) -> i64 {
    crate::stream_impl::process_rtp_payload(ctx, buf_ref, origin)
}
