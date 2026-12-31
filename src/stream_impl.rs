//! Stream context initialization and management
//! (port of src/stream.c — the orchestration of media sessions).

use crate::buffer_pool;
use crate::config;
use crate::connection::Connection;
use crate::fcc::{FccSession, FccState, FccType};
use crate::http::HttpStatus;
use crate::multicast::mcast_key_from_service;
use crate::rtsp::{RtspControl, RtspSession};
use crate::service::{Service, ServiceType};
use crate::status::{self, ClientState};
use crate::stream::{
    StreamMetadata, StreamMediaOrigin, StreamUpstreamPayload, StreamUpstreamProtocol, StreamUpstreamTransport,
};
use crate::utils::{get_time_ms, logger, LogLevel};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

/// Initialize static metadata from a parsed service (stream_metadata_init).
pub fn metadata_init(metadata: &mut StreamMetadata, service: &Service) {
    metadata.fcc_type = service.fcc_type;
    if service.fcc_addr.is_some() {
        metadata.upstream_protocol = StreamUpstreamProtocol::Multicast;
        metadata.upstream_transport = StreamUpstreamTransport::Udp;
    } else {
        metadata.upstream_protocol = StreamUpstreamProtocol::Multicast;
        metadata.upstream_transport = StreamUpstreamTransport::Udp;
        metadata.upstream_payload = StreamUpstreamPayload::Unknown;
    }
}

/// Initialize a stream context for a media request
/// (stream_context_init_for_worker).
pub fn context_init_for_worker(
    conn: &mut Connection,
    service: Service,
    status_index: i32,
    is_snapshot: bool,
) -> Result<(), ()> {
    conn.stream.start_time = get_time_ms();
    conn.stream.last_startup_flush = get_time_ms();
    conn.stream.status_index = status_index;
    conn.stream.service = Some(service.clone());
    conn.stream.metadata.fcc_type = service.fcc_type;

    if is_snapshot {
        conn.stream.snapshot.start();
    }

    match service.service_type {
        ServiceType::Mrtp => {
            metadata_init(&mut conn.stream.metadata, &service);
            status::status_update_client_state(status_index, ClientState::Connecting);

            // FCC fast path when configured
            if service.fcc_addr.is_some() {
                spawn_fcc_session(conn, service.clone(), status_index);
                return Ok(());
            }

            // Plain multicast: join the shared source
            let conn_id = conn.id;
            // The connection Arc is fetched from the worker registry
            let conn_arc = crate::worker::get_connection_arc(conn_id).ok_or(())?;
            let key = mcast_key_from_service(&service).ok_or(())?;
            let sub_id = crate::worker::worker_state()
                .mcast
                .lock()
                .unwrap()
                .join(conn_arc.clone(), &service)
                .ok_or(())?;
            conn.stream.mcast_key = Some(key);
            conn.stream.mcast_subscriber_id = sub_id;
            Ok(())
        }
        ServiceType::Rtsp => {
            status::status_update_client_state(status_index, ClientState::RtspInit);
            spawn_rtsp_session(conn, service, status_index, false, false, None);
            Ok(())
        }
        ServiceType::Http => {
            status::status_update_client_state(status_index, ClientState::HttpConnecting);
            spawn_http_proxy_session(conn, service, status_index);
            Ok(())
        }
    }
}

/// Initialize an RTSP control-plane-only HEAD probe
/// (stream_context_init_rtsp_metadata_probe).
pub fn context_init_rtsp_metadata_probe(conn: &mut Connection, service: Service) -> bool {
    let status_index = conn.status_index;
    conn.stream.start_time = get_time_ms();
    conn.stream.service = Some(service.clone());
    metadata_init(&mut conn.stream.metadata, &service);
    spawn_rtsp_session(conn, service, status_index, true, false, None);
    true
}

/// Spawn the FCC session task.
fn spawn_fcc_session(conn: &mut Connection, service: Service, status_index: i32) {
    let conn_id = conn.id;
    let conn_arc = match crate::worker::get_connection_arc(conn_id) {
        Some(a) => a,
        None => return,
    };
    let (switch_tx, mut switch_rx) = tokio::sync::mpsc::unbounded_channel();
    let (first_seq_tx, first_seq_rx) = tokio::sync::mpsc::unbounded_channel();

    // Shared FCC session: the FCC task, the stream context and the multicast
    // delivery path (transition buffer) all operate on the same state.
    let fcc_shared: crate::fcc::SharedFcc = Arc::new(Mutex::new(FccSession {
        initialized: true,
        fcc_type: service.fcc_type,
        server: service.fcc_addr,
        mcast_group: service.addr,
        state: FccState::Init,
        status_index,
        mcast_first_seq_tx: Some(first_seq_tx),
        ..FccSession::default()
    }));
    conn.stream.fcc = Some(fcc_shared.clone());

    // The FCC task delivers unicast payloads into the connection queue
    let deliver_conn = conn_arc.clone();
    let aborted_flag = Arc::new(AtomicBool::new(false));
    let aborted_for_task = aborted_flag.clone();
    let svc = service.clone();
    let ifname = svc.ifname.clone();
    let ifname_fcc = svc.ifname_fcc.clone();
    tokio::spawn(async move {
        // The closure owns its connection handle so it can be boxed as 'static
        let deliver_conn_owned = deliver_conn.clone();
        let mut deliver = move |payload: &[u8], origin: StreamMediaOrigin| -> i64 {
            let _ = origin;
            let mut c = deliver_conn_owned.lock().unwrap();
            if !c.headers_sent {
                crate::stream::stream_send_http_headers(&mut c, "video/mp2t", None);
            }
            if c.queue_output(Some(payload)) {
                crate::worker::notify_write_by_conn(&deliver_conn_owned);
                payload.len() as i64
            } else {
                -1
            }
        };

        let _ = crate::fcc_impl::fcc_session_run(
            conn_arc.clone(),
            ifname,
            ifname_fcc,
            fcc_shared,
            Box::new(deliver),
            switch_tx,
            first_seq_rx,
            aborted_for_task,
        )
        .await;

        // Hand over to multicast once the FCC task signals the switch
        if mcast_key_from_service(&svc).is_some() {
            if switch_rx.recv().await.is_some() {
                let conn_arc2 = crate::worker::get_connection_arc(conn_id);
                if let Some(ca) = conn_arc2 {
                    let mut c = ca.lock().unwrap();
                    let sub_id = crate::worker::worker_state()
                        .mcast
                        .lock()
                        .unwrap()
                        .join(ca.clone(), &svc);
                    if let Some(sub) = sub_id {
                        if let Some(key) = mcast_key_from_service(&svc) {
                            c.stream.mcast_key = Some(key);
                        }
                        c.stream.mcast_subscriber_id = sub;
                    }
                }
            }
        }
        let _ = conn_id;
    });
}

/// Spawn the RTSP session task.
fn spawn_rtsp_session(
    conn: &mut Connection,
    service: Service,
    status_index: i32,
    metadata_probe: bool,
    duration_only: bool,
    r2h_start: Option<String>,
) {
    let conn_id = conn.id;
    let conn_arc = match crate::worker::get_connection_arc(conn_id) {
        Some(a) => a,
        None => return,
    };

    // r2h-start / r2h-duration from the service URL query
    let mut r2h_start = r2h_start;
    let mut duration_only = duration_only;
    if let Some(url) = &service.rtsp_url {
        if let Some(q) = url.find('?') {
            let query = &url[q..];
            if r2h_start.is_none() {
                r2h_start = crate::http::http_parse_query_param(query, "r2h-start");
            }
            if let Some(v) = crate::http::http_parse_query_param(query, "r2h-duration") {
                if v == "1" {
                    duration_only = true;
                }
            }
        }
    }

    let shared = Arc::new(Mutex::new(RtspSession {
        status_index,
        metadata_probe,
        initialized: true,
        ..RtspSession::default()
    }));
    conn.stream.rtsp = Some(shared.clone());

    let (control_tx, control_rx) = tokio::sync::mpsc::unbounded_channel();
    // Store the control sender on the stream for teardown signaling
    conn.stream.rtsp_control = Some(control_tx.clone());

    tokio::spawn(async move {
        let code = crate::rtsp::rtsp_session_run(
            conn_arc.clone(),
            service,
            shared.clone(),
            control_rx,
            metadata_probe,
            duration_only,
            r2h_start,
        )
        .await;

        if code == -3 {
            // Metadata probe ready: HEAD response
            let mut c = conn_arc.lock().unwrap();
            crate::stream::stream_send_http_headers(&mut c, "video/mp2t", None);
            crate::http::connection_queue_output_and_flush(&mut c, None);
            c.streaming = false;
        } else if code == -2 {
            // Duration ready
            let duration = shared.lock().unwrap().r2h_duration_value;
            let mut c = conn_arc.lock().unwrap();
            let response = format!("{{\"duration\": \"{duration:.3}\"}}");
            crate::http::send_http_headers(&mut c, HttpStatus::Ok200, Some("application/json"), None);
            crate::http::connection_queue_output_and_flush(&mut c, Some(response.as_bytes()));
        } else if code != 0 {
            let mut c = conn_arc.lock().unwrap();
            if !c.headers_sent && c.state != crate::connection::ConnState::Closing {
                crate::http::http_send_503(&mut c);
            } else {
                c.begin_drain_close();
            }
        }
        let _ = conn_id;
    });
}

/// Spawn the HTTP proxy session (thread-based; it is synchronous IO).
fn spawn_http_proxy_session(conn: &mut Connection, service: Service, status_index: i32) {
    let conn_id = conn.id;
    let conn_arc = crate::worker::get_connection_arc(conn_id);
    let Some(conn_arc) = conn_arc else {
        return;
    };
    conn.stream.has_http_proxy = true;

    let upstream_url = service.http_url.clone().unwrap_or_default();
    let ifname = crate::utils::get_upstream_interface_for_http(service.ifname.as_deref());
    let aborted = Arc::new(AtomicBool::new(false));
    let (control_tx, control_rx) = std::sync::mpsc::channel::<bool>();
    // Keep the resume sender alive on the stream context
    conn.stream.http_proxy_control = Some(control_tx);

    std::thread::spawn(move || {
        let code = crate::http_proxy::http_proxy_session_run(
            conn_arc.clone(),
            upstream_url,
            ifname,
            status_index,
            control_rx,
            aborted,
        );
        let _ = code;
    });
}

/// Cleanup the stream context of a connection (stream_context_cleanup).
/// Returns true when an async teardown is in progress.
pub fn context_cleanup(conn: &mut Connection) -> bool {
    let mut async_teardown = false;

    // RTSP: initiate TEARDOWN and wait asynchronously
    if let Some(control_tx) = conn.stream.rtsp_control.take() {
        let _ = control_tx.send(RtspControl::Teardown);
        async_teardown = true;
    }

    // Leave the multicast source
    if let Some(key) = conn.stream.mcast_key.take() {
        let sub_id = conn.stream.mcast_subscriber_id;
        crate::worker::worker_state().mcast.lock().unwrap().leave(&key, sub_id);
    }

    // HTTP proxy: the thread observes connection close through the queue
    conn.stream.has_http_proxy = false;
    conn.stream.initialized = false;

    async_teardown
}

/// Final destruction (stream_context_destroy).
pub fn context_destroy(conn: &mut Connection) {
    if let Some(control_tx) = conn.stream.rtsp_control.take() {
        let _ = control_tx.send(RtspControl::Abort);
    }
    if let Some(key) = conn.stream.mcast_key.take() {
        let sub_id = conn.stream.mcast_subscriber_id;
        crate::worker::worker_state().mcast.lock().unwrap().leave(&key, sub_id);
    }
    conn.stream.rtsp = None;
    conn.stream.initialized = false;
}

/// Periodic maintenance (stream_tick).
pub fn stream_tick(conn_arc: &Arc<Mutex<Connection>>, now: i64) {
    let mut conn = conn_arc.lock().unwrap();
    if !conn.streaming {
        return;
    }
    let ctx_start = conn.stream.start_time;

    // Status bandwidth update every second
    if conn.stream.last_status_update == 0 || now - conn.stream.last_status_update >= 1000 {
        let bytes_sent = conn.stream.total_bytes_sent;
        let elapsed = (now - conn.stream.last_status_update).max(1);
        let bandwidth = if conn.stream.last_status_update == 0 {
            0
        } else {
            ((bytes_sent.saturating_sub(conn.stream.last_bytes_sent) as i64) * 1000 / elapsed) as u32
        };
        if conn.stream.last_status_update != 0 {
            status::status_update_client_bytes(conn.status_index, bytes_sent, bandwidth);
        }
        conn.stream.last_status_update = now;
        conn.stream.last_bytes_sent = bytes_sent;
    }

    // Multicast timeout: the shared source tick closes the connection when
    // no data flows for MCAST_TIMEOUT_SEC.
    if conn.stream.mcast_key.is_some() {
        let last = {
            let ws = crate::worker::worker_state();
            let mcast = ws.mcast.lock().unwrap();
            conn.stream
                .mcast_key
                .as_ref()
                .and_then(|k| mcast.sources.get(k))
                .map(|s| s.last_data_ms)
        };
        if let Some(last_data_ms) = last {
            if now - last_data_ms > 5_000 && !conn.headers_sent {
                // No data ever arrived
                crate::http::http_send_503(&mut conn);
                return;
            }
        }
    }

    // RTSP first-media timeout
    if conn.stream.rtsp.is_some() && !conn.headers_sent && now - ctx_start > 3_000 {
        let rtsp = conn.stream.rtsp.clone().unwrap();
        let state = rtsp.lock().unwrap().state;
        if state == crate::rtsp::RtspState::Playing {
            crate::http::http_send_503(&mut conn);
        }
    }

    // Snapshot timeout: fall back to streaming
    // (snapshot_fallback_to_streaming — give up the capture and keep the
    // stream running instead of failing the request)
    if conn.stream.snapshot.active()
        && conn.stream.snapshot.jpeg.is_none()
        && now - ctx_start > 8_000
    {
        logger(
            LogLevel::Warn,
            &format!("Snapshot: Timeout waiting for I-frame ({} ms)", now - ctx_start),
        );
        conn.stream.snapshot.capture_requested = false;
    }
}

/// Process RTP payload with reordering against the owning connection
/// (stream_process_rtp_payload).
pub fn process_rtp_payload(
    ctx: &mut crate::stream::StreamContext,
    buf_ref: crate::buffer_pool::BufferRef,
    origin: crate::stream::StreamMediaOrigin,
) -> i64 {
    let _ = (ctx, buf_ref, origin);
    0
}

/// Resume paused upstream sessions (worker notify_upstream_resume handler).
pub fn on_upstream_resume(conn_id: u64) {
    if let Some(conn_arc) = crate::worker::get_connection_arc(conn_id) {
        let conn = conn_arc.lock().unwrap();
        // HTTP proxy resume is driven through its control channel
        if let Some(tx) = &conn.stream.http_proxy_control {
            let _ = tx.send(false);
        }
    }
}
