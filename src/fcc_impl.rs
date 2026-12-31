//! FCC session implementation (port of src/fcc.c, fcc_telecom.c,
//! fcc_huawei.c) — full RTCP-based protocol state machine.
//!
//! Telecom/ZTE (FMT 2/3/4/5) and Huawei (FMT 5/6/8/9/12) protocols: binary
//! RTCP feedback signaling, unicast RTP on the media socket, NAT traversal,
//! server redirects, termination packets and the unicast->multicast
//! transition buffer.

use crate::config;
use crate::connection::Connection;
use crate::fcc::{
    build_fcc_nat_pk_huawei, FCC_PK_LEN_NAT_HUAWEI, build_fcc_request_pk_huawei, build_fcc_request_pk_telecom,
    build_fcc_term_pk_huawei, build_fcc_term_pk_telecom, is_rtcp_packet, FccSession, FccState,
    FccType, SharedFcc, FCC_MAX_REDIRECTS, FCC_TIMEOUT_SIGNALING_MS, FCC_TIMEOUT_SYNC_WAIT_MS,
    FCC_TIMEOUT_UNICAST_MS, FCC_TIMEOUT_UNICAST_TAIL_MS,
};
use crate::multicast::McastKey;
use crate::status::{self, ClientState};
use crate::stream::StreamMediaOrigin;
use crate::utils::{get_time_ms, logger, LogLevel};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::mpsc::UnboundedReceiver;

/// Deliver closure: forwards unicast payload bytes into the client stream.
pub type DeliverFn = Box<dyn FnMut(&[u8], StreamMediaOrigin) -> i64 + Send>;

fn status_state_for(state: FccState) -> ClientState {
    match state {
        FccState::Init => ClientState::FccInit,
        FccState::Requested => ClientState::FccRequested,
        FccState::UnicastPending => ClientState::FccUnicastPending,
        FccState::UnicastActive => ClientState::FccUnicastActive,
        FccState::McastRequested => ClientState::FccMcastRequested,
        FccState::McastActive => ClientState::FccMcastActive,
        FccState::Error => ClientState::Error,
    }
}

/// Set the session state and update the client status (fcc_session_set_state).
fn set_state(fcc: &mut FccSession, new_state: FccState, reason: &str) {
    if fcc.state == new_state {
        return;
    }
    logger(
        LogLevel::Debug,
        &format!("FCC State: {:?} -> {:?} ({reason})", fcc.state, new_state),
    );
    fcc.state = new_state;
    status::status_update_client_state(fcc.status_index, status_state_for(new_state));
}

/// Send the same datagram three times like C sendto_triple().
async fn sendto_triple(sock: &TokioUdpSocket, buf: &[u8], addr: SocketAddr) -> bool {
    for _ in 0..3 {
        if sock.send_to(buf, addr).await.is_err() {
            return false;
        }
    }
    true
}

/// Bind within the configured FCC port range, random start offset like
/// fcc_try_bind_port_range(). paired_offset=0 binds a single socket,
/// 1 binds media=port and signal=port+1.
async fn bind_fcc_sockets(
    cfg: &config::Config,
    ifname: Option<&str>,
    paired_offset: u16,
) -> Option<(TokioUdpSocket, Option<TokioUdpSocket>, u16)> {
    fn prepare_socket(s: StdUdpSocket, ifname: Option<&str>) -> Option<TokioUdpSocket> {
        let _ = s.set_nonblocking(true);
        #[cfg(unix)]
        if let Some(ifn) = ifname.filter(|i| !i.is_empty()) {
            use std::os::unix::io::AsRawFd;
            crate::utils::bind_to_upstream_interface(s.as_raw_fd(), Some(ifn));
        }
        TokioUdpSocket::from_std(s).ok()
    }

    let min = cfg.fcc_listen_port_min;
    let max = cfg.fcc_listen_port_max;

    if min <= 0 || max < min {
        // Ephemeral ports
        let s = TokioUdpSocket::bind("0.0.0.0:0").await.ok()?;
        let port = s.local_addr().ok()?.port();
        return Some((s, None, port));
    }

    let min = min as u16;
    let max = (max as u16).saturating_sub(paired_offset);
    let range = max - min + 1;
    let start_offset = (get_time_ms().rem_euclid(range as i64)) as u16;

    for i in 0..range {
        let port = min + ((start_offset + i) % range);
        let media = match StdUdpSocket::bind(("0.0.0.0", port)) {
            Ok(s) => s,
            Err(_) => continue, // EADDRINUSE etc: try the next port
        };
        let media = match prepare_socket(media, ifname) {
            Some(s) => s,
            None => continue,
        };

        if paired_offset == 0 {
            return Some((media, None, port));
        }

        let signal_port = port + 1;
        if let Ok(signal) = StdUdpSocket::bind(("0.0.0.0", signal_port)) {
            if let Some(signal) = prepare_socket(signal, ifname) {
                return Some((media, Some(signal), port));
            }
        }
    }
    logger(
        LogLevel::Error,
        &format!("FCC: Unable to bind sockets within port range {min}-{max}"),
    );
    None
}

fn server_ip_v4(server: &SocketAddr) -> Ipv4Addr {
    match server.ip() {
        std::net::IpAddr::V4(v4) => v4,
        _ => Ipv4Addr::UNSPECIFIED,
    }
}

/// Handle a Telecom server response (fcc_telecom_handle_server_response).
/// Returns Ok(true) to repeat the request at a redirected server;
/// Err(()) signals a fallback to multicast was performed.
async fn telecom_handle_response(
    fcc_shared: &SharedFcc,
    signal_sock: &TokioUdpSocket,
    server: &mut SocketAddr,
    buf: &[u8],
) -> Result<bool, ()> {
    if buf.len() < 12 {
        logger(
            LogLevel::Warn,
            &format!("FCC Telecom: response too short ({} bytes)", buf.len()),
        );
        return Ok(false);
    }
    let fmt = buf[0] & 0x1F;

    if fmt == crate::fcc::FCC_FMT_TELECOM_SYN {
        if handle_sync_notification(fcc_shared, 0) {
            return Err(());
        }
        return Ok(false);
    }
    if fmt != crate::fcc::FCC_FMT_TELECOM_RESP {
        logger(LogLevel::Debug, &format!("FCC (Telecom): Unrecognized FMT: {fmt}"));
        return Ok(false);
    }
    // FMT 3 - Server Response: needs FCI fields up to offset 35
    if buf.len() < 36 {
        logger(
            LogLevel::Warn,
            &format!("FCC Telecom: FMT 3 response too short ({} bytes, need 36)", buf.len()),
        );
        return Ok(false);
    }
    {
        let mut fcc = fcc_shared.lock().unwrap();
        if fcc.state != FccState::Requested {
            return Ok(false);
        }
        if buf[1] != 205 {
            logger(
                LogLevel::Debug,
                &format!("FCC (Telecom): Unrecognized payload type: {}", buf[1]),
            );
            return Ok(false);
        }
    }

    let result_code = buf[12];
    let response_type = buf[13];
    let new_signal_port = u16::from_be_bytes([buf[14], buf[15]]);
    let new_media_port = u16::from_be_bytes([buf[16], buf[17]]);
    let new_fcc_ip = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);

    logger(
        LogLevel::Debug,
        &format!(
            "FCC Response: FMT=3, result={result_code}, signal_port={new_signal_port}, media_port={new_media_port}"
        ),
    );

    if result_code != 0 {
        logger(
            LogLevel::Warn,
            &format!("FCC (Telecom): Server response error code: {result_code}, falling back to multicast"),
        );
        fallback_to_multicast(fcc_shared, signal_sock, server, "Server error").await;
        return Err(());
    }

    // Update server endpoints if provided
    let mut signal_port_changed = false;
    let mut media_port_changed = false;
    let server_port = server.port();
    let redirect_ip = if new_fcc_ip != 0 {
        Ipv4Addr::from(new_fcc_ip)
    } else {
        server_ip_v4(server)
    };
    let redirect_port = if new_signal_port != 0 {
        new_signal_port
    } else {
        server_port
    };

    {
        let mut fcc = fcc_shared.lock().unwrap();
        if response_type == 3
            && fcc.redirect_count > 0
            && redirect_ip == server_ip_v4(server)
            && redirect_port == server_port
        {
            return Ok(false);
        }

        if new_signal_port != 0 && new_signal_port != server_port {
            *server = SocketAddr::new(server.ip(), new_signal_port);
            logger(
                LogLevel::Debug,
                &format!("FCC (Telecom): Server provided new signal port: {new_signal_port}"),
            );
            signal_port_changed = true;
        }

        if new_media_port != 0 && new_media_port == fcc.client_media_port {
            // Some servers echo the request's client port instead of announcing
            // the port they send unicast from — no NAT pinhole can be opened.
            logger(
                LogLevel::Warn,
                &format!(
                    "FCC (Telecom): Server returned our local port {new_media_port} as media port; a firewall/NAT is likely dropping unicast"
                ),
            );
        } else if new_media_port != 0 && new_media_port != fcc.media_port {
            fcc.media_port = new_media_port;
            logger(
                LogLevel::Debug,
                &format!("FCC (Telecom): Server provided new media port: {new_media_port}"),
            );
            media_port_changed = true;
        }

        if new_fcc_ip != 0 {
            fcc.verify_server_ip = true;
            if Ipv4Addr::from(new_fcc_ip) != server_ip_v4(server) {
                *server = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::from(new_fcc_ip)), server_port);
                signal_port_changed = true;
                media_port_changed = true;
            }
        }
    }

    match response_type {
        1 => {
            logger(
                LogLevel::Info,
                "FCC (Telecom): Server says no unicast needed, joining multicast",
            );
            fallback_to_multicast(fcc_shared, signal_sock, server, "No unicast needed").await;
            Err(())
        }
        2 => {
            // Normal FCC flow. Punch NAT holes with zero-length packets like
            // the C implementation.
            let (hole_target, hole_needed) = {
                let fcc = fcc_shared.lock().unwrap();
                (
                    SocketAddr::new(server.ip(), fcc.media_port),
                    media_port_changed && fcc.media_port != 0,
                )
            };
            if hole_needed {
                let _ = signal_sock.send_to(&[], hole_target).await;
            }
            if signal_port_changed {
                let _ = signal_sock.send_to(&[], *server).await;
            }
            let mut fcc = fcc_shared.lock().unwrap();
            fcc.unicast_start_time = get_time_ms();
            set_state(&mut fcc, FccState::UnicastPending, "Server accepted request");
            Ok(false)
        }
        3 => {
            let overflow = {
                let mut fcc = fcc_shared.lock().unwrap();
                fcc.redirect_count += 1;
                if fcc.redirect_count > FCC_MAX_REDIRECTS {
                    logger(
                        LogLevel::Warn,
                        &format!(
                            "FCC (Telecom): Too many redirects ({}), falling back to multicast",
                            fcc.redirect_count
                        ),
                    );
                    true
                } else {
                    logger(
                        LogLevel::Debug,
                        &format!(
                            "FCC (Telecom): Server requests redirection to {redirect_ip}:{redirect_port} (redirect #{})",
                            fcc.redirect_count
                        ),
                    );
                    set_state(&mut fcc, FccState::Init, "Server redirect");
                    false
                }
            };
            if overflow {
                fallback_to_multicast(fcc_shared, signal_sock, server, "Too many redirects").await;
                return Err(());
            }
            Ok(true)
        }
        _ => {
            logger(
                LogLevel::Warn,
                &format!("FCC (Telecom): Unsupported type={response_type}, falling back to multicast"),
            );
            fallback_to_multicast(fcc_shared, signal_sock, server, "Unsupported type").await;
            Err(())
        }
    }
}

/// Handle a Huawei server response (fcc_huawei_handle_server_response).
async fn huawei_handle_response(
    fcc_shared: &SharedFcc,
    signal_sock: &TokioUdpSocket,
    media_sock: Option<&TokioUdpSocket>,
    server: &mut SocketAddr,
    buf: &[u8],
) -> Result<bool, ()> {
    if buf.len() < 2 {
        logger(
            LogLevel::Warn,
            &format!("FCC (Huawei): response too short for header ({} bytes)", buf.len()),
        );
        return Ok(false);
    }
    let fmt = buf[0] & 0x1F;

    if fmt == crate::fcc::FCC_FMT_HUAWEI_SYN {
        if handle_sync_notification(fcc_shared, 0) {
            return Err(());
        }
        return Ok(false);
    }
    if fmt != crate::fcc::FCC_FMT_HUAWEI_RESP {
        logger(LogLevel::Debug, &format!("FCC (Huawei): Unrecognized FMT: {fmt}"));
        return Ok(false);
    }
    {
        let mut fcc = fcc_shared.lock().unwrap();
        if fcc.state != FccState::Requested {
            return Ok(false);
        }
        if buf[1] != 205 {
            logger(
                LogLevel::Debug,
                &format!("FCC (Huawei): Unrecognized payload type: {}", buf[1]),
            );
            return Ok(false);
        }
    }

    if buf.len() < 16 {
        logger(
            LogLevel::Warn,
            &format!(
                "FCC (Huawei): response too short for result/type fields ({} bytes)",
                buf.len()
            ),
        );
        return Ok(false);
    }

    let result_code = buf[12]; // 1 = success
    let response_type = u16::from_be_bytes([buf[14], buf[15]]);

    if result_code != 1 {
        logger(
            LogLevel::Warn,
            &format!(
                "FCC (Huawei): Server response error (result={result_code}), falling back to multicast"
            ),
        );
        fallback_to_multicast(fcc_shared, signal_sock, server, "Server error").await;
        return Err(());
    }

    match response_type {
        1 => {
            logger(
                LogLevel::Info,
                "FCC (Huawei): Server says no unicast needed, joining multicast",
            );
            fallback_to_multicast(fcc_shared, signal_sock, server, "No unicast needed").await;
            Err(())
        }
        2 => {
            if buf.len() < 24 {
                logger(
                    LogLevel::Warn,
                    &format!(
                        "FCC (Huawei): response too short for unicast fields ({} bytes)",
                        buf.len()
                    ),
                );
                fallback_to_multicast(fcc_shared, signal_sock, server, "Short response").await;
                return Err(());
            }

            let first_seq = u16::from_be_bytes([buf[16], buf[17]]);
            let bitrate_kbps = u16::from_be_bytes([buf[20], buf[21]]);

            if buf.len() >= 36 {
                let nat_flag = buf[24];
                let need_nat_traversal = (nat_flag << 2) >> 7; // extract bit 5
                let server_port = u16::from_be_bytes([buf[26], buf[27]]);
                let session_id = u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]);
                let server_ip = u32::from_be_bytes([buf[32], buf[33], buf[34], buf[35]]);

                // Update session state under the guard; the NAT packet is sent
                // after the guard is released (no guard across await).
                let nat_send: Option<([u8; FCC_PK_LEN_NAT_HUAWEI], SocketAddr)> = {
                    let mut fcc = fcc_shared.lock().unwrap();
                    fcc.session_id = session_id;

                    if need_nat_traversal == 1 && session_id != 0 {
                        // Update the unicast server IP and media port, then
                        // punch a NAT hole toward the media endpoint (FMT 12).
                        if server_ip != 0 {
                            *server = SocketAddr::new(
                                std::net::IpAddr::V4(Ipv4Addr::from(server_ip)),
                                server.port(),
                            );
                            fcc.verify_server_ip = true;
                        }
                        if server_port != 0 {
                            fcc.media_port = server_port;
                        }

                        let nat_pk = build_fcc_nat_pk_huawei(session_id);
                        let mut media_addr = *server;
                        if fcc.media_port != 0 {
                            media_addr = SocketAddr::new(media_addr.ip(), fcc.media_port);
                        }
                        Some((nat_pk, media_addr))
                    } else {
                        None
                    }
                };

                if let Some((nat_pk, media_addr)) = nat_send {
                    let nat_sock = media_sock.unwrap_or(signal_sock);
                    if sendto_triple(nat_sock, &nat_pk, media_addr).await {
                        logger(LogLevel::Debug, "FCC (Huawei): NAT traversal packet sent");
                    } else {
                        logger(LogLevel::Error, "FCC (Huawei): Failed to send NAT packet");
                    }
                }

                logger(
                    LogLevel::Debug,
                    &format!(
                        "FCC Response: FMT=6, result={result_code}, type=2, first_seq={first_seq}, bitrate={bitrate_kbps} Kbps, nat={need_nat_traversal}"
                    ),
                );
            } else {
                logger(
                    LogLevel::Debug,
                    &format!(
                        "FCC Response: FMT=6, result={result_code}, type=2, first_seq={first_seq}, bitrate={bitrate_kbps} Kbps"
                    ),
                );
            }

            let mut fcc = fcc_shared.lock().unwrap();
            fcc.unicast_start_time = get_time_ms();
            set_state(&mut fcc, FccState::UnicastPending, "Server accepted request");
            Ok(false)
        }
        3 => {
            if buf.len() < 36 {
                logger(
                    LogLevel::Warn,
                    &format!(
                        "FCC (Huawei): response too short for redirect fields ({} bytes)",
                        buf.len()
                    ),
                );
                fallback_to_multicast(fcc_shared, signal_sock, server, "Short response").await;
                return Err(());
            }

            let server_port = u16::from_be_bytes([buf[26], buf[27]]);
            let server_ip = u32::from_be_bytes([buf[32], buf[33], buf[34], buf[35]]);

            let redirect_ip = if server_ip != 0 {
                Ipv4Addr::from(server_ip)
            } else {
                server_ip_v4(server)
            };
            let redirect_port = if server_port != 0 {
                server_port
            } else {
                server.port()
            };

            let (same_target, overflow) = {
                let mut fcc = fcc_shared.lock().unwrap();
                let same = fcc.redirect_count > 0
                    && redirect_ip == server_ip_v4(server)
                    && redirect_port == server.port();
                fcc.redirect_count += 1;
                let over = fcc.redirect_count > FCC_MAX_REDIRECTS;
                if over {
                    logger(
                        LogLevel::Warn,
                        &format!(
                            "FCC (Huawei): Too many redirects ({}), falling back to multicast",
                            fcc.redirect_count
                        ),
                    );
                } else {
                    if server_ip != 0 {
                        *server = SocketAddr::new(
                            std::net::IpAddr::V4(Ipv4Addr::from(server_ip)),
                            server.port(),
                        );
                        fcc.verify_server_ip = true;
                    }
                    if server_port != 0 {
                        *server = SocketAddr::new(server.ip(), server_port);
                    }
                    set_state(&mut fcc, FccState::Init, "Server redirect");
                }
                (same, over)
            };
            if same_target {
                return Ok(false);
            }
            if overflow {
                fallback_to_multicast(fcc_shared, signal_sock, server, "Too many redirects").await;
                return Err(());
            }
            Ok(true)
        }
        _ => {
            logger(
                LogLevel::Warn,
                &format!("FCC (Huawei): Unsupported type={response_type}, falling back to multicast"),
            );
            fallback_to_multicast(fcc_shared, signal_sock, server, "Unsupported type").await;
            Err(())
        }
    }
}

/// Send the termination packet appropriate for the session type
/// (fcc_send_term_packet). Takes plain data so no MutexGuard is ever held
/// across the await point.
async fn send_term_packet(
    fcc_type: FccType,
    mcast_v4: Ipv4Addr,
    signal_sock: &TokioUdpSocket,
    server: SocketAddr,
    seqn: u16,
    reason: &str,
) -> bool {
    let (pk, name): (Vec<u8>, &'static str) = match fcc_type {
        FccType::Huawei => (build_fcc_term_pk_huawei(mcast_v4, seqn).to_vec(), "FMT 9"),
        FccType::Telecom => (build_fcc_term_pk_telecom(mcast_v4, seqn).to_vec(), "FMT 5"),
    };
    if sendto_triple(signal_sock, &pk, server).await {
        logger(
            LogLevel::Debug,
            &format!("FCC: Termination packet ({name}) sent ({reason}), seqn={seqn}"),
        );
        true
    } else {
        logger(
            LogLevel::Error,
            &format!("FCC: Unable to send termination packet ({name}) ({reason})"),
        );
        false
    }
}

fn mcast_ipv4(group: Option<SocketAddr>) -> Option<Ipv4Addr> {
    match group.and_then(|g| match g.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        _ => None,
    }) {
        Some(v4) => Some(v4),
        None => None,
    }
}

/// FCC Protocol Stage 3: sync notification / forced sync
/// (fcc_handle_sync_notification). Returns true when multicast was requested.
fn handle_sync_notification(fcc_shared: &SharedFcc, timeout_ms: i64) -> bool {
    let mut fcc = fcc_shared.lock().unwrap();
    if matches!(fcc.state, FccState::McastRequested | FccState::McastActive) {
        return false;
    }
    if timeout_ms != 0 {
        logger(
            LogLevel::Debug,
            &format!(
                "FCC: Sync notification timeout reached ({:.1} seconds) - joining multicast",
                timeout_ms as f64 / 1000.0
            ),
        );
    } else {
        logger(LogLevel::Debug, "FCC: Sync notification received - joining multicast");
    }
    set_state(&mut fcc, FccState::McastRequested, "Sync notification");
    true
}

/// fcc_fallback_to_multicast: mark mcast active, stop the server stream and
/// hand over to multicast.
async fn fallback_to_multicast(
    fcc_shared: &SharedFcc,
    signal_sock: &TokioUdpSocket,
    server: &mut SocketAddr,
    reason: &str,
) {
    let (term_needed, server_now, fcc_type, mcast_v4) = {
        let mut fcc = fcc_shared.lock().unwrap();
        set_state(&mut fcc, FccState::McastActive, reason);
        (
            !fcc.term_sent,
            fcc.server,
            fcc.fcc_type,
            mcast_ipv4(fcc.mcast_group),
        )
    };
    if term_needed {
        if let (Some(srv), Some(gv4)) = (server_now.or(Some(*server)), mcast_v4) {
            if send_term_packet(fcc_type, gv4, signal_sock, srv, 0, reason).await {
                let mut fcc = fcc_shared.lock().unwrap();
                fcc.term_sent = true;
            }
        }
    }
}

/// Whether the connection has been aborted (client disconnect).
fn conn_aborted(conn_arc: &Arc<Mutex<Connection>>) -> bool {
    match conn_arc.lock() {
        Ok(c) => c.aborted,
        Err(_) => true,
    }
}

enum DispatchOutcome {
    Redirect,
    Sync,
    Completed,
    Fallback,
    Aborted,
}

/// The FCC async session task (port of the C fcc session state machine).
/// Returns when the session ends: 0 = multicast took over (stream continues),
/// 1 = aborted/error.
pub async fn fcc_session_run(
    conn_arc: Arc<Mutex<Connection>>,
    ifname: Option<String>,
    ifname_fcc: Option<String>,
    fcc_shared: SharedFcc,
    mut deliver: DeliverFn,
    switch_tx: tokio::sync::mpsc::UnboundedSender<McastKey>,
    mut mcast_first_seq_rx: UnboundedReceiver<u16>,
    aborted: Arc<AtomicBool>,
) -> i32 {
    let cfg = config::config();

    let fcc_type = {
        let mut fcc = fcc_shared.lock().unwrap();
        if fcc.mcast_group.is_none() || fcc.server.is_none() {
            return 1;
        }
        // Signal the client status from here on.
        status::status_update_client_state(fcc.status_index, ClientState::FccInit);
        fcc.fcc_type
    };

    // ── Create sockets (fcc_initialize_and_request socket phase) ─────
    let ifname_ref = crate::utils::get_upstream_interface_for_fcc(ifname.as_deref(), ifname_fcc.as_deref());
    let huawei = fcc_type == FccType::Huawei;
    let bound = if huawei {
        // Huawei binds media/port and signal/port+1 as a pair.
        bind_fcc_sockets(&cfg, ifname_ref.as_deref(), 1).await
    } else {
        bind_fcc_sockets(&cfg, ifname_ref.as_deref(), 0).await
    };
    let (media_sock, signal_sock_opt, local_media_port) = match bound {
        Some(b) => b,
        None => {
            logger(LogLevel::Error, "FCC: failed to bind media/signal socket(s)");
            let mut fcc = fcc_shared.lock().unwrap();
            set_state(&mut fcc, FccState::Error, "Bind failed");
            return 1;
        }
    };

    {
        let mut fcc = fcc_shared.lock().unwrap();
        fcc.client_media_port = local_media_port;
    }
    let (signal_sock, media_sock_for_recv): (TokioUdpSocket, Option<TokioUdpSocket>) =
        match signal_sock_opt {
            Some(signal) => {
                logger(
                    LogLevel::Debug,
                    &format!(
                        "FCC: Bound media socket to port {local_media_port}, signal socket to port {}",
                        local_media_port + 1
                    ),
                );
                (signal, Some(media_sock))
            }
            None => (media_sock, None),
        };

    // ── Request/redirect loop with the full receive state machine ────
    let mut server = fcc_shared.lock().unwrap().server.unwrap();
    for _ in 0..=FCC_MAX_REDIRECTS {
        if send_request(&fcc_shared, &signal_sock, server).await.is_err() {
            fallback_to_multicast(&fcc_shared, &signal_sock, &mut server, "Request failed").await;
            notify_switch(&fcc_shared, &switch_tx);
            return 0;
        }

        let outcome = recv_loop(
            fcc_shared.clone(),
            &signal_sock,
            media_sock_for_recv.as_ref(),
            &mut server,
            &mut deliver,
            &conn_arc,
            &aborted,
            &mut mcast_first_seq_rx,
        )
        .await;

        match outcome {
            DispatchOutcome::Redirect => continue, // repeat the request
            DispatchOutcome::Sync | DispatchOutcome::Fallback => {
                notify_switch(&fcc_shared, &switch_tx);
                return 0;
            }
            DispatchOutcome::Completed => return 0,
            DispatchOutcome::Aborted => {
                let (term_needed, srv, fcc_type, mcast_v4) = {
                    let mut fcc = fcc_shared.lock().unwrap();
                    let needed = !fcc.term_sent;
                    fcc.state = FccState::McastActive;
                    (
                        needed,
                        fcc.server,
                        fcc.fcc_type,
                        mcast_ipv4(fcc.mcast_group),
                    )
                };
                if term_needed {
                    if let (Some(srv), Some(gv4)) = (srv, mcast_v4) {
                        let _ =
                            send_term_packet(fcc_type, gv4, &signal_sock, srv, 0, "client disconnect").await;
                    }
                }
                return 1;
            }
        }
    }
    logger(
        LogLevel::Warn,
        "FCC: too many redirects, falling back to multicast",
    );
    fallback_to_multicast(&fcc_shared, &signal_sock, &mut server, "Redirect loop").await;
    notify_switch(&fcc_shared, &switch_tx);
    0
}

fn notify_switch(fcc_shared: &SharedFcc, switch_tx: &tokio::sync::mpsc::UnboundedSender<McastKey>) {
    let key = {
        let fcc = fcc_shared.lock().unwrap();
        fcc.mcast_group.map(|g| McastKey {
            group: g,
            source: None,
            fec_port: 0,
            ifname: None,
        })
    };
    if let Some(key) = key {
        let _ = switch_tx.send(key);
    }
}

async fn send_request(
    fcc_shared: &SharedFcc,
    signal_sock: &TokioUdpSocket,
    server: SocketAddr,
) -> Result<(), ()> {
    let (fcc_type, mcast_group, mcast_port, client_port) = {
        let mut fcc = fcc_shared.lock().unwrap();
        let group = match fcc.mcast_group {
            Some(SocketAddr::V4(v4)) => *v4.ip(),
            _ => return Err(()),
        };
        fcc.state = FccState::Requested;
        (
            fcc.fcc_type,
            group,
            fcc.mcast_group.unwrap().port(),
            fcc.client_media_port,
        )
    };
    let local_ip = crate::utils::get_local_ip_for_fcc(None, None);
    let (pk, name): (Vec<u8>, &'static str) = match fcc_type {
        FccType::Huawei => {
            if local_ip == 0 {
                logger(LogLevel::Error, "FCC (Huawei): Cannot determine local IP for request");
                return Err(());
            }
            (
                build_fcc_request_pk_huawei(mcast_group, local_ip, client_port).to_vec(),
                "FMT 5",
            )
        }
        FccType::Telecom => (
            build_fcc_request_pk_telecom(mcast_group, mcast_port, client_port).to_vec(),
            "FMT 2",
        ),
    };
    if sendto_triple(signal_sock, &pk, server).await {
        logger(
            LogLevel::Debug,
            &format!("FCC: Request ({name}) sent to server {server}"),
        );
        let mut fcc = fcc_shared.lock().unwrap();
        fcc.last_data_time = get_time_ms();
        set_state(&mut fcc, FccState::Requested, "Request sent");
        Ok(())
    } else {
        logger(LogLevel::Error, &format!("FCC: Unable to send request message ({name})"));
        Err(())
    }
}

/// The receive + tick state machine until sync/fallback/complete
/// (fcc_handle_socket_event + fcc_session_tick).
async fn recv_loop(
    fcc_shared: SharedFcc,
    signal_sock: &TokioUdpSocket,
    media_sock: Option<&TokioUdpSocket>,
    server: &mut SocketAddr,
    deliver: &mut DeliverFn,
    conn_arc: &Arc<Mutex<Connection>>,
    aborted: &Arc<AtomicBool>,
    mcast_first_seq_rx: &mut UnboundedReceiver<u16>,
) -> DispatchOutcome {
    let mut rbuf_signal = vec![0u8; 2048];
    let mut rbuf_media = vec![0u8; 2048];
    loop {
        if aborted.load(Ordering::SeqCst) || conn_aborted(conn_arc) {
            return DispatchOutcome::Aborted;
        }
        let now = get_time_ms();

        // ── Session tick (fcc_session_tick) ─────────────────────────
        {
            let mut fcc = fcc_shared.lock().unwrap();
            let elapsed = now - fcc.last_data_time;
            match fcc.state {
                FccState::McastActive => {
                    // Multicast took over; the transition buffer flushes on the
                    // delivery side. This task can stop.
                    return DispatchOutcome::Completed;
                }
                FccState::Requested | FccState::UnicastPending => {
                    if elapsed >= FCC_TIMEOUT_SIGNALING_MS {
                        if fcc.state == FccState::Requested {
                            logger(
                                LogLevel::Warn,
                                &format!(
                                    "FCC: Server response timeout ({FCC_TIMEOUT_SIGNALING_MS} ms) from {server}, falling back to multicast"
                                ),
                            );
                        } else {
                            logger(
                                LogLevel::Warn,
                                &format!(
                                    "FCC: Server accepted but no unicast arrived within {FCC_TIMEOUT_SIGNALING_MS} ms, falling back to multicast"
                                ),
                            );
                        }
                        return DispatchOutcome::Fallback;
                    }
                }
                FccState::UnicastActive | FccState::McastRequested => {
                    if fcc.state == FccState::McastRequested && fcc.term_sent {
                        let idle_since = fcc.last_unicast_time.max(fcc.term_sent_time);
                        if now - idle_since >= FCC_TIMEOUT_UNICAST_TAIL_MS {
                            logger(
                                LogLevel::Info,
                                "FCC: Switching to multicast stream (Unicast tail timeout)",
                            );
                            set_state(&mut fcc, FccState::McastActive, "Unicast tail timeout");
                            return DispatchOutcome::Completed;
                        }
                    }
                    if fcc.state == FccState::UnicastActive && elapsed >= FCC_TIMEOUT_UNICAST_MS {
                        logger(
                            LogLevel::Warn,
                            &format!(
                                "FCC: Unicast stream interrupted ({:.1} seconds), falling back to multicast",
                                FCC_TIMEOUT_UNICAST_MS as f64 / 1000.0
                            ),
                        );
                        return DispatchOutcome::Fallback;
                    }
                    if fcc.state == FccState::UnicastActive && fcc.unicast_start_time > 0 {
                        if now - fcc.unicast_start_time >= FCC_TIMEOUT_SYNC_WAIT_MS {
                            if handle_sync_notification(&fcc_shared, FCC_TIMEOUT_SYNC_WAIT_MS) {
                                return DispatchOutcome::Sync;
                            }
                        }
                    }
                }
                FccState::Init | FccState::Error => {}
            }
        }

        // ── Termination message trigger from the multicast path ──────
        while let Ok(seqn) = mcast_first_seq_rx.try_recv() {
            let pending_send = {
                let mut fcc = fcc_shared.lock().unwrap();
                if fcc.term_sent {
                    None
                } else {
                    fcc.term_seqn = seqn;
                    let gv4 = match mcast_ipv4(fcc.mcast_group) {
                        Some(v) => v,
                        None => continue,
                    };
                    let pk = match fcc.fcc_type {
                        FccType::Huawei => build_fcc_term_pk_huawei(gv4, fcc.term_seqn.wrapping_add(2)),
                        FccType::Telecom => {
                            build_fcc_term_pk_telecom(gv4, fcc.term_seqn.wrapping_add(2))
                        }
                    };
                    let target = fcc.server.unwrap_or(*server);
                    Some((pk, target))
                }
            };
            if let Some((pk, target)) = pending_send {
                let _ = sendto_triple(signal_sock, &pk, target).await;
                let mut fcc = fcc_shared.lock().unwrap();
                fcc.term_sent = true;
                fcc.term_sent_time = get_time_ms();
                logger(
                    LogLevel::Debug,
                    &format!("FCC: Normal termination message sent, term_seqn={} (+2)", fcc.term_seqn),
                );
                break;
            }
        }

        // ── Receive from either socket ───────────────────────────────
        tokio::select! {
            r = signal_sock.recv_from(&mut rbuf_signal) => {
                let (n, peer) = match r {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if let Err(outcome) = process_datagram(
                    fcc_shared.clone(), signal_sock, media_sock, server,
                    deliver, &rbuf_signal[..n], peer,
                ).await {
                    return outcome;
                }
            }
            r = async {
                match media_sock {
                    Some(s) => s.recv_from(&mut rbuf_media).await,
                    None => std::future::pending().await,
                }
            } => {
                let (n, peer) = match r {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if let Err(outcome) = process_datagram(
                    fcc_shared.clone(), signal_sock, media_sock, server,
                    deliver, &rbuf_media[..n], peer,
                ).await {
                    return outcome;
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {
                // Loop back for the tick / termination triggers
            }
        }
    }
}

/// Handle one received datagram (fcc_handle_socket_event body).
/// Returns Err(DispatchOutcome) when the outer loop must exit.
async fn process_datagram(
    fcc_shared: SharedFcc,
    _signal_sock: &TokioUdpSocket,
    _media_sock: Option<&TokioUdpSocket>,
    _server: &mut SocketAddr,
    deliver: &mut DeliverFn,
    data: &[u8],
    peer: SocketAddr,
) -> Result<(), DispatchOutcome> {
    {
        let mut fcc = fcc_shared.lock().unwrap();
        fcc.last_data_time = get_time_ms();
        // Verify the packet comes from the expected FCC server
        if fcc.verify_server_ip && peer.ip() != fcc.server.map(|s| s.ip()).unwrap_or(peer.ip()) {
            return Ok(());
        }
    }

    if is_rtcp_packet(data) {
        // RTCP control message from the FCC server
        let is_huawei = {
            let fcc = fcc_shared.lock().unwrap();
            fcc.fcc_type == FccType::Huawei
        };
        let mut server_copy = fcc_shared.lock().unwrap().server.unwrap_or(peer);
        let result = if is_huawei {
            huawei_handle_response(&fcc_shared, _signal_sock, _media_sock, &mut server_copy, data).await
        } else {
            telecom_handle_response(&fcc_shared, _signal_sock, &mut server_copy, data).await
        };
        // Keep any server redirect applied by the handler
        fcc_shared.lock().unwrap().server = Some(server_copy);
        match result {
            Ok(true) => return Err(DispatchOutcome::Redirect),
            Ok(false) => {}
            Err(()) => return Err(DispatchOutcome::Fallback),
        }
    } else {
        // RTP media packet from the FCC unicast stream (fcc_handle_unicast_media)
        let (payload, seqn, is_fec) = {
            match crate::rtp_payload::rtp_get_seqn(data) {
                Some(seqn) => match crate::rtp_payload::rtp_get_payload(data) {
                    Ok((kind, pr)) => (
                        data[pr.start..pr.end].to_vec(),
                        Some(seqn),
                        kind == crate::rtp_payload::RTP_RET_FEC,
                    ),
                    Err(_) => return Ok(()),
                },
                None => (data.to_vec(), None, false),
            }
        };

        {
            let mut fcc = fcc_shared.lock().unwrap();
            if matches!(fcc.state, FccState::McastActive | FccState::Error) {
                return Ok(());
            }
            if fcc.state == FccState::UnicastPending {
                set_state(&mut fcc, FccState::UnicastActive, "First unicast packet received");
                logger(LogLevel::Info, "FCC: Unicast stream started successfully");
            }
            // Track the highest received media sequence (FEC packets are
            // numbered separately from the media).
            if let Some(seqn) = seqn {
                if !is_fec
                    && (!fcc.unicast_max_seq_valid
                        || (seqn.wrapping_sub(fcc.unicast_max_seq) as i16) > 0)
                {
                    fcc.unicast_max_seq = seqn;
                    fcc.unicast_max_seq_valid = true;
                }
            }
            fcc.last_unicast_time = get_time_ms();
        }

        deliver(&payload, StreamMediaOrigin::FccUnicast);

        let done = {
            let fcc = fcc_shared.lock().unwrap();
            fcc.unicast_reached_term()
        };
        if done {
            let mut fcc = fcc_shared.lock().unwrap();
            logger(
                LogLevel::Info,
                "FCC: Switching to multicast stream (Reached termination sequence)",
            );
            set_state(&mut fcc, FccState::McastActive, "Reached termination sequence");
            return Err(DispatchOutcome::Completed);
        }
    }
    Ok(())
}
