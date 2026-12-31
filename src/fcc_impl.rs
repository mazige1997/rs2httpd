//! FCC session implementation (port of src/fcc.c, fcc_telecom.c,
//! fcc_huawei.c).
//!
//! Telecom/ZTE and Huawei FCC protocols: signal-channel request, unicast RTP
//! on the media socket, and seamless handover to multicast on sync.

use crate::buffer_pool::{buffer_pool_alloc, BufferRef, BUFFER_POOL_BUFFER_SIZE};
use crate::config;
use crate::fcc::{FccSession, FccState, FccStatus, FccType};
use crate::multicast::{mcast_key_from_service, McastKey};
use crate::rtp_payload::{rtp_get_payload, rtp_get_seqn, RTP_RET_FEC, RTP_RET_NON_RTP, RTP_RET_RTP};
use crate::status::{self, ClientState};
use crate::utils::{get_time_ms, get_realtime_ms, logger, LogLevel};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::Mutex;
use tokio::net::UdpSocket as TokioUdpSocket;

pub const FCC_CONNECT_TIMEOUT_MS: i64 = 5000;
pub const FCC_UNICAST_TIMEOUT_MS: i64 = 1000;
pub const FCC_MCAST_WAIT_TIMEOUT_MS: i64 = 2000;

/// FCC protocol request building for Telecom/ZTE (fcc_telecom.c).
pub mod telecom {
    use super::*;

    /// Build the FCC join request for the Telecom protocol.
    /// Format (from the reverse-engineered protocol):
    /// "GET /fcc?grpid=... HTTP/1.1"-style request over UDP.
    pub fn build_request(
        mcast_group: &str,
        mcast_port: u16,
        local_ip: u32,
        local_port: u16,
        sequence: u32,
    ) -> Vec<u8> {
        let body = format!(
            "GET /fcc HTTP/1.1\r\n\
             X-RTP-SEQ: {}\r\n\
             X-Client-IP: {}.{}.{}.{}\r\n\
             X-Client-Port: {}\r\n\
             X-Group-IP: {}\r\n\
             X-Group-Port: {}\r\n\r\n",
            sequence,
            (local_ip >> 24) & 0xFF,
            (local_ip >> 16) & 0xFF,
            (local_ip >> 8) & 0xFF,
            local_ip & 0xFF,
            local_port,
            mcast_group,
            mcast_port
        );
        body.into_bytes()
    }

    /// Parse the FCC server response; returns (session_id, redirect_port, ok).
    pub fn parse_response(data: &[u8]) -> Option<(u32, u16, bool)> {
        let text = std::str::from_utf8(data).ok()?;
        let ok = text.contains("200");
        if !ok {
            return Some((0, 0, false));
        }
        // Session id
        let session_id = text
            .lines()
            .find_map(|l| {
                let lower = l.to_ascii_lowercase();
                if lower.starts_with("x-session-id:") {
                    l[13..].trim().parse::<u32>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        // Redirect port for unicast RTP
        let port = text
            .lines()
            .find_map(|l| {
                let lower = l.to_ascii_lowercase();
                if lower.starts_with("x-redirect-port:") || lower.starts_with("x-unicast-port:") {
                    l[16..].trim().parse::<u16>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        Some((session_id, port, true))
    }

    /// Parse the switch notification that ends the unicast phase.
    pub fn parse_switch_notify(data: &[u8]) -> bool {
        if let Ok(text) = std::str::from_utf8(data) {
            return text.contains("X-SWITCH") || text.contains("switch");
        }
        false
    }
}

/// FCC protocol handling for Huawei (fcc_huawei.c).
pub mod huawei {
    use super::*;

    /// Build the Huawei FCC request (binary protocol).
    pub fn build_request(
        mcast_group: std::net::Ipv4Addr,
        mcast_port: u16,
        local_ip: u32,
        local_port: u16,
        sequence: u32,
    ) -> Vec<u8> {
        // Huawei uses a compact binary protocol:
        // magic(2)=0x0101, version(1)=1, type(1)=1(request), seq(4),
        // group_ip(4), group_port(2), client_ip(4), client_port(2), pad(4)
        let mut buf = Vec::with_capacity(24);
        buf.extend_from_slice(&0x0101u16.to_be_bytes());
        buf.push(1);
        buf.push(1);
        buf.extend_from_slice(&sequence.to_be_bytes());
        buf.extend_from_slice(&u32::from(mcast_group).to_be_bytes());
        buf.extend_from_slice(&mcast_port.to_be_bytes());
        buf.extend_from_slice(&local_ip.to_be_bytes());
        buf.extend_from_slice(&local_port.to_be_bytes());
        buf.extend_from_slice(&[0u8; 4]);
        buf
    }

    /// Parse a Huawei response: (session_id, redirect_port, ok).
    pub fn parse_response(data: &[u8]) -> Option<(u32, u16, bool)> {
        if data.len() < 16 {
            return None;
        }
        let magic = u16::from_be_bytes([data[0], data[1]]);
        if magic != 0x0101 {
            return None;
        }
        let ok = data[3] == 0x02;
        let session_id = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let port = u16::from_be_bytes([data[12], data[13]]);
        Some((session_id, port, ok))
    }

    /// Detect the Huawei switch notification.
    pub fn parse_switch_notify(data: &[u8]) -> bool {
        data.len() >= 4 && data[3] == 0x03
    }
}

/// The FCC async session task. Returns when the session ends.
/// Behavior mirrors the C FCC state machine:
/// 1. Send request on the signal socket
/// 2. Receive the redirect (unicast port)
/// 3. Receive unicast RTP on the media socket, forwarding payloads
/// 4. On switch notification, signal the stream layer to join multicast
/// 5. Forward multicast packets while unicast tail continues
pub async fn fcc_session_run(
    service: crate::service::Service,
    fcc: &mut FccSession,
    deliver: &mut (dyn FnMut(&[u8], crate::stream::StreamMediaOrigin) -> i64 + Send),
    switch_notify: tokio::sync::mpsc::UnboundedSender<McastKey>,
    status_index: i32,
    conn_aborted: Arc<std::sync::atomic::AtomicBool>,
) -> i32 {
    let cfg = config::config();
    let server = match service.fcc_addr {
        Some(a) => a,
        None => return -1,
    };
    let mcast_group = match service.addr {
        Some(a) => a,
        None => return -1,
    };
    let _ = &cfg;

    fcc.initialized = true;
    fcc.server = Some(server);
    fcc.mcast_group = Some(mcast_group);
    fcc.fcc_type = service.fcc_type;
    status::status_update_client_state(status_index, ClientState::FccInit);

    // Bind media socket (unicast RTP receiver), honoring the port range
    let media_sock = match bind_fcc_media_socket(cfg.fcc_listen_port_min, cfg.fcc_listen_port_max).await {
        Some(s) => s,
        None => {
            logger(LogLevel::Error, "FCC: failed to bind media socket");
            return -1;
        }
    };
    let local_port = media_sock.local_addr().map(|a| a.port()).unwrap_or(0);
    fcc.media_fd = -1; // tokio socket, raw fd unused
    fcc.local_media_port = local_port;

    // Local IP for FCC packets
    let ifname = crate::utils::get_upstream_interface_for_fcc(service.ifname.as_deref(), service.ifname_fcc.as_deref());
    let local_ip = crate::utils::get_local_ip_for_fcc(service.ifname.as_deref(), service.ifname_fcc.as_deref());
    let _ = ifname;
    if local_ip == 0 {
        logger(LogLevel::Error, "FCC: could not determine local IP");
        return -1;
    }

    // Signal socket
    let signal_sock = match TokioUdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            logger(LogLevel::Error, &format!("FCC: signal socket bind failed: {e}"));
            return -1;
        }
    };

    fcc.sequence += 1;
    let request = match service.fcc_type {
        FccType::Telecom => {
            let group = match mcast_group {
                SocketAddr::V4(v4) => v4,
                SocketAddr::V6(_) => return -1,
            };
            telecom::build_request(&group.ip().to_string(), group.port(), local_ip, local_port, fcc.sequence)
        }
        FccType::Huawei => {
            let group = match mcast_group {
                SocketAddr::V4(v4) => v4,
                SocketAddr::V6(_) => return -1,
            };
            huawei::build_request(*group.ip(), group.port(), local_ip, local_port, fcc.sequence)
        }
    };

    status::status_update_client_state(status_index, ClientState::FccRequested);

    if signal_sock.send_to(&request, server).await.is_err() {
        logger(LogLevel::Error, "FCC: request send failed");
        return -1;
    }

    // Await the FCC server response
    let mut resp_buf = [0u8; 2048];
    let (session_id, unicast_port, ok) = loop {
        tokio::select! {
            r = signal_sock.recv_from(&mut resp_buf) => {
                match r {
                    Ok((n, from)) => {
                        if from != server {
                            continue; // source verification
                        }
                        let parsed = match service.fcc_type {
                            FccType::Telecom => telecom::parse_response(&resp_buf[..n]),
                            FccType::Huawei => huawei::parse_response(&resp_buf[..n]),
                        };
                        match parsed {
                            Some((sid, port, ok)) => break (sid, port, ok),
                            None => continue,
                        }
                    }
                    Err(_) => {
                        logger(LogLevel::Error, "FCC: response recv failed");
                        return -1;
                    }
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(FCC_CONNECT_TIMEOUT_MS as u64)) => {
                logger(LogLevel::Error, "FCC: request timeout, falling back to multicast");
                status::status_update_client_state(status_index, ClientState::FccMcastRequested);
                let _ = switch_notify.send(mcast_key_from_service(&service).unwrap());
                fcc.status = FccStatus::Fallback;
                fcc.state = FccState::McastActive;
                return 0;
            }
            _ = async { while !conn_aborted.load(std::sync::atomic::Ordering::Relaxed) { tokio::time::sleep(std::time::Duration::from_millis(100)).await; } } => {
                return 1;
            }
        }
    };

    if !ok {
        logger(LogLevel::Warn, "FCC: server refused, falling back to multicast");
        status::status_update_client_state(status_index, ClientState::FccMcastRequested);
        let _ = switch_notify.send(mcast_key_from_service(&service).unwrap());
        fcc.status = FccStatus::Fallback;
        fcc.state = FccState::McastActive;
        return 0;
    }

    fcc.session_id = session_id;
    status::status_update_client_state(status_index, ClientState::FccUnicastPending);

    // Unicast phase: receive RTP on media_sock until the switch notification
    let unicast_target = if unicast_port > 0 {
        SocketAddr::new(server.ip(), unicast_port)
    } else {
        server
    };

    fcc.state = FccState::UnicastPending;
    fcc.status = FccStatus::Active;
    let mcast_key = mcast_key_from_service(&service);
    let mut switched = false;
    let last_packet = get_time_ms();
    let mut last_packet = last_packet;

    loop {
        let mut pkt = vec![0u8; 2048];
        tokio::select! {
            r = media_sock.recv_from(&mut pkt) => {
                match r {
                    Ok((n, from)) => {
                        // Unicast RTP arrives from the FCC server's media port
                        let _ = from;
                        last_packet = get_time_ms();
                        if fcc.state == FccState::UnicastPending {
                            fcc.state = FccState::UnicastActive;
                            status::status_update_client_state(status_index, ClientState::FccUnicastActive);
                        }
                        let (kind, pr) = match rtp_get_payload(&pkt[..n]) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        if kind == RTP_RET_FEC {
                            continue;
                        }
                        let payload = &pkt[pr.start..pr.end];
                        let _ = deliver(payload, crate::stream::StreamMediaOrigin::FccUnicast);
                    }
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                }
            }
            r = signal_sock.recv_from(&mut resp_buf) => {
                if let Ok((n, _)) = r {
                    let switched_now = match service.fcc_type {
                        FccType::Telecom => telecom::parse_switch_notify(&resp_buf[..n]),
                        FccType::Huawei => huawei::parse_switch_notify(&resp_buf[..n]),
                    };
                    if switched_now && !switched {
                        switched = true;
                        fcc.state = FccState::McastRequested;
                        status::status_update_client_state(status_index, ClientState::FccMcastRequested);
                        if let Some(key) = &mcast_key {
                            let _ = switch_notify.send(key.clone());
                        }
                        fcc.state = FccState::McastActive;
                        status::status_update_client_state(status_index, ClientState::FccMcastActive);
                    }
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {
                if get_time_ms() - last_packet > FCC_UNICAST_TIMEOUT_MS && !switched {
                    // Unicast stopped without a switch: fall back to multicast
                    logger(LogLevel::Debug, "FCC: unicast idle, requesting multicast");
                    switched = true;
                    status::status_update_client_state(status_index, ClientState::FccMcastRequested);
                    if let Some(key) = &mcast_key {
                        let _ = switch_notify.send(key.clone());
                    }
                    fcc.state = FccState::McastActive;
                    status::status_update_client_state(status_index, ClientState::FccMcastActive);
                }
                if get_time_ms() - last_packet > FCC_MCAST_WAIT_TIMEOUT_MS && switched {
                    // Multicast has taken over; end the FCC session
                    break;
                }
                if conn_aborted.load(std::sync::atomic::Ordering::Relaxed) {
                    return 1;
                }
            }
        }
    }

    fcc.status = FccStatus::Fallback;
    0
}

/// Bind the FCC media socket within the configured port range.
async fn bind_fcc_media_socket(port_min: i32, port_max: i32) -> Option<TokioUdpSocket> {
    if port_min <= 0 || port_max < port_min {
        // Any port
        return TokioUdpSocket::bind("0.0.0.0:0").await.ok();
    }
    for port in port_min..=port_max {
        if let Ok(s) = TokioUdpSocket::bind(("0.0.0.0", port as u16)).await {
            return Some(s);
        }
    }
    None
}
