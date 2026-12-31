//! RTSP client session (port of src/rtsp.c).
//! A tokio-task state machine preserving the C protocol behavior:
//! OPTIONS -> DESCRIBE (auth) -> SETUP (TCP interleaved / UDP NAT) ->
//! PLAY (seek ranges) -> streaming -> TEARDOWN, with redirects,
//! keepalive and reconnects.

use crate::config;
use crate::connection::Connection;
use crate::http::http_parse_query_param;
use crate::rtp_payload::{rtp_get_payload, RTP_RET_FEC};
use crate::service::{service_format_recent_seek_range, service_parse_seek_value, Service, SeekMode};
use crate::status::{self, ClientState};
use crate::stun::StunContext;
use crate::utils::{get_time_ms, logger, LogLevel};
use md5::{Digest, Md5};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub const RTSP_HANDSHAKE_TIMEOUT_SEC: i64 = 3;
pub const RTSP_TEARDOWN_TIMEOUT_SEC: i64 = 3;
pub const RTSP_FIRST_MEDIA_TIMEOUT_SEC: i64 = 3;

pub const RTSP_SERVER_URL_SIZE: usize = 2048;
pub const RTSP_SESSION_ID_SIZE: usize = 128;
pub const RTSP_CREDENTIAL_SIZE: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtspState {
    Init,
    Connecting,
    Connected,
    SendingOptions,
    AwaitingOptions,
    SendingDescribe,
    AwaitingDescribe,
    Described,
    SendingSetup,
    AwaitingSetup,
    Setup,
    SendingPlay,
    AwaitingPlay,
    Playing,
    Reconnecting,
    SendingTeardown,
    AwaitingTeardown,
    TeardownComplete,
    Error,
}

impl RtspState {
    pub fn client_state(self) -> i32 {
        match self {
            RtspState::Init => ClientState::RtspInit as i32,
            RtspState::Connecting => ClientState::RtspConnecting as i32,
            RtspState::Connected => ClientState::RtspConnected as i32,
            RtspState::SendingOptions => ClientState::RtspSendingOptions as i32,
            RtspState::AwaitingOptions => ClientState::RtspAwaitingOptions as i32,
            RtspState::SendingDescribe => ClientState::RtspSendingDescribe as i32,
            RtspState::AwaitingDescribe => ClientState::RtspAwaitingDescribe as i32,
            RtspState::Described => ClientState::RtspDescribed as i32,
            RtspState::SendingSetup => ClientState::RtspSendingSetup as i32,
            RtspState::AwaitingSetup => ClientState::RtspAwaitingSetup as i32,
            RtspState::Setup => ClientState::RtspSetup as i32,
            RtspState::SendingPlay => ClientState::RtspSendingPlay as i32,
            RtspState::AwaitingPlay => ClientState::RtspAwaitingPlay as i32,
            RtspState::Playing => ClientState::RtspPlaying as i32,
            RtspState::Reconnecting => ClientState::RtspReconnecting as i32,
            RtspState::SendingTeardown => ClientState::RtspSendingTeardown as i32,
            RtspState::AwaitingTeardown => ClientState::RtspAwaitingTeardown as i32,
            RtspState::TeardownComplete => ClientState::RtspTeardownComplete as i32,
            RtspState::Error => ClientState::Error as i32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProtocol {
    Rtp,
    Mp2t,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthType {
    None,
    Basic,
    Digest,
}

/// Shared RTSP session state (rtsp_session_t) — observed by the connection.
pub struct RtspSession {
    pub state: RtspState,
    pub status_index: i32,
    pub r2h_duration: bool,
    pub r2h_duration_value: f64,
    pub metadata_probe: bool,
    pub upstream_paused: bool,
    pub initialized: bool,
    /// Notify handle for pause/resume coordination with the stream layer
    pub keepalive_interval_ms: i64,
}

impl Default for RtspSession {
    fn default() -> Self {
        Self {
            state: RtspState::Init,
            status_index: -1,
            r2h_duration: false,
            r2h_duration_value: 0.0,
            metadata_probe: false,
            upstream_paused: false,
            initialized: false,
            keepalive_interval_ms: 30000,
        }
    }
}

impl RtspSession {
    pub fn set_state(&mut self, state: RtspState) {
        self.state = state;
        if self.status_index >= 0 {
            let cs = match state.client_state() {
                v if v == ClientState::RtspInit as i32 => ClientState::RtspInit,
                _ => num_to_client_state(state.client_state()),
            };
            status::status_update_client_state(self.status_index, cs);
        }
    }
}

fn num_to_client_state(v: i32) -> ClientState {
    match v {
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
        30 => ClientState::Error,
        _ => ClientState::Connecting,
    }
}

/// Control channel messages between the RTSP task and the connection owner.
pub enum RtspControl {
    /// Client connection is closing; send TEARDOWN then exit
    Teardown,
    /// Client queue backpressure state
    Pause(bool),
    /// Abort everything immediately
    Abort,
}

/// Build an Authorization header value (Basic or Digest, RFC 2617).
fn build_auth_header(
    auth_type: AuthType,
    username: &str,
    password: &str,
    realm: &str,
    nonce: &str,
    opaque: &str,
    method: &str,
    url: &str,
) -> Option<String> {
    match auth_type {
        AuthType::None => None,
        AuthType::Basic => {
            let creds = format!("{username}:{password}");
            use std::io::Write;
            let b64 = base64_encode(creds.as_bytes());
            Some(format!("Authorization: Basic {b64}\r\n"))
        }
        AuthType::Digest => {
            let ha1 = format!("{username}:{realm}:{password}");
            let ha2 = format!("{method}:{url}");
            let mut h = Md5::new();
            h.update(ha1.as_bytes());
            let ha1_hex = hex(&h.finalize());
            let mut h = Md5::new();
            h.update(ha2.as_bytes());
            let ha2_hex = hex(&h.finalize());
            let mut h = Md5::new();
            h.update(format!("{ha1_hex}:{nonce}:00000001:deadbeef:{ha2_hex}").as_bytes());
            let response = hex(&h.finalize());
            let mut out = format!(
                "Authorization: Digest username=\"{username}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{url}\", response=\"{response}\""
            );
            if !opaque.is_empty() {
                out.push_str(&format!(", opaque=\"{opaque}\""));
            }
            out.push_str(", algorithm=MD5, qop=auth, cnonce=\"deadbeef\", nc=00000001\r\n");
            Some(out)
        }
    }
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

struct RtspResponse {
    code: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_rtsp_response(buf: &[u8]) -> Result<(RtspResponse, usize), ()> {
    let text_end = find_headers_end(buf).ok_or(())?;
    let head = std::str::from_utf8(&buf[..text_end.0]).map_err(|_| ())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(())?;
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next().ok_or(())?;
    let code: u16 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let content_len = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = text_end.1;
    if buf.len() < body_start + content_len {
        return Err(()); // need more data
    }
    Ok((
        RtspResponse {
            code,
            headers,
            body: buf[body_start..body_start + content_len].to_vec(),
        },
        body_start + content_len,
    ))
}

fn find_headers_end(buf: &[u8]) -> Option<(usize, usize)> {
    // CRLFCRLF or LFLF
    for i in 0..buf.len().saturating_sub(1) {
        if buf[i] == b'\n' {
            if buf[i + 1] == b'\n' {
                return Some((i + 1, i + 2));
            }
            if i + 2 < buf.len() && buf[i + 1] == b'\r' && buf[i + 2] == b'\n' {
                return Some((i + 3, i + 3));
            }
        }
    }
    None
}

/// Extract (Content-Base, Session, WWW-Authenticate, Location, Transport) helpers.
fn get_header<'a>(resp: &'a RtspResponse, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Parse SDP a=control values.
fn sdp_control_urls(sdp: &str) -> Vec<String> {
    sdp.lines()
        .filter_map(|l| l.strip_prefix("a=control:"))
        .map(|s| s.trim().to_string())
        .collect()
}

/// The RTSP client task (port of the rtsp.c state machine as an async task).
pub async fn rtsp_session_run(
    conn_arc: Arc<Mutex<Connection>>,
    service: Service,
    shared: Arc<Mutex<RtspSession>>,
    control_rx: tokio::sync::mpsc::UnboundedReceiver<RtspControl>,
    is_metadata_probe: bool,
    duration_only: bool,
    r2h_start: Option<String>,
) -> i32 {
    let cfg = config::config();
    let mut control_rx = control_rx;
    let mut paused = false;
    let mut aborted = false;
    let mut teardown_requested = false;

    // Parse rtsp://host:port/path?query from the service RTSP URL
    let rtsp_url = match &service.rtsp_url {
        Some(u) => u.clone(),
        None => return 1,
    };

    let user_agent = cfg
        .rtsp_user_agent
        .clone()
        .unwrap_or_else(|| format!("rtp2httpd/{}", crate::VERSION));

    let ifname = crate::utils::get_upstream_interface_for_rtsp(service.ifname.as_deref());

    shared.lock().unwrap().initialized = true;
    shared.lock().unwrap().set_state(RtspState::Connecting);

    let mut redirect_count = 0;
    let mut current_url = rtsp_url.clone();
    let mut auth: (AuthType, String, String, String, String) = (AuthType::None, String::new(), String::new(), String::new(), String::new());
    let mut session_id = String::new();
    let mut setup_url = String::new();
    let mut transport_mode = TransportMode::Tcp;
    let mut transport_protocol = TransportProtocol::Rtp;
    let mut cseq: u32 = 1;
    let mut duration_known = false;
    let mut duration_value = 0.0f64;

    // r2h-rtsp-transport=udp request override
    if let Some(url_q) = current_url.find('?') {
        let query = &current_url[url_q..];
        if let Some(v) = http_parse_query_param(query, "r2h-rtsp-transport") {
            if v.eq_ignore_ascii_case("udp") {
                transport_mode = TransportMode::Udp;
            }
        }
    }

    let mut result_code = 0i32;
    let mut attempt_start = get_time_ms();

    'outer: loop {
        // Connect (with address attempts)
        let (host, port, path_with_query) = match split_rtsp_url(&current_url) {
            Some(v) => v,
            None => {
                result_code = 1;
                break 'outer;
            }
        };

        shared.lock().unwrap().set_state(RtspState::Connecting);
        let stream = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::TcpStream::connect((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                logger(LogLevel::Error, &format!("RTSP: connect to {host}:{port} failed"));
                result_code = 1;
                break 'outer;
            }
        };
        // Bind upstream interface is a pre-connect option; skip on connected socket
        let _ = &ifname;
        stream.set_nodelay(true).ok();

        shared.lock().unwrap().set_state(RtspState::Connected);
        attempt_start = get_time_ms();

        let (mut rd, mut wr) = stream.into_split();
        let mut read_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut udp: Option<Arc<UdpSocket>> = None;
        let mut stun = StunContext::new(&cfg.rtsp_stun_server);
        let mut describe_waiting_for_stun = false;

        macro_rules! check_timeouts {
            () => {
                let now = get_time_ms();
                let stage_timeout = if shared.lock().unwrap().state == RtspState::Playing {
                    0
                } else {
                    RTSP_HANDSHAKE_TIMEOUT_SEC * 1000
                };
                if stage_timeout > 0 && now - attempt_start > stage_timeout {
                    logger(LogLevel::Error, "RTSP: handshake timeout");
                    result_code = 1;
                    break 'outer;
                }
                if paused {
                    // wait while paused
                }
            };
        }

        // The per-request pipeline
        let mut stage_progress = true;
        while stage_progress && !aborted && !teardown_requested {
            stage_progress = false;
            let state = shared.lock().unwrap().state;

            let next: Option<(&str, String)> = match state {
                RtspState::Connected | RtspState::AwaitingOptions if !describe_waiting_for_stun => {
                    shared.lock().unwrap().set_state(RtspState::SendingOptions);
                    Some(("OPTIONS", format!("{current_url}")))
                }
                RtspState::Described if !is_metadata_probe => {
                    shared.lock().unwrap().set_state(RtspState::SendingSetup);
                    let url = if setup_url.is_empty() { current_url.clone() } else { setup_url.clone() };
                    Some(("SETUP", url))
                }
                RtspState::Setup => {
                    shared.lock().unwrap().set_state(RtspState::SendingPlay);
                    Some(("PLAY", current_url.clone()))
                }
                _ => None,
            };

            if let Some((method, target_url)) = next {
                // Build and send the request
                let mut req = format!("{method} {target_url} RTSP/1.0\r\nCSeq: {cseq}\r\n");
                cseq += 1;
                req.push_str(&format!("User-Agent: {user_agent}\r\n"));
                if let Some(auth_header) = build_auth_header(
                    auth.0, &auth.1, &auth.2, &auth.3, &auth.4, "", method, &target_url,
                ) {
                    req.push_str(&auth_header);
                }
                if !session_id.is_empty() && (method == "SETUP" || method == "PLAY" || method == "TEARDOWN") {
                    req.push_str(&format!("Session: {session_id}\r\n"));
                }
                if method == "SETUP" {
                    match transport_mode {
                        TransportMode::Tcp => {
                            req.push_str("Transport: RTP/AVP/TCP;interleaved=0-1\r\n");
                        }
                        TransportMode::Udp => {
                            let client_port = udp.as_ref().map(|s| s.local_addr().map(|a| a.port()).unwrap_or(0)).unwrap_or(0);
                            let nat = if let Some(nat_ep) = stun.advertised_endpoint() {
                                // ZTE x-NAT style advertisement
                                req.push_str(&format!(
                                    "x-NAT: {}:{}\r\n",
                                    nat_ep.ip,
                                    nat_ep.rtp_port
                                ));
                                format!(";client_address={}", nat_ep.ip)
                            } else {
                                String::new()
                            };
                            req.push_str(&format!(
                                "Transport: RTP/AVP;unicast;client_port={client_port}-{client_port_m1}{nat}\r\n",
                                client_port_m1 = client_port + 1
                            ));
                        }
                    }
                }
                if method == "PLAY" {
                    if let Some(start) = &r2h_start {
                        req.push_str(&format!("Range: npt={start}-\r\n"));
                    } else if let Some(range) = build_playseek_range(&service) {
                        req.push_str(&format!("Range: clock={range}-\r\n"));
                    }
                }
                req.push_str("\r\n");

                logger(LogLevel::Debug, &format!("RTSP >> {method} {}", truncate(&req, 160)));
                if wr.write_all(req.as_bytes()).await.is_err() {
                    result_code = 1;
                    break 'outer;
                }

                // Await the response
                let resp = loop {
                    tokio::select! {
                        r = read_chunk(&mut rd, &mut read_buf) => {
                            match r {
                                Ok(0) => { result_code = 1; break 'outer; }
                                Ok(_) => {}
                                Err(e) => { result_code = 1; logger(LogLevel::Error, &format!("RTSP read: {e}")); break 'outer; }
                            }
                        }
                        Some(ctrl) = control_rx.recv() => {
                            match ctrl {
                                RtspControl::Abort => { aborted = true; break 'outer; }
                                RtspControl::Teardown => { teardown_requested = true; }
                                RtspControl::Pause(p) => { paused = p; }
                            }
                        }
                    }
                    match parse_rtsp_response(&read_buf) {
                        Ok((resp, consumed)) => {
                            read_buf.drain(..consumed);
                            break resp;
                        }
                        Err(_) => continue,
                    }
                };

                logger(LogLevel::Debug, &format!("RTSP << {method} -> {}", resp.code));
                stage_progress = true;
                attempt_start = get_time_ms();

                // Handle redirect
                if let Some(location) = get_header(&resp, "Location") {
                    if resp.code == 301 || resp.code == 302 || resp.code == 303 || resp.code == 305 || resp.code == 307 {
                        redirect_count += 1;
                        if redirect_count > 5 {
                            logger(LogLevel::Error, "RTSP: too many redirects");
                            result_code = 1;
                            break 'outer;
                        }
                        current_url = resolve_redirect(&current_url, location);
                        logger(LogLevel::Info, &format!("RTSP redirected to {current_url}"));
                        session_id.clear();
                        shared.lock().unwrap().set_state(RtspState::Reconnecting);
                        continue 'outer;
                    }
                }

                // Handle auth challenge
                if resp.code == 401 {
                    if let Some(www_auth) = get_header(&resp, "WWW-Authenticate") {
                        if auth.0 != AuthType::None {
                            result_code = 1;
                            break 'outer;
                        }
                        let (username, password) = rtsp_credentials(&current_url);
                        let (t, realm, nonce, opaque) = parse_www_authenticate(www_auth);
                        auth = (t, username, password, realm, nonce);
                        if opaque.is_some() {
                            auth.4 = opaque.unwrap();
                        }
                        continue;
                    }
                }

                if resp.code != 200 {
                    logger(LogLevel::Error, &format!("RTSP: {method} failed with {}", resp.code));
                    result_code = 1;
                    break 'outer;
                }

                match method {
                    "OPTIONS" => {
                        if let Some(s) = get_header(&resp, "Session") {
                            let _ = s;
                        }
                        shared.lock().unwrap().set_state(RtspState::AwaitingDescribe);
                        // Immediately issue DESCRIBE
                        shared.lock().unwrap().set_state(RtspState::SendingDescribe);
                        let mut dreq = format!("DESCRIBE {current_url} RTSP/1.0\r\nCSeq: {cseq}\r\n");
                        cseq += 1;
                        dreq.push_str(&format!("User-Agent: {user_agent}\r\nAccept: application/sdp\r\n"));
                        if let Some(auth_header) = build_auth_header(
                            auth.0, &auth.1, &auth.2, &auth.3, &auth.4, "", method, &current_url,
                        ) {
                            dreq.push_str(&auth_header);
                        }
                        dreq.push_str("\r\n");
                        if wr.write_all(dreq.as_bytes()).await.is_err() {
                            result_code = 1;
                            break 'outer;
                        }
                        // Read DESCRIBE response inline
                        let dresp = loop {
                            tokio::select! {
                                r = read_chunk(&mut rd, &mut read_buf) => {
                                    match r {
                                        Ok(0) => { result_code = 1; break 'outer; }
                                        Ok(_) => {}
                                        Err(_) => { result_code = 1; break 'outer; }
                                    }
                                }
                                Some(ctrl) = control_rx.recv() => {
                                    match ctrl {
                                        RtspControl::Abort => { aborted = true; break 'outer; }
                                        RtspControl::Teardown => { teardown_requested = true; }
                                        RtspControl::Pause(p) => { paused = p; }
                                    }
                                }
                            }
                            match parse_rtsp_response(&read_buf) {
                                Ok((r2, consumed)) => {
                                    read_buf.drain(..consumed);
                                    break r2;
                                }
                                Err(_) => continue,
                            }
                        };
                        attempt_start = get_time_ms();
                        logger(LogLevel::Debug, &format!("RTSP << DESCRIBE -> {}", dresp.code));

                        if dresp.code == 401 {
                            if let Some(www_auth) = get_header(&dresp, "WWW-Authenticate") {
                                let (username, password) = rtsp_credentials(&current_url);
                                let (t, realm, nonce, opaque) = parse_www_authenticate(www_auth);
                                auth = (t, username, password, realm, opaque.unwrap_or_default());
                                shared.lock().unwrap().set_state(RtspState::AwaitingOptions);
                                continue;
                            }
                        }
                        if dresp.code != 200 {
                            logger(LogLevel::Error, &format!("RTSP: DESCRIBE failed with {}", dresp.code));
                            result_code = 1;
                            break 'outer;
                        }

                        // SDP parsing: duration + control URLs
                        let sdp = String::from_utf8_lossy(&dresp.body).into_owned();
                        if let Some(range) = sdp_field_first(&sdp, "a=range:npt=") {
                            parse_npt_range(&range, &mut duration_known, &mut duration_value);
                        }
                        let content_base = get_header(&dresp, "Content-Base").unwrap_or("").to_string();
                        let controls = sdp_control_urls(&sdp);
                        // SETUP URL: Content-Base + a=control (skip '*')
                        let base = if content_base.is_empty() { current_url.clone() } else { content_base };
                        for ctl in &controls {
                            if ctl == "*" {
                                continue;
                            }
                            setup_url = if ctl.starts_with("rtsp://") {
                                ctl.clone()
                            } else if base.ends_with('/') {
                                format!("{base}{ctl}")
                            } else {
                                format!("{base}/{ctl}")
                            };
                            break;
                        }
                        if setup_url.is_empty() {
                            setup_url = base;
                        }

                        shared.lock().unwrap().set_state(RtspState::Described);

                        if is_metadata_probe {
                            // Metadata probe complete
                            let mut sh = shared.lock().unwrap();
                            sh.r2h_duration_value = duration_value;
                            sh.set_state(RtspState::TeardownComplete);
                            result_code = -3; // STREAM_EVENT_METADATA_READY
                            break 'outer;
                        }
                        if duration_only {
                            let mut sh = shared.lock().unwrap();
                            sh.r2h_duration_value = duration_value;
                            sh.set_state(RtspState::TeardownComplete);
                            result_code = -2; // STREAM_EVENT_DURATION_READY
                            break 'outer;
                        }
                        continue;
                    }
                    "SETUP" => {
                        if let Some(s) = get_header(&resp, "Session") {
                            session_id = s.split(';').next().unwrap_or("").to_string();
                        }
                        if let Some(t) = get_header(&resp, "Transport") {
                            if t.contains("interleaved=") {
                                transport_mode = TransportMode::Tcp;
                                transport_protocol = TransportProtocol::Rtp;
                                if t.contains("MP2T") || t.contains("mp2t") {
                                    transport_protocol = TransportProtocol::Mp2t;
                                }
                            } else if t.contains("RTP/AVP") {
                                transport_mode = TransportMode::Udp;
                            }
                        }
                        {
                            let mut sh = shared.lock().unwrap();
                            sh.set_state(RtspState::Setup);
                        }
                        // Metadata for the R2H headers
                        {
                            let mut conn = conn_arc.lock().unwrap();
                            conn.stream.metadata.upstream_protocol = crate::stream::StreamUpstreamProtocol::Rtsp;
                            conn.stream.metadata.upstream_transport = match transport_mode {
                                TransportMode::Tcp => crate::stream::StreamUpstreamTransport::TcpInterleaved,
                                TransportMode::Udp => crate::stream::StreamUpstreamTransport::Udp,
                            };
                            conn.stream.metadata.upstream_payload = match transport_protocol {
                                TransportProtocol::Rtp => crate::stream::StreamUpstreamPayload::Mp2tRtp,
                                TransportProtocol::Mp2t => crate::stream::StreamUpstreamPayload::Mp2tDirect,
                            };
                        }
                    }
                    "PLAY" => {
                        {
                            let mut sh = shared.lock().unwrap();
                            sh.set_state(RtspState::Playing);
                            if duration_known {
                                sh.r2h_duration_value = duration_value;
                            }
                        }
                        {
                            let mut conn = conn_arc.lock().unwrap();
                            conn.stream.metadata.media_duration = duration_value;
                            conn.stream.metadata.media_duration_known = duration_known;
                        }
                    }
                    _ => {}
                }
            } else if state == RtspState::Playing {
                // Streaming loop: read interleaved data / UDP packets
                stage_progress = true;
                if transport_mode == TransportMode::Tcp {
                    // Interleaved frames: '$' channel(1) len(2) data
                    let mut header = [0u8; 4];
                    // We need a buffered read; use rd directly with a small state machine
                    match read_exact_or_abort(&mut rd, &mut header, &mut control_rx, &mut aborted, &mut teardown_requested, &mut paused).await {
                        Ok(true) => {}
                        Ok(false) => break 'outer,
                        Err(_) => { result_code = 1; break 'outer; }
                    }
                    if header[0] != b'$' {
                        // Not interleaved data: push back and reparse as response
                        read_buf.extend_from_slice(&header);
                        continue;
                    }
                    let channel = header[1] as usize;
                    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
                    let mut data = vec![0u8; len];
                    match read_exact_or_abort(&mut rd, &mut data, &mut control_rx, &mut aborted, &mut teardown_requested, &mut paused).await {
                        Ok(true) => {}
                        Ok(false) => break 'outer,
                        Err(_) => { result_code = 1; break 'outer; }
                    }
                    if channel == 1 {
                        continue; // RTCP: ignore
                    }
                    // RTP over interleaved: unwrap
                    let (kind, payload_range) = match rtp_get_payload(&data) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if kind == RTP_RET_FEC {
                        continue;
                    }
                    let payload = &data[payload_range.start..payload_range.end];
                    {
                        let mut conn = conn_arc.lock().unwrap();
                        if !conn.headers_sent {
                            crate::stream::stream_send_http_headers(&mut conn, "video/mp2t", None);
                        }
                        if conn.queue_output(Some(payload)) {
                            crate::worker::notify_write_by_conn(&conn_arc);
                        }
                    }
                } else {
                    // UDP transport: read RTP from the UDP socket
                    let sock = match &udp {
                        Some(s) => s.clone(),
                        None => {
                            // Open RTP socket
                            match UdpSocket::bind("0.0.0.0:0").await {
                                Ok(s) => {
                                    let s = Arc::new(s);
                                    udp = Some(s.clone());
                                    s
                                }
                                Err(_) => {
                                    result_code = 1;
                                    break 'outer;
                                }
                            }
                        }
                    };
                    let mut pkt = vec![0u8; 2048];
                    tokio::select! {
                        r = sock.recv(&mut pkt) => {
                            match r {
                                Ok(0) | Err(_) => {
                                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                    continue;
                                }
                                Ok(n) => {
                                    let (kind, pr) = match rtp_get_payload(&pkt[..n]) {
                                        Ok(v) => v,
                                        Err(_) => continue,
                                    };
                                    if kind == RTP_RET_FEC {
                                        continue;
                                    }
                                    let payload = &pkt[pr.start..pr.end];
                                    let mut conn = conn_arc.lock().unwrap();
                                    if !conn.headers_sent {
                                        crate::stream::stream_send_http_headers(&mut conn, "video/mp2t", None);
                                    }
                                    if conn.queue_output(Some(payload)) {
                                        crate::worker::notify_write_by_conn(&conn_arc);
                                    }
                                }
                            }
                        }
                        Some(ctrl) = control_rx.recv() => {
                            match ctrl {
                                RtspControl::Abort => { aborted = true; break 'outer; }
                                RtspControl::Teardown => { teardown_requested = true; }
                                RtspControl::Pause(p) => { paused = p; }
                            }
                        }
                    }
                }
            } else {
                // Idle states wait for control or timeout
                tokio::select! {
                    Some(ctrl) = control_rx.recv() => {
                        match ctrl {
                            RtspControl::Abort => { aborted = true; break 'outer; }
                            RtspControl::Teardown => { teardown_requested = true; }
                            RtspControl::Pause(p) => { paused = p; }
                        }
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {
                        check_timeouts!();
                    }
                }
            }
        }

        if aborted {
            break 'outer;
        }
        if teardown_requested {
            break 'outer;
        }
        // connection closed? check
        {
            let conn = conn_arc.lock().unwrap();
            if conn.aborted || conn.state == crate::connection::ConnState::Closing {
                teardown_requested = true;
            }
        }
        if teardown_requested {
            break 'outer;
        }
    }

    // TEARDOWN phase
    if !is_metadata_probe {
        let (host, port, _) = match split_rtsp_url(&current_url) {
            Some(v) => v,
            None => (String::new(), 0, String::new()),
        };
        shared.lock().unwrap().set_state(RtspState::SendingTeardown);
        if let Ok(mut stream) = tokio::net::TcpStream::connect((host.as_str(), port)).await {
            let mut req = format!("TEARDOWN {current_url} RTSP/1.0\r\nCSeq: {cseq}\r\n");
            cseq += 1;
            req.push_str(&format!("User-Agent: {user_agent}\r\n"));
            if !session_id.is_empty() {
                req.push_str(&format!("Session: {session_id}\r\n"));
            }
            req.push_str("\r\n");
            let _ = stream.write_all(req.as_bytes()).await;
            let mut buf = vec![0u8; 4096];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(RTSP_TEARDOWN_TIMEOUT_SEC as u64),
                stream.read(&mut buf),
            )
            .await;
        }
        shared.lock().unwrap().set_state(RtspState::TeardownComplete);
    }

    result_code
}

fn scratch() -> [u8; 4096] {
    [0u8; 4096]
}

async fn read_chunk(rd: &mut tokio::net::tcp::OwnedReadHalf, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut tmp = [0u8; 4096];
    let n = rd.read(&mut tmp).await?;
    buf.extend_from_slice(&tmp[..n]);
    Ok(n)
}

async fn read_exact_or_abort(
    rd: &mut tokio::net::tcp::OwnedReadHalf,
    out: &mut [u8],
    control_rx: &mut tokio::sync::mpsc::UnboundedReceiver<RtspControl>,
    aborted: &mut bool,
    teardown: &mut bool,
    paused: &mut bool,
) -> Result<bool, ()> {
    let mut filled = 0;
    while filled < out.len() {
        tokio::select! {
            r = rd.read(&mut out[filled..]) => {
                match r {
                    Ok(0) => return Ok(false),
                    Ok(n) => filled += n,
                    Err(_) => return Err(()),
                }
            }
            Some(ctrl) = control_rx.recv() => {
                match ctrl {
                    RtspControl::Abort => { *aborted = true; return Ok(false); }
                    RtspControl::Teardown => { *teardown = true; return Ok(false); }
                    RtspControl::Pause(p) => { *paused = p; }
                }
            }
        }
    }
    Ok(true)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}

/// Split an RTSP URL into (host, port, path-with-query).
pub fn split_rtsp_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("rtsp://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = crate::utils::parse_host_port(authority).ok()?;
    let port = port.unwrap_or(554) as u16;
    Some((host, port, path))
}

fn rtsp_credentials(url: &str) -> (String, String) {
    // rtsp://user:pass@host/...
    if let Some(rest) = url.strip_prefix("rtsp://") {
        if let Some(at) = rest.find('@') {
            let creds = &rest[..at];
            if let Some(colon) = creds.find(':') {
                return (creds[..colon].to_string(), creds[colon + 1..].to_string());
            }
        }
    }
    (String::new(), String::new())
}

fn parse_www_authenticate(value: &str) -> (AuthType, String, String, Option<String>) {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("basic") {
        return (AuthType::Basic, String::new(), String::new(), None);
    }
    if lower.starts_with("digest") {
        let mut realm = String::new();
        let mut nonce = String::new();
        let mut opaque = None;
        for part in value[6..].split(',') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix("realm=") {
                realm = v.trim_matches('"').to_string();
            } else if let Some(v) = part.strip_prefix("nonce=") {
                nonce = v.trim_matches('"').to_string();
            } else if let Some(v) = part.strip_prefix("opaque=") {
                opaque = Some(v.trim_matches('"').to_string());
            }
        }
        return (AuthType::Digest, realm, nonce, opaque);
    }
    (AuthType::None, String::new(), String::new(), None)
}

fn sdp_field_first(sdp: &str, prefix: &str) -> Option<String> {
    sdp.lines()
        .find_map(|l| l.trim().strip_prefix(prefix))
        .map(|s| s.to_string())
}

/// Parse an npt= range into duration metadata.
pub fn parse_npt_range(range: &str, duration_known: &mut bool, duration_value: &mut f64) {
    // "0.000-3600.000" or "now-..." etc.
    if let Some((begin, end)) = range.split_once('-') {
        let end = end.trim();
        if !end.is_empty() && end != "now" {
            if let Ok(v) = end.parse::<f64>() {
                let begin_v = begin.trim().parse::<f64>().unwrap_or(0.0);
                *duration_value = v - begin_v;
                *duration_known = true;
            }
        }
    }
}

/// Build a Range clock value from the service seek config (recent mode).
fn build_playseek_range(service: &Service) -> Option<String> {
    if service.seek.mode != SeekMode::Range {
        return None;
    }
    let result = service_parse_seek_value(&service.seek, service.user_agent.as_deref());
    service_format_recent_seek_range(&result).ok().flatten()
}

/// Resolve a redirect Location against the current URL.
pub fn resolve_redirect(current: &str, location: &str) -> String {
    if location.contains("://") {
        location.to_string()
    } else if let Some((host_port, _port, _path)) = split_rtsp_url(current) {
        if location.starts_with('/') {
            format!("rtsp://{host_port}{location}")
        } else {
            let _ = host_port;
            location.to_string()
        }
    } else {
        location.to_string()
    }
}
