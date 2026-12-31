//! STUN client for RTSP NAT traversal (port of src/stun.c / stun.h).

use crate::utils::{logger, LogLevel};
use md5::{Digest, Md5};
use std::net::SocketAddr;
use tokio::net::UdpSocket;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112A442;

/// STUN state for an RTSP session (stun_context_t).
pub struct StunContext {
    pub server: Option<String>,
    pub public_ip: Option<String>,
    pub public_port: Option<u16>,
    pub active: bool,
}

impl StunContext {
    pub fn new(server: &Option<String>) -> StunContext {
        StunContext {
            server: server.clone(),
            public_ip: None,
            public_port: None,
            active: false,
        }
    }

    /// Endpoint advertised upstream, when STUN succeeded.
    pub fn advertised_endpoint(&self) -> Option<StunEndpoint> {
        if self.active {
            if let (Some(ip), Some(port)) = (&self.public_ip, self.public_port) {
                return Some(StunEndpoint {
                    ip: ip.clone(),
                    rtp_port: port,
                });
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct StunEndpoint {
    pub ip: String,
    pub rtp_port: u16,
}

/// Build a STUN binding request (RFC 3489 classic STUN, like the C code).
pub fn build_binding_request() -> [u8; 20] {
    let mut req = [0u8; 20];
    req[0] = 0x00;
    req[1] = 0x01; // Binding Request
    req[2..4].copy_from_slice(&20u16.to_be_bytes());
    req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    // Transaction id: random-ish from time + pid
    let t = crate::utils::get_time_ms() as u64 ^ (std::process::id() as u64) << 32;
    for (i, b) in t.to_le_bytes().iter().take(12).enumerate() {
        req[8 + i] = *b;
    }
    req
}

/// Parse a STUN binding response, returning (ip, port) of MAPPED-ADDRESS.
pub fn parse_binding_response(data: &[u8]) -> Option<(String, u16)> {
    if data.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    if msg_type != 0x0101 {
        // Binding Response
        return None;
    }
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let mut offset = 20;
    let end = (20 + msg_len).min(data.len());
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let attr_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        let attr_start = offset + 4;
        if attr_start + attr_len > end {
            break;
        }
        if attr_type == 0x0001 && attr_len >= 8 {
            // MAPPED-ADDRESS
            let family = data[attr_start + 1];
            let port = u16::from_be_bytes([data[attr_start + 2], data[attr_start + 3]]);
            if family == 0x01 && attr_len >= 8 {
                let ip = format!(
                    "{}.{}.{}.{}",
                    data[attr_start + 4],
                    data[attr_start + 5],
                    data[attr_start + 6],
                    data[attr_start + 7]
                );
                return Some((ip, port));
            }
        }
        if attr_type == 0x0020 && attr_len >= 8 {
            // XOR-MAPPED-ADDRESS
            let family = data[attr_start + 1];
            let xport = u16::from_be_bytes([data[attr_start + 2], data[attr_start + 3]])
                ^ (STUN_MAGIC_COOKIE >> 16) as u16;
            if family == 0x01 && attr_len >= 8 {
                let xip = u32::from_be_bytes([
                    data[attr_start + 4],
                    data[attr_start + 5],
                    data[attr_start + 6],
                    data[attr_start + 7],
                ]) ^ STUN_MAGIC_COOKIE;
                let ip = format!(
                    "{}.{}.{}.{}",
                    (xip >> 24) & 0xff,
                    (xip >> 16) & 0xff,
                    (xip >> 8) & 0xff,
                    xip & 0xff
                );
                return Some((ip, xport));
            }
        }
        offset = attr_start + attr_len;
        // Attributes are 32-bit aligned
        if offset % 4 != 0 {
            offset += 4 - (offset % 4);
        }
    }
    None
}

/// Perform a STUN binding against server "host:port" and return the mapping.
pub async fn stun_discover(server: &str, local_sock: &UdpSocket) -> Option<(String, u16)> {
    let (host, port) = match crate::utils::parse_host_port(server) {
        Ok((h, p)) => (h, p.unwrap_or(3478)),
        Err(_) => return None,
    };
    let target: SocketAddr = tokio::net::lookup_host((host.as_str(), port as u16))
        .await
        .ok()?
        .next()?;

    let req = build_binding_request();
    if local_sock.send_to(&req, target).await.is_err() {
        return None;
    }
    let mut buf = [0u8; 512];
    let n = match tokio::time::timeout(std::time::Duration::from_secs(2), local_sock.recv(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => return None,
    };
    let result = parse_binding_response(&buf[..n]);
    if result.is_some() {
        logger(LogLevel::Info, "STUN: discovered public mapping");
    } else {
        logger(LogLevel::Debug, "STUN: no mapping in response");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_format() {
        let req = build_binding_request();
        assert_eq!(req[1], 0x01);
        assert_eq!(u16::from_be_bytes([req[2], req[3]]), 20);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
    }

    #[test]
    fn response_parse() {
        let mut resp = vec![0u8; 20 + 12];
        resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        resp[2..4].copy_from_slice(&12u16.to_be_bytes());
        resp[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        // MAPPED-ADDRESS: family IPv4, port 5004, ip 1.2.3.4
        resp[20..2 + 20].copy_from_slice(&0x0001u16.to_be_bytes());
        resp[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp[24] = 0;
        resp[25] = 0x01;
        resp[26..28].copy_from_slice(&5004u16.to_be_bytes());
        resp[28..32].copy_from_slice(&[1, 2, 3, 4]);
        let (ip, port) = parse_binding_response(&resp).unwrap();
        assert_eq!((ip.as_str(), port), ("1.2.3.4", 5004));
    }
}
