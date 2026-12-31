//! FCC (Fast Channel Change) session types and packet builders.
//! Port of src/fcc.h, fcc_telecom.h, fcc_huawei.h and the packet-builder
//! halves of fcc_telecom.c / fcc_huawei.c. The async state machine lives in
//! fcc_impl.rs.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

// ── Protocol constants (fcc_telecom.h / fcc_huawei.h) ─────────────────

pub const FCC_PK_LEN_REQ_TELECOM: usize = 40;
pub const FCC_PK_LEN_TERM_TELECOM: usize = 16;
pub const FCC_FMT_TELECOM_REQ: u8 = 2;
pub const FCC_FMT_TELECOM_RESP: u8 = 3;
pub const FCC_FMT_TELECOM_SYN: u8 = 4;
pub const FCC_FMT_TELECOM_TERM: u8 = 5;

pub const FCC_PK_LEN_REQ_HUAWEI: usize = 32;
pub const FCC_PK_LEN_NAT_HUAWEI: usize = 8;
pub const FCC_PK_LEN_TERM_HUAWEI: usize = 16;
pub const FCC_FMT_HUAWEI_REQ: u8 = 5;
pub const FCC_FMT_HUAWEI_RESP: u8 = 6;
pub const FCC_FMT_HUAWEI_SYN: u8 = 8;
pub const FCC_FMT_HUAWEI_TERM: u8 = 9;

// ── Session constants (fcc.h) ─────────────────────────────────────────

/// Timeout for the signaling phase (REQUESTED / UNICAST_PENDING).
pub const FCC_TIMEOUT_SIGNALING_MS: i64 = 80_000;
/// Timeout for unicast media packets (UNICAST_ACTIVE).
pub const FCC_TIMEOUT_UNICAST_MS: i64 = 1_000;
/// After termination is sent, unicast idle time that means the server stopped.
pub const FCC_TIMEOUT_UNICAST_TAIL_MS: i64 = 100;
/// Max wait time for the server sync notification before joining multicast.
pub const FCC_TIMEOUT_SYNC_WAIT_MS: i64 = 15_000;
pub const FCC_MAX_REDIRECTS: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FccType {
    /// Telecom/ZTE/Fiberhome (FMT 2,3,4,5)
    #[default]
    Telecom,
    /// Huawei (FMT 5,6,8,9,12)
    Huawei,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FccStatus {
    #[default]
    Unknown,
    Active,
    Fallback,
}

/// FCC state machine (fcc_state_t).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FccState {
    /// Initial state — prepare FCC request or join multicast
    Init,
    /// FCC request sent, waiting for server response
    Requested,
    /// Server accepted, waiting for first unicast packet
    UnicastPending,
    /// Receiving FCC unicast stream
    UnicastActive,
    /// Server notified to join multicast, transitioning
    McastRequested,
    /// Fully switched to multicast reception
    McastActive,
    /// Error state
    Error,
}

/// FCC session context shared between the stream context, the FCC async task
/// and the multicast delivery path (fcc_session_t).
pub struct FccSession {
    pub initialized: bool,
    pub fcc_type: FccType,
    pub state: FccState,
    /// FCC signal server address
    pub server: Option<SocketAddr>,
    /// Multicast group the session will hand over to
    pub mcast_group: Option<SocketAddr>,
    /// Server-provided unicast media port
    pub media_port: u16,
    /// Local (client) signal port bound by the FCC socket
    pub client_media_port: u16,
    pub redirect_count: u32,
    /// Verify that unicast packets come from the announced server IP
    pub verify_server_ip: bool,
    /// Huawei session id (NAT traversal)
    pub session_id: u32,
    /// Termination packet state
    pub term_sent: bool,
    pub term_seqn: u16,
    pub term_sent_time: i64,
    /// Highest unicast media sequence received (for termination detection)
    pub unicast_max_seq: u16,
    pub unicast_max_seq_valid: bool,
    /// Timers (monotonic ms)
    pub last_data_time: i64,
    pub last_unicast_time: i64,
    pub unicast_start_time: i64,
    /// Multicast packets buffered during the unicast->multicast transition
    /// (pending list of the C implementation)
    pub pending: Vec<Vec<u8>>,
    /// Client status slot for state reporting
    pub status_index: i32,
    /// Channel the multicast delivery path uses to report the first multicast
    /// media sequence so the FCC task can send the termination message.
    pub mcast_first_seq_tx: Option<tokio::sync::mpsc::UnboundedSender<u16>>,
}

impl Default for FccSession {
    fn default() -> Self {
        Self {
            initialized: false,
            fcc_type: FccType::Telecom,
            state: FccState::Init,
            server: None,
            mcast_group: None,
            media_port: 0,
            client_media_port: 0,
            redirect_count: 0,
            verify_server_ip: false,
            session_id: 0,
            term_sent: false,
            term_seqn: 0,
            term_sent_time: 0,
            unicast_max_seq: 0,
            unicast_max_seq_valid: false,
            last_data_time: 0,
            last_unicast_time: 0,
            unicast_start_time: 0,
            pending: Vec::new(),
            status_index: -1,
            mcast_first_seq_tx: None,
        }
    }
}

impl FccSession {
    /// Whether unicast has reached the packet before the first multicast
    /// packet (fcc_unicast_reached_term).
    pub fn unicast_reached_term(&self) -> bool {
        self.state == FccState::McastRequested
            && self.term_sent
            && self.unicast_max_seq_valid
            && (self
                .unicast_max_seq
                .wrapping_sub(self.term_seqn.wrapping_sub(1)) as i16)
                >= 0
    }
}

/// Shared FCC session handle (conn.stream.fcc).
pub type SharedFcc = Arc<Mutex<FccSession>>;

// ── RTCP header (fcc_init_rtcp_header) ────────────────────────────────

/// Fill a generic RTCP feedback header for FCC packets:
/// pk[0] = V=2|P=0|FMT, pk[1] = PT=205 (Generic RTP Feedback),
/// pk[2..4] = length in words - 1, pk[4..8] = sender SSRC (0),
/// pk[8..12] = media source SSRC (the multicast group IPv4 address).
pub fn fcc_init_rtcp_header(pk: &mut [u8], fmt: u8, mcast_ip: std::net::Ipv4Addr) {
    let len_words = (pk.len() / 4 - 1) as u16;
    for b in pk.iter_mut() {
        *b = 0;
    }
    pk[0] = 0x80 | fmt; // V=2, P=0, FMT
    pk[1] = 205;
    pk[2..4].copy_from_slice(&len_words.to_be_bytes());
    // pk[4..8]: Sender SSRC = 0
    pk[8..12].copy_from_slice(&mcast_ip.octets()); // Media source SSRC
}

/// Whether the datagram looks like an RTCP control packet (is_rtcp_packet).
pub fn is_rtcp_packet(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let version = (data[0] >> 6) & 0x03;
    if version != 2 {
        return false;
    }
    let payload_type = data[1];
    if !(200..=211).contains(&payload_type) {
        return false;
    }
    let length_words = ((data[2] as u16) << 8) | data[3] as u16;
    let packet_len = (length_words as usize + 1) * 4;
    packet_len > 0 && packet_len <= data.len()
}

// ── Telecom packet builders (fcc_telecom.c) ───────────────────────────

/// Telecom request packet (FMT 2).
pub fn build_fcc_request_pk_telecom(
    maddr: std::net::Ipv4Addr,
    mcast_port: u16,
    fcc_client_port: u16,
) -> [u8; FCC_PK_LEN_REQ_TELECOM] {
    let mut pk = [0u8; FCC_PK_LEN_REQ_TELECOM];
    fcc_init_rtcp_header(&mut pk, FCC_FMT_TELECOM_REQ, maddr);
    // pk[12-15]: Version 0, Reserved 3 bytes
    pk[16..18].copy_from_slice(&fcc_client_port.to_be_bytes());
    pk[18..20].copy_from_slice(&mcast_port.to_be_bytes());
    pk[20..24].copy_from_slice(&maddr.octets());
    pk
}

/// Telecom termination packet (FMT 5). seqn is the first multicast sequence,
/// 0 forces a stop.
pub fn build_fcc_term_pk_telecom(
    maddr: std::net::Ipv4Addr,
    seqn: u16,
) -> [u8; FCC_PK_LEN_TERM_TELECOM] {
    let mut pk = [0u8; FCC_PK_LEN_TERM_TELECOM];
    fcc_init_rtcp_header(&mut pk, FCC_FMT_TELECOM_TERM, maddr);
    pk[12] = if seqn != 0 { 0 } else { 1 }; // Stop bit: 0 = normal, 1 = force
    pk[14..16].copy_from_slice(&seqn.to_be_bytes());
    pk
}

// ── Huawei packet builders (fcc_huawei.c) ─────────────────────────────

/// Huawei request packet (FMT 5). local_ip is in host byte order.
pub fn build_fcc_request_pk_huawei(
    maddr: std::net::Ipv4Addr,
    local_ip: u32,
    fcc_client_port: u16,
) -> [u8; FCC_PK_LEN_REQ_HUAWEI] {
    let mut pk = [0u8; FCC_PK_LEN_REQ_HUAWEI];
    fcc_init_rtcp_header(&mut pk, FCC_FMT_HUAWEI_REQ, maddr);
    // pk[12-19]: Reserved
    pk[20..24].copy_from_slice(&local_ip.to_be_bytes());
    pk[24..26].copy_from_slice(&fcc_client_port.to_be_bytes());
    pk[26..28].copy_from_slice(&0x8000u16.to_be_bytes()); // Flag
    pk[28..32].copy_from_slice(&0x2000_0000u32.to_be_bytes()); // Redirect support
    pk
}

/// Huawei NAT traversal packet (FMT 12) — no RTCP header.
pub fn build_fcc_nat_pk_huawei(session_id: u32) -> [u8; FCC_PK_LEN_NAT_HUAWEI] {
    let mut pk = [0u8; FCC_PK_LEN_NAT_HUAWEI];
    pk[1] = 0x03;
    pk[4..8].copy_from_slice(&session_id.to_be_bytes());
    pk
}

/// Huawei termination packet (FMT 9). seqn is the first multicast sequence,
/// 0 if multicast was not joined.
pub fn build_fcc_term_pk_huawei(
    maddr: std::net::Ipv4Addr,
    seqn: u16,
) -> [u8; FCC_PK_LEN_TERM_HUAWEI] {
    let mut pk = [0u8; FCC_PK_LEN_TERM_HUAWEI];
    fcc_init_rtcp_header(&mut pk, FCC_FMT_HUAWEI_TERM, maddr);
    pk[12] = if seqn > 0 { 0x01 } else { 0x02 }; // 1 = joined, 2 = error
    pk[14..16].copy_from_slice(&seqn.to_be_bytes());
    pk
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn telecom_request_layout() {
        let m = Ipv4Addr::new(239, 1, 1, 1);
        let pk = build_fcc_request_pk_telecom(m, 5000, 40123);
        assert_eq!(pk[0], 0x80 | FCC_FMT_TELECOM_REQ);
        assert_eq!(pk[1], 205);
        assert_eq!(u16::from_be_bytes([pk[2], pk[3]]), (40 / 4 - 1) as u16);
        assert_eq!(&pk[8..12], &m.octets());
        assert_eq!(u16::from_be_bytes([pk[16], pk[17]]), 40123);
        assert_eq!(u16::from_be_bytes([pk[18], pk[19]]), 5000);
        assert_eq!(&pk[20..24], &m.octets());
    }

    #[test]
    fn telecom_term_layout() {
        let m = Ipv4Addr::new(239, 1, 1, 1);
        let pk = build_fcc_term_pk_telecom(m, 1234);
        assert_eq!(pk[0], 0x80 | FCC_FMT_TELECOM_TERM);
        assert_eq!(pk[12], 0); // normal stop
        assert_eq!(u16::from_be_bytes([pk[14], pk[15]]), 1234);
        let pk = build_fcc_term_pk_telecom(m, 0);
        assert_eq!(pk[12], 1); // force stop
    }

    #[test]
    fn huawei_request_layout() {
        let m = Ipv4Addr::new(239, 1, 1, 1);
        let pk = build_fcc_request_pk_huawei(m, 0x0A000002, 40000);
        assert_eq!(pk[0], 0x80 | FCC_FMT_HUAWEI_REQ);
        assert_eq!(&pk[20..24], &0x0A000002u32.to_be_bytes());
        assert_eq!(u16::from_be_bytes([pk[24], pk[25]]), 40000);
        assert_eq!(u16::from_be_bytes([pk[26], pk[27]]), 0x8000);
        assert_eq!(&pk[28..32], &0x2000_0000u32.to_be_bytes());
    }

    #[test]
    fn huawei_term_and_nat() {
        let m = Ipv4Addr::new(239, 1, 1, 1);
        let pk = build_fcc_term_pk_huawei(m, 999);
        assert_eq!(pk[0], 0x80 | FCC_FMT_HUAWEI_TERM);
        assert_eq!(pk[12], 0x01);
        assert_eq!(u16::from_be_bytes([pk[14], pk[15]]), 999);
        let nat = build_fcc_nat_pk_huawei(0x11223344);
        assert_eq!(nat[1], 0x03);
        assert_eq!(&nat[4..8], &0x11223344u32.to_be_bytes());
    }

    #[test]
    fn rtcp_detection() {
        let m = Ipv4Addr::new(239, 1, 1, 1);
        let pk = build_fcc_request_pk_telecom(m, 5000, 40123);
        assert!(is_rtcp_packet(&pk));
        // RTP media packets (PT in the RTP range) must not match
        let mut rtp = [0u8; 16];
        rtp[0] = 0x80;
        rtp[1] = 33; // MP2T
        assert!(!is_rtcp_packet(&rtp));
        assert!(!is_rtcp_packet(&[0u8; 7]));
    }
}
