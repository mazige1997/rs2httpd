//! FCC (Fast Channel Change) session handling.
//! Port of src/fcc.c, fcc_telecom.c, fcc_huawei.c — full implementation
//! follows; the type definitions here are shared by service parsing.

use crate::buffer_pool::BufferRef;
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FccType {
    #[default]
    Telecom,
    Huawei,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FccStatus {
    #[default]
    Unknown,
    Active,
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FccState {
    /// No FCC session
    #[default]
    None,
    /// Sending request
    Init,
    /// Waiting for the FCC server response
    Requested,
    /// Unicast RTP flowing
    UnicastPending,
    UnicastActive,
    /// Multicast requested
    McastRequested,
    /// Multicast flowing (FCC finished)
    McastActive,
}

/// FCC session context embedded in the stream context (fcc_session_t).
pub struct FccSession {
    pub initialized: bool,
    pub fcc_type: FccType,
    pub status: FccStatus,
    pub state: FccState,
    /// FCC server address
    pub server: Option<SocketAddr>,
    /// Multicast group the session will hand over to
    pub mcast_group: Option<SocketAddr>,
    /// Signal socket fd
    pub signal_fd: i32,
    /// Media (unicast RTP) socket fd
    pub media_fd: i32,
    /// Local port used for unicast RTP
    pub local_media_port: u16,
    /// Sequence for requests
    pub sequence: u32,
    /// Session id from the server
    pub session_id: u32,
}

impl Default for FccSession {
    fn default() -> Self {
        Self {
            initialized: false,
            fcc_type: FccType::Telecom,
            status: FccStatus::Unknown,
            state: FccState::None,
            server: None,
            mcast_group: None,
            signal_fd: -1,
            media_fd: -1,
            local_media_port: 0,
            sequence: 0,
            session_id: 0,
        }
    }
}

impl FccSession {
    pub fn is_active(&self) -> bool {
        self.initialized
    }
}

/// Callback sink used by the FCC session to hand packets to the stream layer.
pub type FccSink<'a> = dyn FnMut(&BufferRef, crate::stream::StreamMediaOrigin) + 'a;

pub type SharedFccSink = Arc<tokio::sync::Mutex<FccSinkStatic>>;
pub type FccSinkStatic = Box<dyn FnMut(&BufferRef, crate::stream::StreamMediaOrigin) + Send>;
