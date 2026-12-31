//! RTP payload extraction (port of src/rtp.c).

use crate::buffer_pool::BufferRef;
use crate::connection::Connection;
use crate::rtp_fec::fec_is_payload_type;
use crate::stream::TS_PACKET_SIZE;
use crate::utils::logger;
use crate::utils::LogLevel;

const ZX_HEADER_SIZE: usize = 8;

/// Payload classification (rtp_get_payload return codes).
pub const RTP_RET_NON_RTP: i32 = 0;
pub const RTP_RET_RTP: i32 = 1;
pub const RTP_RET_FEC: i32 = 2;

pub struct RtpPayload<'a> {
    pub data: &'a [u8],
    pub seqn: Option<u16>,
}

fn stream_payload_is_mpegts(payload: &[u8]) -> bool {
    if payload.len() < TS_PACKET_SIZE {
        return false;
    }
    let packets = payload.len() / TS_PACKET_SIZE;
    let mut checked = 0;
    for i in 0..packets {
        if payload[i * TS_PACKET_SIZE] != crate::stream::TS_SYNC_BYTE {
            return false;
        }
        checked += 1;
        if checked >= 4 {
            break;
        }
    }
    true
}

fn rtp_skip_zx_header(data: &[u8]) -> &[u8] {
    if data.len() < ZX_HEADER_SIZE {
        return data;
    }
    let ts_size = data.len() - ZX_HEADER_SIZE;
    if ts_size < TS_PACKET_SIZE || data[0] != b'Z' {
        return data;
    }
    if data[1] != b'X' || ts_size % TS_PACKET_SIZE != 0 || !stream_payload_is_mpegts(&data[ZX_HEADER_SIZE..]) {
        return data;
    }
    &data[ZX_HEADER_SIZE..]
}

/// Parse an RTP (or raw TS) datagram. Returns:
/// Ok((RTP_RET_FEC, full)) for FEC packets, Ok((RTP_RET_RTP, payload)) for
/// RTP media, Ok((RTP_RET_NON_RTP, full)) for raw TS datagrams.
pub fn rtp_get_payload(buf: &[u8]) -> Result<(i32, std::ops::Range<usize>), ()> {
    // Check if this is an RTP packet (version 2, minimum size 12 bytes)
    if buf.len() >= 12 && (buf[0] & 0xC0) == 0x80 {
        let payload_type = buf[1] & 0x7F;
        if fec_is_payload_type(payload_type) {
            return Ok((RTP_RET_FEC, 0..buf.len()));
        }

        let flags = buf[0];
        let recv_len = buf.len();
        let mut payloadstart = 12usize;
        payloadstart += (flags & 0x0F) as usize * 4; // CSRC headers
        if payloadstart > recv_len {
            logger(LogLevel::Debug, "Malformed RTP packet: CSRC headers exceed packet size");
            return Err(());
        }

        if flags & 0x10 != 0 {
            // Extension header
            if payloadstart + 4 > recv_len {
                logger(LogLevel::Debug, "Malformed RTP packet: extension header truncated");
                return Err(());
            }
            let ext_len = u16::from_be_bytes([buf[payloadstart + 2], buf[payloadstart + 3]]) as usize;
            if ext_len > (recv_len - payloadstart - 4) / 4 {
                logger(LogLevel::Debug, "Malformed RTP packet: extension data truncated");
                return Err(());
            }
            payloadstart += 4 + 4 * ext_len;
        }

        let mut payloadlength = recv_len - payloadstart;
        if flags & 0x20 != 0 {
            // Padding
            if recv_len == 0 {
                return Err(());
            }
            payloadlength -= buf[recv_len - 1] as usize;
        }

        if payloadlength == 0 || payloadstart + payloadlength > recv_len {
            logger(LogLevel::Debug, "Malformed RTP packet: invalid payload length");
            return Err(());
        }

        let payload_slice = rtp_skip_zx_header(&buf[payloadstart..payloadstart + payloadlength]);
        let start = payload_slice.as_ptr() as usize - buf.as_ptr() as usize;
        let end = start + payload_slice.len();
        return Ok((RTP_RET_RTP, start..end));
    }

    // Not an RTP packet: treat the entire packet as payload
    let whole = rtp_skip_zx_header(buf);
    let start = whole.as_ptr() as usize - buf.as_ptr() as usize;
    let end = start + whole.len();
    Ok((RTP_RET_NON_RTP, start..end))
}

/// Extract the RTP sequence number from a packet (bytes 2..4).
pub fn rtp_get_seqn(buf: &[u8]) -> Option<u16> {
    if buf.len() >= 4 {
        Some(u16::from_be_bytes([buf[2], buf[3]]))
    } else {
        None
    }
}

/// Queue a payload buffer directly to the connection (rtp_queue_buf_direct).
pub fn rtp_queue_buf_direct(conn: &mut Connection, buf_ref: &BufferRef) -> i64 {
    // Send headers lazily on first data packet
    if !conn.headers_sent {
        crate::stream::stream_send_http_headers(conn, "video/mp2t", None);
    }

    match conn.queue_buffer(buf_ref) {
        Ok(()) => buf_ref.payload_len() as i64,
        Err(()) => -1,
    }
}
