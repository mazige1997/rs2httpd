//! RTP FEC group management (port of src/rtp_fec.c / rtp_fec.h).

use crate::buffer_pool::BUFFER_POOL_BUFFER_SIZE;
use crate::rtp_reorder::RtpReorder;
use crate::rs_fec::RsFec;
use crate::utils::logger;
use crate::utils::LogLevel;

pub const FEC_MAX_GROUPS: usize = 32;
pub const FEC_PAYLOAD_TYPE_1: u8 = 127;
pub const FEC_PAYLOAD_TYPE_2: u8 = 97;

#[inline]
pub fn fec_is_payload_type(payload_type: u8) -> bool {
    payload_type == FEC_PAYLOAD_TYPE_1 || payload_type == FEC_PAYLOAD_TYPE_2
}

#[inline]
pub fn seq_diff(a: u16, b: u16) -> i16 {
    a.wrapping_sub(b) as i16
}

#[inline]
pub fn seq_in_range(seq: u16, begin: u16, end: u16) -> bool {
    seq_diff(seq, begin) >= 0 && seq_diff(end, seq) >= 0
}

/// Stored FEC packet data.
#[derive(Default)]
pub struct FecPacket {
    pub data: Option<Vec<u8>>,
    pub received: bool,
}

/// FEC group: one encoding block. RTP packets live in the reorder buffer.
#[derive(Default)]
pub struct FecGroup {
    pub begin_seq: u16,
    pub end_seq: u16,
    pub k: i32,
    pub m: i32,
    pub rtp_len: u16,
    pub fec_received: i32,
    pub fec_slots: Option<Vec<FecPacket>>,
}

impl FecGroup {
    fn free(&mut self) {
        self.fec_slots = None;
    }
}

/// FEC context (fec_context_t).
pub struct FecContext {
    pub initialized: bool,
    pub fec_port: u16,
    pub fec_active: bool,
    pub groups: Option<Vec<FecGroup>>,

    pub min_end_seq_val: u16,
    pub min_end_seq_valid_flag: bool,

    pub rs_decoder: Option<RsFec>,
    pub rs_k: i32,
    pub rs_m: i32,

    pub packets_lost: u64,
    pub recovery_successes: u64,
}

impl Default for FecContext {
    fn default() -> Self {
        Self::new(0)
    }
}

impl FecContext {
    pub fn new(fec_port: u16) -> FecContext {
        FecContext {
            initialized: true,
            fec_port,
            fec_active: false,
            groups: None,
            min_end_seq_val: 0,
            min_end_seq_valid_flag: false,
            rs_decoder: None,
            rs_k: 0,
            rs_m: 0,
            packets_lost: 0,
            recovery_successes: 0,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.fec_port > 0 || self.fec_active
    }

    pub fn min_end_seq(&self) -> u16 {
        self.min_end_seq_val
    }

    pub fn min_end_seq_valid(&self) -> bool {
        self.min_end_seq_valid_flag
    }

    fn recalc_min_end_seq(&mut self) {
        self.min_end_seq_valid_flag = false;
        if let Some(groups) = &self.groups {
            for grp in groups {
                if grp.fec_slots.is_none() {
                    continue;
                }
                if !self.min_end_seq_valid_flag || seq_diff(grp.end_seq, self.min_end_seq_val) < 0 {
                    self.min_end_seq_val = grp.end_seq;
                    self.min_end_seq_valid_flag = true;
                }
            }
        }
    }

    pub fn cleanup(&mut self) {
        if !self.initialized {
            return;
        }
        if let Some(groups) = self.groups.as_mut() {
            for grp in groups.iter_mut() {
                grp.free();
            }
        }
        self.groups = None;
        self.rs_decoder = None;

        if self.is_enabled() && (self.packets_lost > 0 || self.recovery_successes > 0) {
            let total_loss = self.packets_lost + self.recovery_successes;
            let recovery_pct = if total_loss > 0 {
                (self.recovery_successes * 100 / total_loss) as i32
            } else {
                0
            };
            logger(
                LogLevel::Info,
                &format!(
                    "FEC stats: {total_loss} total loss, {} recovered ({recovery_pct}%)",
                    self.recovery_successes
                ),
            );
        }
        self.initialized = false;
    }

    /// Start using FEC found on the media port.
    pub fn activate(&mut self, reorder: &mut RtpReorder) {
        if !self.fec_active {
            self.fec_active = true;
            logger(LogLevel::Info, "FEC: Activated (first FEC packet received)");
        }
        reorder.grow();
    }

    /// Find or create a FEC group for the given sequence range.
    fn find_or_create_group(
        &mut self,
        begin_seq: u16,
        end_seq: u16,
        k: i32,
        m: i32,
        rtp_len: u16,
        reorder: &mut RtpReorder,
    ) -> Option<usize> {
        // Skip if the group is already expired (base_seq > end_seq)
        if seq_diff(reorder.base_seq, end_seq) > 0 {
            return None;
        }

        if self.groups.is_none() {
            self.groups = Some((0..FEC_MAX_GROUPS).map(|_| FecGroup::default()).collect());
        }
        let groups = self.groups.as_mut().unwrap();

        // Look for an existing group
        for (i, grp) in groups.iter().enumerate() {
            if grp.fec_slots.is_some() && grp.begin_seq == begin_seq && grp.end_seq == end_seq {
                return Some(i);
            }
        }

        // Find an empty slot
        let mut new_idx: Option<usize> = None;
        for (i, grp) in groups.iter().enumerate() {
            if grp.fec_slots.is_none() {
                new_idx = Some(i);
                break;
            }
        }

        let mut evicted = false;
        if new_idx.is_none() {
            // Evict oldest (largest distance from the new group's begin_seq)
            let mut oldest_idx = 0usize;
            let mut max_diff: i16 = 0;
            for (i, grp) in groups.iter().enumerate() {
                let diff = begin_seq.wrapping_sub(grp.begin_seq) as i16;
                if diff > max_diff {
                    max_diff = diff;
                    oldest_idx = i;
                }
            }
            new_idx = Some(oldest_idx);
            let old = &groups[oldest_idx];
            // Release RTP buffers for the evicted group
            reorder.release_range(old.begin_seq, old.end_seq);
            evicted = true;
        }

        let idx = new_idx.unwrap();
        let grp = &mut groups[idx];
        grp.free();
        grp.begin_seq = begin_seq;
        grp.end_seq = end_seq;
        grp.k = k;
        grp.m = m;
        grp.rtp_len = rtp_len;
        grp.fec_received = 0;
        grp.fec_slots = Some((0..m as usize).map(|_| FecPacket::default()).collect());

        if !self.min_end_seq_valid_flag || seq_diff(end_seq, self.min_end_seq_val) < 0 {
            self.min_end_seq_val = end_seq;
            self.min_end_seq_valid_flag = true;
        } else if evicted {
            self.recalc_min_end_seq();
        }

        Some(idx)
    }

    /// Process a received FEC packet (fec_process_packet).
    pub fn process_packet(&mut self, data: &[u8], reorder: &mut RtpReorder) -> i32 {
        let info = match parse_fec_packet(data) {
            Ok(info) => info,
            Err(_) => return -1,
        };

        self.activate(reorder);

        let idx = match self.find_or_create_group(
            info.begin_seq,
            info.end_seq,
            info.k,
            info.m,
            info.rtp_len,
            reorder,
        ) {
            Some(i) => i,
            None => return 0, // expired group or allocation failure
        };

        let groups = self.groups.as_mut().unwrap();
        let grp = &mut groups[idx];
        if info.redund_idx >= grp.m as usize {
            return 0;
        }

        if let Some(slots) = grp.fec_slots.as_mut() {
            let slot = &mut slots[info.redund_idx];
            if !slot.received {
                slot.data = Some(info.parity.to_vec());
                slot.received = true;
                grp.fec_received += 1;
            }
        }

        0
    }

    /// Attempt to recover a lost RTP packet (fec_attempt_recovery).
    pub fn attempt_recovery(&mut self, seq: u16, reorder: &mut RtpReorder) -> Option<Vec<u8>> {
        if !self.is_enabled() || self.groups.is_none() {
            return None;
        }

        // Find the group containing this sequence
        let groups = self.groups.as_ref().unwrap();
        let grp_idx = groups.iter().position(|g| {
            g.fec_slots.is_some() && seq_in_range(seq, g.begin_seq, g.end_seq)
        })?;

        let (grp_k, grp_m, grp_rtp_len, grp_begin) = {
            let grp = &groups[grp_idx];
            (grp.k, grp.m, grp.rtp_len, grp.begin_seq)
        };

        if grp_k as usize > reorder.window_size as usize || grp_k as usize > crate::rs_fec::RS_FEC_MAX_DATA {
            return None;
        }

        // Check if we have enough packets for recovery
        let mut available = groups[grp_idx].fec_received as usize;
        for i in 0..grp_k as usize {
            if reorder.get(grp_begin.wrapping_add(i as u16)).is_some() {
                available += 1;
            }
        }
        if available < grp_k as usize {
            return None;
        }

        // Get or create the RS decoder
        if self.rs_decoder.is_none() || self.rs_k != grp_k || self.rs_m != grp_m {
            match RsFec::new(grp_k as usize, grp_m as usize) {
                Some(dec) => {
                    self.rs_decoder = Some(dec);
                    self.rs_k = grp_k;
                    self.rs_m = grp_m;
                }
                None => {
                    logger(
                        LogLevel::Error,
                        &format!("FEC: Failed to create RS decoder for k={grp_k} m={grp_m}"),
                    );
                    return None;
                }
            }
        }

        let mut data_ptrs: Vec<Vec<u8>> = Vec::with_capacity(grp_k as usize);
        let mut fec_ptrs: Vec<&[u8]> = Vec::with_capacity(grp_m as usize);
        let mut lost_map = vec![0i32; (grp_k + grp_m) as usize];
        let mut had_data = vec![false; grp_k as usize];

        // Prepare RTP data pointers (complete RTP packets from slot start)
        for i in 0..grp_k as usize {
            let seq_i = grp_begin.wrapping_add(i as u16);
            let r = reorder.get(seq_i);
            match r {
                Some(r) => {
                    // Full RTP packet = data before payload (header) + payload
                    let visible = r.visible();
                    // We store payload-only buffers; reconstruct the full RTP
                    // packet is impossible without the header. The C code
                    // stores buffers that begin at the RTP header
                    // (data points to the datagram start). In our port the
                    // reorder window stores the payload slice; the RTP header
                    // is reconstructed from the FEC-known rtp_len is not
                    // possible, so we operate on what we have: header bytes
                    // are unavailable, matching FEC requires the full packet.
                    // To stay compatible we store full datagrams in the
                    // reorder window (see multicast.rs), so visible() covers
                    // the complete RTP packet when configured so.
                    let full = r.full_datagram();
                    if full.len() >= grp_rtp_len as usize {
                        data_ptrs.push(full.to_vec());
                        had_data[i] = true;
                        lost_map[i] = 1;
                        continue;
                    }
                    // Shorter than rtp_len: zero-pad to rtp_len
                    let mut buf = vec![0u8; grp_rtp_len as usize];
                    buf[..full.len()].copy_from_slice(full);
                    data_ptrs.push(buf);
                    had_data[i] = true;
                    lost_map[i] = 1;
                }
                None => {
                    data_ptrs.push(vec![0u8; grp_rtp_len as usize]);
                    lost_map[i] = 0;
                }
            }
        }

        // Prepare FEC parity pointers
        {
            let groups = self.groups.as_ref().unwrap();
            let grp = &groups[grp_idx];
            for i in 0..grp.m as usize {
                if let Some(slots) = &grp.fec_slots {
                    if slots[i].received {
                        let d = slots[i].data.as_ref().unwrap();
                        if d.len() < grp.rtp_len as usize {
                            logger(LogLevel::Debug, "FEC: Parity data size mismatch");
                            return None;
                        }
                        fec_ptrs.push(&d[..]);
                        lost_map[grp_k as usize + i] = 1;
                    } else {
                        fec_ptrs.push(&[]);
                    }
                }
            }
        }

        // RS decode
        let decoder = self.rs_decoder.as_ref().unwrap();
        if decoder
            .decode(&mut data_ptrs, &fec_ptrs, &mut lost_map, grp_rtp_len as usize)
            .is_err()
        {
            logger(LogLevel::Debug, "FEC: RS decode failed");
            return None;
        }

        // Return the recovered target without the RTP header
        let target = seq_diff(seq, grp_begin) as usize;
        let recovered_full = &data_ptrs[target];
        match crate::rtp_payload::rtp_get_payload(recovered_full) {
            Ok((1, pr)) => {
                self.recovery_successes += 1;
                logger(
                    LogLevel::Debug,
                    &format!("FEC: Recovered seq={seq} payload_len={}", pr.len()),
                );
                Some(recovered_full[pr.start..pr.end].to_vec())
            }
            _ => {
                logger(LogLevel::Debug, "FEC: Recovered data is not valid RTP");
                None
            }
        }
    }

    /// Release expired groups (fec_release_expired_groups).
    pub fn release_expired_groups(&mut self, base_seq: u16, reorder: &mut RtpReorder) {
        if let Some(groups) = self.groups.as_mut() {
            for grp in groups.iter_mut() {
                if grp.fec_slots.is_none() {
                    continue;
                }
                if seq_diff(base_seq, grp.end_seq) > 0 {
                    reorder.release_range(grp.begin_seq, grp.end_seq);
                    grp.free();
                }
            }
        }
        self.recalc_min_end_seq();
    }
}

/// Fields of a validated FEC packet in host byte order.
pub struct FecPacketInfo {
    pub begin_seq: u16,
    pub end_seq: u16,
    pub k: i32,
    pub m: i32,
    pub redund_idx: usize,
    pub rtp_len: u16,
    pub parity_len: u16,
    pub parity: Vec<u8>,
}

fn parse_fec_packet(data: &[u8]) -> Result<FecPacketInfo, ()> {
    let len = data.len();
    if len < 24 {
        return Err(());
    }
    if (data[0] & 0xC0) != 0x80 || !fec_is_payload_type(data[1] & 0x7F) {
        return Err(());
    }

    let mut rtp_header_len = 12usize;
    rtp_header_len += (data[0] & 0x0F) as usize * 4;
    if data[0] & 0x10 != 0 {
        if rtp_header_len + 4 > len {
            return Err(());
        }
        let ext_len = u16::from_be_bytes([data[rtp_header_len + 2], data[rtp_header_len + 3]]) as usize;
        rtp_header_len += 4 + 4 * ext_len;
    }

    let parity_offset = rtp_header_len + 12; // sizeof(fec_packet_header_t)
    if parity_offset > len {
        return Err(());
    }

    // fec_packet_header_t: begin_seq(2) end_seq(2) redund_num(1) redund_idx(1)
    //                      fec_len(2) rtp_len(2) reserved(2) — big endian
    let hdr = &data[rtp_header_len..parity_offset];
    let begin_seq = u16::from_be_bytes([hdr[0], hdr[1]]);
    let end_seq = u16::from_be_bytes([hdr[2], hdr[3]]);
    let redund_num = hdr[4];
    let redund_idx = hdr[5];
    let fec_len = u16::from_be_bytes([hdr[6], hdr[7]]);
    let rtp_len = u16::from_be_bytes([hdr[8], hdr[9]]);

    let k = seq_diff(end_seq, begin_seq) as i32 + 1;
    if rtp_len < 12 || rtp_len as usize > BUFFER_POOL_BUFFER_SIZE {
        logger(LogLevel::Debug, &format!("FEC: Invalid RTP packet length {rtp_len}"));
        return Err(());
    }
    if k <= 0 || redund_num == 0 {
        logger(LogLevel::Debug, &format!("FEC: Invalid k={k} or m={redund_num}"));
        return Err(());
    }
    if redund_idx as i32 >= redund_num as i32 {
        logger(
            LogLevel::Debug,
            &format!("FEC: Invalid redund_idx={redund_idx} >= m={redund_num}"),
        );
        return Err(());
    }
    if parity_offset + fec_len as usize > len {
        logger(LogLevel::Debug, "FEC: Truncated FEC data");
        return Err(());
    }

    // SAFETY note: parity is copied; the caller's buffer may be reused.
    let parity: Vec<u8> = data[parity_offset..parity_offset + fec_len as usize].to_vec();

    Ok(FecPacketInfo {
        begin_seq,
        end_seq,
        k,
        m: redund_num as i32,
        redund_idx: redund_idx as usize,
        rtp_len,
        parity_len: fec_len,
        parity,
    })
}

/// Check whether a packet is well-formed FEC parity (fec_packet_is_valid).
pub fn fec_packet_is_valid(data: &[u8]) -> bool {
    parse_fec_packet(data).is_ok()
}
