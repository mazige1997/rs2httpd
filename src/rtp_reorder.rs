//! RTP packet reordering window (port of src/rtp_reorder.c).
//!
//! Delivery targets are abstracted through DeliverSink, mirroring the C
//! reorder's optional deliver callback: connections stream directly while
//! shared multicast sources append into shared batches.

use crate::buffer_pool::{buffer_ref_view, BufferRef};
use crate::rtp_fec::FecContext;
use crate::utils::logger;
use crate::utils::LogLevel;

pub const RTP_REORDER_WINDOW_SIZE_SMALL: u16 = 32;
pub const RTP_REORDER_WINDOW_SIZE_LARGE: u16 = 512;
pub const RTP_REORDER_INIT_COLLECT: usize = 8;

/// Delivery target for reordered packets (replaces conn/deliver in C).
pub trait DeliverSink {
    /// Deliver one packet (payload-only view for direct streaming).
    fn deliver(&mut self, buf: &BufferRef) -> i64;
    /// Deliver raw payload bytes (FEC-recovered packets).
    fn deliver_raw(&mut self, data: &[u8]) -> i64;
    /// Delivery targets that want per-packet payloads (FCC/snapshot) receive
    /// individual payloads through this hook during batch building.
    fn want_packets(&self) -> bool {
        false
    }
    fn deliver_packet_raw(&mut self, _data: &[u8]) -> i64 {
        0
    }
}

/// Direct-to-connection sink (rtp_queue_buf_direct path).
pub struct ConnSink<'a> {
    pub conn: &'a mut crate::connection::Connection,
    pub is_snapshot: bool,
}

impl<'a> ConnSink<'a> {
    fn snapshot_packet(&mut self, data: &[u8]) -> i64 {
        // Snapshot mode: feed the packet to the snapshot context.
        // Ownership is split via a temporary take/restore of the snapshot.
        let payload = data.to_vec();
        let snap = std::mem::take(&mut self.conn.stream.snapshot);
        let mut snap = snap;
        let r = crate::snapshot::snapshot_process_packet(&mut snap, &payload, self.conn);
        self.conn.stream.snapshot = snap;
        r
    }
}

impl<'a> DeliverSink for ConnSink<'a> {
    fn deliver(&mut self, buf: &BufferRef) -> i64 {
        if self.is_snapshot {
            let payload = buf.visible().to_vec();
            return self.snapshot_packet(&payload);
        }
        crate::rtp_payload::rtp_queue_buf_direct(self.conn, buf)
    }
    fn deliver_raw(&mut self, data: &[u8]) -> i64 {
        if self.is_snapshot {
            return self.snapshot_packet(data);
        }
        if !self.conn.headers_sent {
            crate::stream::stream_send_http_headers(self.conn, "video/mp2t", None);
        }
        if self.conn.queue_output(Some(data)) {
            data.len() as i64
        } else {
            -1
        }
    }
}

/// The reorder window stores payload buffers keyed by sequence number.
pub struct RtpReorder {
    slots: Vec<Option<BufferRef>>,
    seq: Vec<u16>,
    pub window_size: u16,
    window_mask: u16,
    pub base_seq: u16,
    pub count: usize,
    pub initialized: bool,
    pub phase: u8, // 0=not started, 1=collecting, 2=active
    pub name: &'static str,
    pub quiet: bool,
    lost_first: u16,
    lost_last: u16,
    lost_run: u32,
}

impl Default for RtpReorder {
    fn default() -> Self {
        Self::new(false)
    }
}

impl RtpReorder {
    pub fn new(use_fec: bool) -> RtpReorder {
        let window_size = if use_fec {
            RTP_REORDER_WINDOW_SIZE_LARGE
        } else {
            RTP_REORDER_WINDOW_SIZE_SMALL
        };
        RtpReorder {
            slots: (0..window_size).map(|_| None).collect(),
            seq: vec![0u16; window_size as usize],
            window_size,
            window_mask: window_size - 1,
            base_seq: 0,
            count: 0,
            initialized: true,
            phase: 0,
            name: "client",
            quiet: false,
            lost_first: 0,
            lost_last: 0,
            lost_run: 0,
        }
    }

    fn loss_log_flush(&mut self) {
        if self.lost_run == 0 {
            return;
        }
        if self.quiet {
            // Reported by the window this one duplicates
        } else if self.lost_run == 1 {
            logger(
                LogLevel::Debug,
                &format!("RTP reorder ({}): Lost 1 packet (seq {})", self.name, self.lost_first),
            );
        } else {
            logger(
                LogLevel::Debug,
                &format!(
                    "RTP reorder ({}): Lost {} packets (seq {}-{})",
                    self.name, self.lost_run, self.lost_first, self.lost_last
                ),
            );
        }
        self.lost_run = 0;
    }

    fn loss_note(&mut self, seq: u16) {
        if self.lost_run != 0 && seq == self.lost_last.wrapping_add(1) {
            self.lost_last = seq;
            self.lost_run += 1;
            return;
        }
        self.loss_log_flush();
        self.lost_first = seq;
        self.lost_last = seq;
        self.lost_run = 1;
    }

    pub fn cleanup(&mut self) {
        if !self.initialized {
            return;
        }
        self.loss_log_flush();
        for slot in self.slots.iter_mut() {
            *slot = None;
        }
        self.count = 0;
        self.phase = 0;
        self.initialized = false;
    }

    /// Widen a live window to the FEC size (rtp_reorder_grow).
    pub fn grow(&mut self) -> bool {
        if !self.initialized || self.window_size >= RTP_REORDER_WINDOW_SIZE_LARGE {
            return true;
        }
        let new_mask = RTP_REORDER_WINDOW_SIZE_LARGE - 1;
        let mut new_slots: Vec<Option<BufferRef>> = (0..RTP_REORDER_WINDOW_SIZE_LARGE).map(|_| None).collect();
        let mut new_seq = vec![0u16; RTP_REORDER_WINDOW_SIZE_LARGE as usize];

        for i in 0..self.window_size as usize {
            if let Some(buf) = &self.slots[i] {
                let slot = (self.seq[i] & new_mask) as usize;
                new_slots[slot] = Some(buf.clone());
                new_seq[slot] = self.seq[i];
            }
        }

        logger(
            LogLevel::Debug,
            &format!(
                "RTP reorder ({}): Window widened from {} to {} packets for FEC",
                self.name, self.window_size, RTP_REORDER_WINDOW_SIZE_LARGE
            ),
        );
        self.slots = new_slots;
        self.seq = new_seq;
        self.window_size = RTP_REORDER_WINDOW_SIZE_LARGE;
        self.window_mask = new_mask;
        true
    }

    /// Initialize an independent window at the same position (rtp_reorder_clone).
    pub fn clone_window(&self) -> Option<RtpReorder> {
        let mut dst = RtpReorder::new(self.window_size == RTP_REORDER_WINDOW_SIZE_LARGE);
        dst.base_seq = self.base_seq;
        dst.phase = self.phase;
        dst.count = self.count;
        for i in 0..self.window_size as usize {
            if let Some(buf) = &self.slots[i] {
                let view = buffer_ref_view(buf)?;
                dst.seq[i] = self.seq[i];
                dst.slots[i] = Some(view);
            }
        }
        Some(dst)
    }

    fn store_packet(&mut self, buf_ref: BufferRef, seqn: u16) {
        let slot = (seqn & self.window_mask) as usize;
        self.slots[slot] = Some(buf_ref);
        self.seq[slot] = seqn;
        self.count += 1;
    }

    fn flush_consecutive(
        &mut self,
        sink: &mut dyn DeliverSink,
        log_recovery: bool,
        fec: Option<&mut FecContext>,
    ) -> i64 {
        let mut total_bytes = 0i64;
        let mut flushed = 0usize;
        let start_seq = self.base_seq;
        let keep_for_fec = fec.as_ref().map(|f| f.is_enabled()).unwrap_or(false);

        while self.count > 0 {
            let slot = (self.base_seq & self.window_mask) as usize;
            let seq_match = self.seq[slot] == self.base_seq;
            let buf_present = self.slots[slot].is_some();

            if !buf_present || !seq_match {
                break;
            }

            let buf = self.slots[slot].clone().unwrap();
            let bytes = sink.deliver(&buf);
            if bytes > 0 {
                total_bytes += bytes;
            }

            if !keep_for_fec {
                self.slots[slot] = None;
            }
            self.base_seq = self.base_seq.wrapping_add(1);
            self.count -= 1;
            flushed += 1;
        }

        if log_recovery && flushed > 1 && !self.quiet {
            logger(
                LogLevel::Debug,
                &format!(
                    "RTP reorder ({}): Recovered {} out-of-order packets (seq {}-{})",
                    self.name,
                    flushed,
                    start_seq,
                    self.base_seq.wrapping_sub(1)
                ),
            );
        }

        // Release expired FEC groups when base_seq advances past their end_seq
        let mut fec = fec;
        if let Some(f) = fec.as_deref_mut() {
            if f.min_end_seq_valid() && (self.base_seq.wrapping_sub(f.min_end_seq()) as i16) > 0 {
                let base = self.base_seq;
                f.release_expired_groups(base, self);
            }
        }

        total_bytes
    }

    fn force_flush_until(
        &mut self,
        target_seq: u16,
        sink: &mut dyn DeliverSink,
        fec: Option<&mut FecContext>,
    ) -> i64 {
        let mut total_bytes = 0i64;
        let mut lost_count = 0usize;

        while (target_seq.wrapping_sub(self.base_seq) as i16) >= self.window_size as i16 {
            let slot = (self.base_seq & self.window_mask) as usize;
            let seq_match = self.seq[slot] == self.base_seq;
            let buf = self.slots[slot].clone();

            if let (Some(buf), true) = (buf, seq_match) {
                let bytes = sink.deliver(&buf);
                if bytes > 0 {
                    total_bytes += bytes;
                }
                self.count -= 1;
            } else {
                self.loss_note(self.base_seq);
                lost_count += 1;
            }
            self.slots[slot] = None;
            self.base_seq = self.base_seq.wrapping_add(1);
        }

        if lost_count > 0 {
            if let Some(fec) = fec {
                fec.packets_lost += lost_count as u64;
            }
        }

        total_bytes
    }

    /// Process RTP packet with reordering (rtp_reorder_insert).
    pub fn insert(
        &mut self,
        buf_ref: BufferRef,
        seqn: u16,
        sink: &mut dyn DeliverSink,
        fec: Option<&mut FecContext>,
    ) -> i64 {
        let mut total_bytes = 0i64;
        let slot = (seqn & self.window_mask) as usize;

        // Phase 0/1: collect initial packets
        if self.phase < 2 {
            if self.phase == 0 {
                self.base_seq = seqn;
                self.phase = 1;
            }

            if self.slots[slot].is_none() {
                self.store_packet(buf_ref, seqn);
                if (seqn.wrapping_sub(self.base_seq) as i16) < 0 {
                    self.base_seq = seqn;
                }
            }

            if self.count >= RTP_REORDER_INIT_COLLECT {
                self.phase = 2;
                logger(
                    LogLevel::Debug,
                    &format!(
                        "RTP reorder ({}): Init complete, base_seq={} ({} packets collected)",
                        self.name, self.base_seq, self.count
                    ),
                );
                total_bytes += self.flush_consecutive(sink, false, fec);
            }
            return total_bytes;
        }

        // Phase 2: active reordering
        let seq_diff = seqn.wrapping_sub(self.base_seq) as i16;

        // Case 1: expected sequence
        if seq_diff == 0 {
            let fec_enabled = fec.as_ref().map(|f| f.is_enabled()).unwrap_or(false);
            if self.count == 0 && !fec_enabled && self.slots[slot].is_none() {
                let bytes = sink.deliver(&buf_ref);
                self.base_seq = self.base_seq.wrapping_add(1);
                return bytes;
            }
            self.store_packet(buf_ref, seqn);
            return self.flush_consecutive(sink, true, fec);
        }

        // Case 2: late/duplicate packet
        if seq_diff < 0 {
            return 0;
        }

        // Case 3: beyond window -> force flush
        let mut fec_mut = fec;
        if seq_diff >= self.window_size as i16 {
            total_bytes += self.force_flush_until(seqn, sink, fec_mut.as_deref_mut());
        }

        // Duplicate in slot -> drop
        if self.slots[slot].is_some() && self.seq[slot] == seqn {
            return total_bytes;
        }
        self.store_packet(buf_ref, seqn);

        // A forced flush can leave base_seq on an already-arrived packet
        let base_slot = (self.base_seq & self.window_mask) as usize;
        if self.slots[base_slot].is_some() && self.seq[base_slot] == self.base_seq {
            total_bytes += self.flush_consecutive(sink, false, None);
        }

        // Case 4: try FEC recovery for base_seq (hole detected)
        if let Some(fec) = fec_mut.as_deref_mut() {
            if fec.is_enabled() && self.count > 0 {
                let recovered = fec.attempt_recovery(self.base_seq, self);
                if let Some(recovered) = recovered {
                    let bytes = sink.deliver_raw(&recovered);
                    if bytes > 0 {
                        total_bytes += bytes;
                    }
                    self.base_seq = self.base_seq.wrapping_add(1);
                    total_bytes += self.flush_consecutive(sink, false, None);
                }
            }
        }

        total_bytes
    }

    /// Deliver every buffered packet in sequence order (rtp_reorder_drain).
    pub fn drain(&mut self, sink: &mut dyn DeliverSink, fec: Option<&mut FecContext>) -> i64 {
        if !self.initialized || self.phase == 0 {
            return 0;
        }
        let mut total_bytes = 0i64;
        let mut lost_count = 0usize;
        let keep_for_fec = fec.as_ref().map(|f| f.is_enabled()).unwrap_or(false);

        let mut i = 0usize;
        while i < self.window_size as usize && self.count > 0 {
            let slot = (self.base_seq & self.window_mask) as usize;
            let seq_match = self.seq[slot] == self.base_seq;
            let buf = self.slots[slot].clone();

            if let (Some(buf), true) = (buf, seq_match) {
                let bytes = sink.deliver(&buf);
                if bytes > 0 {
                    total_bytes += bytes;
                }
                if !keep_for_fec {
                    self.slots[slot] = None;
                }
                self.count -= 1;
            } else {
                self.loss_note(self.base_seq);
                lost_count += 1;
            }
            self.base_seq = self.base_seq.wrapping_add(1);
            i += 1;
        }

        self.phase = 2;
        self.loss_log_flush();

        if lost_count > 0 {
            if let Some(fec) = fec {
                fec.packets_lost += lost_count as u64;
            }
        }

        total_bytes
    }

    /// Get packet by sequence number (for FEC recovery).
    pub fn get(&self, seq: u16) -> Option<&BufferRef> {
        let slot = (seq & self.window_mask) as usize;
        if self.slots[slot].is_some() && self.seq[slot] == seq {
            self.slots[slot].as_ref()
        } else {
            None
        }
    }

    /// Release already-delivered RTP buffers in a sequence range.
    pub fn release_range(&mut self, begin_seq: u16, end_seq: u16) {
        let mut seq = begin_seq;
        loop {
            let slot = (seq & self.window_mask) as usize;
            if self.slots[slot].is_some()
                && self.seq[slot] == seq
                && (seq.wrapping_sub(self.base_seq) as i16) < 0
            {
                self.slots[slot] = None;
            }
            if seq == end_seq {
                break;
            }
            seq = seq.wrapping_add(1);
        }
    }
}
