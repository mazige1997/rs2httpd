//! Shared multicast sources (port of src/multicast.c).
//!
//! Sources are shared within a worker: subscribers to the same group reuse
//! one joined socket, one reorder window and one FEC context. Reordered
//! payloads are accumulated into 64 KiB batches shared through buffer views;
//! snapshot/FCC subscribers receive individual payloads.

use crate::buffer_pool::{buffer_pool_alloc_batch, buffer_ref_snapshot, BufferRef, BUFFER_POOL_BATCH_SIZE};
use crate::config;
use crate::connection::Connection;
use crate::rtp_fec::FecContext;
use crate::rtp_payload::{rtp_get_payload, rtp_get_seqn, RTP_RET_FEC, RTP_RET_RTP};
use crate::rtp_reorder::{DeliverSink, RtpReorder};
use crate::service::Service;
use crate::stream::MCAST_TIMEOUT_SEC;
use crate::utils::{get_time_ms, logger, LogLevel};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Key identifying a shared multicast source.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct McastKey {
    pub group: SocketAddr,
    pub source: Option<IpAddr>,
    pub fec_port: u16,
    pub ifname: Option<String>,
}

pub fn mcast_key_from_service(service: &Service) -> Option<McastKey> {
    let group = service.addr?;
    let source = service.msrc_addr.map(|a| a.ip());
    Some(McastKey {
        group,
        source,
        fec_port: service.fec_port,
        ifname: crate::utils::get_upstream_interface_for_multicast(service.ifname.as_deref()),
    })
}

/// Join a multicast group on a new socket (port of join_mcast_group).
fn join_socket(service: &Service, is_fec: bool) -> Option<i32> {
    let cfg = config::config();
    let addr = if is_fec {
        let group = service.addr?;
        SocketAddr::new(group.ip(), service.fec_port)
    } else {
        service.addr?
    };
    let ifname = crate::utils::get_upstream_interface_for_multicast(service.ifname.as_deref());

    #[cfg(not(unix))]
    {
        let _ = (&cfg, &ifname);
        return None;
    }
    #[cfg(unix)]
    {
    let socket = match addr {
        SocketAddr::V4(_) => UdpSocket::bind("0.0.0.0:0").ok()?,
        SocketAddr::V6(_) => UdpSocket::bind("[::]:0").ok()?,
    };
    let socket = socket2::Socket::from(socket);

    use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};
    let _ = socket.set_reuse_address(true);
    let _ = crate::platform::set_socket_rcvbuf(socket.as_raw_fd(), cfg.udp_rcvbuf_size);

    if let Some(ifn) = &ifname {
        crate::utils::bind_to_upstream_interface(socket.as_raw_fd(), Some(ifn));
    }

    #[cfg(unix)]
    let fd = socket.into_raw_fd();

    #[cfg(unix)]
    {
        let source_ip = service.msrc_addr.map(|a| a.ip());
        let r = crate::platform::platform_mcast_join(fd, &addr, source_ip.as_ref(), 0);
        if r < 0 {
            let err = std::io::Error::last_os_error();
            logger(
                LogLevel::Error,
                &format!("Cannot join multicast group {}: {err}", addr),
            );
            unsafe {
                libc::close(fd);
            }
            return None;
        }

        let std_sock = UdpSocket::from(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
        let _ = std_sock.set_nonblocking(true);
        std::mem::forget(std_sock); // keep the raw fd alive
        Some(fd)
    }
    }
}

#[cfg(target_os = "linux")]
fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Rejoin by sending an unsolicited IGMPv2 membership report (Linux).
fn send_igmp_rejoin(group: &SocketAddr) {
    #[cfg(target_os = "linux")]
    unsafe {
        let v4 = match group {
            SocketAddr::V4(v) => *v,
            _ => return,
        };
        let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_IGMP);
        if fd < 0 {
            return;
        }
        let mut packet = [0u8; 28];
        let dst = v4.ip();
        packet[0] = 0x46;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 1; // TTL 1
        packet[9] = 2; // IPPROTO_IGMP
        packet[16..20].copy_from_slice(&dst.octets());
        packet[20] = 0x16; // IGMPv2 membership report
        packet[24..28].copy_from_slice(&dst.octets());
        let cksum = ip_checksum(&packet[20..28]);
        packet[22..24].copy_from_slice(&cksum.to_be_bytes());
        let ip_cksum = ip_checksum(&packet[0..20]);
        packet[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_be_bytes(dst.octets()),
            },
            sin_zero: [0; 8],
        };
        libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        libc::close(fd);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = group;
    }
}

/// One shared multicast source within a worker.
pub struct McastSource {
    pub key: McastKey,
    pub sock: i32,
    pub fec_sock: i32,
    pub reorder: RtpReorder,
    pub fec: FecContext,
    batch: Option<BufferRef>,
    batch_used: usize,
    /// Subscribers: (subscriber_id, connection)
    pub subscribers: Vec<(u64, Arc<Mutex<Connection>>)>,
    /// Subscribers needing per-packet delivery (snapshot/FCC)
    pub packet_subscribers: Vec<(u64, Arc<Mutex<Connection>>)>,
    pub last_data_ms: i64,
    pub last_rejoin_ms: i64,
}

static NEXT_SUBSCRIBER_ID: AtomicU64 = AtomicU64::new(1);

/// Batch-building sink used as the shared source's reorder deliver target
/// (port of mcast_source_append / mcast_source_fanout).
pub struct BatchSink<'a> {
    pub source: &'a mut McastSource,
}

impl<'a> DeliverSink for BatchSink<'a> {
    fn deliver(&mut self, buf: &BufferRef) -> i64 {
        let payload = buf.visible();
        let len = payload.len();

        // Per-packet subscribers get every payload individually
        if !self.source.packet_subscribers.is_empty() {
            for (_, conn) in self.source.packet_subscribers.iter() {
                let mut c = conn.lock().unwrap();
                if !c.headers_sent {
                    crate::stream::stream_send_http_headers(&mut c, "video/mp2t", None);
                }
                // FCC transition (fcc_handle_mcast_transition /
                // fcc_handle_mcast_active): while the unicast stream is being
                // drained, buffer multicast packets; once the FCC session is
                // complete, flush the pending chain first and then deliver.
                let mut skip_delivery = false;
                if let Some(fcc_shared) = c.stream.fcc.clone() {
                    let flush: Option<Vec<Vec<u8>>> = {
                        let mut fcc = fcc_shared.lock().unwrap();
                        if !fcc.initialized {
                            None
                        } else {
                            let seqn = rtp_get_seqn(buf.full_datagram());
                            if fcc.state == crate::fcc::FccState::McastRequested {
                                // The termination message must name the first
                                // multicast media sequence.
                                if !fcc.term_sent {
                                    if let (Some(tx), Some(seq)) = (&fcc.mcast_first_seq_tx, seqn) {
                                        let _ = tx.send(seq);
                                    }
                                }
                                fcc.pending.push(payload.to_vec());
                                // Unicast may already have caught up.
                                if fcc.unicast_reached_term() {
                                    fcc.state = crate::fcc::FccState::McastActive;
                                }
                            }
                            if fcc.state == crate::fcc::FccState::McastActive && !fcc.pending.is_empty() {
                                Some(std::mem::take(&mut fcc.pending))
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(pending) = flush {
                        drop(c);
                        for p in &pending {
                            let mut c2 = conn.lock().unwrap();
                            if c2.queue_output(Some(p)) {
                                crate::worker::notify_write_by_conn(conn);
                            }
                        }
                        c = conn.lock().unwrap();
                    }
                    skip_delivery = {
                        let fcc = fcc_shared.lock().unwrap();
                        fcc.initialized && fcc.state == crate::fcc::FccState::McastRequested
                    };
                }
                if skip_delivery {
                    continue;
                }
                if c.queue_output(Some(payload)) {
                    crate::worker::notify_write_by_conn(conn);
                }
            }
        }

        // Flush a mixed-protocol batch before a non-RTP payload
        let is_rtp = rtp_get_seqn(buf.full_datagram()).is_some();

        if self.source.batch.is_none() && len > 0 {
            self.source.batch = buffer_pool_alloc_batch();
            self.source.batch_used = 0;
        }

        let need_flush = self
            .source
            .batch
            .as_ref()
            .map(|b| self.source.batch_used + len > b.capacity())
            .unwrap_or(false);
        if need_flush {
            self.source.flush_batch();
            self.source.batch = buffer_pool_alloc_batch();
            self.source.batch_used = 0;
        }

        if let Some(batch) = self.source.batch.as_ref() {
            unsafe {
                let storage = batch.storage_slice_mut();
                storage[self.source.batch_used..self.source.batch_used + len].copy_from_slice(payload);
            }
            self.source.batch_used += len;
            batch.set_size(self.source.batch_used);
        }

        // Flush immediately when a non-RTP packet arrives (keeps raw datagram
        // boundaries, e.g. FCC content)
        if !is_rtp {
            self.source.flush_batch();
        }

        len as i64
    }

    fn deliver_raw(&mut self, data: &[u8]) -> i64 {
        // FEC-recovered payloads follow the same path
        self.deliver_owned(data)
    }
}

impl<'a> BatchSink<'a> {
    fn deliver_owned(&mut self, payload: &[u8]) -> i64 {
        if !self.source.packet_subscribers.is_empty() {
            for (_, conn) in self.source.packet_subscribers.iter() {
                let mut c = conn.lock().unwrap();
                if !c.headers_sent {
                    crate::stream::stream_send_http_headers(&mut c, "video/mp2t", None);
                }
                if c.queue_output(Some(payload)) {
                    crate::worker::notify_write_by_conn(conn);
                }
            }
        }

        if self.source.batch.is_none() {
            self.source.batch = buffer_pool_alloc_batch();
            self.source.batch_used = 0;
        }
        let need_flush = self
            .source
            .batch
            .as_ref()
            .map(|b| self.source.batch_used + payload.len() > b.capacity())
            .unwrap_or(false);
        if need_flush {
            self.source.flush_batch();
            self.source.batch = buffer_pool_alloc_batch();
            self.source.batch_used = 0;
        }
        if let Some(batch) = self.source.batch.as_ref() {
            unsafe {
                let storage = batch.storage_slice_mut();
                storage[self.source.batch_used..self.source.batch_used + payload.len()].copy_from_slice(payload);
            }
            self.source.batch_used += payload.len();
            batch.set_size(self.source.batch_used);
        }
        payload.len() as i64
    }
}

impl McastSource {
    /// Fan the current batch out to all subscribers (mcast_source_fanout).
    pub fn flush_batch(&mut self) {
        let Some(batch) = self.batch.take() else {
            return;
        };
        if self.batch_used == 0 {
            return;
        }
        self.batch_used = 0;

        // One immutable RAM snapshot lets sendfile share the pages
        buffer_ref_snapshot(&batch);

        for (_, conn) in self.subscribers.iter() {
            let view = crate::buffer_pool::buffer_ref_view(&batch);
            let mut c = conn.lock().unwrap();
            if !c.headers_sent {
                crate::stream::stream_send_http_headers(&mut c, "video/mp2t", None);
            }
            let _ = c.queue_buffer(&view.unwrap());
            drop(c);
            crate::worker::notify_write_by_conn(conn);
        }
    }

    fn rejoin(&self) {
        send_igmp_rejoin(&self.key.group);
    }
}

/// Registry of shared multicast sources within a worker.
#[derive(Default)]
pub struct McastRegistry {
    pub sources: HashMap<McastKey, McastSource>,
}

impl McastRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a subscriber to an existing matching source or join a new one
    /// (port of mcast_session_join).
    pub fn join(&mut self, conn_arc: Arc<Mutex<Connection>>, service: &Service) -> Option<u64> {
        let key = mcast_key_from_service(service)?;

        let is_packet_subscriber = {
            let conn = conn_arc.lock().unwrap();
            conn.stream.snapshot.active() || service.fcc_addr.is_some()
        };

        if !self.sources.contains_key(&key) {
            let sock = join_socket(service, false)?;
            let fec_sock = if key.fec_port > 0 {
                join_socket(service, true).unwrap_or(-1)
            } else {
                -1
            };

            let use_fec = key.fec_port > 0;
            let mut reorder = RtpReorder::new(use_fec);
            reorder.name = "multicast source";
            let fec = FecContext::new(key.fec_port);

            logger(
                LogLevel::Info,
                &format!(
                    "Joined multicast group {} (source: {:?}, fec port: {})",
                    key.group, key.source, key.fec_port
                ),
            );

            self.sources.insert(
                key.clone(),
                McastSource {
                    key: key.clone(),
                    sock,
                    fec_sock,
                    reorder,
                    fec,
                    batch: None,
                    batch_used: 0,
                    subscribers: Vec::new(),
                    packet_subscribers: Vec::new(),
                    last_data_ms: get_time_ms(),
                    last_rejoin_ms: get_time_ms(),
                },
            );
        }

        let source = self.sources.get_mut(&key).unwrap();
        let sub_id = NEXT_SUBSCRIBER_ID.fetch_add(1, Ordering::Relaxed);
        if is_packet_subscriber {
            source.packet_subscribers.push((sub_id, conn_arc));
        } else {
            source.subscribers.push((sub_id, conn_arc));
        }
        Some(sub_id)
    }

    /// Update the stream context of a joined subscriber.
    pub fn attach_stream(&mut self, key: &McastKey, sub_id: u64) {
        if let Some(source) = self.sources.get_mut(key) {
            let _ = (source, sub_id);
        }
    }

    /// Detach a subscriber; the last one releases the sockets.
    pub fn leave(&mut self, key: &McastKey, sub_id: u64) {
        if let Some(source) = self.sources.get_mut(key) {
            source.subscribers.retain(|(id, _)| *id != sub_id);
            source.packet_subscribers.retain(|(id, _)| *id != sub_id);
            if source.subscribers.is_empty() && source.packet_subscribers.is_empty() {
                #[cfg(unix)]
                unsafe {
                    if source.sock >= 0 {
                        libc::close(source.sock);
                    }
                    if source.fec_sock >= 0 {
                        libc::close(source.fec_sock);
                    }
                }
                self.sources.remove(key);
                logger(LogLevel::Debug, &format!("Left multicast group {}", key.group));
            }
        }
    }

    /// Receive datagrams from a source and distribute to subscribers
    /// (port of mcast_session_handle_event / mcast_worker_receive).
    pub fn receive_source(&mut self, key: &McastKey, fd: i32, now: i64, is_fec_socket: bool) {
        let Some(source) = self.sources.get_mut(key) else {
            return;
        };
        if source.subscribers.is_empty() && source.packet_subscribers.is_empty() {
            return;
        }
        source.last_data_ms = now;

        let mut buf = [0u8; 2048];
        let mut received = 0;
        loop {
            #[cfg(unix)]
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            #[cfg(not(unix))]
            let n: isize = -1;
            if n <= 0 {
                break;
            }
            let n = n as usize;
            received += 1;
            if received > 64 {
                break; // keep one source from starving others
            }

            if is_fec_socket {
                // Dedicated FEC socket: whole datagram is a FEC packet
                let full = buf[..n].to_vec();
                let mut fec = std::mem::replace(&mut source.fec, FecContext::new(0));
                fec.process_packet(&full, &mut source.reorder);
                source.fec = fec;
                continue;
            }

            let (kind, payload_range) = match rtp_get_payload(&buf[..n]) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let payload = &buf[..n][payload_range.start..payload_range.end];

            if kind == RTP_RET_FEC {
                let full = buf[..n].to_vec();
                let mut fec = std::mem::replace(&mut source.fec, FecContext::new(0));
                fec.process_packet(&full, &mut source.reorder);
                source.fec = fec;
                continue;
            }
            let _ = RTP_RET_RTP;

            let seqn = rtp_get_seqn(&buf[..n]);

            // Store the full datagram in a batch pool buffer; the payload
            // window starts past the RTP header.
            let Some(buf_ref) = buffer_pool_alloc_batch() else {
                logger(LogLevel::Warn, "Multicast batch pool exhausted");
                continue;
            };
            unsafe {
                let storage = buf_ref.storage_slice_mut();
                storage[..n].copy_from_slice(&buf[..n]);
            }
            let header_len = n - payload.len();
            buf_ref.set_data_offset(header_len);
            buf_ref.set_size(payload.len());

            // Take the reorder window out of the source so the sink can hold
            // the rest of the source during delivery.
            let mut reorder = std::mem::replace(
                &mut source.reorder,
                RtpReorder::new(source.key.fec_port > 0),
            );
            let mut sink = BatchSink { source };
            reorder.insert(buf_ref, seqn.unwrap_or(0), &mut sink, None);
            sink.source.reorder = reorder;
        }
        // Flush a partial batch so slow producers do not hold data
        let source = self.sources.get_mut(key).unwrap();
        source.flush_batch();
    }

    /// Periodic tick for all sources: timeout, rejoin, flush (mcast tick).
    pub fn tick(&mut self, now: i64) -> Vec<Arc<Mutex<Connection>>> {
        let mut timed_out_conns = Vec::new();
        let rejoin_interval = config::config().mcast_rejoin_interval as i64;
        let keys: Vec<McastKey> = self.sources.keys().cloned().collect();
        let mut to_remove = Vec::new();
        for key in keys {
            let source = self.sources.get_mut(&key).unwrap();
            if source.batch.is_some() {
                source.flush_batch();
            }
            if rejoin_interval > 0 && now - source.last_rejoin_ms >= rejoin_interval * 1000 {
                source.last_rejoin_ms = now;
                source.rejoin();
            }
            let timeout_ms = MCAST_TIMEOUT_SEC * 1000;
            if now - source.last_data_ms > timeout_ms {
                logger(LogLevel::Debug, &format!("Multicast source {} timed out", key.group));
                to_remove.push(key);
            }
        }
        for key in to_remove {
            if let Some(source) = self.sources.remove(&key) {
                for (_, conn) in source.subscribers.iter().chain(source.packet_subscribers.iter()) {
                    let mut c = conn.lock().unwrap();
                    c.begin_drain_close();
                    timed_out_conns.push(conn.clone());
                }
            }
        }
        timed_out_conns
    }
}

impl McastSource {
    fn fec_opt(&mut self) -> Option<&mut FecContext> {
        Some(&mut self.fec)
    }
}
