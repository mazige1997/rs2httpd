//! Client send queue with batching and backpressure
//! (port of src/send_queue.c / send_queue.h).

use crate::buffer_pool::{buffer_ref_snapshot, BufferRef, BufferType, BUFFER_POOL_BUFFER_SIZE};
use crate::status;
use std::collections::VecDeque;

pub const SEND_QUEUE_MAX_IOVECS: usize = 64;
pub const SEND_QUEUE_BATCH_BYTES: usize = 65536;

/// One queued entry: buffer + bytes already consumed from its payload.
#[derive(Clone)]
pub struct QueueEntry {
    pub buf: BufferRef,
    /// Bytes already sent from this entry's payload
    pub consumed: usize,
    /// Payload length for memory entries (snapshot at queue time)
    pub payload_len: usize,
}

#[derive(Default)]
pub struct SendQueue {
    entries: VecDeque<QueueEntry>,
    /// Unsent payload bytes; file entries are excluded
    pub total_bytes: usize,
    /// Full backing capacity retained by queued entries
    pub memory_bytes: usize,
    pub num_queued: usize,
}

impl SendQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn cleanup(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
        self.memory_bytes = 0;
        self.num_queued = 0;
    }

    /// The queue acquires a reference; the caller retains its own.
    pub fn add(&mut self, buf_ref: &BufferRef) -> Result<(), ()> {
        if buf_ref.0.typ != BufferType::Memory || buf_ref.payload_len() == 0 {
            return Ok(());
        }
        let capacity = buf_ref.capacity();
        let off = buf_ref.payload_offset();
        let len = buf_ref.payload_len();
        if off > capacity || len > capacity - off {
            crate::utils::logger(
                crate::utils::LogLevel::Error,
                &format!(
                    "send_queue_add: Invalid buffer parameters (offset={} len={} size={})",
                    off, len, capacity
                ),
            );
            return Err(());
        }

        self.entries.push_back(QueueEntry {
            buf: buf_ref.clone(),
            consumed: 0,
            payload_len: buf_ref.payload_len(),
        });
        self.total_bytes += buf_ref.payload_len();
        self.memory_bytes += capacity;
        self.num_queued += 1;
        Ok(())
    }

    /// Transfers ownership of file_fd only on success.
    pub fn add_file(&mut self, file_fd: i32, file_offset: i64, file_size: usize) -> Result<(), ()> {
        if file_fd < 0 || file_size == 0 {
            return Err(());
        }
        let r = BufferRef::from_file(file_fd, file_offset, file_size);
        self.entries.push_back(QueueEntry {
            buf: r,
            consumed: 0,
            payload_len: 0,
        });
        self.num_queued += 1;
        self.memory_bytes += BUFFER_POOL_BUFFER_SIZE;
        crate::utils::logger(
            crate::utils::LogLevel::Debug,
            &format!(
                "send_queue_add_file: Queued file fd={file_fd} offset={file_offset} size={file_size}"
            ),
        );
        Ok(())
    }

    /// Flush if accumulated bytes >= threshold.
    pub fn should_flush(&self) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        if self.total_bytes >= SEND_QUEUE_BATCH_BYTES {
            status::worker_stats_inc(|ws| &ws.batch_sends);
            return true;
        }
        false
    }

    fn pop_head(&mut self) {
        if let Some(entry) = self.entries.pop_front() {
            self.num_queued -= 1;
            let cap = if entry.buf.0.typ == BufferType::File {
                BUFFER_POOL_BUFFER_SIZE
            } else {
                entry.buf.capacity()
            };
            self.memory_bytes = self.memory_bytes.saturating_sub(cap);
            drop(entry);
        }
    }

    fn consume_memory(&mut self, mut sent: usize) {
        self.total_bytes = self.total_bytes.saturating_sub(sent);
        while sent > 0 {
            let head_len = match self.entries.front() {
                Some(e) => e.payload_len - e.consumed,
                None => return,
            };
            if sent < head_len {
                let e = self.entries.front_mut().unwrap();
                e.consumed += sent;
                return;
            }
            sent -= head_len;
            self.pop_head();
        }
    }

    /// Send at most max_bytes. Returns bytes sent; WouldBlock and Error are
    /// reported via the enum like the C -2/-1 return codes.
    #[cfg(unix)]
    pub fn send(&mut self, fd: i32, max_bytes: usize) -> SendStatus {
        use crate::platform::platform_sendfile;

        if self.entries.is_empty() || max_bytes == 0 {
            return SendStatus::Ok(0);
        }

        // Fast path: head has an immutable batch snapshot -> sendfile
        let shared = self.entries.front().unwrap().buf.clone();
        let shared_fd = shared.sendfile_fd();
        if shared_fd >= 0 {
            let head_entry = self.entries.front().unwrap();
            let offset_in_batch = head_entry.consumed as i64;
            let count = (head_entry.payload_len - head_entry.consumed).min(max_bytes);
            let mut offset = offset_in_batch;
            let sent = platform_sendfile(fd, shared_fd, &mut offset, count);
            if sent < 0 {
                let err = std::io::Error::last_os_error();
                let code = err.raw_os_error().unwrap_or(0);
                if code == libc::EINVAL || code == libc::ENOSYS || code == libc::EOPNOTSUPP {
                    // Keep this subscriber's fallback private
                    shared.disable_sendfile();
                } else {
                    return self.send_after_sendfile_skip(fd, max_bytes);
                }
            } else {
                if sent == 0 {
                    return SendStatus::Error; // snapshot must contain the batch
                }
                status::worker_stats_inc(|ws| &ws.total_sends);
                self.consume_memory(sent as usize);
                return SendStatus::Ok(sent as usize);
            }
        }

        self.send_after_sendfile_skip(fd, max_bytes)
    }

    #[cfg(unix)]
    fn send_after_sendfile_skip(&mut self, fd: i32, max_bytes: usize) -> SendStatus {
        // File head: sendfile() separately
        {
            let head = self.entries.front().unwrap().buf.clone();
            if let Some((file_fd, file_offset, file_size, file_sent)) = head.file_info() {
                let mut remaining = file_size - file_sent;
                if remaining > max_bytes {
                    remaining = max_bytes;
                }
                let mut offset = file_offset + file_sent as i64;
                let sent = crate::platform::platform_sendfile(fd, file_fd, &mut offset, remaining);
                if sent < 0 {
                    let err = std::io::Error::last_os_error();
                    let code = err.raw_os_error().unwrap_or(0);
                    if code == libc::EAGAIN {
                        status::worker_stats_inc(|ws| &ws.eagain_count);
                        return SendStatus::WouldBlock;
                    }
                    if code == libc::ENOBUFS {
                        status::worker_stats_inc(|ws| &ws.enobufs_count);
                        return SendStatus::WouldBlock;
                    }
                    crate::utils::logger(
                        crate::utils::LogLevel::Error,
                        &format!("Send queue: sendfile failed: {err}"),
                    );
                    return SendStatus::Error;
                }
                let new_sent = file_sent + sent as usize;
                head.set_file_sent(new_sent);
                if new_sent >= file_size {
                    self.pop_head();
                }
                status::worker_stats_inc(|ws| &ws.total_sends);
                return SendStatus::Ok(sent as usize);
            }
        }

        // Build iovec array from memory buffers
        let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(SEND_QUEUE_MAX_IOVECS);
        let mut remaining_budget = max_bytes;
        for entry in self.entries.iter() {
            if iovecs.len() >= SEND_QUEUE_MAX_IOVECS || remaining_budget == 0 {
                break;
            }
            if entry.buf.0.typ != BufferType::Memory {
                break; // file entry stops the batch
            }
            if entry.buf.sendfile_fd() >= 0 {
                break;
            }
            let payload = entry.buf.visible();
            let avail = payload.len() - entry.consumed.min(payload.len());
            let len = avail.min(remaining_budget);
            if len == 0 {
                break;
            }
            let ptr = unsafe { payload.as_ptr().add(entry.consumed) };
            iovecs.push(libc::iovec {
                iov_base: ptr as *mut libc::c_void,
                iov_len: len,
            });
            remaining_budget -= len;
        }

        if iovecs.is_empty() {
            return SendStatus::Ok(0);
        }

        let sent = unsafe {
            libc::sendmsg(
                fd,
                &(libc::msghdr {
                    msg_name: std::ptr::null_mut(),
                    msg_namelen: 0,
                    msg_iov: iovecs.as_mut_ptr(),
                    msg_iovlen: iovecs.len() as _,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                }) as *const libc::msghdr,
                libc::MSG_DONTWAIT | crate::platform::msg_nosignal_flag(),
            )
        };

        if sent < 0 {
            let err = std::io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0);
            if code == libc::EAGAIN {
                status::worker_stats_inc(|ws| &ws.eagain_count);
                return SendStatus::WouldBlock;
            }
            if code == libc::ENOBUFS {
                status::worker_stats_inc(|ws| &ws.enobufs_count);
                return SendStatus::WouldBlock;
            }
            crate::utils::logger(
                crate::utils::LogLevel::Debug,
                &format!("Send queue: sendmsg failed: {err}"),
            );
            return SendStatus::Error;
        }

        status::worker_stats_inc(|ws| &ws.total_sends);
        self.consume_memory(sent as usize);
        SendStatus::Ok(sent as usize)
    }

    /// Non-Unix fallback: one write() at a time (dev/test platforms only).
    #[cfg(not(unix))]
    pub fn send(&mut self, fd: i32, max_bytes: usize) -> SendStatus {
        let _ = (fd, max_bytes);
        SendStatus::Error
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendStatus {
    Ok(usize),
    WouldBlock,
    Error,
}
