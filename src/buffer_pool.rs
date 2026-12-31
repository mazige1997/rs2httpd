//! Reference-counted buffer pool (port of src/buffer_pool.c / buffer_pool.h).
//!
//! Three pools live in each worker: media (1536 B), control (1536 B) and
//! multicast batch (64 KiB) buffers. Buffers are reference counted; views
//! share the backing storage of another buffer (owner chain), mirroring
//! buffer_ref_view().

use crate::config;
use crate::status;
use crate::utils::{logger, worker_id, LogLevel};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub const BUFFER_POOL_ALIGNMENT: usize = 64;
pub const BUFFER_POOL_INITIAL_SIZE: usize = 128;
pub const BUFFER_POOL_EXPAND_SIZE: usize = 128;
pub const BUFFER_POOL_BUFFER_SIZE: usize = 1536;
pub const BUFFER_POOL_LOW_WATERMARK: usize = 32;
pub const BUFFER_POOL_HIGH_WATERMARK: usize = BUFFER_POOL_INITIAL_SIZE * 3;
/// Keep shared output below 64 KiB, including the last complete RTP payload.
pub const BUFFER_POOL_BATCH_SIZE: usize = 65536;

pub const CONTROL_POOL_INITIAL_SIZE: usize = 16;
pub const CONTROL_POOL_EXPAND_SIZE: usize = 16;
pub const CONTROL_POOL_MAX_BUFFERS: usize = 4096;
pub const CONTROL_POOL_LOW_WATERMARK: usize = 4;
pub const CONTROL_POOL_HIGH_WATERMARK: usize = CONTROL_POOL_INITIAL_SIZE * 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferType {
    Memory,
    File,
}

/// Pool segment: one allocation holding num_buffers * buffer_size bytes.
pub struct PoolSegment {
    pub buffers: Vec<u8>,
    pub buffer_size: usize,
    pub num_buffers: usize,
    free_indices: Mutex<Vec<usize>>,
    pub create_time_us: u64,
    pub parent_pool_id: usize,
}

impl PoolSegment {
    fn take(&self, index: usize) {
        let mut free = self.free_indices.lock().unwrap();
        if let Some(pos) = free.iter().position(|&i| i == index) {
            free.swap_remove(pos);
        }
    }
    fn give_back(&self, index: usize) {
        self.free_indices.lock().unwrap().push(index);
    }
    fn num_free(&self) -> usize {
        self.free_indices.lock().unwrap().len()
    }
}

enum BufferStorage {
    /// Backed by a pool segment buffer at `index`
    Pool { segment: Arc<PoolSegment>, index: usize },
    /// A view sharing an owner's storage
    View { owner: Arc<BufferInner> },
    /// File descriptor for sendfile
    File {
        fd: i32,
        offset: i64,
        size: usize,
        sent: AtomicUsize,
    },
}

pub struct BufferInner {
    pub storage: BufferStorage,
    pub typ: BufferType,
    /// Start of the visible data within the backing buffer
    pub data_offset: AtomicUsize,
    /// Length of the visible data
    pub data_size: AtomicUsize,
    /// Immutable batch snapshot fd (-1 absent, -2 unsupported for this subscriber)
    pub shared_fd: AtomicI32,
    pub shared_fd_state: AtomicBool, // true = already disabled for sendfile fallback
}

/// Reference-counted buffer (clone == buffer_ref_get, drop == buffer_ref_put).
#[derive(Clone)]
pub struct BufferRef(pub(crate) Arc<BufferInner>);

impl BufferRef {
    /// Construct a file-backed buffer for sendfile (not from the pool).
    pub fn from_file(fd: i32, offset: i64, size: usize) -> BufferRef {
        BufferRef(Arc::new(BufferInner {
            storage: BufferStorage::File {
                fd,
                offset,
                size,
                sent: AtomicUsize::new(0),
            },
            typ: BufferType::File,
            data_offset: AtomicUsize::new(0),
            data_size: AtomicUsize::new(0),
            shared_fd: AtomicI32::new(-1),
            shared_fd_state: AtomicBool::new(false),
        }))
    }

    pub fn data(&self) -> &[u8] {
        self.visible()
    }

    /// Whole underlying storage slice (segment buffer or owner's storage).
    fn storage_slice(&self) -> &[u8] {
        let inner = &self.0;
        match &inner.storage {
            BufferStorage::Pool { segment, index } => {
                let base = index * segment.buffer_size;
                &segment.buffers[base..base + segment.buffer_size]
            }
            BufferStorage::View { owner } => owner_storage_slice(owner),
            BufferStorage::File { .. } => &[],
        }
    }

    /// Full visible payload slice.
    pub fn visible(&self) -> &[u8] {
        let inner = &self.0;
        if inner.typ != BufferType::Memory {
            return &[];
        }
        let slice = self.storage_slice();
        let start = inner.data_offset.load(Ordering::Relaxed);
        let end = start + inner.data_size.load(Ordering::Relaxed);
        &slice[start..end]
    }

    /// The whole datagram stored in this buffer (storage start up to the end
    /// of the payload). Used by FEC recovery which needs the complete RTP
    /// packet including its header.
    pub fn full_datagram(&self) -> &[u8] {
        let inner = &self.0;
        if inner.typ != BufferType::Memory {
            return &[];
        }
        let slice = self.storage_slice();
        let end = inner.data_offset.load(Ordering::Relaxed) + inner.data_size.load(Ordering::Relaxed);
        &slice[..end]
    }

    pub fn capacity(&self) -> usize {
        self.storage_slice().len()
    }

    /// sendfile fd of the immutable batch snapshot (-1 absent, -2 unsupported).
    pub fn sendfile_fd(&self) -> i32 {
        let inner = &self.0;
        if inner.typ != BufferType::Memory {
            return -1;
        }
        let owner: &BufferInner = match &inner.storage {
            BufferStorage::View { owner } => &owner,
            _ => &inner,
        };
        owner.shared_fd.load(Ordering::Acquire)
    }

    /// Disable sendfile for this buffer's snapshot on this subscriber.
    pub fn disable_sendfile(&self) {
        let owner: &BufferInner = match &self.0.storage {
            BufferStorage::View { owner } => &owner,
            _ => &self.0,
        };
        owner.shared_fd.store(-2, Ordering::Release);
    }

    pub fn file_info(&self) -> Option<(i32, i64, usize, usize)> {
        match &self.0.storage {
            BufferStorage::File { fd, offset, size, sent } => {
                Some((*fd, *offset, *size, sent.load(Ordering::Relaxed)))
            }
            _ => None,
        }
    }

    pub fn set_file_sent(&self, sent: usize) {
        if let BufferStorage::File { sent: s, .. } = &self.0.storage {
            s.store(sent, Ordering::Relaxed);
        }
    }

    /// Advance the visible window after a partial send.
    pub fn advance(&self, n: usize) {
        self.0.data_offset.fetch_add(n, Ordering::Relaxed);
        self.0.data_size.fetch_sub(n, Ordering::Relaxed);
    }

    pub fn set_size(&self, size: usize) {
        self.0.data_size.store(size, Ordering::Relaxed);
    }

    pub fn set_data_offset(&self, offset: usize) {
        self.0.data_offset.store(offset, Ordering::Relaxed);
    }

    /// Current visible payload length.
    pub fn payload_len(&self) -> usize {
        self.0.data_size.load(Ordering::Relaxed)
    }

    /// Current visible payload offset within the storage window.
    pub fn payload_offset(&self) -> usize {
        self.0.data_offset.load(Ordering::Relaxed)
    }

    /// Mutable view of the full storage window (for filling from source data).
    pub fn storage_slice_mut(&self) -> &mut [u8] {
        unsafe {
            let inner = &self.0 as &BufferInner;
            match &inner.storage {
                BufferStorage::Pool { segment, index } => {
                    let base = index * segment.buffer_size;
                    let ptr = segment.buffers.as_ptr() as *mut u8;
                    let len = segment.buffers.len();
                    std::slice::from_raw_parts_mut(ptr.add(base), len - base)
                }
                BufferStorage::View { owner } => {
                    let base = match &owner.storage {
                        BufferStorage::Pool { segment, index } => index * segment.buffer_size,
                        _ => 0,
                    };
                    let ptr = segment_base_ptr(owner);
                    let len = owner_capacity(owner);
                    std::slice::from_raw_parts_mut(ptr.add(base), len - base)
                }
                BufferStorage::File { .. } => std::slice::from_raw_parts_mut(std::ptr::NonNull::<u8>::dangling().as_ptr(), 0),
            }
        }
    }
}

unsafe fn segment_base_ptr(owner: &BufferInner) -> *mut u8 {
    let mut cur = owner;
    loop {
        match &cur.storage {
            BufferStorage::Pool { segment, .. } => return segment.buffers.as_ptr() as *mut u8,
            BufferStorage::View { owner } => cur = owner,
            BufferStorage::File { .. } => return std::ptr::null_mut(),
        }
    }
}

unsafe fn owner_capacity(owner: &BufferInner) -> usize {
    let mut cur = owner;
    loop {
        match &cur.storage {
            BufferStorage::Pool { segment, .. } => return segment.buffer_size,
            BufferStorage::View { owner } => cur = owner,
            BufferStorage::File { .. } => return 0,
        }
    }
}

fn owner_storage_slice(owner: &BufferInner) -> &[u8] {
    match &owner.storage {
        BufferStorage::Pool { segment, index } => {
            let base = index * segment.buffer_size;
            &segment.buffers[base..base + segment.buffer_size]
        }
        BufferStorage::View { owner } => owner_storage_slice(owner),
        BufferStorage::File { .. } => &[],
    }
}

impl Drop for BufferRef {
    fn drop(&mut self) {
        // Only release when this Arc handle is the last one
        if Arc::strong_count(&self.0) == 1 {
            match &self.0.storage {
                BufferStorage::Pool { segment, index } => {
                    // If a memfd snapshot exists, close it (the C code closes
                    // shared_fd when the last reference goes away)
                    let fd = self.0.shared_fd.load(Ordering::Acquire);
                    if fd >= 0 {
                        #[cfg(unix)]
                        unsafe {
                            libc::close(fd);
                        }
                    }
                    segment.give_back(*index);
                    POOL_STATE.lock().unwrap().pool_returned(segment.parent_pool_id);
                }
                BufferStorage::File { fd, .. } => {
                    let fd = *fd;
                    if fd >= 0 {
                        #[cfg(unix)]
                        unsafe {
                            libc::close(fd);
                        }
                    }
                }
                BufferStorage::View { .. } => {
                    let fd = self.0.shared_fd.load(Ordering::Acquire);
                    if fd >= 0 {
                        #[cfg(unix)]
                        unsafe {
                            libc::close(fd);
                        }
                    }
                }
            }
        }
    }
}

struct Pool {
    segments: Vec<Arc<PoolSegment>>,
    buffer_size: usize,
    num_buffers: usize,
    num_free: usize,
    max_buffers: usize,
    expand_size: usize,
    low_watermark: usize,
    high_watermark: usize,
    /// counters
    expansions: u64,
    exhaustions: u64,
    shrinks: u64,
}

impl Pool {
    fn new(
        buffer_size: usize,
        initial: usize,
        max_buffers: usize,
        expand_size: usize,
        low: usize,
        high: usize,
        pool_id: usize,
    ) -> Pool {
        let mut pool = Pool {
            segments: Vec::new(),
            buffer_size,
            num_buffers: 0,
            num_free: 0,
            max_buffers,
            expand_size,
            low_watermark: low,
            high_watermark: high,
            expansions: 0,
            exhaustions: 0,
            shrinks: 0,
        };
        let seg = pool.segment_create(initial, pool_id);
        pool.segments.push(seg);
        pool.num_buffers = initial;
        pool.num_free = initial;
        pool
    }

    fn segment_create(&self, num_buffers: usize, pool_id: usize) -> Arc<PoolSegment> {
        Arc::new(PoolSegment {
            buffers: vec![0u8; self.buffer_size * num_buffers],
            buffer_size: self.buffer_size,
            num_buffers,
            free_indices: Mutex::new((0..num_buffers).rev().collect()),
            create_time_us: now_us(),
            parent_pool_id: pool_id,
        })
    }

    fn expand(&mut self, pool_id: usize) -> bool {
        if self.num_buffers >= self.max_buffers {
            logger(
                LogLevel::Debug,
                &format!(
                    "{}: Cannot expand beyond maximum size ({} buffers)",
                    pool_name(pool_id),
                    self.max_buffers
                ),
            );
            return false;
        }
        let mut buffers_to_add = self.expand_size;
        if self.num_buffers + buffers_to_add > self.max_buffers {
            buffers_to_add = self.max_buffers - self.num_buffers;
        }
        logger(
            LogLevel::Debug,
            &format!(
                "{}: Expanding by {} buffers (current: {}, free: {}, max: {})",
                pool_name(pool_id),
                buffers_to_add,
                self.num_buffers,
                self.num_free,
                self.max_buffers
            ),
        );
        let seg = self.segment_create(buffers_to_add, pool_id);
        self.segments.push(seg);
        self.num_buffers += buffers_to_add;
        self.num_free += buffers_to_add;
        self.expansions += 1;
        logger(
            LogLevel::Debug,
            &format!(
                "{}: Expansion successful (total: {} buffers, free: {})",
                pool_name(pool_id),
                self.num_buffers,
                self.num_free
            ),
        );
        true
    }

    fn alloc_from(&mut self, pool_id: usize) -> Option<BufferRef> {
        let needs_expand = self.num_free == 0;
        let low_water = self.num_free <= self.low_watermark && self.num_buffers < self.max_buffers;

        if needs_expand {
            self.exhaustions += 1;
            if !self.expand(pool_id) {
                logger(
                    LogLevel::Debug,
                    &format!(
                        "{}: Exhausted and cannot expand (total: {}, max: {})",
                        pool_name(pool_id),
                        self.num_buffers,
                        self.max_buffers
                    ),
                );
                return None;
            }
        } else if low_water {
            logger(
                LogLevel::Debug,
                &format!(
                    "{}: Low watermark reached (free: {}, watermark: {}), expanding proactively",
                    pool_name(pool_id),
                    self.num_free,
                    self.low_watermark
                ),
            );
            if !self.expand(pool_id) {
                logger(
                    LogLevel::Debug,
                    &format!(
                        "{}: Proactive expansion failed, continuing with current buffers",
                        pool_name(pool_id)
                    ),
                );
            }
        }

        // Pop a free buffer from any segment with free slots
        for seg in self.segments.iter() {
            let index = {
                let mut free = seg.free_indices.lock().unwrap();
                free.pop()
            };
            if let Some(index) = index {
                self.num_free -= 1;
                let r = BufferRef(Arc::new(BufferInner {
                    storage: BufferStorage::Pool {
                        segment: seg.clone(),
                        index,
                    },
                    typ: BufferType::Memory,
                    data_offset: AtomicUsize::new(0),
                    data_size: AtomicUsize::new(0),
                    shared_fd: AtomicI32::new(-1),
                    shared_fd_state: AtomicBool::new(false),
                }));
                return Some(r);
            }
        }
        None
    }

    fn try_shrink(&mut self, min_buffers: usize, pool_id: usize) {
        if self.num_free <= self.high_watermark || self.num_buffers <= min_buffers {
            return;
        }
        let mut segments_freed = 0usize;
        let mut i = 0;
        while i < self.segments.len() {
            let seg = &self.segments[i];
            let seg_num = seg.num_buffers;
            let seg_free = seg.num_free();
            if seg_free == seg_num && self.num_buffers - seg_num >= min_buffers {
                drop(seg);
                self.segments.remove(i);
                self.num_buffers -= seg_num;
                self.num_free -= seg_num;
                segments_freed += 1;
                self.shrinks += 1;
                logger(
                    LogLevel::Debug,
                    &format!(
                        "{}: Freeing idle segment with {} buffers (total: {} -> {})",
                        pool_name(pool_id),
                        seg_num,
                        self.num_buffers + seg_num,
                        self.num_buffers
                    ),
                );
                if self.num_free <= self.high_watermark {
                    break;
                }
            } else {
                i += 1;
            }
        }
        if segments_freed > 0 {
            logger(
                LogLevel::Debug,
                &format!(
                    "{}: Shrink completed - freed {} segments (total: {} buffers, free: {})",
                    pool_name(pool_id),
                    segments_freed,
                    self.num_buffers,
                    self.num_free
                ),
            );
        }
    }
}

fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

pub const POOL_MEDIA: usize = 0;
pub const POOL_CONTROL: usize = 1;
pub const POOL_BATCH: usize = 2;

fn pool_name(pool_id: usize) -> &'static str {
    match pool_id {
        POOL_BATCH => "Multicast batch pool",
        POOL_MEDIA => "Buffer pool",
        _ => "Control pool",
    }
}

struct PoolState {
    pools: [Pool; 3],
    active_streams: usize,
    initialized: bool,
}

impl PoolState {
    fn pool_returned(&mut self, pool_id: usize) {
        let _ = pool_id; // counters updated via snapshot sync below
    }
}

static POOL_STATE: Mutex<PoolState> = Mutex::new(PoolState {
    pools: [PLACEHOLDER_POOL, PLACEHOLDER_POOL, PLACEHOLDER_POOL],
    active_streams: 0,
    initialized: false,
});

// A zero-sized stand-in for const initialization; real pools are installed by
// send_buffer_init().
const PLACEHOLDER_POOL: Pool = Pool {
    segments: Vec::new(),
    buffer_size: 0,
    num_buffers: 0,
    num_free: 0,
    max_buffers: 0,
    expand_size: 0,
    low_watermark: 0,
    high_watermark: 0,
    expansions: 0,
    exhaustions: 0,
    shrinks: 0,
};

/// Initialize the worker buffer pools (port of send_buffer_init).
pub fn send_buffer_init() -> bool {
    let mut state = POOL_STATE.lock().unwrap();
    if state.initialized {
        return true;
    }

    // Initialize per-worker statistics in shared memory
    if let Some(s) = status::shared() {
        let wid = worker_id();
        if wid >= 0 && (wid as usize) < status::STATUS_MAX_WORKERS {
            let slot_ptr = std::ptr::from_ref(s) as *mut u8;
            let slot_offset = std::mem::offset_of!(status::StatusShared, worker_stats);
            unsafe {
                let slot = slot_ptr.add(slot_offset + (wid as usize) * std::mem::size_of::<status::WorkerStats>());
                std::ptr::write_bytes(slot, 0, std::mem::size_of::<status::WorkerStats>());
            }
            s.worker_stats[wid as usize]
                .worker_pid
                .store(std::process::id() as i32, Ordering::SeqCst);
        }
    }

    let max_size = config::config().buffer_pool_max_size as usize;
    state.pools[POOL_MEDIA] = Pool::new(
        BUFFER_POOL_BUFFER_SIZE,
        BUFFER_POOL_INITIAL_SIZE,
        max_size,
        BUFFER_POOL_EXPAND_SIZE,
        BUFFER_POOL_LOW_WATERMARK,
        BUFFER_POOL_HIGH_WATERMARK,
        POOL_MEDIA,
    );
    state.pools[POOL_CONTROL] = Pool::new(
        BUFFER_POOL_BUFFER_SIZE,
        CONTROL_POOL_INITIAL_SIZE,
        CONTROL_POOL_MAX_BUFFERS,
        CONTROL_POOL_EXPAND_SIZE,
        CONTROL_POOL_LOW_WATERMARK,
        CONTROL_POOL_HIGH_WATERMARK,
        POOL_CONTROL,
    );
    let batch_max = (max_size * BUFFER_POOL_BUFFER_SIZE / BUFFER_POOL_BATCH_SIZE).max(4);
    state.pools[POOL_BATCH] = Pool::new(
        BUFFER_POOL_BATCH_SIZE,
        4,
        batch_max,
        4,
        2,
        12,
        POOL_BATCH,
    );

    state.active_streams = 0;
    state.initialized = true;
    true
}

pub fn send_buffer_cleanup() {
    let mut state = POOL_STATE.lock().unwrap();
    if !state.initialized {
        return;
    }
    for i in 0..3 {
        let mut pool = &mut state.pools[i];
        pool.segments.clear();
        pool.num_free = 0;
        pool.num_buffers = 0;
    }
    state.initialized = false;
    state.active_streams = 0;
}

pub fn send_buffer_register_stream_client() {
    POOL_STATE.lock().unwrap().active_streams += 1;
}

pub fn send_buffer_unregister_stream_client() {
    let mut state = POOL_STATE.lock().unwrap();
    if state.active_streams > 0 {
        state.active_streams -= 1;
    }
}

pub fn send_buffer_active_streams() -> usize {
    POOL_STATE.lock().unwrap().active_streams
}

/// Snapshot of the media pool state for queue-limit computations:
/// (total_buffers, free_buffers, max_buffers, low_watermark).
pub fn media_pool_state() -> (usize, usize, usize, usize) {
    let state = POOL_STATE.lock().unwrap();
    let pool = &state.pools[POOL_MEDIA];
    (
        pool.num_buffers,
        pool.num_free,
        pool.max_buffers,
        pool.low_watermark,
    )
}

pub fn buffer_pool_alloc() -> Option<BufferRef> {
    let mut state = POOL_STATE.lock().unwrap();
    let r = state.pools[POOL_MEDIA].alloc_from(POOL_MEDIA);
    sync_pool_stats(&state, POOL_MEDIA);
    r
}

pub fn buffer_pool_alloc_control() -> Option<BufferRef> {
    let mut state = POOL_STATE.lock().unwrap();
    let r = state.pools[POOL_CONTROL].alloc_from(POOL_CONTROL);
    sync_pool_stats(&state, POOL_CONTROL);
    r
}

pub fn buffer_pool_alloc_batch() -> Option<BufferRef> {
    let mut state = POOL_STATE.lock().unwrap();
    let r = state.pools[POOL_BATCH].alloc_from(POOL_BATCH);
    sync_pool_stats(&state, POOL_BATCH);
    r
}

/// Reclaim idle segments after transient bursts.
pub fn buffer_pool_try_shrink() {
    let mut state = POOL_STATE.lock().unwrap();
    state.pools[POOL_MEDIA].try_shrink(BUFFER_POOL_INITIAL_SIZE, POOL_MEDIA);
    state.pools[POOL_CONTROL].try_shrink(CONTROL_POOL_INITIAL_SIZE, POOL_CONTROL);
    state.pools[POOL_BATCH].try_shrink(4, POOL_BATCH);
    sync_pool_stats(&state, POOL_MEDIA);
    sync_pool_stats(&state, POOL_CONTROL);
}

/// Publish pool counters into the worker's shared stats slot.
fn sync_pool_stats(state: &PoolState, pool_id: usize) {
    let s = match status::shared() {
        Some(s) => s,
        None => return,
    };
    let wid = worker_id();
    if wid < 0 || (wid as usize) >= status::STATUS_MAX_WORKERS {
        return;
    }
    let ws = &s.worker_stats[wid as usize];
    let pool = &state.pools[pool_id];
    match pool_id {
        POOL_MEDIA => {
            ws.pool_total_buffers.store(pool.num_buffers as u64, Ordering::Relaxed);
            ws.pool_free_buffers.store(pool.num_free as u64, Ordering::Relaxed);
            ws.pool_max_buffers.store(pool.max_buffers as u64, Ordering::Relaxed);
            ws.pool_expansions.store(pool.expansions, Ordering::Relaxed);
            ws.pool_exhaustions.store(pool.exhaustions, Ordering::Relaxed);
            ws.pool_shrinks.store(pool.shrinks, Ordering::Relaxed);
        }
        POOL_CONTROL => {
            ws.control_pool_total_buffers.store(pool.num_buffers as u64, Ordering::Relaxed);
            ws.control_pool_free_buffers.store(pool.num_free as u64, Ordering::Relaxed);
            ws.control_pool_max_buffers.store(pool.max_buffers as u64, Ordering::Relaxed);
            ws.control_pool_expansions.store(pool.expansions, Ordering::Relaxed);
            ws.control_pool_exhaustions.store(pool.exhaustions, Ordering::Relaxed);
            ws.control_pool_shrinks.store(pool.shrinks, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Create a view sharing another buffer's immutable data
/// (port of buffer_ref_view). The view owns a reference to the owner.
pub fn buffer_ref_view(r#ref: &BufferRef) -> Option<BufferRef> {
    if r#ref.0.typ != BufferType::Memory {
        return None;
    }
    let owner: Arc<BufferInner> = match &r#ref.0.storage {
        BufferStorage::View { owner } => owner.clone(),
        _ => r#ref.0.clone(),
    };
    Some(BufferRef(Arc::new(BufferInner {
        storage: BufferStorage::View { owner },
        typ: BufferType::Memory,
        data_offset: AtomicUsize::new(r#ref.payload_offset()),
        data_size: AtomicUsize::new(r#ref.payload_len()),
        shared_fd: AtomicI32::new(-1),
        shared_fd_state: AtomicBool::new(false),
    })))
}

/// One immutable RAM file per batch lets sendfile share the same kernel pages
/// across clients (Linux/FreeBSD only, like the C implementation).
pub fn buffer_ref_snapshot(r#ref: &BufferRef) {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    unsafe {
        if r#ref.payload_len() == 0 {
            return;
        }
        // Views and already-snapshotted buffers are skipped
        if matches!(r#ref.0.storage, BufferStorage::View { .. }) {
            return;
        }
        if r#ref.0.shared_fd.load(Ordering::Acquire) >= 0 {
            return;
        }
        let fd = libc::memfd_create(
            b"rtp2httpd-batch\0".as_ptr() as *const libc::c_char,
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        );
        if fd < 0 {
            return;
        }
        let mut written = 0usize;
        while written < r#ref.payload_len() {
            let data = r#ref.visible();
            let n = libc::write(
                fd,
                data.as_ptr().add(written) as *const libc::c_void,
                data.len() - written,
            );
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if n <= 0 {
                libc::close(fd);
                return;
            }
            written += n as usize;
        }
        let seals = libc::F_SEAL_WRITE as i32
            | libc::F_SEAL_GROW as i32
            | libc::F_SEAL_SHRINK as i32
            | libc::F_SEAL_SEAL as i32;
        if libc::fcntl(fd, libc::F_ADD_SEALS as i32, seals) < 0 {
            libc::close(fd);
            return;
        }
        r#ref.0.shared_fd.store(fd, Ordering::Release);
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        let _ = r#ref;
    }
}
