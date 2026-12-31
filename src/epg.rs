//! EPG cache and fetching (port of src/epg.c / epg.h).
//! The XMLTV source URL is fetched into a temp file held by an fd, exactly
//! like the C implementation, so /epg.xml(.gz) can sendfile it.

use crate::http_fetch;
use crate::utils::logger;
use crate::utils::LogLevel;
use md5::{Digest, Md5};
use std::sync::atomic::{AtomicBool, Ordering};

/// EPG cache structure (epg_cache_t).
pub struct EpgCache {
    pub url: Option<String>,
    pub data_fd: i32,
    pub data_size: usize,
    pub is_gzipped: bool,
    pub fetch_error_count: i32,
    pub etag: String,
    pub etag_valid: bool,
    pub retry_count: i32,
    pub next_retry_time: i64,
}

impl Default for EpgCache {
    fn default() -> Self {
        Self {
            url: None,
            data_fd: -1,
            data_size: 0,
            is_gzipped: false,
            fetch_error_count: 0,
            etag: String::new(),
            etag_valid: false,
            retry_count: 0,
            next_retry_time: 0,
        }
    }
}

static EPG_CACHE: std::sync::Mutex<EpgCache> = std::sync::Mutex::new(EpgCache::const_default());

impl EpgCache {
    const fn const_default() -> Self {
        Self {
            url: None,
            data_fd: -1,
            data_size: 0,
            is_gzipped: false,
            fetch_error_count: 0,
            etag: String::new(),
            etag_valid: false,
            retry_count: 0,
            next_retry_time: 0,
        }
    }
}

static FETCH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Get the EPG cache for direct access (thread-unsafe borrow via guard).
pub fn epg_get_cache() -> Option<std::sync::MutexGuard<'static, EpgCache>> {
    if crate::status::shared().is_none() {
        // Allow use before status init (config parsing path)
    }
    Some(EPG_CACHE.lock().unwrap())
}

/// Cleanup EPG cache (epg_cleanup).
pub fn epg_cleanup() {
    let mut cache = EPG_CACHE.lock().unwrap();
    cache.url = None;
    close_data_fd(&mut cache);
    cache.data_size = 0;
    cache.is_gzipped = false;
    cache.fetch_error_count = 0;
    cache.etag_valid = false;
    cache.etag.clear();
    cache.retry_count = 0;
    cache.next_retry_time = 0;
    logger(LogLevel::Debug, "EPG cache cleaned up");
}

fn close_data_fd(cache: &mut EpgCache) {
    #[cfg(unix)]
    if cache.data_fd >= 0 {
        unsafe {
            libc::close(cache.data_fd);
        }
        cache.data_fd = -1;
    }
    #[cfg(not(unix))]
    {
        cache.data_fd = -1;
    }
}

/// Cache snapshot for reload rollback.
pub fn epg_cache_snapshot() -> Option<EpgCache> {
    let cache = EPG_CACHE.lock().unwrap();
    #[cfg(unix)]
    let data_fd = if cache.data_fd >= 0 {
        unsafe { libc::dup(cache.data_fd) }
    } else {
        -1
    };
    #[cfg(not(unix))]
    let data_fd = -1;
    if data_fd >= 0 || cache.data_fd < 0 {
        Some(EpgCache {
            url: cache.url.clone(),
            data_fd,
            data_size: cache.data_size,
            is_gzipped: cache.is_gzipped,
            fetch_error_count: cache.fetch_error_count,
            etag: cache.etag.clone(),
            etag_valid: cache.etag_valid,
            retry_count: cache.retry_count,
            next_retry_time: cache.next_retry_time,
        })
    } else {
        logger(LogLevel::Error, "Failed to duplicate EPG cache fd");
        None
    }
}

pub fn epg_cache_restore_snapshot(snapshot: EpgCache) {
    let mut cache = EPG_CACHE.lock().unwrap();
    close_data_fd(&mut cache);
    *cache = snapshot;
}

/// Set EPG source URL (epg_set_url).
pub fn epg_set_url(url: &str) {
    let mut cache = EPG_CACHE.lock().unwrap();
    if url.is_empty() {
        logger(LogLevel::Info, "EPG URL cleared");
        cache.url = None;
        return;
    }
    if cache.url.as_deref() == Some(url) {
        logger(LogLevel::Debug, &format!("EPG URL unchanged: {url}"));
        return;
    }
    cache.url = Some(url.to_string());
    logger(LogLevel::Info, &format!("EPG URL set to: {url}"));
}

/// Detect gzip via magic bytes at offset 0.
fn epg_fd_is_gzipped(fd: i32) -> bool {
    #[cfg(unix)]
    unsafe {
        let mut magic = [0u8; 2];
        let n = libc::pread(fd, magic.as_mut_ptr() as *mut libc::c_void, 2, 0);
        if n != 2 {
            return false;
        }
        magic[0] == 0x1f && magic[1] == 0x8b
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Calculate the MD5 ETag of the EPG data held by fd.
fn calculate_epg_etag(cache: &mut EpgCache, fd: i32, size: usize) {
    use std::io::Read;
    cache.etag_valid = false;
    let mut hasher = Md5::new();
    #[cfg(unix)]
    {
        let mut file = match std::fs::File::from_raw_fd_checked(fd) {
            Some(f) => f,
            None => return,
        };
        let mut buf = vec![0u8; 8192];
        let mut total = 0usize;
        while total < size {
            match file.read(&mut buf[..(size - total).min(8192)]) {
                Ok(0) => {
                    logger(LogLevel::Warn, "Failed to read EPG data for ETag calculation");
                    return;
                }
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    total += n;
                }
                Err(_) => {
                    logger(LogLevel::Warn, "Failed to read EPG data for ETag calculation");
                    return;
                }
            }
        }
        std::mem::forget(file); // keep fd ownership with the cache
    }
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in &digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    cache.etag = out;
    cache.etag_valid = true;
}

// Helper to temporarily own a raw fd as File without closing it.
trait FromRawFdChecked {
    fn from_raw_fd_checked(fd: i32) -> Option<std::fs::File>;
}

#[cfg(unix)]
impl FromRawFdChecked for std::fs::File {
    fn from_raw_fd_checked(fd: i32) -> Option<std::fs::File> {
        use std::os::unix::io::FromRawFd;
        if fd < 0 {
            return None;
        }
        Some(unsafe { std::fs::File::from_raw_fd(fd) })
    }
}

/// Start async EPG fetch (epg_fetch_async).
pub fn epg_fetch_async() -> bool {
    let url = {
        let cache = EPG_CACHE.lock().unwrap();
        match &cache.url {
            Some(u) => u.clone(),
            None => {
                logger(LogLevel::Debug, "No EPG URL configured, skipping async fetch");
                return false;
            }
        }
    };

    logger(LogLevel::Info, &format!("Starting async EPG fetch from: {url}"));

    if FETCH_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        return true;
    }

    std::thread::spawn(move || {
        let url_for_cb = url.clone();
        #[cfg(unix)]
        http_fetch::http_fetch_start_async_fd(&url, Box::new(move |fd, size| {
            FETCH_IN_FLIGHT.store(false, Ordering::SeqCst);
            epg_fetch_fd_callback(fd, size, &url_for_cb);
        }));
        #[cfg(not(unix))]
        http_fetch::http_fetch_start_async(&url, Box::new(move |content| {
            FETCH_IN_FLIGHT.store(false, Ordering::SeqCst);
            match content {
                Some(data) => {
                    // Write to a temp file to obtain an fd
                    if let Ok((fd, size)) = write_temp_file(&data) {
                        epg_fetch_fd_callback(fd, size, &url_for_cb);
                    } else {
                        epg_fetch_fd_callback(-1, 0, &url_for_cb);
                    }
                }
                None => epg_fetch_fd_callback(-1, 0, &url_for_cb),
            }
        }));
    });
    true
}

#[cfg(not(unix))]
fn write_temp_file(data: &[u8]) -> std::io::Result<(i32, usize)> {
    let path = std::env::temp_dir().join(format!("rtp2httpd_epg_{}", std::process::id()));
    std::fs::write(&path, data)?;
    let _ = std::fs::remove_file(&path);
    Err(std::io::Error::new(std::io::ErrorKind::Other, "unsupported"))
}

fn epg_fetch_fd_callback(fd: i32, content_size: usize, url: &str) {
    let mut cache = EPG_CACHE.lock().unwrap();
    if fd < 0 {
        cache.fetch_error_count += 1;
        let delay_sec = {
            let mut rc = cache.retry_count;
            let mut nrt = cache.next_retry_time;
            let d = http_fetch::http_fetch_schedule_retry(&mut rc, &mut nrt);
            cache.retry_count = rc;
            cache.next_retry_time = nrt;
            d
        };
        if delay_sec > 0 {
            logger(
                LogLevel::Error,
                &format!(
                    "EPG fetch failed (error count: {}), will retry in {delay_sec} seconds (retry {}/8)",
                    cache.fetch_error_count, cache.retry_count
                ),
            );
        } else {
            logger(
                LogLevel::Error,
                &format!(
                    "EPG fetch failed (error count: {}), max retries (8) exceeded, will wait for next update interval",
                    cache.fetch_error_count
                ),
            );
        }
        return;
    }

    // Close old fd if present
    close_data_fd(&mut cache);

    cache.data_fd = fd;
    cache.data_size = content_size;
    cache.is_gzipped = epg_fd_is_gzipped(fd);
    cache.fetch_error_count = 0;
    cache.retry_count = 0;
    cache.next_retry_time = 0;

    calculate_epg_etag(&mut cache, fd, content_size);

    let etag_display = if cache.etag_valid {
        cache.etag.clone()
    } else {
        "none".to_string()
    };
    logger(
        LogLevel::Info,
        &format!(
            "EPG data cached: {content_size} bytes, fd={fd} ({}), ETag={etag_display}",
            if cache.is_gzipped { "gzipped" } else { "uncompressed" }
        ),
    );
    let _ = url;
}
