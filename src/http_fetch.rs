//! Async HTTP fetch via external tools (port of src/http_fetch.c).
//! Uses curl/uclient-fetch/wget like the C implementation, downloading into a
//! temporary file; delivers either the file descriptor or in-memory content.

use crate::utils::{get_time_ms, logger, LogLevel};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

pub const HTTP_FETCH_MAX_RETRY_COUNT: i32 = 8;
const HTTP_FETCH_BUFFER_SIZE: usize = 8192;
const MAX_HTTP_CONTENT: u64 = 20 * 1024 * 1024;

struct FetchTool {
    name: &'static str,
    options: &'static str,
    output_flag: &'static str,
    /// Timeout flag semantics: value is passed after options
    timeout_style: &'static str,
}

const FETCH_TOOLS: [FetchTool; 3] = [
    FetchTool {
        name: "curl",
        options: "-L -f -s -S -k --connect-timeout 10 --max-time",
        output_flag: "-o",
        timeout_style: "value",
    },
    FetchTool {
        name: "uclient-fetch",
        options: "--no-check-certificate -q -T",
        output_flag: "-O",
        timeout_style: "value",
    },
    FetchTool {
        name: "wget",
        options: "--no-check-certificate -q -T",
        output_flag: "-O",
        timeout_style: "value",
    },
];

static DETECTED_TOOL: AtomicU64 = AtomicU64::new(u64::MAX); // index+1, 0 = none

fn detect_http_fetch_tool() -> Option<&'static FetchTool> {
    let mut detected = DETECTED_TOOL.load(Ordering::Relaxed);
    if detected == u64::MAX {
        detected = 0;
        for (i, tool) in FETCH_TOOLS.iter().enumerate() {
            let ok = std::process::Command::new("which")
                .arg(tool.name)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                detected = (i + 1) as u64;
                logger(LogLevel::Info, &format!("HTTP fetch tool detected: {}", tool.name));
                break;
            }
        }
        if detected == 0 {
            logger(
                LogLevel::Error,
                "No HTTP fetch tool found. Please install curl, uclient-fetch or wget.",
            );
        }
        DETECTED_TOOL.store(detected, Ordering::Relaxed);
    }
    if detected == 0 {
        None
    } else {
        Some(&FETCH_TOOLS[(detected - 1) as usize])
    }
}

/// Completion callback with content in memory.
pub type FetchCallback = Box<dyn FnOnce(Option<Vec<u8>>) + Send>;
/// Completion callback with a file descriptor (caller must close).
#[cfg(unix)]
pub type FetchFdCallback = Box<dyn FnOnce(i32, usize) + Send + 'static>;

enum Completion {
    Memory(FetchCallback),
    #[cfg(unix)]
    Fd(FetchFdCallback),
}

fn finish(completion: Completion, path: Option<&std::path::Path>) {
    match completion {
        Completion::Memory(cb) => {
            let content = path.and_then(|p| read_fetched_file(p));
            match content {
                Some(data) => {
                    logger(LogLevel::Debug, &format!("Fetch completed ({} bytes)", data.len()));
                    cb(Some(data));
                }
                None => cb(None),
            }
        }
        #[cfg(unix)]
        Completion::Fd(cb) => {
            match path.and_then(|p| open_fetched_file(p)) {
                Some((fd, size)) => {
                    logger(LogLevel::Debug, &format!("Fetch completed ({size} bytes)"));
                    cb(fd, size);
                }
                None => cb(-1, 0),
            }
        }
    }
}

fn open_fetched_file(path: &std::path::Path) -> Option<(i32, usize)> {
    #[cfg(unix)]
    {
        use std::os::unix::io::IntoRawFd;
        match std::fs::File::open(path) {
            Ok(f) => {
                let meta = match f.metadata() {
                    Ok(m) => m,
                    Err(_) => return None,
                };
                if !meta.is_file() {
                    return None;
                }
                if meta.len() > MAX_HTTP_CONTENT {
                    logger(
                        LogLevel::Error,
                        &format!(
                            "File too large ({} bytes, max {}): {}",
                            meta.len(),
                            MAX_HTTP_CONTENT,
                            path.display()
                        ),
                    );
                    return None;
                }
                // Leak the fd deliberately: the callback owns it now.
                let fd = f.into_raw_fd();
                Some((fd, meta.len() as usize))
            }
            Err(e) => {
                logger(
                    LogLevel::Error,
                    &format!("Failed to open file: {} - {e}", path.display()),
                );
                None
            }
        }
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn read_fetched_file(path: &std::path::Path) -> Option<Vec<u8>> {
    let f = std::fs::File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    if meta.len() > MAX_HTTP_CONTENT {
        logger(
            LogLevel::Error,
            &format!("File too large ({} bytes, max {MAX_HTTP_CONTENT})", meta.len()),
        );
        return None;
    }
    let mut content = Vec::with_capacity(meta.len() as usize + 1);
    let mut f = f;
    if f.read_to_end(&mut content).is_err() {
        logger(LogLevel::Error, "Failed to read fetched content");
        return None;
    }
    Some(content)
}

/// Shell-escape for single-quoted shell arguments.
fn shell_escape_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out
}

/// Start a fetch, invoking the callback exactly once.
fn start(url: &str, completion: Completion) {
    logger(LogLevel::Debug, &format!("Starting fetch: {url}"));

    if let Some(rest) = url.strip_prefix("file://") {
        finish(completion, Some(std::path::Path::new(rest)));
        return;
    }

    let tool = match detect_http_fetch_tool() {
        Some(t) => t,
        None => {
            finish(completion, None);
            return;
        }
    };

    // Temporary output file
    let temp_dir = std::env::temp_dir();
    let temp_file = temp_dir.join(format!(
        "rtp2httpd_http_fetch_{}_{}",
        std::process::id(),
        get_time_ms()
    ));

    let escaped_url = shell_escape_single_quote(url);
    let timeout = 30;

    let mut cmd = std::process::Command::new(tool.name);
    for opt in tool.options.split_whitespace() {
        cmd.arg(opt);
    }
    cmd.arg(timeout.to_string());
    cmd.arg(tool.output_flag);
    cmd.arg(&temp_file);
    cmd.arg(&escaped_url);

    logger(
        LogLevel::Debug,
        &format!(
            "Fetch command: {} {} {} {} {}",
            tool.name, tool.options, timeout, tool.output_flag, escaped_url
        ),
    );

    match cmd.output() {
        Ok(output) => {
            if !output.status.success() {
                logger(
                    LogLevel::Error,
                    &format!(
                        "Async HTTP fetch failed (exit code {:?}): {url}",
                        output.status.code()
                    ),
                );
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !stderr.is_empty() {
                    logger(LogLevel::Debug, &format!("Fetch output: {stderr}"));
                }
                let _ = std::fs::remove_file(&temp_file);
                finish(completion, None);
            } else {
                finish(completion, Some(&temp_file));
                let _ = std::fs::remove_file(&temp_file);
            }
        }
        Err(e) => {
            logger(LogLevel::Error, &format!("Failed to start fetch process: {e}"));
            let _ = std::fs::remove_file(&temp_file);
            finish(completion, None);
        }
    }
}

/// Spawn a fetch on the tokio runtime; callback fires when done.
pub fn http_fetch_start_async(url: &str, callback: FetchCallback) {
    start(url, Completion::Memory(callback));
}

/// Spawn a fetch delivering a file descriptor (unix only).
#[cfg(unix)]
pub fn http_fetch_start_async_fd(url: &str, callback: FetchFdCallback) {
    start(url, Completion::Fd(callback));
}

#[cfg(not(unix))]
pub fn http_fetch_start_async_fd(url: &str, _callback: std::convert::Infallible) {}

/// Schedule the next attempt after a failed fetch: 2, 4, ... 256 seconds.
pub fn http_fetch_schedule_retry(retry_count: &mut i32, next_retry_time: &mut i64) -> i32 {
    if *retry_count >= HTTP_FETCH_MAX_RETRY_COUNT {
        *retry_count = 0;
        *next_retry_time = 0;
        return 0;
    }
    let delay_sec = 2i32 << *retry_count;
    *retry_count += 1;
    *next_retry_time = get_time_ms() + delay_sec as i64 * 1000;
    delay_sec
}
