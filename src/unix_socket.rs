//! Unix domain socket listeners (port of src/unix_socket.c).
//! Only supported on Unix platforms (like the C implementation).

use crate::config::{BindAddr, BindType};
use crate::utils::{logger, LogLevel};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Mutex;

#[cfg(unix)]
static UNIX_LISTENERS: Mutex<Vec<(PathBuf, UnixListener)>> = Mutex::new(Vec::new());
#[cfg(not(unix))]
static UNIX_LISTENERS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn replace_listeners(list: &[BindAddr]) -> i32 {
    #[cfg(unix)]
    {
        let mut guard = UNIX_LISTENERS.lock().unwrap();
        // Close and unlink old listeners
        for (path, _listener) in guard.drain(..) {
            let _ = std::fs::remove_file(&path);
        }
        for ba in list {
            if ba.typ != BindType::Unix {
                continue;
            }
            let Some(path_str) = &ba.path else {
                continue;
            };
            let path = PathBuf::from(path_str);
            // Remove a stale socket file
            let _ = std::fs::remove_file(&path);
            match UnixListener::bind(&path) {
                Ok(l) => {
                    logger(LogLevel::Info, &format!("Listening on unix socket {}", path.display()));
                    guard.push((path, l));
                }
                Err(e) => {
                    logger(
                        LogLevel::Error,
                        &format!("Cannot bind unix socket {}: {e}", path.display()),
                    );
                    return -1;
                }
            }
        }
        guard.len() as i32
    }
    #[cfg(not(unix))]
    {
        let unix_binds = list.iter().filter(|b| b.typ == BindType::Unix).count();
        if unix_binds > 0 {
            logger(LogLevel::Error, "Unix socket listeners are not supported on this platform");
            return -1;
        }
        0
    }
}

/// Replace the unix socket listeners from the bind list
/// (unix_socket_listeners_replace).
pub fn unix_socket_listeners_replace(list: &[BindAddr]) -> i32 {
    replace_listeners(list)
}

/// Clean up all unix listeners and socket paths (unix_socket_listeners_cleanup).
pub fn unix_socket_listeners_cleanup() {
    #[cfg(unix)]
    {
        let mut guard = UNIX_LISTENERS.lock().unwrap();
        for (path, _listener) in guard.drain(..) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Count configured unix listeners.
pub fn unix_socket_listeners_count() -> usize {
    UNIX_LISTENERS.lock().unwrap().len()
}

/// Take ownership of the listener sockets for this worker.
/// Returns paths and std UnixListeners (converted to tokio by the caller).
#[cfg(unix)]
pub fn unix_socket_listeners_take() -> Vec<(PathBuf, UnixListener)> {
    std::mem::take(&mut *UNIX_LISTENERS.lock().unwrap())
}
