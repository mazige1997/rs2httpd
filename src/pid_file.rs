//! PID file management (port of src/pid_file.c).
//! The supervisor locks the file, writes its PID and removes it on exit.

use crate::utils::logger;
use crate::utils::LogLevel;
use std::fs::{File, OpenOptions};
use std::io::Seek;
use std::path::PathBuf;
use std::sync::Mutex;

static PID_FILE: Mutex<Option<(PathBuf, File)>> = Mutex::new(None);

/// Prepare the PID file before committing (pid_file_prepare).
pub fn pid_file_prepare(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    let path = PathBuf::from(path);
    // Open or create the file (do not truncate yet: rollback keeps the old one)
    match OpenOptions::new().create(true).write(true).truncate(false).open(&path) {
        Ok(f) => {
            // Acquire an exclusive advisory lock for the supervisor lifetime
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let ret = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if ret != 0 {
                    logger(LogLevel::Error, &format!("PID file {path:?} is already locked by another instance"));
                    return false;
                }
            }
            *PID_FILE.lock().unwrap() = Some((path, f));
            true
        }
        Err(e) => {
            logger(LogLevel::Error, &format!("Failed to open PID file {path:?}: {e}"));
            false
        }
    }
}

/// Write the current PID into the prepared file (pid_file_commit).
pub fn pid_file_commit() {
    let mut guard = PID_FILE.lock().unwrap();
    if let Some((path, f)) = guard.as_mut() {
        use std::io::Write;
        let _ = f.seek(std::io::SeekFrom::Start(0));
        let _ = f.set_len(0);
        let pid = std::process::id();
        if writeln!(f, "{pid}").is_err() {
            logger(LogLevel::Error, &format!("Failed to write PID file {path:?}"));
            return;
        }
        let _ = f.sync_all();
        logger(LogLevel::Info, &format!("PID {pid} written to {}", path.display()));
    }
}

/// Undo an uncommitted prepare (pid_file_rollback).
pub fn pid_file_rollback() {
    *PID_FILE.lock().unwrap() = None;
}

/// Activate on startup: prepare + commit in one step (pid_file_activate).
pub fn pid_file_activate(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    if !pid_file_prepare(path) {
        return false;
    }
    pid_file_commit();
    true
}

/// Close and remove the PID file (pid_file_cleanup).
pub fn pid_file_cleanup() {
    let mut guard = PID_FILE.lock().unwrap();
    if let Some((path, _)) = guard.take() {
        match std::fs::remove_file(&path) {
            Ok(_) => logger(LogLevel::Info, &format!("Removed PID file {}", path.display())),
            Err(e) => logger(
                LogLevel::Warn,
                &format!("Failed to remove PID file {}: {e}", path.display()),
            ),
        }
    }
}

/// Close (without removing) the PID file in forked workers.
pub fn pid_file_close_in_worker() {
    *PID_FILE.lock().unwrap() = None;
}
