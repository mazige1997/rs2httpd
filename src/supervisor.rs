//! Supervisor process (port of src/supervisor.c): spawns workers, restarts
//! crashed ones within a rate limit, reloads config on SIGHUP, restarts all
//! workers on SIGUSR1, and shuts down on SIGTERM/SIGINT.

use crate::config::{self, BindAddr, BindType};
use crate::utils::{get_time_ms, logger, LogLevel};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const RESTART_WINDOW_SEC: i64 = 5;
const MAX_RESTARTS_IN_WINDOW: usize = 3;
const FORK_RETRY_MIN_MS: i64 = 1000;
const FORK_RETRY_MAX_MS: i64 = 30000;
const SHUTDOWN_TIMEOUT_MS: i64 = 5000;
const POLL_INTERVAL_MS: u64 = 100;

#[cfg(unix)]
const SIGTERM: i32 = 15;
#[cfg(unix)]
const SIGHUP: i32 = 1;
#[cfg(unix)]
const SIGUSR1: i32 = 10;
#[cfg(not(unix))]
const SIGTERM: i32 = 15;
#[cfg(not(unix))]
const SIGHUP: i32 = 1;
#[cfg(not(unix))]
const SIGUSR1: i32 = 10;

#[derive(Default)]
struct WorkerInfo {
    pid: i32,
    restart_times: [i64; MAX_RESTARTS_IN_WINDOW],
    exited: bool,
    retiring: bool,
}

struct SupervisorState {
    workers: Vec<WorkerInfo>,
    desired_workers: usize,
    reload: bool,
    restart_workers: bool,
    fork_retry_at: i64,
    fork_retry_delay_ms: i64,
}

impl SupervisorState {
    fn new() -> Self {
        SupervisorState {
            workers: (0..crate::utils::CONFIG_MAX_WORKERS).map(|_| WorkerInfo::default()).collect(),
            desired_workers: 0,
            reload: false,
            restart_workers: false,
            fork_retry_at: 0,
            fork_retry_delay_ms: 0,
        }
    }
}

static STATE: Mutex<Option<SupervisorState>> = Mutex::new(None);
static STOP_FLAG: AtomicBool = AtomicBool::new(false);

fn with_state<R>(f: impl FnOnce(&mut SupervisorState) -> R) -> R {
    let mut guard = STATE.lock().unwrap();
    if guard.is_none() {
        *guard = Some(SupervisorState::new());
    }
    f(guard.as_mut().unwrap())
}

fn restart_allowed(w: &WorkerInfo) -> bool {
    let window_start = get_time_ms() - RESTART_WINDOW_SEC * 1000;
    w.restart_times
        .iter()
        .filter(|&&t| t > 0 && t >= window_start)
        .count()
        < MAX_RESTARTS_IN_WINDOW
}

fn record_restart(w: &mut WorkerInfo) {
    for i in (1..MAX_RESTARTS_IN_WINDOW).rev() {
        w.restart_times[i] = w.restart_times[i - 1];
    }
    w.restart_times[0] = get_time_ms();
}

static SUPERVISOR_PID: std::sync::OnceLock<i32> = std::sync::OnceLock::new();

fn supervisor_pid() -> i32 {
    *SUPERVISOR_PID.get_or_init(|| std::process::id() as i32)
}

/// Spawn a worker. On Unix this forks the current process (the child runs
/// the worker loop directly, mirroring the C fork()); on other platforms
/// workers run as threads in-process.
fn spawn_worker(worker_idx: usize, listen_addrs: Arc<Vec<BindAddr>>) -> bool {
    #[cfg(unix)]
    {
        unsafe {
            let pid = libc::fork();
            if pid < 0 {
                logger(LogLevel::Error, &format!("Failed to fork worker {worker_idx}"));
                return false;
            }
            if pid == 0 {
                // Child: become a worker
                crate::utils::set_worker_id(worker_idx as i32);
                crate::status::status_worker_init();
                crate::pid_file::pid_file_close_in_worker();
                crate::platform::platform_set_parent_death_signal(libc::SIGTERM);
                if libc::getppid() != supervisor_pid() {
                    std::process::exit(1);
                }
                let code = crate::run_worker_process((*listen_addrs).clone());
                std::process::exit(code);
            }
            with_state(|s| {
                s.workers[worker_idx].pid = pid;
                s.workers[worker_idx].exited = false;
            });
            logger(LogLevel::Info, &format!("Spawned worker {worker_idx} with pid {pid}"));
            true
        }
    }
    #[cfg(not(unix))]
    {
        let pid = (std::process::id() as i32) + 1_000_000 + worker_idx as i32;
        std::thread::spawn(move || {
            crate::utils::set_worker_id(worker_idx as i32);
            crate::status::status_worker_init();
            let _ = crate::run_worker_process((*listen_addrs).clone());
            // On thread exit, mark the worker as exited
            with_state(|s| {
                s.workers[worker_idx].pid = 0;
                s.workers[worker_idx].exited = true;
            });
        });
        with_state(|s| {
            s.workers[worker_idx].pid = pid;
            s.workers[worker_idx].exited = false;
        });
        logger(LogLevel::Info, &format!("Started worker {worker_idx} (thread, pid {pid})"));
        true
    }
}

/// Broadcast a signal to all running workers (unix only).
fn broadcast_signal_to_workers(signum: i32, reason: &str) {
    logger(LogLevel::Info, reason);
    #[cfg(unix)]
    with_state(|s| {
        let pids: Vec<i32> = s.workers.iter().filter(|w| w.pid > 0).map(|w| w.pid).collect();
        for pid in pids {
            unsafe {
                libc::kill(pid, signum);
            }
        }
    });
    #[cfg(not(unix))]
    {
        let _ = signum;
        // Thread model: set the stop flag so worker tasks exit
        crate::worker::worker_state().stop.store(true, Ordering::SeqCst);
    }
}

fn reap_workers() {
    #[cfg(unix)]
    {
        loop {
            let mut status_val: libc::c_int = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status_val, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }
            let idx = with_state(|s| s.workers.iter().position(|w| w.pid == pid));
            let Some(idx) = idx else { continue };
            let log_level = if STOP_FLAG.load(Ordering::SeqCst) {
                LogLevel::Info
            } else {
                LogLevel::Warn
            };

            crate::status::status_reap_worker(pid as u32, idx as i32);
            with_state(|s| {
                s.workers[idx].pid = 0;
                s.workers[idx].exited = !s.workers[idx].retiring;
                let exited = s.workers[idx].exited;
                if libc::WIFEXITED(status_val as u32) {
                    logger(
                        log_level,
                        &format!(
                            "Worker {idx} (pid {pid}) exited with status {}",
                            libc::WEXITSTATUS(status_val as u32)
                        ),
                    );
                } else if libc::WIFSIGNALED(status_val as u32) {
                    logger(
                        log_level,
                        &format!(
                            "Worker {idx} (pid {pid}) killed by signal {}",
                            libc::WTERMSIG(status_val as u32)
                        ),
                    );
                }
                if !STOP_FLAG.load(Ordering::SeqCst) && exited && !restart_allowed(&s.workers[idx]) {
                    logger(
                        LogLevel::Error,
                        &format!(
                            "Worker {idx} restart rate limited ({MAX_RESTARTS_IN_WINDOW} restarts in {RESTART_WINDOW_SEC} seconds)"
                        ),
                    );
                }
            });
        }
    }
    #[cfg(not(unix))]
    {
        // Thread model: worker thread exit is handled inside the thread itself
    }
}

fn ensure_workers_running(listen_addrs: &Arc<Vec<BindAddr>>) {
    // Decide spawns outside the state lock (spawn_worker takes the lock too)
    let spawn_list: Vec<usize> = with_state(|s| {
        if STOP_FLAG.load(Ordering::SeqCst) {
            return Vec::new();
        }
        let mut list = Vec::new();
        for i in 0..s.desired_workers {
            let w = &s.workers[i];
            let is_restart = w.exited;
            if w.pid > 0 || w.retiring || (is_restart && !restart_allowed(w)) {
                continue;
            }
            if get_time_ms() < s.fork_retry_at {
                return list;
            }
            list.push(i);
        }
        list
    });

    for i in spawn_list {
        let addrs = listen_addrs.clone();
        let is_restart = with_state(|s| s.workers[i].exited);
        if is_restart {
            logger(LogLevel::Info, &format!("Restarting worker {i}"));
        }
        if !spawn_worker(i, addrs) {
            with_state(|s| {
                s.fork_retry_delay_ms = if s.fork_retry_delay_ms == 0 {
                    FORK_RETRY_MIN_MS
                } else {
                    s.fork_retry_delay_ms * 2
                };
                if s.fork_retry_delay_ms > FORK_RETRY_MAX_MS {
                    s.fork_retry_delay_ms = FORK_RETRY_MAX_MS;
                }
                s.fork_retry_at = get_time_ms() + s.fork_retry_delay_ms;
            });
            logger(LogLevel::Error, &format!("Retrying to start worker {i} later"));
            return;
        }
        with_state(|s| {
            s.fork_retry_delay_ms = 0;
            if s.workers[i].exited {
                record_restart(&mut s.workers[i]);
                s.workers[i].exited = false;
            }
        });
    }
}

/// Reload the configuration with snapshot rollback (reload_config).
fn reload_config(listen_addrs: &Arc<Mutex<Vec<BindAddr>>>) {
    let snapshot = config::config_state_snapshot();
    let previous_desired = with_state(|s| s.desired_workers);

    let bind_changed = match config::config_reload() {
        Ok(b) => b,
        Err(_) => {
            config::config_state_restore(snapshot);
            logger(LogLevel::Error, "Configuration reload failed, keeping old config");
            return;
        }
    };

    if config::config().pid_file.is_some() {
        if let Some(path) = &config::config().pid_file {
            if !crate::pid_file::pid_file_activate(path) {
                config::config_state_restore(snapshot);
                logger(LogLevel::Error, "Failed to prepare PID file after configuration reload");
                return;
            }
        }
    }

    // Unix socket listeners may need replacing
    let new_addrs = config::bind_addresses();
    if bind_changed {
        if crate::unix_socket::unix_socket_listeners_replace(&new_addrs) < 0 {
            crate::pid_file::pid_file_rollback();
            config::config_state_restore(snapshot);
            logger(LogLevel::Error, "Failed to set up Unix socket listeners after configuration reload");
            return;
        }
        *listen_addrs.lock().unwrap() = new_addrs
            .iter()
            .filter(|b| b.typ == BindType::Tcp)
            .cloned()
            .collect();
        crate::pid_file::pid_file_commit();
    }

    // Effective log level: only an edited verbosity overrides the API setting
    if config::config().verbosity != snapshot.config.verbosity {
        crate::status::status_set_log_level(config::config().verbosity);
    }

    let desired = config::config().workers as usize;
    with_state(|s| {
        s.desired_workers = desired;
        if desired < previous_desired {
            logger(LogLevel::Info, &format!("Reducing worker count from {previous_desired} to {desired}"));
        }
        for (i, w) in s.workers.iter_mut().enumerate() {
            w.retiring = i >= desired;
        }
    });

    // Signal excess workers outside the lock
    let excess: Vec<i32> = with_state(|s| {
        s.workers
            .iter()
            .enumerate()
            .filter(|(i, w)| *i >= desired && w.pid > 0)
            .map(|(_, w)| w.pid)
            .collect()
    });
    for pid in excess {
        #[cfg(unix)]
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        logger(LogLevel::Info, &format!("Sending SIGTERM to excess worker (pid {pid})"));
    }

    if bind_changed {
        broadcast_signal_to_workers(SIGTERM, "Bind addresses changed");
    } else {
        broadcast_signal_to_workers(SIGHUP, "Forwarding config reload");
    }
    ensure_workers_running(&Arc::new(listen_addrs.lock().unwrap().clone()));
}

fn shutdown_workers() {
    let deadline = get_time_ms() + SHUTDOWN_TIMEOUT_MS;
    broadcast_signal_to_workers(SIGTERM, "Received stop signal, shutting down");

    loop {
        reap_workers();
        crate::status::status_supervisor_drain_logs();
        let remaining = with_state(|s| s.workers.iter().filter(|w| w.pid > 0).count());
        if remaining == 0 || get_time_ms() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(POLL_INTERVAL_MS));
    }

    let remaining = with_state(|s| s.workers.iter().filter(|w| w.pid > 0).count());
    if remaining > 0 {
        logger(
            LogLevel::Warn,
            &format!("{remaining} workers didn't exit gracefully, sending SIGKILL"),
        );
        #[cfg(unix)]
        {
            let pids: Vec<i32> = with_state(|s| s.workers.iter().filter(|w| w.pid > 0).map(|w| w.pid).collect());
            for (i, pid) in pids.iter().enumerate() {
                unsafe {
                    libc::kill(*pid, libc::SIGKILL);
                    libc::waitpid(*pid, std::ptr::null_mut(), 0);
                }
                crate::status::status_reap_worker(*pid as u32, i as i32);
                with_state(|s| s.workers[i].pid = 0);
            }
        }
    }

    logger(LogLevel::Info, "All workers stopped, cleaning up");
}

/// Run the supervisor process (supervisor_run).
pub fn supervisor_run(listen_addrs: Arc<Mutex<Vec<BindAddr>>>) -> i32 {
    let desired = config::config().workers as usize;
    with_state(|s| {
        s.desired_workers = desired;
        for (i, w) in s.workers.iter_mut().enumerate() {
            w.retiring = i >= desired;
        }
    });

    // Bind the unix socket listeners in the supervisor
    let all_addrs = config::bind_addresses();
    if crate::unix_socket::unix_socket_listeners_replace(&all_addrs) < 0 {
        crate::status::status_cleanup();
        return -1;
    }
    if let Some(path) = &config::config().pid_file {
        if !crate::pid_file::pid_file_activate(path) {
            crate::unix_socket::unix_socket_listeners_cleanup();
            crate::status::status_cleanup();
            return -1;
        }
    }

    *listen_addrs.lock().unwrap() = all_addrs
        .iter()
        .filter(|b| b.typ == BindType::Tcp)
        .cloned()
        .collect();

    logger(LogLevel::Info, "Entering monitoring loop");

    signal_setup();

    let listen_snapshot = Arc::new(listen_addrs.lock().unwrap().clone());

    while !STOP_FLAG.load(Ordering::SeqCst) {
        crate::status::status_supervisor_drain_logs();
        reap_workers();
        ensure_workers_running(&listen_snapshot);

        let do_reload = with_state(|s| std::mem::take(&mut s.reload));
        if do_reload {
            logger(LogLevel::Info, "Received SIGHUP, reloading configuration");
            reload_config(&listen_addrs);
        }
        let do_restart = with_state(|s| std::mem::take(&mut s.restart_workers));
        if do_restart {
            broadcast_signal_to_workers(SIGTERM, "Received SIGUSR1, restarting workers");
        }
        crate::status::status_supervisor_drain_logs();
        std::thread::sleep(std::time::Duration::from_millis(POLL_INTERVAL_MS));
    }

    shutdown_workers();
    crate::unix_socket::unix_socket_listeners_cleanup();
    crate::status::status_cleanup();
    crate::pid_file::pid_file_cleanup();
    0
}

fn signal_setup() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGTERM, handle_sigterm as usize);
        libc::signal(libc::SIGINT, handle_sigterm as usize);
        libc::signal(libc::SIGHUP, handle_sighup as usize);
        libc::signal(libc::SIGUSR1, handle_sigusr1 as usize);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// Request supervisor stop from a signal path.
pub fn request_stop() {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

/// Request config reload from the API (Windows in-process path).
pub fn request_reload() {
    with_state(|s| s.reload = true);
}

/// Request worker restart from the API (Windows in-process path).
pub fn request_restart_workers() {
    with_state(|s| s.restart_workers = true);
}

#[cfg(unix)]
extern "C" fn handle_sigterm(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
extern "C" fn handle_sighup(_sig: libc::c_int) {
    with_state(|s| s.reload = true);
}

#[cfg(unix)]
extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    with_state(|s| s.restart_workers = true);
}
