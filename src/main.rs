//! Entry point (port of src/rtp2httpd.c): parse the command line, initialize
//! status tracking, run the supervisor. Workers are forked on Unix or run as
//! threads on other platforms.

pub const PACKAGE: &str = "rtp2httpd";
pub const VERSION: &str = "3.18.2";

mod access_log;
mod buffer_pool;
mod config;
mod connection;
mod epg;
mod embedded_web;
mod fcc;
mod fcc_impl;
mod http;
mod http_chunked;
mod http_fetch;
mod http_proxy;
mod m3u;
mod multicast;
mod pid_file;
mod platform;
mod rs_fec;
mod rtp_fec;
mod rtp_payload;
mod rtp_reorder;
mod rtsp;
mod send_queue;
mod service;
mod snapshot;
mod status;
mod status_api;
mod stream;
mod stream_impl;
mod stun;
mod supervisor;
mod timeutil;
mod timezone;
mod unix_socket;
mod url_template;
mod utils;
mod worker;

use config::BindAddr;
use std::sync::{Arc, Mutex};
use utils::{logger, LogLevel};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(_e) = config::parse_cmd_line(&args) {
        std::process::exit(1);
    }

    // Fatal: workers dereference the shared status without NULL checks;
    // continuing would just crash-loop the supervisor.
    if !status::status_init() {
        logger(LogLevel::Fatal, "Failed to initialize status tracking, exiting");
        std::process::exit(1);
    }

    let cfg = config::config();
    logger(
        LogLevel::Info,
        &format!("Starting rtp2httpd with {} worker(s)", cfg.workers),
    );

    let listen_addrs: Arc<Mutex<Vec<BindAddr>>> = Arc::new(Mutex::new(Vec::new()));
    let code = supervisor::supervisor_run(listen_addrs);
    std::process::exit(code);
}

/// The worker process entry (called by the supervisor after fork).
pub fn run_worker_process(listen_addrs: Vec<BindAddr>) -> i32 {
    // Reopen the access log for this worker
    access_log::access_log_open();

    // Build the tokio current-thread runtime
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            logger(LogLevel::Fatal, &format!("Failed to build runtime: {e}"));
            return 1;
        }
    };

    let result = runtime.block_on(async move {
        worker::run_worker(listen_addrs).await
    });

    status::status_cleanup();
    config::config_cleanup(true);
    result
}
