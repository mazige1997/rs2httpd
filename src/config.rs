//! Configuration (port of src/configuration.c / configuration.h).
//!
//! Full INI config parsing ([bind]/[services]/[global]), command-line
//! switches, defaults, precedence (CLI > file), reload with rollback
//! snapshots, and validation identical to the C implementation.

use crate::m3u;
use crate::service;
use crate::utils::{logger, LogLevel};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, RwLock};

pub const DEFAULT_ACCESS_LOG_FORMAT: &str =
    "$client_addr [$time_iso8601] \"$service_url\" $service_type \"$upstream_url\"";
pub const CONFIG_MAX_CLIENTS: usize = 256;
pub const CONFIG_MAX_WORKERS: usize = 32;
pub const CONFIGFILE: &str = if cfg!(windows) {
    ".\\rtp2httpd.conf"
} else {
    "./rtp2httpd.conf"
};
pub const IFNAMSIZ: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindType {
    Tcp,
    Unix,
}

#[derive(Debug, Clone)]
pub struct BindAddr {
    pub typ: BindType,
    /// TCP: address node (None = any/"*"); Unix: None
    pub node: Option<String>,
    /// TCP: port string; Unix: None
    pub service: Option<String>,
    /// Unix: socket path; TCP: None
    pub path: Option<String>,
}

impl PartialEq for BindAddr {
    fn eq(&self, other: &Self) -> bool {
        self.typ == other.typ
            && nullable_equal(&self.node, &other.node)
            && nullable_equal(&self.service, &other.service)
            && nullable_equal(&self.path, &other.path)
    }
}

fn nullable_equal(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x == y,
        (None, None) => true,
        _ => false,
    }
}

/// Global configuration structure (config_t).
#[derive(Debug, Clone)]
pub struct Config {
    // Logging settings
    pub verbosity: i32,
    pub access_log: Option<String>,
    pub log_format: Option<String>,
    pub pid_file: Option<String>,

    // Network and service settings
    pub udpxy: bool,
    pub maxclients: i32,
    pub hostname: Option<String>,
    pub xff: bool,
    pub r2h_token: Option<String>,

    // Worker and performance settings
    pub workers: i32,
    pub buffer_pool_max_size: i32,
    pub udp_rcvbuf_size: i32,

    // FCC settings
    pub fcc_listen_port_min: i32,
    pub fcc_listen_port_max: i32,

    // Network interface settings
    pub upstream_interface: String,
    pub upstream_interface_fcc: String,
    pub upstream_interface_rtsp: String,
    pub upstream_interface_multicast: String,
    pub upstream_interface_http: String,

    // Multicast settings
    pub mcast_rejoin_interval: i32,

    // FFmpeg settings
    pub ffmpeg_path: Option<String>,
    pub ffmpeg_args: Option<String>,

    // Video snapshot settings
    pub video_snapshot: bool,

    // Status page settings
    pub status_page_path: String,
    pub status_page_route: String,

    // Player page settings
    pub player_page_path: String,
    pub player_page_route: String,

    // Public app mount path settings
    pub app_path_prefix: String,
    pub app_path_route: String,
    pub use_relative_path_in_m3u: bool,

    // External M3U settings
    pub external_m3u_url: Option<String>,
    pub external_m3u_update_interval: i32,

    // RTSP NAT traversal settings
    pub rtsp_stun_server: Option<String>,
    pub http_proxy_user_agent: Option<String>,
    pub rtsp_user_agent: Option<String>,

    // CORS settings
    pub cors_allow_origin: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            verbosity: 1,
            access_log: None,
            log_format: None,
            pid_file: None,
            udpxy: true,
            maxclients: 5,
            hostname: None,
            xff: false,
            r2h_token: None,
            workers: 1,
            buffer_pool_max_size: 16384,
            udp_rcvbuf_size: 524288,
            fcc_listen_port_min: 0,
            fcc_listen_port_max: 0,
            upstream_interface: String::new(),
            upstream_interface_fcc: String::new(),
            upstream_interface_rtsp: String::new(),
            upstream_interface_multicast: String::new(),
            upstream_interface_http: String::new(),
            mcast_rejoin_interval: 0,
            ffmpeg_path: None,
            ffmpeg_args: Some("-hwaccel none".to_string()),
            video_snapshot: false,
            status_page_path: "/status".to_string(),
            status_page_route: "status".to_string(),
            player_page_path: "/player".to_string(),
            player_page_route: "player".to_string(),
            app_path_prefix: String::new(),
            app_path_route: String::new(),
            use_relative_path_in_m3u: false,
            external_m3u_url: None,
            external_m3u_update_interval: 7200,
            rtsp_stun_server: None,
            http_proxy_user_agent: None,
            rtsp_user_agent: None,
            cors_allow_origin: None,
        }
    }
}

/// Last external M3U update time in milliseconds (mutable runtime state).
pub static LAST_EXTERNAL_M3U_UPDATE_TIME: AtomicI64 = AtomicI64::new(0);

// Option table
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(clippy::enum_variant_names)]
pub enum OptId {
    Verbosity = 0,
    Maxclients,
    Workers,
    BufferPoolMaxSize,
    UdpRcvbufSize,
    McastRejoinInterval,
    ExternalM3uUpdateInterval,
    Udpxy,
    Xff,
    VideoSnapshot,
    UseRelativePathInM3u,
    Hostname,
    R2hToken,
    FfmpegPath,
    FfmpegArgs,
    ExternalM3u,
    CorsAllowOrigin,
    RtspStunServer,
    HttpProxyUserAgent,
    RtspUserAgent,
    AccessLog,
    LogFormat,
    PidFile,
    UpstreamInterface,
    UpstreamInterfaceFcc,
    UpstreamInterfaceRtsp,
    UpstreamInterfaceMulticast,
    UpstreamInterfaceHttp,
    FccListenPortRange,
    StatusPagePath,
    PlayerPagePath,
    AppPathPrefix,
}
pub const OPT_COUNT: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OptType {
    Int,
    Bool,
    Str,        // empty stored as ""
    StrOrNull,  // empty stored as None
    Ifname,
    PortRange,
    PagePath,   // (path, route), must not be empty
    PathPrefix, // (path, route), empty means no prefix
}

pub struct OptDef {
    pub id: OptId,
    pub name: &'static str,
    pub cli_opt: i32, // ASCII char value, or >=1000 for long-only
    pub typ: OptType,
    pub default_value: Option<&'static str>,
    pub min: i64,
    pub max: i64,
}

pub const OPT_APP_PATH_PREFIX: i32 = 1000;
pub const OPT_USE_RELATIVE_PATH_IN_M3U: i32 = 1001;
pub const OPT_ACCESS_LOG: i32 = 1002;
pub const OPT_LOG_FORMAT: i32 = 1003;
pub const OPT_PID_FILE: i32 = 1004;

pub static OPTIONS: &[OptDef] = &[
    OptDef { id: OptId::Verbosity, name: "verbosity", cli_opt: b'v' as i32, typ: OptType::Int, default_value: Some("1"), min: i64::MIN, max: i64::MAX },
    OptDef { id: OptId::Maxclients, name: "maxclients", cli_opt: b'm' as i32, typ: OptType::Int, default_value: Some("5"), min: 1, max: CONFIG_MAX_CLIENTS as i64 },
    OptDef { id: OptId::Workers, name: "workers", cli_opt: b'w' as i32, typ: OptType::Int, default_value: Some("1"), min: 1, max: CONFIG_MAX_WORKERS as i64 },
    OptDef { id: OptId::BufferPoolMaxSize, name: "buffer-pool-max-size", cli_opt: b'b' as i32, typ: OptType::Int, default_value: Some("16384"), min: 1, max: i64::MAX },
    OptDef { id: OptId::UdpRcvbufSize, name: "udp-rcvbuf-size", cli_opt: b'B' as i32, typ: OptType::Int, default_value: Some("524288"), min: 65536, max: i64::MAX },
    OptDef { id: OptId::McastRejoinInterval, name: "mcast-rejoin-interval", cli_opt: b'R' as i32, typ: OptType::Int, default_value: Some("0"), min: 0, max: i64::MAX },
    OptDef { id: OptId::ExternalM3uUpdateInterval, name: "external-m3u-update-interval", cli_opt: b'I' as i32, typ: OptType::Int, default_value: Some("7200"), min: 0, max: i64::MAX },
    OptDef { id: OptId::Udpxy, name: "udpxy", cli_opt: b'U' as i32, typ: OptType::Bool, default_value: Some("yes"), min: 0, max: 0 },
    OptDef { id: OptId::Xff, name: "xff", cli_opt: b'X' as i32, typ: OptType::Bool, default_value: Some("no"), min: 0, max: 0 },
    OptDef { id: OptId::VideoSnapshot, name: "video-snapshot", cli_opt: b'S' as i32, typ: OptType::Bool, default_value: Some("no"), min: 0, max: 0 },
    OptDef { id: OptId::UseRelativePathInM3u, name: "use-relative-path-in-m3u", cli_opt: OPT_USE_RELATIVE_PATH_IN_M3U, typ: OptType::Bool, default_value: Some("no"), min: 0, max: 0 },
    OptDef { id: OptId::Hostname, name: "hostname", cli_opt: b'H' as i32, typ: OptType::Str, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::R2hToken, name: "r2h-token", cli_opt: b'T' as i32, typ: OptType::Str, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::FfmpegPath, name: "ffmpeg-path", cli_opt: b'F' as i32, typ: OptType::Str, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::FfmpegArgs, name: "ffmpeg-args", cli_opt: b'A' as i32, typ: OptType::Str, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::ExternalM3u, name: "external-m3u", cli_opt: b'M' as i32, typ: OptType::Str, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::CorsAllowOrigin, name: "cors-allow-origin", cli_opt: b'O' as i32, typ: OptType::Str, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::RtspStunServer, name: "rtsp-stun-server", cli_opt: b'N' as i32, typ: OptType::StrOrNull, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::HttpProxyUserAgent, name: "http-proxy-user-agent", cli_opt: b'g' as i32, typ: OptType::StrOrNull, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::RtspUserAgent, name: "rtsp-user-agent", cli_opt: b'u' as i32, typ: OptType::StrOrNull, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::AccessLog, name: "access-log", cli_opt: OPT_ACCESS_LOG, typ: OptType::StrOrNull, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::LogFormat, name: "log-format", cli_opt: OPT_LOG_FORMAT, typ: OptType::StrOrNull, default_value: Some(DEFAULT_ACCESS_LOG_FORMAT), min: 0, max: 0 },
    OptDef { id: OptId::PidFile, name: "pid-file", cli_opt: OPT_PID_FILE, typ: OptType::StrOrNull, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::UpstreamInterface, name: "upstream-interface", cli_opt: b'i' as i32, typ: OptType::Ifname, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::UpstreamInterfaceFcc, name: "upstream-interface-fcc", cli_opt: b'f' as i32, typ: OptType::Ifname, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::UpstreamInterfaceRtsp, name: "upstream-interface-rtsp", cli_opt: b't' as i32, typ: OptType::Ifname, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::UpstreamInterfaceMulticast, name: "upstream-interface-multicast", cli_opt: b'r' as i32, typ: OptType::Ifname, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::UpstreamInterfaceHttp, name: "upstream-interface-http", cli_opt: b'y' as i32, typ: OptType::Ifname, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::FccListenPortRange, name: "fcc-listen-port-range", cli_opt: b'P' as i32, typ: OptType::PortRange, default_value: None, min: 0, max: 0 },
    OptDef { id: OptId::StatusPagePath, name: "status-page-path", cli_opt: b's' as i32, typ: OptType::PagePath, default_value: Some("/status"), min: 0, max: 0 },
    OptDef { id: OptId::PlayerPagePath, name: "player-page-path", cli_opt: b'p' as i32, typ: OptType::PagePath, default_value: Some("/player"), min: 0, max: 0 },
    OptDef { id: OptId::AppPathPrefix, name: "app-path-prefix", cli_opt: OPT_APP_PATH_PREFIX, typ: OptType::PathPrefix, default_value: Some(""), min: 0, max: 0 },
];

fn find_option_by_cli(cli_opt: i32) -> Option<&'static OptDef> {
    OPTIONS.iter().find(|o| o.cli_opt == cli_opt)
}

fn find_option_by_name(name: &str) -> Option<&'static OptDef> {
    // Legacy snake_case names kept working for existing files
    let name = if name.eq_ignore_ascii_case("access_log") {
        "access-log"
    } else if name.eq_ignore_ascii_case("log_format") {
        "log-format"
    } else {
        name
    };
    OPTIONS.iter().find(|o| o.name.eq_ignore_ascii_case(name))
}

fn parse_bool(value: &str) -> bool {
    value.eq_ignore_ascii_case("on")
        || value.eq_ignore_ascii_case("true")
        || value.eq_ignore_ascii_case("yes")
        || value == "1"
}

/// atoi semantics: leading whitespace allowed, optional sign, digits until
/// non-digit; garbage/empty yields 0.
pub fn atoi(value: &str) -> i64 {
    let trimmed = value.trim_start();
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut sign: i64 = 1;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        if bytes[i] == b'-' {
            sign = -1;
        }
        i += 1;
    }
    let mut n: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        n = n.saturating_mul(10).saturating_add((bytes[i] - b'0') as i64);
        i += 1;
    }
    sign * n
}

fn parse_port_range_value(value: &str) -> Result<(i32, i32), ()> {
    let s = value.trim();
    let (start_str, end_str) = if let Some(dash) = s.find('-') {
        (&s[..dash], Some(s[dash + 1..].trim()))
    } else {
        (s, None)
    };
    if start_str.is_empty() {
        return Err(());
    }
    let start: i64 = start_str.parse().map_err(|_| ())?;
    let end = match end_str {
        None => start,
        Some(e) => {
            if e.is_empty() {
                return Err(());
            }
            e.parse::<i64>().map_err(|_| ())?
        }
    };
    if !(1..=65535).contains(&start) || !(1..=65535).contains(&end) || end < start {
        return Err(());
    }
    Ok((start as i32, end as i32))
}

/// Normalize a page-path/mount-prefix value into (path, route).
fn set_path_pair(typ: OptType, name: &str, value: &str) -> Result<(String, String), ()> {
    if typ == OptType::PagePath && value.is_empty() {
        logger(
            LogLevel::Error,
            &format!("{name} cannot be empty, keeping previous value"),
        );
        return Err(());
    }

    let stripped = value.trim_start_matches('/');
    let mut len = stripped.len();
    if len + 1 >= crate::utils::HTTP_URL_BUFFER_SIZE {
        logger(
            LogLevel::Error,
            &format!("{name} is too long, keeping previous value"),
        );
        return Err(());
    }
    while len > 0 && stripped.as_bytes()[len - 1] == b'/' {
        len -= 1;
    }
    let core = &stripped[..len];
    let normalized = format!("/{core}");
    let path = if len == 0 && typ == OptType::PathPrefix {
        String::new()
    } else {
        normalized.clone()
    };
    let route = normalized[1..].to_string();
    Ok((path, route))
}

/// Apply a value to a single config field (port of option_apply).
/// Returns false (and leaves the field unchanged) on invalid input.
pub fn option_apply(cfg: &mut Config, def: &OptDef, value: &str) -> bool {
    match def.typ {
        OptType::Int => {
            let number = atoi(value);
            if number < def.min || number > def.max {
                if def.max == i64::MAX {
                    logger(
                        LogLevel::Error,
                        &format!(
                            "Invalid {} value: {} (must be >= {}), ignoring",
                            def.name, value, def.min
                        ),
                    );
                } else {
                    logger(
                        LogLevel::Error,
                        &format!(
                            "Invalid {} value: {} (must be between {} and {}), ignoring",
                            def.name, value, def.min, def.max
                        ),
                    );
                }
                return false;
            }
            match def.id {
                OptId::Verbosity => cfg.verbosity = number as i32,
                OptId::Maxclients => cfg.maxclients = number as i32,
                OptId::Workers => cfg.workers = number as i32,
                OptId::BufferPoolMaxSize => cfg.buffer_pool_max_size = number as i32,
                OptId::UdpRcvbufSize => cfg.udp_rcvbuf_size = number as i32,
                OptId::McastRejoinInterval => cfg.mcast_rejoin_interval = number as i32,
                OptId::ExternalM3uUpdateInterval => cfg.external_m3u_update_interval = number as i32,
                _ => {}
            }
            true
        }
        OptType::Bool => {
            let v = parse_bool(value);
            match def.id {
                OptId::Udpxy => cfg.udpxy = v,
                OptId::Xff => cfg.xff = v,
                OptId::VideoSnapshot => cfg.video_snapshot = v,
                OptId::UseRelativePathInM3u => cfg.use_relative_path_in_m3u = v,
                _ => {}
            }
            true
        }
        OptType::Str => {
            let s = value.to_string();
            match def.id {
                OptId::Hostname => cfg.hostname = Some(s),
                OptId::R2hToken => cfg.r2h_token = Some(s),
                OptId::FfmpegPath => cfg.ffmpeg_path = Some(s),
                OptId::FfmpegArgs => cfg.ffmpeg_args = Some(s),
                OptId::ExternalM3u => cfg.external_m3u_url = Some(s),
                OptId::CorsAllowOrigin => cfg.cors_allow_origin = Some(s),
                _ => {}
            }
            true
        }
        OptType::StrOrNull => {
            let s = if value.is_empty() { None } else { Some(value.to_string()) };
            match def.id {
                OptId::RtspStunServer => cfg.rtsp_stun_server = s,
                OptId::HttpProxyUserAgent => cfg.http_proxy_user_agent = s,
                OptId::RtspUserAgent => cfg.rtsp_user_agent = s,
                OptId::AccessLog => cfg.access_log = s,
                OptId::LogFormat => cfg.log_format = s,
                OptId::PidFile => cfg.pid_file = s,
                _ => {}
            }
            true
        }
        OptType::Ifname => {
            // snprintf into IFNAMSIZ: truncate to 15 bytes + NUL
            let mut s: String = value.chars().take(IFNAMSIZ - 1).collect();
            while s.len() >= IFNAMSIZ {
                s.pop();
            }
            match def.id {
                OptId::UpstreamInterface => cfg.upstream_interface = s,
                OptId::UpstreamInterfaceFcc => cfg.upstream_interface_fcc = s,
                OptId::UpstreamInterfaceRtsp => cfg.upstream_interface_rtsp = s,
                OptId::UpstreamInterfaceMulticast => cfg.upstream_interface_multicast = s,
                OptId::UpstreamInterfaceHttp => cfg.upstream_interface_http = s,
                _ => {}
            }
            true
        }
        OptType::PortRange => match parse_port_range_value(value) {
            Ok((min, max)) => {
                cfg.fcc_listen_port_min = min;
                cfg.fcc_listen_port_max = max;
                true
            }
            Err(_) => {
                logger(
                    LogLevel::Error,
                    &format!("Invalid {} value: {}, ignoring", def.name, value),
                );
                false
            }
        },
        OptType::PagePath | OptType::PathPrefix => match set_path_pair(def.typ, def.name, value) {
            Ok((path, route)) => {
                match def.id {
                    OptId::StatusPagePath => {
                        cfg.status_page_path = path;
                        cfg.status_page_route = route;
                    }
                    OptId::PlayerPagePath => {
                        cfg.player_page_path = path;
                        cfg.player_page_route = route;
                    }
                    OptId::AppPathPrefix => {
                        cfg.app_path_prefix = path;
                        cfg.app_path_route = route;
                    }
                    _ => {}
                }
                true
            }
            Err(_) => false,
        },
    }
}

fn option_clear(cfg: &mut Config, def: &OptDef) {
    match def.typ {
        OptType::Str | OptType::StrOrNull => match def.id {
            OptId::Hostname => cfg.hostname = None,
            OptId::R2hToken => cfg.r2h_token = None,
            OptId::FfmpegPath => cfg.ffmpeg_path = None,
            OptId::FfmpegArgs => cfg.ffmpeg_args = None,
            OptId::ExternalM3u => cfg.external_m3u_url = None,
            OptId::CorsAllowOrigin => cfg.cors_allow_origin = None,
            OptId::RtspStunServer => cfg.rtsp_stun_server = None,
            OptId::HttpProxyUserAgent => cfg.http_proxy_user_agent = None,
            OptId::RtspUserAgent => cfg.rtsp_user_agent = None,
            OptId::AccessLog => cfg.access_log = None,
            OptId::LogFormat => cfg.log_format = None,
            OptId::PidFile => cfg.pid_file = None,
            _ => {}
        },
        OptType::Ifname => match def.id {
            OptId::UpstreamInterface => cfg.upstream_interface = String::new(),
            OptId::UpstreamInterfaceFcc => cfg.upstream_interface_fcc = String::new(),
            OptId::UpstreamInterfaceRtsp => cfg.upstream_interface_rtsp = String::new(),
            OptId::UpstreamInterfaceMulticast => cfg.upstream_interface_multicast = String::new(),
            OptId::UpstreamInterfaceHttp => cfg.upstream_interface_http = String::new(),
            _ => {}
        },
        OptType::PortRange => {
            cfg.fcc_listen_port_min = 0;
            cfg.fcc_listen_port_max = 0;
        }
        _ => {}
    }
}

// ── Globals ──────────────────────────────────────────────────────────

static CONFIG: RwLock<Config> = RwLock::new(Config::new_zeroed());
static VERBOSITY: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(1);
static BIND_ADDRESSES: RwLock<Vec<BindAddr>> = RwLock::new(Vec::new());
static OPTION_FROM_CLI: Mutex<Vec<bool>> = Mutex::new(Vec::new());
static BIND_FROM_CLI: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static CONFIG_FILE_PATH: RwLock<Option<String>> = RwLock::new(None);

impl Config {
    /// All-empty config; real defaults are applied by config_init().
    const fn new_zeroed() -> Self {
        Self {
            verbosity: 0,
            access_log: None,
            log_format: None,
            pid_file: None,
            udpxy: false,
            maxclients: 0,
            hostname: None,
            xff: false,
            r2h_token: None,
            workers: 0,
            buffer_pool_max_size: 0,
            udp_rcvbuf_size: 0,
            fcc_listen_port_min: 0,
            fcc_listen_port_max: 0,
            upstream_interface: String::new(),
            upstream_interface_fcc: String::new(),
            upstream_interface_rtsp: String::new(),
            upstream_interface_multicast: String::new(),
            upstream_interface_http: String::new(),
            mcast_rejoin_interval: 0,
            ffmpeg_path: None,
            ffmpeg_args: None,
            video_snapshot: false,
            status_page_path: String::new(),
            status_page_route: String::new(),
            player_page_path: String::new(),
            player_page_route: String::new(),
            app_path_prefix: String::new(),
            app_path_route: String::new(),
            use_relative_path_in_m3u: false,
            external_m3u_url: None,
            external_m3u_update_interval: 0,
            rtsp_stun_server: None,
            http_proxy_user_agent: None,
            rtsp_user_agent: None,
            cors_allow_origin: None,
        }
    }
}

/// Clone of the current global configuration.
pub fn config() -> Config {
    CONFIG.read().unwrap().clone()
}

/// Fast verbosity accessor used by the logger hot path.
pub fn verbosity() -> i32 {
    VERBOSITY.load(Ordering::Relaxed)
}

fn publish(cfg: &Config) {
    VERBOSITY.store(cfg.verbosity, Ordering::Relaxed);
}

/// Replace the global config (and update mirrors).
pub fn set_config(cfg: Config) {
    publish(&cfg);
    *CONFIG.write().unwrap() = cfg;
}

pub fn bind_addresses() -> Vec<BindAddr> {
    BIND_ADDRESSES.read().unwrap().clone()
}

fn set_bind_addresses(list: Vec<BindAddr>) {
    *BIND_ADDRESSES.write().unwrap() = list;
}

fn with_config<R>(f: impl FnOnce(&mut Config) -> R) -> R {
    let mut guard = CONFIG.write().unwrap();
    let r = f(&mut guard);
    publish(&guard);
    r
}

fn option_from_cli(idx: usize) -> bool {
    OPTION_FROM_CLI.lock().unwrap().get(idx).copied().unwrap_or(false)
}

fn set_option_from_cli(idx: usize, value: bool) {
    let mut v = OPTION_FROM_CLI.lock().unwrap();
    if v.len() <= idx {
        v.resize(OPT_COUNT, false);
    }
    v[idx] = value;
}

pub fn bind_from_cli() -> bool {
    BIND_FROM_CLI.load(Ordering::SeqCst)
}

fn add_bindaddr(typ: BindType, node: Option<String>, service: Option<String>, path: Option<String>) {
    BIND_ADDRESSES
        .write()
        .unwrap()
        .insert(0, BindAddr { typ, node, service, path });
}

fn bind_path_is_valid(path: &str) -> bool {
    path.starts_with('/') && !path.contains([' ', '\t', '\r', '\n'])
}

// ── Config file parsing ──────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
enum Section {
    None,
    Bind,
    Services,
    Global,
}

/// Replicates fgets(line, 4096) chunking: each record ends at '\n' or at
/// 4095 bytes, whichever comes first.
fn config_records(content: &str) -> Vec<&str> {
    let bytes = content.as_bytes();
    let mut records = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            records.push(&content[start..=i]);
            i += 1;
            start = i;
        } else if i - start == 4095 {
            records.push(&content[start..i]);
            start = i;
            i += 1;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        records.push(&content[start..]);
    }
    records
}

fn extract_token(line: &str, pos: &mut usize) -> Option<String> {
    let bytes = line.as_bytes();
    let mut i = *pos;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    *pos = i;
    if start == i {
        return None;
    }
    Some(line[start..i].to_string())
}

fn parse_bind_sec(line: &str) {
    let mut pos = 0;
    let node = extract_token(line, &mut pos);
    let service = extract_token(line, &mut pos);

    let node = match node {
        Some(n) if !n.is_empty() => n,
        _ => {
            logger(LogLevel::Error, "Invalid empty bind address line");
            return;
        }
    };

    if node.starts_with('/') {
        if let Some(s) = &service {
            if !s.is_empty() {
                logger(
                    LogLevel::Error,
                    &format!("Invalid Unix socket bind path (whitespace is not supported): {node}"),
                );
                return;
            }
        }
        if !bind_path_is_valid(&node) {
            logger(LogLevel::Error, &format!("Invalid Unix socket bind path: {node}"));
            return;
        }
        logger(LogLevel::Debug, &format!("unix socket path: {node}"));
        add_bindaddr(BindType::Unix, None, None, Some(node));
        return;
    }

    let service = match service {
        Some(s) if !s.is_empty() => s,
        _ => {
            logger(
                LogLevel::Error,
                &format!("Invalid TCP bind address line: missing port for {node}"),
            );
            return;
        }
    };

    let node = if node == "*" {
        None
    } else if let Some(rest) = node.strip_prefix('[') {
        // Strip brackets from "[IPv6]" notation for getaddrinfo
        match rest.find(']') {
            Some(closing) => Some(rest[..closing].to_string()),
            None => Some(node.clone()),
        }
    } else {
        Some(node)
    };
    logger(
        LogLevel::Debug,
        &format!("node: {}, port: {}", node.as_deref().unwrap_or(""), service),
    );
    add_bindaddr(BindType::Tcp, node, Some(service), None);
}

fn parse_services_sec(line: &str) {
    // M3U content starts at the #EXTM3U header; from there on keep tags and URLs
    if m3u::is_header(line)
        || (service::inline_m3u_has_content()
            && (line.starts_with('#')
                || line.starts_with("rtp://")
                || line.starts_with("rtsp://")
                || line.starts_with("udp://")
                || line.starts_with("http://")
                || line.starts_with("https://")))
    {
        service::inline_m3u_append(line);
        return;
    }
    logger(
        LogLevel::Debug,
        &format!("Ignoring unparsable line in [services]: '{line}'"),
    );
}

fn parse_global_sec(line: &str) {
    let eq = match line.find('=') {
        Some(i) => i,
        None => {
            logger(LogLevel::Error, &format!("Unrecognised config line: {line}"));
            return;
        }
    };

    // Parameter name: start to '=', trimming trailing whitespace
    let mut j = eq;
    let bytes = line.as_bytes();
    while j > 0 && bytes[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    let param = &line[..j];

    // Value: from '=' to end of line, trimming surrounding whitespace
    let mut i = eq + 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut end = i + line[i..].find(['\r', '\n']).unwrap_or(line.len() - i);
    while end > i && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let value = &line[i..end];

    let def = match find_option_by_name(param) {
        Some(d) => d,
        None => {
            logger(LogLevel::Error, &format!("Unknown config parameter: {param}"));
            return;
        }
    };

    if option_from_cli(def.id as usize) {
        logger(
            LogLevel::Warn,
            &format!(
                "Config file value \"{}\" ignored (already set on command line)",
                def.name
            ),
        );
        return;
    }

    with_config(|cfg| {
        option_apply(cfg, def, value);
    });
}

pub fn parse_config_stream(content: &str) {
    let mut section = Section::None;
    let mut bind_msg_done = false;

    // Reset transformed M3U playlist buffer at start of config parsing
    m3u::reset_transformed_playlist();
    service::inline_m3u_reset();

    for line in config_records(content) {
        let text = line.trim_start();

        // Allow # comments in [services] section for M3U content
        if (text.starts_with('#') || text.starts_with(';')) && section != Section::Services {
            continue;
        }
        if text.is_empty() {
            continue;
        }

        if text.starts_with('[') {
            let end = match text.find(']') {
                Some(e) => e,
                None => {
                    logger(LogLevel::Error, &format!("Unterminated section: {text}"));
                    continue;
                }
            };
            let name = &text[1..end];
            if name.eq_ignore_ascii_case("bind") {
                section = Section::Bind;
            } else if name.eq_ignore_ascii_case("services") {
                section = Section::Services;
            } else if name.eq_ignore_ascii_case("global") {
                section = Section::Global;
            } else {
                logger(LogLevel::Error, &format!("Invalid section name: {name}"));
            }
            continue;
        }

        if bind_from_cli() && section == Section::Bind {
            if !bind_msg_done {
                logger(
                    LogLevel::Warn,
                    "Config file section \"[bind]\" ignored (already set on command line)",
                );
                bind_msg_done = true;
            }
            continue;
        }

        match section {
            Section::Bind => parse_bind_sec(text),
            Section::Services => parse_services_sec(text),
            Section::Global => parse_global_sec(text),
            Section::None => {
                logger(LogLevel::Error, &format!("Unrecognised config line: {line}"));
            }
        }
    }

    // Services are created last so that they see every option and bind address,
    // whatever the order of the sections.
    service::inline_m3u_flush();
}

/// Returns false if the file cannot be opened.
pub fn parse_config_file(path: &str) -> bool {
    logger(LogLevel::Debug, &format!("Opening {path}"));
    match std::fs::read_to_string(path) {
        Ok(content) => {
            parse_config_stream(&content);
            true
        }
        Err(_) => false,
    }
}

// ── Command line parsing ─────────────────────────────────────────────

const SHORT_OPTS: &str = "v:qhUm:w:b:B:c:l:P:H:XT:i:f:t:r:y:R:F:A:s:p:M:I:SCg:N:u:O:";

struct LongOpt {
    name: &'static str,
    has_arg: bool,
    val: i32,
}

static LONG_OPTS: &[LongOpt] = &[
    LongOpt { name: "verbose", has_arg: true, val: b'v' as i32 },
    LongOpt { name: "quiet", has_arg: false, val: b'q' as i32 },
    LongOpt { name: "help", has_arg: false, val: b'h' as i32 },
    LongOpt { name: "noudpxy", has_arg: false, val: b'U' as i32 },
    LongOpt { name: "maxclients", has_arg: true, val: b'm' as i32 },
    LongOpt { name: "workers", has_arg: true, val: b'w' as i32 },
    LongOpt { name: "buffer-pool-max-size", has_arg: true, val: b'b' as i32 },
    LongOpt { name: "udp-rcvbuf-size", has_arg: true, val: b'B' as i32 },
    LongOpt { name: "listen", has_arg: true, val: b'l' as i32 },
    LongOpt { name: "config", has_arg: true, val: b'c' as i32 },
    LongOpt { name: "noconfig", has_arg: false, val: b'C' as i32 },
    LongOpt { name: "fcc-listen-port-range", has_arg: true, val: b'P' as i32 },
    LongOpt { name: "hostname", has_arg: true, val: b'H' as i32 },
    LongOpt { name: "xff", has_arg: false, val: b'X' as i32 },
    LongOpt { name: "r2h-token", has_arg: true, val: b'T' as i32 },
    LongOpt { name: "upstream-interface", has_arg: true, val: b'i' as i32 },
    LongOpt { name: "upstream-interface-fcc", has_arg: true, val: b'f' as i32 },
    LongOpt { name: "upstream-interface-rtsp", has_arg: true, val: b't' as i32 },
    LongOpt { name: "upstream-interface-multicast", has_arg: true, val: b'r' as i32 },
    LongOpt { name: "upstream-interface-http", has_arg: true, val: b'y' as i32 },
    LongOpt { name: "mcast-rejoin-interval", has_arg: true, val: b'R' as i32 },
    LongOpt { name: "ffmpeg-path", has_arg: true, val: b'F' as i32 },
    LongOpt { name: "ffmpeg-args", has_arg: true, val: b'A' as i32 },
    LongOpt { name: "video-snapshot", has_arg: false, val: b'S' as i32 },
    LongOpt { name: "status-page-path", has_arg: true, val: b's' as i32 },
    LongOpt { name: "player-page-path", has_arg: true, val: b'p' as i32 },
    LongOpt { name: "app-path-prefix", has_arg: true, val: OPT_APP_PATH_PREFIX },
    LongOpt { name: "use-relative-path-in-m3u", has_arg: false, val: OPT_USE_RELATIVE_PATH_IN_M3U },
    LongOpt { name: "external-m3u", has_arg: true, val: b'M' as i32 },
    LongOpt { name: "external-m3u-update-interval", has_arg: true, val: b'I' as i32 },
    LongOpt { name: "http-proxy-user-agent", has_arg: true, val: b'g' as i32 },
    LongOpt { name: "rtsp-stun-server", has_arg: true, val: b'N' as i32 },
    LongOpt { name: "rtsp-user-agent", has_arg: true, val: b'u' as i32 },
    LongOpt { name: "cors-allow-origin", has_arg: true, val: b'O' as i32 },
    LongOpt { name: "access-log", has_arg: true, val: OPT_ACCESS_LOG },
    LongOpt { name: "log-format", has_arg: true, val: OPT_LOG_FORMAT },
    LongOpt { name: "pid-file", has_arg: true, val: OPT_PID_FILE },
];

pub fn usage(f: &mut dyn std::io::Write, progname: &str) {
    let prog = std::path::Path::new(progname)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| progname.to_string());
    let _ = write!(
        f,
        "{} - Multicast RTP to Unicast HTTP stream convertor\n\nVersion {}\n\nThis program is free software; you can redistribute it and/or modify\nit under the terms of the GNU General Public License version 2\nas published by the Free Software Foundation.\n",
        crate::PACKAGE,
        crate::VERSION
    );
    let _ = write!(
        f,
        "\nUsage: {prog} [options]\n\nOptions:\n\t-h --help            Show this help\n\t-v --verbose <level> Log verbosity (0=FATAL, 1=ERROR, 2=WARN, 3=INFO, 4=DEBUG)\n\t-q --quiet           Report only fatal errors\n\t-U --noudpxy         Disable UDPxy compatibility\n\t-m --maxclients <n>  Serve max n requests simultaneously (default 5)\n\t-w --workers <n>     Number of worker processes with SO_REUSEPORT (default 1)\n\t-b --buffer-pool-max-size <n> Maximum number of buffers in pool (default 16384)\n\t-B --udp-rcvbuf-size <bytes> UDP socket receive buffer size for multicast/FCC/RTSP (default 524288 = 512KB)\n\t-l --listen [addr:]port|/path.sock  TCP address/port or Unix socket path to bind (default ANY:5140)\n\t-c --config <file>   Read this file for configuration (default {CONFIGFILE})\n\t-C --noconfig        Do not read the default config\n\t   --pid-file <path> Write and lock the supervisor PID file\n\t-P --fcc-listen-port-range <start[-end]>  Restrict FCC UDP listen sockets to specific ports\n\t-H --hostname <hostname> Hostname to check in the Host: HTTP header (default none)\n\t-X --xff             Enable X-Forwarded-For header recognize (default: off)\n\t-T --r2h-token <token>   Authentication token for HTTP requests (default none)\n\t-i --upstream-interface <interface>  Default interface for all upstream traffic (lowest priority)\n\t-f --upstream-interface-fcc <interface>  Interface for FCC unicast traffic (overrides -i)\n\t-t --upstream-interface-rtsp <interface>  Interface for RTSP unicast traffic (overrides -i)\n\t-r --upstream-interface-multicast <interface>  Interface for multicast traffic (overrides -i)\n\t-y --upstream-interface-http <interface>  Interface for HTTP proxy upstream traffic (overrides -i)\n\t-R --mcast-rejoin-interval <seconds>  Periodic multicast rejoin interval (0=disabled, default 0)\n\t-F --ffmpeg-path <path>  Path to ffmpeg executable (default: ffmpeg)\n\t-A --ffmpeg-args <args>  Additional ffmpeg arguments (default: -hwaccel none)\n\t-S --video-snapshot      Enable video snapshot feature (default: off)\n\t-s --status-page-path <path>  HTTP path for status UI (default: /status)\n\t-p --player-page-path <path>  HTTP path for player UI (default: /player)\n\t   --app-path-prefix <path>  Public mount path prefix for all HTTP resources (default: none)\n\t   --use-relative-path-in-m3u  Use root-relative URLs in generated and rewritten M3U playlists (default: off)\n\t-M --external-m3u <url>  External M3U playlist URL (file://, http://, https://)\n\t-I --external-m3u-update-interval <seconds>  Auto-update interval (default: 7200 = 2h, 0=disabled)\n\t-g --http-proxy-user-agent <value>  Override User-Agent for upstream HTTP proxy requests\n\t-u --rtsp-user-agent <value>  User-Agent header for upstream RTSP requests (default: rtp2httpd/<version>)\n\t-N --rtsp-stun-server <host:port>  STUN server for RTSP NAT traversal (default: disabled)\n\t-O --cors-allow-origin <origin>  Set Access-Control-Allow-Origin header (default: disabled)\n\t   --access-log <path>  Write access logs to this file (default: disabled)\n\t   --log-format <format>  Access log format (nginx-style $variables)\n"
    );
}

/// Apply a command line option. Returns false if cli_opt is not in the table.
fn option_apply_cli(cli_opt: i32, value: Option<&str>) -> bool {
    let def = match find_option_by_cli(cli_opt) {
        Some(d) => d,
        None => return false,
    };
    let applied = with_config(|cfg| option_apply(cfg, def, value.unwrap_or("yes")));
    if applied {
        set_option_from_cli(def.id as usize, true);
    }
    true
}

fn parse_bind_cmd(arg: &str) {
    if arg.starts_with('/') {
        if !bind_path_is_valid(arg) {
            logger(LogLevel::Error, &format!("Invalid Unix socket bind path: {arg}"));
            return;
        }
        logger(LogLevel::Debug, &format!("unix socket path: {arg}"));
        add_bindaddr(BindType::Unix, None, None, Some(arg.to_string()));
        return;
    }

    if let Some(rest) = arg.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let after = &rest[close + 1..];
            let node = &rest[..close];
            let service = after.strip_prefix(':').unwrap_or("");
            logger(LogLevel::Debug, &format!("node: {node}, port: {service}"));
            add_bindaddr(
                BindType::Tcp,
                Some(node.to_string()),
                Some(service.to_string()),
                None,
            );
        } else {
            // No closing bracket: keep as-is, getaddrinfo fails later
            logger(LogLevel::Debug, &format!("node: {arg}, port: "));
            add_bindaddr(BindType::Tcp, Some(arg.to_string()), None, None);
        }
        return;
    }

    // Find last ':' to split host:port (like C rindex)
    match arg.rfind(':') {
        Some(p) => {
            let node = &arg[..p];
            let service = &arg[p + 1..];
            let node_opt = if node.is_empty() { None } else { Some(node.to_string()) };
            logger(
                LogLevel::Debug,
                &format!("node: {}, port: {service}", node_opt.as_deref().unwrap_or("")),
            );
            add_bindaddr(BindType::Tcp, node_opt, Some(service.to_string()), None);
        }
        None => {
            logger(LogLevel::Debug, &format!("node: , port: {arg}"));
            add_bindaddr(BindType::Tcp, None, Some(arg.to_string()), None);
        }
    }
}

enum Control {
    Continue,
    Exit,
}

fn dispatch_opt(
    opt: i32,
    value: Option<String>,
    configfile_failed: &mut bool,
) -> Result<Control, String> {
    match opt {
        c if c == b'q' as i32 => {
            option_apply_cli(b'v' as i32, Some("0"));
        }
        c if c == b'h' as i32 => {
            let mut out = std::io::stdout();
            usage(&mut out, "rtp2httpd");
            return Ok(Control::Exit);
        }
        c if c == b'U' as i32 => {
            option_apply_cli(b'U' as i32, Some("no"));
        }
        c if c == b'c' as i32 => {
            let path = value.unwrap_or_default();
            *configfile_failed = !parse_config_file(&path);
            if !*configfile_failed {
                *CONFIG_FILE_PATH.write().unwrap() = Some(path);
            }
        }
        c if c == b'C' as i32 => {
            *configfile_failed = false;
            *CONFIG_FILE_PATH.write().unwrap() = None;
        }
        c if c == b'l' as i32 => {
            let arg = value.unwrap_or_default();
            if !bind_from_cli() {
                set_bind_addresses(Vec::new());
            }
            parse_bind_cmd(&arg);
            BIND_FROM_CLI.store(true, Ordering::SeqCst);
        }
        _ => {
            if !option_apply_cli(opt, value.as_deref()) {
                logger(LogLevel::Fatal, &format!("Unknown option! {opt} "));
                let mut out = std::io::stdout();
                usage(&mut out, "rtp2httpd");
                return Err(format!("unknown option {opt}"));
            }
        }
    }
    Ok(Control::Continue)
}

/// Port of parse_cmd_line(): full getopt_long-compatible parsing.
/// `args` excludes argv[0].
pub fn parse_cmd_line(args: &[String]) -> Result<(), String> {
    {
        let mut v = OPTION_FROM_CLI.lock().unwrap();
        v.clear();
        v.resize(OPT_COUNT, false);
    }
    BIND_FROM_CLI.store(false, Ordering::SeqCst);
    with_config(|cfg| *cfg = Config::new_zeroed());
    config_init();

    let progname = "rtp2httpd";
    let mut iter = args.iter().cloned().peekable();
    let mut configfile_failed = true;

    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline_val) = match long.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (long.to_string(), None),
            };
            // Exact match first, then unique prefix (GNU getopt_long behavior)
            let exact: Vec<&LongOpt> = LONG_OPTS.iter().filter(|o| o.name == name).collect();
            let matches = if !exact.is_empty() {
                exact
            } else {
                let prefix_matches: Vec<&LongOpt> =
                    LONG_OPTS.iter().filter(|o| o.name.starts_with(&name)).collect();
                if prefix_matches.len() > 1 {
                    return Err(format!("option --{name} is ambiguous"));
                }
                prefix_matches
            };
            let opt = match matches.first() {
                Some(o) => *o,
                None => {
                    logger(LogLevel::Fatal, &format!("Unknown option! --{name} "));
                    let mut out = std::io::stdout();
                    usage(&mut out, progname);
                    return Err(format!("unknown option --{name}"));
                }
            };
            let value = if opt.has_arg {
                match inline_val {
                    Some(v) => Some(v),
                    None => match iter.next() {
                        Some(v) => Some(v),
                        None => {
                            return Err(format!("option '--{}' requires an argument", opt.name));
                        }
                    },
                }
            } else {
                if inline_val.is_some() {
                    return Err(format!("option '--{}' doesn't allow an argument", opt.name));
                }
                None
            };
            match dispatch_opt(opt.val, value, &mut configfile_failed) {
                Ok(Control::Continue) => {}
                Ok(Control::Exit) => return Ok(()),
                Err(e) => return Err(e),
            }
        } else if arg.starts_with('-') && arg.len() > 1 {
            // Short options with bundling support
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut ci = 0;
            while ci < chars.len() {
                let c = chars[ci];
                let needs_arg = SHORT_OPTS
                    .as_bytes()
                    .iter()
                    .position(|&b| b as char == c)
                    .map(|idx| SHORT_OPTS.as_bytes().get(idx + 1) == Some(&b':'))
                    .unwrap_or(false);
                if needs_arg {
                    let rest: String = chars[ci + 1..].iter().collect();
                    let value = if !rest.is_empty() {
                        let v = rest.strip_prefix('=').unwrap_or(&rest);
                        Some(v.to_string())
                    } else {
                        match iter.next() {
                            Some(v) => Some(v),
                            None => {
                                return Err(format!("option requires an argument -- '{c}'"));
                            }
                        }
                    };
                    match dispatch_opt(c as i32, value, &mut configfile_failed) {
                        Ok(Control::Continue) => {}
                        Ok(Control::Exit) => return Ok(()),
                        Err(e) => return Err(e),
                    }
                    ci = chars.len();
                } else {
                    match dispatch_opt(c as i32, None, &mut configfile_failed) {
                        Ok(Control::Continue) => {}
                        Ok(Control::Exit) => return Ok(()),
                        Err(e) => return Err(e),
                    }
                    ci += 1;
                }
            }
        } else {
            // Non-option argument: C getopt prints "invalid option" via default
            logger(LogLevel::Fatal, &format!("Unknown option! {arg} "));
            let mut out = std::io::stdout();
            usage(&mut out, progname);
            return Err(format!("unknown option {arg}"));
        }
    }

    if configfile_failed {
        configfile_failed = !parse_config_file(CONFIGFILE);
        if !configfile_failed {
            *CONFIG_FILE_PATH.write().unwrap() = Some(CONFIGFILE.to_string());
        }
    }
    if configfile_failed {
        logger(LogLevel::Warn, "No config file found");
        *CONFIG_FILE_PATH.write().unwrap() = None;
    }

    // External M3U is fetched asynchronously by the workers so that startup
    // does not wait for the network
    let cfg = config();
    if let Some(url) = &cfg.external_m3u_url {
        logger(
            LogLevel::Info,
            &format!("External M3U configured: {url} (will load asynchronously)"),
        );
    }

    logger(
        LogLevel::Debug,
        &format!(
            "Verbosity: {}, Maxclients: {}, Workers: {}",
            cfg.verbosity, cfg.maxclients, cfg.workers
        ),
    );
    Ok(())
}

// ── Init / reload / snapshot ─────────────────────────────────────────

/// Set every option not given on the command line to its default.
pub fn config_init() {
    for def in OPTIONS {
        if option_from_cli(def.id as usize) {
            continue;
        }
        with_config(|cfg| match def.default_value {
            Some(v) => {
                option_apply(cfg, def, v);
            }
            None => option_clear(cfg, def),
        });
    }
    LAST_EXTERNAL_M3U_UPDATE_TIME.store(0, Ordering::SeqCst);
    service::service_hashmap_init();
}

fn bind_addresses_equal(a: &[BindAddr], b: &[BindAddr]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x == y)
}

pub struct ConfigStateSnapshot {
    pub config: Config,
    pub bind_addresses: Vec<BindAddr>,
    pub option_from_cli: Vec<bool>,
    pub bind_from_cli: bool,
    pub config_file_path: Option<String>,
}

/// Take a restorable snapshot of the full config state.
pub fn config_state_snapshot() -> ConfigStateSnapshot {
    ConfigStateSnapshot {
        config: config(),
        bind_addresses: bind_addresses(),
        option_from_cli: OPTION_FROM_CLI.lock().unwrap().clone(),
        bind_from_cli: bind_from_cli(),
        config_file_path: CONFIG_FILE_PATH.read().unwrap().clone(),
    }
}

/// Restore a previously taken snapshot.
pub fn config_state_restore(snap: ConfigStateSnapshot) {
    set_config(snap.config);
    set_bind_addresses(snap.bind_addresses);
    *OPTION_FROM_CLI.lock().unwrap() = snap.option_from_cli;
    BIND_FROM_CLI.store(snap.bind_from_cli, Ordering::SeqCst);
    *CONFIG_FILE_PATH.write().unwrap() = snap.config_file_path;
}

/// Free services, EPG cache and non-CLI strings; keep CLI values unless
/// force_free. Port of config_cleanup().
pub fn config_cleanup(force_free: bool) {
    service::service_free_all();
    crate::epg::epg_cleanup();
    if force_free {
        with_config(|cfg| {
            for def in OPTIONS {
                option_clear(cfg, def);
            }
        });
        set_bind_addresses(Vec::new());
        *OPTION_FROM_CLI.lock().unwrap() = vec![false; OPT_COUNT];
        BIND_FROM_CLI.store(false, Ordering::SeqCst);
        *CONFIG_FILE_PATH.write().unwrap() = None;
    } else {
        // Free strings not given on the command line
        let cli_flags = OPTION_FROM_CLI.lock().unwrap().clone();
        with_config(|cfg| {
            for def in OPTIONS {
                if cli_flags.get(def.id as usize).copied().unwrap_or(false) {
                    continue;
                }
                option_clear(cfg, def);
            }
        });
        if !bind_from_cli() {
            set_bind_addresses(Vec::new());
        }
    }
}

/// Reload configuration from file. Values given on the command line keep
/// precedence over the file. Returns Ok(bind_changed).
pub fn config_reload() -> Result<bool, String> {
    let path = CONFIG_FILE_PATH.read().unwrap().clone();
    let path = match path {
        Some(p) => p,
        None => {
            logger(
                LogLevel::Info,
                "Only reload M3U/EPG, skipping configuration reload (config file path not set)",
            );
            LAST_EXTERNAL_M3U_UPDATE_TIME.store(0, Ordering::SeqCst);
            return Ok(false);
        }
    };

    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            logger(
                LogLevel::Error,
                &format!("Failed to open config file during reload: {path}: {e}"),
            );
            return Err(format!("failed to open {path}"));
        }
    };

    let old_bind = if !bind_from_cli() {
        Some(bind_addresses())
    } else {
        None
    };

    config_cleanup(false);
    config_init();
    parse_config_stream(&content);

    let new_bind = bind_addresses();
    let bind_changed =
        !bind_from_cli() && !bind_addresses_equal(&new_bind, old_bind.as_deref().unwrap_or(&[]));

    logger(
        LogLevel::Info,
        &format!("Configuration reloaded successfully from {path}"),
    );
    Ok(bind_changed)
}

/// Create a default listening bind when none is configured
/// (port of new_empty_bindaddr()).
pub fn new_empty_bindaddr() -> BindAddr {
    BindAddr {
        typ: BindType::Tcp,
        node: None,
        service: Some("5140".to_string()),
        path: None,
    }
}

pub fn config_file_path() -> Option<String> {
    CONFIG_FILE_PATH.read().unwrap().clone()
}
