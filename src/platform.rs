//! Platform compatibility layer (port of src/platform_compat.h).
//!
//! Provides unified access to OS APIs that differ across platforms:
//! sendfile, bind-to-device, multicast joins, TCP keepalive,
//! parent-death signal, receive buffer sizing. Unix-only code paths are
//! gated with cfg(unix); other platforms get no-op fallbacks.

#![allow(clippy::missing_safety_doc, unused_variables, unused_imports)]

use crate::utils::{logger, LogLevel};

/// MSG_NOSIGNAL equivalent: macOS uses SO_NOSIGPIPE set once on the socket.
pub fn platform_set_nosigpipe(fd: i32) {
    #[cfg(target_vendor = "apple")]
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = fd;
    }
}

/// MSG_NOSIGNAL flag for send()/sendmsg(); 0 on platforms without it.
pub fn msg_nosignal_flag() -> i32 {
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        libc::MSG_NOSIGNAL
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

/// Linux-style sendfile wrapper. Returns bytes written or -1 on error.
pub fn platform_sendfile(out_fd: i32, in_fd: i32, offset: &mut i64, count: usize) -> isize {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut off = *offset;
        let r = libc::sendfile(out_fd, in_fd, &mut off, count);
        if r >= 0 {
            *offset = off;
        }
        r
    }
    #[cfg(target_vendor = "apple")]
    unsafe {
        let mut len: libc::off_t = count as libc::off_t;
        let r = libc::sendfile(in_fd, out_fd, *offset, &mut len, std::ptr::null_mut(), 0);
        if r < 0 && len == 0 {
            return -1;
        }
        *offset += len;
        len as isize
    }
    #[cfg(target_os = "freebsd")]
    unsafe {
        let mut sbytes: libc::off_t = 0;
        let r = libc::sendfile(in_fd, out_fd, *offset, count, std::ptr::null_mut(), &mut sbytes, 0);
        if r < 0 && sbytes == 0 {
            return -1;
        }
        *offset += sbytes;
        sbytes as isize
    }
    #[cfg(not(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd")))]
    {
        let _ = (out_fd, in_fd, offset, count);
        -1
    }
}

/// Set socket receive buffer size, trying SO_RCVBUFFORCE first (Linux),
/// then SO_RCVBUF.
pub fn set_socket_rcvbuf(fd: i32, size: i32) -> bool {
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        {
            let r = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUFFORCE,
                    &size as *const i32 as *const libc::c_void,
                    std::mem::size_of::<i32>() as libc::socklen_t,
                )
            };
            if r == 0 {
                return true;
            }
        }
        let r = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &size as *const i32 as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            )
        };
        r == 0
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, size);
        false
    }
}

/// Bind socket to upstream interface if configured.
pub fn platform_bind_to_device(fd: i32, ifname: &str) -> i32 {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut ifr: libc::ifreq = std::mem::zeroed();
        let name_bytes = ifname.as_bytes();
        let n = name_bytes.len().min(libc::IFNAMSIZ - 1);
        let dst = ifr.ifr_name.as_mut_ptr() as *mut libc::c_char;
        std::ptr::copy_nonoverlapping(name_bytes.as_ptr() as *const libc::c_char, dst, n);
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            &ifr as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ifreq>() as libc::socklen_t,
        )
    }
    #[cfg(target_vendor = "apple")]
    unsafe {
        let c = std::ffi::CString::new(ifname).unwrap_or_default();
        let ifindex = libc::if_nametoindex(c.as_ptr());
        if ifindex == 0 {
            return -1;
        }
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            &ifindex as *const _ as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    }
    #[cfg(target_os = "freebsd")]
    unsafe {
        let c = std::ffi::CString::new(ifname).unwrap_or_default();
        let ifindex = libc::if_nametoindex(c.as_ptr());
        if ifindex == 0 {
            return -1;
        }
        #[cfg(target_os = "freebsd")]
        let mreqn: libc::ip_mreqn = {
            let mut m = std::mem::zeroed();
            m.imr_ifindex = ifindex as i32;
            m
        };
        let r = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            &mreqn as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ip_mreqn>() as libc::socklen_t,
        );
        if r < 0 {
            logger(
                LogLevel::Error,
                "Platform Compat: FreeBSD does not support binding unicast socket to network devices.",
            );
            return -1;
        }
        0
    }
    #[cfg(not(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd")))]
    {
        let _ = (fd, ifname);
        -1
    }
}

/// Ensure a worker dies when its supervisor exits (Linux PR_SET_PDEATHSIG).
pub fn platform_set_parent_death_signal(sig: i32) {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, sig as libc::c_ulong, 0, 0, 0);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sig;
    }
}

/// SOL_IPV6 is not exported by the apple libc crate; IPPROTO_IPV6 is the
/// same socket-option level (41) on every platform.
#[cfg(all(unix, target_vendor = "apple"))]
const SOL_IPV6: libc::c_int = libc::IPPROTO_IPV6;
#[cfg(all(unix, not(target_vendor = "apple")))]
const SOL_IPV6: libc::c_int = libc::SOL_IPV6;

/// Build a sockaddr_in6, filling sin6_len on BSD-family platforms where the
/// field exists in the libc struct (Linux has no such field).
#[cfg(any(target_os = "linux", target_os = "freebsd", target_vendor = "apple"))]
fn make_sockaddr_in6(
    ip: &std::net::Ipv6Addr,
    port: u16,
    flowinfo: u32,
    scope: u32,
) -> libc::sockaddr_in6 {
    #[cfg(target_vendor = "apple")]
    {
        libc::sockaddr_in6 {
            sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: port,
            sin6_flowinfo: flowinfo,
            sin6_addr: to_in6_addr(ip),
            sin6_scope_id: scope,
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: port,
            sin6_flowinfo: flowinfo,
            sin6_addr: to_in6_addr(ip),
            sin6_scope_id: scope,
        }
    }
}

/// Join a multicast group on a raw socket fd (port of platform_mcast_join).
/// Unix-only; other platforms report failure to the caller.
pub fn platform_mcast_join(fd: i32, group: &std::net::SocketAddr, source: Option<&std::net::IpAddr>, ifindex: u32) -> i32 {
    #[cfg(any(target_os = "linux", target_os = "freebsd", target_vendor = "apple"))]
    unsafe {
        #[allow(unused_imports)]
        use std::os::unix::io::AsRawFd;
        match group {
            std::net::SocketAddr::V4(g4) => {
                // SSM join (Linux modern API)
                #[cfg(target_os = "linux")]
                if let Some(src) = source {
                    if let std::net::IpAddr::V4(s4) = src {
                        let mut gsr: libc::group_source_req = std::mem::zeroed();
                        gsr.gsr_interface = ifindex;
                        let sin = libc::sockaddr_in {
                            sin_family: libc::AF_INET as libc::sa_family_t,
                            sin_port: g4.port(),
                            sin_addr: libc::in_addr {
                                s_addr: u32::from(*g4.ip()).to_be(),
                            },
                            sin_zero: [0; 8],
                        };
                        std::ptr::copy_nonoverlapping(
                            &sin as *const libc::sockaddr_in as *const u8,
                            &mut gsr.gsr_group as *mut libc::sockaddr_storage as *mut u8,
                            std::mem::size_of::<libc::sockaddr_in>(),
                        );
                        let ssin = libc::sockaddr_in {
                            sin_family: libc::AF_INET as libc::sa_family_t,
                            sin_port: 0,
                            sin_addr: libc::in_addr {
                                s_addr: u32::from(*s4).to_be(),
                            },
                            sin_zero: [0; 8],
                        };
                        std::ptr::copy_nonoverlapping(
                            &ssin as *const libc::sockaddr_in as *const u8,
                            &mut gsr.gsr_source as *mut libc::sockaddr_storage as *mut u8,
                            std::mem::size_of::<libc::sockaddr_in>(),
                        );
                        return libc::setsockopt(
                            fd,
                            libc::SOL_IP,
                            libc::MCAST_JOIN_SOURCE_GROUP,
                            &gsr as *const _ as *const libc::c_void,
                            std::mem::size_of::<libc::group_source_req>() as libc::socklen_t,
                        );
                    }
                }
                // ASM join: modern API first, then legacy ip_mreq fallback
                #[cfg(target_os = "linux")]
                {
                    let mut gr: libc::group_req = std::mem::zeroed();
                    gr.gr_interface = ifindex;
                    let sin = libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: g4.port(),
                        sin_addr: libc::in_addr {
                            s_addr: u32::from(*g4.ip()).to_be(),
                        },
                        sin_zero: [0; 8],
                    };
                    std::ptr::copy_nonoverlapping(
                        &sin as *const libc::sockaddr_in as *const u8,
                        &mut gr.gr_group as *mut libc::sockaddr_storage as *mut u8,
                        std::mem::size_of::<libc::sockaddr_in>(),
                    );
                    let r = libc::setsockopt(
                        fd,
                        libc::SOL_IP,
                        libc::MCAST_JOIN_GROUP,
                        &gr as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::group_req>() as libc::socklen_t,
                    );
                    if r == 0 {
                        return 0;
                    }
                }
                let imr_interface = ip_mreq_ifaddr(fd, ifindex);
                let mreq = libc::ip_mreq {
                    imr_multiaddr: libc::in_addr {
                        s_addr: u32::from(*g4.ip()).to_be(),
                    },
                    imr_interface,
                };
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_ADD_MEMBERSHIP,
                    &mreq as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::ip_mreq>() as libc::socklen_t,
                )
            }
            std::net::SocketAddr::V6(g6) => {
                if let Some(src) = source {
                    if let std::net::IpAddr::V6(s6) = src {
                        let mut gsr: libc::group_source_req = std::mem::zeroed();
                        gsr.gsr_interface = ifindex;
                        let sin6 = make_sockaddr_in6(g6.ip(), g6.port(), g6.flowinfo(), g6.scope_id());
                        std::ptr::copy_nonoverlapping(
                            &sin6 as *const libc::sockaddr_in6 as *const u8,
                            std::ptr::addr_of_mut!(gsr.gsr_group) as *mut libc::sockaddr_storage as *mut u8,
                            std::mem::size_of::<libc::sockaddr_in6>(),
                        );
                        let ssin6 = make_sockaddr_in6(s6, 0, 0, 0);
                        std::ptr::copy_nonoverlapping(
                            &ssin6 as *const libc::sockaddr_in6 as *const u8,
                            std::ptr::addr_of_mut!(gsr.gsr_source) as *mut libc::sockaddr_storage as *mut u8,
                            std::mem::size_of::<libc::sockaddr_in6>(),
                        );
                        return libc::setsockopt(
                            fd,
                            SOL_IPV6,
                            libc::MCAST_JOIN_SOURCE_GROUP,
                            &gsr as *const _ as *const libc::c_void,
                            std::mem::size_of::<libc::group_source_req>() as libc::socklen_t,
                        );
                    }
                }
                let mreq = libc::ipv6_mreq {
                    ipv6mr_multiaddr: to_in6_addr(g6.ip()),
                    ipv6mr_interface: if ifindex != 0 {
                        ifindex
                    } else {
                        g6.scope_id()
                    },
                };
                libc::setsockopt(
                    fd,
                    SOL_IPV6,
                    IPV6_JOIN_GROUP,
                    &mreq as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::ipv6_mreq>() as libc::socklen_t,
                )
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_vendor = "apple")))]
    {
        let _ = (fd, group, source, ifindex);
        -1
    }
}

#[cfg(target_vendor = "apple")]
fn ip_mreq_ifaddr(_fd: i32, ifindex: u32) -> libc::in_addr {
    if ifindex == 0 {
        return libc::in_addr { s_addr: 0 };
    }
    platform_ipv4_addr_for_ifindex(ifindex).unwrap_or(libc::in_addr { s_addr: 0 })
}

#[cfg(all(unix, not(target_vendor = "apple"), any(target_os = "linux", target_os = "freebsd")))]
fn ip_mreq_ifaddr(_fd: i32, _ifindex: u32) -> libc::in_addr {
    libc::in_addr { s_addr: 0 }
}

#[cfg(target_vendor = "apple")]
fn platform_ipv4_addr_for_ifindex(ifindex: u32) -> Option<libc::in_addr> {
    use std::ffi::CStr;
    unsafe {
        let mut ifaddr: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifaddr) < 0 {
            return None;
        }
        let mut result = None;
        let mut cur = ifaddr;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                if libc::if_nametoindex(ifa.ifa_name) == ifindex {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    result = Some(sin.sin_addr);
                    break;
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifaddr);
        result
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd", target_vendor = "apple"))]
fn to_in6_addr(ip: &std::net::Ipv6Addr) -> libc::in6_addr {
    let mut addr = libc::in6_addr { s6_addr: [0; 16] };
    let octets = ip.octets();
    unsafe {
        std::ptr::copy_nonoverlapping(octets.as_ptr(), addr.s6_addr.as_mut_ptr(), 16);
    }
    addr
}

/// Configure TCP keepalive for early dead-peer detection (unix only).
pub fn platform_set_tcp_keepalive(fd: i32, idle_sec: i32, interval_sec: i32, count: i32) {
    #[cfg(unix)]
    unsafe {
        let keepalive: libc::c_int = 1;
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &keepalive as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) < 0
        {
            return;
        }
        #[cfg(target_vendor = "apple")]
        {
            if idle_sec > 0 {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPALIVE,
                    &idle_sec as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        #[cfg(all(unix, not(target_vendor = "apple")))]
        {
            if idle_sec > 0 {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPIDLE,
                    &idle_sec as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        if interval_sec > 0 {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                &interval_sec as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        if count > 0 {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                &count as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fd, idle_sec, interval_sec, count);
    }
}

/// IPOPT_RA router-alert option value.
pub const IPOPT_RA: u8 = 0x94;

/// RFC 3493 IPv6 socket option constants. Linux's libc crate does not
/// export IPV6_JOIN_GROUP/IPV6_LEAVE_GROUP names, so define them locally.
/// IPV6_JOIN_GROUP == IPV6_ADD_MEMBERSHIP == 20, IPV6_LEAVE_GROUP == 21.
const IPV6_JOIN_GROUP: libc::c_int = 20;
