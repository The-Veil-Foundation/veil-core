use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

// Darwin libproc constants & minimal C ABI structures for socket-to-PID lookup.
const PROC_PIDLISTFDS: libc::c_int = 1;
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
const PROX_FDTYPE_SOCKET: u32 = 2;

const SOCKINFO_IN: libc::c_int = 1;
const SOCKINFO_TCP: libc::c_int = 2;
const INI_IPV4: u8 = 0x1;
const INI_IPV6: u8 = 0x2;

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFdInfo {
    proc_fd: i32,
    proc_fdtype: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: i64,
    fi_type: i32,
    fi_guardflags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VinfoStat {
    _raw: [u8; 136],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockbufInfo {
    sbi_cc: u32,
    sbi_hiwat: u32,
    sbi_mbcnt: u32,
    sbi_mbmax: u32,
    sbi_lowat: u32,
    sbi_flags: i16,
    sbi_timeo: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct In4In6Addr {
    i46a_pad32: [u32; 3],
    i46a_addr4: libc::in_addr,
}

#[repr(C)]
#[derive(Clone, Copy)]
union InAddrUnion {
    ina_46: In4In6Addr,
    ina_6: libc::in6_addr,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InSockInfo {
    insi_fport: libc::c_int,
    insi_lport: libc::c_int,
    insi_gencnt: u64,
    insi_flags: u32,
    insi_flow: u32,
    insi_vflag: u8,
    insi_ip_ttl: u8,
    rfu_1: u32,
    insi_faddr: InAddrUnion,
    insi_laddr: InAddrUnion,
    insi_v4: u8,
    insi_v6: [u8; 9],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TcpSockInfo {
    tcpsi_ini: InSockInfo,
    tcpsi_state: libc::c_int,
    tcpsi_timer: [libc::c_int; 4],
    tcpsi_mss: libc::c_int,
    tcpsi_flags: u32,
    rfu_1: u32,
    tcpsi_tp: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
union SocketProtoInfo {
    pri_in: InSockInfo,
    pri_tcp: TcpSockInfo,
    _pad: [u8; 528],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SocketInfo {
    soi_stat: VinfoStat,
    soi_so: u64,
    soi_pcb: u64,
    soi_type: libc::c_int,
    soi_protocol: libc::c_int,
    soi_family: libc::c_int,
    soi_options: libc::c_short,
    soi_linger: libc::c_short,
    soi_state: libc::c_short,
    soi_qlen: libc::c_short,
    soi_incqlen: libc::c_short,
    soi_qlimit: libc::c_short,
    soi_timeo: libc::c_short,
    soi_error: libc::c_ushort,
    soi_oobmark: u32,
    soi_rcv: SockbufInfo,
    soi_snd: SockbufInfo,
    soi_kind: libc::c_int,
    rfu_1: u32,
    soi_proto: SocketProtoInfo,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SocketFdInfo {
    pfi: ProcFileInfo,
    psi: SocketInfo,
}

unsafe extern "C" {
    fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
    fn proc_pidinfo(
        pid: libc::c_int,
        flavor: libc::c_int,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_pidfdinfo(
        pid: libc::c_int,
        fd: libc::c_int,
        flavor: libc::c_int,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_name(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
}

fn process_name(pid: i32) -> Option<String> {
    let mut path_buf = [0u8; 4096];
    let n = unsafe { proc_pidpath(pid, path_buf.as_mut_ptr().cast(), path_buf.len() as u32) };
    if n > 0 {
        if let Ok(s) = std::str::from_utf8(&path_buf[..n as usize]) {
            if let Some(base) = std::path::Path::new(s).file_name().and_then(|f| f.to_str()) {
                if !base.is_empty() {
                    return Some(base.to_string());
                }
            }
        }
    }
    let mut name_buf = [0u8; 256];
    let m = unsafe { proc_name(pid, name_buf.as_mut_ptr().cast(), name_buf.len() as u32) };
    if m > 0 {
        if let Ok(c) = CStr::from_bytes_until_nul(&name_buf) {
            if let Ok(s) = c.to_str() {
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn socket_matches(si: &SocketInfo, tcp: bool, src: SocketAddr) -> bool {
    if si.soi_family != libc::AF_INET && si.soi_family != libc::AF_INET6 {
        return false;
    }
    let ini = if tcp {
        if si.soi_kind != SOCKINFO_TCP {
            return false;
        }
        unsafe { &si.soi_proto.pri_tcp.tcpsi_ini }
    } else {
        if si.soi_kind != SOCKINFO_IN || si.soi_protocol != libc::IPPROTO_UDP {
            return false;
        }
        unsafe { &si.soi_proto.pri_in }
    };

    let lport = u16::from_be(ini.insi_lport as u16);
    if lport != src.port() {
        return false;
    }

    match src.ip() {
        IpAddr::V4(want) => {
            if ini.insi_vflag & INI_IPV4 != 0 {
                let raw = unsafe { ini.insi_laddr.ina_46.i46a_addr4.s_addr };
                let ip = Ipv4Addr::from(u32::from_be(raw));
                ip == want || ip.is_unspecified()
            } else if ini.insi_vflag & INI_IPV6 != 0 {
                let raw = unsafe { ini.insi_laddr.ina_6.s6_addr };
                let ip = Ipv6Addr::from(raw);
                ip.is_unspecified() || ip.to_ipv4_mapped() == Some(want)
            } else {
                false
            }
        }
        IpAddr::V6(want) => {
            if ini.insi_vflag & INI_IPV6 != 0 {
                let raw = unsafe { ini.insi_laddr.ina_6.s6_addr };
                let ip = Ipv6Addr::from(raw);
                ip == want || ip.is_unspecified()
            } else {
                false
            }
        }
    }
}

fn find_owner(tcp: bool, src: SocketAddr) -> Option<String> {
    let count = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return None;
    }
    let mut pids = vec![0i32; (count as usize) + 64];
    let bytes = unsafe {
        proc_listallpids(
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if bytes <= 0 {
        return None;
    }
    let n_pids = (bytes as usize) / std::mem::size_of::<i32>();
    let fd_size = std::mem::size_of::<ProcFdInfo>();
    let mut fd_buf: Vec<ProcFdInfo> = Vec::new();
    let si_size = std::mem::size_of::<SocketFdInfo>() as libc::c_int;

    for &pid in &pids[..n_pids] {
        if pid <= 0 {
            continue;
        }
        let needed = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if needed <= 0 {
            continue;
        }
        let slots = (needed as usize / fd_size) + 16;
        fd_buf.resize(slots, ProcFdInfo { proc_fd: 0, proc_fdtype: 0 });
        let got = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                fd_buf.as_mut_ptr().cast(),
                (fd_buf.len() * fd_size) as libc::c_int,
            )
        };
        if got <= 0 {
            continue;
        }
        let n_fds = (got as usize) / fd_size;
        for info in &fd_buf[..n_fds] {
            if info.proc_fdtype != PROX_FDTYPE_SOCKET {
                continue;
            }
            let mut sfi = std::mem::MaybeUninit::<SocketFdInfo>::zeroed();
            let sz = unsafe {
                proc_pidfdinfo(
                    pid,
                    info.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    sfi.as_mut_ptr().cast(),
                    si_size,
                )
            };
            if sz <= 0 {
                continue;
            }
            let sfi = unsafe { sfi.assume_init() };
            if socket_matches(&sfi.psi, tcp, src) {
                return process_name(pid);
            }
        }
    }
    None
}

pub fn owner() -> rv_core::engine::Owner {
    std::sync::Arc::new(|tcp, src, _dst| find_owner(tcp, src))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_self() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let found = find_owner(true, addr);
        let me = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()));
        assert_eq!(found, me);
    }
}
