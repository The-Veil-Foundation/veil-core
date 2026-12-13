use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub const V4: (Ipv4Addr, Ipv4Addr) = (Ipv4Addr::new(172, 19, 0, 1), Ipv4Addr::new(172, 19, 0, 2));
#[allow(dead_code)]
pub const V6: (Ipv6Addr, Ipv6Addr) =
    (Ipv6Addr::new(0xfd00, 0x7279, 0x6e65, 0x7400, 0, 0, 0, 1), Ipv6Addr::new(0xfd00, 0x7279, 0x6e65, 0x7400, 0, 0, 0, 2));

const PF_SYSTEM: libc::c_int = 32;
const AF_SYSTEM: u8 = 32;
const SYSPROTO_CONTROL: libc::c_int = 2;
const AF_SYS_CONTROL: u16 = 2;
const UTUN_OPT_IFNAME: libc::c_int = 2;
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
const IP_BOUND_IF: libc::c_int = 25;
const IPV6_BOUND_IF: libc::c_int = 125;

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

#[derive(Default)]
struct TunState {
    ifname: Option<String>,
    gateway: Option<String>,
    physical_if: Option<String>,
    added_scoped_default: bool,
    direct_routes: Vec<String>,
    saved_dns: Vec<(String, Vec<String>)>,
    original_dns: Vec<IpAddr>,
}

static STATE: Mutex<TunState> = Mutex::new(TunState {
    ifname: None,
    gateway: None,
    physical_if: None,
    added_scoped_default: false,
    direct_routes: Vec::new(),
    saved_dns: Vec::new(),
    original_dns: Vec::new(),
});

static PHYSICAL_IFINDEX: AtomicU32 = AtomicU32::new(0);

pub fn capable() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn run_cmd(bin: &str, args: &[&str]) -> io::Result<String> {
    let out = Command::new(bin).args(args).output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(format!(
            "{bin} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn parse_default_route(output: &str) -> Option<(String, String)> {
    let mut gateway = None;
    let mut iface = None;
    for line in output.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k == "gateway" && !v.is_empty() {
                gateway = Some(v.to_string());
            } else if k == "interface" && !v.is_empty() {
                iface = Some(v.to_string());
            }
        }
    }
    Some((gateway?, iface?))
}

fn default_route() -> Option<(String, String)> {
    let out = run_cmd("/sbin/route", &["-n", "get", "default"]).ok()?;
    parse_default_route(&out)
}

fn refresh_physical_ifindex(iface: &str) -> u32 {
    let Ok(c) = CString::new(iface) else { return 0 };
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    PHYSICAL_IFINDEX.store(idx, Ordering::Relaxed);
    idx
}

pub fn protect() -> rv_net::Protect {
    Arc::new(|fd: RawFd| -> io::Result<()> {
        let idx = PHYSICAL_IFINDEX.load(Ordering::Relaxed);
        if idx == 0 {
            return Ok(());
        }
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let family = unsafe {
            if libc::getsockname(fd, (&mut storage as *mut libc::sockaddr_storage).cast(), &mut len) == 0 {
                storage.ss_family as libc::c_int
            } else {
                libc::AF_INET
            }
        };
        let (level, opt) = if family == libc::AF_INET6 {
            (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
        } else {
            (libc::IPPROTO_IP, IP_BOUND_IF)
        };
        let r = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&idx as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if r != 0 {
            let err = io::Error::last_os_error();
            // Fallback to the other address family option if getsockname returned AF_UNSPEC.
            let (alt_level, alt_opt) = if level == libc::IPPROTO_IP {
                (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
            } else {
                (libc::IPPROTO_IP, IP_BOUND_IF)
            };
            let r2 = unsafe {
                libc::setsockopt(
                    fd,
                    alt_level,
                    alt_opt,
                    (&idx as *const u32).cast(),
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            };
            if r2 != 0 {
                tracing::warn!(e = %err, idx, "IP_BOUND_IF failed");
            }
        }
        Ok(())
    })
}

fn open_utun() -> io::Result<(RawFd, String)> {
    let fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = FdGuard::new(fd);

    let mut info = CtlInfo { ctl_id: 0, ctl_name: [0u8; 96] };
    let name = b"com.apple.net.utun_control";
    info.ctl_name[..name.len()].copy_from_slice(name);
    if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let addr = SockaddrCtl {
        sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
        sc_family: AF_SYSTEM,
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: info.ctl_id,
        sc_unit: 0, // auto-assign next free utunN
        sc_reserved: [0; 5],
    };
    if unsafe {
        libc::connect(
            fd,
            (&addr as *const SockaddrCtl).cast(),
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }

    let mut ifname_buf = [0u8; 64];
    let mut ifname_len = ifname_buf.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname_buf.as_mut_ptr().cast(),
            &mut ifname_len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let nul = ifname_buf.iter().position(|&b| b == 0).unwrap_or(ifname_len as usize);
    let ifname = String::from_utf8_lossy(&ifname_buf[..nul]).into_owned();

    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        let fdflags = libc::fcntl(fd, libc::F_GETFD);
        if fdflags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, fdflags | libc::FD_CLOEXEC);
        }
    }

    guard.release();
    Ok((fd, ifname))
}

fn network_services() -> Vec<String> {
    let Ok(out) = run_cmd("/usr/sbin/networksetup", &["-listallnetworkservices"]) else {
        return Vec::new();
    };
    out.lines()
        .skip(1)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('*'))
        .map(String::from)
        .collect()
}

fn dns_servers_for(service: &str) -> Vec<String> {
    let Ok(out) = run_cmd("/usr/sbin/networksetup", &["-getdnsservers", service]) else {
        return Vec::new();
    };
    let lines: Vec<String> = out.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    if lines.iter().all(|l| l.parse::<IpAddr>().is_ok()) {
        lines
    } else {
        Vec::new()
    }
}

fn set_dns_servers(service: &str, servers: &[String]) {
    let mut args: Vec<&str> = vec!["-setdnsservers", service];
    if servers.is_empty() {
        args.push("Empty");
    } else {
        for s in servers {
            args.push(s.as_str());
        }
    }
    let _ = run_cmd("/usr/sbin/networksetup", &args);
}

fn resolv(mut each: impl FnMut(&str)) {
    for l in std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default().lines() {
        each(l);
    }
}

fn service_for_device(device: &str) -> Option<String> {
    let out = run_cmd("/usr/sbin/networksetup", &["-listallhardwareports"]).ok()?;
    let mut current_port: Option<String> = None;
    for line in out.lines() {
        let line = line.trim();
        if let Some(port) = line.strip_prefix("Hardware Port:") {
            current_port = Some(port.trim().to_string());
        } else if let Some(dev) = line.strip_prefix("Device:") {
            if dev.trim() == device {
                return current_port;
            }
        }
    }
    None
}

fn resolv_nameservers() -> Vec<IpAddr> {
    let mut out = Vec::new();
    resolv(|l| {
        if let Some(ip) = l.trim().strip_prefix("nameserver").and_then(|a| a.trim().parse::<IpAddr>().ok())
            && !ip.is_loopback()
            && ip != IpAddr::V4(V4.1)
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    });
    out
}

pub fn system_dns() -> Vec<IpAddr> {
    let live = resolv_nameservers();
    if !live.is_empty() {
        return live;
    }
    let cached = STATE.lock().unwrap_or_else(|e| e.into_inner()).original_dns.clone();
    if !cached.is_empty() {
        return cached;
    }
    vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
}

pub fn search_domains() -> Vec<String> {
    let mut out = Vec::new();
    resolv(|l| {
        let mut words = l.split_whitespace();
        if !matches!(words.next(), Some("search" | "domain")) {
            return;
        }
        for d in words.map(|d| d.trim_matches('.').to_ascii_lowercase()) {
            if !d.is_empty() && !out.contains(&d) {
                out.push(d);
            }
        }
    });
    out
}

pub async fn config(
    mtu: usize,
    _kill_switch: bool,
    _ipv4_only: bool,
    network: tokio::sync::watch::Receiver<u64>,
) -> Result<rv_tun::Config, String> {
    if !capable() {
        return Err("TUN mode on macOS requires root privileges (run via VeilHelper)".into());
    }
    let (gateway, phys_if) = default_route().ok_or_else(|| "Could not determine default route on macOS".to_string())?;
    let phys_idx = refresh_physical_ifindex(&phys_if);
    // Ensure the physical interface has an explicit ifscope default route so sockets
    // bound via IP_BOUND_IF always resolve a route on phys_if even with 0.0.0.0/1 on utun.
    let added_scoped_default = run_cmd("/sbin/route", &["-n", "add", "-ifscope", &phys_if, "default", &gateway]).is_ok();

    let (fd, ifname) = open_utun().map_err(|e| format!("open utun: {e}"))?;
    let mtu = if mtu == 0 { 1500 } else { mtu.clamp(1280, 9000) };
    let mtu_s = mtu.to_string();
    let v4_local = V4.0.to_string();
    let v4_peer = V4.1.to_string();

    if let Err(e) = run_cmd(
        "/sbin/ifconfig",
        &[&ifname, "inet", &v4_local, &v4_peer, "netmask", "255.255.255.0", "mtu", &mtu_s, "up"],
    ) {
        let _ = FdGuard::new(fd);
        return Err(format!("ifconfig {ifname}: {e}"));
    }

    // Install split-default routes so traffic enters utun while preserving the physical default route.
    for net in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", net]);
        if let Err(e) = run_cmd("/sbin/route", &["-n", "add", "-net", net, "-interface", &ifname]) {
            let _ = FdGuard::new(fd);
            down();
            return Err(format!("route add {net}: {e}"));
        }
    }

    // Snapshot real upstream DNS servers BEFORE overwriting macOS DNS with V4.1 (172.19.0.2),
    // otherwise /etc/resolv.conf will only contain 172.19.0.2 and rv-net's direct UDP bootstrap
    // resolver will have no upstream DNS to resolve the proxy server's own hostname.
    let mut original_dns = resolv_nameservers();
    if original_dns.is_empty() {
        if let Ok(gw_ip) = gateway.parse::<IpAddr>() {
            original_dns.push(gw_ip);
        }
        original_dns.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        original_dns.push(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    }

    // Point system DNS at the TUN peer so rv-tun handles DNS queries inside the tunnel.
    // Prefer the service backing the physical default interface so we don't stall for seconds
    // invoking networksetup on disconnected Thunderbolt/USB interfaces.
    let mut saved_dns = Vec::new();
    let tun_dns = vec![v4_peer];
    let target_services = match service_for_device(&phys_if) {
        Some(svc) => vec![svc],
        None => network_services(),
    };
    for service in target_services {
        let prev = dns_servers_for(&service);
        saved_dns.push((service.clone(), prev));
        set_dns_servers(&service, &tun_dns);
    }

    {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.ifname = Some(ifname.clone());
        st.gateway = Some(gateway.clone());
        st.physical_if = Some(phys_if.clone());
        st.added_scoped_default = added_scoped_default;
        st.saved_dns = saved_dns;
        st.original_dns = original_dns.clone();
    }

    tracing::info!(ifname = %ifname, physical = %phys_if, phys_idx, gateway = %gateway, added_scoped_default, mtu, ?original_dns, "macOS utun configured");

    Ok(rv_tun::Config {
        fd,
        mtu,
        v4: Some(V4),
        v6: None,
        network,
        stack: rv_tun::Stack::User,
    })
}

pub fn capture(_nets: &[(IpAddr, u8)]) {}

pub fn direct(nets: &[(IpAddr, u8)]) {
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(gw) = st.gateway.clone() else { return };
    for old in st.direct_routes.drain(..) {
        let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", &old]);
    }
    for (ip, prefix) in nets {
        if let IpAddr::V4(v4) = ip {
            let cidr = format!("{v4}/{prefix}");
            if run_cmd("/sbin/route", &["-n", "add", "-net", &cidr, &gw]).is_ok() {
                st.direct_routes.push(cidr);
            }
        }
    }
}

pub fn block() -> Result<(), String> {
    Ok(())
}

pub fn leftover() -> Option<bool> {
    None
}

pub fn down() {
    for net in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", net]);
    }
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    for cidr in st.direct_routes.drain(..) {
        let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", &cidr]);
    }
    for (service, prev) in st.saved_dns.drain(..) {
        set_dns_servers(&service, &prev);
    }
    if st.added_scoped_default
        && let Some(phys) = st.physical_if.as_deref()
    {
        let _ = run_cmd("/sbin/route", &["-n", "delete", "-ifscope", phys, "default"]);
    }
    st.ifname = None;
    st.gateway = None;
    st.physical_if = None;
    st.added_scoped_default = false;
    st.original_dns.clear();
    PHYSICAL_IFINDEX.store(0, Ordering::Relaxed);
}

pub struct FdGuard(Option<OwnedFd>);

impl FdGuard {
    pub fn new(fd: RawFd) -> Self {
        Self(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn release(mut self) {
        if let Some(fd) = self.0.take() {
            let _ = fd.into_raw_fd();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_default_route() {
        let sample = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n";
        assert_eq!(parse_default_route(sample), Some(("192.168.1.1".into(), "en0".into())));
    }
}
