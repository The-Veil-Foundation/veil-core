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

#[derive(Default, serde::Serialize, serde::Deserialize)]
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

// Only the privileged launcher sets this path, inside its root-owned directory.
// Never accept a recovery file name from a subscription or control request.
fn recovery_path() -> Option<std::path::PathBuf> {
    std::env::var_os("VEIL_TUN_RECOVERY").map(Into::into)
}

fn checkpoint(st: &TunState) -> io::Result<()> {
    let Some(path) = recovery_path() else { return Ok(()) };
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(st)?)?;
    std::fs::rename(tmp, path)
}

pub fn recover() -> io::Result<()> {
    let path = recovery_path().ok_or_else(|| io::Error::other("missing recovery path"))?;
    let data = match std::fs::read(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    let mut st: TunState = serde_json::from_slice(&data)?;
    // The kernel removes utun and its split routes on close. Only undo
    // persistent changes which still belong to this session.
    restore_physical(&mut st)?;
    std::fs::remove_file(path)
}

static PHYSICAL_IFINDEX: AtomicU32 = AtomicU32::new(0);

pub fn capable() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn run_cmd(bin: &str, args: &[&str]) -> io::Result<String> {
    let out = Command::new(bin).args(args).output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(format!("{bin} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())))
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

fn parse_netstat_physical_default(output: &str) -> Option<(String, String)> {
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "default" {
            let gw = cols[1];
            let iface = cols[3];
            if !iface.starts_with("utun") && gw.parse::<IpAddr>().is_ok() {
                return Some((gw.to_string(), iface.to_string()));
            }
        }
    }
    None
}

fn default_route() -> Option<(String, String)> {
    if let Ok(out) = run_cmd("/sbin/route", &["-n", "get", "default"])
        && let Some((gw, iface)) = parse_default_route(&out)
        && !iface.starts_with("utun")
    {
        return Some((gw, iface));
    }
    let out = run_cmd("/usr/sbin/netstat", &["-rn", "-f", "inet"]).ok()?;
    parse_netstat_physical_default(&out)
}

fn ifindex_for(iface: &str) -> u32 {
    let Ok(c) = CString::new(iface) else { return 0 };
    unsafe { libc::if_nametoindex(c.as_ptr()) }
}

fn refresh_physical_ifindex(iface: &str) -> u32 {
    let idx = ifindex_for(iface);
    PHYSICAL_IFINDEX.store(idx, Ordering::Relaxed);
    idx
}

fn bind_fd_to_ifindex(fd: RawFd, idx: u32) -> io::Result<()> {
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
    let (level, opt) = if family == libc::AF_INET6 { (libc::IPPROTO_IPV6, IPV6_BOUND_IF) } else { (libc::IPPROTO_IP, IP_BOUND_IF) };
    let r = unsafe { libc::setsockopt(fd, level, opt, (&idx as *const u32).cast(), std::mem::size_of::<u32>() as libc::socklen_t) };
    if r != 0 {
        let err = io::Error::last_os_error();
        // Fallback to the other address family option if getsockname returned AF_UNSPEC.
        let (alt_level, alt_opt) =
            if level == libc::IPPROTO_IP { (libc::IPPROTO_IPV6, IPV6_BOUND_IF) } else { (libc::IPPROTO_IP, IP_BOUND_IF) };
        let r2 =
            unsafe { libc::setsockopt(fd, alt_level, alt_opt, (&idx as *const u32).cast(), std::mem::size_of::<u32>() as libc::socklen_t) };
        if r2 != 0 {
            return Err(err);
        }
    }
    Ok(())
}

pub fn protect() -> rv_net::Protect {
    Arc::new(|fd: RawFd| -> io::Result<()> { bind_fd_to_ifindex(fd, PHYSICAL_IFINDEX.load(Ordering::Relaxed)) })
}

pub fn protect_interface(iface: &str) -> Option<rv_net::Protect> {
    let idx = ifindex_for(iface);
    if idx == 0 {
        return None;
    }
    Some(Arc::new(move |fd: RawFd| -> io::Result<()> { bind_fd_to_ifindex(fd, idx) }))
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
    if unsafe { libc::connect(fd, (&addr as *const SockaddrCtl).cast(), std::mem::size_of::<SockaddrCtl>() as libc::socklen_t) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut ifname_buf = [0u8; 64];
    let mut ifname_len = ifname_buf.len() as libc::socklen_t;
    if unsafe { libc::getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname_buf.as_mut_ptr().cast(), &mut ifname_len) } < 0 {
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

fn dns_servers_for(service: &str) -> io::Result<Vec<String>> {
    let out = run_cmd("/usr/sbin/networksetup", &["-getdnsservers", service])?;
    if out.starts_with("There aren't any DNS Servers set on ") {
        return Ok(Vec::new());
    }
    let servers: Vec<_> = out.lines().map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
    if servers.is_empty() || servers.iter().any(|s| s.parse::<IpAddr>().is_err()) {
        return Err(io::Error::other("cannot determine previous DNS settings"));
    }
    Ok(servers)
}

fn set_dns_servers(service: &str, servers: &[String]) -> io::Result<()> {
    let mut args: Vec<&str> = vec!["-setdnsservers", service];
    if servers.is_empty() {
        args.push("Empty");
    } else {
        for s in servers {
            args.push(s.as_str());
        }
    }
    run_cmd("/usr/sbin/networksetup", &args).map(|_| ())
}

fn resolv(mut each: impl FnMut(&str)) {
    for l in std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default().lines() {
        each(l);
    }
}

fn service_for_device(device: &str) -> Option<String> {
    let out = run_cmd("/usr/sbin/networksetup", &["-listnetworkserviceorder"]).ok()?;
    parse_service(&out, device)
}

// A user can rename the network service independently of the hardware port.
fn parse_service(output: &str, device: &str) -> Option<String> {
    let mut service = None;
    for line in output.lines().map(str::trim) {
        if let Some((_, dev)) = line.rsplit_once(", Device: ") {
            if dev.strip_suffix(')') == Some(device) && service.is_some() {
                return service;
            }
        } else if let Some((rank, name)) = line.split_once(") ") {
            service = rank.strip_prefix('(').and_then(|n| n.parse::<u32>().ok()).map(|_| name.to_string());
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
    if phys_idx == 0 {
        return Err("Physical interface disappeared".into());
    }
    let service = service_for_device(&phys_if).ok_or_else(|| format!("No active network service for {phys_if}"))?;
    let saved_dns = vec![(service.clone(), dns_servers_for(&service).map_err(|e| e.to_string())?)];
    let (fd, ifname) = open_utun().map_err(|e| format!("open utun: {e}"))?;
    let mtu = if mtu == 0 { 1500 } else { mtu.clamp(1280, 9000) };
    let mtu_s = mtu.to_string();
    let v4_local = V4.0.to_string();
    let v4_peer = V4.1.to_string();

    if let Err(e) = run_cmd("/sbin/ifconfig", &[&ifname, "inet", &v4_local, &v4_peer, "netmask", "255.255.255.0", "mtu", &mtu_s, "up"]) {
        let _ = FdGuard::new(fd);
        return Err(format!("ifconfig {ifname}: {e}"));
    }

    // Install split-default routes so traffic enters utun while preserving the physical default route.
    for net in ["0.0.0.0/1", "128.0.0.0/1"] {
        if let Err(e) = run_cmd("/sbin/route", &["-n", "add", "-net", net, "-interface", &ifname]) {
            let _ = FdGuard::new(fd);
            down();
            return Err(format!("route add {net}: {e}"));
        }
    }

    let added_scoped_default = run_cmd("/sbin/route", &["-n", "add", "-ifscope", &phys_if, "default", &gateway]).is_ok();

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

    let tun_dns = vec![v4_peer];
    {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.ifname = Some(ifname.clone());
        st.gateway = Some(gateway.clone());
        st.physical_if = Some(phys_if.clone());
        st.added_scoped_default = added_scoped_default;
        st.saved_dns = saved_dns;
        st.original_dns = original_dns.clone();
        let install = checkpoint(&st).and_then(|_| {
            for (service, _) in &st.saved_dns {
                set_dns_servers(service, &tun_dns)?;
            }
            Ok(())
        });
        if let Err(e) = install {
            drop(st);
            down();
            let _guard = FdGuard::new(fd);
            return Err(format!("install tunnel DNS: {e}"));
        }
    }

    tracing::info!(ifname = %ifname, physical = %phys_if, phys_idx, gateway = %gateway, added_scoped_default, mtu, ?original_dns, "macOS utun configured");

    Ok(rv_tun::Config { fd, mtu, v4: Some(V4), v6: None, network, stack: rv_tun::Stack::User })
}

pub fn refresh_network() -> bool {
    let Some((gateway, phys_if)) = default_route() else {
        tracing::warn!("refresh_network: no physical default route found");
        return false;
    };
    let phys_idx = ifindex_for(&phys_if);
    if phys_idx == 0 {
        return false;
    }
    PHYSICAL_IFINDEX.store(phys_idx, Ordering::Relaxed);
    let mut fresh_dns = resolv_nameservers();
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let changed = st.physical_if.as_deref() != Some(phys_if.as_str()) || st.gateway.as_deref() != Some(gateway.as_str());

    let Some(service) = service_for_device(&phys_if) else {
        return false;
    };
    let Ok(live) = dns_servers_for(&service) else {
        return false;
    };
    let peer = [V4.1.to_string()];
    if live != peer {
        // A user DNS edit while connected becomes the value to restore.
        st.saved_dns.retain(|(old, _)| old != &service);
        st.saved_dns.push((service.clone(), live));
        if checkpoint(&st).is_err() || set_dns_servers(&service, &peer).is_err() {
            return false;
        }
    }
    st.saved_dns.retain(|(old, prev)| old == &service || restore_dns(old, prev).is_err());
    if changed {
        if st.added_scoped_default
            && let (Some(old_if), Some(old_gw)) = (st.physical_if.as_deref(), st.gateway.as_deref())
        {
            let _ = run_cmd("/sbin/route", &["-n", "delete", "-ifscope", old_if, "default", old_gw]);
        }
        let added_scoped = run_cmd("/sbin/route", &["-n", "add", "-ifscope", &phys_if, "default", &gateway]).is_ok();
        st.added_scoped_default = added_scoped;

        // Re-pin direct routes via the new gateway.
        let old_direct = std::mem::take(&mut st.direct_routes);
        for cidr in &old_direct {
            if let Some(old_gw) = &st.gateway {
                let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", cidr, old_gw]);
            }
            if run_cmd("/sbin/route", &["-n", "add", "-net", cidr, &gateway]).is_ok() {
                st.direct_routes.push(cidr.clone());
            }
        }

        st.gateway = Some(gateway.clone());
        st.physical_if = Some(phys_if.clone());
    }
    if let Err(e) = checkpoint(&st) {
        tracing::error!("save network recovery state: {e}");
        return false;
    }

    // resolv.conf normally contains only the TUN peer while connected. Preserve
    // the physical resolvers on wake, and prefer manual DNS over the gateway.
    if fresh_dns.is_empty() {
        fresh_dns.extend(
            st.saved_dns
                .iter()
                .flat_map(|(_, servers)| servers.iter())
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .filter(|ip| *ip != IpAddr::V4(V4.1)),
        );
        if fresh_dns.is_empty() && !changed {
            fresh_dns.clone_from(&st.original_dns);
        }
        if fresh_dns.is_empty() {
            if let Ok(ip) = gateway.parse() {
                fresh_dns.push(ip);
            }
            fresh_dns.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        }
    }
    st.original_dns = fresh_dns.clone();
    tracing::info!(physical = %phys_if, phys_idx, gateway = %gateway, changed, ?fresh_dns, "macOS network refreshed");
    true
}

pub fn capture(_nets: &[(IpAddr, u8)]) {}

pub fn direct(nets: &[(IpAddr, u8)]) {
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(gw) = st.gateway.clone() else { return };
    for old in st.direct_routes.drain(..) {
        let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", &old, &gw]);
    }
    for (ip, prefix) in nets {
        if let IpAddr::V4(v4) = ip {
            let cidr = format!("{v4}/{prefix}");
            if run_cmd("/sbin/route", &["-n", "add", "-net", &cidr, &gw]).is_ok() {
                st.direct_routes.push(cidr);
            }
        }
    }
    if let Err(e) = checkpoint(&st) {
        tracing::warn!("save direct routes: {e}");
    }
}

pub fn block() -> Result<(), String> {
    Ok(())
}

pub fn leftover() -> Option<bool> {
    None
}

fn restore_dns(service: &str, prev: &[String]) -> io::Result<()> {
    if dns_servers_for(service)? == [V4.1.to_string()] {
        set_dns_servers(service, prev)?;
    }
    Ok(())
}

fn restore_physical(st: &mut TunState) -> io::Result<()> {
    if let Some(gw) = &st.gateway {
        for cidr in &st.direct_routes {
            let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", cidr, gw]);
        }
        if st.added_scoped_default
            && let Some(phys) = &st.physical_if
        {
            let _ = run_cmd("/sbin/route", &["-n", "delete", "-ifscope", phys, "default", gw]);
        }
    }
    for (service, prev) in &st.saved_dns {
        restore_dns(service, prev)?;
    }
    Ok(())
}

pub fn down() {
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    // Closing the utun descriptor also removes its interface routes.
    if let Some(ifname) = &st.ifname {
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", net, "-interface", ifname]);
        }
    }
    if restore_physical(&mut st).is_ok()
        && let Some(path) = recovery_path()
    {
        let _ = std::fs::remove_file(path);
    }
    *st = TunState::default();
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
    fn finds_renamed_service_by_device() {
        let sample = "(*) Old\n(Hardware Port: Wi-Fi, Device: en0)\n(2) Home office\n(Hardware Port: Wi-Fi, Device: en0)\n";
        assert_eq!(parse_service(sample, "en0").as_deref(), Some("Home office"));
        assert_eq!(parse_service(sample, "en1"), None);
    }

    #[test]
    fn parses_macos_default_route() {
        let sample = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n";
        assert_eq!(parse_default_route(sample), Some(("192.168.1.1".into(), "en0".into())));
    }

    #[test]
    fn parses_netstat_physical_default_skipping_utun() {
        let sample = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                link#22            UCS                 utun4
default            10.0.0.1           UGScg                 en0
default            link#22            UGScIg              utun4
128.0/1            link#22            UCS                 utun4
";
        assert_eq!(parse_netstat_physical_default(sample), Some(("10.0.0.1".into(), "en0".into())));
    }
}
