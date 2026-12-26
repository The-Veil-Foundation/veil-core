use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rv_dbus::{Bus, V};

use crate::netlink::{self, Msg};

pub const MARK: u32 = 0x2d0;
const TABLE: u32 = 7590;
const MAIN: u32 = libc::RT_TABLE_MAIN as u32;
pub const IFACE: &str = "rynet0";
pub const V4: (Ipv4Addr, Ipv4Addr) = (Ipv4Addr::new(172, 19, 0, 1), Ipv4Addr::new(172, 19, 0, 2));
pub const V6: (Ipv6Addr, Ipv6Addr) =
    (Ipv6Addr::new(0xfd00, 0x7279, 0x6e65, 0x7400, 0, 0, 0, 1), Ipv6Addr::new(0xfd00, 0x7279, 0x6e65, 0x7400, 0, 0, 0, 2));
const LAN: [&str; 5] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"];
const PREFS: std::ops::RangeInclusive<u32> = 7590..=7610;
const PREF_MARK: u32 = 7590;
const PREF_CAPTURE: u32 = 7591;
const PREF_DNS: u32 = 7592;
const PREF_DNS_OWN: u32 = 7593;
const PREF_MAIN: u32 = 7601;
const PREF_LAN: u32 = 7602;
const PREF_DIRECT: u32 = 7609;
const PREF_TUN: u32 = 7610;
const PREF_GUARD: u32 = 7611;
const PREF_OWN: u32 = 7612;

const CAP_NET_ADMIN: u32 = 12;

const INET: u8 = libc::AF_INET as u8;
const INET6: u8 = libc::AF_INET6 as u8;

const ADD: libc::c_int = libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL;
const SET: libc::c_int = libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE;

const FRA_DST: u16 = 1;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_IP_PROTO: u16 = 22;
const FRA_DPORT_RANGE: u16 = 24;
const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_GOTO: u8 = 2;
const FR_ACT_NOP: u8 = 3;
const FR_ACT_BLACKHOLE: u8 = 6;

const DNS_PROTOCOLS: [u8; 2] = [libc::IPPROTO_UDP as u8, libc::IPPROTO_TCP as u8];

const NFT_TABLE: &str = "rynet";
const RESOLVED_WAIT: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Live {
    kill_switch: bool,
    ipv4_only: bool,
    resolved: Option<Vec<String>>,
    dns: Vec<IpAddr>,
}
static LIVE: Mutex<Option<Live>> = Mutex::new(None);
static STRICT_RP_FILTER: Mutex<Option<String>> = Mutex::new(None);

fn live() -> MutexGuard<'static, Option<Live>> {
    LIVE.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn link() -> u32 {
    unsafe { libc::if_nametoindex(c"rynet0".as_ptr()) }
}

fn foreign(live: &Option<Live>) -> bool {
    live.is_none() && link() != 0
}

fn busy() -> String {
    if rv_core::lang::english() {
        format!("TUN: {IFACE} is used by another program")
    } else {
        format!("TUN: {IFACE} занят другой программой")
    }
}

fn families() -> &'static [u8] {
    if std::path::Path::new("/proc/net/if_inet6").exists() { &[INET, INET6] } else { &[INET] }
}

fn family(a: IpAddr) -> u8 {
    if a.is_ipv4() { INET } else { INET6 }
}

#[derive(Default)]
struct Nft {
    on: Option<bool>,
    dns_guard: bool,
    direct: Vec<(IpAddr, u8)>,
    capture: Vec<(IpAddr, u8)>,
}
static NFT: Mutex<Nft> = Mutex::new(Nft { on: None, dns_guard: true, direct: Vec::new(), capture: Vec::new() });

static CAPTURE: Mutex<Vec<(IpAddr, u8)>> = Mutex::new(Vec::new());
static DIRECT: Mutex<Vec<(IpAddr, u8)>> = Mutex::new(Vec::new());

pub fn capable() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_string())))
        .and_then(|hex| u64::from_str_radix(&hex, 16).ok())
        .is_some_and(|caps| caps & (1 << CAP_NET_ADMIN) != 0)
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn raise_ambient() -> io::Result<()> {
    const V3: u32 = 0x2008_0522;
    let mut hdr = CapHeader { version: V3, pid: 0 };
    let mut data = [CapData::default(); 2];
    unsafe {
        if libc::syscall(libc::SYS_capget, &mut hdr as *mut CapHeader, data.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        data[0].inheritable |= 1 << CAP_NET_ADMIN;
        if libc::syscall(libc::SYS_capset, &mut hdr as *mut CapHeader, data.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, CAP_NET_ADMIN as libc::c_ulong, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

const TOOL_DIRS: [&str; 5] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/run/current-system/sw/bin"];

fn tool(name: &str) -> Command {
    let at = |d: &&str| std::path::Path::new(*d).join(name);
    let path = TOOL_DIRS.iter().map(at).find(|p| p.is_file()).unwrap_or_else(|| at(&TOOL_DIRS[0]));
    let mut c = Command::new(path);
    c.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("LC_ALL", "C");
    c
}

fn set_link(mtu: Option<usize>) -> io::Result<()> {
    let change = if mtu.is_some() { libc::IFF_MULTICAST } else { libc::IFF_UP } as u32;
    let head = [0, link(), change & libc::IFF_UP as u32, change].map(u32::to_ne_bytes).concat();
    let m = Msg::new(format!("link set {IFACE}"), libc::RTM_NEWLINK, libc::NLM_F_ACK, &head);
    match mtu {
        Some(n) => m.num(libc::IFLA_MTU, n as u32).run(),
        None => m.run(),
    }
}

fn address(a: IpAddr, len: u8) -> io::Result<()> {
    let flags = if a.is_ipv6() { libc::IFA_F_NODAD as u8 } else { 0 };
    let head = [&[family(a), len, flags, 0][..], &link().to_ne_bytes()].concat();
    Msg::new(format!("addr replace {a}/{len}"), libc::RTM_NEWADDR, SET, &head).ip(libc::IFA_LOCAL, a).ip(libc::IFA_ADDRESS, a).run()
}

fn route(op: u16, family: u8, to: Option<(IpAddr, u8)>, kind: u8, metric: u32) -> io::Result<()> {
    let (what, flags) = if op == libc::RTM_NEWROUTE { ("replace", SET) } else { ("del", libc::NLM_F_ACK) };
    let (net, len) = to.map_or(("default".into(), 0), |(a, l)| (format!("{a}/{l}"), l));
    let dev = kind == libc::RTN_UNICAST;
    let scope = if dev && family == INET { libc::RT_SCOPE_LINK } else { libc::RT_SCOPE_UNIVERSE };
    let head = [family, len, 0, 0, 0, libc::RTPROT_BOOT, scope, kind, 0, 0, 0, 0];
    let mut m = Msg::new(format!("route {what} {net} type {kind} table {TABLE}"), op, flags, &head).num(libc::RTA_TABLE, TABLE);
    if let Some((a, _)) = to {
        m = m.ip(libc::RTA_DST, a);
    }
    if dev {
        m = m.num(libc::RTA_OIF, link());
    }
    if metric != 0 {
        m = m.num(libc::RTA_PRIORITY, metric);
    }
    m.run()
}

fn rule(op: u16, family: u8, pref: u32, action: u8, table: u32, to: Option<(IpAddr, u8)>) -> Msg {
    let (what, flags) = if op == libc::RTM_NEWRULE { ("add", ADD) } else { ("del", libc::NLM_F_ACK) };
    let (net, len) = to.map_or((String::new(), 0), |(a, l)| (format!(" to {a}/{l}"), l));
    let head = [family, len, 0, 0, 0, 0, 0, action, 0, 0, 0, 0];
    let m = Msg::new(format!("rule {what} pref {pref}{net}"), op, flags, &head).num(FRA_PRIORITY, pref).num(FRA_TABLE, table);
    match to {
        Some((a, _)) => m.ip(FRA_DST, a),
        None => m,
    }
}

fn dns_port(m: Msg, protocol: u8) -> Msg {
    m.put(FRA_IP_PROTO, &[protocol]).put(FRA_DPORT_RANGE, &[53u16.to_ne_bytes(); 2].concat())
}

struct Resolved {
    bus: Bus,
    end: Instant,
}

impl Resolved {
    fn open() -> io::Result<Self> {
        let end = Instant::now() + RESOLVED_WAIT;
        let bus = Bus::system_in(RESOLVED_WAIT.as_millis() as u64).ok_or_else(|| io::Error::other("no system D-Bus"))?;
        Ok(Self { bus, end })
    }

    fn ask(&mut self, service: &str, path: &str, iface: &str, member: &str, args: &[V]) -> Result<Vec<V>, rv_dbus::Error> {
        let left = self.end.saturating_duration_since(Instant::now()).as_millis() as u64;
        self.bus.ask(&format!("org.freedesktop.{service}"), path, &format!("org.freedesktop.{iface}"), member, args, left)
    }

    fn manager(&mut self, member: &str, args: &[V]) -> io::Result<Vec<V>> {
        let mut service = "resolve1";
        loop {
            let r = self.ask(service, &format!("/org/freedesktop/{service}"), &format!("{service}.Manager"), member, args);
            match r {
                Err(e) if e.name.ends_with(".NoSuchLink") && link() != 0 && Instant::now() < self.end => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.name.ends_with(".LinkBusy") && service == "resolve1" => service = "network1",
                r => return r.map_err(|e| io::Error::other(format!("{member}: {e}"))),
            }
        }
    }

    fn names_go_elsewhere(&mut self) -> bool {
        let Ok(at) = self.manager("GetLink", &[V::I32(link() as i32)]) else { return false };
        let Some(at) = at.first().and_then(V::text) else { return false };
        let ask = [V::str("org.freedesktop.resolve1.Link"), V::str("Domains")];
        let all = V::Tuple(vec![V::str("."), V::Bool(true)]);
        self.ask("resolve1", at, "DBus.Properties", "Get", &ask).is_ok_and(|v| v.first().is_some_and(|v| !v.items().contains(&all)))
    }
}

fn resolved_running(runtime_dir: bool, resolv_conf: &str) -> bool {
    runtime_dir
        || resolv_conf.lines().any(|l| {
            l.trim().strip_prefix("nameserver").and_then(|a| a.trim().parse::<IpAddr>().ok())
                == Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)))
        })
}

fn resolved() -> bool {
    resolved_running(
        std::path::Path::new("/run/systemd/resolve").is_dir(),
        &std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default(),
    )
}

fn resolved_calls(link: u32, dns: Ipv4Addr, local: &[String]) -> [(&'static str, Vec<V>); 3] {
    let domains = std::iter::once(".").chain(local.iter().map(String::as_str)).map(|d| V::Tuple(vec![V::str(d), V::Bool(true)]));
    let server = V::Tuple(vec![V::I32(libc::AF_INET), V::List("y".into(), dns.octets().map(V::U8).into())]);
    [
        ("SetLinkDomains", V::List("(sb)".into(), domains.collect())),
        ("SetLinkDefaultRoute", V::Bool(true)),
        ("SetLinkDNS", V::List("(iay)".into(), vec![server])),
    ]
    .map(|(member, arg)| (member, vec![V::I32(link as i32), arg]))
}

fn route_resolved() -> io::Result<Option<Vec<String>>> {
    if !resolved() {
        return Ok(None);
    }
    let local = search_domains();
    let mut to = Resolved::open()?;
    for (member, args) in resolved_calls(link(), V4.1, &local) {
        to.manager(member, &args)?;
    }
    Ok(Some(local))
}

pub fn protect() -> rv_net::Protect {
    Arc::new(|fd: RawFd| {
        let mark = MARK;
        let r = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    })
}

pub fn system_dns() -> Vec<IpAddr> {
    let mut out = Vec::new();
    for f in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        for l in std::fs::read_to_string(f).unwrap_or_default().lines() {
            if let Some(ip) = l.trim().strip_prefix("nameserver").and_then(|a| a.trim().parse::<IpAddr>().ok())
                && !ip.is_loopback()
                && ip != IpAddr::V4(V4.1)
                && ip != IpAddr::V6(V6.1)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

pub fn search_domains() -> Vec<String> {
    let mut out = Vec::new();
    for f in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        for l in std::fs::read_to_string(f).unwrap_or_default().lines() {
            let mut words = l.split_whitespace();
            if !matches!(words.next(), Some("search" | "domain")) {
                continue;
            }
            for d in words.map(|d| d.trim_matches('.').to_ascii_lowercase()) {
                if !d.is_empty() && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') && !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    out
}

fn open_tun() -> io::Result<RawFd> {
    unsafe {
        let fd = libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ifr = [0u8; 40];
        ifr[..IFACE.len()].copy_from_slice(IFACE.as_bytes());
        let flags: i16 = 0x0001 | 0x1000 | 0x4000;
        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        if libc::ioctl(fd, TUNSETIFF as _, ifr.as_mut_ptr()) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}

fn dns_rules(live: &mut Live) -> io::Result<()> {
    let link_local = |a: &IpAddr| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local());
    let want: Vec<IpAddr> = system_dns().into_iter().filter(|a| a.is_ipv4() || (!live.ipv4_only && !link_local(a))).collect();
    let rule = |op, ns, protocol| dns_port(rule(op, family(ns), PREF_DNS, FR_ACT_TO_TBL, TABLE, Some(host(ns))), protocol).run();
    for &ns in want.iter().filter(|a| !live.dns.contains(a)) {
        if ns.is_ipv6() {
            route(libc::RTM_NEWROUTE, INET6, Some(host(ns)), libc::RTN_UNICAST, 0)?;
        }
        for protocol in DNS_PROTOCOLS {
            rule(libc::RTM_NEWRULE, ns, protocol)?;
        }
    }
    for &ns in live.dns.iter().filter(|a| !want.contains(a)) {
        for protocol in DNS_PROTOCOLS {
            let _ = rule(libc::RTM_DELRULE, ns, protocol);
        }
        if ns.is_ipv6() {
            let _ = route(libc::RTM_DELROUTE, INET6, Some(host(ns)), libc::RTN_UNICAST, 0);
        }
    }
    live.dns = want;
    Ok(())
}

fn host(a: IpAddr) -> (IpAddr, u8) {
    (a, if a.is_ipv4() { 32 } else { 128 })
}

fn addresses(live: &mut Live) -> io::Result<()> {
    address(V4.0.into(), 30)?;
    live.ipv4_only |= !families().contains(&INET6);
    if live.ipv4_only { Ok(()) } else { address(V6.0.into(), 126) }
}

fn install(live: &mut Live) -> io::Result<()> {
    set_link(None)?;
    route(libc::RTM_NEWROUTE, INET, None, libc::RTN_UNICAST, 0)?;
    if live.kill_switch {
        route(libc::RTM_NEWROUTE, INET, None, libc::RTN_BLACKHOLE, 1000)?;
    }
    if families().contains(&INET6) {
        route(libc::RTM_NEWROUTE, INET6, None, libc::RTN_UNREACHABLE, 0)?;
    }
    rules()?;
    if live.kill_switch {
        for protocol in DNS_PROTOCOLS {
            dns_port(rule(libc::RTM_NEWRULE, INET, PREF_DNS_OWN, FR_ACT_TO_TBL, TABLE, None).put(FRA_IIFNAME, b"lo\0"), protocol).run()?;
        }
    }
    live.dns.clear();
    dns_rules(live)?;
    for (pref, net) in (PREF_LAN..).zip(lan_nets()) {
        rule(libc::RTM_NEWRULE, INET, pref, FR_ACT_TO_TBL, MAIN, Some(net)).run()?;
    }
    Ok(())
}

const CONF_V4: &str = "/proc/sys/net/ipv4/conf";

fn loosen_rp_filter() {
    let mut old = STRICT_RP_FILTER.lock().unwrap_or_else(|e| e.into_inner());
    let read = |name: &std::ffi::OsStr| std::fs::read_to_string(std::path::Path::new(CONF_V4).join(name).join("rp_filter"));
    let Ok(all) = read("all".as_ref()).map(|v| v.trim().to_string()) else { return };
    let strict = |name: std::ffi::OsString| {
        name != "lo" && name != "default" && read(&name).is_ok_and(|v| [all.as_str(), v.trim()].into_iter().max() == Some("1"))
    };
    if !std::fs::read_dir(CONF_V4).is_ok_and(|d| d.flatten().any(|e| strict(e.file_name()))) {
        return;
    }
    match std::fs::write(format!("{CONF_V4}/all/rp_filter"), "2") {
        Ok(()) => {
            tracing::info!("rp_filter was strict and would drop the replies of the server: loose while the tunnel is up");
            *old = Some(all);
        }
        Err(e) => tracing::warn!("rp_filter is strict, the replies of the server may be dropped: {e}"),
    }
}

fn restore_rp_filter() {
    if let Some(old) = STRICT_RP_FILTER.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = std::fs::write(format!("{CONF_V4}/all/rp_filter"), old);
    }
}

fn nm_dnsmasq() -> bool {
    std::path::Path::new("/run/NetworkManager/dnsmasq.pid").exists() && system_dns().is_empty()
}

pub fn up(mtu: usize, kill_switch: bool, ipv4_only: bool) -> Result<RawFd, String> {
    if !capable() {
        return Err(rv_core::lang::t(
            "Нет прав на режим TUN: разрешите его в настройках",
            "No permission for TUN mode: allow it in settings",
        )
        .into());
    }
    let mut now = live();
    if foreign(&now) {
        return Err(busy());
    }
    if kill_switch {
        guard();
    }
    clear(kill_switch);
    *now = None;
    loosen_rp_filter();
    let fd = open_tun().map_err(|e| match e.raw_os_error() {
        Some(libc::EBUSY) => busy(),
        _ => format!("TUN: {e}"),
    })?;
    let mut fresh = Live { kill_switch, ipv4_only, ..Live::default() };
    let ready = set_link(Some(mtu)).and_then(|()| addresses(&mut fresh)).map(|()| route_resolved());
    let dns = match ready.and_then(|dns| install(&mut fresh).map(|()| dns)) {
        Ok(dns) => dns,
        Err(e) => {
            unsafe { libc::close(fd) };
            clear(kill_switch);
            return Err(e.to_string());
        }
    };
    let past = kill_switch && matches!(dns, Ok(None)) && nm_dnsmasq();
    if kill_switch {
        nft_up(false, dns.is_ok() && !past);
    }
    unguard();
    let dns = match dns {
        Ok(local @ Some(_)) => {
            fresh.resolved = local;
            ", resolved dns via tun"
        }
        Ok(None) => {
            if past {
                tracing::warn!("dnsmasq of NetworkManager asks the network's dns past {IFACE}: the kill switch leaves names open");
            }
            ""
        }
        Err(e) => {
            tracing::warn!(
                "{}: {e}. {} {}",
                rv_core::lang::t(
                    "systemd-resolved не принял DNS для rynet0, имена могут уходить мимо VPN",
                    "systemd-resolved did not take the DNS for rynet0, names may leave outside the VPN"
                ),
                rv_core::lang::t("Kill switch в этом случае имена не блокирует.", "The kill switch does not block names in this case."),
                rv_core::lang::t(
                    "Выдайте права заново в приложении: Настройки → Сеть → «Разрешить режим «Весь трафик»» (ставит правило polkit для resolvectl). Или выполните от root: resolvectl dns rynet0 172.19.0.2; resolvectl domain rynet0 '~.'; resolvectl default-route rynet0 yes",
                    "Grant the permission again in the app: Settings → Network → \"Allow \"All traffic\" mode\" (installs a polkit rule for resolvectl). Or run as root: resolvectl dns rynet0 172.19.0.2; resolvectl domain rynet0 '~.'; resolvectl default-route rynet0 yes"
                )
            );
            ""
        }
    };
    tracing::info!("tun {IFACE} up, mtu {mtu}, kill switch {kill_switch}{dns}");
    check_bypass();
    *now = Some(fresh);
    Ok(fd)
}

fn intact() -> bool {
    let want = [PREF_MARK, PREF_MAIN, PREF_LAN, PREF_TUN, PREF_OWN];
    let link = Some(link());
    routes(INET, Some(TABLE)).iter().any(|r| r[1] == 0 && netlink::number(&r[12..], libc::RTA_OIF) == link)
        && families().iter().all(|&v| {
            let have = prefs(v);
            want.iter().all(|p| have.contains(p) || (v == INET6 && *p == PREF_LAN))
        })
}

pub fn lost() -> bool {
    live().is_some() && link() == 0
}

pub fn refresh() {
    let mut now = live();
    let Some(live) = now.as_mut() else { return };
    if link() == 0 {
        return;
    }
    if !intact() {
        tracing::warn!("another program removed the ip rules of {IFACE}: set again");
        if live.kill_switch {
            guard();
        }
        wipe(live.kill_switch);
        if let Err(e) = addresses(live).and_then(|()| install(live)) {
            tracing::warn!("tun rules: {e}");
        }
        let nets = |m: &Mutex<Vec<(IpAddr, u8)>>| std::mem::take(&mut *m.lock().unwrap_or_else(|e| e.into_inner()));
        capture_nets(&nets(&CAPTURE));
        direct_nets(&nets(&DIRECT));
        unguard();
    } else if let Err(e) = dns_rules(live) {
        tracing::warn!("tun dns rules: {e}");
    }
    if let Some(local) = &live.resolved
        && (*local != search_domains() || Resolved::open().is_ok_and(|mut r| r.names_go_elsewhere()))
    {
        match route_resolved() {
            Ok(local) => live.resolved = local,
            Err(e) => tracing::warn!("{e}"),
        }
    }
}

pub async fn config(
    mtu: usize,
    kill_switch: bool,
    ipv4_only: bool,
    network: tokio::sync::watch::Receiver<u64>,
) -> Result<rv_tun::Config, String> {
    let fd = up(mtu, kill_switch, ipv4_only)?;
    Ok(rv_tun::Config { fd, mtu, v4: Some(V4), v6: (!ipv4_only).then_some(V6), network, stack: rv_tun::Stack::User })
}

pub fn capture(nets: &[(IpAddr, u8)]) {
    let _live = live();
    capture_nets(nets);
}

fn capture_nets(nets: &[(IpAddr, u8)]) {
    let mut have = CAPTURE.lock().unwrap_or_else(|e| e.into_inner());
    if *have == nets {
        return;
    }
    let rule = |op, n: (IpAddr, u8)| rule(op, family(n.0), PREF_CAPTURE, FR_ACT_TO_TBL, TABLE, Some(n)).run();
    for &n in have.iter().filter(|n| !nets.contains(n)) {
        if let Err(e) = rule(libc::RTM_DELRULE, n) {
            tracing::warn!("tun capture: {e}");
        }
        if n.0.is_ipv6() {
            let _ = route(libc::RTM_DELROUTE, INET6, Some(n), libc::RTN_UNICAST, 0);
        }
    }
    have.retain(|n| nets.contains(n));
    for &n in nets {
        if have.contains(&n) {
            continue;
        }
        if n.0.is_ipv6()
            && let Err(e) = route(libc::RTM_NEWROUTE, INET6, Some(n), libc::RTN_UNICAST, 0)
        {
            tracing::warn!("tun capture: {e}");
            continue;
        }
        match rule(libc::RTM_NEWRULE, n) {
            Ok(()) => have.push(n),
            Err(e) => tracing::warn!("tun capture: {e}"),
        }
    }
    nft_nets(None, Some(&have));
}

pub fn direct(nets: &[(IpAddr, u8)]) {
    let _live = live();
    direct_nets(nets);
}

fn direct_nets(nets: &[(IpAddr, u8)]) {
    let mut have = DIRECT.lock().unwrap_or_else(|e| e.into_inner());
    let lan = lan_nets();
    let mut want: Vec<(IpAddr, u8)> = Vec::new();
    for &n in nets {
        if !want.contains(&n) && !lan.iter().any(|&l| crate::core::covers(l, n)) {
            want.push(n);
        }
    }
    if *have == want {
        return;
    }
    let rule = |op, n: (IpAddr, u8)| rule(op, family(n.0), PREF_DIRECT, FR_ACT_TO_TBL, MAIN, Some(n)).run();
    for &n in have.iter().filter(|n| !want.contains(n)) {
        if let Err(e) = rule(libc::RTM_DELRULE, n) {
            tracing::warn!("tun direct: {e}");
        }
    }
    have.retain(|n| want.contains(n));
    for &n in &want {
        if have.contains(&n) {
            continue;
        }
        match rule(libc::RTM_NEWRULE, n) {
            Ok(()) => have.push(n),
            Err(e) => tracing::warn!("tun direct: {e}"),
        }
    }
    nft_nets(Some(&have), None);
    let list: Vec<String> = have.iter().map(|(a, l)| format!("{a}/{l}")).collect();
    tracing::info!("tun direct nets bypass {IFACE}: {}", if list.is_empty() { "none".into() } else { list.join(" ") });
}

fn lan_nets() -> Vec<(IpAddr, u8)> {
    LAN.iter()
        .filter_map(|n| {
            let (a, l) = n.split_once('/')?;
            Some((a.parse().ok()?, l.parse().ok()?))
        })
        .collect()
}

fn masked((a, l): (IpAddr, u8)) -> (IpAddr, u8) {
    match a {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - u32::from(l.min(32))).unwrap_or(0);
            (IpAddr::V4(Ipv4Addr::from(u32::from(a) & m)), l.min(32))
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - u32::from(l.min(128))).unwrap_or(0);
            (IpAddr::V6(Ipv6Addr::from(u128::from(a) & m)), l.min(128))
        }
    }
}

fn set_elements(nets: &[(IpAddr, u8)], v6: bool) -> String {
    let mut own: Vec<(IpAddr, u8)> = Vec::new();
    for n in nets.iter().map(|&n| masked(n)).filter(|n| n.0.is_ipv6() == v6) {
        if !own.contains(&n) {
            own.push(n);
        }
    }
    let keep: Vec<String> =
        own.iter().filter(|&&n| !own.iter().any(|&o| o != n && crate::core::covers(o, n))).map(|(a, l)| format!("{a}/{l}")).collect();
    keep.join(", ")
}

fn nft_script(lan: &[(IpAddr, u8)], direct: &[(IpAddr, u8)], capture: &[(IpAddr, u8)], block: bool, dns_guard: bool) -> String {
    let (direct, capture) = if block { (&[][..], &[][..]) } else { (direct, capture) };
    let set = |name: &str, nets: &[(IpAddr, u8)], v6: bool| {
        let ty = if v6 { "ipv6_addr" } else { "ipv4_addr" };
        let el = set_elements(nets, v6);
        let el = if el.is_empty() { String::new() } else { format!(" elements = {{ {el} }}") };
        format!("\tset {name} {{ type {ty}; flags interval;{el} }}\n")
    };
    let lan4 = set_elements(lan, false);
    let mut s = format!("add table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\ntable inet {NFT_TABLE} {{\n");
    s += &set("direct4", direct, false);
    s += &set("direct6", direct, true);
    s += &set("capture4", capture, false);
    s += &set("capture6", capture, true);
    s += "\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n";
    s += &format!(
        "\t\tmeta mark {MARK:#x} accept\n\t\toifname \"lo\" accept\n\t\toifname \"{IFACE}\" accept\n\t\tmeta oiftype 65534 accept\n"
    );
    s += "\t\tudp sport 68 udp dport 67 accept\n\t\tudp sport 546 udp dport 547 accept\n";
    s += "\t\ticmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n";
    if dns_guard {
        s += "\t\tmeta l4proto { tcp, udp } th dport 53 reject\n";
    }
    s += "\t\tip daddr @capture4 reject\n\t\tip6 daddr @capture6 reject\n";
    if !lan4.is_empty() {
        s += &format!("\t\tip daddr {{ {lan4} }} accept\n");
    }
    s += "\t\tip6 daddr { fe80::/10, ff00::/8 } accept\n";
    s += "\t\tip daddr @direct4 accept\n\t\tip6 daddr @direct6 accept\n";
    s += "\t\treject\n\t}\n}\n";
    s
}

fn nft(script: &str) -> io::Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    let mut run = tool("nft");
    unsafe { run.pre_exec(raise_ambient) };
    let mut child = run.args(["-f", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
    child.stdin.take().ok_or_else(|| io::Error::other("nft: no stdin"))?.write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    if out.status.success() { Ok(()) } else { Err(io::Error::other(format!("nft: {}", String::from_utf8_lossy(&out.stderr).trim()))) }
}

fn nft_up(block: bool, dns_guard: bool) {
    let mut st = NFT.lock().unwrap_or_else(|e| e.into_inner());
    match nft(&nft_script(&lan_nets(), &st.direct, &st.capture, block, dns_guard)) {
        Ok(()) => {
            st.on = Some(block);
            st.dns_guard = dns_guard;
        }
        Err(e) => {
            st.on = None;
            tracing::warn!(
                "{}: {e}",
                rv_core::lang::t(
                    "nftables не принял правила kill switch: сокеты, привязанные к физическому интерфейсу, не блокируются (маршрутизацией kill switch держится)",
                    "nftables did not take the kill switch rules: sockets bound to the physical interface are not blocked (the kill switch still holds by routing)"
                )
            );
        }
    }
}

fn nft_nets(direct: Option<&[(IpAddr, u8)]>, capture: Option<&[(IpAddr, u8)]>) {
    let mut st = NFT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(d) = direct {
        st.direct = d.to_vec();
    }
    if let Some(c) = capture {
        st.capture = c.to_vec();
    }
    let Some(block) = st.on else { return };
    if let Err(e) = nft(&nft_script(&lan_nets(), &st.direct, &st.capture, block, st.dns_guard)) {
        tracing::warn!("tun nft: {e}");
    }
}

fn nft_del() {
    *NFT.lock().unwrap_or_else(|e| e.into_inner()) = Nft::default();
    if netlink::nft_exists(NFT_TABLE)
        && let Err(e) = netlink::nft_delete(NFT_TABLE)
    {
        tracing::warn!("{e}");
    }
}

pub fn block() -> Result<(), String> {
    if !capable() {
        return Err(rv_core::lang::t("нет прав", "no permission").into());
    }
    let mut now = live();
    if foreign(&now) {
        return Err(busy());
    }
    guard();
    clear(true);
    *now = None;
    let r = (|| -> io::Result<()> {
        route(libc::RTM_NEWROUTE, INET, None, libc::RTN_BLACKHOLE, 0)?;
        if families().contains(&INET6) {
            route(libc::RTM_NEWROUTE, INET6, None, libc::RTN_UNREACHABLE, 0)?;
        }
        rules()
    })();
    if r.is_ok() {
        nft_up(true, true);
    }
    match r {
        Ok(()) => {
            unguard();
            Ok(())
        }
        Err(e) => {
            clear(false);
            Err(e.to_string())
        }
    }
}

fn guard() {
    for &v in families() {
        let _ = rule(libc::RTM_NEWRULE, v, PREF_GUARD, FR_ACT_BLACKHOLE, 0, None).run();
    }
}

fn unguard() {
    for &v in families() {
        while rule(libc::RTM_DELRULE, v, PREF_GUARD, 0, 0, None).run().is_ok() {}
    }
}

fn prefs(family: u8) -> Vec<u32> {
    let mut out = Vec::new();
    let head = [family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let _ = Msg::new("rule show", libc::RTM_GETRULE, libc::NLM_F_DUMP, &head)
        .dump(|r| out.push(r.get(12..).and_then(|a| netlink::number(a, FRA_PRIORITY)).unwrap_or(0)));
    out
}

fn routes(family: u8, table: Option<u32>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let head = [family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let _ = Msg::new("route show", libc::RTM_GETROUTE, libc::NLM_F_DUMP, &head).dump(|r| {
        if r.len() >= 12 && table.is_none_or(|t| netlink::number(&r[12..], libc::RTA_TABLE) == Some(t)) {
            out.push(r.to_vec());
        }
    });
    out
}

pub fn leftover() -> Option<bool> {
    if foreign(&live()) {
        return None;
    }
    let prefs = [prefs(INET), prefs(INET6)].concat();
    if !prefs.iter().any(|p| PREFS.contains(p) || [PREF_GUARD, PREF_OWN].contains(p)) {
        return netlink::nft_exists(NFT_TABLE).then_some(true);
    }
    let blackhole = routes(INET, Some(TABLE)).iter().any(|r| r[7] == libc::RTN_BLACKHOLE);
    Some(blackhole || prefs.contains(&PREF_GUARD) || netlink::nft_exists(NFT_TABLE))
}

fn rules() -> io::Result<()> {
    for &v in families() {
        let rule = |pref, action, table| rule(libc::RTM_NEWRULE, v, pref, action, table, None);
        rule(PREF_OWN, FR_ACT_NOP, 0).run()?;
        rule(PREF_MARK, FR_ACT_TO_TBL, MAIN).num(FRA_FWMARK, MARK).run()?;
        rule(PREF_MARK, FR_ACT_GOTO, 0).num(FRA_FWMARK, MARK).num(FRA_GOTO, PREF_OWN).run()?;
        rule(PREF_MAIN, FR_ACT_TO_TBL, MAIN).num(FRA_SUPPRESS_PREFIXLEN, 0).run()?;
        rule(PREF_TUN, FR_ACT_TO_TBL, TABLE).run()?;
    }
    Ok(())
}

fn check_bypass() {
    let Ok(ask) = netlink::open(libc::NETLINK_ROUTE, 0) else { return };
    let own = link();
    if netlink::lookup(&ask, &[1, 1, 1, 1], MARK).is_none_or(|r| r.link == own) {
        let show = |r: &Vec<u8>| {
            let get = |kind| netlink::number(&r[12..], kind).unwrap_or(0);
            let (link, table, metric) = (get(libc::RTA_OIF), get(libc::RTA_TABLE), get(libc::RTA_PRIORITY));
            (r[1] == 0 && link != own).then(|| format!("link {link} type {} table {table} metric {metric}", r[7]))
        };
        let defaults = routes(INET, None).iter().filter_map(show).collect::<Vec<_>>().join("; ");
        tracing::warn!("no way out for own traffic past {IFACE}: no default route in table main (defaults: {defaults})");
    }
}

pub fn down() {
    let mut now = live();
    if foreign(&now) {
        return;
    }
    clear(false);
    restore_rp_filter();
    let link = link();
    if link != 0
        && resolved()
        && let Ok(mut r) = Resolved::open()
    {
        let _ = r.manager("RevertLink", &[V::I32(link as i32)]);
    }
    *now = None;
}

fn clear(keep_guard: bool) {
    if keep_guard {
        *NFT.lock().unwrap_or_else(|e| e.into_inner()) = Nft::default();
    } else {
        nft_del();
    }
    CAPTURE.lock().unwrap_or_else(|e| e.into_inner()).clear();
    DIRECT.lock().unwrap_or_else(|e| e.into_inner()).clear();
    wipe(keep_guard);
}

fn wipe(keep_guard: bool) {
    for &v in families() {
        let del = |pref: &u32| rule(libc::RTM_DELRULE, v, *pref, 0, 0, None).run().is_ok();
        let own = |p: &u32| PREFS.contains(p) || *p == PREF_OWN || (!keep_guard && *p == PREF_GUARD);
        loop {
            let mut have = prefs(v);
            have.retain(own);
            have.sort_by_key(|&p| (p == PREF_GUARD, p));
            if have.iter().filter(|p| del(p)).count() == 0 {
                break;
            }
        }
        for r in routes(v, Some(TABLE)) {
            let _ = Msg::new("route del", libc::RTM_DELROUTE, libc::NLM_F_ACK, &r).run();
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn resolved_detection() {
        use super::resolved_running as r;
        assert!(r(true, ""));
        assert!(r(false, "# stub\nnameserver 127.0.0.53\noptions edns0\n"));
        assert!(r(false, "  nameserver   127.0.0.53  "));
        assert!(!r(false, "nameserver 192.168.1.1\nnameserver 127.0.0.1\n"));
        assert!(!r(false, "# nameserver 127.0.0.53\n"));
        assert!(!r(false, ""));
    }

    #[test]
    fn resolved_calls_route_all_names_to_the_peer() {
        use super::V;
        let name = |s: &str| V::Tuple(vec![V::str(s), V::Bool(true)]);
        let [domains, default, dns] = super::resolved_calls(7, super::V4.1, &["fritz.box".into()]);
        assert_eq!(domains, ("SetLinkDomains", vec![V::I32(7), V::List("(sb)".into(), vec![name("."), name("fritz.box")])]));
        assert_eq!(default, ("SetLinkDefaultRoute", vec![V::I32(7), V::Bool(true)]));
        let peer = V::List("y".into(), vec![V::U8(172), V::U8(19), V::U8(0), V::U8(2)]);
        assert_eq!(dns, ("SetLinkDNS", vec![V::I32(7), V::List("(iay)".into(), vec![V::Tuple(vec![V::I32(2), peer])])]));
    }

    use super::*;

    fn n(s: &str) -> (IpAddr, u8) {
        let (a, l) = s.split_once('/').unwrap();
        (a.parse().unwrap(), l.parse().unwrap())
    }

    #[test]
    fn nft_script_holds_direct_and_capture_nets_in_sets() {
        let t = nft_script(
            &lan_nets(),
            &[n("100.64.0.0/10"), n("fd7a:115c:a1e0::/48"), n("198.51.100.7/24")],
            &[n("203.0.113.0/24")],
            false,
            true,
        );
        assert!(t.starts_with("add table inet rynet\ndelete table inet rynet\ntable inet rynet {"));
        assert!(t.contains("set direct4 { type ipv4_addr; flags interval; elements = { 100.64.0.0/10, 198.51.100.0/24 } }"), "{t}");
        assert!(t.contains("set direct6 { type ipv6_addr; flags interval; elements = { fd7a:115c:a1e0::/48 } }"));
        assert!(t.contains("set capture4 { type ipv4_addr; flags interval; elements = { 203.0.113.0/24 } }"));
        assert!(t.contains("set capture6 { type ipv6_addr; flags interval; }"));
        assert!(t.contains("meta mark 0x2d0 accept") && t.contains("oifname \"rynet0\" accept"));
        assert!(t.contains("udp sport 68 udp dport 67 accept") && t.contains("nd-neighbor-advert"));
        assert!(t.contains("ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept"));
        assert!(t.trim_end().ends_with("\t\treject\n\t}\n}"));
        assert!(t.find("@capture4 reject").unwrap() < t.find("ip daddr { 10.0.0.0/8").unwrap());
        assert!(t.find("th dport 53 reject").unwrap() < t.find("ip daddr { 10.0.0.0/8").unwrap());
    }

    #[test]
    fn nft_script_dns_guard_is_optional() {
        let on = nft_script(&lan_nets(), &[], &[], false, true);
        let off = nft_script(&lan_nets(), &[], &[], false, false);
        assert!(on.contains("th dport 53 reject") && !off.contains("th dport 53"));
        assert_eq!(on.replace("\t\tmeta l4proto { tcp, udp } th dport 53 reject\n", ""), off);
    }

    #[test]
    fn nft_script_block_mode_has_no_direct_or_capture() {
        let t = nft_script(&lan_nets(), &[n("100.64.0.0/10")], &[n("203.0.113.0/24")], true, true);
        assert!(!t.contains("100.64.0.0") && !t.contains("203.0.113"));
        assert!(t.contains("meta mark 0x2d0 accept"));
    }

    #[test]
    fn nft_set_elements_drop_overlaps_and_host_bits() {
        let all = [n("10.1.2.3/8"), n("10.0.0.0/8"), n("10.5.0.0/16"), n("192.0.2.1/32"), n("2001:db8::1/32")];
        assert_eq!(set_elements(&all, false), "10.0.0.0/8, 192.0.2.1/32");
        assert_eq!(set_elements(&all, true), "2001:db8::/32");
        assert_eq!(set_elements(&[n("0.0.0.0/0")], false), "0.0.0.0/0");
    }

    fn ip(args: &[&str]) -> io::Result<()> {
        let out = tool("ip").args(args).output()?;
        let why = || format!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
        if out.status.success() { Ok(()) } else { Err(io::Error::other(why())) }
    }

    fn show(args: &[&str]) -> String {
        tool("ip").args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
    }

    fn shown_prefs(v: &str) -> Vec<u32> {
        show(&[v, "rule", "show"]).lines().filter_map(|l| l.split(':').next()?.trim().parse().ok()).collect()
    }

    fn nft_table() -> std::process::Output {
        tool("nft").args(["list", "table", "inet", NFT_TABLE]).output().unwrap()
    }

    #[test]
    #[ignore = "run in an isolated fresh user/network namespace with CAP_NET_ADMIN"]
    fn ipv4_only_tun_with_ipv6_disabled() {
        assert!(capable());
        assert!(show(&["route", "show", "table", "all"]).trim().is_empty(), "fresh network namespace required");
        std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1").unwrap();
        std::fs::write("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1").unwrap();
        let fd = up(1500, false, true).unwrap();
        assert!(show(&["-6", "addr", "show", "dev", IFACE]).trim().is_empty());
        unsafe { libc::close(fd) };
        down();
    }

    fn dev(a: &str) -> String {
        show(&["route", "get", a]).split_whitespace().skip_while(|w| *w != "dev").nth(1).unwrap_or("unreachable").to_string()
    }

    fn ours(v: &str) -> Vec<String> {
        show(&[v, "rule", "show"])
            .lines()
            .filter(|l| {
                l.split(':')
                    .next()
                    .and_then(|p| p.trim().parse().ok())
                    .is_some_and(|p: u32| PREFS.contains(&p) || [PREF_GUARD, PREF_OWN].contains(&p))
            })
            .map(str::to_string)
            .collect()
    }

    fn direct_rules(v: &str) -> usize {
        ours(v).iter().filter(|l| l.starts_with(&format!("{PREF_DIRECT}:"))).count()
    }

    fn marked(a: &str) -> String {
        show(&["route", "get", a, "mark", &format!("{MARK:#x}")])
            .split_whitespace()
            .skip_while(|w| *w != "dev")
            .nth(1)
            .unwrap_or("unreachable")
            .to_string()
    }

    fn fresh_netns() {
        let fresh = !show(&["link", "show", "lo"]).contains("UP") && show(&["route", "show", "table", "all"]).trim().is_empty();
        assert!(capable() && fresh, "запускать под unshare -rn: {}", show(&["route", "show", "table", "all"]));
        ip(&["link", "set", "lo", "up"]).unwrap();
    }

    fn phys(name: &str, net: &str) {
        for args in [
            &["link", "add", name, "type", "dummy"][..],
            &["link", "set", name, "up"],
            &["addr", "add", &format!("{net}.2/24"), "dev", name],
            &["route", "add", "default", "via", &format!("{net}.1")],
        ] {
            ip(args).unwrap();
        }
    }

    #[test]
    #[ignore = "нужен unshare -rn"]
    fn own_traffic_never_enters_the_tun_without_a_route() {
        fresh_netns();
        phys("phys0", "192.0.2");
        for kill_switch in [false, true] {
            let fd = up(1500, kill_switch, false).unwrap();
            capture(&[("203.0.113.0".parse().unwrap(), 24)]);
            let ns: Vec<String> = system_dns().iter().filter(|a| a.is_ipv4()).map(ToString::to_string).collect();
            let all = || ["1.1.1.1", "192.168.0.10", "203.0.113.7", "2606:4700::1"].into_iter().map(str::to_string).chain(ns.clone());
            assert_eq!((dev("1.1.1.1").as_str(), marked("1.1.1.1").as_str()), (IFACE, "phys0"));
            ip(&["route", "del", "default"]).unwrap();
            for a in all() {
                assert_eq!(marked(&a), "unreachable", "{a}, kill switch {kill_switch}");
            }
            assert_eq!(dev("1.1.1.1"), IFACE);
            ip(&["route", "add", "default", "via", "192.0.2.1", "table", "100"]).unwrap();
            ip(&["rule", "add", "pref", "20000", "lookup", "100"]).unwrap();
            assert_eq!((dev("1.1.1.1").as_str(), marked("1.1.1.1").as_str()), (IFACE, "phys0"));
            ip(&["rule", "del", "pref", "20000"]).unwrap();
            ip(&["route", "flush", "table", "100"]).unwrap();
            ip(&["route", "add", "default", "via", "192.0.2.1"]).unwrap();
            unsafe { libc::close(fd) };
            block().unwrap();
            assert_eq!((dev("1.1.1.1").as_str(), marked("1.1.1.1").as_str()), ("unreachable", "phys0"));
            down();
            assert!(ours("-4").is_empty() && ours("-6").is_empty(), "{:?} {:?}", ours("-4"), ours("-6"));
        }
    }

    fn resolv_conf(text: &str) {
        let file = std::env::temp_dir().join(format!("rynet-resolv-{}", std::process::id()));
        std::fs::write(&file, text).unwrap();
        if std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default() != text {
            assert!(
                Command::new("mount").arg("--bind").args([&file, std::path::Path::new("/etc/resolv.conf")]).status().unwrap().success()
            );
        }
        let _ = Command::new("mount").args(["-t", "tmpfs", "none", "/run"]).status();
        assert_eq!(std::fs::read_to_string("/etc/resolv.conf").unwrap(), text);
    }

    fn dns(a: &str) -> String {
        show(&["route", "get", a, "ipproto", "udp", "dport", "53"])
            .split_whitespace()
            .skip_while(|w| *w != "dev")
            .nth(1)
            .unwrap_or("unreachable")
            .to_string()
    }

    #[test]
    #[ignore = "нужен unshare -rnm"]
    fn dns_of_the_next_network_goes_into_the_tun() {
        fresh_netns();
        for kill_switch in [false, true] {
            phys("phys0", "192.168.7");
            resolv_conf("nameserver 192.168.7.1\nnameserver 2001:db8:7::53\nnameserver fe80::1%phys0\n");
            let fd = up(1500, kill_switch, false).unwrap();
            assert_eq!((dns("192.168.7.1").as_str(), dns("2001:db8:7::53").as_str()), (IFACE, IFACE));
            assert_eq!(dns("192.168.50.1") == IFACE, kill_switch);
            ip(&["link", "del", "phys0"]).unwrap();
            phys("phys1", "192.168.50");
            resolv_conf("nameserver 192.168.50.1\n");
            refresh();
            assert_eq!((dns("192.168.50.1").as_str(), dev("192.168.50.1").as_str()), (IFACE, "phys1"));
            assert_eq!((dns("192.168.7.1") == IFACE, dns("2001:db8:7::53").as_str()), (kill_switch, "unreachable"));
            assert_eq!((dev("1.1.1.1").as_str(), marked("192.168.50.1").as_str()), (IFACE, "phys1"));
            unsafe { libc::close(fd) };
            down();
            assert!(ours("-4").is_empty() && ours("-6").is_empty(), "{:?} {:?}", ours("-4"), ours("-6"));
            ip(&["link", "del", "phys1"]).unwrap();
        }
    }

    const BUS: &str = "<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth>\
        <policy context=\"default\"><allow user=\"*\"/><allow own=\"*\"/><allow send_type=\"method_call\"/><allow send_type=\"signal\"/>\
        <allow send_requested_reply=\"true\" send_type=\"method_return\"/><allow send_requested_reply=\"true\" send_type=\"error\"/>\
        <allow receive_type=\"method_call\"/><allow receive_type=\"method_return\"/><allow receive_type=\"error\"/>\
        <allow receive_type=\"signal\"/></policy></busconfig>";

    fn until(what: &str, mut ok: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        while !ok() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn resolvectl(args: &[&str]) -> String {
        String::from_utf8(tool("resolvectl").args(args).output().unwrap().stdout).unwrap().trim().into()
    }

    fn asked(fd: RawFd) -> bool {
        let mut b = [0u8; 2048];
        let n = unsafe { libc::read(fd, b.as_mut_ptr().cast(), b.len()) };
        n > 38 && b[26..30] == V4.1.octets() && b[32..34] == [0, 53]
    }

    #[test]
    #[ignore = "нужен unshare -rnmpf --mount-proc, dbus-daemon и systemd-resolved"]
    fn real_resolved_asks_through_the_tun() {
        fresh_netns();
        phys("phys0", "192.0.2");
        resolv_conf("nameserver 192.0.2.1\nsearch fritz.box\n");
        std::fs::create_dir_all("/run/dbus").unwrap();
        std::fs::create_dir_all("/run/systemd/resolve").unwrap();
        std::fs::write("/run/bus.conf", BUS).unwrap();
        let quiet = std::process::Stdio::null;
        let mut bus = Command::new("dbus-daemon").args(["--config-file=/run/bus.conf", "--nofork", "--nopidfile"]).spawn().unwrap();
        until("dbus", || std::path::Path::new("/run/dbus/system_bus_socket").exists());
        let mut daemon = Command::new("unshare")
            .args(["--map-user=970", "--map-group=970", "/usr/lib/systemd/systemd-resolved"])
            .stderr(quiet())
            .spawn()
            .unwrap();
        until("resolved", || !resolvectl(&["dns"]).is_empty());
        for kill_switch in [false, true] {
            let fd = up(1500, kill_switch, false).unwrap();
            let own = || ["dns", "domain", "default-route"].map(|what| resolvectl(&[what, IFACE]).split_once("): ").unwrap().1.to_string());
            assert_eq!(own(), ["172.19.0.2", "~. ~fritz.box", "yes"]);
            assert!(live().as_ref().unwrap().resolved.is_some());
            assert_eq!(nft_table().status.success(), kill_switch);
            let mut query = tool("resolvectl").args(["query", "example.com"]).stdout(quiet()).stderr(quiet()).spawn().unwrap();
            until("dns query in the tun", || asked(fd));
            query.kill().unwrap();
            query.wait().unwrap();
            assert!(resolvectl(&["domain", IFACE, "~other.example"]).is_empty());
            refresh();
            assert_eq!(own()[1], "~. ~fritz.box");
            down();
            until("revert", || resolvectl(&["dns", IFACE]).ends_with("):"));
            unsafe { libc::close(fd) };
        }
        unsafe { libc::kill(daemon.id() as i32, libc::SIGSTOP) };
        let at = Instant::now();
        let fd = up(1500, true, false).unwrap();
        assert!((3..4).contains(&at.elapsed().as_secs()) && dev("1.1.1.1") == IFACE);
        unsafe { libc::close(fd) };
        down();
        daemon.kill().unwrap();
        daemon.wait().unwrap();
        let fd = up(1500, true, false).unwrap();
        assert!(live().as_ref().unwrap().resolved.is_none());
        assert!(nft_table().status.success() && !String::from_utf8(nft_table().stdout).unwrap().contains("dport 53"));
        unsafe { libc::close(fd) };
        down();
        bus.kill().unwrap();
        bus.wait().unwrap();
    }

    #[test]
    #[ignore = "нужен unshare -rn"]
    fn rules_removed_by_networkd_come_back() {
        fresh_netns();
        phys("phys0", "192.0.2");
        for kill_switch in [false, true] {
            let fd = up(1500, kill_switch, false).unwrap();
            capture(&[("203.0.113.0".parse().unwrap(), 24)]);
            direct(&[("100.64.0.0".parse().unwrap(), 10)]);
            let before = (ours("-4"), ours("-6"));
            refresh();
            assert_eq!((ours("-4"), ours("-6")), before);
            for v in ["-4", "-6"] {
                for p in shown_prefs(v).into_iter().filter(|p| *p != 0 && *p < 32766) {
                    let _ = ip(&[v, "rule", "del", "pref", &p.to_string()]);
                }
            }
            assert_eq!(dev("1.1.1.1"), "phys0");
            refresh();
            let sorted = |(mut a, mut b): (Vec<String>, Vec<String>)| {
                a.sort();
                b.sort();
                (a, b)
            };
            assert_eq!(sorted((ours("-4"), ours("-6"))), sorted(before));
            assert_eq!((dev("1.1.1.1").as_str(), dev("100.64.1.1").as_str(), marked("1.1.1.1").as_str()), (IFACE, "phys0", "phys0"));
            assert_eq!(nft_table().status.success(), kill_switch);
            unsafe { libc::close(fd) };
            down();
            refresh();
            assert!(ours("-4").is_empty() && ours("-6").is_empty());
        }
    }

    #[test]
    #[ignore = "нужен unshare -rn"]
    fn rynet0_of_another_core_is_left_alone() {
        fresh_netns();
        phys("phys0", "192.0.2");
        let fd = up(1500, true, false).unwrap();
        let mine = live().take();
        let before = (ours("-4"), ours("-6"));
        assert_eq!(leftover(), None);
        down();
        assert!(up(1500, true, false).unwrap_err().contains(IFACE));
        assert!(block().unwrap_err().contains(IFACE));
        assert_eq!((ours("-4"), ours("-6")), before);
        assert!(nft_table().status.success());
        *live() = mine;
        unsafe { libc::close(fd) };
        down();
        assert!(ours("-4").is_empty() && !nft_table().status.success());
    }

    #[test]
    #[ignore = "нужен unshare -rn"]
    fn strict_rp_filter_is_loose_only_while_the_tun_is_up() {
        fresh_netns();
        phys("phys0", "192.0.2");
        let all = format!("{CONF_V4}/all/rp_filter");
        let get = || std::fs::read_to_string(&all).unwrap().trim().to_string();
        for (all_was, phys0, up_as) in [("0", "0", "0"), ("0", "1", "2"), ("1", "0", "2"), ("0", "2", "0")] {
            std::fs::write(&all, all_was).unwrap();
            std::fs::write(format!("{CONF_V4}/phys0/rp_filter"), phys0).unwrap();
            let fd = up(1500, false, false).unwrap();
            assert_eq!(get(), up_as, "{all_was} {phys0}");
            unsafe { libc::close(fd) };
            let fd = up(1500, false, false).unwrap();
            assert_eq!(get(), up_as, "{all_was} {phys0}");
            unsafe { libc::close(fd) };
            down();
            assert_eq!(get(), all_was);
        }
    }

    #[test]
    #[ignore = "нужен unshare -rnm"]
    fn tun_comes_up_without_the_ipv6_module() {
        fresh_netns();
        phys("phys0", "192.0.2");
        let net = format!("/proc/{}/net", std::process::id());
        assert!(Command::new("mount").args(["-t", "tmpfs", "none", &net]).status().unwrap().success());
        assert_eq!(families(), [INET]);
        let fd = up(1500, true, false).unwrap();
        assert_eq!((dev("1.1.1.1").as_str(), marked("1.1.1.1").as_str()), (IFACE, "phys0"));
        assert!(ours("-6").is_empty());
        unsafe { libc::close(fd) };
        down();
        assert!(ours("-4").is_empty());
    }

    #[test]
    #[ignore = "нужен unshare -rn"]
    fn direct_rules_in_netns() {
        fresh_netns();
        phys("phys0", "192.0.2");
        for args in [
            &["-6", "addr", "add", "2001:db8::2/64", "dev", "phys0", "nodad"][..],
            &["-6", "route", "add", "default", "via", "2001:db8::1"],
        ] {
            ip(args).unwrap();
        }
        let net = |s: &str| -> (IpAddr, u8) {
            let (a, l) = s.split_once('/').unwrap();
            (a.parse().unwrap(), l.parse().unwrap())
        };
        for kill_switch in [false, true] {
            let fd = up(1500, kill_switch, false).unwrap();
            assert_eq!(dev("100.64.1.1"), IFACE);
            assert_eq!(dev("fd7a:115c:a1e0::1"), "unreachable");
            direct(&[net("100.64.0.0/10"), net("fd7a:115c:a1e0::/48"), net("10.1.0.0/16"), net("198.51.100.0/24"), net("100.64.0.0/10")]);
            assert_eq!((direct_rules("-4"), direct_rules("-6")), (2, 1), "{:?}", ours("-4"));
            for (a, want) in [
                ("100.64.1.1", "phys0"),
                ("fd7a:115c:a1e0::1", "phys0"),
                ("198.51.100.9", "phys0"),
                ("10.1.2.3", "phys0"),
                ("1.1.1.1", IFACE),
                ("2606:4700::1", "unreachable"),
            ] {
                assert_eq!(dev(a), want, "{a}, kill switch {kill_switch}");
            }
            assert_eq!(nft_table().status.success(), kill_switch);
            if kill_switch {
                let text = String::from_utf8_lossy(&nft_table().stdout).into_owned();
                assert!(
                    text.contains("100.64.0.0/10") && text.contains("198.51.100.0/24") && text.contains("fd7a:115c:a1e0::/48"),
                    "{text}"
                );
                assert!(text.contains("oifname \"rynet0\" accept"), "{text}");
            }
            direct(&[net("100.64.0.0/10"), net("203.0.113.0/24")]);
            if kill_switch {
                let text = String::from_utf8_lossy(&nft_table().stdout).into_owned();
                assert!(text.contains("203.0.113.0/24") && !text.contains("198.51.100.0/24"), "{text}");
            }
            assert_eq!((direct_rules("-4"), direct_rules("-6")), (2, 0), "{:?}", ours("-4"));
            for (a, want) in
                [("100.64.1.1", "phys0"), ("203.0.113.9", "phys0"), ("198.51.100.9", IFACE), ("fd7a:115c:a1e0::1", "unreachable")]
            {
                assert_eq!(dev(a), want, "{a}, kill switch {kill_switch}");
            }
            for n in ["100.64.0.0/10", "fd7a:115c:a1e0::/48"] {
                ip(&[if n.contains(':') { "-6" } else { "-4" }, "route", "add", n, "dev", "phys0"]).unwrap();
            }
            capture(&[net("100.64.0.0/10"), net("fd7a:115c:a1e0::/48"), net("10.1.0.0/16")]);
            for a in ["100.64.1.1", "fd7a:115c:a1e0::1", "10.1.2.3"] {
                assert_eq!(dev(a), IFACE, "capture {a}");
                assert!(show(&["route", "get", a, "mark", &format!("{MARK:#x}")]).contains("dev phys0"));
            }
            assert_eq!(dev("2606:4700::1"), "unreachable");
            capture(&[]);
            for a in ["100.64.1.1", "fd7a:115c:a1e0::1", "10.1.2.3"] {
                assert_eq!(dev(a), "phys0");
            }
            for n in ["100.64.0.0/10", "fd7a:115c:a1e0::/48"] {
                ip(&[if n.contains(':') { "-6" } else { "-4" }, "route", "del", n, "dev", "phys0"]).unwrap();
            }
            unsafe { libc::close(fd) };
            assert_eq!(leftover(), Some(kill_switch));
            down();
            assert_eq!(leftover(), None);
            assert!(!nft_table().status.success(), "таблица nftables снята");
            assert!(ours("-4").is_empty() && ours("-6").is_empty(), "{:?} {:?}", ours("-4"), ours("-6"));
            assert_eq!(dev("1.1.1.1"), "phys0");
        }
    }

    fn last_pid() -> u32 {
        std::fs::read_to_string("/proc/loadavg").unwrap().split_whitespace().last().unwrap().parse().unwrap()
    }

    #[test]
    #[ignore = "нужен unshare -rnpf"]
    fn up_down_speed() {
        fresh_netns();
        phys("phys0", "192.0.2");
        for kill_switch in [false, true] {
            let mut t = [const { Vec::new() }; 2];
            for _ in 0..10 {
                let mut fd = -1;
                for (i, t) in t.iter_mut().enumerate() {
                    let (at, pid) = (std::time::Instant::now(), last_pid());
                    if i == 0 {
                        fd = up(1500, kill_switch, false).unwrap()
                    } else {
                        down()
                    }
                    t.push((at.elapsed().as_micros(), last_pid() - pid));
                    if i == 0 {
                        unsafe { libc::close(fd) };
                    }
                }
            }
            for (what, t) in ["up", "down"].iter().zip(&mut t) {
                t.sort();
                eprintln!("kill switch {kill_switch}: {what} {} us, {} processes", t[5].0, t[5].1);
            }
        }
    }
}
