use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::error::TrySendError;

use rv_service::{CORE, win};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, DNS_SETTING_REGISTRATION_ENABLED, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry,
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIpForwardTable2,
    GetIpInterfaceEntry, GetUnicastIpAddressTable, IP_ADAPTER_ADDRESSES_LH, InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    MIB_UNICASTIPADDRESS_TABLE, NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_OUTBOUND_IPPACKET_V6;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IpDadStatePreferred, MIB_IPPROTO_NETMGMT,
    RouterDiscoveryDisabled, SOCKADDR, SOCKADDR_INET, setsockopt,
};
use windows_sys::Win32::Security::TOKEN_QUERY;

use crate::netpath::{Path, Way};
use crate::tun_setup::{AdapterError, classify, expected};

pub const V6: (Ipv6Addr, Ipv6Addr) =
    (Ipv6Addr::new(0xfd00, 0x7279, 0x6e65, 0x7400, 0, 0, 0, 1), Ipv6Addr::new(0xfd00, 0x7279, 0x6e65, 0x7400, 0, 0, 0, 2));
pub const NAME: &str = "ryNet";
pub const V4: (Ipv4Addr, Ipv4Addr) = (Ipv4Addr::new(172, 19, 0, 1), Ipv4Addr::new(172, 19, 0, 2));
const ANY4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const ANY6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
const GUID: u128 = 0x6d3c_f723_5e4d_4f5f_b44d_fb1f_5669_dc87;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FIREWALL_RULE: &str = "ryNet core";
const IPV6_BLOCK: &str = "ryNet IPv4 only";
static IPV4_ONLY: AtomicBool = AtomicBool::new(false);
static IPV6_BLOCKED: Mutex<Option<FilterSession>> = Mutex::new(None);
static DNS_GUARD: Mutex<Option<FilterSession>> = Mutex::new(None);

#[path = "dns_windows.rs"]
mod dns_guard;
use dns_guard::FilterSession;

#[path = "nrpt_windows.rs"]
mod nrpt;

static NRPT: Mutex<Option<Ipv4Addr>> = Mutex::new(None);

static PHYS_V4: AtomicU32 = AtomicU32::new(0);
static PHYS_V6: AtomicU32 = AtomicU32::new(0);
static OURS: AtomicU32 = AtomicU32::new(0);
static CHECKED: Mutex<Option<Instant>> = Mutex::new(None);
static DIRECT: Mutex<Vec<(IpAddr, u8)>> = Mutex::new(Vec::new());
const DIRECT_METRIC: u32 = 7590;

struct Up {
    session: Arc<wintun::Session>,
    reader: Option<std::thread::JoinHandle<()>>,
    stop: Arc<tokio::sync::Notify>,
}

struct Tunnel {
    session: Arc<wintun::Session>,
    v4: (Ipv4Addr, Ipv4Addr),
    v6: bool,
}

static STATE: Mutex<Option<Up>> = Mutex::new(None);
static ADAPTER: Mutex<Option<Arc<wintun::Adapter>>> = Mutex::new(None);
static SLOT: AtomicU32 = AtomicU32::new(0);
const RING: u32 = 0x80_0000;

fn guid() -> u128 {
    GUID + u128::from(SLOT.load(Ordering::Relaxed))
}

pub fn capable() -> bool {
    elevated() && wintun_path().is_file()
}

pub fn elevated() -> bool {
    win::process_token(win::me(), TOKEN_QUERY).is_ok_and(|t| win::elevated(&t))
}

fn wintun_path() -> std::path::PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("wintun.dll"))).unwrap_or_else(|| "wintun.dll".into())
}

fn wintun() -> Result<&'static wintun::Wintun, String> {
    static W: OnceLock<Result<wintun::Wintun, String>> = OnceLock::new();
    W.get_or_init(|| unsafe { wintun::load_from_path(wintun_path()) }.map_err(|e| format!("wintun.dll: {e}")))
        .as_ref()
        .map_err(Clone::clone)
}

const RUN_TIMEOUT: Duration = Duration::from_secs(15);

fn system_dir() -> &'static std::path::Path {
    static DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        use std::os::windows::ffi::OsStringExt;
        let mut buf = [0u16; 260];
        let n = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return std::path::PathBuf::from(r"C:\Windows\System32");
        }
        std::ffi::OsString::from_wide(&buf[..n]).into()
    })
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

fn system_proc(dll: &str, name: &core::ffi::CStr) -> Option<unsafe extern "system" fn() -> isize> {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
    unsafe {
        let module = LoadLibraryExW(wide(dll).as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() { None } else { GetProcAddress(module, name.as_ptr().cast()) }
    }
}

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    use std::io::Read;
    let mut child = Command::new(system_dir().join(format!("{program}.exe")))
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let pipe = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut b);
            }
            b
        })
    };
    let (o, e) = (pipe(child.stdout.take().map(|r| Box::new(r) as _)), pipe(child.stderr.take().map(|r| Box::new(r) as _)));
    let until = Instant::now() + RUN_TIMEOUT;
    let status = loop {
        match child.try_wait()? {
            Some(s) => break s,
            None if Instant::now() > until => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(io::ErrorKind::TimedOut, format!("{program} {}: timeout", args.join(" "))));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let (stdout, stderr) = (o.join().unwrap_or_default(), e.join().unwrap_or_default());
    if status.success() {
        Ok(())
    } else {
        let text = oem_text(if stdout.iter().all(u8::is_ascii_whitespace) { &stderr } else { &stdout });
        Err(io::Error::other(format!("{program} {}: {}", args.join(" "), text.trim())))
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub const RESTORE_TASK: &str = "ryNetDnsRestore";

pub fn drop_tasks(names: &[&str]) {
    for name in names {
        let key = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\{}", name.trim_start_matches('\\'));
        if nrpt::Key::open(&key).is_ok()
            && let Err(e) = run("schtasks", &["/delete", "/tn", name, "/f"])
        {
            tracing::debug!("task {name}: {e}");
        }
    }
}

struct Changes {
    seen: Box<(Mutex<u64>, Condvar)>,
    handles: [HANDLE; 3],
}

unsafe fn note(seen: *const core::ffi::c_void) {
    let (count, more) = unsafe { &*seen.cast::<(Mutex<u64>, Condvar)>() };
    *count.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    more.notify_all();
}

unsafe extern "system" fn on_route(seen: *const core::ffi::c_void, _: *const MIB_IPFORWARD_ROW2, _: MIB_NOTIFICATION_TYPE) {
    unsafe { note(seen) }
}

unsafe extern "system" fn on_interface(seen: *const core::ffi::c_void, _: *const MIB_IPINTERFACE_ROW, _: MIB_NOTIFICATION_TYPE) {
    unsafe { note(seen) }
}

unsafe extern "system" fn on_address(seen: *const core::ffi::c_void, _: *const MIB_UNICASTIPADDRESS_ROW, _: MIB_NOTIFICATION_TYPE) {
    unsafe { note(seen) }
}

impl Changes {
    fn watch() -> Changes {
        let seen: Box<(Mutex<u64>, Condvar)> = Box::default();
        let (to, mut handles) = ((&raw const *seen).cast(), [std::ptr::null_mut(); 3]);
        let [route, interface, address] = &mut handles;
        unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(on_route), to, false, route);
            NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface), to, false, interface);
            NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_address), to, false, address);
        }
        Changes { seen, handles }
    }

    fn count(&self) -> u64 {
        *self.seen.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn after(&self, known: u64, until: Instant) -> bool {
        const LONGEST: Duration = Duration::from_millis(250);
        let left = until.saturating_duration_since(Instant::now());
        if !left.is_zero() {
            let count = self.seen.0.lock().unwrap_or_else(|e| e.into_inner());
            let _ = self.seen.1.wait_timeout_while(count, left.min(LONGEST), |n| *n == known);
        }
        !left.is_zero()
    }

    fn until(&self, limit: Duration, mut done: impl FnMut() -> bool) -> bool {
        let until = Instant::now() + limit;
        loop {
            let known = self.count();
            if done() {
                return true;
            }
            if !self.after(known, until) {
                return false;
            }
        }
    }
}

impl Drop for Changes {
    fn drop(&mut self) {
        for h in self.handles.into_iter().filter(|h| !h.is_null()) {
            unsafe { CancelMibChangeNotify2(h) };
        }
    }
}

fn nrpt_remove() -> bool {
    let mut rule = NRPT.lock().unwrap_or_else(|e| e.into_inner());
    match nrpt::remove() {
        Ok(_) => {
            *rule = None;
            true
        }
        Err(e) => {
            tracing::warn!("dns rule: {e}");
            false
        }
    }
}

fn adapters(flags: u32, mut each: impl FnMut(&IP_ADAPTER_ADDRESSES_LH)) -> bool {
    unsafe {
        let mut size = 16 * 1024u32;
        let mut buf: Vec<u64> = Vec::new();
        let mut code = 111;
        for _ in 0..3 {
            buf = vec![0u64; size as usize / 8 + 1];
            code = GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), buf.as_mut_ptr().cast(), &mut size);
            if code != 111 {
                break;
            }
        }
        if code != 0 {
            return false;
        }
        let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !a.is_null() {
            each(&*a);
            a = (*a).Next;
        }
        true
    }
}

fn named() -> Option<Vec<(String, bool)>> {
    let mut found = Vec::new();
    let read = adapters(GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, |ad| {
        let name = ad.FriendlyName;
        if !name.is_null() {
            let mut len = 0;
            while unsafe { *name.add(len) } != 0 {
                len += 1;
            }
            let name = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name, len) });
            if name.starts_with(NAME) {
                found.push((name, ad.OperStatus == 1));
            }
        }
    });
    read.then_some(found)
}

fn tunnel_up() -> bool {
    named().is_none_or(|l| l.iter().any(|(_, up)| *up))
}

fn free_slot() -> u32 {
    if another_core() { crate::tun_setup::free_slot(NAME, &named().unwrap_or_default()) } else { 0 }
}

pub fn cores() -> Vec<u32> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    let mut found = Vec::new();
    unsafe {
        let Ok(list) = win::own(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) else { return found };
        let mut p = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(list.as_raw_handle(), &mut p) != 0;
        while more {
            let len = p.szExeFile.iter().position(|&c| c == 0).unwrap_or(p.szExeFile.len());
            let name = String::from_utf16_lossy(&p.szExeFile[..len]);
            if p.th32ProcessID != std::process::id() && [CORE, "rynet-cli.exe"].iter().any(|n| name.eq_ignore_ascii_case(n)) {
                found.push(p.th32ProcessID);
            }
            more = Process32NextW(list.as_raw_handle(), &mut p) != 0;
        }
    }
    if !found.is_empty() {
        let service = win::service_pid();
        found.retain(|&pid| pid != service);
    }
    found
}

fn another_core() -> bool {
    !cores().is_empty()
}

fn busy_elsewhere() -> bool {
    STATE.lock().unwrap_or_else(|e| e.into_inner()).is_none() && another_core() && tunnel_up()
}

#[allow(dead_code)]
pub fn leftover() -> Option<bool> {
    (!tunnel_up() && nrpt::present()).then_some(true)
}

#[allow(dead_code)]
pub fn clear_leftover() -> bool {
    if leftover().is_none() {
        return false;
    }
    nrpt_remove()
}

fn oem_text(b: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{CP_OEMCP, MultiByteToWideChar};
    if let Ok(s) = std::str::from_utf8(b) {
        return s.to_string();
    }
    let Ok(len) = i32::try_from(b.len()) else { return String::from_utf8_lossy(b).into_owned() };
    unsafe {
        let n = MultiByteToWideChar(CP_OEMCP, 0, b.as_ptr(), len, std::ptr::null_mut(), 0);
        if n <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        let mut w = vec![0u16; n as usize];
        let n = MultiByteToWideChar(CP_OEMCP, 0, b.as_ptr(), len, w.as_mut_ptr(), n);
        String::from_utf16_lossy(&w[..n.max(0) as usize])
    }
}

fn netsh(args: &[&str]) -> io::Result<()> {
    run("netsh", args)
}

unsafe fn sockaddr_ip(p: *const u8) -> Option<IpAddr> {
    unsafe {
        let family = u16::from_ne_bytes([*p, *p.add(1)]);
        if family == AF_INET {
            let b = std::slice::from_raw_parts(p.add(4), 4);
            Some(IpAddr::from([b[0], b[1], b[2], b[3]]))
        } else if family == AF_INET6 {
            let mut a = [0u8; 16];
            a.copy_from_slice(std::slice::from_raw_parts(p.add(8), 16));
            Some(IpAddr::from(a))
        } else {
            None
        }
    }
}

fn default_route(family: u16) -> Option<(u32, IpAddr)> {
    let mut best: Option<(u32, u32, IpAddr)> = None;
    for r in routes(family) {
        if r.DestinationPrefix.PrefixLength != 0 || is_ours(r.InterfaceIndex) || r.InterfaceIndex == 0 {
            continue;
        }
        let Some((_, hop)) = route_net(&r) else { continue };
        let Some(row) = interface(family, r.InterfaceIndex).ok().filter(|row| row.Connected) else { continue };
        let metric = r.Metric.saturating_add(row.Metric);
        if best.is_none_or(|b| metric < b.0) {
            best = Some((metric, r.InterfaceIndex, hop));
        }
    }
    best.map(|(_, index, hop)| (index, hop))
}

fn interface(family: u16, index: u32) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW { Family: family, InterfaceIndex: index, ..Default::default() };
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    Ok(row)
}

fn addresses(family: u16) -> Vec<MIB_UNICASTIPADDRESS_ROW> {
    unsafe {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(family, &mut table) != 0 || table.is_null() {
            return Vec::new();
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize).to_vec();
        FreeMibTable(table.cast());
        rows
    }
}

fn address_ip(r: &MIB_UNICASTIPADDRESS_ROW) -> Option<IpAddr> {
    unsafe { sockaddr_ip((&r.Address as *const SOCKADDR_INET).cast()) }
}

pub fn is_ours(index: u32) -> bool {
    index != 0 && index == OURS.load(Ordering::Relaxed)
}

pub fn path() -> Path {
    let way = |family| {
        let (index, hop) = default_route(family)?;
        let mut local: Vec<IpAddr> = addresses(family)
            .iter()
            .filter(|r| r.InterfaceIndex == index && r.DadState == IpDadStatePreferred)
            .filter_map(address_ip)
            .filter_map(crate::netpath::identity)
            .collect();
        local.sort();
        local.dedup();
        (!local.is_empty()).then_some(Way { index, hop: Some(hop), local })
    };
    Path { v4: way(AF_INET), v6: way(AF_INET6) }
}

pub fn network_changed() {
    refresh_physical(true);
    let rule = NRPT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(server) = *rule {
        route_dns(OURS.load(Ordering::Relaxed), server, &system_dns());
        if !nrpt::present() {
            match nrpt::add(server) {
                Ok(()) => tracing::info!("dns rule: put back after a network change"),
                Err(e) => tracing::warn!("dns rule: {e}"),
            }
        }
    }
}

fn refresh_physical(force: bool) {
    let mut last = CHECKED.lock().unwrap_or_else(|e| e.into_inner());
    if !force && last.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
        return;
    }
    *last = Some(Instant::now());
    PHYS_V4.store(default_route(AF_INET).map_or(0, |r| r.0), Ordering::Relaxed);
    PHYS_V6.store(default_route(AF_INET6).map_or(0, |r| r.0), Ordering::Relaxed);
    let want = DIRECT.lock().unwrap_or_else(|e| e.into_inner());
    if !want.is_empty() && OURS.load(Ordering::Relaxed) != 0 {
        sync_direct(&want);
    }
}

fn routes(family: u16) -> Vec<MIB_IPFORWARD_ROW2> {
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(family, &mut table) != 0 || table.is_null() {
            return Vec::new();
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize).to_vec();
        FreeMibTable(table.cast());
        rows
    }
}

fn route_net(r: &MIB_IPFORWARD_ROW2) -> Option<((IpAddr, u8), IpAddr)> {
    let p = unsafe { sockaddr_ip((&r.DestinationPrefix.Prefix as *const SOCKADDR_INET).cast())? };
    let hop = unsafe { sockaddr_ip((&r.NextHop as *const SOCKADDR_INET).cast())? };
    Some(((p, r.DestinationPrefix.PrefixLength), hop))
}

fn sockaddr_inet(ip: IpAddr) -> SOCKADDR_INET {
    let mut a = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v) => {
            a.Ipv4.sin_family = AF_INET;
            a.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
        }
        IpAddr::V6(v) => {
            a.Ipv6.sin6_family = AF_INET6;
            a.Ipv6.sin6_addr.u.Byte = v.octets();
        }
    }
    a
}

fn direct_way(net: (IpAddr, u8), rows: &[MIB_IPFORWARD_ROW2], ours: u32) -> Option<(u32, IpAddr)> {
    let mut best: Option<(u8, u32, u32, IpAddr)> = None;
    for r in rows {
        if r.InterfaceIndex == ours || r.InterfaceIndex == 0 || r.Metric == DIRECT_METRIC {
            continue;
        }
        let Some((prefix, hop)) = route_net(r) else { continue };
        if !crate::core::covers(prefix, net) || best.is_some_and(|b| b.0 > prefix.1) {
            continue;
        }
        let family = unsafe { r.DestinationPrefix.Prefix.si_family };
        let Some(row) = interface(family, r.InterfaceIndex).ok().filter(|row| row.Connected) else { continue };
        let metric = r.Metric.saturating_add(row.Metric);
        if best.is_none_or(|b| prefix.1 > b.0 || metric < b.1) {
            best = Some((prefix.1, metric, r.InterfaceIndex, hop));
        }
    }
    let (len, _, index, hop) = best?;
    (len <= 1).then_some((index, hop))
}

fn route_row(net: (IpAddr, u8), index: u32, hop: IpAddr, metric: u32) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = sockaddr_inet(net.0);
    row.DestinationPrefix.PrefixLength = net.1;
    row.NextHop = sockaddr_inet(hop);
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

const EXISTS: u32 = 5010;

fn add_route(net: (IpAddr, u8), index: u32, hop: IpAddr, metric: u32) -> io::Result<()> {
    match unsafe { CreateIpForwardEntry2(&route_row(net, index, hop, metric)) } {
        0 | EXISTS => Ok(()),
        e => Err(io::Error::other(format!("route {}/{} via {hop} (if {index}): {}", net.0, net.1, io::Error::from_raw_os_error(e as i32)))),
    }
}

fn route_dns(index: u32, hop: Ipv4Addr, dns: &[IpAddr]) {
    for &ns in dns.iter().filter(|ip| ip.is_ipv4()) {
        if let Err(e) = add_route((ns, 32), index, hop.into(), 0) {
            tracing::debug!("tun dns: {e}");
        }
    }
}

fn sync_direct(want: &[(IpAddr, u8)]) {
    let ours = OURS.load(Ordering::Relaxed);
    let rows = routes(AF_UNSPEC);
    let mut kept = Vec::new();
    for r in rows.iter().filter(|r| r.Metric == DIRECT_METRIC) {
        let Some((net, hop)) = route_net(r) else { continue };
        if want.contains(&net) && !kept.contains(&net) && direct_way(net, &rows, ours) == Some((r.InterfaceIndex, hop)) {
            kept.push(net);
            continue;
        }
        let e = unsafe { DeleteIpForwardEntry2(r) };
        if e != 0 {
            tracing::warn!("tun direct: delete route {}/{}: error {e}", net.0, net.1);
        }
    }
    for &net in want.iter().filter(|n| !kept.contains(n)) {
        let Some((index, hop)) = direct_way(net, &rows, ours) else { continue };
        match add_route(net, index, hop, DIRECT_METRIC) {
            Ok(()) => tracing::info!("tun direct {}/{} via {hop} (if {index})", net.0, net.1),
            Err(e) => tracing::warn!("tun direct: {e}"),
        }
    }
}

pub fn direct(nets: &[(IpAddr, u8)]) {
    let mut want = DIRECT.lock().unwrap_or_else(|e| e.into_inner());
    *want = nets.to_vec();
    if OURS.load(Ordering::Relaxed) != 0 {
        sync_direct(&want);
    }
}

pub fn capture(nets: &[(IpAddr, u8)]) {
    static CAPTURE: Mutex<(u32, Vec<(IpAddr, u8)>)> = Mutex::new((0, Vec::new()));
    let mut state = CAPTURE.lock().unwrap_or_else(|e| e.into_inner());
    let ours = OURS.load(Ordering::Relaxed);
    if state.0 != ours {
        state.0 = ours;
        state.1.clear();
    }
    let have = &mut state.1;
    if ours == 0 {
        have.clear();
        return;
    }
    let any = |n: &(IpAddr, u8)| if n.0.is_ipv4() { ANY4 } else { ANY6 };
    for &n in have.iter().filter(|n| !nets.contains(n)) {
        unsafe { DeleteIpForwardEntry2(&route_row(n, ours, any(&n), 0)) };
    }
    have.retain(|n| nets.contains(n));
    for &n in nets {
        if have.contains(&n) {
            continue;
        }
        match add_route(n, ours, any(&n), 0) {
            Ok(()) => have.push(n),
            Err(e) => tracing::warn!("tun capture: {e}"),
        }
    }
}

pub fn direct_v6() -> bool {
    if OURS.load(Ordering::Relaxed) == 0 {
        return true;
    }
    refresh_physical(false);
    PHYS_V6.load(Ordering::Relaxed) != 0
}

pub fn protect() -> rv_net::Protect {
    Arc::new(|sock| {
        refresh_physical(false);
        let (v4, v6) = (PHYS_V4.load(Ordering::Relaxed), PHYS_V6.load(Ordering::Relaxed));
        let v4 = v4.to_be();
        let ok4 = v4 != 0 && unsafe { setsockopt(sock as usize, IPPROTO_IP, IP_UNICAST_IF, (&v4 as *const u32).cast(), 4) } == 0;
        let ok6 = v6 != 0 && unsafe { setsockopt(sock as usize, IPPROTO_IPV6, IPV6_UNICAST_IF, (&v6 as *const u32).cast(), 4) } == 0;
        if ok4 || ok6 || (v4 == 0 && v6 == 0 && OURS.load(Ordering::Relaxed) == 0) {
            Ok(())
        } else if v4 == 0 || v6 == 0 {
            Err(io::ErrorKind::NetworkUnreachable.into())
        } else {
            Err(io::Error::last_os_error())
        }
    })
}

pub fn system_dns() -> Vec<IpAddr> {
    let mut out = Vec::new();
    adapters(GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, |ad| {
        let index = unsafe { ad.Anonymous1.Anonymous.IfIndex };
        if ad.OperStatus != 1 || ad.IfType == 24 || is_ours(index) || is_ours(ad.Ipv6IfIndex) {
            return;
        }
        let mut d = ad.FirstDnsServerAddress;
        while !d.is_null() {
            let sa = unsafe { (*d).Address.lpSockaddr as *const SOCKADDR };
            if !sa.is_null()
                && let Some(ip) = unsafe { sockaddr_ip(sa.cast()) }
                && crate::tun_setup::usable_dns(&ip)
                && ip != IpAddr::V4(V4.1)
                && ip != IpAddr::V6(V6.1)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
            d = unsafe { (*d).Next };
        }
    });
    out
}

pub fn single_instance(name: &str) {
    use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
    let name = wide(name);
    let h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if h.is_null() {
        return;
    }
    let r = unsafe { WaitForSingleObject(h, 10_000) };
    if r != 0 && r != 0x80 {
        tracing::warn!("previous core still running, starting anyway");
    }
}

const FIREWALL_RULES: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

pub fn allow(exe: &std::path::Path) {
    let program = exe.display().to_string();
    let allowed = |rule: &str| crate::tun_setup::firewall_allows(rule, FIREWALL_RULE, &program);
    if nrpt::Key::open(FIREWALL_RULES).is_ok_and(|k| k.any_text(allowed)) {
        return;
    }
    let (name, program) = (format!("name={FIREWALL_RULE}"), format!("program={program}"));
    let _ = netsh(&["advfirewall", "firewall", "delete", "rule", &name, &program]);
    let rule = ["advfirewall", "firewall", "add", "rule", &name, "dir=in", "action=allow", &program, "enable=yes", "profile=any"];
    if let Err(e) = netsh(&rule) {
        tracing::warn!("firewall rule: {e}");
    }
}

pub fn forbid() {
    if let Err(e) = netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={FIREWALL_RULE}")]) {
        tracing::debug!("firewall rule: {e}");
    }
}

fn firewall() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| std::env::current_exe().map_or((), |exe| allow(&exe)));
}

fn release_ipv6_block() {
    IPV6_BLOCKED.lock().unwrap_or_else(|e| e.into_inner()).take();
}

fn block_ipv6() -> io::Result<()> {
    let mut held = IPV6_BLOCKED.lock().unwrap_or_else(|e| e.into_inner());
    if held.is_none() {
        let session = FilterSession::open()?;
        session.block(IPV6_BLOCK, FWPM_LAYER_OUTBOUND_IPPACKET_V6, &mut [])?;
        *held = Some(session);
    }
    Ok(())
}

fn guard_dns(luid: u64) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let exe: Vec<u16> = std::env::current_exe()?.as_os_str().encode_wide().chain(Some(0)).collect();
    let guard = dns_guard::install(&exe, luid)?;
    *DNS_GUARD.lock().unwrap_or_else(|e| e.into_inner()) = Some(guard);
    Ok(())
}

fn release_dns_guard() {
    DNS_GUARD.lock().unwrap_or_else(|e| e.into_inner()).take();
}

fn ipv6_off() -> bool {
    nrpt::Key::open(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters")
        .ok()
        .and_then(|k| k.dword("DisabledComponents"))
        .is_some_and(|v| v & 0x10 != 0)
}

fn await_interface(changes: &Changes, family: u16, index: u32, limit: Duration) -> io::Result<()> {
    let (until, known) = (Instant::now() + limit, std::cell::Cell::new(0));
    let check = || {
        known.set(changes.count());
        interface(family, index).map(drop)
    };
    crate::tun_setup::ready(check, || changes.after(known.get(), until))
}

fn set_interface(family: u16, index: u32, mtu: usize) -> io::Result<()> {
    let set = |mtu: usize| {
        let mut row = interface(family, index)?;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        row.DadTransmits = 0;
        row.ManagedAddressConfigurationSupported = false;
        row.OtherStatefulConfigurationSupported = false;
        row.UseAutomaticMetric = false;
        row.Metric = 1;
        row.NlMtu = mtu as u32;
        if family == AF_INET {
            row.SitePrefixLength = 0;
        }
        check(unsafe { SetIpInterfaceEntry(&mut row) })
    };
    set(mtu).or_else(|e| {
        tracing::warn!("tun mtu {mtu}: {e}");
        if mtu == 1500 { Err(e) } else { set(1500) }
    })
}

fn set_address(index: u32, ip: IpAddr, len: u8) -> io::Result<()> {
    if ip.is_ipv4() {
        for old in addresses(AF_INET).iter().filter(|r| r.InterfaceIndex == index) {
            unsafe { DeleteUnicastIpAddressEntry(old) };
        }
    }
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceIndex = index;
    row.Address = sockaddr_inet(ip);
    row.OnLinkPrefixLength = len;
    row.DadState = IpDadStatePreferred;
    match unsafe { CreateUnicastIpAddressEntry(&row) } {
        EXISTS if addresses(AF_UNSPEC).iter().any(|r| r.InterfaceIndex == index && address_ip(r) == Some(ip)) => Ok(()),
        code => check(code).map_err(|e| io::Error::other(format!("{} {ip}: {e}", rv_core::lang::t("адрес", "address")))),
    }
}

fn clear_interface(index: u32) {
    for family in [AF_INET, AF_INET6] {
        for r in routes(family).iter().filter(|r| r.InterfaceIndex == index) {
            unsafe { DeleteIpForwardEntry2(r) };
        }
        for r in addresses(family).iter().filter(|r| r.InterfaceIndex == index) {
            if matches!(address_ip(r), Some(ip) if ip.is_ipv4() || ip == IpAddr::V6(V6.0)) {
                unsafe { DeleteUnicastIpAddressEntry(r) };
            }
        }
    }
}

fn set_dns(index: u32, server: IpAddr) -> io::Result<()> {
    let Some(set) = system_proc("iphlpapi.dll", c"SetInterfaceDnsSettings") else {
        return netsh(&[
            "interface",
            if server.is_ipv4() { "ipv4" } else { "ipv6" },
            "set",
            "dnsservers",
            &format!("name={index}"),
            "source=static",
            &format!("address={server}"),
            "register=none",
            "validate=no",
        ]);
    };
    let set: unsafe extern "system" fn(windows_sys::core::GUID, *const DNS_INTERFACE_SETTINGS) -> u32 = unsafe { std::mem::transmute(set) };
    let mut servers = wide(&server.to_string());
    let family = if server.is_ipv6() { DNS_SETTING_IPV6 } else { 0 };
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_REGISTRATION_ENABLED | family),
        NameServer: servers.as_mut_ptr(),
        ..Default::default()
    };
    check(unsafe { set(windows_sys::core::GUID::from_u128(guid()), &settings) })
}

fn setup_ipv6(index: u32, mtu: usize) -> io::Result<()> {
    set_interface(AF_INET6, index, mtu)?;
    set_address(index, V6.0.into(), 64)?;
    for net in [Ipv6Addr::UNSPECIFIED, Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)] {
        add_route((net.into(), 1), index, ANY6, 0)?;
    }
    if let Err(e) = set_dns(index, V6.1.into()) {
        tracing::warn!("tun dns: {e}");
    }
    Ok(())
}

static WINTUN_LOG: Mutex<String> = Mutex::new(String::new());

unsafe extern "stdcall" fn wintun_logger(level: i32, _timestamp: u64, message: *const u16) {
    if message.is_null() {
        return;
    }
    let mut len = 0;
    while unsafe { *message.add(len) } != 0 {
        len += 1;
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(message, len) });
    match level {
        _ if expected(&text) => tracing::debug!(target: "wintun::log", "WinTun: {text}"),
        0 => tracing::info!(target: "wintun::log", "WinTun: {text}"),
        1 => tracing::warn!(target: "wintun::log", "WinTun: {text}"),
        _ => tracing::error!(target: "wintun::log", "WinTun: {text}"),
    }
    let mut log = WINTUN_LOG.lock().unwrap_or_else(|e| e.into_inner());
    if log.len() < 4096 {
        log.push_str(&text);
        log.push('\n');
    }
}

fn hook_wintun_logger(w: &wintun::Wintun) {
    static HOOKED: std::sync::Once = std::sync::Once::new();
    HOOKED.call_once(|| {
        drop(wintun::Adapter::open(w, NAME));
        wintun::set_logger(w, Some(wintun_logger));
    });
}

fn remove_device(id: &str) -> io::Result<()> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{HDEVINFO, SP_DEVINFO_DATA};
    type Create = unsafe extern "system" fn(*const windows_sys::core::GUID, HANDLE) -> HDEVINFO;
    type Open = unsafe extern "system" fn(HDEVINFO, *const u16, HANDLE, u32, *mut SP_DEVINFO_DATA) -> i32;
    type Remove = unsafe extern "system" fn(HANDLE, HDEVINFO, *const SP_DEVINFO_DATA, u32, *mut i32) -> i32;
    type Destroy = unsafe extern "system" fn(HDEVINFO) -> i32;
    let find = |dll, name| system_proc(dll, name).ok_or(io::ErrorKind::Unsupported);
    let nobody = std::ptr::null_mut();
    unsafe {
        let create: Create = std::mem::transmute(find("setupapi.dll", c"SetupDiCreateDeviceInfoList")?);
        let open: Open = std::mem::transmute(find("setupapi.dll", c"SetupDiOpenDeviceInfoW")?);
        let destroy: Destroy = std::mem::transmute(find("setupapi.dll", c"SetupDiDestroyDeviceInfoList")?);
        let remove: Remove = std::mem::transmute(find("newdev.dll", c"DiUninstallDevice")?);
        let set = create(std::ptr::null(), nobody);
        if set == -1 {
            return Err(io::Error::last_os_error());
        }
        let mut device = SP_DEVINFO_DATA { cbSize: size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() };
        let mut reboot = 0;
        let done = win::ok(open(set, wide(id).as_ptr(), nobody, 0, &mut device))
            .and_then(|()| win::ok(remove(nobody, set, &device, 0, &mut reboot)));
        destroy(set);
        done
    }
}

fn remove_ghost() {
    let guid = guid();
    let id = format!(
        "SWD\\Wintun\\{{{:08X}-{:04X}-{:04X}-{:04X}-{:012X}}}",
        (guid >> 96) as u32,
        (guid >> 80) as u16,
        (guid >> 64) as u16,
        (guid >> 48) as u16,
        (guid as u64) & 0xFFFF_FFFF_FFFF
    );
    if nrpt::Key::open(&format!(r"SYSTEM\CurrentControlSet\Enum\{id}")).is_err() {
        return;
    }
    match remove_device(&id) {
        Ok(()) => tracing::info!("tun: removed the leftover {id} device"),
        Err(e) => tracing::debug!("tun: leftover device: {e}"),
    }
}

fn remove_stale(w: &wintun::Wintun) -> bool {
    match wintun::Adapter::open(w, &crate::tun_setup::slot_name(NAME, SLOT.load(Ordering::Relaxed))) {
        Ok(a) => {
            drop(a);
            true
        }
        Err(_) => false,
    }
}

fn open_session(adapter: &Arc<wintun::Adapter>) -> Result<wintun::Session, wintun::Error> {
    let mut tries = 0;
    loop {
        match adapter.start_session(RING) {
            Err(_) if tries < 10 => tries += 1,
            r => return r,
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn open_adapter(w: &wintun::Wintun) -> Result<(Arc<wintun::Adapter>, Arc<wintun::Session>), String> {
    let mut kept = ADAPTER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(a) = kept.take() {
        match a.start_session(RING) {
            Ok(s) => {
                *kept = Some(a.clone());
                return Ok((a, Arc::new(s)));
            }
            Err(e) => tracing::warn!("tun: the ready adapter does not open, making a new one: {e}"),
        }
    }
    let made = create_adapter(w)?;
    *kept = Some(made.0.clone());
    Ok(made)
}

pub fn prepare() {
    let make = || {
        let mut kept = ADAPTER.lock().unwrap_or_else(|e| e.into_inner());
        if kept.is_some() || !capable() {
            return;
        }
        match wintun().and_then(create_adapter) {
            Ok((a, _)) => *kept = Some(a),
            Err(e) => tracing::warn!("tun: adapter in advance: {e}"),
        }
    };
    let _ = std::thread::Builder::new().name("wintun-ready".into()).spawn(make);
}

pub fn tidy() {
    if Changes::watch().until(Duration::from_secs(3), || !busy_elsewhere()) {
        reset();
        if !another_core() {
            remove_ghost();
        }
    }
}

pub fn close() {
    if ADAPTER.lock().unwrap_or_else(|e| e.into_inner()).take().is_some() {
        remove_ghost();
    }
}

fn create_adapter(w: &wintun::Wintun) -> Result<(Arc<wintun::Adapter>, Arc<wintun::Session>), String> {
    SLOT.store(free_slot(), Ordering::Relaxed);
    let name = crate::tun_setup::slot_name(NAME, SLOT.load(Ordering::Relaxed));
    if remove_stale(w) {
        tracing::info!("tun: removed a stale {NAME} adapter");
    }
    remove_ghost();
    hook_wintun_logger(w);
    let until = Instant::now() + Duration::from_secs(45);
    let mut last = (AdapterError::Other, String::new());
    for attempt in 0..crate::tun_setup::ADAPTER_TRIES {
        WINTUN_LOG.lock().unwrap_or_else(|e| e.into_inner()).clear();
        match wintun::Adapter::create(w, &name, NAME, Some(guid())).and_then(|a| open_session(&a).map(|s| (a, Arc::new(s)))) {
            Ok(opened) => return Ok(opened),
            Err(e) => {
                let logged = std::mem::take(&mut *WINTUN_LOG.lock().unwrap_or_else(|e| e.into_inner()));
                last = (classify(&format!("{e}\n{logged}")), e.to_string());
            }
        }
        let (kind, why) = &last;
        tracing::warn!("tun: adapter attempt {} failed ({kind:?}): {why}", attempt + 1);
        if attempt + 1 >= kind.tries() || Instant::now() > until {
            break;
        }
        if *kind == AdapterError::Exists {
            if remove_stale(w) {
                tracing::info!("tun: removed the {NAME} adapter that was in the way");
            }
            remove_ghost();
        }
        std::thread::sleep(crate::tun_setup::retry_pause(attempt));
    }
    let (kind, why) = last;
    let hint = match kind {
        AdapterError::Exists => rv_core::lang::t(
            "адаптер ryNet уже существует и не удаляется: перезапустите приложение или удалите его в диспетчере устройств",
            "the ryNet adapter already exists and can't be removed: restart the app or delete it in Device Manager",
        ),
        AdapterError::QueryTimeout => rv_core::lang::t(
            "драйвер не ответил вовремя: подождите минуту и повторите, при повторе перезагрузите компьютер",
            "the driver did not respond in time: wait a minute and retry, reboot if it repeats",
        ),
        AdapterError::Setup => rv_core::lang::t(
            "система не смогла установить адаптер: проверьте, что антивирус не блокирует wintun.dll, и перезагрузите компьютер",
            "Windows could not set the adapter up: check that an antivirus isn't blocking wintun.dll, and reboot",
        ),
        AdapterError::Session => rv_core::lang::t(
            "адаптер создан, но не открывается: подождите минуту и повторите, при повторе перезагрузите компьютер",
            "the adapter was created but does not open: wait a minute and retry, reboot if it repeats",
        ),
        AdapterError::Other => rv_core::lang::t("не удалось создать адаптер", "couldn't create the adapter"),
    };
    Err(format!("Wintun: {hint} ({why})"))
}

fn online(ipv4_only: bool) -> bool {
    refresh_physical(true);
    PHYS_V4.load(Ordering::Relaxed) != 0 || (!ipv4_only && PHYS_V6.load(Ordering::Relaxed) != 0)
}

fn bring_up(mtu: usize, block: bool, ipv4_only: bool) -> Result<Tunnel, String> {
    if !elevated() {
        return Err(rv_core::lang::t(
            "Нет прав на режим «Весь трафик»: разрешите его в настройках",
            "No permission for \"All traffic\" mode: allow it in settings",
        )
        .into());
    }
    let w = wintun()?;
    let changes = Changes::watch();
    if !changes.until(Duration::from_secs(3), || !busy_elsewhere()) {
        return Err(rv_core::lang::t(
            "ryNet уже подключён в другом сеансе Windows или в терминале: сначала отключите его там",
            "ryNet is already connected in another Windows session or in a terminal: disconnect it there first",
        )
        .into());
    }
    reset();
    if ipv4_only {
        block_ipv6().map_err(|e| format!("IPv6 block: {e}"))?;
    }
    if !changes.until(Duration::from_secs(5), || online(ipv4_only) || block) {
        return Err(rv_core::lang::t("Нет подключения к сети", "No network connection").into());
    }
    let dns = system_dns();
    let firewall = (!crate::service::served()).then(|| std::thread::spawn(firewall));
    let (adapter, session) = open_adapter(w)?;
    let index = adapter.get_adapter_index().map_err(|e| format!("Wintun: {e}"))?;
    OURS.store(index, Ordering::Relaxed);
    let taken: Vec<_> = addresses(AF_INET)
        .iter()
        .filter(|r| r.InterfaceIndex != index)
        .filter_map(|r| match address_ip(r) {
            Some(IpAddr::V4(ip)) => Some((ip, r.OnLinkPrefixLength)),
            _ => None,
        })
        .collect();
    let v4 = crate::tun_setup::pick_v4(&taken);
    let gw = IpAddr::V4(v4.1);
    let r = (|| -> io::Result<bool> {
        guard_dns(unsafe { adapter.get_luid().Value }).map_err(|e| io::Error::other(format!("DNS guard: {e}")))?;
        await_interface(&changes, AF_INET, index, Duration::from_secs(8))?;
        set_interface(AF_INET, index, mtu)?;
        set_address(index, v4.0.into(), 30)?;
        let ready = || {
            await_interface(&changes, AF_INET6, index, Duration::from_millis(if ipv6_off() { 500 } else { 8_000 }))
                .inspect_err(|e| tracing::warn!("tun: IPv6 is off in Windows, IPv4 only: {e}"))
        };
        let v6 = match crate::tun_setup::ipv6(ipv4_only, block_ipv6, ready, || setup_ipv6(index, mtu)) {
            Err(e) if block && !ipv4_only => {
                tracing::warn!("kill switch: {e}");
                false
            }
            r => r?,
        };
        if let Err(e) = set_dns(index, gw) {
            tracing::warn!("tun dns: {e}");
        }
        for net in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(128, 0, 0, 0)] {
            add_route((net.into(), 1), index, gw, 0)?;
        }
        for r in routes(AF_INET).iter().filter(|r| r.InterfaceIndex == index) {
            let net = route_net(r).map(|r| r.0);
            if net == Some((Ipv4Addr::new(224, 0, 0, 0).into(), 4)) || net == Some((Ipv4Addr::BROADCAST.into(), 32)) {
                unsafe { DeleteIpForwardEntry2(r) };
            }
        }
        route_dns(index, v4.1, &dns);
        let mut last = None;
        let bound = changes.until(Duration::from_secs(8), || {
            last = std::net::TcpListener::bind((v4.0, 0))
                .and_then(|_| if block || !v6 { Ok(()) } else { std::net::TcpListener::bind((V6.0, 0)).map(drop) })
                .err();
            last.is_none()
        });
        match last.filter(|_| !bound) {
            Some(e) => Err(io::Error::other(format!("{} {}: {e}", rv_core::lang::t("адрес", "address"), v4.0))),
            None => Ok(v6),
        }
    })();
    let _ = firewall.map(|f| f.join());
    let v6 = r.map_err(|e| {
        let _ = session.shutdown();
        OURS.store(0, Ordering::Relaxed);
        ADAPTER.lock().unwrap_or_else(|e| e.into_inner()).take();
        e.to_string()
    })?;
    if v6 {
        release_ipv6_block();
    }
    if !block {
        let mut rule = NRPT.lock().unwrap_or_else(|e| e.into_inner());
        *rule = Some(v4.1);
        match nrpt::add(v4.1) {
            Ok(()) => tracing::info!("dns rule: all names go to {gw}"),
            Err(e) => tracing::warn!("dns rule: {e}"),
        }
    }
    tracing::info!(
        "tun {NAME} up (if {index}), {}, mtu {mtu}, dns {dns:?}, phys v4 {} v6 {}",
        v4.0,
        PHYS_V4.load(Ordering::Relaxed),
        PHYS_V6.load(Ordering::Relaxed)
    );
    Ok(Tunnel { session, v4, v6 })
}

pub async fn config(
    mtu: usize,
    kill_switch: bool,
    ipv4_only: bool,
    network: tokio::sync::watch::Receiver<u64>,
) -> Result<rv_tun::Config, String> {
    IPV4_ONLY.store(ipv4_only, Ordering::Relaxed);
    let Tunnel { session, v4, v6 } =
        match tokio::task::spawn_blocking(move || bring_up(mtu, false, ipv4_only)).await.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(tunnel) => tunnel,
            Err(error) => {
                reset();
                if !kill_switch {
                    release_dns_guard();
                    release_ipv6_block();
                }
                return Err(error);
            }
        };
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    let stop = Arc::new(tokio::sync::Notify::new());
    let (s, halt, rt) = (session.clone(), stop.clone(), tokio::runtime::Handle::current());
    let reader = std::thread::Builder::new()
        .name("wintun-rx".into())
        .spawn(move || {
            while let Ok(p) = s.receive_blocking() {
                let sent = match tx.try_send(p.bytes().to_vec()) {
                    Err(TrySendError::Full(p)) => rt.block_on(async {
                        tokio::select! {
                            r = tx.send(p) => r.is_ok(),
                            _ = halt.notified() => false,
                        }
                    }),
                    r => r.is_ok(),
                };
                if !sent {
                    break;
                }
            }
        })
        .map_err(|e| {
            let _ = session.shutdown();
            reset();
            if !kill_switch {
                release_dns_guard();
                release_ipv6_block();
            }
            e.to_string()
        })?;
    let s = Arc::downgrade(&session);
    let send = Box::new(move |pkt: &[u8]| {
        if let Ok(len) = u16::try_from(pkt.len())
            && let Some(s) = s.upgrade()
            && let Ok(mut p) = s.allocate_send_packet(len)
        {
            p.bytes_mut().copy_from_slice(pkt);
            s.send_packet(p);
        }
    });
    *STATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Up { session, reader: Some(reader), stop });
    Ok(rv_tun::Config {
        device: rv_tun::Device { rx, send },
        mtu,
        v4: Some(v4),
        v6: v6.then_some(V6),
        network,
        stack: rv_tun::Stack::System,
    })
}

pub fn block() -> Result<(), String> {
    let session = bring_up(1500, true, IPV4_ONLY.load(Ordering::Relaxed))?.session;
    let s = session.clone();
    let reader = std::thread::Builder::new()
        .name("wintun-block".into())
        .spawn(move || while s.receive_blocking().is_ok() {})
        .map_err(|e| e.to_string())?;
    *STATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Up { session, reader: Some(reader), stop: Default::default() });
    Ok(())
}

pub fn down() {
    reset();
    release_dns_guard();
    release_ipv6_block();
}

fn reset() {
    if busy_elsewhere() {
        return;
    }
    nrpt_remove();
    capture(&[]);
    let mut want = DIRECT.lock().unwrap_or_else(|e| e.into_inner());
    want.clear();
    sync_direct(&want);
    drop(want);
    let up = STATE.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut up) = up {
        let _ = up.session.shutdown();
        up.stop.notify_one();
        if let Some(r) = up.reader.take() {
            let _ = r.join();
        }
        drop(up);
    }
    let index = OURS.swap(0, Ordering::Relaxed);
    if index != 0 {
        clear_interface(index);
    }
}
