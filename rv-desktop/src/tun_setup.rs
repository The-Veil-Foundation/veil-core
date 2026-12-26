use std::io;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AdapterError {
    Exists,
    QueryTimeout,
    Session,
    Setup,
    Other,
}

impl AdapterError {
    pub fn tries(self) -> u32 {
        match self {
            AdapterError::Exists | AdapterError::QueryTimeout => ADAPTER_TRIES,
            AdapterError::Session => 5,
            AdapterError::Setup | AdapterError::Other => 2,
        }
    }
}

pub fn classify(why: &str) -> AdapterError {
    let w = why.to_lowercase();
    let has = |codes: &[&str]| codes.iter().any(|c| w.contains(c));
    if has(&["wintunstartsession failed"]) {
        AdapterError::Session
    } else if has(&["0xb7", "0x000000b7", "already exists", "уже существует"]) {
        AdapterError::Exists
    } else if has(&["0x102", "0x00000102", "timed out", "истекло"]) {
        AdapterError::QueryTimeout
    } else if has(&["c00002f0", "c0000035", "c0000490", "failed to setup adapter"]) {
        AdapterError::Setup
    } else {
        AdapterError::Other
    }
}

pub fn expected(wintun: &str) -> bool {
    wintun.starts_with("Failed to find matching adapter name")
        || (wintun.contains("0xE000020B")
            && (wintun.starts_with("Failed to remove adapter when closing") || wintun.starts_with("Failed to remove orphaned adapter")))
}

pub const NRPT_COMMENT: &str = "ryNet";
pub const REG_SZ: u32 = 1;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect()
}

pub fn nrpt_rule(server: Ipv4Addr) -> [(&'static str, u32, Vec<u8>); 5] {
    [
        ("Comment", REG_SZ, utf16(NRPT_COMMENT)),
        ("Version", REG_DWORD, 2u32.to_le_bytes().to_vec()),
        ("Name", REG_MULTI_SZ, utf16(".\0")),
        ("GenericDNSServers", REG_SZ, utf16(&server.to_string())),
        ("ConfigOptions", REG_DWORD, 8u32.to_le_bytes().to_vec()),
    ]
}

pub fn usable_dns(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !v.is_loopback() && !v.is_unspecified(),
        IpAddr::V6(v) => !v.is_loopback() && !v.is_unspecified() && !matches!(v.segments()[0] & 0xffc0, 0xfe80 | 0xfec0),
    }
}

pub fn pick_v4(taken: &[(Ipv4Addr, u8)]) -> (Ipv4Addr, Ipv4Addr) {
    let free = |a: Ipv4Addr| {
        !taken.iter().any(|&(ip, len)| {
            let mask = u32::MAX.checked_shl(32 - u32::from(len.min(30))).unwrap_or(0);
            u32::from(ip) & mask == u32::from(a) & mask
        })
    };
    let nets = [Ipv4Addr::new(172, 19, 0, 1), Ipv4Addr::new(172, 19, 77, 1), Ipv4Addr::new(172, 29, 77, 1), Ipv4Addr::new(10, 219, 77, 1)];
    let a = nets.into_iter().find(|&a| free(a)).unwrap_or(nets[0]);
    (a, Ipv4Addr::from(u32::from(a) + 1))
}

const SLOTS: u32 = 4;

pub fn slot_name(base: &str, slot: u32) -> String {
    if slot == 0 { base.to_string() } else { format!("{base} {}", slot + 1) }
}

pub fn free_slot(base: &str, taken: &[(String, bool)]) -> u32 {
    (0..SLOTS).find(|&s| !taken.iter().any(|(n, _)| *n == slot_name(base, s))).unwrap_or(0)
}

pub fn firewall_allows(rule: &str, name: &str, exe: &str) -> bool {
    let has = |k: &str, v: &str| rule.split('|').any(|f| f.split_once('=').is_some_and(|(a, b)| a == k && b.eq_ignore_ascii_case(v)));
    has("Name", name)
        && has("App", exe)
        && has("Action", "Allow")
        && has("Active", "TRUE")
        && has("Dir", "In")
        && !rule.split('|').any(|f| f.starts_with("Profile="))
}

pub fn ipv6(
    ipv4_only: bool,
    block: impl FnOnce() -> io::Result<()>,
    ready: impl FnOnce() -> io::Result<()>,
    setup: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    if ipv4_only || ready().is_err() {
        block()?;
        Ok(false)
    } else {
        setup()?;
        Ok(true)
    }
}

pub const ADAPTER_TRIES: u32 = 10;

pub fn retry_pause(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_millis((250u64 << attempt.min(3)).min(2000))
}

pub fn ready(mut check: impl FnMut() -> io::Result<()>, mut more: impl FnMut() -> bool) -> io::Result<()> {
    loop {
        match check() {
            Err(e) if matches!(e.raw_os_error(), Some(2 | 1168)) => {
                if !more() {
                    return Err(e);
                }
            }
            r => return r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wintun_failures_are_told_apart() {
        let session = "WintunStartSession failed\nFailed to connect to adapter interface \\\\?\\SWD#Wintun#{6D3C}: Не удается найти указанный файл. (Code 0x00000002)\nFailed to open adapter device object";
        assert_eq!(classify(session), AdapterError::Session);
        assert!(classify(session).tries() > 2);
        assert_eq!(
            classify("Failed to create adapter\nНевозможно создать файл, так как он уже существует. (Code 0x000000B7)"),
            AdapterError::Exists
        );
        assert_eq!(classify("Failed to query adapter: (Code 0x00000102)"), AdapterError::QueryTimeout);
        assert_eq!(classify("Failed to setup adapter (problem code: 0x34, ntstatus: 0xC00002F0)"), AdapterError::Setup);
        assert_eq!(classify("Failed to create adapter"), AdapterError::Other);
    }

    #[test]
    fn ordinary_wintun_messages_are_not_errors() {
        assert!(expected("Failed to find matching adapter name: Элемент не найден. (Code 0x00000490)"));
        assert!(expected("Failed to find matching adapter name: Element not found. (Code 0x00000490)"));
        assert!(expected(
            "Failed to remove adapter when closing: В дереве устройств отсутствует копия данного устройства. (Code 0xE000020B)"
        ));
        assert!(expected(
            "Failed to remove orphaned adapter \"ryNet\": The device instance does not exist in the hardware tree. (Code 0xE000020B)"
        ));
        assert!(!expected("Failed to remove adapter when closing: Access is denied. (Code 0x00000005)"));
        assert!(!expected("Failed to open adapter device object"));
        assert!(!expected("Failed to connect to adapter interface: Не удается найти указанный файл. (Code 0x00000002)"));
    }

    #[test]
    fn nrpt_rule_sends_every_name_to_the_tunnel() {
        let rule = nrpt_rule(Ipv4Addr::new(172, 19, 0, 2));
        let get = |n: &str| rule.iter().find(|r| r.0 == n).map(|r| (r.1, r.2.clone())).unwrap();
        assert_eq!(get("Name"), (REG_MULTI_SZ, vec![b'.', 0, 0, 0, 0, 0]));
        assert_eq!(get("ConfigOptions"), (REG_DWORD, vec![8, 0, 0, 0]));
        assert_eq!(get("Version"), (REG_DWORD, vec![2, 0, 0, 0]));
        assert_eq!(get("GenericDNSServers").1.len(), ("172.19.0.2".len() + 1) * 2);
        assert_eq!(get("Comment"), (REG_SZ, b"r\0y\0N\0e\0t\0\0\0".to_vec()));
        assert_eq!(rule[0].0, "Comment", "a half-written rule must stay recognizable");
    }

    #[test]
    fn placeholder_and_unreachable_dns_is_dropped() {
        let ok = |s: &str| usable_dns(&s.parse().unwrap());
        for bad in ["fec0:0:0:ffff::1", "fec0:0:0:ffff::3", "fe80::1", "::1", "::", "127.0.0.1", "0.0.0.0"] {
            assert!(!ok(bad), "{bad}");
        }
        for good in ["192.168.1.1", "fd1d:f866:5ea5::1", "2001:4860:4860::8888", "10.0.75.1"] {
            assert!(ok(good), "{good}");
        }
    }

    #[test]
    fn tunnel_address_avoids_networks_in_use() {
        let a = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(pick_v4(&[]), (a("172.19.0.1"), a("172.19.0.2")));
        assert_eq!(pick_v4(&[(a("192.168.1.5"), 24), (a("172.18.0.1"), 30)]), (a("172.19.0.1"), a("172.19.0.2")));
        assert_eq!(pick_v4(&[(a("172.19.0.1"), 20)]), (a("172.19.77.1"), a("172.19.77.2")));
        assert_eq!(pick_v4(&[(a("172.19.0.1"), 32)]), (a("172.19.77.1"), a("172.19.77.2")));
        assert_eq!(pick_v4(&[(a("172.19.3.4"), 16)]), (a("172.29.77.1"), a("172.29.77.2")));
        assert_eq!(pick_v4(&[(a("172.16.0.9"), 12)]), (a("10.219.77.1"), a("10.219.77.2")));
        assert_eq!(pick_v4(&[(a("172.16.0.9"), 12), (a("10.1.2.3"), 8)]), (a("172.19.0.1"), a("172.19.0.2")));
    }

    #[test]
    fn a_second_core_takes_its_own_adapter() {
        let taken = |l: &[&str]| l.iter().map(|n| (n.to_string(), false)).collect::<Vec<_>>();
        assert_eq!(free_slot("ryNet", &[]), 0);
        assert_eq!(free_slot("ryNet", &taken(&["ryNet"])), 1);
        assert_eq!(free_slot("ryNet", &taken(&["ryNet 2"])), 0);
        assert_eq!(free_slot("ryNet", &taken(&["ryNet", "ryNet 2"])), 2);
        assert_eq!((slot_name("ryNet", 0), slot_name("ryNet", 1)), ("ryNet".into(), "ryNet 2".into()));
    }

    #[test]
    fn firewall_rule_is_recognized() {
        let exe = "C:\\Program Files\\ryNet\\rynet-core.exe";
        let rule = "v2.33|Action=Allow|Active=TRUE|Dir=In|App=C:\\Program Files\\ryNet\\rynet-core.exe|Name=ryNet core|";
        assert!(firewall_allows(rule, "ryNet core", exe));
        assert!(!firewall_allows(rule, "ryNet core", "C:\\other\\rynet-core.exe"));
        assert!(!firewall_allows(&rule.replace("Active=TRUE", "Active=FALSE"), "ryNet core", exe));
        assert!(!firewall_allows(&rule.replace("Dir=In", "Dir=Out"), "ryNet core", exe));
        assert!(!firewall_allows(&rule.replace("Dir=In|", "Dir=In|Profile=Public|"), "ryNet core", exe));
    }
    #[test]
    fn interface_registration_is_bounded() {
        let run = |good: u32, code: i32| {
            let (mut checks, mut waits) = (0, 0);
            let check = || {
                checks += 1;
                if checks < good { Err(io::Error::from_raw_os_error(code)) } else { Ok(()) }
            };
            let more = || {
                waits += 1;
                waits < 80
            };
            (ready(check, more).is_ok(), checks, waits)
        };
        assert_eq!(run(4, 1168), (true, 4, 3));
        assert_eq!(run(u32::MAX, 1168), (false, 80, 80));
        assert_eq!(run(u32::MAX, 5), (false, 1, 0));
    }
    #[test]
    fn adapter_tries_outlast_a_device_being_removed() {
        let total: std::time::Duration = (0..ADAPTER_TRIES - 1).map(retry_pause).sum();
        assert!(total >= std::time::Duration::from_secs(12), "{total:?}");
        assert!(total <= std::time::Duration::from_secs(20), "{total:?}");
        assert_eq!(retry_pause(0), std::time::Duration::from_millis(250));
        assert_eq!(retry_pause(9), std::time::Duration::from_secs(2));
    }

    #[test]
    fn ipv4_only_requires_working_ipv6_block() {
        let never = || panic!("IPv6 must not be configured");
        let denied = || Err(io::ErrorKind::PermissionDenied.into());
        assert!(!ipv6(true, || Ok(()), || Ok(()), never).unwrap());
        assert!(ipv6(true, denied, || Ok(()), never).is_err());
        assert!(ipv6(false, || panic!("not IPv4-only"), || Ok(()), || Ok(())).unwrap());
        assert!(ipv6(false, || Ok(()), || Ok(()), || Err(io::ErrorKind::NotFound.into())).is_err());
    }

    #[test]
    fn missing_ipv6_is_blocked_and_does_not_stop_the_tunnel() {
        let never = || panic!("IPv6 must not be configured");
        let missing = || Err(io::Error::from_raw_os_error(1168));
        assert!(!ipv6(false, || Ok(()), missing, never).unwrap());
        assert!(ipv6(false, || Err(io::ErrorKind::PermissionDenied.into()), missing, never).is_err());
    }
}
