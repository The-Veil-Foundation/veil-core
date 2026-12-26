use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::netlink::{Route, lookup, messages, open, recv};
use crate::tun;

const QUIET_MS: i64 = 1000;
const LONGEST_MS: i64 = 5000;
const LATE_DNS_MS: i64 = 5000;

const GROUPS: u32 = (libc::RTMGRP_LINK
    | libc::RTMGRP_IPV4_IFADDR
    | libc::RTMGRP_IPV6_IFADDR
    | libc::RTMGRP_IPV4_ROUTE
    | libc::RTMGRP_IPV6_ROUTE
    | libc::RTMGRP_IPV4_RULE) as u32
    | 1 << (libc::RTNLGRP_IPV6_RULE - 1);

const PROBE_V4: [u8; 4] = [1, 1, 1, 1];
const PROBE_V6: [u8; 16] = [0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Net {
    route: Option<Route>,
    dns: Vec<IpAddr>,
}

impl Net {
    fn now(ask: &OwnedFd) -> Self {
        let mut dns = tun::system_dns();
        dns.sort();
        Self { route: route(ask), dns }
    }

    fn key(&self) -> (Option<&Route>, Vec<&IpAddr>) {
        let v4 = self.dns.iter().any(IpAddr::is_ipv4);
        (self.route.as_ref(), self.dns.iter().filter(|a| a.is_ipv4() == v4).collect())
    }
}

pub fn start(on_change: Box<dyn Fn(bool) + Send>) {
    let _ = std::thread::Builder::new().name("netwatch".into()).spawn(move || {
        if let Err(e) = watch(&*on_change) {
            tracing::warn!("network watch: {e}");
        }
    });
}

fn watch(on_change: &dyn Fn(bool)) -> io::Result<()> {
    let events = open(libc::NETLINK_ROUTE, GROUPS)?;
    let ask = open(libc::NETLINK_ROUTE, 0)?;
    let mut last = Net::now(&ask);
    let mut online = last.route.is_some();
    if !online {
        on_change(false);
    }
    let (mut first, mut due, mut gone) = (None, None, None);
    let (mut away, mut rules) = (0, false);
    loop {
        let left = due.map(|d: i64| d - clock());
        if left.is_none_or(|ms| ms > 0)
            && let Some(removed) = wait(&events, left)?
        {
            let now = clock();
            rules |= removed;
            due = Some((now + QUIET_MS).min(*first.get_or_insert(now) + LONGEST_MS));
            if route(&ask).is_none() {
                gone.get_or_insert(now);
            } else if let Some(since) = gone.take() {
                away = away.max(now - since);
            }
            continue;
        }
        (first, due) = (None, None);
        let net = Net::now(&ask);
        if std::mem::take(&mut rules) || net != last {
            tun::refresh();
            if tun::lost() {
                on_change(true);
            }
        }
        if net.route.is_none() {
            if std::mem::take(&mut online) {
                on_change(false);
            }
            continue;
        }
        if !online || away >= QUIET_MS || net.key() != last.key() {
            on_change(true);
            due = Some(clock() + LATE_DNS_MS);
        }
        (online, away, last) = (true, 0, net);
    }
}

fn clock() -> i64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    t.tv_sec * 1000 + t.tv_nsec / 1_000_000
}

fn wait(fd: &OwnedFd, timeout: Option<i64>) -> io::Result<Option<bool>> {
    let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    if unsafe { libc::poll(&mut p, 1, timeout.map_or(-1, |t| t as i32)) } < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted { Ok(Some(false)) } else { Err(e) };
    }
    if p.revents == 0 {
        return Ok(None);
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    let mut removed = false;
    let mut buf = [0u8; 32768];
    loop {
        match recv(fd, &mut buf, libc::MSG_DONTWAIT) {
            Ok(n) => removed |= messages(&buf[..n]).any(|(kind, body)| kind == libc::RTM_DELRULE || own_link_down(kind, body)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Some(removed)),
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => removed = true,
            Err(e) => return Err(e),
        }
    }
}

fn own_link_down(kind: u16, body: &[u8]) -> bool {
    let word = |i: usize| body.get(i..i + 4).and_then(|b| b.try_into().ok()).map_or(0, u32::from_ne_bytes);
    kind == libc::RTM_DELLINK || kind == libc::RTM_NEWLINK && word(8) & libc::IFF_UP as u32 == 0 && word(4) == tun::link()
}

fn route(ask: &OwnedFd) -> Option<Route> {
    let way = |to: &[u8]| lookup(ask, to, tun::MARK).filter(|r| r.link != tun::link());
    way(&PROBE_V4).or_else(|| way(&PROBE_V6).map(|r| Route { src: Vec::new(), ..r }))
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::mpsc::{Receiver, channel};
    use std::time::Duration;

    use super::*;

    fn ip(args: &str) {
        assert!(Command::new("ip").args(args.split(' ')).status().unwrap().success(), "ip {args}");
    }

    fn phys(name: &str, net: &str) {
        ip(&format!("link add {name} type dummy"));
        ip(&format!("link set {name} up"));
        ip(&format!("addr add {net}.2/24 dev {name}"));
        ip(&format!("route add default via {net}.1"));
    }

    fn fired(rx: &Receiver<()>, ms: u64) -> usize {
        std::thread::sleep(Duration::from_millis(ms));
        rx.try_iter().count()
    }

    #[test]
    #[ignore = "нужен unshare -rnm"]
    fn only_a_new_way_out_counts_as_a_change() {
        assert!(tun::capable() && !std::path::Path::new("/sys/class/net/phys0").exists());
        ip("link set lo up");
        phys("phys0", "192.0.2");
        let (tx, rx) = channel();
        start(Box::new(move |online| {
            if online {
                tx.send(()).unwrap()
            }
        }));
        assert_eq!(fired(&rx, 500), 0);

        let fd = tun::up(1500, true, false).unwrap();
        tun::direct(&[("100.64.0.0".parse().unwrap(), 10)]);
        ip("link add br0 type dummy");
        ip("link set br0 up");
        ip("addr add 172.17.0.1/16 dev br0");
        assert_eq!(fired(&rx, 2500), 0, "свой tun и чужой мост");

        ip("route del default");
        ip("route add default via 192.0.2.1");
        assert_eq!(fired(&rx, 2500), 0, "маршрут мигнул");

        ip("link del phys0");
        assert_eq!(fired(&rx, 2500), 0, "сети нет");
        phys("phys0", "192.0.2");
        assert_eq!(fired(&rx, 2500), 1, "та же сеть вернулась");

        ip("link del phys0");
        phys("phys1", "198.51.100");
        assert_eq!(fired(&rx, 2500), 1, "другая сеть");

        for i in 0..70 {
            ip(&format!("addr add 172.17.1.{i}/32 dev br0"));
            std::thread::sleep(Duration::from_millis(100));
            if i == 10 {
                ip("link del phys1");
                phys("phys0", "192.0.2");
            }
        }
        assert_eq!(fired(&rx, 0), 1, "сеть сменилась среди шума");
        assert_eq!(fired(&rx, 2500), 0);

        for pref in ["7590", "7590", "7610"] {
            ip(&format!("rule del pref {pref}"));
        }
        assert_eq!(fired(&rx, 2500), 0);
        let rules = String::from_utf8(Command::new("ip").args(["rule", "show"]).output().unwrap().stdout).unwrap();
        assert_eq!((rules.matches("7590:").count(), rules.matches("7610:").count()), (2, 1), "{rules}");

        unsafe { libc::close(fd) };
        tun::down();
        assert_eq!(fired(&rx, 2500), 0);
    }

    #[test]
    #[ignore = "нужен unshare -rnm"]
    fn ipv6_only_network_is_seen() {
        let ask = open(libc::NETLINK_ROUTE, 0).unwrap();
        ip("link set lo up");
        assert_eq!(route(&ask), None);
        ip("link add phys0 type dummy");
        ip("link set phys0 up");
        ip("-6 addr add 2001:db8::2/64 dev phys0 nodad");
        ip("-6 route add default via 2001:db8::1");
        let six = route(&ask).unwrap();
        assert_eq!((six.via.len(), six.src.len()), (16, 0));
        ip("addr add 192.0.2.2/24 dev phys0");
        ip("route add default via 192.0.2.1");
        let four = route(&ask).unwrap();
        assert_eq!((four.via, four.src), (vec![192, 0, 2, 1], vec![192, 0, 2, 2]));
    }
}
