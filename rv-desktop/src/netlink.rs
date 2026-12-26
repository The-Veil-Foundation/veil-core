use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{c_int, c_ushort};

const NFTA_TABLE_NAME: u16 = 1;
const NLMSGERR_ATTR_MSG: u16 = 1;

pub struct Msg {
    what: String,
    bytes: Vec<u8>,
}

impl Msg {
    pub fn new(what: impl Into<String>, kind: u16, flags: c_int, head: &[u8]) -> Self {
        let mut bytes = vec![0; 16];
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&((flags | libc::NLM_F_REQUEST) as u16).to_ne_bytes());
        Self { what: what.into(), bytes }.add(head)
    }

    fn add(mut self, data: &[u8]) -> Self {
        self.bytes.extend_from_slice(data);
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
        let len = self.bytes.len() as u32;
        self.bytes[..4].copy_from_slice(&len.to_ne_bytes());
        self
    }

    pub fn put(self, kind: c_ushort, data: &[u8]) -> Self {
        self.add(&[&(4 + data.len() as u16).to_ne_bytes(), &kind.to_ne_bytes(), data].concat())
    }

    pub fn num(self, kind: c_ushort, n: u32) -> Self {
        self.put(kind, &n.to_ne_bytes())
    }

    pub fn ip(self, kind: c_ushort, a: IpAddr) -> Self {
        match a {
            IpAddr::V4(a) => self.put(kind, &a.octets()),
            IpAddr::V6(a) => self.put(kind, &a.octets()),
        }
    }

    pub fn run(self) -> io::Result<()> {
        self.ask(libc::NETLINK_ROUTE, |_| ())
    }

    pub fn dump(self, each: impl FnMut(&[u8])) -> io::Result<()> {
        self.ask(libc::NETLINK_ROUTE, each)
    }

    fn ask(self, protocol: c_int, mut each: impl FnMut(&[u8])) -> io::Result<()> {
        let mut talk = || {
            let fd = open(protocol, 0)?;
            let on = 1;
            unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_EXT_ACK, (&raw const on).cast(), 4) };
            send(&fd, &self.bytes)?;
            let mut buf = vec![0u8; 32768];
            loop {
                let n = recv(&fd, &mut buf, 0)?;
                for (kind, body) in messages(&buf[..n]) {
                    match i32::from(kind) {
                        libc::NLMSG_DONE | libc::NLMSG_ERROR => return verdict(body),
                        _ => each(body),
                    }
                }
            }
        };
        talk().map_err(|e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", self.what)))
    }
}

fn verdict(body: &[u8]) -> io::Result<()> {
    let word = |at: usize| body.get(at..at + 4).map(|b| i32::from_ne_bytes(b.try_into().unwrap()));
    let e = match word(0) {
        Some(0) => return Ok(()),
        Some(e) => io::Error::from_raw_os_error(-e),
        None => return Err(io::ErrorKind::InvalidData.into()),
    };
    let sent = word(4).unwrap_or(0) as usize;
    let why = attributes(body.get(4 + sent.next_multiple_of(4)..).unwrap_or_default()).find(|(kind, _)| *kind == NLMSGERR_ATTR_MSG);
    match why {
        Some((_, why)) => Err(io::Error::new(e.kind(), format!("{e}, {}", String::from_utf8_lossy(why).trim_end_matches('\0')))),
        None => Err(e),
    }
}

fn nft(kind: c_int, table: &str) -> Msg {
    let kind = (libc::NFNL_SUBSYS_NFTABLES << 8 | kind) as u16;
    let name = [table.as_bytes(), b"\0"].concat();
    Msg::new(format!("nft table {table}"), kind, libc::NLM_F_ACK, &[libc::NFPROTO_INET as u8, 0, 0, 0]).put(NFTA_TABLE_NAME, &name)
}

pub fn nft_exists(table: &str) -> bool {
    nft(libc::NFT_MSG_GETTABLE, table).ask(libc::NETLINK_NETFILTER, |_| ()).is_ok()
}

pub fn nft_delete(table: &str) -> io::Result<()> {
    let edge = |kind: c_int| Msg::new("", kind as u16, 0, &[0, 0, 0, libc::NFNL_SUBSYS_NFTABLES as u8]).bytes;
    let mut m = nft(libc::NFT_MSG_DELTABLE, table);
    m.bytes = [edge(libc::NFNL_MSG_BATCH_BEGIN), m.bytes, edge(libc::NFNL_MSG_BATCH_END)].concat();
    m.ask(libc::NETLINK_NETFILTER, |_| ())
}

pub fn open(protocol: c_int, groups: u32) -> io::Result<OwnedFd> {
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = groups;
        let len = std::mem::size_of_val(&addr) as libc::socklen_t;
        if libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_nl).cast(), len) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

fn send(fd: &OwnedFd, b: &[u8]) -> io::Result<()> {
    if unsafe { libc::send(fd.as_raw_fd(), b.as_ptr().cast(), b.len(), 0) } != b.len() as isize {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn recv(fd: &OwnedFd, buf: &mut [u8], flags: c_int) -> io::Result<usize> {
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), flags) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub link: u32,
    pub via: Vec<u8>,
    pub src: Vec<u8>,
}

pub fn lookup(ask: &OwnedFd, to: &[u8], mark: u32) -> Option<Route> {
    let family = if to.len() == 4 { libc::AF_INET } else { libc::AF_INET6 } as u8;
    let m = Msg::new("", libc::RTM_GETROUTE, 0, &[family, to.len() as u8 * 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    send(ask, &m.put(libc::RTA_DST, to).num(libc::RTA_MARK, mark).bytes).ok()?;
    let mut buf = [0u8; 4096];
    let n = recv(ask, &mut buf, 0).ok()?;
    let (_, body) = messages(&buf[..n]).find(|(kind, _)| *kind == libc::RTM_NEWROUTE)?;
    if *body.get(7)? != libc::RTN_UNICAST {
        return None;
    }
    let mut r = Route { link: 0, via: Vec::new(), src: Vec::new() };
    for (kind, data) in attributes(body.get(12..)?) {
        match kind {
            libc::RTA_OIF => r.link = u32::from_ne_bytes(data.try_into().ok()?),
            libc::RTA_GATEWAY | libc::RTA_VIA => r.via = data.to_vec(),
            libc::RTA_PREFSRC => r.src = data.to_vec(),
            _ => {}
        }
    }
    (r.link != 0).then_some(r)
}

pub fn messages(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = u32::from_ne_bytes(b.get(..4)?.try_into().ok()?) as usize;
        let kind = u16::from_ne_bytes(b.get(4..6)?.try_into().ok()?);
        let body = b.get(16..len)?;
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, body))
    })
}

pub fn attributes(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes(b.get(..2)?.try_into().ok()?));
        let kind = u16::from_ne_bytes(b.get(2..4)?.try_into().ok()?);
        let data = b.get(4..len)?;
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, data))
    })
}

pub fn number(attrs: &[u8], kind: c_ushort) -> Option<u32> {
    attributes(attrs).find(|(k, _)| *k == kind).and_then(|(_, d)| d.try_into().ok()).map(u32::from_ne_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(e: i32, sent: usize, tail: &[(u16, &[u8])]) -> Vec<u8> {
        let mut b = Msg { what: String::new(), bytes: vec![0; 24] };
        b.bytes[..4].copy_from_slice(&e.to_ne_bytes());
        b.bytes[4..8].copy_from_slice(&(sent as u32).to_ne_bytes());
        b.bytes.resize(4 + sent.next_multiple_of(4), 7);
        b.bytes = [&[0; 4][..], &b.bytes].concat();
        for (kind, data) in tail {
            b = b.put(*kind, data);
        }
        b.bytes.split_off(4)
    }

    #[test]
    fn verdict_reads_the_code_and_the_words_of_the_kernel() {
        assert!(verdict(&reply(0, 20, &[])).is_ok());
        let e = verdict(&reply(-libc::ENOENT, 30, &[])).unwrap_err();
        assert_eq!((e.kind(), e.raw_os_error()), (io::ErrorKind::NotFound, Some(libc::ENOENT)));
        let why = [(2, &[1, 0, 0, 0][..]), (NLMSGERR_ATTR_MSG, b"Nexthop device is not up\0")];
        let e = verdict(&reply(-libc::EEXIST, 41, &why)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert!(e.to_string().ends_with(", Nexthop device is not up"), "{e}");
        assert_eq!(verdict(&[0, 0]).unwrap_err().kind(), io::ErrorKind::InvalidData);
        for cut in 4..60 {
            let whole = reply(-libc::EPERM, 41, &why);
            assert_eq!(verdict(&whole[..cut.min(whole.len())]).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn message_attributes_are_padded_and_counted() {
        let m = Msg::new("", libc::RTM_NEWRULE, libc::NLM_F_ACK, &[2; 12]).put(3, b"lo\0").num(6, 7590).ip(1, "10.0.0.1".parse().unwrap());
        assert_eq!(m.bytes.len() % 4, 0);
        let (kind, body) = messages(&m.bytes).next().unwrap();
        assert_eq!((kind, messages(&m.bytes).count()), (libc::RTM_NEWRULE, 1));
        assert_eq!(body[..12], [2; 12]);
        assert_eq!(attributes(&body[12..]).collect::<Vec<_>>(), [(3, &b"lo\0"[..]), (6, &7590u32.to_ne_bytes()), (1, &[10, 0, 0, 1])]);
        assert_eq!((number(&body[12..], 6), number(&body[12..], 3), number(&body[12..], 9)), (Some(7590), None, None));
    }

    #[test]
    #[ignore = "нужен unshare -rn"]
    fn refusals_of_the_kernel_are_told() {
        let lo = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        let route = |to: &[u8]| {
            let head = [libc::AF_INET as u8, 32, 0, 0, libc::RT_TABLE_MAIN, 3, libc::RT_SCOPE_LINK, libc::RTN_UNICAST, 0, 0, 0, 0];
            Msg::new("route add", libc::RTM_NEWROUTE, libc::NLM_F_ACK | libc::NLM_F_CREATE, &head)
                .put(libc::RTA_DST, to)
                .num(libc::RTA_OIF, lo)
        };
        let e = route(&[192, 0, 2, 1]).run().unwrap_err();
        assert!(e.to_string().starts_with("route add: ") && e.to_string().contains("not up"), "{e}");
        assert!(!nft_exists("rynet") && nft_delete("rynet").unwrap_err().kind() == io::ErrorKind::NotFound);
        assert!(std::process::Command::new("nft").args(["add", "table", "inet", "rynet"]).status().unwrap().success());
        assert!(nft_exists("rynet") && !nft_exists("other"));
        nft_delete("rynet").unwrap();
        assert!(!nft_exists("rynet"));
    }
}
