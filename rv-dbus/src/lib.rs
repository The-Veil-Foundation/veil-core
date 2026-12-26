#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq)]
pub enum V {
    U8(u8),
    Bool(bool),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    F64(f64),
    Str(String),
    Path(String),
    Sig(String),
    Var(Box<V>),
    Bytes(Vec<u8>),
    List(String, Vec<V>),
    Tuple(Vec<V>),
    Pair(Box<(V, V)>),
}

impl V {
    pub fn str(s: &str) -> V {
        V::Str(s.to_string())
    }

    pub fn var(v: V) -> V {
        V::Var(Box::new(v))
    }

    pub fn options(list: Vec<(&str, V)>) -> V {
        V::List("{sv}".into(), list.into_iter().map(|(k, v)| V::Pair(Box::new((V::str(k), V::var(v))))).collect())
    }

    fn sig(&self) -> String {
        match self {
            V::U8(_) => "y".into(),
            V::Bool(_) => "b".into(),
            V::I32(_) => "i".into(),
            V::U32(_) => "u".into(),
            V::I64(_) => "x".into(),
            V::U64(_) => "t".into(),
            V::F64(_) => "d".into(),
            V::Str(_) => "s".into(),
            V::Path(_) => "o".into(),
            V::Sig(_) => "g".into(),
            V::Var(_) => "v".into(),
            V::Bytes(_) => "ay".into(),
            V::List(of, _) => format!("a{of}"),
            V::Tuple(l) => format!("({})", l.iter().map(V::sig).collect::<String>()),
            V::Pair(p) => format!("{{{}{}}}", p.0.sig(), p.1.sig()),
        }
    }

    pub fn plain(&self) -> &V {
        match self {
            V::Var(v) => v.plain(),
            v => v,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self.plain() {
            V::Str(s) | V::Path(s) => Some(s),
            _ => None,
        }
    }

    pub fn number(&self) -> Option<f64> {
        match self.plain() {
            V::U8(n) => Some(*n as f64),
            V::I32(n) => Some(*n as f64),
            V::U32(n) => Some(*n as f64),
            V::F64(n) => Some(*n),
            _ => None,
        }
    }

    pub fn items(&self) -> &[V] {
        match self.plain() {
            V::List(_, l) | V::Tuple(l) => l,
            _ => &[],
        }
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        self.items().iter().find_map(|v| match v {
            V::Pair(p) if p.0.text() == Some(key) => Some(p.1.plain()),
            _ => None,
        })
    }
}

fn pad(b: &mut Vec<u8>, to: usize) {
    while !b.len().is_multiple_of(to) {
        b.push(0);
    }
}

fn align(sig: &str) -> usize {
    match sig.as_bytes().first() {
        Some(b'y' | b'g' | b'v') => 1,
        Some(b'x' | b't' | b'd' | b'(' | b'{') => 8,
        _ => 4,
    }
}

fn put(b: &mut Vec<u8>, v: &V) {
    match v {
        V::U8(n) => b.push(*n),
        V::Bool(on) => put(b, &V::U32(*on as u32)),
        V::I32(n) => put(b, &V::U32(*n as u32)),
        V::U32(n) => {
            pad(b, 4);
            b.extend(n.to_le_bytes());
        }
        V::I64(n) => put(b, &V::U64(*n as u64)),
        V::U64(n) => {
            pad(b, 8);
            b.extend(n.to_le_bytes());
        }
        V::F64(n) => put(b, &V::U64(n.to_bits())),
        V::Str(s) | V::Path(s) => {
            put(b, &V::U32(s.len() as u32));
            b.extend(s.as_bytes());
            b.push(0);
        }
        V::Sig(s) => {
            b.push(s.len() as u8);
            b.extend(s.as_bytes());
            b.push(0);
        }
        V::Var(v) => {
            put(b, &V::Sig(v.sig()));
            put(b, v);
        }
        V::Bytes(l) => {
            put(b, &V::U32(l.len() as u32));
            b.extend(l);
        }
        V::List(of, l) => {
            put(b, &V::U32(0));
            let at = b.len();
            pad(b, align(of));
            let from = b.len();
            l.iter().for_each(|v| put(b, v));
            let n = (b.len() - from) as u32;
            b[at - 4..at].copy_from_slice(&n.to_le_bytes());
        }
        V::Tuple(l) => {
            pad(b, 8);
            l.iter().for_each(|v| put(b, v));
        }
        V::Pair(p) => {
            pad(b, 8);
            put(b, &p.0);
            put(b, &p.1);
        }
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

fn one(sig: &str) -> Option<usize> {
    let s = sig.as_bytes();
    match s.first()? {
        b'a' => one(&sig[1..]).map(|n| n + 1),
        open @ (b'(' | b'{') => {
            let close = if *open == b'(' { b')' } else { b'}' };
            let mut depth = 0;
            for (i, c) in s.iter().enumerate() {
                if c == open {
                    depth += 1;
                } else if *c == close {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
            }
            None
        }
        _ => Some(1),
    }
}

impl Cursor<'_> {
    fn align(&mut self, to: usize) {
        self.at = self.at.next_multiple_of(to);
    }

    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let out = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(out)
    }

    fn u32(&mut self) -> Option<u32> {
        self.align(4);
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        self.align(8);
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn string(&mut self, n: usize) -> Option<String> {
        let s = String::from_utf8_lossy(self.take(n)?).into_owned();
        self.at += 1;
        Some(s)
    }

    fn all(&mut self, mut sig: &str) -> Option<Vec<V>> {
        let mut out = Vec::new();
        while !sig.is_empty() {
            let n = one(sig)?;
            out.push(self.get(&sig[..n])?);
            sig = &sig[n..];
        }
        Some(out)
    }

    fn get(&mut self, sig: &str) -> Option<V> {
        Some(match sig.as_bytes().first()? {
            b'y' => V::U8(self.take(1)?[0]),
            b'b' => V::Bool(self.u32()? != 0),
            b'n' | b'q' => {
                self.align(2);
                V::I32(i16::from_le_bytes(self.take(2)?.try_into().ok()?) as i32)
            }
            b'i' => V::I32(self.u32()? as i32),
            b'u' | b'h' => V::U32(self.u32()?),
            b'x' => V::I64(self.u64()? as i64),
            b't' => V::U64(self.u64()?),
            b'd' => V::F64(f64::from_bits(self.u64()?)),
            b's' => {
                let n = self.u32()? as usize;
                V::Str(self.string(n)?)
            }
            b'o' => {
                let n = self.u32()? as usize;
                V::Path(self.string(n)?)
            }
            b'g' => {
                let n = self.take(1)?[0] as usize;
                V::Sig(self.string(n)?)
            }
            b'v' => {
                let n = self.take(1)?[0] as usize;
                let s = self.string(n)?;
                V::var(self.get(&s)?)
            }
            b'a' => {
                let of = &sig[1..];
                let n = self.u32()? as usize;
                self.align(align(of));
                let end = self.at + n;
                let mut l = Vec::new();
                while self.at < end {
                    l.push(self.get(of)?);
                }
                V::List(of.into(), l)
            }
            b'(' => {
                self.align(8);
                V::Tuple(self.all(&sig[1..sig.len() - 1])?)
            }
            b'{' => {
                self.align(8);
                let mut l = self.all(&sig[1..sig.len() - 1])?.into_iter();
                V::Pair(Box::new((l.next()?, l.next()?)))
            }
            _ => return None,
        })
    }
}

#[derive(Debug, Default)]
pub struct Msg {
    pub kind: u8,
    pub silent: bool,
    pub serial: u32,
    pub reply: u32,
    pub sender: String,
    pub path: String,
    pub iface: String,
    pub member: String,
    pub error: String,
    pub body: Vec<V>,
}

#[derive(Debug, PartialEq)]
pub struct Error {
    pub name: String,
    pub text: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.name.is_empty() { f.write_str(&self.text) } else { write!(f, "{} ({})", self.text, self.name) }
    }
}

impl std::error::Error for Error {}

pub struct Bus {
    s: UnixStream,
    serial: u32,
    pub name: String,
    waiting: Vec<Msg>,
}

fn address(list: &str) -> Option<UnixStream> {
    for a in list.split(';') {
        let Some(rest) = a.trim().strip_prefix("unix:") else { continue };
        for kv in rest.split(',') {
            let got = match kv.split_once('=') {
                Some(("path", p)) => UnixStream::connect(p).ok(),
                Some(("abstract", n)) => SocketAddr::from_abstract_name(n).ok().and_then(|a| UnixStream::connect_addr(&a).ok()),
                _ => None,
            };
            if got.is_some() {
                return got;
            }
        }
    }
    None
}

fn frame(serial: u32, kind: u8, mut fields: Vec<(u8, V)>, body: &[V]) -> Vec<u8> {
    let mut b = Vec::new();
    body.iter().for_each(|v| put(&mut b, v));
    if !body.is_empty() {
        fields.push((8, V::Sig(body.iter().map(V::sig).collect())));
    }
    let mut m = vec![b'l', kind, 0, 1];
    put(&mut m, &V::U32(b.len() as u32));
    put(&mut m, &V::U32(serial));
    put(&mut m, &V::List("(yv)".into(), fields.into_iter().map(|(k, v)| V::Tuple(vec![V::U8(k), V::var(v)])).collect()));
    pad(&mut m, 8);
    m.extend(b);
    m
}

fn encode(serial: u32, kind: u8, dest: Option<&str>, path: &str, iface: &str, member: &str, body: &[V]) -> Vec<u8> {
    let mut fields = vec![(1, V::Path(path.into())), (2, V::str(iface)), (3, V::str(member))];
    fields.extend(dest.map(|d| (6, V::str(d))));
    frame(serial, kind, fields, body)
}

impl AsRawFd for Bus {
    fn as_raw_fd(&self) -> RawFd {
        self.s.as_raw_fd()
    }
}

impl Bus {
    pub fn session() -> Option<Bus> {
        let set = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
        let s = if set.is_empty() {
            UnixStream::connect(format!("{}/bus", std::env::var("XDG_RUNTIME_DIR").ok()?)).ok()
        } else {
            address(&set)
        };
        Bus::hello(s?, 5000)
    }

    pub fn system() -> Option<Bus> {
        Bus::system_in(5000)
    }

    pub fn system_in(ms: u64) -> Option<Bus> {
        Bus::hello(UnixStream::connect("/run/dbus/system_bus_socket").ok()?, ms)
    }

    fn hello(mut s: UnixStream, ms: u64) -> Option<Bus> {
        s.set_read_timeout(Some(Duration::from_millis(ms))).ok()?;
        let uid = unsafe { libc::getuid() }.to_string();
        let hex: String = uid.bytes().map(|b| format!("{b:02x}")).collect();
        s.write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes()).ok()?;
        let (mut line, mut c) = (Vec::new(), [0u8]);
        while !line.ends_with(b"\r\n") && line.len() < 512 {
            s.read_exact(&mut c).ok()?;
            line.push(c[0]);
        }
        if !line.starts_with(b"OK") {
            return None;
        }
        s.write_all(b"BEGIN\r\n").ok()?;
        let mut bus = Bus { s, serial: 0, name: String::new(), waiting: Vec::new() };
        let own = bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", &[], ms)?;
        bus.name = own.first()?.text()?.to_string();
        Some(bus)
    }

    fn send(&mut self, kind: u8, dest: Option<&str>, path: &str, iface: &str, member: &str, body: &[V]) -> Option<u32> {
        self.serial += 1;
        self.s.write_all(&encode(self.serial, kind, dest, path, iface, member, body)).ok()?;
        Some(self.serial)
    }

    fn read(&mut self) -> std::io::Result<Option<Msg>> {
        let mut head = [0u8; 16];
        self.s.read_exact(&mut head)?;
        let n = |at: usize| u32::from_le_bytes(head[at..at + 4].try_into().unwrap()) as usize;
        let (body, fields) = (n(4), n(12));
        if head[0] != b'l' || body > 8 << 20 || fields > 1 << 20 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let mut rest = vec![0u8; fields.next_multiple_of(8) + body];
        self.s.read_exact(&mut rest)?;
        let mut whole = head.to_vec();
        whole.extend(rest);
        let mut c = Cursor { b: &whole, at: 12 };
        let Some(list) = c.get("a(yv)") else { return Ok(None) };
        let mut m = Msg { kind: head[1], silent: head[2] & 1 != 0, serial: n(8) as u32, ..Default::default() };
        let mut sig = String::new();
        for f in list.items() {
            let V::Tuple(kv) = f else { continue };
            match (&kv[0], kv[1].plain()) {
                (V::U8(1), V::Path(s)) => m.path = s.clone(),
                (V::U8(2), V::Str(s)) => m.iface = s.clone(),
                (V::U8(3), V::Str(s)) => m.member = s.clone(),
                (V::U8(4), V::Str(s)) => m.error = s.clone(),
                (V::U8(5), V::U32(n)) => m.reply = *n,
                (V::U8(7), V::Str(s)) => m.sender = s.clone(),
                (V::U8(8), V::Sig(s)) => sig = s.clone(),
                _ => {}
            }
        }
        let mut c = Cursor { b: &whole[whole.len() - body..], at: 0 };
        m.body = c.all(&sig).unwrap_or_default();
        Ok(Some(m))
    }

    pub fn call(&mut self, dest: &str, path: &str, iface: &str, member: &str, body: &[V], ms: u64) -> Option<Vec<V>> {
        self.ask(dest, path, iface, member, body, ms).ok()
    }

    pub fn ask(&mut self, dest: &str, path: &str, iface: &str, member: &str, body: &[V], ms: u64) -> Result<Vec<V>, Error> {
        let id = self.send(1, Some(dest), path, iface, member, body);
        let m = id.and_then(|id| self.wait(ms, |m| matches!(m.kind, 2 | 3) && m.reply == id));
        match m {
            Some(m) if m.kind == 2 => Ok(m.body),
            Some(m) => Err(Error { text: m.body.first().and_then(V::text).unwrap_or_default().into(), name: m.error }),
            None => Err(Error { name: String::new(), text: "no reply".into() }),
        }
    }

    pub fn post(&mut self, dest: &str, path: &str, iface: &str, member: &str, body: &[V]) -> Option<u32> {
        self.send(1, Some(dest), path, iface, member, body)
    }

    pub fn answer(&mut self, to: &Msg, what: Result<Vec<V>, &str>) -> std::io::Result<()> {
        if to.silent {
            return Ok(());
        }
        self.serial += 1;
        let mut fields = vec![(5, V::U32(to.serial)), (6, V::str(&to.sender))];
        let (kind, body) = match what {
            Ok(body) => (2, body),
            Err(name) => {
                fields.push((4, V::str(name)));
                (3, vec![V::str(&to.member)])
            }
        };
        self.s.write_all(&frame(self.serial, kind, fields, &body))
    }

    pub fn next(&mut self) -> std::io::Result<Msg> {
        self.s.set_read_timeout(None)?;
        loop {
            if let Some(m) = self.read()? {
                return Ok(m);
            }
        }
    }

    pub fn emit(&mut self, path: &str, iface: &str, member: &str, body: &[V]) {
        self.send(4, None, path, iface, member, body);
    }

    pub fn listen(&mut self, rule: &str) -> bool {
        let db = "org.freedesktop.DBus";
        self.call(db, "/org/freedesktop/DBus", db, "AddMatch", &[V::str(rule)], 5000).is_some()
    }

    pub fn wait(&mut self, ms: u64, want: impl Fn(&Msg) -> bool) -> Option<Msg> {
        if let Some(i) = self.waiting.iter().position(&want) {
            return Some(self.waiting.remove(i));
        }
        let end = Instant::now() + Duration::from_millis(ms);
        loop {
            let left = end.checked_duration_since(Instant::now())?;
            self.s.set_read_timeout(Some(left.max(Duration::from_millis(1)))).ok()?;
            match self.read() {
                Ok(Some(m)) if want(&m) => return Some(m),
                Ok(Some(m)) if m.kind == 4 => self.waiting.push(m),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }

    pub fn next_signal(&mut self) -> Option<Msg> {
        if !self.waiting.is_empty() {
            return Some(self.waiting.remove(0));
        }
        self.s.set_read_timeout(None).ok()?;
        loop {
            match self.read() {
                Ok(Some(m)) if m.kind == 4 => return Some(m),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(args: &[V]) -> Vec<u8> {
        let m =
            encode(7, 1, Some("org.freedesktop.resolve1"), "/org/freedesktop/resolve1", "org.freedesktop.resolve1.Manager", "Set", args);
        let n = u32::from_le_bytes(m[4..8].try_into().unwrap()) as usize;
        let head = 16 + u32::from_le_bytes(m[12..16].try_into().unwrap()) as usize;
        assert_eq!((&m[..4], m[8], head.next_multiple_of(8) + n), (&b"l\x01\x00\x01"[..], 7, m.len()));
        m[m.len() - n..].to_vec()
    }

    #[test]
    fn link_settings_are_the_same_bytes_as_from_glib() {
        let servers = V::List("(iay)".into(), vec![V::Tuple(vec![V::I32(2), V::List("y".into(), [172, 19, 0, 2].map(V::U8).into())])]);
        assert_eq!(
            (servers.sig(), body(&[V::I32(3), servers]).as_slice()),
            ("a(iay)".into(), &b"\x03\0\0\0\x0c\0\0\0\x02\0\0\0\x04\0\0\0\xac\x13\0\x02"[..])
        );
        let name = |s: &str| V::Tuple(vec![V::str(s), V::Bool(true)]);
        assert_eq!(
            body(&[V::I32(3), V::List("(sb)".into(), vec![name("."), name("fritz.box")])]),
            b"\x03\0\0\0$\0\0\0\x01\0\0\0.\0\0\0\x01\0\0\0\0\0\0\0\t\0\0\0fritz.box\0\0\0\x01\0\0\0"
        );
        assert_eq!(body(&[V::I32(3), V::Bool(true)]), b"\x03\0\0\0\x01\0\0\0");
    }

    #[test]
    fn a_refusal_comes_with_its_name() {
        let (s, mut peer) = UnixStream::pair().unwrap();
        let mut bus = Bus { s, serial: 8, name: String::new(), waiting: Vec::new() };
        let mut refusal =
            b"l\x03\x01\x01\x16\0\0\0\x05\0\0\0@\0\0\0\x04\x01s\0#\0\0\0org.freedesktop.resolve1.NoSuchLink\0\0\0\0\0".to_vec();
        refusal.extend(b"\x08\x01g\0\x01s\0\0\x05\x01u\0\t\0\0\0\x11\0\0\0Link 77 not known\0");
        peer.write_all(&refusal).unwrap();
        let e = bus.ask("a.b", "/", "a.b", "C", &[], 1000).unwrap_err();
        assert_eq!((e.name.as_str(), e.text.as_str()), ("org.freedesktop.resolve1.NoSuchLink", "Link 77 not known"));
        assert_eq!(e.to_string(), "Link 77 not known (org.freedesktop.resolve1.NoSuchLink)");
        assert_eq!(bus.ask("a.b", "/", "a.b", "C", &[], 20).unwrap_err().text, "no reply");
    }
}
