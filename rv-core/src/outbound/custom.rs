use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use rv_config::custom::{Arg, Body, Expr, Item, MAX_LEN, Meta, Op, Tcp};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub mod udp;

fn bad(m: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("header-custom: {m}"))
}

type Saved = Vec<Option<Vec<u8>>>;

#[derive(Default)]
struct Vars {
    saved: Saved,
    ends: Option<(SocketAddr, SocketAddr)>,
}

fn args<const N: usize>(e: &Expr) -> io::Result<&[Arg; N]> {
    e.args.as_slice().try_into().map_err(|_| bad(format!("{:?} needs {N} args", e.op)))
}

fn random(out: &mut [u8]) -> io::Result<()> {
    SystemRandom::new().fill(out).map_err(|_| io::Error::other("rng"))
}

fn size(i: &Item, var: &impl Fn(usize) -> Option<usize>) -> io::Result<usize> {
    let known = |v| var(v).ok_or_else(|| bad("unknown variable"));
    fn literal(a: &Arg) -> io::Result<usize> {
        match a {
            Arg::Num(n) if *n <= MAX_LEN as u64 => Ok(*n as usize),
            Arg::Num(_) => Err(bad("the header is too big")),
            _ => Err(bad("the length must be a plain number")),
        }
    }
    fn expr(e: &Expr, known: &impl Fn(usize) -> io::Result<usize>) -> io::Result<usize> {
        Ok(match &e.op {
            Op::Concat => {
                let mut n = 0;
                for a in &e.args {
                    n += match a {
                        Arg::Bytes(b) => b.len(),
                        Arg::Var(v) => known(*v)?,
                        Arg::Expr(e) => expr(e, known)?,
                        _ => return Err(bad("the value is not bytes")),
                    };
                }
                n
            }
            Op::Slice => literal(&args::<3>(e)?[2])?,
            Op::Truncate => literal(&args::<2>(e)?[1])?,
            Op::Pad => literal(&args::<3>(e)?[1])?,
            Op::Be16 | Op::Le16 => 2,
            Op::Be32 | Op::Le32 => 4,
            Op::Le64 => 8,
            Op::Unknown(op) => return Err(bad(format!("unknown transform op `{op}`"))),
            _ => return Err(bad("the value is not bytes")),
        })
    }
    match &i.body {
        Body::Rand { len, .. } => Ok(*len),
        Body::Bytes(b) => Ok(b.len()),
        Body::Var(v) => known(*v),
        Body::Expr(e) => expr(e, &known),
    }
    .and_then(|n| if n > MAX_LEN { Err(bad("the header is too big")) } else { Ok(n) })
}

impl Vars {
    fn new(n: usize, ends: Option<(SocketAddr, SocketAddr)>) -> Self {
        Self { saved: vec![None; n], ends }
    }

    fn get(&self, v: usize) -> io::Result<&[u8]> {
        self.saved[v].as_deref().ok_or_else(|| bad("unknown variable"))
    }

    fn save(&mut self, v: usize, b: &[u8]) {
        let s = self.saved[v].get_or_insert_default();
        s.clear();
        s.extend_from_slice(b);
    }

    fn meta(&self, m: &Meta) -> io::Result<u64> {
        let (local, remote) = self.ends.ok_or_else(|| bad("metadata is not known here"))?;
        let ip4 = |a: SocketAddr| match a.ip().to_canonical() {
            IpAddr::V4(a) => Ok(u32::from(a).into()),
            IpAddr::V6(_) => Err(bad("the address is not IPv4")),
        };
        match m {
            Meta::LocalPort => Ok(local.port().into()),
            Meta::RemotePort => Ok(remote.port().into()),
            Meta::LocalIp4 => ip4(local),
            Meta::RemoteIp4 => ip4(remote),
            Meta::Unknown(name) => Err(bad(format!("unknown metadata `{name}`"))),
        }
    }

    fn num(&self, a: &Arg) -> io::Result<u64> {
        let e = match a {
            Arg::Num(n) => return Ok(*n),
            Arg::Meta(m) => return self.meta(m),
            Arg::Expr(e) => e,
            Arg::Bytes(_) | Arg::Var(_) => return Err(bad("the value is not a number")),
        };
        let two = || -> io::Result<(u64, u64)> {
            let [a, b] = args(e)?;
            Ok((self.num(a)?, self.num(b)?))
        };
        let over = || bad(format!("{:?} overflow", e.op));
        let fit = |max: u64| two().and_then(|(a, b)| if a.max(b) > max { Err(over()) } else { Ok(a ^ b) });
        let shift = || two().and_then(|(a, b)| if b >= 64 { Err(over()) } else { Ok((a, b)) });
        match &e.op {
            Op::Xor16 => fit(u16::MAX.into()),
            Op::Xor32 => fit(u32::MAX.into()),
            Op::Add => two().and_then(|(a, b)| a.checked_add(b).ok_or_else(over)),
            Op::Sub => two().and_then(|(a, b)| a.checked_sub(b).ok_or_else(over)),
            Op::And => two().map(|(a, b)| a & b),
            Op::Or => two().map(|(a, b)| a | b),
            Op::Shl => shift().and_then(|(a, b)| if a > u64::MAX >> b { Err(over()) } else { Ok(a << b) }),
            Op::Shr => shift().map(|(a, b)| a >> b),
            Op::Unknown(op) => Err(bad(format!("unknown transform op `{op}`"))),
            _ => Err(bad("the value is not a number")),
        }
    }

    fn put(&self, a: &Arg, out: &mut Vec<u8>) -> io::Result<()> {
        match a {
            Arg::Bytes(b) => out.extend_from_slice(b),
            Arg::Var(v) => out.extend_from_slice(self.get(*v)?),
            Arg::Expr(e) => self.expr(e, out)?,
            Arg::Num(_) | Arg::Meta(_) => return Err(bad("the value is not bytes")),
        }
        if out.len() > MAX_LEN { Err(bad("the header is too big")) } else { Ok(()) }
    }

    fn expr(&self, e: &Expr, out: &mut Vec<u8>) -> io::Result<()> {
        let at = out.len();
        let fit = |max: u64| -> io::Result<u64> {
            let [a] = args(e)?;
            self.num(a).and_then(|n| if n > max { Err(bad(format!("{:?} overflow", e.op))) } else { Ok(n) })
        };
        match &e.op {
            Op::Concat => {
                for a in &e.args {
                    self.put(a, out)?;
                }
            }
            Op::Slice => {
                let [src, off, len] = args(e)?;
                self.put(src, out)?;
                let (off, len) = (self.num(off)?, self.num(len)?);
                let end =
                    off.checked_add(len).filter(|end| *end <= (out.len() - at) as u64).ok_or_else(|| bad("slice is out of bounds"))?;
                out.truncate(at + end as usize);
                out.drain(at..at + off as usize);
            }
            Op::Truncate => {
                let [src, len] = args(e)?;
                self.put(src, out)?;
                let len = self.num(len)?;
                if len > (out.len() - at) as u64 {
                    return Err(bad("truncate is out of bounds"));
                }
                out.truncate(at + len as usize);
            }
            Op::Pad => {
                let [src, len, fill] = args(e)?;
                self.put(src, out)?;
                let (have, len) = (out.len() - at, self.num(len)?);
                if len < have as u64 || len > MAX_LEN as u64 {
                    return Err(bad("pad length is out of bounds"));
                }
                self.put(fill, out)?;
                let step = out.len() - at - have;
                if step == 0 {
                    return Err(bad("pad fill is empty"));
                }
                while out.len() - at < len as usize {
                    out.push(out[out.len() - step]);
                }
                out.truncate(at + len as usize);
            }
            Op::Be16 => out.extend_from_slice(&(fit(u16::MAX.into())? as u16).to_be_bytes()),
            Op::Le16 => out.extend_from_slice(&(fit(u16::MAX.into())? as u16).to_le_bytes()),
            Op::Be32 => out.extend_from_slice(&(fit(u32::MAX.into())? as u32).to_be_bytes()),
            Op::Le32 => out.extend_from_slice(&(fit(u32::MAX.into())? as u32).to_le_bytes()),
            Op::Le64 => out.extend_from_slice(&fit(u64::MAX)?.to_le_bytes()),
            Op::Unknown(op) => return Err(bad(format!("unknown transform op `{op}`"))),
            _ => return Err(bad("the value is not bytes")),
        }
        Ok(())
    }

    fn write(&mut self, i: &Item, out: &mut Vec<u8>) -> io::Result<()> {
        let at = out.len();
        match &i.body {
            Body::Rand { len, min, max } => {
                out.resize(at + len, 0);
                random(&mut out[at..])?;
                if (*min, *max) != (0, 255) {
                    let span = u16::from(max - min) + 1;
                    out[at..].iter_mut().for_each(|b| *b = min + (u16::from(*b) % span) as u8);
                }
            }
            Body::Bytes(b) => out.extend_from_slice(b),
            Body::Var(v) => out.extend_from_slice(self.get(*v)?),
            Body::Expr(e) => self.expr(e, out)?,
        }
        if out.len() > MAX_LEN {
            return Err(bad("the header is too big"));
        }
        if let Some(v) = i.save {
            self.save(v, &out[at..]);
        }
        Ok(())
    }

    fn size(&self, i: &Item) -> io::Result<usize> {
        size(i, &|v| self.saved[v].as_ref().map(Vec::len))
    }

    fn check(&mut self, i: &Item, got: &[u8], tmp: &mut Vec<u8>) -> io::Result<()> {
        let same = match &i.body {
            Body::Rand { .. } => true,
            Body::Bytes(b) => b == got,
            Body::Var(v) => self.get(*v)? == got,
            Body::Expr(e) => {
                tmp.clear();
                self.expr(e, tmp)?;
                tmp == got
            }
        };
        if !same {
            return Err(bad("the server answered with a different header"));
        }
        if let Some(v) = i.save {
            self.save(v, got);
        }
        Ok(())
    }
}

async fn pause((min, max): (i32, i32)) -> io::Result<()> {
    let mut r = [0; 4];
    random(&mut r)?;
    let ms = i64::from(min) + i64::from(u32::from_le_bytes(r)) % (i64::from(max) - i64::from(min) + 1);
    tokio::time::sleep(Duration::from_millis(ms.max(0) as u64)).await;
    Ok(())
}

pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, m: &Tcp, ends: (SocketAddr, SocketAddr)) -> io::Result<()> {
    let mut vars = Vars::new(m.vars, Some(ends));
    let (mut buf, mut tmp) = (Vec::new(), Vec::new());
    for n in 0..m.clients.len().max(m.servers.len()) {
        buf.clear();
        for i in m.clients.get(n).into_iter().flatten() {
            if i.delay.1 > 0 {
                if !buf.is_empty() {
                    io.write_all(&buf).await?;
                    io.flush().await?;
                    buf.clear();
                }
                pause(i.delay).await?;
            }
            vars.write(i, &mut buf)?;
        }
        if !buf.is_empty() {
            io.write_all(&buf).await?;
            io.flush().await?;
        }
        for i in m.servers.get(n).into_iter().flatten() {
            buf.resize(vars.size(i)?, 0);
            io.read_exact(&mut buf).await?;
            vars.check(i, &buf, &mut tmp)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const ENDS: (&str, &str) = ("10.1.2.3:40000", "192.0.2.1:443");

    fn ends() -> (SocketAddr, SocketAddr) {
        (ENDS.0.parse().unwrap(), ENDS.1.parse().unwrap())
    }

    fn run(items: Value) -> io::Result<Vec<u8>> {
        let m = Tcp::parse(&json!({"clients": [items]})).unwrap();
        let (mut vars, mut out) = (Vars::new(m.vars, Some(ends())), Vec::new());
        for i in &m.clients[0] {
            vars.write(i, &mut out)?;
        }
        Ok(out)
    }

    fn op(name: &str, args: Value) -> io::Result<Vec<u8>> {
        run(json!([{"packet": "abcdef", "type": "str", "capture": "v"}, {"transform": {"op": name, "args": args}}]))
            .map(|b| b[6..].to_vec())
    }

    #[test]
    fn transforms() {
        let num = |name: &str, a: u64, b: u64| op("le64", json!([{"transform": {"op": name, "args": [{"u64": a}, {"u64": b}]}}]));
        let v = json!({"reuse": "v"});
        for (got, want) in [
            (op("concat", json!([v, {"bytes": [1]}, {"bytes": "02", "type": "hex"}])), b"abcdef\x01\x02".to_vec()),
            (op("slice", json!([v, {"u64": 2}, {"u64": 3}])), b"cde".to_vec()),
            (op("truncate", json!([v, {"u64": 2}])), b"ab".to_vec()),
            (op("pad", json!([v, {"u64": 11}, {"bytes": "xyz", "type": "str"}])), b"abcdefxyzxy".to_vec()),
            (op("pad", json!([v, {"u64": 6}, {"bytes": [0]}])), b"abcdef".to_vec()),
            (op("be16", json!([{"metadata": "remote_port"}])), vec![1, 187]),
            (op("le16", json!([{"metadata": "dst_port_u16"}])), 40000u16.to_le_bytes().to_vec()),
            (op("be32", json!([{"metadata": "local_ip4_u32"}])), vec![10, 1, 2, 3]),
            (op("le32", json!([{"metadata": "src_ip4_u32"}])), vec![1, 2, 0, 192]),
            (op("be16", json!([{"transform": {"op": "xor16", "args": [{"u64": 0x1234}, {"u64": 0xffff}]}}])), vec![0xed, 0xcb]),
            (num("add", 1, 2), 3u64.to_le_bytes().to_vec()),
            (num("sub", 5, 2), 3u64.to_le_bytes().to_vec()),
            (num("and", 6, 3), 2u64.to_le_bytes().to_vec()),
            (num("or", 6, 3), 7u64.to_le_bytes().to_vec()),
            (num("xor32", 6, 3), 5u64.to_le_bytes().to_vec()),
            (num("shl", 3, 62), (3u64 << 62).to_le_bytes().to_vec()),
            (num("shr", 8, 2), 2u64.to_le_bytes().to_vec()),
        ] {
            assert_eq!(got.unwrap(), want);
        }
        for bad in [
            op("slice", json!([v, {"u64": 5}, {"u64": 3}])),
            op("slice", json!([v, {"u64": u64::MAX}, {"u64": 2}])),
            op("slice", json!([v, {"u64": 1}])),
            op("truncate", json!([v, {"u64": 7}])),
            op("pad", json!([v, {"u64": 5}, {"bytes": [0]}])),
            op("pad", json!([v, {"u64": 9}, {"bytes": []}])),
            op("pad", json!([v, {"u64": u64::MAX}, {"bytes": [0]}])),
            op("be16", json!([{"u64": 65536}])),
            op("be32", json!([{"u64": 1u64 << 32}])),
            op("be16", json!([v])),
            op("concat", json!([{"u64": 1}])),
            op("concat", json!([{"reuse": "nope"}])),
            op("be16", json!([{"metadata": "nope"}])),
            op("xor16", json!([{"u64": 1}, {"u64": 2}])),
            op("sha256", json!([v])),
            num("add", u64::MAX, 1),
            num("sub", 1, 2),
            num("shl", 1, 64),
            num("shl", 3, 63),
            num("xor16", 65536, 0),
        ] {
            assert!(bad.unwrap_err().to_string().starts_with("header-custom: "));
        }
    }

    #[test]
    fn doubling_stops_at_the_limit() {
        let mut items = vec![json!({"rand": 1000, "capture": "v"})];
        items.extend((0..40).map(|_| json!({"transform": {"op": "concat", "args": [{"reuse": "v"}, {"reuse": "v"}]}, "capture": "v"})));
        assert!(run(json!(items)).is_err());
    }

    #[test]
    fn random_stays_in_range() {
        let b = run(json!([{"rand": 4000, "randRange": "48-57"}])).unwrap();
        assert!(b.len() == 4000 && b.iter().all(u8::is_ascii_digit));
        assert!((b'0'..=b'9').all(|d| b.contains(&d)));
    }

    async fn talk(m: Value, peer: impl AsyncFnOnce(tokio::io::DuplexStream)) -> io::Result<()> {
        let m = Tcp::parse(&m).unwrap();
        let (mut a, b) = tokio::io::duplex(4096);
        tokio::join!(async { handshake(&mut a, &m, ends()).await }, peer(b)).0
    }

    #[tokio::test(start_paused = true)]
    async fn sequences_alternate_and_the_tail_is_read_last() {
        let m = json!({
            "clients": [[{"packet": "hi", "type": "str"}, {"rand": 2, "capture": "id", "delay": "50-60"}], [{"packet": [7]}]],
            "servers": [[{"reuse": "id"}], [{"rand": 3, "capture": "x"}], [{"transform": {"op": "concat", "args": [{"reuse": "x"}, {"bytes": [9]}]}}]],
        });
        let t0 = tokio::time::Instant::now();
        talk(m.clone(), async |mut s| {
            let mut b = [0; 2];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!((&b, t0.elapsed()), (b"hi", Duration::ZERO));
            s.read_exact(&mut b).await.unwrap();
            assert!(t0.elapsed() >= Duration::from_millis(50));
            s.write_all(&b).await.unwrap();
            assert_eq!(s.read_u8().await.unwrap(), 7);
            s.write_all(&[1, 2, 3, 1, 2, 3, 9]).await.unwrap();
        })
        .await
        .unwrap();
        let e = talk(m, async |mut s| {
            let mut b = [0; 4];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&[!b[2], b[3]]).await.unwrap();
        })
        .await
        .unwrap_err();
        let e = crate::Error::Io(e);
        assert!(crate::explain::explain(&e).starts_with("Маска не подошла"), "{e}");
        assert!(!crate::explain::passing(&e));
    }

    #[tokio::test]
    async fn closed_early() {
        let e = talk(json!({"servers": [[{"rand": 4}]]}), async |s| drop(s)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }
}
