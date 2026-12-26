#[cfg(feature = "anytls")]
pub mod anytls;
pub mod basic;
pub mod custom;
pub mod dial;
pub mod hysteria;
pub mod shadowsocks;
pub mod trojan;
#[cfg(feature = "tuic")]
pub mod tuic;
pub mod vless;
pub mod vless_enc;
pub mod vmess;
#[cfg(feature = "wireguard")]
pub mod wireguard;
#[cfg(feature = "yggdrasil")]
pub mod yggdrasil;

use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use rv_config::{OutboundKind, Profile};
use rv_net::Protect;
use rv_vless::{Address, Command};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::mpsc;

use crate::{BoxStream, Error};

pub enum Proxy {
    Basic(basic::BasicProxy),
    Vless(vless::VlessOutbound),
    Vmess(vmess::VmessOutbound),
    Trojan(trojan::TrojanOutbound),
    Hysteria(Rc<hysteria::Client>),
    #[cfg(feature = "tuic")]
    Tuic(Rc<tuic::Client>),
    #[cfg(feature = "anytls")]
    AnyTls(Rc<anytls::Client>),
    #[cfg(feature = "wireguard")]
    WireGuard(Rc<wireguard::Client>),
    #[cfg(feature = "yggdrasil")]
    Yggdrasil(Rc<yggdrasil::Client>),
    Shadowsocks(shadowsocks::ShadowsocksOutbound),
    #[cfg(feature = "plugins")]
    Plugin(crate::plugin::outbound::PluginOutbound),
}

impl Proxy {
    pub fn build(profile: &Profile, tag: &str, protect: Option<Protect>) -> Result<Self, Error> {
        let ob = profile.outbound(tag).ok_or_else(|| Error::Config(format!("no outbound `{tag}`")))?;
        match &ob.kind {
            OutboundKind::Socks(_) | OutboundKind::Http(_) => Ok(Self::Basic(basic::BasicProxy::new(profile, ob, protect)?)),
            OutboundKind::Vless(v) => Ok(Self::Vless(vless::VlessOutbound::new(profile, ob, v, protect)?)),
            OutboundKind::Vmess(v) => Ok(Self::Vmess(vmess::VmessOutbound::new(profile, ob, v, protect)?)),
            OutboundKind::Trojan(t) => Ok(Self::Trojan(trojan::TrojanOutbound::new(profile, ob, t, protect)?)),
            OutboundKind::Hysteria2(h) => {
                if let Some(dp) = &ob.stream.sockopt.dialer_proxy
                    && profile.outbound(dp).is_some_and(|o| o.kind.is_proxy())
                {
                    return Err(Error::Unsupported(format!("hysteria2 via dialerProxy `{dp}`")));
                }
                Ok(Self::Hysteria(hysteria::Client::new(ob, h, protect)?))
            }
            #[cfg(feature = "tuic")]
            OutboundKind::Tuic(t) => {
                if let Some(dp) = &ob.stream.sockopt.dialer_proxy
                    && profile.outbound(dp).is_some_and(|o| o.kind.is_proxy())
                {
                    return Err(Error::Unsupported(format!("tuic via dialerProxy `{dp}`")));
                }
                Ok(Self::Tuic(tuic::Client::new(ob, t, protect)?))
            }
            #[cfg(not(feature = "tuic"))]
            OutboundKind::Tuic(_) => Err(Error::Unsupported("tuic: disabled at compile time (enable `tuic` feature)".into())),
            #[cfg(feature = "anytls")]
            OutboundKind::AnyTls(a) => Ok(Self::AnyTls(anytls::Client::new(profile, ob, a, protect)?)),
            #[cfg(not(feature = "anytls"))]
            OutboundKind::AnyTls(_) => Err(Error::Unsupported("anytls: disabled at compile time (enable `anytls` feature)".into())),
            #[cfg(feature = "wireguard")]
            OutboundKind::WireGuard(w) => {
                if let Some(dp) = &ob.stream.sockopt.dialer_proxy
                    && profile.outbound(dp).is_some_and(|o| o.kind.is_proxy())
                {
                    return Err(Error::Unsupported(format!("wireguard via dialerProxy `{dp}`")));
                }
                Ok(Self::WireGuard(wireguard::Client::new(ob, w, protect)?))
            }
            #[cfg(not(feature = "wireguard"))]
            OutboundKind::WireGuard(_) => Err(Error::Unsupported("wireguard: disabled at compile time (enable `wireguard` feature)".into())),
            #[cfg(feature = "yggdrasil")]
            OutboundKind::Yggdrasil(y) => Ok(Self::Yggdrasil(yggdrasil::Client::new(profile, ob, y, protect)?)),
            #[cfg(not(feature = "yggdrasil"))]
            OutboundKind::Yggdrasil(_) => Err(Error::Unsupported("yggdrasil: disabled at compile time (enable `yggdrasil` feature)".into())),
            OutboundKind::Shadowsocks(s) => Ok(Self::Shadowsocks(shadowsocks::ShadowsocksOutbound::new(profile, ob, s, protect)?)),
            #[cfg(feature = "plugins")]
            OutboundKind::Plugin { protocol, settings } => {
                Ok(Self::Plugin(crate::plugin::outbound::PluginOutbound::new(profile, ob, protocol, settings, protect)?))
            }
            #[cfg(not(feature = "plugins"))]
            OutboundKind::Plugin { protocol, .. } => Err(Error::Unsupported(format!("protocol {protocol}"))),
            OutboundKind::Unsupported { protocol, reason } => {
                Err(Error::Unsupported(if protocol.is_empty() { reason.clone() } else { format!("{protocol}: {reason}") }))
            }
            _ => Err(Error::Config(format!("outbound `{tag}` is not a proxy"))),
        }
    }

    pub async fn connect(&self, dest: Address, port: u16) -> Result<BoxStream, Error> {
        match self {
            Self::Basic(p) => p.connect(dest, port).await,
            Self::Vless(v) => v.open(Command::Tcp, dest, port).await,
            Self::Vmess(v) => v.open(Command::Tcp, dest, port).await,
            Self::Trojan(t) => t.connect(dest, port).await,
            Self::Hysteria(h) => h.connect(dest, port).await,
            #[cfg(feature = "tuic")]
            Self::Tuic(t) => t.connect(dest, port).await,
            #[cfg(feature = "anytls")]
            Self::AnyTls(a) => a.connect(dest, port).await,
            #[cfg(feature = "wireguard")]
            Self::WireGuard(w) => w.connect(dest, port).await,
            #[cfg(feature = "yggdrasil")]
            Self::Yggdrasil(y) => y.connect(dest, port).await,
            Self::Shadowsocks(s) => s.connect(dest, port).await,
            #[cfg(feature = "plugins")]
            Self::Plugin(p) => p.connect(dest, port).await,
        }
    }

    pub fn udp_allowed(&self, port: u16) -> bool {
        match self {
            Self::Basic(p) => p.udp_allowed(),
            Self::Vless(v) => v.udp_allowed(port),
            Self::Vmess(_) | Self::Trojan(_) | Self::Hysteria(_) => true,
            #[cfg(feature = "tuic")]
            Self::Tuic(_) => true,
            #[cfg(feature = "anytls")]
            Self::AnyTls(_) => true,
            #[cfg(feature = "wireguard")]
            Self::WireGuard(_) => true,
            #[cfg(feature = "yggdrasil")]
            Self::Yggdrasil(_) => true,
            Self::Shadowsocks(s) => s.udp_allowed(),
            #[cfg(feature = "plugins")]
            Self::Plugin(p) => p.udp_allowed(),
        }
    }

    pub fn reset(&self) {
        match self {
            Self::Basic(p) => p.stream.reset(),
            Self::Vless(v) => v.stream().reset(),
            Self::Vmess(v) => v.stream().reset(),
            Self::Trojan(t) => t.stream().reset(),
            Self::Hysteria(h) => h.reset(),
            #[cfg(feature = "tuic")]
            Self::Tuic(t) => t.reset(),
            #[cfg(feature = "anytls")]
            Self::AnyTls(a) => a.reset(),
            #[cfg(feature = "wireguard")]
            Self::WireGuard(w) => w.reset(),
            #[cfg(feature = "yggdrasil")]
            Self::Yggdrasil(y) => y.reset(),
            Self::Shadowsocks(s) => s.stream().reset(),
            #[cfg(feature = "plugins")]
            Self::Plugin(p) => p.reset(),
        }
    }

    pub async fn udp_session(
        &self,
        first: (SocketAddr, Vec<u8>),
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        self.udp_session_from(None, first, rx, reply).await
    }

    pub async fn udp_session_from(
        &self,
        source: Option<SocketAddr>,
        first: (SocketAddr, Vec<u8>),
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        let gid = source.map(xudp_id);
        let counted = |from: SocketAddr, data: &[u8]| {
            rv_stats::add(rv_stats::Slot::VpnDown, data.len() as u64);
            reply(from, data);
        };
        let reply: &dyn Fn(SocketAddr, &[u8]) = &counted;
        match self {
            Self::Basic(p) => p.udp_session(first, rx, reply).await,
            Self::Vless(v) => v.udp_session_id(first, rx, reply, gid).await,
            Self::Vmess(v) => v.udp_session_id(first, rx, reply, gid).await,
            Self::Trojan(t) => t.udp_session(first, rx, reply).await,
            Self::Hysteria(h) => h.udp_session(first, rx, reply).await,
            #[cfg(feature = "tuic")]
            Self::Tuic(t) => t.udp_session(first, rx, reply).await,
            #[cfg(feature = "anytls")]
            Self::AnyTls(a) => a.udp_session(first, rx, reply).await,
            #[cfg(feature = "wireguard")]
            Self::WireGuard(w) => w.udp_session(first, rx, reply).await,
            #[cfg(feature = "yggdrasil")]
            Self::Yggdrasil(y) => y.udp_session(first, rx, reply).await,
            Self::Shadowsocks(s) => s.udp_session(first, rx, reply).await,
            #[cfg(feature = "plugins")]
            Self::Plugin(p) => p.udp_session(first, rx, reply).await,
        }
    }
}

fn xudp_id(source: SocketAddr) -> [u8; 8] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        use ring::rand::SecureRandom;
        let mut k = [0; 32];
        ring::rand::SystemRandom::new().fill(&mut k).expect("xudp RNG");
        k
    });
    blake3::keyed_hash(key, format!("udp:{source}").as_bytes()).as_bytes()[..8].try_into().unwrap()
}

#[derive(Default)]
pub(crate) struct ReadBuffer {
    buf: Vec<u8>,
    at: usize,
    end: usize,
}

impl ReadBuffer {
    const READ: usize = 16 * 1024;

    pub(crate) fn from_vec(buf: Vec<u8>) -> Self {
        ReadBuffer { end: buf.len(), buf, at: 0 }
    }

    pub(crate) fn data(&self) -> &[u8] {
        &self.buf[self.at..self.end]
    }

    pub(crate) fn data_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.at..self.end]
    }

    pub(crate) fn len(&self) -> usize {
        self.end - self.at
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.at == self.end
    }

    pub(crate) fn consume(&mut self, n: usize) -> Range<usize> {
        let start = self.at;
        self.at += n.min(self.len());
        start..self.at
    }

    pub(crate) fn get(&self, r: Range<usize>) -> &[u8] {
        &self.buf[r]
    }

    pub(crate) fn poll_fill<R: AsyncRead + Unpin + ?Sized>(&mut self, cx: &mut Context<'_>, io: &mut R) -> Poll<io::Result<usize>> {
        if self.at > 0 {
            self.buf.copy_within(self.at..self.end, 0);
            self.end -= self.at;
            self.at = 0;
        }
        if self.buf.len() - self.end < Self::READ / 4 {
            self.buf.resize(self.end + Self::READ, 0);
        }
        let mut rb = ReadBuf::new(&mut self.buf[self.end..]);
        let Poll::Ready(r) = Pin::new(io).poll_read(cx, &mut rb) else {
            if self.end == 0 {
                self.buf = Vec::new();
            }
            return Poll::Pending;
        };
        r?;
        let n = rb.filled().len();
        self.end += n;
        Poll::Ready(Ok(n))
    }

    pub(crate) async fn fill<R: AsyncRead + Unpin + ?Sized>(&mut self, io: &mut R) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_fill(cx, io)).await
    }
}

#[cfg(test)]
mod read_buffer_tests {
    use super::ReadBuffer;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn frames_are_parsed_in_place_and_the_tail_moves_once_per_read() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let mut r = ReadBuffer::default();
        let frames: Vec<u8> = (0..5000u32).flat_map(|i| [3, i as u8, (i >> 8) as u8, 7]).collect();
        a.write_all(&frames[..frames.len() - 2]).await.unwrap();
        let mut got = Vec::new();
        while got.len() < 4999 {
            assert!(r.fill(&mut b).await.unwrap() > 0);
            while r.len() >= 4 {
                let f = r.consume(4);
                got.push(r.get(f).to_vec());
            }
            assert!(r.len() < 4);
        }
        a.write_all(&frames[frames.len() - 2..]).await.unwrap();
        r.fill(&mut b).await.unwrap();
        assert_eq!(r.data(), &frames[frames.len() - 4..]);
        assert!(got.iter().enumerate().all(|(i, f)| f[..] == frames[i * 4..i * 4 + 4]));
        drop(a);
        assert_eq!(r.fill(&mut b).await.unwrap(), 0);
        let big = vec![9u8; 70_000];
        let (mut a, mut b) = tokio::io::duplex(1 << 17);
        a.write_all(&big).await.unwrap();
        while r.len() < big.len() + 4 {
            r.fill(&mut b).await.unwrap();
        }
        r.consume(4);
        assert_eq!(r.data(), &big[..]);
    }

    #[test]
    fn optional_protocol_feature_gates_behave_consistently() {
        let cases = [
            (
                "tuic",
                cfg!(feature = "tuic"),
                r#"{"outbounds":[{"tag":"p","protocol":"tuic","settings":{"address":"127.0.0.1","port":8443,"uuid":"11111111-2222-3333-4444-555555555555","password":"s"}}]}"#,
            ),
            (
                "anytls",
                cfg!(feature = "anytls"),
                r#"{"outbounds":[{"tag":"p","protocol":"anytls","settings":{"address":"127.0.0.1","port":443,"password":"s"}}]}"#,
            ),
            (
                "wireguard",
                cfg!(feature = "wireguard"),
                r#"{"outbounds":[{"tag":"p","protocol":"wireguard","settings":{"server":"127.0.0.1","server_port":51820,"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peer_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}]}"#,
            ),
            (
                "yggdrasil",
                cfg!(feature = "yggdrasil"),
                r#"{"outbounds":[{"tag":"p","protocol":"yggdrasil","settings":{"peers":["tcp://127.0.0.1:1234"]}}]}"#,
            ),
        ];
        for (name, enabled, raw) in cases {
            let p = rv_config::parse_subscription(raw).unwrap().remove(0);
            let res = super::Proxy::build(&p, "p", None);
            if enabled {
                assert!(res.is_ok(), "{name} should build when enabled: {:?}", res.err());
            } else {
                let err = res.err().expect("disabled protocol must error");
                assert!(
                    matches!(err, crate::Error::Unsupported(ref msg) if msg.contains(name)),
                    "{name} unexpected error: {err:?}"
                );
            }
        }
    }
}
