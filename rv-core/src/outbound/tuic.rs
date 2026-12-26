use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use rv_config::{Outbound, QuicParams, Security, Tuic};
use rv_net::Protect;
use rv_vless::Address;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::{BoxStream, Error};

const VERSION: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

const ADDR_NONE: u8 = 0xff;
const ADDR_DOMAIN: u8 = 0x00;
const ADDR_V4: u8 = 0x01;
const ADDR_V6: u8 = 0x02;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_QUEUE: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpRelayMode {
    Native,
    Quic,
}

pub struct Client {
    address: String,
    port: u16,
    family: rv_config::Family,
    uuid: [u8; 16],
    password: String,
    server_name: String,
    insecure: bool,
    pins: rv_tls::Pins,
    alpn: Vec<Vec<u8>>,
    quic: QuicParams,
    udp_mode: UdpRelayMode,
    protect: Option<Protect>,
    conn: RefCell<Option<Rc<Conn>>>,
    connecting: tokio::sync::Mutex<()>,
}

struct Conn {
    quic: quinn::Connection,
    _endpoint: quinn::Endpoint,
    sessions: RefCell<HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>>,
    next_assoc: Cell<u16>,
    next_pkt: Cell<u16>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        if self.quic.close_reason().is_none() {
            self.quic.close(0u32.into(), b"");
        }
    }
}

impl Client {
    pub fn new(ob: &Outbound, t: &Tuic, protect: Option<Protect>) -> Result<Rc<Self>, Error> {
        let (server_name, insecure, pins, alpn) = match &ob.stream.security {
            Security::Tls(tls) => {
                let sni = if tls.server_name.is_empty() { t.address.clone() } else { tls.server_name.clone() };
                let alpn = if tls.alpn.is_empty() {
                    vec![b"h3".to_vec()]
                } else {
                    tls.alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
                };
                let pins = rv_tls::Pins { sha256: tls.pinned_sha256.clone(), names: tls.verify_names.clone() };
                (sni, tls.allow_insecure, pins, alpn)
            }
            _ => (t.address.clone(), false, rv_tls::Pins::default(), vec![b"h3".to_vec()]),
        };

        let quic = QuicParams {
            congestion: match t.congestion_control.as_str() {
                "new_reno" | "reno" => "reno".into(),
                _ => "bbr".into(),
            },
            keep_alive_period: 15,
            max_idle_timeout: 60,
            ..QuicParams::default()
        };

        let udp_mode = if t.udp_relay_mode == "quic" {
            UdpRelayMode::Quic
        } else {
            UdpRelayMode::Native
        };

        Ok(Rc::new(Self {
            address: t.address.clone(),
            port: t.port,
            family: ob.stream.sockopt.family,
            uuid: t.uuid,
            password: t.password.clone(),
            server_name,
            insecure,
            pins,
            alpn,
            quic,
            udp_mode,
            protect,
            conn: RefCell::new(None),
            connecting: tokio::sync::Mutex::new(()),
        }))
    }

    pub fn reset(&self) {
        if let Some(c) = self.conn.borrow_mut().take() {
            c.quic.close(0u32.into(), b"");
        }
    }

    async fn connection(&self) -> Result<Rc<Conn>, Error> {
        if let Some(c) = self.conn.borrow().as_ref().filter(|c| c.quic.close_reason().is_none()).cloned() {
            return Ok(c);
        }
        let _guard = self.connecting.lock().await;
        if let Some(c) = self.conn.borrow().as_ref().filter(|c| c.quic.close_reason().is_none()).cloned() {
            return Ok(c);
        }
        let c = tokio::time::timeout(CONNECT_TIMEOUT, self.dial())
            .await
            .map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, "tuic: connect timeout")))??;
        let c = Rc::new(c);
        *self.conn.borrow_mut() = Some(c.clone());
        spawn_readers(&c);
        Ok(c)
    }

    async fn dial(&self) -> Result<Conn, Error> {
        let ips = rv_net::resolve_protected(&self.address, self.protect.as_ref()).await?;
        let ip = crate::outbound::dial::udp_ip(&ips, self.family)
            .ok_or_else(|| Error::Io(io::ErrorKind::NotFound.into()))?;
        let server = SocketAddr::new(ip, self.port);
        let endpoint = crate::quic::socket_endpoint(server, &self.quic, &[], self.protect.as_ref(), 4, false)?;
        let crypto = crate::quic::crypto(&self.server_name, self.insecure, &self.pins, &self.alpn, false)?;
        let client_cfg = crate::quic::client_config(crypto, &self.quic, 0, true, Arc::new(AtomicU64::new(0)), false)?;

        rv_stats::add(rv_stats::Slot::Handshakes, 1);
        let quic = endpoint
            .connect_with(client_cfg, server, &self.server_name)
            .map_err(|e| Error::Config(e.to_string()))?
            .await
            .map_err(|e| Error::Io(io::Error::other(e)))?;

        // TUIC v5 Authenticate command on a unidirectional stream:
        // [VERSION(1), CMD_AUTHENTICATE(1), UUID(16), TOKEN(32)]
        let mut token = [0u8; 32];
        quic.export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
            .map_err(|_| Error::Io(io::Error::other("tuic: export keying material failed")))?;
        let auth = encode_authenticate(&self.uuid, &token);
        let mut uni = quic.open_uni().await.map_err(io::Error::other)?;
        uni.write_all(&auth).await.map_err(io::Error::other)?;
        let _ = uni.finish();

        tracing::debug!("tuic: connected to {server}");
        Ok(Conn {
            quic,
            _endpoint: endpoint,
            sessions: RefCell::new(HashMap::new()),
            next_assoc: Cell::new(1),
            next_pkt: Cell::new(1),
        })
    }

    pub async fn connect(&self, dest: Address, port: u16) -> Result<BoxStream, Error> {
        let conn = self.connection().await?;
        let (mut send, recv) = conn.quic.open_bi().await.map_err(io::Error::other)?;
        let hdr = encode_connect(&dest, port)?;
        send.write_all(&hdr).await.map_err(io::Error::other)?;
        Ok(Box::new(TuicStream { send, recv, _conn: conn }))
    }

    pub async fn udp_session(
        &self,
        first: (SocketAddr, Vec<u8>),
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        let conn = self.connection().await?;
        let assoc_id = conn.next_assoc.get();
        conn.next_assoc.set(assoc_id.wrapping_add(1).max(1));

        let (tx, mut incoming) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE);
        conn.sessions.borrow_mut().insert(assoc_id, tx);

        struct Cleanup {
            conn: Rc<Conn>,
            assoc_id: u16,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                self.conn.sessions.borrow_mut().remove(&self.assoc_id);
                let quic = self.conn.quic.clone();
                let assoc = self.assoc_id;
                tokio::task::spawn_local(async move {
                    if let Ok(mut uni) = quic.open_uni().await {
                        let _ = uni.write_all(&[VERSION, CMD_DISSOCIATE, (assoc >> 8) as u8, assoc as u8]).await;
                        let _ = uni.finish();
                    }
                });
            }
        }
        let _cleanup = Cleanup { conn: conn.clone(), assoc_id };

        self.send_udp(&conn, assoc_id, first.0, &first.1).await?;
        rv_stats::add(rv_stats::Slot::VpnUp, first.1.len() as u64);

        loop {
            tokio::select! {
                pkt = rx.recv() => match pkt {
                    Some((dst, payload)) => {
                        if let Err(e) = self.send_udp(&conn, assoc_id, dst, &payload).await {
                            tracing::debug!("tuic udp send: {e}");
                            return Err(e);
                        }
                        rv_stats::add(rv_stats::Slot::VpnUp, payload.len() as u64);
                    }
                    None => return Ok(()),
                },
                resp = incoming.recv() => match resp {
                    Some((src, payload)) => reply(src, &payload),
                    None => return Ok(()),
                },
                _ = conn.quic.closed() => return Ok(()),
            }
        }
    }

    async fn send_udp(&self, conn: &Conn, assoc_id: u16, dst: SocketAddr, payload: &[u8]) -> Result<(), Error> {
        let pkt_id = conn.next_pkt.get();
        conn.next_pkt.set(pkt_id.wrapping_add(1));

        match self.udp_mode {
            UdpRelayMode::Quic => {
                let frame = encode_packet_fragment(assoc_id, pkt_id, 1, 0, Some(dst), payload);
                let mut uni = conn.quic.open_uni().await.map_err(io::Error::other)?;
                uni.write_all(&frame).await.map_err(io::Error::other)?;
                let _ = uni.finish();
                Ok(())
            }
            UdpRelayMode::Native => {
                let max_dg = conn.quic.max_datagram_size().unwrap_or(1200).max(256);
                let frags = fragment_packet(assoc_id, pkt_id, dst, payload, max_dg)?;
                for f in frags {
                    conn.quic.send_datagram(f).map_err(|e| Error::Io(io::Error::other(e)))?;
                }
                Ok(())
            }
        }
    }
}

fn spawn_readers(conn: &Rc<Conn>) {
    // 1. Native QUIC datagram reader
    let c1 = Rc::downgrade(conn);
    tokio::task::spawn_local(async move {
        let mut reasm = Reassembler::default();
        loop {
            let Some(c) = c1.upgrade() else { return };
            let dg = match c.quic.read_datagram().await {
                Ok(b) => b,
                Err(_) => return,
            };
            if let Some((assoc_id, src, payload)) = reasm.feed(&dg)
                && let Some(tx) = c.sessions.borrow().get(&assoc_id).cloned()
            {
                let _ = tx.try_send((src, payload));
            }
        }
    });

    // 2. QUIC-mode unidirectional stream reader
    let c2 = Rc::downgrade(conn);
    tokio::task::spawn_local(async move {
        loop {
            let Some(c) = c2.upgrade() else { return };
            let mut uni = match c.quic.accept_uni().await {
                Ok(s) => s,
                Err(_) => return,
            };
            let c_inner = Rc::downgrade(&c);
            tokio::task::spawn_local(async move {
                let Ok(buf) = uni.read_to_end(65536).await else {
                    return;
                };
                if let Ok(Some(pkt)) = decode_packet_fragment(&buf)
                    && pkt.frag_total == 1
                    && let Some(src) = pkt.addr
                    && let Some(c) = c_inner.upgrade()
                    && let Some(tx) = c.sessions.borrow().get(&pkt.assoc_id).cloned()
                {
                    let _ = tx.try_send((src, pkt.payload.to_vec()));
                }
            });
        }
    });
}

struct TuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _conn: Rc<Conn>,
}

impl AsyncRead for TuicStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match ready!(Pin::new(&mut self.send).poll_write(cx, buf)) {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

pub(crate) fn encode_authenticate(uuid: &[u8; 16], token: &[u8; 32]) -> [u8; 50] {
    let mut out = [0u8; 50];
    out[0] = VERSION;
    out[1] = CMD_AUTHENTICATE;
    out[2..18].copy_from_slice(uuid);
    out[18..50].copy_from_slice(token);
    out
}

pub(crate) fn encode_connect(dest: &Address, port: u16) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(64);
    out.push(VERSION);
    out.push(CMD_CONNECT);
    encode_address(&mut out, dest, port)?;
    Ok(out)
}

fn encode_address(out: &mut Vec<u8>, dest: &Address, port: u16) -> Result<(), Error> {
    match dest {
        Address::Domain(d) => {
            if d.len() > 255 {
                return Err(Error::Config("tuic: domain too long".into()));
            }
            out.push(ADDR_DOMAIN);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
        Address::Ipv4(ip) => {
            out.push(ADDR_V4);
            out.extend_from_slice(ip);
        }
        Address::Ipv6(ip) => {
            out.push(ADDR_V6);
            out.extend_from_slice(ip);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

fn encode_sockaddr(out: &mut BytesMut, addr: Option<SocketAddr>) {
    match addr {
        None => out.put_u8(ADDR_NONE),
        Some(SocketAddr::V4(v4)) => {
            out.put_u8(ADDR_V4);
            out.put_slice(&v4.ip().octets());
            out.put_u16(v4.port());
        }
        Some(SocketAddr::V6(v6)) => {
            out.put_u8(ADDR_V6);
            out.put_slice(&v6.ip().octets());
            out.put_u16(v6.port());
        }
    }
}

fn encode_packet_fragment(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: Option<SocketAddr>,
    payload: &[u8],
) -> Bytes {
    let mut b = BytesMut::with_capacity(32 + payload.len());
    b.put_u8(VERSION);
    b.put_u8(CMD_PACKET);
    b.put_u16(assoc_id);
    b.put_u16(pkt_id);
    b.put_u8(frag_total);
    b.put_u8(frag_id);
    b.put_u16(payload.len() as u16);
    encode_sockaddr(&mut b, addr);
    b.put_slice(payload);
    b.freeze()
}

fn fragment_packet(
    assoc_id: u16,
    pkt_id: u16,
    dst: SocketAddr,
    payload: &[u8],
    max_dg: usize,
) -> Result<Vec<Bytes>, Error> {
    // Fixed header = 10 bytes + addr (7 bytes v4, 19 bytes v6; 1 byte for ADDR_NONE on continuation)
    let first_hdr = 10 + if dst.is_ipv4() { 7 } else { 19 };
    let cont_hdr = 10 + 1;
    let first_cap = max_dg.saturating_sub(first_hdr).max(64);
    let cont_cap = max_dg.saturating_sub(cont_hdr).max(64);

    if payload.len() <= first_cap {
        return Ok(vec![encode_packet_fragment(assoc_id, pkt_id, 1, 0, Some(dst), payload)]);
    }

    let mut chunks: Vec<&[u8]> = Vec::new();
    let (head, mut rest) = payload.split_at(first_cap);
    chunks.push(head);
    while !rest.is_empty() {
        let take = rest.len().min(cont_cap);
        let (c, r) = rest.split_at(take);
        chunks.push(c);
        rest = r;
    }
    if chunks.len() > 255 {
        return Err(Error::Io(io::Error::new(io::ErrorKind::InvalidData, "tuic: udp payload too large")));
    }
    let total = chunks.len() as u8;
    let mut out = Vec::with_capacity(chunks.len());
    for (i, chunk) in chunks.into_iter().enumerate() {
        out.push(encode_packet_fragment(
            assoc_id,
            pkt_id,
            total,
            i as u8,
            if i == 0 { Some(dst) } else { None },
            chunk,
        ));
    }
    Ok(out)
}

struct DecodedFragment<'a> {
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: Option<SocketAddr>,
    payload: &'a [u8],
}

fn decode_packet_fragment(buf: &[u8]) -> Result<Option<DecodedFragment<'_>>, ()> {
    if buf.len() < 2 || buf[0] != VERSION {
        return Err(());
    }
    if buf[1] == CMD_HEARTBEAT {
        return Ok(None);
    }
    if buf[1] != CMD_PACKET || buf.len() < 11 {
        return Err(());
    }
    let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
    let pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_total = buf[6];
    let frag_id = buf[7];
    let size = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let mut pos = 10;
    let addr = match buf[pos] {
        ADDR_NONE => {
            pos += 1;
            None
        }
        ADDR_V4 => {
            if buf.len() < pos + 7 {
                return Err(());
            }
            let ip = Ipv4Addr::new(buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]);
            let port = u16::from_be_bytes([buf[pos + 5], buf[pos + 6]]);
            pos += 7;
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        ADDR_V6 => {
            if buf.len() < pos + 19 {
                return Err(());
            }
            let octets: [u8; 16] = buf[pos + 1..pos + 17].try_into().map_err(|_| ())?;
            let port = u16::from_be_bytes([buf[pos + 17], buf[pos + 18]]);
            pos += 19;
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        ADDR_DOMAIN => {
            if buf.len() < pos + 2 {
                return Err(());
            }
            let len = buf[pos + 1] as usize;
            if buf.len() < pos + 2 + len + 2 {
                return Err(());
            }
            let host = std::str::from_utf8(&buf[pos + 2..pos + 2 + len]).map_err(|_| ())?;
            let port = u16::from_be_bytes([buf[pos + 2 + len], buf[pos + 2 + len + 1]]);
            pos += 2 + len + 2;
            host.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, port))
        }
        _ => return Err(()),
    };
    if buf.len() < pos + size {
        return Err(());
    }
    Ok(Some(DecodedFragment {
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        addr,
        payload: &buf[pos..pos + size],
    }))
}

#[derive(Default)]
struct Reassembler {
    inflight: HashMap<(u16, u16), PartialPacket>,
}

struct PartialPacket {
    addr: Option<SocketAddr>,
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    received: u8,
}

impl Reassembler {
    fn feed(&mut self, buf: &[u8]) -> Option<(u16, SocketAddr, Vec<u8>)> {
        let frag = decode_packet_fragment(buf).ok()??;
        if frag.frag_total == 0 || frag.frag_id >= frag.frag_total {
            return None;
        }
        if frag.frag_total == 1 {
            return Some((frag.assoc_id, frag.addr?, frag.payload.to_vec()));
        }
        if self.inflight.len() > 256 {
            self.inflight.clear();
        }
        let key = (frag.assoc_id, frag.pkt_id);
        let entry = self.inflight.entry(key).or_insert_with(|| PartialPacket {
            addr: None,
            total: frag.frag_total,
            parts: vec![None; frag.frag_total as usize],
            received: 0,
        });
        if entry.total != frag.frag_total {
            self.inflight.remove(&key);
            return None;
        }
        if frag.addr.is_some() {
            entry.addr = frag.addr;
        }
        let slot = &mut entry.parts[frag.frag_id as usize];
        if slot.is_none() {
            *slot = Some(frag.payload.to_vec());
            entry.received += 1;
        }
        if entry.received == entry.total {
            let done = self.inflight.remove(&key)?;
            let src = done.addr?;
            let mut out = Vec::new();
            for part in done.parts {
                out.extend_from_slice(&part?);
            }
            return Some((frag.assoc_id, src, out));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_authenticate_and_connect() {
        let uuid = [0x11; 16];
        let token = [0x22; 32];
        let auth = encode_authenticate(&uuid, &token);
        assert_eq!(auth[0], VERSION);
        assert_eq!(auth[1], CMD_AUTHENTICATE);
        assert_eq!(&auth[2..18], &uuid);
        assert_eq!(&auth[18..50], &token);

        let conn = encode_connect(&Address::Domain("example.com".into()), 443).unwrap();
        assert_eq!(conn[0], VERSION);
        assert_eq!(conn[1], CMD_CONNECT);
        assert_eq!(conn[2], ADDR_DOMAIN);
        assert_eq!(conn[3], 11);
        assert_eq!(&conn[4..15], b"example.com");
        assert_eq!(&conn[15..17], &443u16.to_be_bytes());
    }

    #[test]
    fn fragments_and_reassembles_udp_packet() {
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let payload = vec![0xab; 2400];
        let frags = fragment_packet(7, 42, dst, &payload, 1000).unwrap();
        assert!(frags.len() >= 3);

        let mut r = Reassembler::default();
        let mut assembled = None;
        for f in frags {
            assembled = r.feed(&f);
        }
        let (assoc, src, data) = assembled.expect("reassembled");
        assert_eq!(assoc, 7);
        assert_eq!(src, dst);
        assert_eq!(data, payload);
    }
}
