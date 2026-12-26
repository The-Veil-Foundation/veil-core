use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use rv_config::{AnyTls, Outbound, Profile, Security};
use rv_net::Protect;
use rv_vless::Address;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use crate::outbound::dial::Dialer;
use crate::{BoxStream, Error};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const MAX_FRAME_LEN: usize = 32 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";

pub struct Client {
    dialer: Dialer,
    password_hash: [u8; 32],
    session: RefCell<Option<Rc<Session>>>,
    connecting: tokio::sync::Mutex<()>,
}

struct Session {
    tx: mpsc::UnboundedSender<Frame>,
    streams: RefCell<HashMap<u32, StreamState>>,
    next_sid: Cell<u32>,
    closed: Cell<bool>,
}

struct StreamState {
    data_tx: mpsc::UnboundedSender<Bytes>,
    synack_tx: Option<oneshot::Sender<Result<(), String>>>,
}

struct Frame {
    cmd: u8,
    sid: u32,
    data: Bytes,
}

impl Session {
    fn is_alive(&self) -> bool {
        !self.closed.get() && !self.tx.is_closed()
    }

    fn send(&self, cmd: u8, sid: u32, data: Bytes) -> io::Result<()> {
        self.tx
            .send(Frame { cmd, sid, data })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls: session closed"))
    }
}

impl Client {
    pub fn new(profile: &Profile, ob: &Outbound, cfg: &AnyTls, protect: Option<Protect>) -> Result<Rc<Self>, Error> {
        // Ensure TLS is configured (AnyTLS always runs over TLS/REALITY).
        let mut stream_cfg = ob.stream.clone();
        if matches!(stream_cfg.security, Security::None) {
            let tls = rv_config::Tls {
                server_name: cfg.address.clone(),
                alpn: vec!["h2".into(), "http/1.1".into()],
                fingerprint: String::new(),
                allow_insecure: false,
                pinned_sha256: Vec::new(),
                verify_names: Vec::new(),
                ech: String::new(),
            };
            stream_cfg.security = Security::Tls(tls);
        }
        let dialer = Dialer::new(profile, &stream_cfg, &cfg.address, cfg.port, protect)?;
        let password_hash: [u8; 32] = Sha256::digest(cfg.password.as_bytes()).into();
        Ok(Rc::new(Self {
            dialer,
            password_hash,
            session: RefCell::new(None),
            connecting: tokio::sync::Mutex::new(()),
        }))
    }

    pub fn reset(&self) {
        if let Some(s) = self.session.borrow_mut().take() {
            s.closed.set(true);
        }
        self.dialer.reset();
    }

    async fn get_session(&self) -> Result<Rc<Session>, Error> {
        if let Some(s) = self.session.borrow().as_ref().filter(|s| s.is_alive()).cloned() {
            return Ok(s);
        }
        let _guard = self.connecting.lock().await;
        if let Some(s) = self.session.borrow().as_ref().filter(|s| s.is_alive()).cloned() {
            return Ok(s);
        }
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, self.dialer.tls())
            .await
            .map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, "anytls: connect timeout")))??;

        let (mut reader, mut writer) = tokio::io::split(tls);

        // Send AnyTLS auth header + initial settings frame.
        let mut init = BytesMut::with_capacity(128);
        init.put_slice(&self.password_hash);
        init.put_u16(0); // padding_len = 0
        let settings_payload = b"v=2\nclient=veil-core/1.0\npadding-md5=00000000000000000000000000000000\n";
        encode_frame(&mut init, CMD_SETTINGS, 0, settings_payload);
        writer.write_all(&init).await.map_err(Error::Io)?;
        writer.flush().await.map_err(Error::Io)?;

        let (tx, mut rx) = mpsc::unbounded_channel::<Frame>();
        let session = Rc::new(Session {
            tx,
            streams: RefCell::new(HashMap::new()),
            next_sid: Cell::new(1),
            closed: Cell::new(false),
        });

        // Writer task
        let s_write = Rc::downgrade(&session);
        tokio::task::spawn_local(async move {
            let mut buf = BytesMut::with_capacity(4096);
            while let Some(frame) = rx.recv().await {
                buf.clear();
                encode_frame(&mut buf, frame.cmd, frame.sid, &frame.data);
                // Drain any queued frames to coalesce writes.
                while let Ok(more) = rx.try_recv() {
                    encode_frame(&mut buf, more.cmd, more.sid, &more.data);
                    if buf.len() >= 64 * 1024 {
                        break;
                    }
                }
                if writer.write_all(&buf).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
            if let Some(s) = s_write.upgrade() {
                s.closed.set(true);
                s.streams.borrow_mut().clear();
            }
        });

        // Reader task
        let s_read = Rc::downgrade(&session);
        tokio::task::spawn_local(async move {
            let mut hdr = [0u8; 7];
            loop {
                if reader.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut payload = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let Some(s) = s_read.upgrade() else { return };
                match cmd {
                    CMD_WASTE | CMD_UPDATE_PADDING_SCHEME | CMD_SERVER_SETTINGS | CMD_HEART_RESPONSE => {}
                    CMD_HEART_REQUEST => {
                        let _ = s.send(CMD_HEART_RESPONSE, sid, Bytes::new());
                    }
                    CMD_ALERT => {
                        let msg = String::from_utf8_lossy(&payload);
                        tracing::warn!("anytls: server alert: {msg}");
                        break;
                    }
                    CMD_SYNACK => {
                        let res = if payload.is_empty() {
                            Ok(())
                        } else {
                            Err(String::from_utf8_lossy(&payload).into_owned())
                        };
                        if let Some(st) = s.streams.borrow_mut().get_mut(&sid)
                            && let Some(ack) = st.synack_tx.take()
                        {
                            let _ = ack.send(res);
                        }
                    }
                    CMD_PSH => {
                        if let Some(st) = s.streams.borrow().get(&sid) {
                            let _ = st.data_tx.send(Bytes::from(payload));
                        }
                    }
                    CMD_FIN => {
                        s.streams.borrow_mut().remove(&sid);
                    }
                    _ => {}
                }
            }
            if let Some(s) = s_read.upgrade() {
                s.closed.set(true);
                s.streams.borrow_mut().clear();
            }
        });

        *self.session.borrow_mut() = Some(session.clone());
        Ok(session)
    }

    pub async fn connect(&self, dest: Address, port: u16) -> Result<BoxStream, Error> {
        let session = self.get_session().await?;
        let sid = session.next_sid.get();
        session.next_sid.set(sid.wrapping_add(1).max(1));

        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let (synack_tx, _synack_rx) = oneshot::channel();
        session.streams.borrow_mut().insert(sid, StreamState { data_tx, synack_tx: Some(synack_tx) });

        let mut addr_buf = BytesMut::with_capacity(64);
        encode_socks_addr(&mut addr_buf, &dest, port)?;

        if let Err(e) = session
            .send(CMD_SYN, sid, Bytes::new())
            .and_then(|()| session.send(CMD_PSH, sid, addr_buf.freeze()))
        {
            session.streams.borrow_mut().remove(&sid);
            return Err(Error::Io(e));
        }

        Ok(Box::new(AnyTlsStream {
            session,
            sid,
            rx: data_rx,
            pending: Bytes::new(),
            closed: false,
        }))
    }

    pub async fn udp_session(
        &self,
        first: (SocketAddr, Vec<u8>),
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        // AnyTLS uses sing-box UDP-over-TCP v2 on stream target sp.v2.udp-over-tcp.arpa:0.
        let mut stream = self.connect(Address::Domain(UOT_V2_MAGIC_HOST.into()), 0).await?;
        stream.write_all(&[0x00]).await.map_err(Error::Io)?; // isConnect = false

        let mut pkt_buf = BytesMut::with_capacity(2048);
        encode_uot_packet(&mut pkt_buf, first.0, &first.1);
        stream.write_all(&pkt_buf).await.map_err(Error::Io)?;
        stream.flush().await.map_err(Error::Io)?;
        rv_stats::add(rv_stats::Slot::VpnUp, first.1.len() as u64);

        let (mut rd, mut wr) = tokio::io::split(stream);
        loop {
            tokio::select! {
                out = rx.recv() => match out {
                    Some((dst, payload)) => {
                        pkt_buf.clear();
                        encode_uot_packet(&mut pkt_buf, dst, &payload);
                        wr.write_all(&pkt_buf).await.map_err(Error::Io)?;
                        wr.flush().await.map_err(Error::Io)?;
                        rv_stats::add(rv_stats::Slot::VpnUp, payload.len() as u64);
                    }
                    None => return Ok(()),
                },
                res = read_uot_packet(&mut rd) => match res {
                    Ok((src, payload)) => reply(src, &payload),
                    Err(_) => return Ok(()),
                }
            }
        }
    }
}

struct AnyTlsStream {
    session: Rc<Session>,
    sid: u32,
    rx: mpsc::UnboundedReceiver<Bytes>,
    pending: Bytes,
    closed: bool,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.session.send(CMD_FIN, self.sid, Bytes::new());
            self.session.streams.borrow_mut().remove(&self.sid);
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.pending.is_empty() {
            let take = self.pending.len().min(buf.remaining());
            buf.put_slice(&self.pending.split_to(take));
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(mut chunk)) => {
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk.split_to(take));
                if !chunk.is_empty() {
                    self.pending = chunk;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.closed || !self.session.is_alive() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "anytls: stream closed")));
        }
        let take = buf.len().min(MAX_FRAME_LEN);
        match self.session.send(CMD_PSH, self.sid, Bytes::copy_from_slice(&buf[..take])) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            let _ = self.session.send(CMD_FIN, self.sid, Bytes::new());
            self.session.streams.borrow_mut().remove(&self.sid);
        }
        Poll::Ready(Ok(()))
    }
}

fn encode_frame(out: &mut BytesMut, cmd: u8, sid: u32, data: &[u8]) {
    out.put_u8(cmd);
    out.put_u32(sid);
    out.put_u16(data.len() as u16);
    out.put_slice(data);
}

fn encode_socks_addr(out: &mut BytesMut, dest: &Address, port: u16) -> Result<(), Error> {
    match dest {
        Address::Ipv4(ip) => {
            out.put_u8(0x01);
            out.put_slice(ip);
        }
        Address::Domain(d) => {
            if d.len() > 255 {
                return Err(Error::Config("anytls: domain too long".into()));
            }
            out.put_u8(0x03);
            out.put_u8(d.len() as u8);
            out.put_slice(d.as_bytes());
        }
        Address::Ipv6(ip) => {
            out.put_u8(0x04);
            out.put_slice(ip);
        }
    }
    out.put_u16(port);
    Ok(())
}

fn encode_uot_packet(out: &mut BytesMut, dst: SocketAddr, payload: &[u8]) {
    match dst {
        SocketAddr::V4(v4) => {
            out.put_u8(0x01);
            out.put_slice(&v4.ip().octets());
            out.put_u16(v4.port());
        }
        SocketAddr::V6(v6) => {
            out.put_u8(0x04);
            out.put_slice(&v6.ip().octets());
            out.put_u16(v6.port());
        }
    }
    out.put_u16(payload.len() as u16);
    out.put_slice(payload);
}

async fn read_uot_packet<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(SocketAddr, Vec<u8>)> {
    let atyp = r.read_u8().await?;
    let ip = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x04 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        0x03 => {
            let len = r.read_u8().await? as usize;
            let mut host = vec![0u8; len];
            r.read_exact(&mut host).await?;
            std::str::from_utf8(&host)
                .ok()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "uot: non-ip domain"))?
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "uot: bad atyp")),
    };
    let port = r.read_u16().await?;
    let len = r.read_u16().await? as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok((SocketAddr::new(ip, port), payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_anytls_frame_and_socks_addr() {
        let mut buf = BytesMut::new();
        encode_frame(&mut buf, CMD_PSH, 42, b"hello");
        assert_eq!(&buf[..7], &[CMD_PSH, 0, 0, 0, 42, 0, 5]);
        assert_eq!(&buf[7..], b"hello");

        let mut addr = BytesMut::new();
        encode_socks_addr(&mut addr, &Address::Domain("example.com".into()), 443).unwrap();
        assert_eq!(addr[0], 0x03);
        assert_eq!(addr[1], 11);
        assert_eq!(&addr[2..13], b"example.com");
        assert_eq!(&addr[13..15], &443u16.to_be_bytes());
    }

    #[tokio::test]
    async fn roundtrips_uot_packet() {
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut buf = BytesMut::new();
        encode_uot_packet(&mut buf, dst, b"dns-query");
        let mut cursor = io::Cursor::new(buf.freeze());
        let (addr, payload) = read_uot_packet(&mut cursor).await.unwrap();
        assert_eq!(addr, dst);
        assert_eq!(payload, b"dns-query");
    }
}
