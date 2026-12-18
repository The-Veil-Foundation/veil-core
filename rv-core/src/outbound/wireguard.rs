use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blake2::{Blake2s256, Digest};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use rv_config::{Outbound, WireGuard};
use rv_net::Protect;
use rv_vless::Address;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{BoxStream, Error};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";

const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_TRANSPORT: u8 = 4;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REKEY_AFTER: Duration = Duration::from_secs(120);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const TCP_BUF: usize = 256 * 1024;
const UDP_BUF: usize = 64 * 1024;
const QUEUE_CAP: usize = 1024;

// --- Noise_IKpsk2 crypto helpers ---

fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn blake2s_128_mac(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    // Keyed BLAKE2s-128 per WireGuard spec (MAC(key, msg)).
    use blake2::Blake2sMac;
    use blake2::digest::consts::U16;
    use blake2::digest::{KeyInit, Mac};
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect("blake2s mac key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hmac_blake2s(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let t0 = hmac_blake2s(key, &[input]);
    hmac_blake2s(&t0, &[&[0x01]])
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    let t2 = hmac_blake2s(&t0, &[&t1, &[0x02]]);
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    let t2 = hmac_blake2s(&t0, &[&t1, &[0x02]]);
    let t3 = hmac_blake2s(&t0, &[&t2, &[0x03]]);
    (t1, t2, t3)
}

fn aead_seal(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    let k = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("aead key"));
    let mut out = plaintext.to_vec();
    k.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(aad), &mut out)
        .expect("aead seal");
    out
}

fn aead_open(key: &[u8; 32], counter: u64, ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    let k = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).ok()?);
    let mut buf = ciphertext.to_vec();
    let plain = k.open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(aad), &mut buf).ok()?;
    let len = plain.len();
    buf.truncate(len);
    Some(buf)
}

fn tai64n_now() -> [u8; 12] {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs().wrapping_add(0x4000_0000_0000_000a);
    let nanos = d.subsec_nanos();
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let _ = SystemRandom::new().fill(&mut b);
    b
}

struct HandshakeInitiator {
    sender_index: u32,
    ephemeral_priv: StaticSecret,
    ck: [u8; 32],
    h: [u8; 32],
}

struct TransportKeys {
    local_index: u32,
    peer_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_nonce: u64,
    created: Instant,
}

impl HandshakeInitiator {
    fn create(
        static_priv: &StaticSecret,
        peer_pub: &PublicKey,
        reserved: [u8; 3],
    ) -> (Self, [u8; 148]) {
        let static_pub = PublicKey::from(static_priv);
        let ck0 = blake2s_256(&[CONSTRUCTION]);
        let h0 = blake2s_256(&[&ck0, IDENTIFIER]);
        let h = blake2s_256(&[&h0, peer_pub.as_bytes()]);

        let ephemeral_priv = StaticSecret::from(random_bytes::<32>());
        let ephemeral_pub = PublicKey::from(&ephemeral_priv);

        let ck = kdf1(&ck0, ephemeral_pub.as_bytes());
        let h = blake2s_256(&[&h, ephemeral_pub.as_bytes()]);

        let dh_es = ephemeral_priv.diffie_hellman(peer_pub);
        let (ck, k) = kdf2(&ck, dh_es.as_bytes());
        let enc_static = aead_seal(&k, 0, static_pub.as_bytes(), &h);
        let h = blake2s_256(&[&h, &enc_static]);

        let dh_ss = static_priv.diffie_hellman(peer_pub);
        let (ck, k) = kdf2(&ck, dh_ss.as_bytes());
        let ts = tai64n_now();
        let enc_ts = aead_seal(&k, 0, &ts, &h);
        let h = blake2s_256(&[&h, &enc_ts]);

        let sender_index = u32::from_le_bytes(random_bytes::<4>()).max(1);
        let mut msg = [0u8; 148];
        msg[0] = MSG_INITIATION;
        msg[1..4].copy_from_slice(&reserved);
        msg[4..8].copy_from_slice(&sender_index.to_le_bytes());
        msg[8..40].copy_from_slice(ephemeral_pub.as_bytes());
        msg[40..88].copy_from_slice(&enc_static);
        msg[88..116].copy_from_slice(&enc_ts);

        let mac1_key = blake2s_256(&[LABEL_MAC1, peer_pub.as_bytes()]);
        let mac1 = blake2s_128_mac(&mac1_key, &msg[0..116]);
        msg[116..132].copy_from_slice(&mac1);
        // msg[132..148] = mac2 (zeros)

        (Self { sender_index, ephemeral_priv, ck, h }, msg)
    }

    fn consume_response(
        &self,
        static_priv: &StaticSecret,
        psk: Option<&[u8; 32]>,
        resp: &[u8],
    ) -> Option<TransportKeys> {
        if resp.len() < 92 || resp[0] != MSG_RESPONSE {
            return None;
        }
        let peer_index = u32::from_le_bytes(resp[4..8].try_into().ok()?);
        let receiver_index = u32::from_le_bytes(resp[8..12].try_into().ok()?);
        if receiver_index != self.sender_index {
            return None;
        }
        let mut peer_eph_bytes = [0u8; 32];
        peer_eph_bytes.copy_from_slice(&resp[12..44]);
        let peer_eph = PublicKey::from(peer_eph_bytes);
        let enc_nothing = &resp[44..60];

        let ck = kdf1(&self.ck, peer_eph.as_bytes());
        let h = blake2s_256(&[&self.h, peer_eph.as_bytes()]);

        let dh_ee = self.ephemeral_priv.diffie_hellman(&peer_eph);
        let ck = kdf1(&ck, dh_ee.as_bytes());

        let dh_se = static_priv.diffie_hellman(&peer_eph);
        let ck = kdf1(&ck, dh_se.as_bytes());

        let psk_bytes = psk.copied().unwrap_or([0u8; 32]);
        let (ck, tau, k) = kdf3(&ck, &psk_bytes);
        let h = blake2s_256(&[&h, &tau]);

        let plain = aead_open(&k, 0, enc_nothing, &h)?;
        if !plain.is_empty() {
            return None;
        }

        let (send_key, recv_key) = kdf2(&ck, b"");
        Some(TransportKeys {
            local_index: self.sender_index,
            peer_index,
            send_key,
            recv_key,
            send_nonce: 0,
            created: Instant::now(),
        })
    }
}

impl TransportKeys {
    fn encrypt(&mut self, reserved: [u8; 3], ip_packet: &[u8]) -> Vec<u8> {
        let nonce = self.send_nonce;
        self.send_nonce = self.send_nonce.wrapping_add(1);
        let padded_len = if ip_packet.is_empty() { 0 } else { (ip_packet.len() + 15) & !15 };
        let mut plain = vec![0u8; padded_len];
        plain[..ip_packet.len()].copy_from_slice(ip_packet);
        let ct = aead_seal(&self.send_key, nonce, &plain, b"");
        let mut out = Vec::with_capacity(16 + ct.len());
        out.push(MSG_TRANSPORT);
        out.extend_from_slice(&reserved);
        out.extend_from_slice(&self.peer_index.to_le_bytes());
        out.extend_from_slice(&nonce.to_le_bytes());
        out.extend_from_slice(&ct);
        out
    }

    fn decrypt(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < 32 || pkt[0] != MSG_TRANSPORT {
            return None;
        }
        let receiver = u32::from_le_bytes(pkt[4..8].try_into().ok()?);
        if receiver != self.local_index {
            return None;
        }
        let nonce = u64::from_le_bytes(pkt[8..16].try_into().ok()?);
        let plain = aead_open(&self.recv_key, nonce, &pkt[16..], b"")?;
        // Trim WireGuard padding according to IPv4/IPv6 total length header.
        if plain.is_empty() {
            return Some(Vec::new()); // keepalive
        }
        let trimmed_len = match plain[0] >> 4 {
            4 if plain.len() >= 20 => u16::from_be_bytes([plain[2], plain[3]]) as usize,
            6 if plain.len() >= 40 => 40 + u16::from_be_bytes([plain[4], plain[5]]) as usize,
            _ => return None,
        };
        if trimmed_len > plain.len() {
            return None;
        }
        Some(plain[..trimmed_len].to_vec())
    }
}

// --- Virtual smoltcp IP device ---

struct Dev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct RxTok(Vec<u8>);
struct TxTok<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for RxTok {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for Dev {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(RxTok, TxTok<'_>)> {
        let p = self.rx.pop_front()?;
        Some((RxTok(p), TxTok(&mut self.tx)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<TxTok<'_>> {
        (self.tx.len() < QUEUE_CAP).then_some(TxTok(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

// --- WireGuard Outbound Client ---

pub struct Client {
    cfg: WireGuard,
    family: rv_config::Family,
    protect: Option<Protect>,
    tunnel: RefCell<Option<Rc<Tunnel>>>,
    connecting: tokio::sync::Mutex<()>,
}

struct Tunnel {
    iface: RefCell<Interface>,
    dev: RefCell<Dev>,
    sockets: RefCell<SocketSet<'static>>,
    poke: tokio::sync::Notify,
    next_port: Cell<u16>,
    born: Instant,
    closed: Cell<bool>,
    task: RefCell<Option<tokio::task::AbortHandle>>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.closed.set(true);
        if let Some(h) = self.task.borrow_mut().take() {
            h.abort();
        }
    }
}

impl Tunnel {
    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_millis(self.born.elapsed().as_millis() as i64)
    }

    fn alloc_port(&self) -> u16 {
        let p = self.next_port.get();
        let next = if p >= 60000 { 20000 } else { p + 1 };
        self.next_port.set(next);
        p
    }

    fn poll_stack(&self) -> Option<Duration> {
        let now = self.now();
        let mut iface = self.iface.borrow_mut();
        let mut socks = self.sockets.borrow_mut();
        let mut dev = self.dev.borrow_mut();
        iface.poll(now, &mut *dev, &mut socks);
        iface.poll_delay(now, &socks).map(|d| Duration::from_millis(d.total_millis().max(1)))
    }
}

impl Client {
    pub fn new(ob: &Outbound, cfg: &WireGuard, protect: Option<Protect>) -> Result<Rc<Self>, Error> {
        Ok(Rc::new(Self {
            cfg: cfg.clone(),
            family: ob.stream.sockopt.family,
            protect,
            tunnel: RefCell::new(None),
            connecting: tokio::sync::Mutex::new(()),
        }))
    }

    pub fn reset(&self) {
        if let Some(t) = self.tunnel.borrow_mut().take() {
            t.closed.set(true);
            if let Some(h) = t.task.borrow_mut().take() {
                h.abort();
            }
        }
    }

    async fn get_tunnel(&self) -> Result<Rc<Tunnel>, Error> {
        if let Some(t) = self.tunnel.borrow().as_ref().filter(|t| !t.closed.get()).cloned() {
            return Ok(t);
        }
        let _guard = self.connecting.lock().await;
        if let Some(t) = self.tunnel.borrow().as_ref().filter(|t| !t.closed.get()).cloned() {
            return Ok(t);
        }

        let ips = rv_net::resolve_protected(&self.cfg.address, self.protect.as_ref()).await?;
        let peer_ip = crate::outbound::dial::udp_ip(&ips, self.family)
            .ok_or_else(|| Error::Io(io::ErrorKind::NotFound.into()))?;
        let peer_addr = SocketAddr::new(peer_ip, self.cfg.port);
        let sock = rv_net::udp_socket(peer_addr.is_ipv6(), self.protect.as_ref())?;
        sock.connect(peer_addr).await?;

        let static_priv = StaticSecret::from(self.cfg.private_key);
        let peer_pub = PublicKey::from(self.cfg.peer_public_key);
        let keys = do_handshake(&sock, &static_priv, &peer_pub, self.cfg.preshared_key.as_ref(), self.cfg.reserved).await?;

        let mut dev = Dev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: self.cfg.mtu,
        };
        let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, smoltcp::time::Instant::from_millis(0));
        let mut has_v4 = false;
        let mut has_v6 = false;
        iface.update_ip_addrs(|addrs| {
            for s in &self.cfg.local_addresses {
                if let Some(cidr) = parse_cidr(s) {
                    match cidr {
                        IpCidr::Ipv4(_) => has_v4 = true,
                        IpCidr::Ipv6(_) => has_v6 = true,
                    }
                    let _ = addrs.push(cidr);
                }
            }
            if !has_v4 && !has_v6 {
                let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 32));
                has_v4 = true;
            }
        });
        if has_v4 {
            let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        }
        if has_v6 {
            let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
        }

        let tunnel = Rc::new(Tunnel {
            iface: RefCell::new(iface),
            dev: RefCell::new(dev),
            sockets: RefCell::new(SocketSet::new(vec![])),
            poke: tokio::sync::Notify::new(),
            next_port: Cell::new(20000),
            born: Instant::now(),
            closed: Cell::new(false),
            task: RefCell::new(None),
        });

        let t_bg = Rc::downgrade(&tunnel);
        let psk = self.cfg.preshared_key;
        let reserved = self.cfg.reserved;
        let handle = tokio::task::spawn_local(async move {
            let mut keys = keys;
            let mut pending_hs: Option<HandshakeInitiator> = None;
            let mut buf = [0u8; 2048];
            let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
            keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                let Some(t) = t_bg.upgrade() else { return };
                if t.closed.get() {
                    return;
                }
                let delay = t.poll_stack();
                // Drain outgoing IP packets from smoltcp and encrypt via WireGuard.
                loop {
                    let pkt = t.dev.borrow_mut().tx.pop_front();
                    let Some(pkt) = pkt else { break };
                    let wire = keys.encrypt(reserved, &pkt);
                    let _ = sock.send(&wire).await;
                }
                if keys.created.elapsed() >= REKEY_AFTER && pending_hs.is_none() {
                    let (hs, msg) = HandshakeInitiator::create(&static_priv, &peer_pub, reserved);
                    let _ = sock.send(&msg).await;
                    pending_hs = Some(hs);
                }

                let sleep_dur = delay.unwrap_or(Duration::from_millis(250)).min(Duration::from_secs(1));
                tokio::select! {
                    r = sock.recv(&mut buf) => match r {
                        Ok(n) if n > 0 => {
                            let pkt = &buf[..n];
                            if pkt[0] == MSG_TRANSPORT {
                                if let Some(ip_pkt) = keys.decrypt(pkt)
                                    && !ip_pkt.is_empty()
                                {
                                    t.dev.borrow_mut().rx.push_back(ip_pkt);
                                    t.poll_stack();
                                }
                            } else if pkt[0] == MSG_RESPONSE
                                && let Some(hs) = pending_hs.as_ref()
                                && let Some(new_keys) = hs.consume_response(&static_priv, psk.as_ref(), pkt)
                            {
                                keys = new_keys;
                                pending_hs = None;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => {
                            t.closed.set(true);
                            return;
                        }
                    },
                    _ = t.poke.notified() => {}
                    _ = keepalive.tick() => {
                        let wire = keys.encrypt(reserved, &[]);
                        let _ = sock.send(&wire).await;
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        });
        *tunnel.task.borrow_mut() = Some(handle.abort_handle());
        *self.tunnel.borrow_mut() = Some(tunnel.clone());
        Ok(tunnel)
    }

    pub async fn connect(&self, dest: Address, port: u16) -> Result<BoxStream, Error> {
        let ip = match dest {
            Address::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4)),
            Address::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6)),
            Address::Domain(ref host) => {
                let ips = rv_net::resolve_protected(host, self.protect.as_ref()).await?;
                crate::outbound::dial::udp_ip(&ips, self.family)
                    .ok_or_else(|| Error::Io(io::ErrorKind::NotFound.into()))?
            }
        };
        let tunnel = self.get_tunnel().await?;
        let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        let local_port = tunnel.alloc_port();
        let remote = IpEndpoint::new(to_smol_ip(ip), port);
        {
            let mut iface = tunnel.iface.borrow_mut();
            sock.connect(iface.context(), remote, local_port)
                .map_err(|e| Error::Io(io::Error::other(format!("wg tcp connect: {e:?}"))))?;
        }
        let handle = tunnel.sockets.borrow_mut().add(sock);
        tunnel.poke.notify_one();

        let stream = WgTcpStream { tunnel: tunnel.clone(), handle };
        // Wait until TCP handshake completes.
        tokio::time::timeout(CONNECT_TIMEOUT, poll_fn(|cx| {
            let mut socks = stream.tunnel.sockets.borrow_mut();
            let s = socks.get_mut::<tcp::Socket>(stream.handle);
            match s.state() {
                tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(())),
                tcp::State::Closed | tcp::State::Closing | tcp::State::TimeWait => {
                    Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, "wg tcp closed")))
                }
                _ => {
                    s.register_send_waker(cx.waker());
                    s.register_recv_waker(cx.waker());
                    stream.tunnel.poke.notify_one();
                    Poll::Pending
                }
            }
        }))
        .await
        .map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, "wg tcp connect timeout")))??;

        Ok(Box::new(stream))
    }

    pub async fn udp_session(
        &self,
        first: (SocketAddr, Vec<u8>),
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        let tunnel = self.get_tunnel().await?;
        let rx_buf = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; UDP_BUF]);
        let tx_buf = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; UDP_BUF]);
        let mut sock = udp::Socket::new(rx_buf, tx_buf);
        let local_port = tunnel.alloc_port();
        sock.bind(local_port)
            .map_err(|e| Error::Io(io::Error::other(format!("wg udp bind: {e:?}"))))?;
        let handle = tunnel.sockets.borrow_mut().add(sock);

        struct Cleanup {
            tunnel: Rc<Tunnel>,
            handle: SocketHandle,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                self.tunnel.sockets.borrow_mut().remove(self.handle);
            }
        }
        let _cleanup = Cleanup { tunnel: tunnel.clone(), handle };

        let send_one = |dst: SocketAddr, data: &[u8]| {
            let mut socks = tunnel.sockets.borrow_mut();
            let s = socks.get_mut::<udp::Socket>(handle);
            let ep = IpEndpoint::new(to_smol_ip(dst.ip()), dst.port());
            if s.send_slice(data, ep).is_ok() {
                rv_stats::add(rv_stats::Slot::VpnUp, data.len() as u64);
            }
            tunnel.poke.notify_one();
        };

        send_one(first.0, &first.1);

        let mut recv_buf = vec![0u8; 65536];
        loop {
            tokio::select! {
                pkt = rx.recv() => match pkt {
                    Some((dst, payload)) => send_one(dst, &payload),
                    None => return Ok(()),
                },
                res = poll_fn(|cx| {
                    let mut socks = tunnel.sockets.borrow_mut();
                    let s = socks.get_mut::<udp::Socket>(handle);
                    match s.recv_slice(&mut recv_buf) {
                        Ok((n, meta)) => {
                            let src = SocketAddr::new(from_smol_ip(meta.endpoint.addr), meta.endpoint.port);
                            Poll::Ready(Some((src, n)))
                        }
                        Err(udp::RecvError::Exhausted) => {
                            s.register_recv_waker(cx.waker());
                            Poll::Pending
                        }
                        Err(_) => Poll::Ready(None),
                    }
                }) => match res {
                    Some((src, n)) => reply(src, &recv_buf[..n]),
                    None => return Ok(()),
                }
            }
        }
    }
}

async fn do_handshake(
    sock: &UdpSocket,
    static_priv: &StaticSecret,
    peer_pub: &PublicKey,
    psk: Option<&[u8; 32]>,
    reserved: [u8; 3],
) -> Result<TransportKeys, Error> {
    let mut buf = [0u8; 256];
    for attempt in 0..3 {
        let (hs, msg) = HandshakeInitiator::create(static_priv, peer_pub, reserved);
        sock.send(&msg).await?;
        let wait = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            loop {
                let n = sock.recv(&mut buf).await?;
                if let Some(keys) = hs.consume_response(static_priv, psk, &buf[..n]) {
                    return io::Result::Ok(keys);
                }
            }
        })
        .await;
        if let Ok(Ok(keys)) = wait {
            return Ok(keys);
        }
        tracing::debug!("wireguard handshake attempt {} timed out", attempt + 1);
    }
    Err(Error::Io(io::Error::new(io::ErrorKind::TimedOut, "wireguard: handshake timeout")))
}

struct WgTcpStream {
    tunnel: Rc<Tunnel>,
    handle: SocketHandle,
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        let mut socks = self.tunnel.sockets.borrow_mut();
        let s = socks.get_mut::<tcp::Socket>(self.handle);
        s.abort();
        socks.remove(self.handle);
        self.tunnel.poke.notify_one();
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut socks = self.tunnel.sockets.borrow_mut();
        let s = socks.get_mut::<tcp::Socket>(self.handle);
        if s.can_recv() {
            match s.recv_slice(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    self.tunnel.poke.notify_one();
                    Poll::Ready(Ok(()))
                }
                Err(_) => Poll::Ready(Ok(())),
            }
        } else if !s.may_recv() || matches!(s.state(), tcp::State::Closed | tcp::State::Closing | tcp::State::TimeWait) {
            Poll::Ready(Ok(()))
        } else {
            s.register_recv_waker(cx.waker());
            Poll::Pending
        }
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut socks = self.tunnel.sockets.borrow_mut();
        let s = socks.get_mut::<tcp::Socket>(self.handle);
        if s.can_send() {
            match s.send_slice(buf) {
                Ok(n) => {
                    self.tunnel.poke.notify_one();
                    Poll::Ready(Ok(n))
                }
                Err(_) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "wg tcp write"))),
            }
        } else if !s.may_send() {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "wg tcp closed")))
        } else {
            s.register_send_waker(cx.waker());
            Poll::Pending
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tunnel.poke.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut socks = self.tunnel.sockets.borrow_mut();
        let s = socks.get_mut::<tcp::Socket>(self.handle);
        s.close();
        self.tunnel.poke.notify_one();
        Poll::Ready(Ok(()))
    }
}

fn parse_cidr(s: &str) -> Option<IpCidr> {
    let (ip_s, prefix_s) = s.trim().split_once('/').unwrap_or((s.trim(), ""));
    let ip: IpAddr = ip_s.parse().ok()?;
    let prefix: u8 = if prefix_s.is_empty() {
        if ip.is_ipv4() { 32 } else { 128 }
    } else {
        prefix_s.parse().ok()?
    };
    Some(IpCidr::new(to_smol_ip(ip), prefix))
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from_octets(v4.octets())),
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from_octets(v6.octets())),
    }
}

fn from_smol_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.octets())),
        IpAddress::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6.octets())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_ikpsk2_handshake_and_transport_roundtrip() {
        let client_priv = StaticSecret::from([0x11; 32]);
        let client_pub = PublicKey::from(&client_priv);
        let server_priv = StaticSecret::from([0x22; 32]);
        let server_pub = PublicKey::from(&server_priv);
        let psk = [0x33; 32];

        // Client initiates
        let (init, msg1) = HandshakeInitiator::create(&client_priv, &server_pub, [1, 2, 3]);
        assert_eq!(msg1[0], MSG_INITIATION);
        assert_eq!(&msg1[1..4], &[1, 2, 3]);

        // Server verifies msg1 and responds
        let ck0 = blake2s_256(&[CONSTRUCTION]);
        let h0 = blake2s_256(&[&ck0, IDENTIFIER]);
        let h = blake2s_256(&[&h0, server_pub.as_bytes()]);

        let mut c_eph_bytes = [0u8; 32];
        c_eph_bytes.copy_from_slice(&msg1[8..40]);
        let c_eph = PublicKey::from(c_eph_bytes);
        let ck = kdf1(&ck0, c_eph.as_bytes());
        let h = blake2s_256(&[&h, c_eph.as_bytes()]);

        let dh_es = server_priv.diffie_hellman(&c_eph);
        let (ck, k) = kdf2(&ck, dh_es.as_bytes());
        let dec_static = aead_open(&k, 0, &msg1[40..88], &h).expect("decrypt static");
        assert_eq!(dec_static.as_slice(), client_pub.as_bytes());
        let h = blake2s_256(&[&h, &msg1[40..88]]);

        let dh_ss = server_priv.diffie_hellman(&client_pub);
        let (ck, k) = kdf2(&ck, dh_ss.as_bytes());
        let dec_ts = aead_open(&k, 0, &msg1[88..116], &h).expect("decrypt ts");
        assert_eq!(dec_ts.len(), 12);
        let h = blake2s_256(&[&h, &msg1[88..116]]);

        // Server builds msg2
        let s_eph_priv = StaticSecret::from([0x44; 32]);
        let s_eph_pub = PublicKey::from(&s_eph_priv);
        let ck = kdf1(&ck, s_eph_pub.as_bytes());
        let h = blake2s_256(&[&h, s_eph_pub.as_bytes()]);
        let ck = kdf1(&ck, s_eph_priv.diffie_hellman(&c_eph).as_bytes());
        let ck = kdf1(&ck, s_eph_priv.diffie_hellman(&client_pub).as_bytes());
        let (ck, tau, k) = kdf3(&ck, &psk);
        let h = blake2s_256(&[&h, &tau]);
        let enc_nothing = aead_seal(&k, 0, b"", &h);
        let (server_recv_key, server_send_key) = kdf2(&ck, b"");

        let mut msg2 = [0u8; 92];
        msg2[0] = MSG_RESPONSE;
        msg2[4..8].copy_from_slice(&99u32.to_le_bytes());
        msg2[8..12].copy_from_slice(&init.sender_index.to_le_bytes());
        msg2[12..44].copy_from_slice(s_eph_pub.as_bytes());
        msg2[44..60].copy_from_slice(&enc_nothing);

        // Client consumes msg2
        let mut client_keys = init.consume_response(&client_priv, Some(&psk), &msg2).expect("consume msg2");
        assert_eq!(client_keys.send_key, server_recv_key);
        assert_eq!(client_keys.recv_key, server_send_key);

        // Transport encrypt/decrypt roundtrip with minimal IPv4 packet
        let mut ipv4 = vec![0u8; 28];
        ipv4[0] = 0x45;
        ipv4[2..4].copy_from_slice(&28u16.to_be_bytes());
        let wire = client_keys.encrypt([1, 2, 3], &ipv4);
        assert_eq!(&wire[0..4], &[MSG_TRANSPORT, 1, 2, 3]);

        let server_keys = TransportKeys {
            local_index: 99,
            peer_index: init.sender_index,
            send_key: server_send_key,
            recv_key: server_recv_key,
            send_nonce: 0,
            created: Instant::now(),
        };
        let decrypted = server_keys.decrypt(&wire).expect("decrypt transport");
        assert_eq!(decrypted, ipv4);
    }
}
