use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use petrified::encrypted::PacketConn;
use petrified::network::Config as IronConfig;
use petrified::types::{Event as IronEvent, PacketConn as _, PeerId, PrivateKey, PublicKey, StdPlatform};
use ring::rand::{SecureRandom, SystemRandom};
use rv_config::{Family, Outbound, Profile, QuicParams, Ws, Yggdrasil};
use rv_net::{DialOptions, Protect};
use rv_tls::{ClientConfig as TlsConfig, Fingerprint, Verify};
use rv_vless::Address;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv6Address};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};
use yggdrasil_proto::address::{addr_for_key, subnet_for_key};
use yggdrasil_proto::handshake::{HEADER_LEN, MAX_PASSWORD_LEN, Metadata};
use yggdrasil_proto::ipv6::{Incoming, KeyStore, Outgoing};
use yggdrasil_proto::session::{TYPE_SESSION_PROTO, TYPE_SESSION_TRAFFIC};

use crate::outbound::{Proxy, dial};
use crate::transport::ws;
use crate::{BoxStream, Error};

const DEFAULT_MAX_MESSAGE_SIZE: u64 = 65535 * 2;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const PEER_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_READY_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const TCP_BUF: usize = 256 * 1024;
const UDP_BUF: usize = 64 * 1024;
const QUEUE_CAP: usize = 1024;
const READ_BUF_SIZE: usize = 64 * 1024;

// --- Peer URI parsing ---

#[derive(Clone, Debug, PartialEq, Eq)]
enum PeerScheme {
    Tcp,
    Tls,
    Ws,
    Wss,
    Quic,
}

#[derive(Clone, Debug)]
struct ParsedPeer {
    raw: String,
    scheme: PeerScheme,
    host: String,
    port: u16,
    path: String,
    sni: Option<String>,
    priority: u8,
    password: Vec<u8>,
    pinned_keys: HashSet<PublicKey>,
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_peer_uri(raw: &str, default_password: &str) -> Result<ParsedPeer, Error> {
    let trimmed = raw.trim();
    let without_frag = trimmed.split('#').next().unwrap_or("");
    let (scheme_str, rest) = without_frag
        .split_once("://")
        .ok_or_else(|| Error::Config(format!("yggdrasil: peer `{trimmed}` missing scheme")))?;
    let scheme = match scheme_str.to_ascii_lowercase().as_str() {
        "tcp" => PeerScheme::Tcp,
        "tls" => PeerScheme::Tls,
        "ws" => PeerScheme::Ws,
        "wss" => PeerScheme::Wss,
        "quic" => PeerScheme::Quic,
        other => return Err(Error::Config(format!("yggdrasil: unsupported peer scheme `{other}`"))),
    };
    let (before_query, raw_query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path_raw) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], &before_query[idx..]),
        None => (before_query, "/"),
    };
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port_str) = if let Some(after_open) = host_port.strip_prefix('[') {
        let (h, tail) = after_open
            .split_once(']')
            .ok_or_else(|| Error::Config(format!("yggdrasil: invalid IPv6 host in `{trimmed}`")))?;
        let p = tail
            .strip_prefix(':')
            .ok_or_else(|| Error::Config(format!("yggdrasil: missing port in `{trimmed}`")))?;
        (h.to_string(), p)
    } else {
        let (h, p) = host_port
            .rsplit_once(':')
            .ok_or_else(|| Error::Config(format!("yggdrasil: missing port in `{trimmed}`")))?;
        (h.to_string(), p)
    };
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| Error::Config(format!("yggdrasil: invalid port in `{trimmed}`")))?;
    if host.is_empty() {
        return Err(Error::Config(format!("yggdrasil: missing host in `{trimmed}`")));
    }

    let mut priority = 0u8;
    let mut password = default_password.as_bytes().to_vec();
    let mut pinned_keys = HashSet::new();
    let mut explicit_sni: Option<String> = None;

    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        if val.is_empty() {
            continue;
        }
        match k {
            "priority" => {
                priority = val
                    .parse::<u8>()
                    .map_err(|_| Error::Config(format!("yggdrasil: invalid priority `{val}`")))?;
            }
            "password" => {
                if val.len() > MAX_PASSWORD_LEN {
                    return Err(Error::Config("yggdrasil: peer password exceeds 64 bytes".into()));
                }
                password = val.into_bytes();
            }
            "key" => {
                let decoded = hex::decode(val.trim())
                    .map_err(|_| Error::Config(format!("yggdrasil: invalid hex key in `{trimmed}`")))?;
                let mut bytes = [0u8; 32];
                let len = decoded.len().min(32);
                bytes[..len].copy_from_slice(&decoded[..len]);
                pinned_keys.insert(PublicKey(bytes));
            }
            "sni" => {
                if val.parse::<IpAddr>().is_err() {
                    explicit_sni = Some(val);
                }
            }
            _ => {}
        }
    }

    let sni = explicit_sni.or_else(|| {
        (host.parse::<IpAddr>().is_err() && !host.contains('%')).then(|| host.clone())
    });

    Ok(ParsedPeer {
        raw: trimmed.to_string(),
        scheme,
        host,
        port,
        path: if path_raw.is_empty() { "/".into() } else { path_raw.to_string() },
        sni,
        priority,
        password,
        pinned_keys,
    })
}

fn random_seed() -> [u8; 32] {
    let mut b = [0u8; 32];
    let _ = SystemRandom::new().fill(&mut b);
    b
}

// --- Virtual smoltcp IPv6 device ---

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

// --- Sans-IO Ironwood + smoltcp mesh session ---

struct PeerSlot {
    writer_wake: Rc<Notify>,
    closed: Rc<Cell<bool>>,
    closed_notify: Rc<Notify>,
}

struct MeshState {
    conn: PacketConn,
    key_store: KeyStore,
    peers: HashMap<PeerId, PeerSlot>,
}

struct Mesh {
    secret: PrivateKey,
    public: PublicKey,
    own_v6: Ipv6Addr,
    mtu: usize,
    state: RefCell<MeshState>,
    iface: RefCell<Interface>,
    dev: RefCell<Dev>,
    sockets: RefCell<SocketSet<'static>>,
    poke: Notify,
    timer_wake: Notify,
    peer_ready: Notify,
    active_peers: Cell<usize>,
    failed_initial: Cell<usize>,
    total_peers: usize,
    last_peer_error: RefCell<Option<String>>,
    next_port: Cell<u16>,
    born: Instant,
    closed: Cell<bool>,
    tasks: RefCell<Vec<tokio::task::AbortHandle>>,
}

impl Drop for Mesh {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Mesh {
    fn shutdown(&self) {
        if self.closed.replace(true) {
            return;
        }
        for h in self.tasks.borrow_mut().drain(..) {
            h.abort();
        }
        let mut st = self.state.borrow_mut();
        let _ = st.conn.close();
        for slot in st.peers.values() {
            slot.closed.set(true);
            slot.closed_notify.notify_waiters();
        }
        st.peers.clear();
        self.peer_ready.notify_waiters();
        self.poke.notify_waiters();
        self.timer_wake.notify_waiters();
    }

    fn smol_now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_millis(self.born.elapsed().as_millis() as i64)
    }

    fn alloc_port(&self) -> u16 {
        let p = self.next_port.get();
        let next = if p >= 60000 { 20000 } else { p + 1 };
        self.next_port.set(next);
        p
    }

    fn poll_stack(&self) -> Option<Duration> {
        let now = self.smol_now();
        let mut iface = self.iface.borrow_mut();
        let mut socks = self.sockets.borrow_mut();
        let mut dev = self.dev.borrow_mut();
        iface.poll(now, &mut *dev, &mut socks);
        iface.poll_delay(now, &socks).map(|d| Duration::from_millis(d.total_millis().max(1)))
    }

    fn send_traffic(st: &mut MeshState, dest: &PublicKey, ip_packet: &[u8]) {
        let mut framed = Vec::with_capacity(ip_packet.len() + 1);
        framed.push(TYPE_SESSION_TRAFFIC);
        framed.extend_from_slice(ip_packet);
        let _ = st.conn.write_to(&framed, dest);
    }

    fn flush_outgoing_ip(&self) {
        let mut outgoing = Vec::new();
        {
            let mut dev = self.dev.borrow_mut();
            while let Some(pkt) = dev.tx.pop_front() {
                outgoing.push(pkt);
            }
        }
        if outgoing.is_empty() {
            return;
        }
        let mut st = self.state.borrow_mut();
        let now = st.conn.now();
        st.key_store.expire(now);
        for pkt in outgoing {
            match st.key_store.outgoing(&pkt, now) {
                Ok(Outgoing::Send(dest)) => Self::send_traffic(&mut st, &dest, &pkt),
                Ok(Outgoing::Lookup(partial)) => {
                    tracing::debug!(target: "rv::yggdrasil", "path lookup for {:02x?}", &partial.0[..6]);
                    st.conn.send_lookup(&partial);
                }
                Err(e) => tracing::debug!(target: "rv::yggdrasil", "drop outgoing IPv6 packet: {e}"),
            }
        }
        self.after_conn_update(&mut st, true);
    }

    fn after_conn_update(&self, st: &mut MeshState, wake_timer: bool) {
        while let Some(IronEvent::PeerClosed { peer, .. }) = st.conn.poll_event() {
            if let Some(slot) = st.peers.get(&peer) {
                slot.closed.set(true);
                slot.closed_notify.notify_waiters();
            }
        }
        let mut deliver = Vec::new();
        let now = st.conn.now();
        st.key_store.expire(now);
        while let Some((from, pkt)) = st.conn.recv() {
            match pkt.first() {
                Some(&TYPE_SESSION_TRAFFIC) => {
                    let payload = &pkt[1..];
                    let (verdict, released) = st.key_store.incoming(from, payload, self.mtu as u64, now);
                    for held in released {
                        Self::send_traffic(st, &from, &held);
                    }
                    match verdict {
                        Incoming::Deliver => deliver.push(payload.to_vec()),
                        Incoming::TooBig(reply) => {
                            if let Ok(Outgoing::Send(dest)) = st.key_store.outgoing(&reply, now) {
                                Self::send_traffic(st, &dest, &reply);
                            }
                        }
                        Incoming::Drop => {}
                    }
                }
                Some(&TYPE_SESSION_PROTO) => {
                    // Silently ignore debug/nodeinfo queries from remote peers (privacy mode).
                }
                _ => {}
            }
        }
        for (id, slot) in &st.peers {
            if !st.conn.peer_transmit(*id).is_empty() {
                slot.writer_wake.notify_one();
            }
        }
        if wake_timer {
            self.timer_wake.notify_one();
        }
        if !deliver.is_empty() {
            let mut dev = self.dev.borrow_mut();
            for pkt in deliver {
                if dev.rx.len() < QUEUE_CAP {
                    dev.rx.push_back(pkt);
                }
            }
            drop(dev);
            self.poke.notify_one();
        }
    }

    fn handle_path_found(&self, key: PublicKey) {
        let mut st = self.state.borrow_mut();
        let now = st.conn.now();
        let released = st.key_store.update(key, now);
        tracing::debug!(
            target: "rv::yggdrasil",
            "path found for {} (releasing {} buffered packet(s))",
            addr_for_key(&key).to_ipv6(),
            released.len()
        );
        for pkt in released {
            Self::send_traffic(&mut st, &key, &pkt);
        }
        self.after_conn_update(&mut st, true);
    }
}

// --- Thread-local mesh cache (shares live Yggdrasil session across pings & hot switches) ---

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    peers: Vec<String>,
    private_key: Option<[u8; 32]>,
    mtu: usize,
    password: String,
    via_tag: Option<String>,
}

thread_local! {
    static MESH_CACHE: RefCell<HashMap<CacheKey, Weak<Mesh>>> = RefCell::new(HashMap::new());
}

fn cache_get(key: &CacheKey) -> Option<Rc<Mesh>> {
    MESH_CACHE.with(|c| {
        let mut map = c.borrow_mut();
        map.retain(|_, w| w.strong_count() > 0);
        map.get(key).and_then(Weak::upgrade).filter(|m| !m.closed.get())
    })
}

fn cache_put(key: CacheKey, mesh: &Rc<Mesh>) {
    MESH_CACHE.with(|c| {
        let mut map = c.borrow_mut();
        map.retain(|_, w| w.strong_count() > 0);
        map.insert(key, Rc::downgrade(mesh));
    });
}

fn cache_remove(key: &CacheKey) {
    MESH_CACHE.with(|c| {
        c.borrow_mut().remove(key);
    });
}

// --- Yggdrasil Outbound Client ---

pub struct Client {
    cfg: Yggdrasil,
    peers: Vec<ParsedPeer>,
    family: Family,
    protect: Option<Protect>,
    via: Option<Rc<Proxy>>,
    cache_key: CacheKey,
    mesh: RefCell<Option<Rc<Mesh>>>,
    connecting: tokio::sync::Mutex<()>,
}

impl Client {
    pub fn new(profile: &Profile, ob: &Outbound, cfg: &Yggdrasil, protect: Option<Protect>) -> Result<Rc<Self>, Error> {
        let mut peers = Vec::with_capacity(cfg.peers.len());
        for raw in &cfg.peers {
            peers.push(parse_peer_uri(raw, &cfg.password)?);
        }
        let via = match &ob.stream.sockopt.dialer_proxy {
            None => None,
            Some(dp) => match profile.outbound(dp).map(|o| &o.kind) {
                Some(k) if k.is_proxy() => {
                    dial::no_cycle(profile, dp)?;
                    Some(Rc::new(Proxy::build(profile, dp, protect.clone())?))
                }
                Some(rv_config::OutboundKind::Freedom(_)) => None,
                Some(rv_config::OutboundKind::Unsupported { reason, .. }) => {
                    return Err(Error::Unsupported(format!("dialerProxy `{dp}`: {reason}")));
                }
                _ => {
                    return Err(Error::Unsupported(format!("dialerProxy `{dp}` (only freedom or a proxy)")));
                }
            },
        };
        if via.is_some() && peers.iter().all(|p| p.scheme == PeerScheme::Quic) {
            return Err(Error::Unsupported(
                "yggdrasil: quic:// peers cannot be tunneled through dialerProxy; use tcp://, tls://, ws://, or wss:// peers".into(),
            ));
        }
        let cache_key = CacheKey {
            peers: cfg.peers.clone(),
            private_key: cfg.private_key,
            mtu: cfg.mtu,
            password: cfg.password.clone(),
            via_tag: ob.stream.sockopt.dialer_proxy.clone(),
        };
        Ok(Rc::new(Self {
            cfg: cfg.clone(),
            peers,
            family: ob.stream.sockopt.family,
            protect,
            via,
            cache_key,
            mesh: RefCell::new(None),
            connecting: tokio::sync::Mutex::new(()),
        }))
    }

    pub fn reset(&self) {
        cache_remove(&self.cache_key);
        if let Some(m) = self.mesh.borrow_mut().take() {
            m.shutdown();
        }
        if let Some(via) = &self.via {
            via.reset();
        }
    }

    async fn get_mesh(&self) -> Result<Rc<Mesh>, Error> {
        if let Some(m) = self.mesh.borrow().as_ref().filter(|m| !m.closed.get()).cloned() {
            if m.active_peers.get() > 0 {
                return Ok(m);
            }
        }
        let _guard = self.connecting.lock().await;
        if let Some(m) = self.mesh.borrow().as_ref().filter(|m| !m.closed.get()).cloned() {
            if m.active_peers.get() > 0 {
                return Ok(m);
            }
        }

        let mesh = if let Some(cached) = cache_get(&self.cache_key) {
            *self.mesh.borrow_mut() = Some(cached.clone());
            cached
        } else {
            let created = self.spawn_mesh()?;
            cache_put(self.cache_key.clone(), &created);
            *self.mesh.borrow_mut() = Some(created.clone());
            created
        };

        // Wait until at least one Yggdrasil peer finishes its metadata handshake.
        if mesh.active_peers.get() == 0 {
            let wait = async {
                loop {
                    if mesh.active_peers.get() > 0 {
                        return Ok(());
                    }
                    if mesh.closed.get() {
                        return Err(Error::Io(io::Error::other("yggdrasil: mesh closed")));
                    }
                    if mesh.failed_initial.get() >= mesh.total_peers {
                        let detail = mesh
                            .last_peer_error
                            .borrow()
                            .clone()
                            .unwrap_or_else(|| "all peers failed".into());
                        return Err(Error::Io(io::Error::other(format!("yggdrasil: {detail}"))));
                    }
                    mesh.peer_ready.notified().await;
                }
            };
            if let Err(err) = tokio::time::timeout(PEER_READY_TIMEOUT, wait)
                .await
                .unwrap_or_else(|_| {
                    let detail = mesh
                        .last_peer_error
                        .borrow()
                        .clone()
                        .unwrap_or_else(|| "timed out waiting for Yggdrasil peer".into());
                    Err(Error::Io(io::Error::new(io::ErrorKind::TimedOut, format!("yggdrasil: {detail}"))))
                })
            {
                return Err(err);
            }
        }

        Ok(mesh)
    }

    fn spawn_mesh(&self) -> Result<Rc<Mesh>, Error> {
        let seed = self.cfg.private_key.unwrap_or_else(random_seed);
        let secret = PrivateKey::from_seed(&seed);
        let public = secret.public_key();
        let own_v6 = addr_for_key(&public).to_ipv6();

        let (path_tx, mut path_rx) = mpsc::unbounded_channel();
        let config = IronConfig::default()
            .with_bloom_transform(|key| subnet_for_key(key).get_key())
            .with_peer_max_message_size(DEFAULT_MAX_MESSAGE_SIZE)
            .with_path_notify(move |key| {
                let _ = path_tx.send(*key);
            });
        let conn = PacketConn::new(&secret, StdPlatform::new(), config)
            .map_err(|e| Error::Config(format!("yggdrasil: init failed: {e}")))?;

        let mut dev = Dev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: self.cfg.mtu,
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            smoltcp::time::Instant::from_millis(0),
        );
        let own_smol = to_smol_v6(own_v6);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(own_smol), 7));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0x0200, 0, 0, 0, 0, 0, 0, 1));

        let active_peer_list: Vec<ParsedPeer> = self
            .peers
            .iter()
            .filter(|p| !(self.via.is_some() && p.scheme == PeerScheme::Quic))
            .cloned()
            .collect();
        let total_peers = active_peer_list.len().max(1);

        let mesh = Rc::new(Mesh {
            secret,
            public,
            own_v6,
            mtu: self.cfg.mtu,
            state: RefCell::new(MeshState {
                conn,
                key_store: KeyStore::new(&public),
                peers: HashMap::new(),
            }),
            iface: RefCell::new(iface),
            dev: RefCell::new(dev),
            sockets: RefCell::new(SocketSet::new(vec![])),
            poke: Notify::new(),
            timer_wake: Notify::new(),
            peer_ready: Notify::new(),
            active_peers: Cell::new(0),
            failed_initial: Cell::new(0),
            total_peers,
            last_peer_error: RefCell::new(None),
            next_port: Cell::new(20000),
            born: Instant::now(),
            closed: Cell::new(false),
            tasks: RefCell::new(Vec::new()),
        });

        tracing::info!(
            target: "rv::yggdrasil",
            "starting Yggdrasil node {} ({} peers, chained={})",
            mesh.own_v6,
            active_peer_list.len(),
            self.via.is_some()
        );

        // Task 1: smoltcp poll + path notification pump
        let m_stack = Rc::downgrade(&mesh);
        let stack_task = tokio::task::spawn_local(async move {
            loop {
                let Some(m) = m_stack.upgrade() else { return };
                if m.closed.get() {
                    return;
                }
                while let Ok(key) = path_rx.try_recv() {
                    m.handle_path_found(key);
                }
                let delay = m.poll_stack();
                m.flush_outgoing_ip();
                let sleep_dur = delay.unwrap_or(Duration::from_millis(250)).min(Duration::from_secs(1));
                tokio::select! {
                    maybe_key = path_rx.recv() => {
                        if let Some(key) = maybe_key {
                            m.handle_path_found(key);
                        } else {
                            return;
                        }
                    }
                    _ = m.poke.notified() => {}
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        });
        mesh.tasks.borrow_mut().push(stack_task.abort_handle());

        // Task 2: Ironwood protocol timers
        let m_timer = Rc::downgrade(&mesh);
        let timer_task = tokio::task::spawn_local(async move {
            loop {
                let Some(m) = m_timer.upgrade() else { return };
                if m.closed.get() {
                    return;
                }
                let deadline = {
                    let mut st = m.state.borrow_mut();
                    st.conn.handle_timeout();
                    m.after_conn_update(&mut st, false);
                    st.conn
                        .poll_timeout()
                        .map(|d| d.saturating_duration_since(st.conn.now()))
                };
                let wait = deadline.unwrap_or(Duration::from_secs(1)).min(Duration::from_secs(2));
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = m.timer_wake.notified() => {}
                }
            }
        });
        mesh.tasks.borrow_mut().push(timer_task.abort_handle());

        // Task 3+: One persistent reconnect loop per configured Yggdrasil peer
        for peer in active_peer_list {
            let m_peer = Rc::downgrade(&mesh);
            let family = self.family;
            let protect = self.protect.clone();
            let via = self.via.clone();
            let task = tokio::task::spawn_local(async move {
                run_peer_loop(m_peer, peer, family, protect, via).await;
            });
            mesh.tasks.borrow_mut().push(task.abort_handle());
        }

        Ok(mesh)
    }

    async fn resolve_target(&self, dest: Address) -> Result<Ipv6Addr, Error> {
        match dest {
            Address::Ipv6(v6) => {
                let ip = Ipv6Addr::from(v6);
                if (ip.octets()[0] & 0xfe) != 0x02 {
                    return Err(Error::Config(format!("yggdrasil: destination {ip} is outside 200::/7")));
                }
                Ok(ip)
            }
            Address::Ipv4(v4) => Err(Error::Config(format!(
                "yggdrasil: IPv4 destination {} is not reachable over Yggdrasil (200::/7 only)",
                std::net::Ipv4Addr::from(v4)
            ))),
            Address::Domain(host) => {
                let ips = rv_net::resolve_protected(&host, self.protect.as_ref()).await?;
                ips.into_iter()
                    .find_map(|ip| match ip {
                        IpAddr::V6(v6) if (v6.octets()[0] & 0xfe) == 0x02 => Some(v6),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        Error::Io(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("yggdrasil: `{host}` has no 200::/7 IPv6 address"),
                        ))
                    })
            }
        }
    }

    pub async fn connect(&self, dest: Address, port: u16) -> Result<BoxStream, Error> {
        let target_v6 = self.resolve_target(dest).await?;
        let mesh = self.get_mesh().await?;

        let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUF]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        let local_port = mesh.alloc_port();
        let remote = IpEndpoint::new(IpAddress::Ipv6(to_smol_v6(target_v6)), port);
        {
            let mut iface = mesh.iface.borrow_mut();
            sock.connect(iface.context(), remote, local_port)
                .map_err(|e| Error::Io(io::Error::other(format!("yggdrasil tcp connect: {e:?}"))))?;
        }
        let handle = mesh.sockets.borrow_mut().add(sock);
        mesh.poke.notify_one();

        let stream = YggTcpStream { mesh: mesh.clone(), handle };
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            poll_fn(|cx| {
                let mut socks = stream.mesh.sockets.borrow_mut();
                let s = socks.get_mut::<tcp::Socket>(stream.handle);
                match s.state() {
                    tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(())),
                    tcp::State::Closed | tcp::State::Closing | tcp::State::TimeWait => {
                        Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, "yggdrasil tcp closed")))
                    }
                    _ => {
                        s.register_send_waker(cx.waker());
                        s.register_recv_waker(cx.waker());
                        stream.mesh.poke.notify_one();
                        Poll::Pending
                    }
                }
            }),
        )
        .await
        .map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, "yggdrasil tcp connect timeout")))??;

        Ok(Box::new(stream))
    }

    pub async fn udp_session(
        &self,
        first: (SocketAddr, Vec<u8>),
        rx: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        reply: &dyn Fn(SocketAddr, &[u8]),
    ) -> Result<(), Error> {
        let mesh = self.get_mesh().await?;
        let rx_buf = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; UDP_BUF]);
        let tx_buf = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; UDP_BUF]);
        let mut sock = udp::Socket::new(rx_buf, tx_buf);
        let local_port = mesh.alloc_port();
        sock.bind(local_port)
            .map_err(|e| Error::Io(io::Error::other(format!("yggdrasil udp bind: {e:?}"))))?;
        let handle = mesh.sockets.borrow_mut().add(sock);

        struct Cleanup {
            mesh: Rc<Mesh>,
            handle: SocketHandle,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                self.mesh.sockets.borrow_mut().remove(self.handle);
            }
        }
        let _cleanup = Cleanup { mesh: mesh.clone(), handle };

        let send_one = |dst: SocketAddr, data: &[u8]| {
            let IpAddr::V6(v6) = dst.ip() else { return };
            if (v6.octets()[0] & 0xfe) != 0x02 {
                return;
            }
            let mut socks = mesh.sockets.borrow_mut();
            let s = socks.get_mut::<udp::Socket>(handle);
            let ep = IpEndpoint::new(IpAddress::Ipv6(to_smol_v6(v6)), dst.port());
            if s.send_slice(data, ep).is_ok() {
                rv_stats::add(rv_stats::Slot::VpnUp, data.len() as u64);
            }
            mesh.poke.notify_one();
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
                    let mut socks = mesh.sockets.borrow_mut();
                    let s = socks.get_mut::<udp::Socket>(handle);
                    match s.recv_slice(&mut recv_buf) {
                        Ok((n, meta)) => {
                            let IpAddress::Ipv6(v6) = meta.endpoint.addr else {
                                return Poll::Pending;
                            };
                            let src = SocketAddr::new(IpAddr::V6(from_smol_v6(v6)), meta.endpoint.port);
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

// --- Peer transport dialing & Ironwood link loop ---

async fn run_peer_loop(
    mesh_weak: Weak<Mesh>,
    peer: ParsedPeer,
    family: Family,
    protect: Option<Protect>,
    via: Option<Rc<Proxy>>,
) {
    let mut backoff = INITIAL_BACKOFF;
    let mut reported_initial = false;

    loop {
        let Some(mesh) = mesh_weak.upgrade() else { return };
        if mesh.closed.get() {
            return;
        }
        let connected_once = Cell::new(false);
        let res = run_single_peer_session(&mesh, &peer, family, protect.as_ref(), via.as_ref(), &connected_once).await;
        if mesh.closed.get() {
            return;
        }
        match res {
            Ok(()) => {
                backoff = INITIAL_BACKOFF;
                tracing::debug!(target: "rv::yggdrasil", "peer {} closed, reconnecting", peer.raw);
            }
            Err(err) => {
                tracing::warn!(target: "rv::yggdrasil", "peer {} failed: {err}", peer.raw);
                *mesh.last_peer_error.borrow_mut() = Some(format!("{}: {err}", peer.raw));
                if !reported_initial && !connected_once.get() {
                    reported_initial = true;
                    mesh.failed_initial.set(mesh.failed_initial.get() + 1);
                    mesh.peer_ready.notify_waiters();
                }
            }
        }
        if connected_once.get() {
            backoff = INITIAL_BACKOFF;
        }
        drop(mesh);
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

async fn dial_peer_stream(
    peer: &ParsedPeer,
    family: Family,
    protect: Option<&Protect>,
    via: Option<&Rc<Proxy>>,
) -> Result<BoxStream, String> {
    match peer.scheme {
        PeerScheme::Quic => {
            if via.is_some() {
                return Err("quic:// peer cannot be dialed via dialerProxy".into());
            }
            let ips = rv_net::resolve_protected(&peer.host, protect)
                .await
                .map_err(|e| format!("resolve {}: {e}", peer.host))?;
            let ip = dial::udp_ip(&ips, family)
                .ok_or_else(|| format!("no suitable IP for {}", peer.host))?;
            let server = SocketAddr::new(ip, peer.port);
            let qparams = QuicParams {
                keep_alive_period: 20,
                max_idle_timeout: 60,
                ..QuicParams::default()
            };
            let endpoint = crate::quic::socket_endpoint(server, &qparams, &[], protect, 4, false)
                .map_err(|e| e.to_string())?;
            let sni = peer.sni.as_deref().unwrap_or(&peer.host);
            let crypto = crate::quic::crypto(sni, true, &rv_tls::Pins::default(), &[], false)
                .map_err(|e| e.to_string())?;
            let client_cfg = crate::quic::client_config(crypto, &qparams, 0, false, Arc::new(AtomicU64::new(0)), false)
                .map_err(|e| e.to_string())?;
            let conn = endpoint
                .connect_with(client_cfg, server, sni)
                .map_err(|e| e.to_string())?
                .await
                .map_err(|e| e.to_string())?;
            let (send, recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            Ok(Box::new(QuicPeerStream { send, recv, _conn: conn, _endpoint: endpoint }))
        }
        PeerScheme::Tcp | PeerScheme::Tls | PeerScheme::Ws | PeerScheme::Wss => {
            let tcp: BoxStream = if let Some(proxy) = via {
                let dest = match peer.host.parse::<IpAddr>() {
                    Ok(ip) => Address::from_ip(ip),
                    Err(_) => Address::Domain(peer.host.clone()),
                };
                proxy.connect(dest, peer.port).await.map_err(|e| e.to_string())?
            } else {
                let opts = DialOptions {
                    family: match family {
                        Family::Any => rv_net::Family::Any,
                        Family::V4 { force } => rv_net::Family::V4 { force },
                        Family::V6 { force } => rv_net::Family::V6 { force },
                        Family::V4First => rv_net::Family::V4First,
                        Family::V6First => rv_net::Family::V6First,
                    },
                    tcp_no_delay: true,
                    protect: protect.cloned(),
                    timeout: Some(PEER_DIAL_TIMEOUT),
                    ..Default::default()
                };
                let s = rv_net::dial_tcp(&peer.host, peer.port, &opts)
                    .await
                    .map_err(|e| e.to_string())?;
                Box::new(s)
            };

            let stream: BoxStream = match peer.scheme {
                PeerScheme::Tls | PeerScheme::Wss => {
                    rv_tls::set_background(|f| {
                        tokio::task::spawn_local(f);
                    });
                    let tls_cfg = Arc::new(TlsConfig {
                        server_name: peer.sni.clone().unwrap_or_else(|| peer.host.clone()),
                        alpn: vec![],
                        alpn_override: true,
                        fingerprint: Fingerprint::UtlsGolang,
                        verify: Verify::InsecureSkipVerify,
                    });
                    let tls = rv_tls::connect(tcp, tls_cfg).await.map_err(|e| format!("tls: {e}"))?;
                    Box::new(tls)
                }
                _ => tcp,
            };

            match peer.scheme {
                PeerScheme::Ws | PeerScheme::Wss => {
                    let ws_cfg = Ws {
                        path: peer.path.clone(),
                        host: peer.host.clone(),
                        headers: vec![("Sec-WebSocket-Protocol".into(), "ygg-ws".into())],
                        early_data: 0,
                        heartbeat_period: 0,
                    };
                    let settings = Rc::new(ws::Settings::new(&ws_cfg, &peer.host));
                    let ws_stream = ws::open(settings, stream).await.map_err(|e| format!("ws: {e}"))?;
                    Ok(Box::new(ws_stream))
                }
                _ => Ok(stream),
            }
        }
    }
}

async fn run_single_peer_session(
    mesh: &Rc<Mesh>,
    peer: &ParsedPeer,
    family: Family,
    protect: Option<&Protect>,
    via: Option<&Rc<Proxy>>,
    connected_once: &Cell<bool>,
) -> Result<(), String> {
    let mut stream = tokio::time::timeout(PEER_DIAL_TIMEOUT, dial_peer_stream(peer, family, protect, via))
        .await
        .map_err(|_| "dial timeout".to_string())??;

    // Yggdrasil v0.5 link metadata handshake.
    let mut local_meta = Metadata::base();
    local_meta.public_key = Some(mesh.public);
    local_meta.priority = peer.priority;
    let encoded = local_meta
        .encode(&mesh.secret, &peer.password)
        .map_err(|e| format!("handshake encode: {e}"))?;

    let remote_meta = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        stream.write_all(&encoded).await.map_err(|e| format!("handshake write: {e}"))?;
        stream.flush().await.map_err(|e| format!("handshake flush: {e}"))?;
        let mut hdr = [0u8; HEADER_LEN];
        stream.read_exact(&mut hdr).await.map_err(|e| format!("handshake read header: {e}"))?;
        let body_len = Metadata::body_length(&hdr).map_err(|e| e.to_string())?;
        let mut body = vec![0u8; body_len];
        stream.read_exact(&mut body).await.map_err(|e| format!("handshake read body: {e}"))?;
        Metadata::decode_body(&body, &peer.password).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "handshake timeout".to_string())??;

    if !remote_meta.check() {
        return Err(format!(
            "incompatible Yggdrasil peer version {}.{}",
            remote_meta.major_ver, remote_meta.minor_ver
        ));
    }
    let remote_key = remote_meta.public_key.ok_or_else(|| "missing remote key".to_string())?;
    if remote_key == mesh.public {
        return Err("connected to self".into());
    }
    if !peer.pinned_keys.is_empty() && !peer.pinned_keys.contains(&remote_key) {
        return Err("remote peer public key does not match pinned key".into());
    }

    let priority = remote_meta.priority.max(peer.priority);
    let writer_wake = Rc::new(Notify::new());
    let slot_closed = Rc::new(Cell::new(false));
    let closed_notify = Rc::new(Notify::new());

    let peer_id = {
        let mut st = mesh.state.borrow_mut();
        let id = st
            .conn
            .handle_conn(&remote_key, priority)
            .map_err(|e| format!("ironwood handle_conn: {e}"))?;
        st.peers.insert(
            id,
            PeerSlot {
                writer_wake: writer_wake.clone(),
                closed: slot_closed.clone(),
                closed_notify: closed_notify.clone(),
            },
        );
        mesh.after_conn_update(&mut st, true);
        id
    };

    connected_once.set(true);
    mesh.active_peers.set(mesh.active_peers.get() + 1);
    mesh.peer_ready.notify_waiters();
    tracing::info!(
        target: "rv::yggdrasil",
        "connected to Yggdrasil peer {} ({})",
        peer.raw,
        addr_for_key(&remote_key).to_ipv6()
    );

    let (mut reader, mut writer) = tokio::io::split(stream);
    let mesh_w = mesh.clone();
    let closed_w = slot_closed.clone();
    let closed_notify_w = closed_notify.clone();
    let writer_task = tokio::task::spawn_local(async move {
        let mut out = Vec::new();
        loop {
            if closed_w.get() || mesh_w.closed.get() {
                break;
            }
            out.clear();
            {
                let st = mesh_w.state.borrow();
                out.extend_from_slice(st.conn.peer_transmit(peer_id));
            }
            if out.is_empty() {
                tokio::select! {
                    _ = writer_wake.notified() => continue,
                    _ = closed_notify_w.notified() => break,
                }
            }
            let write_res = tokio::select! {
                r = async {
                    writer.write_all(&out).await?;
                    writer.flush().await
                } => r,
                _ = closed_notify_w.notified() => break,
            };
            if write_res.is_err() {
                closed_w.set(true);
                closed_notify_w.notify_waiters();
                break;
            }
            let mut st = mesh_w.state.borrow_mut();
            st.conn.peer_consume(peer_id, out.len());
            mesh_w.after_conn_update(&mut st, true);
        }
        let _ = writer.shutdown().await;
    });

    let mut rbuf = vec![0u8; READ_BUF_SIZE];
    let loop_res = loop {
        if slot_closed.get() || mesh.closed.get() {
            break Ok(());
        }
        let n = tokio::select! {
            r = reader.read(&mut rbuf) => match r {
                Ok(0) => break Ok(()),
                Ok(n) => n,
                Err(e) => break Err(e.to_string()),
            },
            _ = closed_notify.notified() => break Ok(()),
        };
        let mut st = mesh.state.borrow_mut();
        if let Err(e) = st.conn.handle_peer_data(peer_id, &rbuf[..n]) {
            break Err(e.to_string());
        }
        mesh.after_conn_update(&mut st, true);
    };

    slot_closed.set(true);
    closed_notify.notify_waiters();
    let _ = writer_task.await;
    mesh.active_peers.set(mesh.active_peers.get().saturating_sub(1));
    {
        let mut st = mesh.state.borrow_mut();
        let _ = st.conn.remove_peer(peer_id);
        st.peers.remove(&peer_id);
        mesh.after_conn_update(&mut st, true);
    }

    loop_res
}

// --- QUIC bidirectional stream wrapper for quic:// Yggdrasil peers ---

struct QuicPeerStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

impl AsyncRead for QuicPeerStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicPeerStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf).map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx).map_err(io::Error::other)
    }
}

// --- AsyncRead / AsyncWrite wrapper for smoltcp TCP socket over Yggdrasil ---

struct YggTcpStream {
    mesh: Rc<Mesh>,
    handle: SocketHandle,
}

impl Drop for YggTcpStream {
    fn drop(&mut self) {
        let mut socks = self.mesh.sockets.borrow_mut();
        let s = socks.get_mut::<tcp::Socket>(self.handle);
        s.close();
        drop(socks);
        self.mesh.poll_stack();
        self.mesh.flush_outgoing_ip();
        self.mesh.sockets.borrow_mut().remove(self.handle);
    }
}

impl AsyncRead for YggTcpStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut socks = self.mesh.sockets.borrow_mut();
        let s = socks.get_mut::<tcp::Socket>(self.handle);
        if s.can_recv() {
            let n = s
                .recv(|data| {
                    let take = data.len().min(buf.remaining());
                    buf.put_slice(&data[..take]);
                    (take, take)
                })
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            if n > 0 {
                self.mesh.poke.notify_one();
                return Poll::Ready(Ok(()));
            }
        }
        match s.state() {
            tcp::State::CloseWait
            | tcp::State::Closing
            | tcp::State::LastAck
            | tcp::State::TimeWait
            | tcp::State::Closed => Poll::Ready(Ok(())),
            _ => {
                s.register_recv_waker(cx.waker());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for YggTcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut socks = self.mesh.sockets.borrow_mut();
        let s = socks.get_mut::<tcp::Socket>(self.handle);
        if !s.may_send() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "yggdrasil tcp closed")));
        }
        if s.can_send() {
            let n = s
                .send_slice(buf)
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            if n > 0 {
                drop(socks);
                self.mesh.poke.notify_one();
                return Poll::Ready(Ok(n));
            }
        }
        s.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.mesh.poke.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut socks = self.mesh.sockets.borrow_mut();
        let s = socks.get_mut::<tcp::Socket>(self.handle);
        s.close();
        drop(socks);
        self.mesh.poke.notify_one();
        Poll::Ready(Ok(()))
    }
}

fn to_smol_v6(ip: Ipv6Addr) -> Ipv6Address {
    Ipv6Address::from_octets(ip.octets())
}

fn from_smol_v6(ip: Ipv6Address) -> Ipv6Addr {
    Ipv6Addr::from(ip.octets())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_peer_uris_and_options() {
        let key = "ab".repeat(32);
        let p = parse_peer_uri(
            &format!("tls://ygg.example.org:443?key={key}&priority=4&password=secret&sni=cdn.example.org"),
            "",
        )
        .unwrap();
        assert_eq!(p.scheme, PeerScheme::Tls);
        assert_eq!(p.host, "ygg.example.org");
        assert_eq!(p.port, 443);
        assert_eq!(p.priority, 4);
        assert_eq!(p.password, b"secret");
        assert_eq!(p.sni.as_deref(), Some("cdn.example.org"));
        assert!(p.pinned_keys.contains(&PublicKey([0xab; 32])));

        let ws = parse_peer_uri("wss://[2001:db8::1]:8443/ygg", "defaultpw").unwrap();
        assert_eq!(ws.scheme, PeerScheme::Wss);
        assert_eq!(ws.host, "2001:db8::1");
        assert_eq!(ws.port, 8443);
        assert_eq!(ws.path, "/ygg");
        assert_eq!(ws.password, b"defaultpw");
        assert!(ws.sni.is_none());
    }

    /// Spins up a minimal remote Yggdrasil peer on loopback TCP with an embedded
    /// smoltcp TCP echo listener on port 9000 of its real 200::/7 Yggdrasil address,
    /// then connects via `yggdrasil::Client` and verifies full end-to-end TCP roundtrip.
    #[test]
    fn end_to_end_tcp_roundtrip_over_loopback_yggdrasil_mesh() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let server_seed = [0x42u8; 32];
            let server_secret = PrivateKey::from_seed(&server_seed);
            let server_pub = server_secret.public_key();
            let server_v6 = addr_for_key(&server_pub).to_ipv6();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer_addr = listener.local_addr().unwrap();

            // Remote Yggdrasil node with TCP echo service on its 200::/7 address:9000.
            let _server_task = tokio::task::spawn_local(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut hdr = [0u8; HEADER_LEN];
                stream.read_exact(&mut hdr).await.unwrap();
                let body_len = Metadata::body_length(&hdr).unwrap();
                let mut body = vec![0u8; body_len];
                stream.read_exact(&mut body).await.unwrap();
                let client_meta = Metadata::decode_body(&body, b"testpass").unwrap();
                assert!(client_meta.check());
                let client_key = client_meta.public_key.unwrap();

                let mut srv_meta = Metadata::base();
                srv_meta.public_key = Some(server_pub);
                let encoded = srv_meta.encode(&server_secret, b"testpass").unwrap();
                stream.write_all(&encoded).await.unwrap();
                stream.flush().await.unwrap();

                let (path_tx, mut path_rx) = mpsc::unbounded_channel();
                let cfg = IronConfig::default()
                    .with_bloom_transform(|k| subnet_for_key(k).get_key())
                    .with_peer_max_message_size(DEFAULT_MAX_MESSAGE_SIZE)
                    .with_path_notify(move |k| {
                        let _ = path_tx.send(*k);
                    });
                let mut conn = PacketConn::new(&server_secret, StdPlatform::new(), cfg).unwrap();
                let peer_id = conn.handle_conn(&client_key, 0).unwrap();
                let mut key_store = KeyStore::new(&server_pub);

                let mut dev = Dev { rx: VecDeque::new(), tx: VecDeque::new(), mtu: 1500 };
                let mut iface = Interface::new(
                    IfaceConfig::new(HardwareAddress::Ip),
                    &mut dev,
                    smoltcp::time::Instant::from_millis(0),
                );
                iface.update_ip_addrs(|addrs| {
                    let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(to_smol_v6(server_v6)), 7));
                });
                let mut sockets = SocketSet::new(vec![]);
                let mut listen_sock = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 65536]),
                    tcp::SocketBuffer::new(vec![0u8; 65536]),
                );
                listen_sock.listen(9000).unwrap();
                let sock_h = sockets.add(listen_sock);

                let born = Instant::now();
                let mut rbuf = [0u8; 16384];
                let mut echo_buf = [0u8; 4096];
                loop {
                    // Flush any Ironwood bytes to TCP peer.
                    let tx_bytes = conn.peer_transmit(peer_id).to_vec();
                    if !tx_bytes.is_empty() {
                        if stream.write_all(&tx_bytes).await.is_err() {
                            return;
                        }
                        conn.peer_consume(peer_id, tx_bytes.len());
                    }

                    // Drain path notifications.
                    while let Ok(k) = path_rx.try_recv() {
                        let now = conn.now();
                        for held in key_store.update(k, now) {
                            let mut f = Vec::with_capacity(held.len() + 1);
                            f.push(TYPE_SESSION_TRAFFIC);
                            f.extend_from_slice(&held);
                            let _ = conn.write_to(&f, &k);
                        }
                    }

                    // Poll smoltcp and echo received TCP bytes.
                    let now_smol = smoltcp::time::Instant::from_millis(born.elapsed().as_millis() as i64);
                    iface.poll(now_smol, &mut dev, &mut sockets);
                    {
                        let s = sockets.get_mut::<tcp::Socket>(sock_h);
                        if s.can_recv() && s.can_send() {
                            if let Ok(n) = s.recv_slice(&mut echo_buf)
                                && n > 0
                            {
                                let _ = s.send_slice(&echo_buf[..n]);
                            }
                        }
                    }
                    iface.poll(now_smol, &mut dev, &mut sockets);

                    // Send outgoing smoltcp IPv6 packets via Ironwood.
                    while let Some(pkt) = dev.tx.pop_front() {
                        let now = conn.now();
                        match key_store.outgoing(&pkt, now) {
                            Ok(Outgoing::Send(dest)) => {
                                let mut f = Vec::with_capacity(pkt.len() + 1);
                                f.push(TYPE_SESSION_TRAFFIC);
                                f.extend_from_slice(&pkt);
                                let _ = conn.write_to(&f, &dest);
                            }
                            Ok(Outgoing::Lookup(partial)) => conn.send_lookup(&partial),
                            Err(_) => {}
                        }
                    }

                    // Flush Ironwood bytes again before waiting.
                    let tx_bytes = conn.peer_transmit(peer_id).to_vec();
                    if !tx_bytes.is_empty() {
                        if stream.write_all(&tx_bytes).await.is_err() {
                            return;
                        }
                        conn.peer_consume(peer_id, tx_bytes.len());
                    }

                    tokio::select! {
                        r = stream.read(&mut rbuf) => match r {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if conn.handle_peer_data(peer_id, &rbuf[..n]).is_err() {
                                    return;
                                }
                                let now = conn.now();
                                while let Some((from, pkt)) = conn.recv() {
                                    if pkt.first() == Some(&TYPE_SESSION_TRAFFIC) {
                                        let (verdict, released) = key_store.incoming(from, &pkt[1..], 1500, now);
                                        for held in released {
                                            let mut f = Vec::with_capacity(held.len() + 1);
                                            f.push(TYPE_SESSION_TRAFFIC);
                                            f.extend_from_slice(&held);
                                            let _ = conn.write_to(&f, &from);
                                        }
                                        if verdict == Incoming::Deliver {
                                            dev.rx.push_back(pkt[1..].to_vec());
                                        }
                                    }
                                }
                            }
                        },
                        _ = tokio::time::sleep(Duration::from_millis(10)) => {
                            conn.handle_timeout();
                        }
                    }
                }
            });

            // Configure rv-config Profile with yggdrasil outbound pointing at our loopback peer.
            let peer_uri = format!("tcp://127.0.0.1:{}?key={}&password=testpass", peer_addr.port(), hex::encode(server_pub.0));
            let json = serde_json::json!({
                "outbounds": [{
                    "tag": "ygg",
                    "protocol": "yggdrasil",
                    "settings": {
                        "peers": [peer_uri],
                        "mtu": 1500
                    }
                }]
            })
            .to_string();
            let profile = rv_config::parse_subscription(&json).unwrap().remove(0);
            let proxy = Proxy::build(&profile, "ygg", None).unwrap();

            let mut conn = proxy
                .connect(Address::Ipv6(server_v6.octets()), 9000)
                .await
                .expect("connect over Yggdrasil IPv6");
            conn.write_all(b"hello yggdrasil!").await.unwrap();
            conn.flush().await.unwrap();
            let mut reply = [0u8; 16];
            conn.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"hello yggdrasil!");
        });
    }

    #[test]
    fn yggdrasil_dials_peer_through_entry_proxy_chain() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            // Minimal local SOCKS5 proxy serving as the chain entry server.
            let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let socks_port = socks_listener.local_addr().unwrap().port();
            let _socks_task = tokio::task::spawn_local(async move {
                loop {
                    let Ok((mut client, _)) = socks_listener.accept().await else { return };
                    tokio::task::spawn_local(async move {
                        let mut hdr = [0u8; 2];
                        if client.read_exact(&mut hdr).await.is_err() { return; }
                        let mut methods = vec![0u8; hdr[1] as usize];
                        if client.read_exact(&mut methods).await.is_err() { return; }
                        if client.write_all(&[0x05, 0x00]).await.is_err() { return; }
                        let mut req = [0u8; 4];
                        if client.read_exact(&mut req).await.is_err() { return; }
                        let target = match req[3] {
                            1 => {
                                let mut ip = [0u8; 4];
                                if client.read_exact(&mut ip).await.is_err() { return; }
                                std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip)).to_string()
                            }
                            3 => {
                                let mut len = [0u8; 1];
                                if client.read_exact(&mut len).await.is_err() { return; }
                                let mut host = vec![0u8; len[0] as usize];
                                if client.read_exact(&mut host).await.is_err() { return; }
                                String::from_utf8_lossy(&host).into_owned()
                            }
                            _ => return,
                        };
                        let mut p = [0u8; 2];
                        if client.read_exact(&mut p).await.is_err() { return; }
                        let port = u16::from_be_bytes(p);
                        let Ok(mut upstream) = tokio::net::TcpStream::connect((target.as_str(), port)).await else { return };
                        if client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.is_err() { return; }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                }
            });

            // Loopback Yggdrasil peer with TCP echo on its 200::/7 address:9001.
            let server_seed = [0x99u8; 32];
            let server_secret = PrivateKey::from_seed(&server_seed);
            let server_pub = server_secret.public_key();
            let server_v6 = addr_for_key(&server_pub).to_ipv6();
            let ygg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ygg_port = ygg_listener.local_addr().unwrap().port();

            let _ygg_server = tokio::task::spawn_local(async move {
                let (mut stream, _) = ygg_listener.accept().await.unwrap();
                let mut hdr = [0u8; HEADER_LEN];
                stream.read_exact(&mut hdr).await.unwrap();
                let body_len = Metadata::body_length(&hdr).unwrap();
                let mut body = vec![0u8; body_len];
                stream.read_exact(&mut body).await.unwrap();
                let client_meta = Metadata::decode_body(&body, b"").unwrap();
                let client_key = client_meta.public_key.unwrap();
                let mut srv_meta = Metadata::base();
                srv_meta.public_key = Some(server_pub);
                let encoded = srv_meta.encode(&server_secret, b"").unwrap();
                stream.write_all(&encoded).await.unwrap();
                stream.flush().await.unwrap();

                let (path_tx, mut path_rx) = mpsc::unbounded_channel();
                let cfg = IronConfig::default()
                    .with_bloom_transform(|k| subnet_for_key(k).get_key())
                    .with_peer_max_message_size(DEFAULT_MAX_MESSAGE_SIZE)
                    .with_path_notify(move |k| {
                        let _ = path_tx.send(*k);
                    });
                let mut conn = PacketConn::new(&server_secret, StdPlatform::new(), cfg).unwrap();
                let peer_id = conn.handle_conn(&client_key, 0).unwrap();
                let mut key_store = KeyStore::new(&server_pub);
                let mut dev = Dev { rx: VecDeque::new(), tx: VecDeque::new(), mtu: 1500 };
                let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, smoltcp::time::Instant::from_millis(0));
                iface.update_ip_addrs(|addrs| {
                    let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(to_smol_v6(server_v6)), 7));
                });
                let mut sockets = SocketSet::new(vec![]);
                let mut listen_sock = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 65536]),
                    tcp::SocketBuffer::new(vec![0u8; 65536]),
                );
                listen_sock.listen(9001).unwrap();
                let sock_h = sockets.add(listen_sock);
                let born = Instant::now();
                let mut rbuf = [0u8; 16384];
                let mut echo_buf = [0u8; 4096];
                loop {
                    let tx = conn.peer_transmit(peer_id).to_vec();
                    if !tx.is_empty() {
                        if stream.write_all(&tx).await.is_err() { return; }
                        conn.peer_consume(peer_id, tx.len());
                    }
                    while let Ok(k) = path_rx.try_recv() {
                        let now = conn.now();
                        for held in key_store.update(k, now) {
                            let mut f = Vec::with_capacity(held.len() + 1);
                            f.push(TYPE_SESSION_TRAFFIC);
                            f.extend_from_slice(&held);
                            let _ = conn.write_to(&f, &k);
                        }
                    }
                    let now_smol = smoltcp::time::Instant::from_millis(born.elapsed().as_millis() as i64);
                    iface.poll(now_smol, &mut dev, &mut sockets);
                    {
                        let s = sockets.get_mut::<tcp::Socket>(sock_h);
                        if s.can_recv() && s.can_send() {
                            if let Ok(n) = s.recv_slice(&mut echo_buf) && n > 0 {
                                let _ = s.send_slice(&echo_buf[..n]);
                            }
                        }
                    }
                    iface.poll(now_smol, &mut dev, &mut sockets);
                    while let Some(pkt) = dev.tx.pop_front() {
                        let now = conn.now();
                        match key_store.outgoing(&pkt, now) {
                            Ok(Outgoing::Send(dest)) => {
                                let mut f = Vec::with_capacity(pkt.len() + 1);
                                f.push(TYPE_SESSION_TRAFFIC);
                                f.extend_from_slice(&pkt);
                                let _ = conn.write_to(&f, &dest);
                            }
                            Ok(Outgoing::Lookup(partial)) => conn.send_lookup(&partial),
                            Err(_) => {}
                        }
                    }
                    let tx = conn.peer_transmit(peer_id).to_vec();
                    if !tx.is_empty() {
                        if stream.write_all(&tx).await.is_err() { return; }
                        conn.peer_consume(peer_id, tx.len());
                    }
                    tokio::select! {
                        r = stream.read(&mut rbuf) => match r {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if conn.handle_peer_data(peer_id, &rbuf[..n]).is_err() { return; }
                                let now = conn.now();
                                while let Some((from, pkt)) = conn.recv() {
                                    if pkt.first() == Some(&TYPE_SESSION_TRAFFIC) {
                                        let (verdict, released) = key_store.incoming(from, &pkt[1..], 1500, now);
                                        for held in released {
                                            let mut f = Vec::with_capacity(held.len() + 1);
                                            f.push(TYPE_SESSION_TRAFFIC);
                                            f.extend_from_slice(&held);
                                            let _ = conn.write_to(&f, &from);
                                        }
                                        if verdict == Incoming::Deliver {
                                            dev.rx.push_back(pkt[1..].to_vec());
                                        }
                                    }
                                }
                            }
                        },
                        _ = tokio::time::sleep(Duration::from_millis(10)) => conn.handle_timeout(),
                    }
                }
            });

            // Profile: yggdrasil outbound chained via entry SOCKS5 proxy!
            let json = serde_json::json!({
                "outbounds": [
                    {
                        "tag": "ygg",
                        "protocol": "yggdrasil",
                        "settings": { "peers": [format!("tcp://127.0.0.1:{ygg_port}")] },
                        "streamSettings": { "sockopt": { "dialerProxy": "entry" } }
                    },
                    {
                        "tag": "entry",
                        "protocol": "socks",
                        "settings": { "servers": [{ "address": "127.0.0.1", "port": socks_port }], "version": "5" }
                    }
                ]
            })
            .to_string();
            let profile = rv_config::parse_subscription(&json).unwrap().remove(0);
            let proxy = Proxy::build(&profile, "ygg", None).unwrap();
            let mut conn = proxy.connect(Address::Ipv6(server_v6.octets()), 9001).await.unwrap();
            conn.write_all(b"chained-ygg!").await.unwrap();
            conn.flush().await.unwrap();
            let mut reply = [0u8; 12];
            conn.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"chained-ygg!");
        });
    }
}
