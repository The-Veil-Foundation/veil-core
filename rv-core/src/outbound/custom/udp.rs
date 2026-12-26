use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rv_config::custom::Udp;
use tokio::time::{Instant, Sleep};

use super::{Saved, Vars, bad, size};

const TTL: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(1);
const MAX_DATAGRAM: usize = 4096;
const MIN_QUIC: usize = 1200;

pub struct Masked {
    io: Arc<dyn AsyncUdpSocket>,
    mask: Arc<Udp>,
    local: SocketAddr,
    head: usize,
    tail: usize,
    state: Mutex<State>,
}

struct State {
    vars: Vars,
    fresh: Instant,
    matched: Saved,
    tried: Vars,
    out: Vec<u8>,
    tmp: Vec<u8>,
    open: bool,
    asked: Option<Instant>,
    wait: Vec<Waker>,
}

pub fn sizes(m: &Udp) -> io::Result<(usize, usize)> {
    let mut known = vec![None; m.vars];
    let mut sum = |items: &[rv_config::custom::Item]| {
        let mut sum: io::Result<usize> = Ok(0);
        for i in items {
            let n = size(i, &|v| known[v]);
            if let (Some(v), Ok(n)) = (i.save, &n) {
                known[v] = Some(*n);
            }
            sum = sum.and_then(|s| Ok(s + n?));
        }
        sum
    };
    let (head, tail) = (sum(&m.client), sum(&m.server)?);
    Ok((if m.standalone { head.unwrap_or(0) } else { head? }, tail))
}

impl Masked {
    pub fn new(io: Arc<dyn AsyncUdpSocket>, mask: Arc<Udp>) -> io::Result<Self> {
        let (head, tail) = sizes(&mask)?;
        let local = io.local_addr()?;
        let (mut vars, mut out) = (Vars::new(mask.vars, Some((local, local))), Vec::new());
        for i in &mask.client {
            vars.write(i, &mut out)?;
        }
        if out.len().max(tail) > MAX_DATAGRAM - if mask.standalone { 0 } else { MIN_QUIC } {
            return Err(bad("the header does not fit into a datagram"));
        }
        let none = || vec![None; mask.vars];
        let state = State {
            vars: Vars::new(mask.vars, None),
            fresh: Instant::now(),
            matched: none(),
            tried: Vars::new(mask.vars, None),
            out,
            tmp: Vec::new(),
            open: !mask.standalone,
            asked: None,
            wait: Vec::new(),
        };
        Ok(Self { io, mask, local, head, tail, state: Mutex::new(state) })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ask(&self, st: &mut State, t: &Transmit) -> io::Result<()> {
        let now = Instant::now();
        if now >= st.fresh && st.asked.is_none_or(|at| now >= at + RETRY) {
            st.out.clear();
            st.vars.saved.fill(None);
            st.vars.ends = Some((self.local, t.destination));
            for i in &self.mask.client {
                st.vars.write(i, &mut st.out)?;
            }
            self.io.try_send(&Transmit {
                destination: t.destination,
                ecn: None,
                contents: &st.out,
                segment_size: None,
                src_ip: t.src_ip,
            })?;
            st.asked = Some(now);
        }
        if st.open { Ok(()) } else { Err(io::ErrorKind::WouldBlock.into()) }
    }

    fn matches(&self, st: &mut State, d: &[u8]) -> bool {
        let mut at = 0;
        for i in &self.mask.server {
            let Some(got) = st.tried.size(i).ok().and_then(|n| d.get(at..at + n)) else { return false };
            if st.tried.check(i, got, &mut st.tmp).is_err() {
                return false;
            }
            at += got.len();
        }
        true
    }

    fn accept(&self, st: &mut State, d: &[u8]) -> Option<usize> {
        if self.mask.standalone {
            if st.asked.is_none() || d.len() != self.tail {
                return Some(0);
            }
            st.tried.saved.clone_from(&st.vars.saved);
            if !self.matches(st, d) {
                return Some(0);
            }
            (st.open, st.asked, st.fresh) = (true, None, Instant::now() + TTL);
            st.wait.drain(..).for_each(Waker::wake);
            return None;
        }
        if d.len() < self.tail {
            return None;
        }
        let now = Instant::now();
        if now < st.fresh {
            st.tried.saved.clone_from(&st.vars.saved);
        } else {
            st.tried.saved.fill(None);
        }
        if !self.matches(st, d) {
            tracing::debug!(target: "rv::quic", "header-custom: dropped a datagram of {} bytes", d.len());
            return None;
        }
        st.vars.saved.clone_from(&st.tried.saved);
        st.matched.clone_from(&st.tried.saved);
        st.fresh = now + TTL;
        Some(self.tail)
    }

    fn unmask(&self, st: &mut State, buf: &mut [u8], m: &mut RecvMeta) {
        let stride = m.stride.max(1);
        let (mut at, mut out) = (0, 0);
        loop {
            let end = (at + stride).min(m.len);
            if let Some(skip) = self.accept(st, &buf[at..end]) {
                if at + skip != out {
                    buf.copy_within(at + skip..end, out);
                }
                out += end - at - skip;
            }
            at = end;
            if at >= m.len {
                break;
            }
        }
        m.len = out;
        if !self.mask.standalone {
            m.stride = stride.saturating_sub(self.tail).max(1);
        }
    }
}

impl fmt::Debug for Masked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Masked").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Masked {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let io = self.io.clone().create_io_poller();
        if self.mask.standalone { Box::pin(Gate { sock: self, io, sleep: None }) } else { io }
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let mut guard = self.state();
        let st = &mut *guard;
        if self.mask.standalone {
            self.ask(st, t)?;
            drop(guard);
            return self.io.try_send(t);
        }
        let now = Instant::now();
        if now >= st.fresh {
            st.vars.saved.clone_from(&st.matched);
        }
        st.vars.ends = Some((self.local, t.destination));
        st.out.clear();
        for d in t.contents.chunks(t.segment_size.unwrap_or(t.contents.len()).max(1)) {
            let at = st.out.len();
            for i in &self.mask.client {
                st.vars.write(i, &mut st.out)?;
            }
            if st.out.len() - at != self.head {
                return Err(bad("the header changed its length"));
            }
            st.out.extend_from_slice(d);
        }
        st.fresh = now + TTL;
        self.io.try_send(&Transmit {
            destination: t.destination,
            ecn: t.ecn,
            contents: &st.out,
            segment_size: t.segment_size.map(|s| s + self.head),
            src_ip: t.src_ip,
        })
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let n = ready!(self.io.poll_recv(cx, bufs, meta))?;
        let mut st = self.state();
        for (buf, m) in bufs.iter_mut().zip(meta.iter_mut()).take(n) {
            self.unmask(&mut st, buf, m);
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.io.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.io.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.io.max_receive_segments().max(1 + (self.tail + 64).div_ceil(1400))
    }
}

struct Gate {
    sock: Arc<Masked>,
    io: Pin<Box<dyn UdpPoller>>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gate").finish_non_exhaustive()
    }
}

impl UdpPoller for Gate {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let me = &mut *self;
        {
            let mut st = me.sock.state();
            while let Some(at) = st.asked.filter(|at| !st.open && at.elapsed() < RETRY) {
                if !st.wait.iter().any(|w| w.will_wake(cx.waker())) {
                    st.wait.push(cx.waker().clone());
                }
                let sleep = me.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at + RETRY)));
                ready!(sleep.as_mut().poll(cx));
                me.sleep = None;
            }
        }
        me.sleep = None;
        me.io.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rv_config::UdpMask;
    use serde_json::{Value, json};
    use tokio::net::UdpSocket;

    fn mask(v: Value) -> UdpMask {
        UdpMask::Custom(Arc::new(Udp::parse(&v).unwrap()))
    }

    async fn socket(masks: &[UdpMask]) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        crate::quic::masked(UdpSocket::bind("127.0.0.1:0").await.unwrap(), masks)
    }

    async fn send(s: &Arc<dyn AsyncUdpSocket>, to: SocketAddr, contents: &[u8], segment_size: Option<usize>) {
        let mut ready = s.clone().create_io_poller();
        loop {
            std::future::poll_fn(|cx| ready.as_mut().poll_writable(cx)).await.unwrap();
            match s.try_send(&Transmit { destination: to, ecn: None, contents, segment_size, src_ip: None }) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => return r.unwrap(),
            }
        }
    }

    async fn recv(s: &Arc<dyn AsyncUdpSocket>) -> Vec<Vec<u8>> {
        let mut buf = vec![0; 65536];
        loop {
            let mut meta = [RecvMeta::default()];
            std::future::poll_fn(|cx| s.poll_recv(cx, &mut [IoSliceMut::new(&mut buf)], &mut meta)).await.unwrap();
            if meta[0].len > 0 {
                return buf[..meta[0].len].chunks(meta[0].stride).map(<[u8]>::to_vec).collect();
            }
        }
    }

    #[tokio::test]
    async fn prefix_is_added_checked_and_cut() {
        let m = mask(json!({"client": [{"packet": [1, 2]}, {"rand": 2, "capture": "id"}], "server": [{"packet": [3]}, {"reuse": "id"}]}));
        let s = socket(&[m]).await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut b = [0; 100];
        if s.max_transmit_segments() > 1 {
            send(&s, peer.local_addr().unwrap(), &[[5; 10], [6; 10]].concat(), Some(10)).await;
        } else {
            for fill in [5, 6] {
                send(&s, peer.local_addr().unwrap(), &[fill; 10], None).await;
            }
        }
        let mut ids = Vec::new();
        for fill in [5, 6] {
            let (n, _) = peer.recv_from(&mut b).await.unwrap();
            assert_eq!((n, &b[..2], &b[4..n]), (14, &[1, 2][..], &[fill; 10][..]));
            ids.push([b[2], b[3]]);
        }
        let to = s.local_addr().unwrap();
        let id = ids[1];
        for d in [&[4, id[0], id[1], 1][..], &[3, !id[0], id[1], 2], &[3], &[3, id[0], id[1], 7, 8]] {
            peer.send_to(d, to).await.unwrap();
        }
        assert_eq!(recv(&s).await, [[7, 8]]);
    }

    #[tokio::test]
    async fn masks_stack_in_the_order_of_xray() {
        let head = || mask(json!({"client": [{"packet": "HEAD", "type": "str"}], "server": [{"packet": "HEAD", "type": "str"}]}));
        let sal = |packet_size| UdpMask::Salamander { password: "powered-by-test".into(), packet_size };
        for masks in [
            vec![sal(None), head()],
            vec![head(), sal(None)],
            vec![sal(Some((900, 1400))), head()],
            vec![head(), sal(None), head(), sal(None)],
        ] {
            let (a, b) = (socket(&masks).await.unwrap(), socket(&masks).await.unwrap());
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let data = [0x90; 1200];
            send(&a, peer.local_addr().unwrap(), &data, None).await;
            let mut wire = [0; 1500];
            let (n, _) = peer.recv_from(&mut wire).await.unwrap();
            assert_eq!(wire.starts_with(b"HEAD"), matches!(masks.last(), Some(UdpMask::Custom(_))));
            assert!(!wire[..n].windows(4).any(|w| w == [0x90; 4]));
            send(&a, b.local_addr().unwrap(), &data, None).await;
            assert_eq!(recv(&b).await, [data]);
        }
    }

    #[tokio::test]
    async fn long_prefix_goes_through_a_socket_that_may_fragment() {
        let long = mask(json!({"client": [{"rand": 900}], "server": [{"rand": 900}]}));
        let (a, b) = (socket(std::slice::from_ref(&long)).await.unwrap(), socket(&[long]).await.unwrap());
        assert!(a.may_fragment() && a.max_receive_segments() == 2);
        send(&a, b.local_addr().unwrap(), &[7; 1250], None).await;
        assert_eq!(recv(&b).await, [[7; 1250]]);
        let e = socket(&[mask(json!({"client": [{"rand": 3000}]}))]).await.unwrap_err();
        assert!(e.to_string().contains("does not fit"));
        assert!(socket(&[mask(json!({"client": [{"reuse": "a"}]}))]).await.is_err());
    }

    #[tokio::test]
    async fn standalone_waits_for_the_answer_and_asks_again() {
        let m = mask(
            json!({"mode": "standalone", "client": [{"packet": [1]}, {"rand": 2, "capture": "id"}], "server": [{"packet": [2]}, {"reuse": "id"}]}),
        );
        let s = socket(&[m]).await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (at, to) = (peer.local_addr().unwrap(), s.local_addr().unwrap());
        let server = async {
            let mut b = [0; 100];
            assert_eq!((peer.recv_from(&mut b).await.unwrap().0, b[0]), (3, 1));
            let t = Instant::now();
            assert_eq!((peer.recv_from(&mut b).await.unwrap().0, b[0]), (3, 1));
            assert!(t.elapsed() > RETRY / 2, "asked again only after a pause");
            peer.send_to(&[2, !b[1], b[2]], to).await.unwrap();
            peer.send_to(&[2, b[1], b[2]], to).await.unwrap();
            let (n, _) = peer.recv_from(&mut b).await.unwrap();
            assert_eq!(&b[..n], b"data");
            peer.send_to(b"back", to).await.unwrap();
        };
        let client = async {
            let got = tokio::join!(send(&s, at, b"data", None), async {
                loop {
                    let d = recv(&s).await.remove(0);
                    if d == b"back" {
                        break;
                    }
                    assert_eq!((d.len(), d[0]), (3, 2));
                }
            });
            got.0
        };
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, client) }).await.unwrap();
    }
}
