use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use rv_config::{Outbound, Profile};
use rv_vless::Address;
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, oneshot};

use super::instance::Instance;
use super::{Kind, Plugin};
use crate::{BoxStream, Error};

const PIPE: usize = 256 * 1024;
const COPY: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Key {
    peer: [u8; 32],
    route: [u8; 32],
}

fn digest(s: &str) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes()).as_ref().try_into().unwrap()
}

pub(super) fn key(plugin: &Plugin, profile: &Profile, ob: &Outbound, settings: &serde_json::Value) -> Option<Key> {
    if plugin.manifest.kind != Kind::Tunnel {
        return None;
    }
    let mut route = Vec::new();
    let mut next = Some(ob);
    while let Some(o) = next.filter(|_| route.len() <= profile.outbounds.len()) {
        route.push((&o.kind, &o.stream));
        next = o.stream.sockopt.dialer_proxy.as_deref().and_then(|d| profile.outbound(d));
    }
    Some(Key {
        peer: digest(&format!("{} {:?} {settings}", plugin.manifest.id, ob.kind.server())),
        route: digest(&format!("{} {route:?}", serde_json::to_string(&plugin.grants()).unwrap_or_default())),
    })
}

thread_local! {
    static BUILDING: Cell<Option<u64>> = const { Cell::new(None) };
    static HERE: RefCell<Vec<(Key, u64, Weak<Instance>)>> = const { RefCell::new(Vec::new()) };
}

struct Elsewhere {
    peer: [u8; 32],
    id: u64,
    tx: mpsc::UnboundedSender<Dial>,
}

static ELSEWHERE: Mutex<Vec<Elsewhere>> = Mutex::new(Vec::new());
static NEXT: AtomicU64 = AtomicU64::new(1);

fn elsewhere() -> std::sync::MutexGuard<'static, Vec<Elsewhere>> {
    ELSEWHERE.lock().unwrap_or_else(|e| e.into_inner())
}

struct Dial {
    dest: Address,
    port: u16,
    reply: oneshot::Sender<Result<DuplexStream, Error>>,
}

pub(crate) struct Building(Option<u64>);

pub(crate) fn engine() -> Building {
    Building(BUILDING.replace(Some(NEXT.fetch_add(1, Relaxed))))
}

impl Drop for Building {
    fn drop(&mut self) {
        BUILDING.set(self.0);
    }
}

pub(super) fn owner() -> Option<u64> {
    BUILDING.get()
}

pub(super) fn find(key: &Key, owner: Option<u64>) -> Option<Rc<Instance>> {
    HERE.with_borrow(|l| {
        l.iter()
            .rev()
            .filter(|(k, o, _)| k.peer == key.peer && owner.is_none_or(|me| me == *o && k.route == key.route))
            .find_map(|(_, _, i)| i.upgrade().filter(|i| !i.dead()))
    })
}

pub(super) fn publish(key: Key, owner: u64, inst: &Rc<Instance>) {
    let old: Vec<Rc<Instance>> = HERE.with_borrow_mut(|l| {
        l.retain(|(_, _, i)| i.upgrade().is_some_and(|i| !i.dead()));
        let old = l.iter().filter(|(k, o, _)| k.peer == key.peer && *o != owner).filter_map(|(_, _, i)| i.upgrade()).collect();
        l.push((key, owner, Rc::downgrade(inst)));
        old
    });
    for i in old {
        i.kill("replaced by a new connection");
    }
    let (tx, rx) = mpsc::unbounded_channel();
    let id = NEXT.fetch_add(1, Relaxed);
    inst.shared.live.set(id);
    elsewhere().push(Elsewhere { peer: key.peer, id, tx });
    tokio::task::spawn_local(serve(rx, Rc::downgrade(inst)));
}

pub(super) fn withdraw(id: u64) {
    if id != 0 {
        elsewhere().retain(|e| e.id != id);
    }
}

async fn serve(mut rx: mpsc::UnboundedReceiver<Dial>, inst: Weak<Instance>) {
    while let Some(Dial { dest, port, mut reply }) = rx.recv().await {
        let Some(inst) = inst.upgrade() else { return };
        tokio::task::spawn_local(async move {
            let opened = tokio::select! {
                biased;
                _ = reply.closed() => return,
                r = super::tun::connect(inst, dest, port) => r,
            };
            match opened {
                Ok(mut s) => {
                    let (near, mut far) = tokio::io::duplex(PIPE);
                    if reply.send(Ok(near)).is_ok() {
                        let _ = tokio::io::copy_bidirectional_with_sizes(&mut s, &mut far, COPY, COPY).await;
                    }
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        });
    }
}

pub(super) async fn connect(key: &Key, dest: &Address, port: u16) -> Option<Result<BoxStream, Error>> {
    let tx = elsewhere().iter().rev().find(|e| e.peer == key.peer)?.tx.clone();
    let (reply, opened) = oneshot::channel();
    tx.send(Dial { dest: dest.clone(), port, reply }).ok()?;
    Some(match opened.await {
        Ok(r) => r.map(|s| Box::new(s) as BoxStream),
        Err(_) => Err(Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "tunnel closed"))),
    })
}
