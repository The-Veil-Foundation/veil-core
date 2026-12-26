use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use rv_core::engine::{Engine, Options, RoutingMode, TUNNEL_DNS, tunnel_dns};
pub use rv_core::engine::{covers, overlaps};
use rv_core::geodat;
use rv_host::EngineHandler;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

use crate::{emit, owner, proxy, tun};

pub enum Cmd {
    Start { text: String, profile: String, options: Value, tun: bool, port: u16, kill_switch: bool, mtu: usize, keep: bool },
    Stop,
    Ping { ticket: u64, generation: u64, text: String, names: Vec<String>, mode: i32, parallel: usize, timeout_ms: u64, url: String, tune: Value },
    Probe { text: String, profile: String, options: Value, req: Value },
    Services { text: String, profile: String, options: Value, req: Value },
    Countries { text: String, names: Vec<String>, parallel: usize, timeout_ms: u64, tune: Value, req: Value },
    Direct { url: String, timeout_ms: u64, req: Value },
    Stats(bool),
    Network(bool),
}

fn stats_interval() -> tokio::time::Interval {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick
}

pub static SPEED_CANCEL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub static PING_CANCEL: rv_core::ping::Cancellation = rv_core::ping::Cancellation::new();

pub fn speedtest(text: String, profile: String, options: Value) {
    SPEED_CANCEL.store(false, std::sync::atomic::Ordering::Relaxed);
    std::thread::spawn(move || {
        let r = (|| -> Result<rv_core::speedtest::Report, String> {
            let p = prepared(&text, &profile, &options)?;
            let protect = tun::capable().then(tun::protect);
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
            let r = rt.block_on(rv_core::speedtest::run(
                &p,
                protect,
                &SPEED_CANCEL,
                |phase, v, f| emit(json!({ "ev": "speed", "phase": phase as i32, "value": v, "fraction": f })),
                |server, via| emit(json!({ "ev": "speedServer", "server": server.to_json(), "via": via })),
            ));
            rt.shutdown_background();
            r.map_err(|e| rv_core::explain::explain(&e))
        })();
        emit(match r {
            Ok(rep) => json!({ "ev": "speedDone", "report": rep.to_json() }),
            Err(e) => json!({ "ev": "speedDone", "error": e }),
        });
    });
}

struct Connect {
    text: String,
    profile: String,
    options: Value,
    tun: bool,
    port: u16,
    kill_switch: bool,
    mtu: usize,
    keep: bool,
}

struct Fault {
    why: String,
    passing: bool,
}

impl Fault {
    fn lasting(why: String) -> Self {
        Self { why, passing: false }
    }
}

const RETRY_SEC: [u64; 6] = [1, 2, 5, 10, 20, 30];
const RETRY_OFFLINE_SEC: u64 = 30;
const TUNNEL_TRIES: u32 = 4;
const STEADY: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Keeper {
    active: Option<Rc<Connect>>,
    waiting: Option<(Rc<Connect>, tokio::time::Instant)>,
    attempt: u32,
    up: Option<tokio::time::Instant>,
    offline: bool,
    blocked: bool,
}

impl Keeper {
    fn forget(&mut self) {
        *self = Self { offline: self.offline, ..Self::default() };
    }

    fn worked(&self, c: &Connect) -> bool {
        self.active.as_ref().is_some_and(|a| a.profile == c.profile && a.text == c.text)
    }

    fn delay(&self) -> Duration {
        Duration::from_secs(if self.offline { RETRY_OFFLINE_SEC } else { RETRY_SEC[(self.attempt as usize).min(RETRY_SEC.len() - 1)] })
    }

    fn started(&mut self, c: Rc<Connect>) {
        (self.active, self.waiting, self.blocked) = (Some(c), None, false);
        self.up = Some(tokio::time::Instant::now());
    }

    fn failed(&mut self, what: &str, c: Rc<Connect>, f: Fault) {
        if self.up.take().is_some_and(|t| t.elapsed() > STEADY) {
            self.attempt = 0;
        }
        self.blocked = self.blocked && c.tun && c.kill_switch || guard(c.tun, c.kill_switch);
        if !c.keep || !(f.passing || self.worked(&c)) {
            fail(what, &f.why, self.blocked, false);
            let blocked = self.blocked;
            self.forget();
            self.blocked = blocked;
            return;
        }
        let pause = self.delay();
        self.attempt += 1;
        tracing::warn!(target: "rv::core", "{what}: {}, try {} in {}s", f.why, self.attempt + 1, pause.as_secs());
        emit(json!({
            "ev": "retrying", "message": f.why, "attempt": self.attempt, "inMs": pause.as_millis() as u64,
            "blocked": self.blocked, "offline": self.offline,
        }));
        self.waiting = Some((c, tokio::time::Instant::now() + pause));
    }

    fn network(&mut self, online: bool) {
        self.offline = !online;
        if online && let Some((_, at)) = &mut self.waiting {
            self.attempt = 0;
            *at = tokio::time::Instant::now();
        }
    }
}

type Checking = std::pin::Pin<Box<dyn Future<Output = Result<(), Fault>>>>;

fn checking(c: &Rc<Connect>) -> Checking {
    let c = c.clone();
    Box::pin(async move {
        let protect = (c.tun || tun::capable()).then(tun::protect);
        check(&c.text, &c.profile, &c.options, protect).await
    })
}

struct Session {
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    stop: Option<oneshot::Sender<()>>,
    tun: bool,
    handler: Option<Rc<EngineHandler>>,
    engine: Option<Rc<Engine>>,
    network: Option<tokio::sync::watch::Sender<u64>>,
    system_dns: rv_core::engine::SystemDns,
    mtu: usize,
    kill_switch: bool,
    ipv4_only: bool,
}

impl Session {
    fn refresh_dns(&self, dns: Vec<SocketAddr>) {
        if let Ok(mut guard) = self.system_dns.lock() {
            *guard = dns;
        }
    }

    fn network_changed(&self) {
        tracing::info!(target: "rv::core", "network changed: pools reset");
        match (&self.handler, &self.engine) {
            (Some(h), _) => h.current().reset_pools(),
            (None, Some(e)) => e.reset_pools(),
            (None, None) => {}
        }
        rv_core::pipe::cut_on_network_change();
        if let Some(n) = &self.network {
            n.send_modify(|n| *n += 1);
        }
    }
}

async fn end(s: Session, down: bool) {
    let Session { task, stop, tun, .. } = s;
    if let Some(stop) = stop {
        let _ = stop.send(());
    }
    task.abort();
    let _ = task.await;
    if tun && down {
        tun::down();
    }
}

fn fail(what: &str, message: &str, blocked: bool, kept: bool) {
    if kept {
        tracing::warn!(target: "rv::core", "{what}: {message}");
    } else {
        tracing::error!(target: "rv::core", "{what}: {message}");
    }
    emit(json!({ "ev": "error", "message": message, "blocked": blocked, "kept": kept }));
}

fn block_after_failure() -> bool {
    match tun::block() {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(target: "rv::core", "kill switch: {e}");
            false
        }
    }
}

fn guard(tun: bool, kill_switch: bool) -> bool {
    if tun && kill_switch {
        return block_after_failure();
    }
    if tun::capable() {
        tun::down();
    }
    false
}

fn ended(s: &Session, r: Result<std::io::Result<()>, tokio::task::JoinError>) -> String {
    let why = match r {
        Ok(Ok(())) => rv_core::lang::t("интерфейс закрыт", "the interface was closed").to_string(),
        Ok(Err(e)) => e.to_string(),
        Err(e) => e.to_string(),
    };
    if s.tun { format!("TUN: {why}") } else { why }
}

async fn connect(running: &mut Option<Session>, keeper: &mut Keeper, c: Rc<Connect>, checked: Result<(), Fault>) {
    let Connect { text, profile, options, tun, port, kill_switch, mtu, .. } = &*c;
    let (tun, port, kill_switch, mtu) = (*tun, *port, *kill_switch, *mtu);
    if let Err(f) = checked {
        if running.is_some() {
            fail("connect", &f.why, false, true);
        } else {
            keeper.failed("connect", c, f);
        }
        return;
    }
    if let Some(s) = running.as_ref().filter(|s| {
        s.tun
            && tun
            && s.mtu == mtu
            && s.kill_switch == kill_switch
            && s.ipv4_only == options.get("ipv4Only").and_then(Value::as_bool).unwrap_or(false)
    }) && let Some(h) = s.handler.clone()
    {
        s.refresh_dns(system_dns());
        match engine(text, profile, options, true, s.system_dns.clone()) {
            Ok(e) => {
                let nets = direct_nets(&e);
                let capture = e.tunnel_nets();
                h.swap(e);
                tun::capture(&capture);
                tun::direct(&nets);
                emit(json!({ "ev": "started", "mode": "tun", "port": port }));
                keeper.started(c.clone());
            }
            Err(e) => fail("switch", &e, false, true),
        }
        return;
    }
    if let Some(s) = running.take() {
        end(s, !(tun && kill_switch)).await;
    } else if !tun {
        guard(tun, kill_switch);
    }
    match start(text, profile, options, tun, port, kill_switch, mtu).await {
        Ok(s) => {
            *running = Some(s);
            emit(json!({ "ev": "started", "mode": if tun { "tun" } else { "proxy" }, "port": port }));
            keeper.started(c.clone());
        }
        Err(mut f) => {
            f.passing &= keeper.attempt < TUNNEL_TRIES;
            keeper.blocked = false;
            keeper.failed("start", c.clone(), f);
        }
    }
}

pub fn spawn() -> mpsc::UnboundedSender<Cmd> {
    rv_net::set_system_servers(network_dns);
    #[cfg(windows)]
    rv_net::set_direct_v6(tun::direct_v6);
    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    std::thread::Builder::new()
        .name("rv-core".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
            let local = tokio::task::LocalSet::new();
            local.block_on(&rt, async move {
                let mut running: Option<Session> = None;
                let mut connecting: Option<(Rc<Connect>, Checking)> = None;
                let mut keeper = Keeper::default();
                let mut stats = true;
                let mut tick = stats_interval();
                loop {
                    let cmd = tokio::select! {
                        biased;
                        c = rx.recv() => match c { Some(c) => c, None => break },
                        r = async { (&mut running.as_mut().expect("guarded").task).await }, if running.is_some() => {
                            if let Some(s) = running.take() {
                                let why = ended(&s, r);
                                if connecting.is_some() {
                                    guard(s.tun, s.kill_switch);
                                    tracing::warn!(target: "rv::core", "tun: {why}");
                                } else if let Some(c) = keeper.active.clone() {
                                    keeper.failed("tun", c, Fault { why, passing: true });
                                }
                            }
                            continue;
                        }
                        r = async { (&mut connecting.as_mut().expect("guarded").1).await }, if connecting.is_some() => {
                            if let Some((c, _)) = connecting.take() {
                                connect(&mut running, &mut keeper, c, r).await;
                            }
                            continue;
                        }
                        () = async { tokio::time::sleep_until(keeper.waiting.as_ref().expect("guarded").1).await }, if keeper.waiting.is_some() => {
                            if let Some((c, _)) = keeper.waiting.take() {
                                connecting = Some((c.clone(), checking(&c)));
                            }
                            continue;
                        }
                        _ = tick.tick(), if stats && running.is_some() => {
                            use rv_stats::{Slot, get};
                            emit(json!({
                                "ev": "stats", "up": get(Slot::Up), "down": get(Slot::Down), "tcp": get(Slot::TcpActive),
                                "vpnUp": get(Slot::VpnUp), "vpnDown": get(Slot::VpnDown),
                                "directUp": get(Slot::DirectUp), "directDown": get(Slot::DirectDown),
                            }));
                            continue;
                        }
                    };
                    match cmd {
                        Cmd::Stats(on) => stats = on,
                        Cmd::Network(false) => keeper.network(false),
                        Cmd::Network(true) => {
                            keeper.network(true);
                            #[cfg(target_os = "linux")]
                            if tun::lost()
                                && let Some(s) = running.take()
                            {
                                end(s, false).await;
                                if connecting.is_none()
                                    && let Some(c) = keeper.active.clone()
                                {
                                    keeper.failed("tun", c, Fault { why: rv_core::lang::t("интерфейс закрыт", "the interface was closed").to_string(), passing: true });
                                }
                                continue;
                            }
                            clear_network_dns_cache();
                            rv_net::forget_lookups();
                            if let Some(s) = &running {
                                s.refresh_dns(system_dns());
                                s.network_changed();
                            }
                            if let Some((c, check)) = &mut connecting {
                                *check = checking(c);
                            }
                        }
                        Cmd::Start { text, profile, options, tun, port, kill_switch, mtu, keep } => {
                            let c = Rc::new(Connect { text, profile, options, tun, port, kill_switch, mtu, keep });
                            (keeper.waiting, keeper.attempt) = (None, 0);
                            connecting = Some((c.clone(), checking(&c)));
                        }
                        Cmd::Stop => {
                            connecting = None;
                            keeper.forget();
                            if let Some(s) = running.take() {
                                end(s, true).await;
                            }
                            guard(false, false);
                            emit(json!({ "ev": "stopped" }));
                        }
                        Cmd::Ping { ticket, generation, text, names, mode, parallel, timeout_ms, url, tune } => {
                            let protect = tun::capable().then(tun::protect);
                            tokio::task::spawn_local(async move {
                                tokio::select! {
                                    biased;
                                    () = PING_CANCEL.cancelled(ticket) => {}
                                    () = ping(generation, text, names, mode, parallel, timeout_ms, url, tune, protect) => {}
                                }
                                emit(json!({ "ev": "pingDone", "generation": generation }));
                            });
                        }
                        Cmd::Countries { text, names, parallel, timeout_ms, tune, req } => {
                            let protect = tun::capable().then(tun::protect);
                            tokio::task::spawn_local(countries(text, names, parallel, timeout_ms, tune, req, protect));
                        }
                        Cmd::Services { text, profile, options, req } => {
                            let protect = tun::capable().then(tun::protect);
                            tokio::task::spawn_local(async move {
                                emit(match prepared(&text, &profile, &options) {
                                    Ok(p) => {
                                        let r = rv_core::services::services(&p, protect, Duration::from_secs(12), &rv_core::services::Service::list(&options)).await;
                                        let r: serde_json::Map<String, Value> = r.into_iter().map(|(k, a)| (k, json!(a.name()))).collect();
                                        json!({ "ev": "services", "req": req, "services": r })
                                    }
                                    Err(e) => json!({ "ev": "services", "req": req, "error": e }),
                                });
                            });
                        }
                        Cmd::Probe { text, profile, options, req } => {
                            let protect = tun::capable().then(tun::protect);
                            tokio::task::spawn_local(async move {
                                emit(match probe(&text, &profile, &options, protect).await {
                                    Ok(ms) => json!({ "ev": "probe", "req": req, "ms": ms, "activeFlows": active_flows() }),
                                    Err(e) => json!({ "ev": "probe", "req": req, "error": e, "activeFlows": active_flows() }),
                                });
                            });
                        }
                        Cmd::Direct { url, timeout_ms, req } => {
                            let protect = tun::capable().then(tun::protect);
                            tokio::task::spawn_local(async move {
                                let r = match rv_core::ping::ProbeUrl::parse(&url) {
                                    Some(u) => rv_core::ping::direct(&u, protect, Duration::from_millis(timeout_ms.clamp(1000, 30_000)))
                                        .await
                                        .map_err(|e| rv_core::explain::explain(&e)),
                                    None => Err(format!("bad url: {url}")),
                                };
                                emit(match r {
                                    Ok(ms) => json!({ "ev": "direct", "req": req, "ms": ms }),
                                    Err(e) => json!({ "ev": "direct", "req": req, "error": e }),
                                });
                            });
                        }
                    }
                }
                if let Some(s) = running.take() {
                    end(s, true).await;
                }
            });
        })
        .expect("core thread");
    tx
}

static NETWORK_DNS_CACHE: std::sync::Mutex<Option<(std::time::Instant, Vec<std::net::IpAddr>)>> = std::sync::Mutex::new(None);

fn clear_network_dns_cache() {
    *NETWORK_DNS_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn network_dns() -> Vec<std::net::IpAddr> {
    let mut c = NETWORK_DNS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, ips)) = c.as_ref()
        && at.elapsed() < Duration::from_secs(5)
    {
        return ips.clone();
    }
    let ips = tun::system_dns();
    *c = Some((std::time::Instant::now(), ips.clone()));
    ips
}

fn system_dns() -> Vec<SocketAddr> {
    tun::system_dns().into_iter().map(|ip| SocketAddr::new(ip, 53)).collect()
}

fn text<'a>(o: &'a Value, k: &str) -> &'a str {
    o.get(k).and_then(Value::as_str).unwrap_or_default()
}

fn server_dns(options: &Value) {
    let _ = rv_net::bootstrap::configure(options.get("serverDns").and_then(Value::as_str).unwrap_or("auto"));
}

fn prepared(config: &str, profile: &str, options: &Value) -> Result<rv_config::Profile, String> {
    server_dns(options);
    let profiles = rv_config::parse_subscription(config).map_err(|e| e.to_string())?;
    let mut p = rv_config::find_profile(&profiles, profile).ok_or_else(|| {
        if rv_core::lang::english() { format!("No server \"{profile}\"") } else { format!("Нет сервера «{profile}»") }
    })?;
    rv_core::tune::Tune::from_json(options)?.apply(&mut p)?;
    Ok(p)
}

async fn probe(config: &str, profile: &str, options: &Value, protect: Option<rv_net::Protect>) -> Result<u32, String> {
    reach(&prepared(config, profile, options)?, options, protect).await.map_err(|f| f.why)
}

async fn reach(p: &rv_config::Profile, options: &Value, protect: Option<rv_net::Protect>) -> Result<u32, Fault> {
    let url = rv_core::ping::ProbeUrl::parse(text(options, "pingUrl")).unwrap_or_default();
    let timeout = Duration::from_secs(options.get("pingTimeout").and_then(Value::as_u64).filter(|&t| t > 0).unwrap_or(5).max(5));
    rv_core::ping::ping_url(p, rv_core::ping::Mode::Proxy, protect, timeout, &url)
        .await
        .map_err(|e| Fault { why: rv_core::explain::explain(&e), passing: rv_core::explain::passing(&e) })
}

async fn check(config: &str, profile: &str, options: &Value, protect: Option<rv_net::Protect>) -> Result<(), Fault> {
    let p = prepared(config, profile, options).map_err(Fault::lasting)?;
    let mut last = Fault::lasting(String::new());
    for attempt in 0..2 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        match reach(&p, options, protect.clone()).await {
            Ok(_) => return Ok(()),
            Err(f) => last = f,
        }
    }
    Err(last)
}

fn connection_options(options: &Value, use_tun: bool, system_dns: rv_core::engine::SystemDns) -> Result<Options, String> {
    let debug = options.get("debugLog").and_then(Value::as_bool).unwrap_or(false);
    let user_rules = rv_core::procroute::wrap(text(options, "userRules"), text(options, "processes"), text(options, "processesMode"))?;
    let user_rules = rv_core::portroute::wrap(&user_rules, text(options, "directPorts"))?;
    Ok(Options {
        user_rules,
        routing: RoutingMode::from_name(text(options, "routingMode")).unwrap_or_default(),
        system_dns,
        fake_dns: !use_tun || options.get("fakeDns").and_then(Value::as_bool).unwrap_or(false),
        ipv4_only: options.get("ipv4Only").and_then(Value::as_bool).unwrap_or(false),
        owner: Some(owner::owner()),
        log_apps: debug,
        sub_routing: options.get("subRouting").filter(|v| v.is_object()).cloned(),
        on_failing: Some(std::sync::Arc::new(|failing| emit(json!({ "ev": if failing { "failing" } else { "recovered" } })))),
        dns: options
            .get("dns")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        background: false,
        proxy_hosts: Vec::new(),
    })
}

pub fn routing(config: &str, profile: &str, options: &Value, use_tun: bool) -> Result<Value, String> {
    let profiles = rv_config::parse_subscription(config).map_err(|e| e.to_string())?;
    let mut p = rv_config::find_profile(&profiles, profile).ok_or_else(|| "no such profile".to_string())?;
    rv_core::tune::Tune::from_json(options)?.apply(&mut p)?;
    let mut opts = connection_options(options, use_tun, std::sync::Arc::new(std::sync::Mutex::new(system_dns())))?;
    let geo = geodat::apply(&mut opts, &options["geoSources"], &crate::store::geo_dir());
    if use_tun {
        #[cfg(unix)]
        let search = tun::search_domains();
        #[cfg(windows)]
        let search = Vec::new();
        tunnel_dns(&mut p, &opts, &search);
    }
    Engine::inspect(&p, &geo, &opts).map_err(|e| e.to_string())
}

fn engine(
    config: &str,
    profile: &str,
    options: &Value,
    use_tun: bool,
    sys_dns: rv_core::engine::SystemDns,
) -> Result<Rc<Engine>, String> {
    let mut p = prepared(config, profile, options)?;
    let mut opts = connection_options(options, use_tun, sys_dns)?;
    let geo = geodat::apply(&mut opts, &options["geoSources"], &crate::store::geo_dir());
    if use_tun {
        #[cfg(unix)]
        let search = tun::search_domains();
        #[cfg(windows)]
        let search = Vec::new();
        if tunnel_dns(&mut p, &opts, &search) {
            tracing::info!(target: "rv::core", "dns: none set, names go to {TUNNEL_DNS} through the tunnel, local ones to the system resolver");
        }
    }
    let engine = Rc::new(Engine::new(&p, &geo, use_tun.then(tun::protect), &opts).map_err(|e| e.to_string())?);
    for w in &engine.warnings {
        tracing::warn!("{w}");
    }
    if engine.has_balancers() {
        let e = engine.clone();
        tokio::task::spawn_local(e.watch_balancers());
    }
    tracing::info!(target: "rv::core", "engine profile={profile:?} routing={:?} tun={use_tun}", opts.routing);
    tracing::info!(target: "rv::core", "routing {}", engine.routing_summary);
    Ok(engine)
}

async fn start(
    config: &str,
    profile: &str,
    options: &Value,
    use_tun: bool,
    port: u16,
    kill_switch: bool,
    mtu: usize,
) -> Result<Session, Fault> {
    let sys_dns = std::sync::Arc::new(std::sync::Mutex::new(system_dns()));
    let engine = engine(config, profile, options, use_tun, sys_dns.clone()).map_err(Fault::lasting)?;
    let ipv4_only = options.get("ipv4Only").and_then(Value::as_bool).unwrap_or(false);
    rv_core::traffic::reset();
    rv_stats::reset(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64));
    if use_tun {
        let (stop_tx, stop_rx) = oneshot::channel();
        let (net_tx, net_rx) = tokio::sync::watch::channel(0u64);
        let nets = direct_nets(&engine);
        let cfg = tun::config(mtu, kill_switch, ipv4_only, net_rx).await.map_err(|why| Fault { why, passing: tun::capable() })?;
        tun::capture(&engine.tunnel_nets());
        tun::direct(&nets);
        #[cfg(unix)]
        let fd = crate::fd::FdGuard::new(cfg.fd);
        let handler = Rc::new(EngineHandler::new(engine));
        let h = handler.clone();
        let task = tokio::task::spawn_local(async move {
            #[cfg(unix)]
            fd.release();
            rv_tun::run(cfg, h, stop_rx, |_| {}).await
        });
        return Ok(Session {
            task,
            stop: Some(stop_tx),
            tun: true,
            handler: Some(handler),
            engine: None,
            network: Some(net_tx),
            system_dns: sys_dns,
            mtu,
            kill_switch,
            ipv4_only,
        });
    }
    let listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| {
        let busy = if rv_core::lang::english() { format!("Port {port} is busy") } else { format!("Порт {port} занят") };
        Fault::lasting(if e.kind() == std::io::ErrorKind::AddrInUse { busy } else { format!("{busy}: {e}") })
    })?;
    let task = tokio::task::spawn_local(serve(engine.clone(), listener));
    Ok(Session { task, stop: None, tun: false, handler: None, engine: Some(engine), network: None, system_dns: sys_dns, mtu, kill_switch, ipv4_only })
}

const DIRECT_NETS_MAX: usize = 64;

fn direct_nets(e: &Engine) -> Vec<(IpAddr, u8)> {
    let own = (IpAddr::V4(tun::V4.0), 30);
    let mut nets: Vec<(IpAddr, u8)> = e.direct_nets().iter().copied().filter(|&n| !overlaps(n, own)).collect();
    if nets.len() > DIRECT_NETS_MAX {
        tracing::warn!(target: "rv::core", "tun: {} direct nets, only the first {DIRECT_NETS_MAX} bypass the tunnel", nets.len());
        nets.truncate(DIRECT_NETS_MAX);
    }
    nets
}

const ACCEPT_RETRY: Duration = Duration::from_millis(50);

async fn serve(engine: Rc<Engine>, listener: TcpListener) -> std::io::Result<()> {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            a = listener.accept() => {
                let Ok((s, src)) = a else {
                    tokio::time::sleep(ACCEPT_RETRY).await;
                    continue;
                };
                let engine = engine.clone();
                conns.spawn_local(async move {
                    if let Err(e) = proxy::handle(&engine, s, src).await {
                        tracing::debug!("proxy conn: {e}");
                    }
                });
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn ping(
    generation: u64,
    text: String,
    names: Vec<String>,
    mode: i32,
    parallel: usize,
    timeout_ms: u64,
    url: String,
    tune: Value,
    protect: Option<rv_net::Protect>,
) {
    let Ok(all) = rv_config::parse_subscription_dial(&text) else {
        return;
    };
    server_dns(&tune);
    let tune = rv_core::tune::Tune::from_json(&tune).unwrap_or_default();
    let rv_core::ping::Batch { names: order, profiles, broken } = rv_core::ping::prepare(all, names, &tune);
    for (name, error) in broken {
        emit(json!({ "ev": "ping", "generation": generation, "name": name, "error": error }));
    }
    let opts = rv_core::ping::Opts::for_batch(parallel, timeout_ms, &url);
    rv_core::ping::ping_stream(profiles, rv_core::ping::Mode::from_code(mode), protect, opts, |i, r| {
        emit(match r {
            Ok(ms) => json!({ "ev": "ping", "generation": generation, "name": order[i], "ms": ms }),
            Err(e) => json!({ "ev": "ping", "generation": generation, "name": order[i], "error": e }),
        });
    })
    .await;
}

async fn countries(
    text: String,
    names: Vec<String>,
    parallel: usize,
    timeout_ms: u64,
    tune: Value,
    req: Value,
    protect: Option<rv_net::Protect>,
) {
    let all = rv_config::parse_subscription_dial(&text).unwrap_or_default();
    server_dns(&tune);
    let tune = rv_core::tune::Tune::from_json(&tune).unwrap_or_default();
    let (order, profiles): (Vec<String>, Vec<rv_config::Profile>) = names
        .into_iter()
        .filter_map(|n| {
            let mut p = rv_config::find_profile(&all, &n)?;
            tune.apply(&mut p).ok().map(|()| (n, p))
        })
        .unzip();
    let timeout = Duration::from_millis(if timeout_ms > 0 { timeout_ms } else { 5000 });
    let found = rv_core::ping::countries(profiles, protect, parallel, timeout).await;
    let map: serde_json::Map<String, Value> = order.into_iter().zip(found).filter_map(|(n, c)| Some((n, json!(c?)))).collect();
    emit(json!({ "ev": "countries", "req": req, "countries": map }));
}

pub fn active_flows() -> u64 {
    rv_stats::get(rv_stats::Slot::TcpActive).saturating_add(rv_stats::get(rv_stats::Slot::UdpActive))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn stats_tick_does_not_burst_after_idle() {
        let mut tick = super::stats_interval();
        tick.tick().await;
        tokio::time::advance(Duration::from_secs(3600)).await;
        let mut immediate = 0;
        while immediate < 10 && tokio::time::timeout(Duration::ZERO, tick.tick()).await.is_ok() {
            immediate += 1;
        }
        assert!(immediate <= 1, "{immediate} stats ticks fired back to back after an hour without a session");
    }

    use rv_core::dns::{TYPE_A, query_for};
    use rv_core::engine::{DnsHop, DnsTarget, Engine, Options, RoutingMode};
    use serde_json::json;

    fn profile() -> rv_config::Profile {
        rv_config::parse_subscription("vless://9205c503-358f-4d8d-a081-20c98eddf64a@192.0.2.1:443?type=tcp&security=none#t")
            .unwrap()
            .remove(0)
    }

    fn opts(routing: RoutingMode) -> Options {
        Options {
            routing,
            system_dns: std::sync::Arc::new(std::sync::Mutex::new(vec!["192.168.1.1:53".parse().unwrap()])),
            ..Options::default()
        }
    }

    fn hops(e: &Engine, name: &str) -> Vec<DnsHop> {
        match e.dns_route(&query_for(name, TYPE_A)) {
            DnsTarget::Servers(h) => h.into_iter().map(|(h, _)| h).collect(),
            t => panic!("{name}: {t:?}"),
        }
    }

    #[test]
    fn tun_names_skip_the_system_resolver_unless_local() {
        let system = DnsHop::Direct("192.168.1.1:53".parse().unwrap());
        for routing in [RoutingMode::Subscription, RoutingMode::Smart, RoutingMode::Global] {
            let o = opts(routing);
            let mut p = profile();
            assert!(rv_core::engine::tunnel_dns(&mut p, &o, &["fritz.box".into(), "corp.example".into()]));
            let e = Engine::new(&p, &Default::default(), None, &o).unwrap();
            let public = hops(&e, "example.com");
            assert!(!public.is_empty() && !public.contains(&system), "{routing:?}: {public:?}");
            let DnsHop::Stream(i) = public[0] else { panic!("{routing:?}: {public:?}") };
            assert_eq!(e.dns_label(i), "1.1.1.1:53");
            for local in [
                "nas",
                "nas.lan",
                "router.home.arpa",
                "box.fritz.box",
                "wiki.corp.example",
                "5.1.168.192.in-addr.arpa",
                "1.0.20.172.in-addr.arpa",
            ] {
                assert_eq!(hops(&e, local)[0], system, "{routing:?}: {local}");
            }
            assert!(!hops(&e, "1.0.40.172.in-addr.arpa").contains(&system));
        }
        let o = opts(RoutingMode::Smart);
        let mut p = profile();
        rv_core::engine::tunnel_dns(&mut p, &o, &[]);
        let e = Engine::new(&p, &Default::default(), None, &o).unwrap();
        let DnsHop::Stream(i) = hops(&e, "ya.ru")[0] else { panic!() };
        assert_eq!(e.dns_label(i), rv_core::engine::SMART_RU_DNS);
    }

    #[test]
    fn tun_direct_nets_skip_own_and_are_capped() {
        let own: String = ["IP-CIDR,172.19.0.0/16,DIRECT".to_string(), "IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT".into()]
            .into_iter()
            .chain((0..80).map(|i| format!("IP-CIDR,100.{}.0.0/16,DIRECT", 64 + i)))
            .collect::<Vec<_>>()
            .join("\n");
        let o = Options { user_rules: own, ..opts(RoutingMode::Global) };
        let e = Engine::new(&profile(), &Default::default(), None, &o).unwrap();
        let nets = super::direct_nets(&e);
        assert_eq!(nets.len(), super::DIRECT_NETS_MAX);
        assert_eq!(nets[0], ("fd7a:115c:a1e0::".parse().unwrap(), 48));
        assert_eq!(nets[1], ("100.64.0.0".parse().unwrap(), 16));
        assert!(
            super::covers(("100.64.0.0".parse().unwrap(), 10), nets[1]) && !super::covers(nets[1], ("100.64.0.0".parse().unwrap(), 10))
        );
        assert!(super::overlaps(nets[1], ("100.0.0.0".parse().unwrap(), 8)) && !super::overlaps(nets[0], nets[1]));
    }

    #[test]
    fn tun_dns_set_elsewhere_stays() {
        let mut o = opts(RoutingMode::Subscription);
        o.dns = vec!["8.8.8.8".into()];
        let mut p = profile();
        assert!(!rv_core::engine::tunnel_dns(&mut p, &o, &[]));
        assert!(p.dns.is_none());
        let mut p = profile();
        p.dns = Some(json!({ "servers": ["8.8.8.8"] }));
        assert!(!rv_core::engine::tunnel_dns(&mut p, &opts(RoutingMode::Global), &[]));
        assert_eq!(p.dns, Some(json!({ "servers": ["8.8.8.8"] })));
        let mut o = opts(RoutingMode::Subscription);
        o.sub_routing = Some(json!({ "RemoteDNSType": "DoU", "RemoteDNSIP": "8.8.4.4" }));
        let mut p = profile();
        assert!(!rv_core::engine::tunnel_dns(&mut p, &o, &[]));
        assert!(p.dns.is_none());
        let mut p = profile();
        p.dns = Some(json!({ "hosts": { "a.test": "192.0.2.7" } }));
        assert!(rv_core::engine::tunnel_dns(&mut p, &opts(RoutingMode::Global), &[]));
        assert_eq!(p.dns.as_ref().unwrap()["hosts"]["a.test"], "192.0.2.7");
    }

    static EVENTS: std::sync::Mutex<Vec<serde_json::Value>> = std::sync::Mutex::new(Vec::new());
    static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn seen(ev: &str) -> usize {
        EVENTS.lock().unwrap().iter().filter(|e| e["ev"] == ev).count()
    }

    fn wait_for(ev: &str, n: usize, within: Duration) -> bool {
        let until = std::time::Instant::now() + within;
        while seen(ev) < n && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        seen(ev) >= n
    }

    #[test]
    fn stop_and_new_start_cancel_a_hanging_connect() {
        let _alone = ALONE.lock();
        EVENTS.lock().unwrap().clear();
        crate::set_emit(|v| EVENTS.lock().unwrap().push(v));
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let text = format!(
            "vless://9205c503-358f-4d8d-a081-20c98eddf64a@{}?type=tcp&security=tls&sni=a.example#t",
            silent.local_addr().unwrap()
        );
        let start = |profile: &str| super::Cmd::Start {
            text: text.clone(),
            profile: profile.into(),
            options: json!({}),
            tun: false,
            port: 0,
            kill_switch: false,
            mtu: 1500,
            keep: false,
        };
        let tx = super::spawn();
        let _ = tx.send(start("t"));
        let (_held, _) = silent.accept().unwrap();
        let t0 = std::time::Instant::now();
        let _ = tx.send(super::Cmd::Stop);
        assert!(wait_for("stopped", 1, Duration::from_secs(3)), "{:?}", t0.elapsed());

        let _ = tx.send(start("t"));
        let (_held, _) = silent.accept().unwrap();
        let _ = tx.send(start("missing"));
        assert!(wait_for("error", 1, Duration::from_secs(3)));
        assert!(EVENTS.lock().unwrap().iter().all(|e| e["ev"] != "started"));
        assert!(EVENTS.lock().unwrap().iter().filter(|e| e["ev"] == "error").all(|e| e["message"].as_str().unwrap().contains("missing")));
    }

    #[test]
    fn waits_grow_stop_growing_and_start_over_with_the_network() {
        let _alone = ALONE.lock();
        let c = std::rc::Rc::new(super::Connect {
            text: "a".into(),
            profile: "p".into(),
            options: json!({}),
            tun: false,
            port: 0,
            kill_switch: false,
            mtu: 1500,
            keep: true,
        });
        let fault = |passing| super::Fault { why: "x".into(), passing };
        let left = |k: &super::Keeper| {
            k.waiting.as_ref().map(|w| w.1.saturating_duration_since(tokio::time::Instant::now()).as_secs_f32().round() as u64)
        };
        let mut k = super::Keeper::default();
        let mut waits = Vec::new();
        for _ in 0..8 {
            k.failed("connect", c.clone(), fault(true));
            waits.push(left(&k).unwrap());
        }
        assert_eq!(waits, [1, 2, 5, 10, 20, 30, 30, 30]);
        k.network(false);
        k.failed("connect", c.clone(), fault(true));
        assert_eq!(left(&k), Some(30));
        k.network(true);
        assert_eq!((left(&k), k.attempt), (Some(0), 0));
        k.failed("connect", c.clone(), fault(false));
        assert!(k.waiting.is_none(), "a wrong key is not retried");
        k.started(c.clone());
        k.failed("connect", c.clone(), fault(false));
        assert_eq!(left(&k), Some(1), "a server that worked is always tried again");
        k.started(c.clone());
        k.failed("tun", c.clone(), fault(true));
        assert_eq!(left(&k), Some(2), "a tunnel that dies at once is not restarted in a tight loop");
        k.forget();
        assert!(k.waiting.is_none() && k.active.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn network_refresh_updates_system_dns_and_cuts_live_pipes() {
        let _pipe = crate::proxy::PIPE_LOCK.lock().await;
        let old_dns: std::net::SocketAddr = "192.0.2.10:53".parse().unwrap();
        let new_dns: std::net::SocketAddr = "192.0.2.20:53".parse().unwrap();
        let sys_dns = std::sync::Arc::new(std::sync::Mutex::new(vec![old_dns]));
        let o = Options { routing: RoutingMode::Smart, system_dns: sys_dns.clone(), ..Options::default() };
        let mut p = profile();
        rv_core::engine::tunnel_dns(&mut p, &o, &[]);
        let e = std::rc::Rc::new(Engine::new(&p, &Default::default(), None, &o).unwrap());
        assert_eq!(hops(&e, "nas.lan")[0], DnsHop::Direct(old_dns));

        *super::NETWORK_DNS_CACHE.lock().unwrap() = Some((std::time::Instant::now(), vec![old_dns.ip()]));
        super::clear_network_dns_cache();
        assert!(super::NETWORK_DNS_CACHE.lock().unwrap().is_none());

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let (net_tx, net_rx) = tokio::sync::watch::channel(0u64);
                let (mut local_a, _local_b) = tokio::io::duplex(64);
                let (mut remote_a, _remote_b) = tokio::io::duplex(64);
                let relay = tokio::task::spawn_local(async move { rv_core::pipe::copy(&mut local_a, &mut remote_a, Duration::from_secs(60)).await });
                tokio::task::yield_now().await;

                let session = super::Session {
                    task: tokio::task::spawn_local(async { Ok(()) }),
                    stop: None,
                    tun: true,
                    handler: None,
                    engine: Some(e.clone()),
                    network: Some(net_tx),
                    system_dns: sys_dns,
                    mtu: 1500,
                    kill_switch: false,
                    ipv4_only: false,
                };
                session.refresh_dns(vec![new_dns]);
                assert_eq!(hops(&e, "nas.lan")[0], DnsHop::Direct(new_dns));

                session.network_changed();
                assert_eq!(*net_rx.borrow(), 1);
                let relayed = tokio::time::timeout(Duration::from_secs(2), relay).await.unwrap().unwrap();
                assert!(relayed.cut);
            })
            .await;
    }
}
