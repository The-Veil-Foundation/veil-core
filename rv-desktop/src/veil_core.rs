use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use rv_core::engine::{Engine, Options, RoutingMode, SystemDns, tunnel_dns};
use rv_desktop::{geodat, owner, proxy, tun};
use rv_host::EngineHandler;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Deserialize)]
struct RunConfig {
    #[serde(default = "default_log_level")]
    log_level: String,
    #[serde(default)]
    socks_port: u16,
    #[serde(default)]
    http_port: u16,
    #[serde(default)]
    tun: TunConfig,
    #[serde(default)]
    control: ControlConfig,
    #[serde(default)]
    geo_dir: String,
    active: String,
    profiles: HashMap<String, Value>,
    #[serde(default)]
    shared_outbounds: Vec<Value>,
    #[serde(default)]
    shared_balancers: Vec<Value>,
    #[serde(default)]
    options: Value,
}

#[derive(Default)]
struct SharedConfig {
    outbounds: Vec<Value>,
    balancers: Vec<Value>,
}

fn is_structural_outbound(ob: &Value) -> bool {
    matches!(
        ob.get("protocol").and_then(Value::as_str),
        Some("freedom" | "blackhole" | "dns" | "loopback")
    )
}

/// Merge top-level `shared_outbounds` and `shared_balancers` into a single
/// profile without mutating the original or duplicating tags the profile
/// already defines (e.g. per-profile `chain-entry` / `yggdrasil` helpers).
fn merge_shared_profile<'a>(profile_val: &'a Value, shared: &SharedConfig) -> Cow<'a, Value> {
    if shared.outbounds.is_empty() && shared.balancers.is_empty() {
        return Cow::Borrowed(profile_val);
    }
    let Some(base_obj) = profile_val.as_object() else {
        return Cow::Borrowed(profile_val);
    };
    let mut merged = base_obj.clone();

    if !shared.outbounds.is_empty() {
        let mut outbounds = merged
            .get("outbounds")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let existing_tags: HashSet<String> = outbounds
            .iter()
            .filter_map(|o| o.get("tag").and_then(Value::as_str).map(str::to_string))
            .collect();
        let extra: Vec<Value> = shared
            .outbounds
            .iter()
            .filter(|o| match o.get("tag").and_then(Value::as_str) {
                Some(tag) => !existing_tags.contains(tag),
                None => true,
            })
            .cloned()
            .collect();
        if !extra.is_empty() {
            let mut insert_at = outbounds.len();
            while insert_at > 0 && is_structural_outbound(&outbounds[insert_at - 1]) {
                insert_at -= 1;
            }
            outbounds.splice(insert_at..insert_at, extra);
            merged.insert("outbounds".into(), Value::Array(outbounds));
        }
    }

    if !shared.balancers.is_empty() {
        let mut routing = merged
            .get("routing")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut balancers = routing
            .get("balancers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let existing_tags: HashSet<String> = balancers
            .iter()
            .filter_map(|b| b.get("tag").and_then(Value::as_str).map(str::to_string))
            .collect();
        for b in &shared.balancers {
            let keep = match b.get("tag").and_then(Value::as_str) {
                Some(tag) => !existing_tags.contains(tag),
                None => true,
            };
            if keep {
                balancers.push(b.clone());
            }
        }
        routing.insert("balancers".into(), Value::Array(balancers));
        merged.insert("routing".into(), Value::Object(routing));
    }

    Cow::Owned(Value::Object(merged))
}

fn default_log_level() -> String {
    "info".into()
}

#[derive(Default, Deserialize)]
struct TunConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_mtu")]
    mtu: usize,
    #[serde(default)]
    ipv4_only: bool,
}

fn default_mtu() -> usize {
    1500
}

#[derive(Default, Deserialize)]
struct ControlConfig {
    #[serde(default)]
    listen: String,
    #[serde(default)]
    secret: String,
}

#[derive(Deserialize)]
struct PingRequest {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default)]
    dns: Option<Vec<String>>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_concurrency")]
    concurrency: usize,
    items: Vec<PingItem>,
}

fn default_timeout_ms() -> u64 {
    5000
}

fn default_concurrency() -> usize {
    16
}

#[derive(Deserialize)]
struct PingItem {
    id: String,
    profile: Value,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("version" | "--version" | "-v") => {
            println!("veil-core {VERSION} (ryNet core)");
        }
        Some("check") => {
            let Some(cfg_path) = flag_value(&args[1..], "-c") else {
                eprintln!("usage: veil-core check -c <config.json>");
                std::process::exit(2);
            };
            if let Err(e) = check_command(&cfg_path) {
                eprintln!("veil-core check error: {e}");
                std::process::exit(1);
            }
        }
        #[cfg(target_os = "macos")]
        Some("recover") => {
            if let Err(e) = tun::recover() {
                eprintln!("veil-core recovery: {e}");
                std::process::exit(1);
            }
        }
        Some("run") => {
            let Some(cfg_path) = flag_value(&args[1..], "-c") else {
                eprintln!("usage: veil-core run -c <config.json>");
                std::process::exit(2);
            };
            if let Err(e) = run_command(&cfg_path) {
                eprintln!("veil-core error: {e}");
                std::process::exit(1);
            }
        }
        Some("mihomo" | "rule-set") => {
            let Some(path) = flag_value(&args[1..], "-c") else { std::process::exit(2) };
            let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
                eprintln!("read rules: {e}");
                std::process::exit(1)
            });
            println!("{}", translate_rules(&text, args[0] == "rule-set", flag_value(&args[1..], "--behavior").as_deref()));
        }
        Some("ping" | "countries" | "speedtest") => {
            let Some(cfg_path) = flag_value(&args[1..], "-c") else {
                eprintln!("usage: veil-core ping -c <ping.json>");
                std::process::exit(2);
            };
            if let Err(e) = ping_command(&cfg_path, &args[0]) {
                eprintln!("veil-core {} error: {e}", args[0]);
                std::process::exit(1);
            }
        }
        _ => {
            eprintln!(
                "usage:\n  veil-core version\n  veil-core check -c <config.json>\n  veil-core run -c <config.json>\n  veil-core ping|countries|speedtest -c <ping.json>\n  veil-core mihomo|rule-set -c <rules.txt>"
            );
            std::process::exit(2);
        }
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn current_system_dns() -> Vec<SocketAddr> {
    tun::system_dns().into_iter().map(|ip| SocketAddr::new(ip, 53)).collect()
}

fn build_options(options: &Value, use_tun: bool, system_dns: SystemDns) -> Result<Options, String> {
    let text = |k: &str| options.get(k).and_then(Value::as_str).unwrap_or_default();
    let user_rules = rv_core::procroute::wrap(text("userRules"), text("processes"), text("processesMode"))?;
    let user_rules = rv_core::portroute::wrap(&user_rules, text("directPorts"))?;
    Ok(Options {
        user_rules,
        routing: RoutingMode::from_name(text("routingMode")).unwrap_or(RoutingMode::Custom),
        system_dns,
        fake_dns: !use_tun || options.get("fakeDns").and_then(Value::as_bool).unwrap_or(true),
        ipv4_only: options.get("ipv4Only").and_then(Value::as_bool).unwrap_or(false),
        owner: Some(owner::owner()),
        log_apps: options.get("debugLog").and_then(Value::as_bool).unwrap_or(false),
        sub_routing: None,
        dns: options
            .get("dns")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        ..Default::default()
    })
}

fn build_engine(
    profile_val: &Value,
    shared: &SharedConfig,
    options: &Value,
    use_tun: bool,
    geo_dir: &str,
    system_dns: SystemDns,
    spawn_watchers: bool,
) -> Result<Rc<Engine>, String> {
    let effective = merge_shared_profile(profile_val, shared);
    let raw = serde_json::to_string(effective.as_ref()).map_err(|e| e.to_string())?;
    let profiles = rv_config::parse_subscription(&raw).map_err(|e| e.to_string())?;
    let mut profile = profiles.into_iter().next().ok_or_else(|| "profile JSON contained no valid outbound".to_string())?;
    rv_core::tune::Tune::from_json(&options["tune"])?.apply(&mut profile)?;
    let opts = build_options(options, use_tun, system_dns)?;
    if use_tun {
        #[cfg(unix)]
        let search = tun::search_domains();
        #[cfg(not(unix))]
        let search: Vec<String> = Vec::new();
        let _ = tunnel_dns(&mut profile, &opts, &search);
    }
    let rules = match options.get("routingRules") {
        None => &[][..],
        Some(Value::Array(rules)) => rules.as_slice(),
        Some(_) => return Err("options.routingRules must be an array".into()),
    };
    let geo = if !geo_dir.is_empty() {
        let refs = format!("{raw}\n{}", json!(rules));
        geodat::load_dat_dir(std::path::Path::new(geo_dir), &opts.user_rules, &refs)
    } else {
        rv_core::geo::GeoData::default()
    };
    let protect = use_tun.then(tun::protect);
    let engine = Rc::new(Engine::new_with_user_rules(&profile, &geo, protect, &opts, rules).map_err(|e| e.to_string())?);
    for w in &engine.warnings {
        tracing::warn!("{w}");
    }
    if spawn_watchers && engine.has_balancers() {
        let e = engine.clone();
        tokio::task::spawn_local(e.watch_balancers());
    }
    Ok(engine)
}

fn validate_run_config(cfg: &RunConfig) -> Result<Vec<String>, String> {
    if !cfg.control.listen.is_empty() && !cfg.control.listen.parse::<SocketAddr>().is_ok_and(|addr| addr.ip().is_loopback()) {
        return Err("control API must bind loopback".into());
    }
    let shared = SharedConfig {
        outbounds: cfg.shared_outbounds.clone(),
        balancers: cfg.shared_balancers.clone(),
    };
    let active_val = cfg.profiles.get(&cfg.active).ok_or_else(|| format!("active profile `{}` not found", cfg.active))?;
    let sys_dns = Arc::new(std::sync::Mutex::new(current_system_dns()));
    let _ = build_engine(active_val, &shared, &cfg.options, cfg.tun.enabled, &cfg.geo_dir, sys_dns.clone(), false)?;
    let mut names: Vec<String> = cfg.profiles.keys().cloned().collect();
    names.sort();
    for name in &names {
        if name == &cfg.active {
            continue;
        }
        let Some(val) = cfg.profiles.get(name) else { continue };
        build_engine(val, &shared, &cfg.options, cfg.tun.enabled, &cfg.geo_dir, sys_dns.clone(), false)
            .map_err(|e| format!("profile `{name}`: {e}"))?;
    }
    Ok(names)
}

fn check_command(cfg_path: &str) -> Result<(), String> {
    let raw = std::fs::read_to_string(cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let cfg: RunConfig = serde_json::from_str(&raw).map_err(|e| format!("parse config: {e}"))?;
    let active = cfg.active.clone();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let local = tokio::task::LocalSet::new();
    let profiles = local.block_on(&rt, async move { validate_run_config(&cfg) })?;
    println!("{}", json!({ "ok": true, "active": active, "profiles": profiles }));
    Ok(())
}

struct ControlState {
    secret: Rc<String>,
    handler: Rc<EngineHandler>,
    active: Rc<RefCell<String>>,
    profiles: Rc<HashMap<String, Value>>,
    shared: Rc<SharedConfig>,
    options: Rc<Value>,
    use_tun: bool,
    geo_dir: Rc<String>,
    system_dns: SystemDns,
    net_tx: Option<watch::Sender<u64>>,
}

fn run_command(cfg_path: &str) -> Result<(), String> {
    let raw = std::fs::read_to_string(cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let cfg: RunConfig = serde_json::from_str(&raw).map_err(|e| format!("parse config: {e}"))?;

    let filter = match cfg.log_level.as_str() {
        "trace" | "debug" => "info,rv=debug,rv_core=debug,rv_net=debug,rv_tun=debug",
        "warn" | "warning" => "warn",
        "error" => "error",
        _ => "info",
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| filter.into()))
        .init();

    rv_net::set_system_servers(tun::system_dns);
    rv_stats::reset(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64));

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        // QOS_CLASS_BACKGROUND (0x09) pins the proxy event loop to Apple Silicon
        // Efficiency cores (thread CPU QoS only, no I/O throttling), cutting energy
        // draw 3-4x while sustaining ~5.4 Gbps encrypted VLESS+REALITY throughput.
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        }
        unsafe {
            pthread_set_qos_class_self_np(0x09, 0);
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let local = tokio::task::LocalSet::new();

    let mut configured_tun = false;
    let result = local.block_on(&rt, async {
        let shared = Rc::new(SharedConfig {
            outbounds: cfg.shared_outbounds,
            balancers: cfg.shared_balancers,
        });
        let active_val = cfg.profiles.get(&cfg.active).ok_or_else(|| format!("active profile `{}` not found", cfg.active))?;
        let geo_dir = Rc::new(cfg.geo_dir);
        let system_dns: SystemDns = Arc::new(std::sync::Mutex::new(current_system_dns()));
        let initial_engine = build_engine(active_val, &shared, &cfg.options, cfg.tun.enabled, &geo_dir, system_dns.clone(), true)?;
        let handler = Rc::new(EngineHandler::new(initial_engine.clone()));

        let mut tun_stop: Option<oneshot::Sender<()>> = None;
        let net_tx = if cfg.tun.enabled {
            let (stop_tx, stop_rx) = oneshot::channel();
            let (net_tx, net_rx) = watch::channel(0u64);
            let tun_cfg = tun::config(cfg.tun.mtu, false, cfg.tun.ipv4_only, net_rx).await?;
            configured_tun = true;
            // Refresh system_dns after tun::config snapshotted original physical DNS.
            if let Ok(mut guard) = system_dns.lock() {
                *guard = current_system_dns();
            }
            let direct: Vec<(IpAddr, u8)> = initial_engine.direct_nets().to_vec();
            tun::direct(&direct);
            let h = handler.clone();
            tokio::task::spawn_local(async move {
                if let Err(e) = rv_tun::run(tun_cfg, h, stop_rx, |_| {}).await {
                    tracing::error!("TUN loop exited: {e}");
                }
            });
            tun_stop = Some(stop_tx);
            Some(net_tx)
        } else {
            None
        };

        drop(initial_engine);

        // Start local SOCKS5/HTTP listeners if requested.
        let mut ports_bound = Vec::new();
        for port in [cfg.socks_port, cfg.http_port] {
            if port > 0 && !ports_bound.contains(&port) {
                let listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;
                ports_bound.push(port);
                let h = handler.clone();
                tokio::task::spawn_local(serve_proxy(h, listener));
                tracing::info!("listening mixed SOCKS5/HTTP on 127.0.0.1:{port}");
            }
        }

        // Start Clash-compatible Control HTTP API on loopback if configured.
        let state = Rc::new(ControlState {
            secret: Rc::new(cfg.control.secret),
            handler: handler.clone(),
            active: Rc::new(RefCell::new(cfg.active.clone())),
            profiles: Rc::new(cfg.profiles),
            shared,
            options: Rc::new(cfg.options),
            use_tun: cfg.tun.enabled,
            geo_dir: geo_dir.clone(),
            system_dns,
            net_tx,
        });
        if !cfg.control.listen.is_empty() {
            let addr: SocketAddr =
                cfg.control.listen.parse().map_err(|e| format!("invalid control listen `{}`: {e}", cfg.control.listen))?;
            if !addr.ip().is_loopback() {
                return Err(format!("control API must bind loopback, got {addr}"));
            }
            let listener = TcpListener::bind(addr).await.map_err(|e| format!("bind control {addr}: {e}"))?;
            tokio::task::spawn_local(serve_control(listener, state));
            tracing::info!("control API listening on {addr}");
        }

        // Wait for SIGTERM or SIGINT for clean teardown.
        #[cfg(unix)]
        {
            let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
            let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).map_err(|e| e.to_string())?;
            tokio::select! {
                _ = sigterm.recv() => tracing::info!("received SIGTERM, shutting down"),
                _ = sigint.recv() => tracing::info!("received SIGINT, shutting down"),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }

        if let Some(tx) = tun_stop {
            let _ = tx.send(());
        }
        Ok(())
    });
    if configured_tun {
        tun::down();
    }
    result
}

async fn serve_proxy(handler: Rc<EngineHandler>, listener: TcpListener) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, src)) = accepted else { continue };
                let engine = handler.current();
                conns.spawn_local(async move {
                    if let Err(e) = proxy::handle(&engine, stream, src).await {
                        tracing::debug!("proxy conn: {e}");
                    }
                });
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

async fn serve_control(listener: TcpListener, state: Rc<ControlState>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let state = state.clone();
        tokio::task::spawn_local(async move {
            let _ = handle_control_conn(stream, &state).await;
        });
    }
}

fn handle_network_changed(state: &ControlState) -> bool {
    #[cfg(target_os = "macos")]
    if state.use_tun && !tun::refresh_network() {
        return false;
    }
    rv_net::forget_lookups();
    if let Ok(mut guard) = state.system_dns.lock() {
        *guard = current_system_dns();
    }
    state.handler.current().reset_pools();
    rv_core::pipe::cut_on_network_change();
    if let Some(tx) = &state.net_tx {
        tx.send_modify(|n| *n += 1);
    }
    tracing::info!("network changed: pools reset, DNS refreshed, live pipes cut");
    true
}

async fn handle_control_conn(mut stream: TcpStream, state: &ControlState) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 32 * 1024 {
            return Ok(());
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_len: usize = 0;
    let mut auth_ok = state.secret.is_empty();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization")
                && !state.secret.is_empty()
                && let Some(tok) = v.strip_prefix("Bearer ")
            {
                auth_ok = tok.trim() == state.secret.as_str();
            }
        }
    }

    if !auth_ok {
        return write_json(&mut stream, "401 Unauthorized", &json!({ "message": "Unauthorized" })).await;
    }

    let mut body = buf[head_end..].to_vec();
    while body.len() < content_len && body.len() < 64 * 1024 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    match (method, path) {
        ("GET", "/version") => write_json(&mut stream, "200 OK", &json!({ "version": format!("veil-core {VERSION}") })).await,
        ("GET", "/health") => {
            use rv_stats::{Slot, get};
            let failing = state.handler.current().is_failing();
            write_json(
                &mut stream,
                "200 OK",
                &json!({
                    "ok": !failing,
                    "active": state.active.borrow().as_str(),
                    "failing": failing,
                    "tcpActive": get(Slot::TcpActive),
                    "udpActive": get(Slot::UdpActive),
                    "proxyOk": get(Slot::ProxyOk),
                    "proxyFail": get(Slot::ProxyFail),
                }),
            )
            .await
        }
        ("POST", "/network-changed") => {
            if !handle_network_changed(state) {
                return write_json(&mut stream, "503 Service Unavailable", &json!({"ok":false})).await;
            }
            write_json(&mut stream, "200 OK", &json!({ "ok": true })).await
        }
        ("GET", "/proxies") => {
            let now = state.active.borrow().clone();
            let mut all: Vec<String> = state.profiles.keys().cloned().collect();
            all.sort();
            let mut map = serde_json::Map::new();
            for name in &all {
                map.insert(name.clone(), json!({ "name": name, "type": "Proxy" }));
            }
            map.insert("proxy".into(), json!({ "name": "proxy", "type": "Selector", "now": now, "all": all }));
            write_json(&mut stream, "200 OK", &json!({ "proxies": map })).await
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let Some(target) = parsed.get("name").and_then(Value::as_str) else {
                return write_json(&mut stream, "400 Bad Request", &json!({ "message": "missing name" })).await;
            };
            let Some(prof) = state.profiles.get(target) else {
                return write_json(&mut stream, "404 Not Found", &json!({ "message": "unknown proxy" })).await;
            };
            match build_engine(prof, &state.shared, &state.options, state.use_tun, &state.geo_dir, state.system_dns.clone(), true) {
                Ok(new_engine) => {
                    if state.use_tun {
                        tun::direct(new_engine.direct_nets());
                    }
                    state.handler.swap(new_engine);
                    *state.active.borrow_mut() = target.to_string();
                    tracing::info!("hot-switched active profile to `{target}`");
                    stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await
                }
                Err(e) => write_json(&mut stream, "500 Internal Server Error", &json!({ "message": e })).await,
            }
        }
        ("GET", "/connections") => {
            use rv_stats::{Slot, get};
            write_json(
                &mut stream,
                "200 OK",
                &json!({
                    "downloadTotal": get(Slot::Down),
                    "uploadTotal": get(Slot::Up),
                    "vpnUp": get(Slot::VpnUp),
                    "vpnDown": get(Slot::VpnDown),
                    "directUp": get(Slot::DirectUp),
                    "directDown": get(Slot::DirectDown),
                    "tcpActive": get(Slot::TcpActive),
                    "udpActive": get(Slot::UdpActive),
                    "dnsQueries": get(Slot::DnsQueries),
                    "connections": [],
                }),
            )
            .await
        }
        ("GET", "/traffic") => {
            use rv_stats::{Slot, get};
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n")
                .await?;
            let mut prev_up = get(Slot::Up);
            let mut prev_down = get(Slot::Down);
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let up = get(Slot::Up);
                let down = get(Slot::Down);
                let line = format!(
                    "{{\"up\":{},\"down\":{},\"upTotal\":{},\"downTotal\":{},\"vpnUp\":{},\"vpnDown\":{},\"directUp\":{},\"directDown\":{},\"tcpActive\":{},\"udpActive\":{}}}\n",
                    up.saturating_sub(prev_up),
                    down.saturating_sub(prev_down),
                    up,
                    down,
                    get(Slot::VpnUp),
                    get(Slot::VpnDown),
                    get(Slot::DirectUp),
                    get(Slot::DirectDown),
                    get(Slot::TcpActive),
                    get(Slot::UdpActive),
                );
                prev_up = up;
                prev_down = down;
                if stream.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
            }
            Ok(())
        }
        _ => write_json(&mut stream, "404 Not Found", &json!({ "message": "not found" })).await,
    }
}

async fn write_json(stream: &mut TcpStream, status: &str, value: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let header =
        format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&body).await
}

fn parse_ping_mode(mode: &str) -> rv_core::ping::Mode {
    match mode.trim().to_ascii_lowercase().as_str() {
        "tcp" => rv_core::ping::Mode::Tcp,
        "icmp" => rv_core::ping::Mode::Icmp,
        "proxy_warm" | "warm" | "proxywarm" => rv_core::ping::Mode::ProxyWarm,
        _ => rv_core::ping::Mode::Proxy,
    }
}

fn build_probe_url(raw_url: &str, method: &str) -> rv_core::ping::ProbeUrl {
    let mut url = rv_core::ping::ProbeUrl::parse(raw_url).unwrap_or_default();
    if method.trim().eq_ignore_ascii_case("GET") {
        url.get = true;
    } else if method.trim().eq_ignore_ascii_case("HEAD") {
        url.get = false;
    }
    url
}

static PING_DNS: std::sync::OnceLock<Vec<IpAddr>> = std::sync::OnceLock::new();

fn ping_dns_servers() -> Vec<IpAddr> {
    if let Some(custom) = PING_DNS.get()
        && !custom.is_empty()
    {
        return custom.clone();
    }
    tun::system_dns()
}

fn translate_rules(text: &str, rule_set: bool, behavior: Option<&str>) -> Value {
    use rv_rules::mihomo;
    if rule_set {
        let (domains, ips) = mihomo::parse_rule_set(text, behavior);
        return json!({"domain": domains, "ip": ips.into_iter().map(|(ip,bits)| format!("{ip}/{bits}")).collect::<Vec<_>>()});
    }
    let targets = mihomo::Targets { direct: "direct".into(), reject: "block".into(), proxy: "proxy".into(), known: Vec::new() };
    let result = mihomo::translate(text, &targets);
    let sets: Vec<_> = result.rule_sets.iter().map(|r| json!({"key":r.key,"url":r.url,"behavior":r.behavior})).collect();
    json!({"routingRules":result.rules, "ruleSets":sets, "bypassApps":result.bypass_apps, "warnings":result.warnings})
}

fn ping_command(cfg_path: &str, command: &str) -> Result<(), String> {
    let raw = std::fs::read_to_string(cfg_path).map_err(|e| format!("read {cfg_path}: {e}"))?;
    let req: PingRequest = serde_json::from_str(&raw).map_err(|e| format!("parse ping request: {e}"))?;

    if command == "speedtest" && req.items.len() != 1 {
        return Err("speedtest requires one profile".into());
    }
    if let Some(dns_list) = req.dns {
        let ips: Vec<IpAddr> = dns_list.iter().filter_map(|s| s.trim().parse::<IpAddr>().ok()).collect();
        if !ips.is_empty() {
            let _ = PING_DNS.set(ips);
        }
    }
    rv_net::set_system_servers(ping_dns_servers);

    let mut stdout = std::io::stdout();
    let mut profiles = Vec::with_capacity(req.items.len());
    let mut ids = Vec::with_capacity(req.items.len());
    for item in req.items {
        let s = serde_json::to_string(&item.profile).map_err(|e| e.to_string())?;
        if let Ok(parsed) = rv_config::parse_subscription_dial(&s)
            && let Some(p) = parsed.into_iter().next()
        {
            profiles.push(p);
            ids.push(item.id);
            continue;
        }
        if command == "speedtest" {
            return Err("invalid speedtest profile".into());
        }
        let field = if command == "countries" { "country" } else { "ms" };
        let _ = writeln!(stdout, "{}", json!({ "id": item.id, (field): Value::Null }));
        let _ = stdout.flush();
    }

    if profiles.is_empty() {
        return Ok(());
    }

    let mode = parse_ping_mode(&req.mode);
    let url = build_probe_url(&req.url, &req.method);
    let opts = rv_core::ping::Opts {
        parallel: req.concurrency.clamp(1, 256),
        timeout: Duration::from_millis(req.timeout_ms.clamp(500, 30_000)),
        url,
        cancel: None,
    };

    #[cfg(target_os = "macos")]
    let protect = req
        .interface
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|iface| tun::protect_interface(iface).ok_or("unknown physical interface"))
        .transpose()?;
    #[cfg(not(target_os = "macos"))]
    let protect: Option<rv_net::Protect> = {
        let _ = &req.interface;
        None
    };

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async {
        match command {
            "countries" => {
                let countries = rv_core::ping::countries(profiles, protect, opts.parallel, opts.timeout).await;
                for (id, country) in ids.into_iter().zip(countries) {
                    let _ = writeln!(stdout, "{}", json!({"id": id, "country": country}));
                }
                let _ = stdout.flush();
            }
            "speedtest" => {
                let id = &ids[0];
                let mut out_progress = std::io::stdout();
                let mut out_server = std::io::stdout();
                let report = rv_core::speedtest::run(
                    &profiles[0],
                    protect,
                    &AtomicBool::new(false),
                    |phase, value, fraction| {
                        let phase_name = match phase {
                            rv_core::speedtest::Phase::Servers => "servers",
                            rv_core::speedtest::Phase::Ping => "ping",
                            rv_core::speedtest::Phase::Download => "download",
                            rv_core::speedtest::Phase::Upload => "upload",
                        };
                        let _ = writeln!(
                            out_progress,
                            "{}",
                            json!({
                                "id": id,
                                "phase": phase_name,
                                "value": value,
                                "fraction": fraction,
                            })
                        );
                        let _ = out_progress.flush();
                    },
                    |server, via| {
                        let _ = writeln!(
                            out_server,
                            "{}",
                            json!({
                                "id": id,
                                "server": server.to_json(),
                                "via": via,
                            })
                        );
                        let _ = out_server.flush();
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
                let _ = writeln!(stdout, "{}", json!({"id": id, "report": report.to_json()}));
                let _ = stdout.flush();
            }
            _ => {
                // A probe is a standalone process. SIGTERM drops the entire batch,
                // including its LocalSet and sockets, without waiting for timeouts.
                rv_core::ping::ping_stream(profiles, mode, protect, opts, |idx, res| {
                    let _ = writeln!(stdout, "{}", json!({ "id": ids[idx], "ms": res.as_ref().ok() }));
                    let _ = stdout.flush();
                })
                .await;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_mode_and_method_parsing() {
        assert_eq!(parse_ping_mode("tcp"), rv_core::ping::Mode::Tcp);
        assert_eq!(parse_ping_mode("ICMP"), rv_core::ping::Mode::Icmp);
        assert_eq!(parse_ping_mode("proxy_warm"), rv_core::ping::Mode::ProxyWarm);
        assert_eq!(parse_ping_mode(""), rv_core::ping::Mode::Proxy);

        let head = build_probe_url("https://cp.cloudflare.com/generate_204", "HEAD");
        assert!(!head.get);
        let get = build_probe_url("https://cp.cloudflare.com/generate_204", "GET");
        assert!(get.get);
        let frag = build_probe_url("https://cp.cloudflare.com/generate_204#get=1", "");
        assert!(frag.get);
    }

    #[test]
    fn translate_mihomo_payloads() {
        let output = translate_rules("- DOMAIN-SUFFIX,example.org,DIRECT", false, None);
        assert_eq!(output["routingRules"][0]["outboundTag"], "direct");
        let output = translate_rules("payload:\n  - 192.0.2.0/24", true, Some("ipcidr"));
        assert_eq!(output["ip"][0], "192.0.2.0/24");
    }

    #[test]
    fn validate_run_config_checks_profiles() {
        let cfg: RunConfig = serde_json::from_value(json!({
            "active": "p1",
            "profiles": {
                "p1": {
                    "outbounds": [
                        { "tag": "proxy", "protocol": "vless", "settings": { "vnext": [{ "address": "203.0.113.1", "port": 443, "users": [{ "id": "9205c503-358f-4d8d-a081-20c98eddf64a", "encryption": "none" }] }] } },
                        { "tag": "direct", "protocol": "freedom" }
                    ]
                }
            }
        }))
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let local = tokio::task::LocalSet::new();
        let names = local.block_on(&rt, async { validate_run_config(&cfg) }).unwrap();
        assert_eq!(names, vec!["p1"]);
        let mut invalid = cfg;
        invalid.profiles.insert("unselected".into(), json!({"outbounds":[]}));
        assert!(local.block_on(&rt, async { validate_run_config(&invalid) }).is_err());
        invalid.profiles.remove("unselected");
        invalid.control.listen = "0.0.0.0:9090".into();
        assert!(validate_run_config(&invalid).is_err());
    }

    #[test]
    fn merge_shared_profile_dedupes_tags_and_preserves_primary() {
        let profile = json!({
            "outbounds": [
                { "tag": "proxy", "protocol": "vless" },
                { "tag": "chain-entry", "protocol": "socks" },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" }
            ],
            "routing": {
                "rules": [],
                "balancers": [
                    { "tag": "balancer", "selector": ["proxy-"] }
                ]
            }
        });
        let empty = SharedConfig::default();
        assert!(matches!(merge_shared_profile(&profile, &empty), Cow::Borrowed(_)));

        let shared = SharedConfig {
            outbounds: vec![
                json!({ "tag": "srv-a", "protocol": "trojan" }),
                json!({ "tag": "chain-entry", "protocol": "http" }),
            ],
            balancers: vec![
                json!({ "tag": "grp-1", "selector": ["srv-a"] }),
                json!({ "tag": "balancer", "selector": ["other"] }),
            ],
        };
        let merged = merge_shared_profile(&profile, &shared);
        let obs = merged["outbounds"].as_array().unwrap();
        let tags: Vec<&str> = obs.iter().filter_map(|o| o["tag"].as_str()).collect();
        assert_eq!(tags, vec!["proxy", "chain-entry", "srv-a", "direct", "block"]);
        // Profile's own `chain-entry` wins over the shared one.
        assert_eq!(obs[1]["protocol"], "socks");

        let balancers = merged["routing"]["balancers"].as_array().unwrap();
        assert_eq!(balancers.len(), 2);
        assert_eq!(balancers[0]["selector"], json!(["proxy-"]));
        assert_eq!(balancers[1]["tag"], "grp-1");
    }
}
