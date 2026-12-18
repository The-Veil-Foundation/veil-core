use std::rc::Rc;
use std::time::Duration;

use serde_json::{Value, json};

use super::instance::Instance;
use super::{Ctx, by_id};

const LIMIT: Duration = Duration::from_secs(60);
const FUEL: u64 = 2_000_000_000;

fn empty_profile() -> rv_config::Profile {
    rv_config::Profile {
        remarks: String::new(),
        description: None,
        outbounds: Vec::new(),
        routing: None,
        dns: None,
        observatory: None,
        conn_idle: None,
    }
}

pub fn servers(id: &str) -> Result<Value, String> {
    let p = by_id(id).ok_or_else(|| format!("no plugin {id}"))?;
    if !p.manifest.servers {
        return Err(format!("{} has no server list", p.manifest.name));
    }
    if !p.enabled() {
        return Err(format!("{} is off", p.manifest.name));
    }
    let s = json!({
        "protocol": p.manifest.protocols.first().cloned().unwrap_or_default(),
        "tag": "servers",
        "settings": {},
        "global": p.grants().global,
        "server": null,
        "transport": false,
        "lang": crate::lang::code(),
    });
    let ctx = Ctx {
        perms: p.permissions(),
        plugin: p.clone(),
        settings: s.to_string().into_bytes(),
        server: None,
        user_hosts: Vec::new(),
        default_hosts: Vec::new(),
        profile: Some(empty_profile()),
        stream_settings: rv_config::StreamSettings::default(),
        transport: None,
        dgram: None,
        protect: None,
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let local = tokio::task::LocalSet::new();
    let out = local.block_on(&rt, async move {
        let inst = Instance::start_with(Rc::new(ctx), true, false)?;
        inst.fuel.set(FUEL);
        if let Some(r) = inst.call("rn_servers", Vec::new())? {
            return Ok(r);
        }
        let deadline = tokio::time::Instant::now() + LIMIT;
        loop {
            while let Some((k, a, b)) = inst.shared.pop() {
                inst.dispatch(k, a, b)?;
                if let Some(r) = inst.take_ret() {
                    return Ok(r);
                }
            }
            if inst.dead() {
                return Err("the plugin stopped".to_string());
            }
            tokio::select! {
                () = inst.shared.wake.notified() => {}
                () = tokio::time::sleep_until(deadline) => return Err("the plugin didn't answer in a minute".to_string()),
            }
        }
    });
    let out = out.inspect_err(|e| p.diag.error(&format!("servers: {e}")))?;
    let v: Value = serde_json::from_slice(&out).map_err(|e| format!("servers: {e}"))?;
    if let Some(e) = v["error"].as_str() {
        p.diag.error(&format!("servers: {e}"));
        return Err(e.to_string());
    }
    if !v["links"].is_string() {
        return Err("servers: no links".into());
    }
    Ok(v)
}
