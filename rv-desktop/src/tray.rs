use std::io::BufRead;

use rv_tray::{Event, Icon, Icons, State, Tray, Words};
use serde_json::{Value, json};

use crate::emit;

fn icons(v: &Value) -> Vec<Icon> {
    use base64::Engine;
    let one = |i: &Value| {
        let (w, h) = (i["w"].as_i64()? as i32, i["h"].as_i64()? as i32);
        let argb = base64::engine::general_purpose::STANDARD.decode(i["argb"].as_str()?).ok()?;
        (argb.len() == (w * h * 4) as usize).then_some(Icon { w, h, argb })
    };
    v.as_array().into_iter().flatten().filter_map(one).collect()
}

fn state(v: &Value) -> State {
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    let servers = v["servers"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect();
    let on = |k: &str| v[k].as_bool().unwrap_or(false);
    State { on: on("on"), busy: on("busy"), title: s("title"), server: s("server"), servers, current: s("current") }
}

fn tell(e: Event) {
    emit(match e {
        Event::Ready(ok) => json!({"ev": "ready", "ok": ok}),
        Event::Open => json!({"ev": "open"}),
        Event::Toggle => json!({"ev": "toggle"}),
        Event::Quit => json!({"ev": "quit"}),
        Event::Server(name) => json!({"ev": "server", "name": name}),
    });
}

pub fn run() {
    let t = |ru, en| rv_core::lang::t(ru, en).to_string();
    let words = Words {
        connect: t("Подключить", "Connect"),
        disconnect: t("Отключить", "Disconnect"),
        servers: t("Серверы", "Servers"),
        open: t("Открыть ryNet", "Open ryNet"),
        quit: t("Выход", "Quit"),
    };
    let mut now = State { title: t("Не подключено", "Not connected"), ..State::default() };
    let mut tray = None;
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        match v["cmd"].as_str() {
            Some("icons") => {
                let all = Icons { on: icons(&v["on"]), off: icons(&v["off"]) };
                tray = Tray::start(words.clone(), now.clone(), || all, tell).ok();
            }
            Some("state") => {
                now = state(&v);
                if let Some(t) = &tray {
                    t.update(now.clone());
                }
            }
            _ => {}
        }
    }
}
