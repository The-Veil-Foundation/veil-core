use std::sync::Mutex;
use std::sync::mpsc::channel;

use super::*;
use crate::Words;

fn shared(event: impl Fn(Event) + Send + Sync + 'static) -> Shared {
    let w = |s: &str| s.to_string();
    let words = Words { connect: w("Connect"), disconnect: w("Disconnect"), servers: w("Servers"), open: w("Open"), quit: w("Quit") };
    let state = State { on: true, title: "On".into(), servers: vec!["a_b".into(), "c".into()], current: "c".into(), ..State::default() };
    Shared { words, state: Mutex::new(state), event: Box::new(event) }
}

fn item(shared: &Shared) -> Item<'_> {
    let icon = |n: i32| vec![Icon { w: n, h: n, argb: vec![255; (n * n * 4) as usize] }];
    Item { shared, icons: Icons { on: icon(2), off: icon(1) }, seen: shared.state().clone(), version: 1 }
}

fn msg(iface: &str, member: &str, body: Vec<V>) -> Msg {
    Msg { kind: 1, iface: iface.into(), member: member.into(), body, ..Msg::default() }
}

#[test]
fn the_menu_shows_the_state_and_the_servers() {
    let s = shared(|_| {});
    let item = item(&s);
    let r = item.ask(&msg(MENU, "GetLayout", vec![V::I32(0), V::I32(-1), V::List("s".into(), vec![])])).unwrap();
    let top = r[1].items()[2].items();
    let text = |v: &V| v.plain().items()[1].get("label").and_then(V::text).unwrap_or("-").to_string();
    assert_eq!(top.iter().map(text).collect::<Vec<_>>(), ["On", "-", "Disconnect", "Servers", "-", "Open", "Quit"]);
    let servers = top[3].plain().items()[2].items();
    let on = |v: &V| v.plain().items()[1].get("toggle-state").and_then(V::number);
    assert_eq!(servers.iter().map(|v| (text(v), on(v))).collect::<Vec<_>>(), [("a__b".into(), Some(0.0)), ("c".into(), Some(1.0))]);
}

#[test]
fn clicks_become_events() {
    let (tx, rx) = channel();
    let s = shared(move |e| tx.send(e).unwrap());
    let item = item(&s);
    for id in [TOGGLE, OPEN, QUIT, SERVER, SERVER + 5, SERVERS] {
        item.ask(&msg(MENU, "Event", vec![V::I32(id), V::str("clicked"), V::var(V::I32(0)), V::U32(0)])).unwrap();
    }
    item.ask(&msg(ITEM, "Activate", vec![V::I32(1), V::I32(1)])).unwrap();
    drop(item);
    let got: Vec<Event> = rx.try_iter().collect();
    assert_eq!(got, [Event::Toggle, Event::Open, Event::Quit, Event::Server("a_b".into()), Event::Open]);
    assert!(self::item(&s).ask(&msg(ITEM, "Unknown", vec![])).is_none());
}

#[test]
fn the_icon_follows_the_state() {
    let s = shared(|_| {});
    let mut item = item(&s);
    let icon = |i: &Item| {
        let r = i.ask(&msg("org.freedesktop.DBus.Properties", "Get", vec![V::str(ITEM), V::str("IconPixmap")])).unwrap();
        r[0].items()[0].items()[0].clone()
    };
    assert_eq!(icon(&item), V::I32(2));
    item.seen.on = false;
    assert_eq!(icon(&item), V::I32(1));
}
