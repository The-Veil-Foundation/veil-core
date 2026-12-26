use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use rv_dbus::{Bus, Msg, V};

use crate::{Event, Icon, Icons, Shared, State};

const DB: &str = "org.freedesktop.DBus";
const ITEM: &str = "org.kde.StatusNotifierItem";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const MENU: &str = "com.canonical.dbusmenu";
const ITEM_AT: &str = "/StatusNotifierItem";
const MENU_AT: &str = "/MenuBar";

const TOGGLE: i32 = 3;
const SERVERS: i32 = 4;
const OPEN: i32 = 6;
const QUIT: i32 = 7;
const SERVER: i32 = 100;

const ITEM_XML: &str = r#"<node><interface name="org.kde.StatusNotifierItem"><property name="Category" type="s" access="read"/><property name="Id" type="s" access="read"/><property name="Title" type="s" access="read"/><property name="Status" type="s" access="read"/><property name="WindowId" type="i" access="read"/><property name="IconName" type="s" access="read"/><property name="IconPixmap" type="a(iiay)" access="read"/><property name="ToolTip" type="(sa(iiay)ss)" access="read"/><property name="ItemIsMenu" type="b" access="read"/><property name="Menu" type="o" access="read"/><method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method><method name="Scroll"><arg type="i" direction="in"/><arg type="s" direction="in"/></method><signal name="NewIcon"/><signal name="NewToolTip"/></interface></node>"#;
const MENU_XML: &str = r#"<node><interface name="com.canonical.dbusmenu"><property name="Version" type="u" access="read"/><property name="TextDirection" type="s" access="read"/><property name="Status" type="s" access="read"/><property name="IconThemePath" type="as" access="read"/><method name="GetLayout"><arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/><arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/></method><method name="GetGroupProperties"><arg type="ai" direction="in"/><arg type="as" direction="in"/><arg type="a(ia{sv})" direction="out"/></method><method name="GetProperty"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method><method name="Event"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/></method><method name="EventGroup"><arg type="a(isvu)" direction="in"/><arg type="ai" direction="out"/></method><method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method><method name="AboutToShowGroup"><arg type="ai" direction="in"/><arg type="ai" direction="out"/><arg type="ai" direction="out"/></method><signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal></interface></node>"#;

pub struct Link(UnixStream);

impl Link {
    pub fn wake(&self) {
        let _ = (&self.0).write(&[0]);
    }

    pub fn close(&self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

pub fn link() -> std::io::Result<(Link, UnixStream)> {
    let (near, far) = UnixStream::pair()?;
    near.set_nonblocking(true)?;
    Ok((Link(near), far))
}

struct Entry {
    id: i32,
    props: Vec<(&'static str, V)>,
    sub: Vec<Entry>,
}

fn entry(id: i32, props: Vec<(&'static str, V)>) -> Entry {
    Entry { id, props, sub: Vec::new() }
}

fn label(s: &str) -> (&'static str, V) {
    ("label", V::Str(s.replace('_', "__")))
}

impl Entry {
    fn find(&self, id: i32) -> Option<&Entry> {
        if self.id == id { Some(self) } else { self.sub.iter().find_map(|e| e.find(id)) }
    }

    fn all<'a>(&'a self, out: &mut Vec<&'a Entry>) {
        out.push(self);
        self.sub.iter().for_each(|e| e.all(out));
    }

    fn props(&self, names: &[V]) -> V {
        let wanted = |k: &str| names.is_empty() || names.iter().any(|n| n.text() == Some(k));
        V::options(self.props.iter().filter(|(k, _)| wanted(k)).cloned().collect())
    }

    fn layout(&self, depth: i32, names: &[V]) -> V {
        let sub = if depth == 0 { &[][..] } else { &self.sub };
        let sub = sub.iter().map(|e| V::var(e.layout(depth - 1, names))).collect();
        V::Tuple(vec![V::I32(self.id), self.props(names), V::List("v".into(), sub)])
    }
}

fn pixmap(icons: &[Icon]) -> V {
    let one = |i: &Icon| V::Tuple(vec![V::I32(i.w), V::I32(i.h), V::Bytes(i.argb.clone())]);
    V::List("(iiay)".into(), icons.iter().map(one).collect())
}

struct Item<'a> {
    shared: &'a Shared,
    icons: Icons,
    seen: State,
    version: u32,
}

impl Item<'_> {
    fn menu(&self) -> Entry {
        let (s, words) = (&self.seen, &self.shared.words);
        let line = |id| entry(id, vec![("type", V::str("separator"))]);
        let mut sub = vec![
            entry(1, vec![label(&s.head()), ("enabled", V::Bool(false))]),
            line(2),
            entry(TOGGLE, vec![label(self.shared.toggle(s))]),
        ];
        if !s.servers.is_empty() {
            let mut servers = entry(SERVERS, vec![label(&words.servers), ("children-display", V::str("submenu"))]);
            servers.sub = (SERVER..)
                .zip(&s.servers)
                .map(|(id, name)| {
                    let on = ("toggle-state", V::I32((*name == s.current) as i32));
                    entry(id, vec![label(name), ("toggle-type", V::str("checkmark")), on])
                })
                .collect();
            sub.push(servers);
        }
        sub.extend([line(5), entry(OPEN, vec![label(&words.open)]), entry(QUIT, vec![label(&words.quit)])]);
        Entry { id: 0, props: vec![("children-display", V::str("submenu"))], sub }
    }

    fn act(&self, id: i32) {
        let e = match id {
            TOGGLE => Event::Toggle,
            OPEN => Event::Open,
            QUIT => Event::Quit,
            _ => match self.seen.servers.get((id - SERVER) as usize) {
                Some(name) => Event::Server(name.clone()),
                None => return,
            },
        };
        (self.shared.event)(e);
    }

    fn props(&self, iface: &str) -> Vec<(&'static str, V)> {
        match iface {
            ITEM => {
                let s = &self.seen;
                let tip = vec![V::str(""), pixmap(&[]), V::Str(format!("ryNet — {}", s.title)), V::str(&s.server)];
                vec![
                    ("Category", V::str("Communications")),
                    ("Id", V::str("rynet")),
                    ("Title", V::str("ryNet")),
                    ("Status", V::str("Active")),
                    ("WindowId", V::I32(0)),
                    ("IconName", V::str("")),
                    ("IconPixmap", pixmap(if s.on { &self.icons.on } else { &self.icons.off })),
                    ("ToolTip", V::Tuple(tip)),
                    ("ItemIsMenu", V::Bool(false)),
                    ("Menu", V::Path(MENU_AT.into())),
                ]
            }
            MENU => vec![
                ("Version", V::U32(3)),
                ("TextDirection", V::str("ltr")),
                ("Status", V::str("normal")),
                ("IconThemePath", V::List("s".into(), Vec::new())),
            ],
            _ => Vec::new(),
        }
    }

    fn ask(&self, m: &Msg) -> Option<Vec<V>> {
        let at = |i: usize| m.body.get(i).unwrap_or(&V::Bool(false));
        let int = |v: &V| v.number().unwrap_or(-1.0) as i32;
        let none = || V::List("i".into(), Vec::new());
        Some(match (m.iface.as_str(), m.member.as_str()) {
            ("org.freedesktop.DBus.Properties", "Get") => {
                vec![V::var(self.props(at(0).text()?).into_iter().find(|p| Some(p.0) == at(1).text())?.1)]
            }
            ("org.freedesktop.DBus.Properties", "GetAll") => vec![V::options(self.props(at(0).text()?))],
            ("org.freedesktop.DBus.Introspectable", "Introspect") => {
                vec![V::str(if m.path == MENU_AT { MENU_XML } else { ITEM_XML })]
            }
            ("org.freedesktop.DBus.Peer", "Ping") => Vec::new(),
            (ITEM | "", "Activate" | "SecondaryActivate") => {
                (self.shared.event)(Event::Open);
                Vec::new()
            }
            (ITEM | "", "ContextMenu" | "Scroll") => Vec::new(),
            (MENU | "", "GetLayout") => vec![V::U32(self.version), self.menu().find(int(at(0)))?.layout(int(at(1)), at(2).items())],
            (MENU | "", "GetGroupProperties") => {
                let (menu, ids) = (self.menu(), at(0).items());
                let mut all = Vec::new();
                menu.all(&mut all);
                all.retain(|e| ids.is_empty() || ids.iter().any(|i| int(i) == e.id));
                let one = |e: &Entry| V::Tuple(vec![V::I32(e.id), e.props(at(1).items())]);
                vec![V::List("(ia{sv})".into(), all.into_iter().map(one).collect())]
            }
            (MENU | "", "GetProperty") => {
                vec![V::var(self.menu().find(int(at(0)))?.props.iter().find(|p| Some(p.0) == at(1).text())?.1.clone())]
            }
            (MENU | "", "Event") => {
                if at(1).text() == Some("clicked") {
                    self.act(int(at(0)));
                }
                Vec::new()
            }
            (MENU | "", "EventGroup") => {
                for e in at(0).items() {
                    if let [id, kind, ..] = e.items()
                        && kind.text() == Some("clicked")
                    {
                        self.act(int(id));
                    }
                }
                vec![none()]
            }
            (MENU | "", "AboutToShow") => vec![V::Bool(false)],
            (MENU | "", "AboutToShowGroup") => vec![none(), none()],
            _ => return None,
        })
    }

    fn renew(&mut self, bus: &mut Bus) {
        let now = self.shared.state().clone();
        let was = std::mem::replace(&mut self.seen, now);
        let s = &self.seen;
        if was.on != s.on {
            bus.emit(ITEM_AT, ITEM, "NewIcon", &[]);
        }
        if (&was.title, &was.server) != (&s.title, &s.server) {
            bus.emit(ITEM_AT, ITEM, "NewToolTip", &[]);
        }
        if was != *s {
            self.version += 1;
            bus.emit(MENU_AT, MENU, "LayoutUpdated", &[V::U32(self.version), V::I32(0)]);
        }
    }
}

pub fn run(shared: &Shared, icons: Icons, mut wake: UnixStream) {
    let Some(mut bus) = Bus::session() else { return };
    let name = format!("{ITEM}-{}-1", std::process::id());
    if bus.call(DB, "/org/freedesktop/DBus", DB, "RequestName", &[V::str(&name), V::U32(4)], 5000).is_none() {
        return;
    }
    bus.listen(&format!("type='signal',sender='{DB}',member='NameOwnerChanged',arg0='{WATCHER}'"));
    let call = |bus: &mut Bus| bus.post(WATCHER, "/StatusNotifierWatcher", WATCHER, "RegisterStatusNotifierItem", &[V::str(&name)]);
    let mut asked = call(&mut bus);
    let seen = shared.state().clone();
    let mut item = Item { shared, icons, seen, version: 1 };
    loop {
        let fd = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let mut fds = [fd(bus.as_raw_fd()), fd(wake.as_raw_fd())];
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if fds[1].revents != 0 {
            if !matches!(wake.read(&mut [0; 64]), Ok(1..)) {
                return;
            }
            item.renew(&mut bus);
        }
        if fds[0].revents == 0 {
            continue;
        }
        let Ok(m) = bus.next() else { return };
        match m.kind {
            1 => {
                let r = item.ask(&m).ok_or("org.freedesktop.DBus.Error.UnknownMethod");
                if bus.answer(&m, r).is_err() {
                    return;
                }
            }
            2 | 3 if Some(m.reply) == asked => (shared.event)(Event::Ready(m.kind == 2)),
            4 if m.member == "NameOwnerChanged" && m.body.first().and_then(V::text) == Some(WATCHER) => {
                match m.body.get(2).and_then(V::text) {
                    Some("") | None => (shared.event)(Event::Ready(false)),
                    Some(_) => asked = call(&mut bus),
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
