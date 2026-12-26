use std::sync::{Arc, Mutex, MutexGuard};

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(windows)]
#[path = "windows.rs"]
mod imp;
#[cfg(not(any(target_os = "linux", windows)))]
#[path = "none.rs"]
mod imp;

#[derive(Clone, Default)]
pub struct Icon {
    pub w: i32,
    pub h: i32,
    pub argb: Vec<u8>,
}

#[derive(Default)]
pub struct Icons {
    pub on: Vec<Icon>,
    pub off: Vec<Icon>,
}

#[derive(Clone)]
pub struct Words {
    pub connect: String,
    pub disconnect: String,
    pub servers: String,
    pub open: String,
    pub quit: String,
}

#[derive(Clone, Default, PartialEq)]
pub struct State {
    pub on: bool,
    pub busy: bool,
    pub title: String,
    pub server: String,
    pub servers: Vec<String>,
    pub current: String,
}

impl State {
    fn head(&self) -> String {
        if self.server.is_empty() { self.title.clone() } else { format!("{} · {}", self.title, self.server) }
    }
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Ready(bool),
    Open,
    Toggle,
    Quit,
    Server(String),
}

struct Shared {
    words: Words,
    state: Mutex<State>,
    event: Box<dyn Fn(Event) + Send + Sync>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn toggle(&self, s: &State) -> &str {
        if s.on || s.busy { &self.words.disconnect } else { &self.words.connect }
    }
}

pub struct Tray {
    shared: Arc<Shared>,
    link: imp::Link,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Tray {
    pub fn start(
        words: Words,
        state: State,
        icons: impl FnOnce() -> Icons + Send + 'static,
        event: impl Fn(Event) + Send + Sync + 'static,
    ) -> std::io::Result<Self> {
        let shared = Arc::new(Shared { words, state: Mutex::new(state), event: Box::new(event) });
        let (link, end) = imp::link()?;
        let own = shared.clone();
        let thread = std::thread::Builder::new().name("tray".into()).spawn(move || {
            imp::run(&own, icons(), end);
            (own.event)(Event::Ready(false));
        })?;
        Ok(Self { shared, link, thread: Some(thread) })
    }

    pub fn update(&self, state: State) {
        let mut now = self.shared.state();
        if *now != state {
            *now = state;
            drop(now);
            self.link.wake();
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.link.close();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
