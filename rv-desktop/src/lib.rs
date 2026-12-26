pub mod core;
#[cfg(unix)]
pub mod fd;
pub mod fetch;
pub use rv_core::geodat;
pub mod logfile;
#[cfg(target_os = "linux")]
pub mod netlink;
#[cfg(any(windows, test))]
pub mod netpath;
#[cfg(target_os = "linux")]
pub mod netwatch;
#[cfg(windows)]
#[path = "netwatch_windows.rs"]
pub mod netwatch;
#[cfg(target_os = "linux")]
pub mod owner;
#[cfg(target_os = "macos")]
#[path = "owner_macos.rs"]
pub mod owner;
#[cfg(windows)]
#[path = "owner_windows.rs"]
pub mod owner;
pub mod pair;
pub use rv_host::proxy;
pub mod qr;
#[cfg(windows)]
#[path = "service_windows.rs"]
pub mod service;
pub mod store;
pub mod tray;
#[cfg(target_os = "linux")]
pub mod tun;
#[cfg(target_os = "macos")]
#[path = "tun_macos.rs"]
pub mod tun;
#[cfg(windows)]
#[path = "tun_windows.rs"]
pub mod tun;
#[cfg(any(windows, test))]
pub mod tun_setup;

use std::sync::OnceLock;

use serde_json::Value;

static EMIT: OnceLock<fn(Value)> = OnceLock::new();

pub fn set_emit(f: fn(Value)) {
    let _ = EMIT.set(f);
}

pub fn emit(v: Value) {
    match EMIT.get() {
        Some(f) => f(v),
        None => println!("{v}"),
    }
}

#[cfg(unix)]
pub fn raise_open_files() {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
            l.rlim_cur = if cfg!(target_os = "macos") { l.rlim_max.min(10240) } else { l.rlim_max };
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}
