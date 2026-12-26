use std::sync::OnceLock;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, MibDeleteInstance, NotifyIpInterfaceChange,
    NotifyRouteChange2, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET6, AF_UNSPEC};
use windows_sys::Win32::System::Power::{DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification};
use windows_sys::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND};

use crate::netpath::{Event, Watch};
use crate::tun;

const QUIET: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(5);

static EVENTS: OnceLock<Sender<Event>> = OnceLock::new();

fn push(e: Event) {
    if let Some(tx) = EVENTS.get() {
        let _ = tx.send(e);
    }
}

unsafe extern "system" fn on_route(_: *const core::ffi::c_void, row: *const MIB_IPFORWARD_ROW2, kind: MIB_NOTIFICATION_TYPE) {
    let Some(row) = (unsafe { row.as_ref() }) else { return };
    if row.DestinationPrefix.PrefixLength != 0 || tun::is_ours(row.InterfaceIndex) {
        return;
    }
    push(if kind == MibDeleteInstance {
        Event::Lost { v6: unsafe { row.DestinationPrefix.Prefix.si_family } == AF_INET6, index: row.InterfaceIndex }
    } else {
        Event::Changed
    });
}

unsafe extern "system" fn on_interface(_: *const core::ffi::c_void, row: *const MIB_IPINTERFACE_ROW, _: MIB_NOTIFICATION_TYPE) {
    if unsafe { row.as_ref() }.is_some_and(|r| !tun::is_ours(r.InterfaceIndex)) {
        push(Event::Changed);
    }
}

unsafe extern "system" fn on_address(_: *const core::ffi::c_void, row: *const MIB_UNICASTIPADDRESS_ROW, _: MIB_NOTIFICATION_TYPE) {
    if unsafe { row.as_ref() }.is_some_and(|r| !tun::is_ours(r.InterfaceIndex)) {
        push(Event::Changed);
    }
}

unsafe extern "system" fn on_power(_: *const core::ffi::c_void, kind: u32, _: *const core::ffi::c_void) -> u32 {
    if matches!(kind, PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND) {
        push(Event::Woke);
    }
    0
}

fn subscribe() {
    let none = std::ptr::null();
    let mut handle: HANDLE = std::ptr::null_mut();
    let codes = unsafe {
        [
            ("routes", NotifyRouteChange2(AF_UNSPEC, Some(on_route), none, false, &mut handle)),
            ("interfaces", NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface), none, false, &mut handle)),
            ("addresses", NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_address), none, false, &mut handle)),
        ]
    };
    let power = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(on_power), Context: std::ptr::null_mut() }));
    let mut registration = std::ptr::null_mut();
    let code = unsafe {
        PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK,
            (power as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS).cast(),
            &mut registration,
        )
    };
    for (what, code) in codes.into_iter().chain([("wake-up", code)]).filter(|c| c.1 != 0) {
        tracing::warn!("network watch: {what}: {}", std::io::Error::from_raw_os_error(code as i32));
    }
}

pub fn start(on_change: Box<dyn Fn(bool) + Send>) {
    let (tx, rx) = channel();
    if EVENTS.set(tx).is_err() {
        return;
    }
    let watch = move || {
        subscribe();
        let now = tun::path();
        let mut online = !now.empty();
        if !online {
            on_change(false);
        }
        let mut watch = Watch::new(now);
        while let Ok(first) = rx.recv() {
            watch.note(first);
            let until = Instant::now() + LONGEST;
            while let Ok(e) = rx.recv_timeout(QUIET.min(until.saturating_duration_since(Instant::now()))) {
                watch.note(e);
            }
            let now = tun::path();
            tun::network_changed();
            let up = !now.empty();
            if watch.settle(now) {
                on_change(true);
            } else if online && !up {
                on_change(false);
            }
            online = up;
        }
    };
    if let Err(e) = std::thread::Builder::new().name("netwatch".into()).spawn(watch) {
        tracing::warn!("network watch: {e}");
    }
}
