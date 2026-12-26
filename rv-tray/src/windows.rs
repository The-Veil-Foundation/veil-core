use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering::SeqCst};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NOTIFYICON_VERSION_4,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::{Event, Icon, Icons, Shared};

const WM_TRAY: u32 = WM_APP + 1;
const WM_REFRESH: u32 = WM_APP + 2;
const NIN_SELECT: u32 = WM_USER;
const NIN_KEYSELECT: u32 = WM_USER + 1;
const TOGGLE: usize = 1;
const OPEN: usize = 2;
const QUIT: usize = 3;
const SERVER: usize = 1000;
const CLOSED: isize = -1;

static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

pub struct Link(Arc<AtomicIsize>);

impl Link {
    fn post(&self, msg: u32) {
        let hwnd = self.0.load(SeqCst);
        if hwnd != 0 && hwnd != CLOSED {
            unsafe { PostMessageW(hwnd as HWND, msg, 0, 0) };
        }
    }

    pub fn wake(&self) {
        self.post(WM_REFRESH);
    }

    pub fn close(&self) {
        if self.0.compare_exchange(0, CLOSED, SeqCst, SeqCst).is_err() {
            self.post(WM_CLOSE);
        }
    }
}

pub fn link() -> std::io::Result<(Link, Arc<AtomicIsize>)> {
    let at = Arc::new(AtomicIsize::new(0));
    Ok((Link(at.clone()), at))
}

struct Own<'a> {
    shared: &'a Shared,
    icons: Icons,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn hicon(icons: &[Icon]) -> HICON {
    let want = unsafe { GetSystemMetrics(SM_CXSMICON) };
    let Some(i) = icons.iter().min_by_key(|i| (i.w - want).abs() * 2 + i32::from(i.w < want)) else { return std::ptr::null_mut() };
    let bgra: Vec<u8> = i.argb.chunks_exact(4).flat_map(|p| [p[3], p[2], p[1], p[0]]).collect();
    let mask = vec![0u8; ((i.w + 15) / 16 * 2 * i.h) as usize];
    unsafe { CreateIcon(GetModuleHandleW(std::ptr::null()), i.w, i.h, 1, 32, mask.as_ptr(), bgra.as_ptr()) }
}

impl Own<'_> {
    unsafe fn notify(&self, hwnd: HWND, op: u32) {
        let s = self.shared.state().clone();
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = unsafe { hicon(if s.on { &self.icons.on } else { &self.icons.off }) };
        let tip = if s.server.is_empty() { format!("ryNet — {}", s.title) } else { format!("ryNet — {}\n{}", s.title, s.server) };
        let tip = wide(&tip);
        let n = tip.len().min(nid.szTip.len() - 1);
        nid.szTip[..n].copy_from_slice(&tip[..n]);
        unsafe {
            Shell_NotifyIconW(op, &nid);
            if op == NIM_ADD {
                nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                Shell_NotifyIconW(NIM_SETVERSION, &nid);
            }
            if !nid.hIcon.is_null() {
                DestroyIcon(nid.hIcon);
            }
        }
    }

    unsafe fn menu(&self, hwnd: HWND, x: i32, y: i32) {
        let s = self.shared.state().clone();
        let words = &self.shared.words;
        let amp = |s: &str| wide(&s.replace('&', "&&"));
        unsafe {
            let m = CreatePopupMenu();
            let add = |m: HMENU, flags: u32, id: usize, text: &[u16]| AppendMenuW(m, flags, id, text.as_ptr());
            let line = || AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
            add(m, MF_STRING | MF_GRAYED, 0, &amp(&s.head()));
            line();
            add(m, MF_STRING, TOGGLE, &wide(self.shared.toggle(&s)));
            if !s.servers.is_empty() {
                let sub = CreatePopupMenu();
                for (i, name) in s.servers.iter().enumerate().take(200) {
                    add(sub, MF_STRING | if *name == s.current { MF_CHECKED } else { 0 }, SERVER + i, &amp(name));
                }
                add(m, MF_POPUP, sub as usize, &wide(&words.servers));
            }
            line();
            add(m, MF_STRING, OPEN, &wide(&words.open));
            add(m, MF_STRING, QUIT, &wide(&words.quit));
            SetMenuDefaultItem(m, OPEN as u32, 0);
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenuEx(m, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, x, y, hwnd, std::ptr::null()) as usize;
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(m);
            let e = match cmd {
                TOGGLE => Event::Toggle,
                OPEN => Event::Open,
                QUIT => Event::Quit,
                SERVER.. => match s.servers.get(cmd - SERVER) {
                    Some(name) => Event::Server(name.clone()),
                    None => return,
                },
                _ => return,
            };
            (self.shared.event)(e);
        }
    }
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        let own = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Own;
        let Some(own) = own.as_ref() else { return DefWindowProcW(hwnd, msg, wp, lp) };
        match msg {
            WM_TRAY => match (lp as u32) & 0xffff {
                WM_LBUTTONUP | NIN_SELECT | NIN_KEYSELECT => (own.shared.event)(Event::Open),
                WM_CONTEXTMENU | WM_RBUTTONUP => {
                    let mut p = POINT { x: (wp & 0xffff) as i16 as i32, y: ((wp >> 16) & 0xffff) as i16 as i32 };
                    if (p.x, p.y) == (0, 0) {
                        GetCursorPos(&mut p);
                    }
                    own.menu(hwnd, p.x, p.y);
                }
                _ => {}
            },
            WM_REFRESH => own.notify(hwnd, NIM_MODIFY),
            WM_DESTROY => {
                own.notify(hwnd, NIM_DELETE);
                PostQuitMessage(0);
            }
            m if m != 0 && m == TASKBAR_CREATED.load(SeqCst) => own.notify(hwnd, NIM_ADD),
            _ => return DefWindowProcW(hwnd, msg, wp, lp),
        }
        0
    }
}

unsafe fn dark_menus() {
    unsafe {
        let lib = LoadLibraryW(wide("uxtheme.dll").as_ptr());
        if lib.is_null() {
            return;
        }
        if let Some(f) = GetProcAddress(lib, 135 as *const u8) {
            let set: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(f);
            set(1);
        }
        if let Some(f) = GetProcAddress(lib, 136 as *const u8) {
            let flush: unsafe extern "system" fn() = std::mem::transmute(f);
            flush();
        }
    }
}

pub fn run(shared: &Shared, icons: Icons, at: Arc<AtomicIsize>) {
    let own = Own { shared, icons };
    unsafe {
        dark_menus();
        let class = wide("ryNetTray");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc),
            hInstance: GetModuleHandleW(std::ptr::null()),
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        TASKBAR_CREATED.store(RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()), SeqCst);
        let none = std::ptr::null_mut();
        let name = class.as_ptr();
        let hwnd = CreateWindowExW(0, name, name, WS_OVERLAPPED, 0, 0, 0, 0, none, none, wc.hInstance, std::ptr::null());
        if hwnd.is_null() {
            return;
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, &raw const own as isize);
        if at.compare_exchange(0, hwnd as isize, SeqCst, SeqCst).is_err() {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        own.notify(hwnd, NIM_ADD);
        (shared.event)(Event::Ready(true));
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        at.store(CLOSED, SeqCst);
    }
}
