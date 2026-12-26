use std::io;
use std::net::Ipv4Addr;

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, RegCloseKey, RegCreateKeyExW,
    RegDeleteTreeW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_CONTROL_PARAMCHANGE,
    SERVICE_PAUSE_CONTINUE, SERVICE_STATUS,
};

use super::{check, system_proc, wide};
use crate::tun_setup::{NRPT_COMMENT, nrpt_rule};

const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const RULE: &str = "{6D3CF723-5E4D-4F5F-B44D-FB1F5669DC87}";
const POLICY_CHANGED: u64 = 0x0D89_1E2A_A3BC_0875;

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    pub fn open(path: &str) -> io::Result<Key> {
        Key::open_in(HKEY_LOCAL_MACHINE, path, KEY_READ)
    }

    fn open_in(parent: HKEY, path: &str, access: u32) -> io::Result<Key> {
        let mut key: HKEY = std::ptr::null_mut();
        check(unsafe { RegOpenKeyExW(parent, wide(path).as_ptr(), 0, access, &mut key) })?;
        Ok(Key(key))
    }

    fn create(parent: HKEY, path: &str, options: u32) -> io::Result<Key> {
        let mut key: HKEY = std::ptr::null_mut();
        check(unsafe {
            RegCreateKeyExW(
                parent,
                wide(path).as_ptr(),
                0,
                std::ptr::null(),
                options,
                KEY_ALL_ACCESS,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        })?;
        Ok(Key(key))
    }

    pub fn set(&self, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
        check(unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) })
    }

    fn text(&self, name: &str) -> Option<String> {
        let mut buf = [0u16; 128];
        let mut size = size_of_val(&buf) as u32;
        let r = unsafe {
            RegQueryValueExW(self.0, wide(name).as_ptr(), std::ptr::null(), std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size)
        };
        (r == 0).then(|| until_nul(&buf[..(size as usize / 2).min(buf.len())]))
    }

    pub fn dword(&self, name: &str) -> Option<u32> {
        let mut v = 0u32;
        let mut size = 4;
        let r = unsafe {
            RegQueryValueExW(self.0, wide(name).as_ptr(), std::ptr::null(), std::ptr::null_mut(), (&mut v as *mut u32).cast(), &mut size)
        };
        (r == 0 && size == 4).then_some(v)
    }

    fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut name = [0u16; 256];
        loop {
            let mut len = name.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(
                    self.0,
                    out.len() as u32,
                    name.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if r != 0 {
                return out;
            }
            out.push(String::from_utf16_lossy(&name[..len as usize]));
        }
    }

    pub fn any_text(&self, mut wanted: impl FnMut(&str) -> bool) -> bool {
        let mut name = vec![0u16; 16384];
        let mut data = vec![0u16; 32768];
        for i in 0.. {
            let mut len = name.len() as u32;
            let mut size = (data.len() * 2) as u32;
            let r = unsafe {
                RegEnumValueW(
                    self.0,
                    i,
                    name.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    data.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            match r {
                0 if wanted(&until_nul(&data[..size as usize / 2])) => return true,
                0 | 234 => {}
                _ => break,
            }
        }
        false
    }
}

fn until_nul(b: &[u16]) -> String {
    String::from_utf16_lossy(b.split(|&c| c == 0).next().unwrap_or(&[]))
}

fn ours(path: &str) -> Vec<String> {
    let Ok(key) = Key::open(path) else { return Vec::new() };
    let mut names = key.subkeys();
    names.retain(|n| Key::open_in(key.0, n, KEY_READ).ok().and_then(|k| k.text("Comment")).as_deref() == Some(NRPT_COMMENT));
    names
}

pub fn present() -> bool {
    [LOCAL, POLICY].iter().any(|p| !ours(p).is_empty())
}

fn write(rules: &Key, server: Ipv4Addr) -> io::Result<()> {
    let rule = Key::create(rules.0, RULE, REG_OPTION_VOLATILE)?;
    nrpt_rule(server).iter().try_for_each(|(name, kind, data)| rule.set(name, *kind, data))
}

pub fn add(server: Ipv4Addr) -> io::Result<()> {
    write(&Key::create(HKEY_LOCAL_MACHINE, LOCAL, REG_OPTION_NON_VOLATILE)?, server)?;
    let policy = Key::open_in(HKEY_LOCAL_MACHINE, POLICY, KEY_ALL_ACCESS).ok();
    if let Some(rules) = &policy {
        tracing::info!("dns rule: group policy holds name rules, ours goes there too");
        write(rules, server)?;
    }
    reload(policy.is_some());
    Ok(())
}

pub fn remove() -> io::Result<bool> {
    let mut found = false;
    let mut policy = false;
    for path in [LOCAL, POLICY] {
        for name in ours(path) {
            let rules = Key::open_in(HKEY_LOCAL_MACHINE, path, KEY_ALL_ACCESS)?;
            check(unsafe { RegDeleteTreeW(rules.0, wide(&name).as_ptr()) })?;
            found = true;
            policy |= path == POLICY;
        }
    }
    if found {
        reload(policy);
    }
    Ok(found)
}

pub fn reload(policy: bool) {
    if policy && let Some(publish) = system_proc("ntdll.dll", c"RtlPublishWnfStateData") {
        let publish: unsafe extern "system" fn(u64, usize, usize, u32, usize) -> i32 = unsafe { std::mem::transmute(publish) };
        let r = unsafe { publish(POLICY_CHANGED, 0, 0, 0, 0) };
        if r != 0 {
            tracing::debug!("dns rule: policy change notice: {r:#x}");
        }
    }
    if let Err(e) = dnscache_reload() {
        tracing::debug!("dns rule: Dnscache reload: {e}");
    }
    if let Some(flush) = system_proc("dnsapi.dll", c"DnsFlushResolverCache") {
        let flush: unsafe extern "system" fn() -> i32 = unsafe { std::mem::transmute(flush) };
        unsafe { flush() };
    }
}

fn dnscache_reload() -> io::Result<()> {
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = OpenServiceW(manager, wide("Dnscache").as_ptr(), SERVICE_PAUSE_CONTINUE);
        let r = if service.is_null() || ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &mut SERVICE_STATUS::default()) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        if !service.is_null() {
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        r
    }
}
