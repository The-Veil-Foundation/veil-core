use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoTaskMemFree};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, REG_MULTI_SZ, RRF_RT_REG_MULTI_SZ, RegGetValueW, RegSetKeyValueW};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, SW_HIDE};

use crate::*;

const BUFFER: u32 = 64 << 10;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn ok(r: windows_sys::core::BOOL) -> io::Result<()> {
    if r == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[allow(clippy::missing_safety_doc)]
pub unsafe fn own(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

pub fn me() -> BorrowedHandle<'static> {
    unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) }
}

pub fn wait(on: &[HANDLE], ms: u32) -> Option<usize> {
    let r = unsafe { WaitForMultipleObjects(on.len() as u32, on.as_ptr(), 0, ms) } as usize;
    (r < on.len()).then_some(r)
}

pub fn errors_to(file: &std::fs::File) {
    if let Ok(copy) = file.try_clone() {
        unsafe { SetStdHandle(STD_ERROR_HANDLE, copy.into_raw_handle()) };
    }
}

pub struct Event(OwnedHandle);

impl Event {
    pub fn new() -> io::Result<Event> {
        unsafe { own(CreateEventW(null(), 1, 0, null())) }.map(Event)
    }

    pub fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    pub fn set(&self) {
        unsafe { SetEvent(self.raw()) };
    }

    pub fn reset(&self) {
        unsafe { ResetEvent(self.raw()) };
    }
}

pub struct Rules(PSECURITY_DESCRIPTOR);

impl Rules {
    pub fn new(sddl: &str) -> io::Result<Rules> {
        let mut sd = null_mut();
        ok(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), 1, &mut sd, null_mut()) })?;
        Ok(Rules(sd))
    }

    pub fn raw(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for Rules {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

pub struct Pipe {
    file: OwnedHandle,
    pub quit: Arc<Event>,
}

impl Pipe {
    fn new(file: OwnedHandle) -> io::Result<Pipe> {
        Ok(Pipe { file, quit: Arc::new(Event::new()?) })
    }

    fn serve(first: bool) -> io::Result<Pipe> {
        let rules = Rules::new(&pipe_sddl())?;
        let sa =
            SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: rules.raw(), bInheritHandle: 0 };
        let open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let many = PIPE_UNLIMITED_INSTANCES;
        Pipe::new(unsafe { own(CreateNamedPipeW(wide(PIPE).as_ptr(), open, mode, many, BUFFER, BUFFER, 0, &sa)) }?)
    }

    fn open() -> io::Result<Pipe> {
        let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
        Pipe::new(unsafe { own(CreateFileW(wide(PIPE).as_ptr(), PIPE_ACCESS, 0, null(), OPEN_EXISTING, flags, null_mut())) }?)
    }

    pub fn inherited() -> io::Result<Pipe> {
        unsafe {
            let file = own(GetStdHandle(STD_INPUT_HANDLE))?;
            for name in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE] {
                SetStdHandle(name, null_mut());
            }
            ok(SetHandleInformation(file.as_raw_handle(), HANDLE_FLAG_INHERIT, 0))?;
            Pipe::new(file)
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.file.as_raw_handle()
    }

    pub fn share(&self) -> io::Result<OwnedHandle> {
        let mut h = null_mut();
        unsafe {
            let me = GetCurrentProcess();
            ok(DuplicateHandle(me, self.raw(), me, &mut h, 0, 1, DUPLICATE_SAME_ACCESS))?;
            own(h)
        }
    }

    pub fn disconnect(&self) {
        unsafe { DisconnectNamedPipe(self.raw()) };
    }

    pub fn client(&self) -> io::Result<u32> {
        let mut pid = 0;
        ok(unsafe { GetNamedPipeClientProcessId(self.raw(), &mut pid) })?;
        Ok(pid)
    }

    pub fn session(&self) -> io::Result<u32> {
        let mut session = 0;
        ok(unsafe { GetNamedPipeClientSessionId(self.raw(), &mut session) })?;
        Ok(session)
    }

    fn server(&self) -> io::Result<u32> {
        let mut pid = 0;
        ok(unsafe { GetNamedPipeServerProcessId(self.raw(), &mut pid) })?;
        Ok(pid)
    }

    pub fn end(self: &Arc<Self>, limit: Option<Duration>) -> io::Result<End> {
        Ok(End { pipe: self.clone(), done: Event::new()?, limit: limit.map_or(INFINITE, |l| l.as_millis() as u32) })
    }
}

pub struct End {
    pipe: Arc<Pipe>,
    done: Event,
    limit: u32,
}

impl End {
    fn run(&self, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> windows_sys::core::BOOL) -> io::Result<usize> {
        let file = self.pipe.raw();
        let mut job = OVERLAPPED { hEvent: self.done.raw(), ..Default::default() };
        let mut n = 0;
        unsafe {
            if start(file, &mut job) == 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    return Err(e);
                }
                if wait(&[self.done.raw(), self.pipe.quit.raw()], self.limit) != Some(0) {
                    CancelIoEx(file, &job);
                }
            }
            ok(GetOverlappedResult(file, &job, &mut n, 1))?;
        }
        Ok(n as usize)
    }
}

impl Read for End {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        const GONE: [u32; 4] = [ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, ERROR_NO_DATA, ERROR_OPERATION_ABORTED];
        let len = buf.len().min(BUFFER as usize) as u32;
        match self.run(|file, job| unsafe { ReadFile(file, buf.as_mut_ptr(), len, null_mut(), job) }) {
            Err(e) if e.raw_os_error().is_some_and(|c| GONE.contains(&(c as u32))) => Ok(0),
            r => r,
        }
    }
}

impl Write for End {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(BUFFER as usize) as u32;
        self.run(|file, job| unsafe { WriteFile(file, buf.as_ptr(), len, null_mut(), job) })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct Door {
    pipe: Option<Pipe>,
    came: Event,
    job: Box<OVERLAPPED>,
    waiting: bool,
}

impl Door {
    pub fn new(first: bool) -> io::Result<Door> {
        let (pipe, came) = (Pipe::serve(first)?, Event::new()?);
        let mut job = Box::new(OVERLAPPED { hEvent: came.raw(), ..Default::default() });
        unsafe { ConnectNamedPipe(pipe.raw(), &mut *job) };
        let e = io::Error::last_os_error();
        let waiting = match e.raw_os_error().map(|c| c as u32) {
            Some(ERROR_IO_PENDING) => true,
            Some(ERROR_PIPE_CONNECTED | ERROR_NO_DATA) => {
                came.set();
                false
            }
            _ => return Err(e),
        };
        Ok(Door { pipe: Some(pipe), came, job, waiting })
    }

    pub fn raw(&self) -> HANDLE {
        self.came.raw()
    }

    fn settle(&mut self) -> bool {
        let Some(pipe) = self.pipe.as_ref().filter(|_| self.waiting) else { return true };
        self.waiting = false;
        let mut n = 0;
        unsafe {
            if wait(&[self.came.raw()], 0).is_none() {
                CancelIoEx(pipe.raw(), &*self.job);
            }
            GetOverlappedResult(pipe.raw(), &*self.job, &mut n, 1) != 0
        }
    }

    pub fn close(mut self) -> Option<Pipe> {
        if self.settle() { self.pipe.take() } else { None }
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        self.settle();
    }
}

pub struct Scm(SC_HANDLE);

unsafe impl Send for Scm {}

impl Drop for Scm {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

impl Scm {
    fn own(h: SC_HANDLE) -> io::Result<Scm> {
        if h.is_null() { Err(io::Error::last_os_error()) } else { Ok(Scm(h)) }
    }

    pub fn manager(access: u32) -> io::Result<Scm> {
        Scm::own(unsafe { OpenSCManagerW(null(), null(), access) })
    }

    pub fn open(access: u32) -> io::Result<Scm> {
        let manager = Scm::manager(SC_MANAGER_CONNECT)?;
        Scm::own(unsafe { OpenServiceW(manager.0, wide(SERVICE).as_ptr(), access) })
    }

    pub fn create(&self, command: &str) -> io::Result<Scm> {
        let (name, title) = (wide(SERVICE), wide("ryNet"));
        Scm::own(unsafe {
            CreateServiceW(
                self.0,
                name.as_ptr(),
                title.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DISABLED,
                SERVICE_ERROR_NORMAL,
                wide(command).as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            )
        })
    }

    pub fn configure(&self, start: u32, command: Option<&str>) -> io::Result<()> {
        let command = command.map(wide);
        let command = command.as_ref().map_or(null(), |c| c.as_ptr());
        let (kind, same) = (SERVICE_NO_CHANGE, null());
        ok(unsafe { ChangeServiceConfigW(self.0, kind, start, kind, command, same, null_mut(), same, same, same, same) })
    }

    pub fn start_type(&self) -> io::Result<u32> {
        let mut buf = vec![0u64; 1024];
        let mut need = 0;
        let config = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
        ok(unsafe { QueryServiceConfigW(self.0, config, (buf.len() * 8) as u32, &mut need) })?;
        Ok(unsafe { (*config).dwStartType })
    }

    pub fn describe(&self, text: &str, shutdown: Duration) -> io::Result<()> {
        let mut text = wide(text);
        let about = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
        let limit = SERVICE_PRESHUTDOWN_INFO { dwPreshutdownTimeout: shutdown.as_millis() as u32 };
        let rules = Rules::new(&service_sddl())?;
        let mut again = [1_000, 5_000].map(|ms| SC_ACTION { Type: SC_ACTION_RESTART, Delay: ms }).to_vec();
        again.push(SC_ACTION { Type: SC_ACTION_NONE, Delay: 0 });
        let failure = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 3_600, cActions: 3, lpsaActions: again.as_mut_ptr(), ..Default::default() };
        unsafe {
            ok(ChangeServiceConfig2W(self.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const failure).cast()))?;
            ok(ChangeServiceConfig2W(self.0, SERVICE_CONFIG_DESCRIPTION, (&raw const about).cast()))?;
            ok(ChangeServiceConfig2W(self.0, SERVICE_CONFIG_PRESHUTDOWN_INFO, (&raw const limit).cast()))?;
            ok(SetServiceObjectSecurity(self.0, DACL_SECURITY_INFORMATION, rules.raw()))
        }
    }

    pub fn status(&self) -> io::Result<SERVICE_STATUS_PROCESS> {
        let mut s = SERVICE_STATUS_PROCESS::default();
        let mut need = 0;
        let size = size_of_val(&s) as u32;
        ok(unsafe { QueryServiceStatusEx(self.0, SC_STATUS_PROCESS_INFO, (&raw mut s).cast(), size, &mut need) })?;
        Ok(s)
    }

    pub fn start(&self) -> io::Result<()> {
        match ok(unsafe { StartServiceW(self.0, 0, null()) }) {
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING as i32) => Ok(()),
            r => r,
        }
    }

    pub fn stop(&self, limit: Duration) -> io::Result<()> {
        let until = Instant::now() + limit;
        let mut s = SERVICE_STATUS::default();
        let process = unsafe {
            let process = own(OpenProcess(PROCESS_SYNCHRONIZE, 0, self.status()?.dwProcessId));
            ControlService(self.0, SERVICE_CONTROL_STOP, &mut s);
            process
        };
        while self.status()?.dwCurrentState != SERVICE_STOPPED {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::from_raw_os_error(ERROR_SERVICE_REQUEST_TIMEOUT as i32));
            }
            changed(SERVICE_NOTIFY_STOPPED, left);
        }
        if let Ok(process) = process {
            wait(&[process.as_raw_handle()], 3_000);
        }
        Ok(())
    }

    pub fn delete(&self) -> io::Result<()> {
        ok(unsafe { DeleteService(self.0) })
    }
}

unsafe extern "system" fn notified(n: *const core::ffi::c_void) {
    unsafe {
        let told = (*n.cast::<SERVICE_NOTIFY_2W>()).pContext as *const AtomicBool;
        (*told).store(true, Ordering::Relaxed);
    }
}

fn changed(mask: u32, limit: Duration) {
    let limit = limit.min(Duration::from_secs(1));
    let nap = || std::thread::sleep(limit.min(Duration::from_millis(100)));
    let Ok(service) = Scm::open(SERVICE_QUERY_STATUS) else { return nap() };
    let told = Box::into_raw(Box::new(AtomicBool::new(false)));
    let note = Box::into_raw(Box::new(SERVICE_NOTIFY_2W {
        dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
        pfnNotifyCallback: Some(notified),
        pContext: told.cast(),
        ..Default::default()
    }));
    unsafe {
        if NotifyServiceStatusChangeW(service.0, mask, note) != 0 {
            return nap();
        }
        let until = Instant::now() + limit;
        while !(*told).load(Ordering::Relaxed) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            SleepEx(left.as_millis() as u32 + 1, 1);
        }
        drop(Box::from_raw(note));
        drop(Box::from_raw(told));
    }
}

pub fn service_pid() -> u32 {
    Scm::open(SERVICE_QUERY_STATUS).and_then(|s| s.status()).map_or(0, |s| s.dwProcessId)
}

pub fn connect(hello: Hello, limit: Duration) -> io::Result<Arc<Pipe>> {
    let service = Scm::open(SERVICE_ACCESS)?;
    let until = Instant::now() + limit;
    let mut started = false;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::from_raw_os_error(ERROR_SERVICE_REQUEST_TIMEOUT as i32));
        }
        match Pipe::open() {
            Ok(pipe) => {
                if pipe.server()? != service.status()?.dwProcessId {
                    return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
                }
                let pipe = Arc::new(pipe);
                pipe.end(Some(left))?.write_all(hello.line().as_bytes())?;
                return Ok(pipe);
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                unsafe { WaitNamedPipeW(wide(PIPE).as_ptr(), left.as_millis().clamp(1, 2000) as u32) };
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                let status = service.status()?;
                match status.dwCurrentState {
                    SERVICE_STOPPED if started && status.dwWin32ExitCode != 0 => {
                        return Err(io::Error::from_raw_os_error(status.dwWin32ExitCode as i32));
                    }
                    SERVICE_STOPPED => {
                        service.start()?;
                        started = true;
                    }
                    SERVICE_START_PENDING => changed(SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_STOPPED, left),
                    _ => changed(SERVICE_NOTIFY_STOPPED, left.min(Duration::from_millis(300))),
                }
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn process_path(process: BorrowedHandle) -> io::Result<String> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    ok(unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) })?;
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

pub fn my_path() -> String {
    process_path(me()).unwrap_or_else(|_| std::env::current_exe().unwrap_or_default().to_string_lossy().into_owned())
}

pub fn process_token(process: BorrowedHandle, access: u32) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    unsafe {
        ok(OpenProcessToken(process.as_raw_handle(), access, &mut token))?;
        own(token)
    }
}

pub fn token_info<T: Default>(token: &OwnedHandle, what: TOKEN_INFORMATION_CLASS) -> io::Result<T> {
    let mut out = T::default();
    let mut len = 0;
    ok(unsafe { GetTokenInformation(token.as_raw_handle(), what, (&raw mut out).cast(), size_of::<T>() as u32, &mut len) })?;
    Ok(out)
}

pub fn elevated(token: &OwnedHandle) -> bool {
    token_info::<TOKEN_ELEVATION>(token, TokenElevation).is_ok_and(|e| e.TokenIsElevated != 0)
}

pub fn can_elevate() -> bool {
    process_token(me(), TOKEN_QUERY)
        .is_ok_and(|t| elevated(&t) || token_info::<i32>(&t, TokenElevationType).is_ok_and(|k| k == TokenElevationTypeLimited))
}

pub fn folder() -> io::Result<PathBuf> {
    let mut at = null_mut();
    unsafe {
        let r = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut at);
        if r != 0 {
            CoTaskMemFree(at.cast());
            return Err(io::Error::from_raw_os_error(r & 0xffff));
        }
        let len = (0..).take_while(|&n| *at.add(n) != 0).count();
        let dir = String::from_utf16_lossy(std::slice::from_raw_parts(at, len));
        CoTaskMemFree(at.cast());
        Ok(Path::new(&dir).join("ryNet"))
    }
}

fn clients_key() -> Vec<u16> {
    wide(&format!(r"SYSTEM\CurrentControlSet\Services\{SERVICE}\Parameters"))
}

pub fn clients() -> Vec<String> {
    let (key, name) = (clients_key(), wide("Clients"));
    let mut buf = vec![0u16; 32 << 10];
    let mut len = (buf.len() * 2) as u32;
    let r = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), RRF_RT_REG_MULTI_SZ, null_mut(), buf.as_mut_ptr().cast(), &mut len)
    };
    if r != 0 {
        return Vec::new();
    }
    buf[..len as usize / 2].split(|&c| c == 0).filter(|c| !c.is_empty()).map(String::from_utf16_lossy).collect()
}

pub fn set_clients(all: &[String]) -> io::Result<()> {
    let mut data: Vec<u16> = all.iter().flat_map(|c| wide(c)).collect();
    data.push(0);
    let (key, name) = (clients_key(), wide("Clients"));
    let r = unsafe {
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), REG_MULTI_SZ, data.as_ptr().cast(), (data.len() * 2) as u32)
    };
    if r == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(r as i32)) }
}

pub fn allowed(client: &str) -> bool {
    clients().iter().any(|c| same_path(c, client))
}

pub fn ready(client: &str) -> bool {
    Scm::open(SERVICE_ACCESS).is_ok() && allowed(client)
}

pub fn elevate(exe: &Path, args: &str) -> io::Result<i32> {
    let (verb, file, args) = (wide("runas"), wide(&exe.to_string_lossy()), wide(args));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        hwnd: unsafe { GetForegroundWindow() },
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    unsafe {
        CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        ok(ShellExecuteExW(&mut info))?;
        let process = own(info.hProcess)?;
        wait(&[process.as_raw_handle()], INFINITE);
        let mut code = 0;
        ok(GetExitCodeProcess(process.as_raw_handle(), &mut code))?;
        Ok(code as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MUCH: usize = 8 << 20;

    fn pair() -> (Arc<Pipe>, Arc<Pipe>) {
        let door = Door::new(true).unwrap();
        let there = Arc::new(Pipe::open().unwrap());
        assert_eq!(wait(&[door.raw()], 5_000), Some(0));
        (Arc::new(door.close().unwrap()), there)
    }

    fn talk(pipe: &Arc<Pipe>, byte: u8, other: u8) -> [std::thread::JoinHandle<()>; 2] {
        let (mut read, mut write) = (pipe.end(None).unwrap(), pipe.end(None).unwrap());
        let listen = std::thread::spawn(move || {
            let mut got = vec![0; MUCH];
            read.read_exact(&mut got).unwrap();
            assert!(got.iter().all(|b| *b == other));
        });
        std::thread::sleep(Duration::from_millis(100));
        [listen, std::thread::spawn(move || write.write_all(&vec![byte; MUCH]).unwrap())]
    }

    #[test]
    fn one_pipe_carries_both_directions() {
        let (here, there) = pair();
        assert_eq!((here.client().unwrap(), there.server().unwrap()), (std::process::id(), std::process::id()));
        for side in [talk(&here, 1, 2), talk(&there, 2, 1)].into_iter().flatten() {
            side.join().unwrap();
        }

        let mut read = there.end(None).unwrap();
        let blocked = std::thread::spawn(move || read.read(&mut [0; 8]).unwrap());
        std::thread::sleep(Duration::from_millis(100));
        there.quit.set();
        assert_eq!(blocked.join().unwrap(), 0);
        drop((here, there));

        let (here, there) = pair();
        assert_eq!(there.end(Some(Duration::from_millis(50))).unwrap().read(&mut [0; 8]).unwrap(), 0);
        here.end(None).unwrap().write_all(b"last\n").unwrap();
        drop(here);
        let mut rest = Vec::new();
        there.end(None).unwrap().read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"last\n");
        drop(there);

        let (here, there) = pair();
        let copy = Arc::new(Pipe::new(here.share().unwrap()).unwrap());
        let mut read = copy.end(None).unwrap();
        let blocked = std::thread::spawn(move || read.read(&mut [0; 8]).unwrap());
        std::thread::sleep(Duration::from_millis(100));
        here.disconnect();
        assert_eq!(blocked.join().unwrap(), 0);
        drop((here, there, copy));

        assert!(Door::new(true).unwrap().close().is_none());
        assert_eq!(Pipe::open().err().unwrap().raw_os_error(), Some(ERROR_FILE_NOT_FOUND as i32));
    }
}
