use std::io::{self, Read, Write};
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use rv_service::win::{self, Door, Event, Pipe, Scm, ok, own, wide};
use rv_service::{CORE, DLL, HELLO_MAX, Hello, Step, env_block, merge, quote, same_path};
use serde_json::json;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::RemoteDesktop::WTSSESSION_NOTIFICATION;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::WindowsAndMessaging::WTS_SESSION_LOGOFF;

use crate::{logfile, tun};

const IDLE: u32 = 10_000;
const HELLO_LIMIT: Duration = Duration::from_secs(5);
const CORE_LIMIT: u32 = 8_000;
const STOP_LIMIT: Duration = Duration::from_secs(12);
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(15);
const CORES: usize = 16;

static STATUS: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static CHECK: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static WAKE: OnceLock<Event> = OnceLock::new();
static LIVE: Mutex<Vec<(u32, Arc<Event>)>> = Mutex::new(Vec::new());
static TURN: Mutex<()> = Mutex::new(());

fn lock<T>(m: &'static Mutex<T>) -> MutexGuard<'static, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn served() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::args_os().any(|a| a == "--pipe"))
}

pub fn command() -> Option<i32> {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let has = |k: &str| args.iter().any(|a| a == k);
    let value = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let (service, install) = (has("--service"), has("--install"));
    if !service && !install && !has("--uninstall") {
        return None;
    }
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if service {
        return Some(dispatch());
    }
    if has("--ask") && !tun::elevated() {
        let again: Vec<String> = args.iter().filter(|a| *a != "--ask").map(|a| quote(a)).collect();
        let exe = std::env::current_exe().unwrap_or_default();
        return Some(win::elevate(&exe, &again.join(" ")).unwrap_or_else(|e| Step::Rights.code(code(&e))));
    }
    rv_core::lang::set_english(value("--lang").as_deref() == Some("en"));
    let done =
        if install { self::install(value("--client"), [value("--core-sum"), value("--dll-sum")]) } else { uninstall(value("--client")) };
    Some(done.map_or_else(|(step, e)| step.code(code(&e)), |()| 0))
}

fn code(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(ERROR_GEN_FAILURE as i32)
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

fn dispatch() -> i32 {
    if let Ok(path) = win::folder().map(|d| d.join("service.log"))
        && let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(&path)
    {
        win::errors_to(&f);
        let log = Mutex::new(logfile::LogFile::new(f, path));
        tracing_subscriber::fmt().with_writer(log).with_ansi(false).with_max_level(tracing::Level::INFO).init();
    }
    let mut name = wide(rv_service::SERVICE);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(run) }, Default::default()];
    match ok(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }) {
        Ok(()) => 0,
        Err(e) => code(&e),
    }
}

fn report(state: u32, exit: i32, hint: Duration) {
    let working = state == SERVICE_RUNNING;
    let settled = working || state == SERVICE_STOPPED;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if working {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
        } else {
            0
        },
        dwWin32ExitCode: exit as u32,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: if settled { 0 } else { CHECK.fetch_add(1, Ordering::Relaxed) + 1 },
        dwWaitHint: hint.as_millis() as u32,
    };
    unsafe { SetServiceStatus(STATUS.load(Ordering::Relaxed), &status) };
}

unsafe extern "system" fn control(what: u32, kind: u32, data: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    match what {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
            STOP.store(true, Ordering::Relaxed);
            wake();
            0
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            if kind == WTS_SESSION_LOGOFF
                && let Some(gone) = unsafe { (data as *const WTSSESSION_NOTIFICATION).as_ref() }
            {
                lock(&LIVE).iter().filter(|(session, _)| *session == gone.dwSessionId).for_each(|(_, quit)| quit.set());
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn wake() {
    if let Some(w) = WAKE.get() {
        w.set();
    }
}

unsafe extern "system" fn run(_: u32, _: *mut windows_sys::core::PWSTR) {
    let done = Event::new().and_then(|e| {
        let wake = WAKE.get_or_init(|| e);
        let handle = unsafe { RegisterServiceCtrlHandlerExW(wide(rv_service::SERVICE).as_ptr(), Some(control), null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        STATUS.store(handle, Ordering::Relaxed);
        work(wake)
    });
    if let Err(e) = &done {
        tracing::error!("service: {e}");
    }
    report(SERVICE_STOPPED, done.err().map_or(0, |e| code(&e)), Duration::ZERO);
}

fn work(wake: &'static Event) -> io::Result<()> {
    report(SERVICE_START_PENDING, 0, STOP_LIMIT);
    settle();
    let done = accept(wake);
    report(SERVICE_STOP_PENDING, 0, STOP_LIMIT);
    lock(&LIVE).iter().for_each(|(_, quit)| quit.set());
    let until = Instant::now() + STOP_LIMIT;
    while !lock(&LIVE).is_empty() {
        let left = until.saturating_duration_since(Instant::now());
        if win::wait(&[wake.raw()], left.as_millis() as u32).is_none() {
            tracing::warn!("service: a core did not stop in time");
            return done;
        }
        wake.reset();
    }
    drop(lock(&TURN));
    done
}

fn accept(wake: &Event) -> io::Result<()> {
    let mut door = Door::new(true)?;
    report(SERVICE_RUNNING, 0, Duration::ZERO);
    loop {
        wake.reset();
        if STOP.load(Ordering::Relaxed) {
            return Ok(());
        }
        let idle = lock(&LIVE).is_empty();
        let came = match win::wait(&[wake.raw(), door.raw()], if idle { IDLE } else { INFINITE }) {
            Some(0) => continue,
            Some(_) => std::mem::replace(&mut door, Door::new(false)?).close(),
            None => match door.close() {
                Some(pipe) => {
                    door = Door::new(false)?;
                    Some(pipe)
                }
                None => return Ok(()),
            },
        };
        if let Some(pipe) = came {
            receive(pipe);
        }
    }
}

fn receive(pipe: Pipe) {
    let quit = pipe.quit.clone();
    let mut live = lock(&LIVE);
    if live.len() >= CORES {
        return;
    }
    live.push((pipe.session().unwrap_or(u32::MAX), quit.clone()));
    drop(live);
    let work = {
        let quit = quit.clone();
        move || {
            serve(Arc::new(pipe));
            leave(&quit);
        }
    };
    if std::thread::Builder::new().name("client".into()).stack_size(256 << 10).spawn(work).is_err() {
        leave(&quit);
    }
}

fn leave(quit: &Arc<Event>) {
    let _turn = lock(&TURN);
    let mut live = lock(&LIVE);
    live.retain(|(_, q)| !Arc::ptr_eq(q, quit));
    let last = live.is_empty();
    drop(live);
    if last {
        settle();
    }
    wake();
}

fn serve(pipe: Arc<Pipe>) {
    let started = admit(&pipe).and_then(|(hello, client, token)| {
        let _turn = lock(&TURN);
        launch(hello, &client, &token, &pipe).map_err(|e| {
            let text =
                if hello.english { "The elevated core didn't start" } else { "Ядро с правами не запустилось" };
            format!("{text}: {e}")
        })
    });
    match started {
        Ok(core) => attend(&core, &pipe),
        Err(why) => {
            tracing::warn!("refused: {why}");
            if let Ok(mut end) = pipe.end(Some(HELLO_LIMIT)) {
                let _ = end.write_all(format!("{}\n", json!({ "ev": "error", "message": why, "elevatedFailed": true })).as_bytes());
            }
        }
    }
}

fn start_type(set: Option<u32>) -> u32 {
    let turn = || {
        let service = Scm::open(SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG)?;
        set.map_or(Ok(()), |start| service.configure(start, None))?;
        service.start_type()
    };
    turn().unwrap_or_else(|e: io::Error| {
        tracing::warn!("service: start type: {e}");
        SERVICE_DEMAND_START
    })
}

fn settle() {
    if start_type(None) == SERVICE_AUTO_START {
        tun::tidy();
        start_type(Some(SERVICE_DEMAND_START));
    }
}

fn logon(token: &OwnedHandle) -> io::Result<(u32, i32)> {
    let id = win::token_info::<TOKEN_STATISTICS>(token, TokenStatistics)?.AuthenticationId;
    Ok((id.LowPart, id.HighPart))
}

fn caller(pipe: &Pipe) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    unsafe {
        ok(ImpersonateNamedPipeClient(pipe.raw()))?;
        let opened = ok(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token));
        if RevertToSelf() == 0 {
            std::process::abort();
        }
        opened?;
        own(token)
    }
}

fn admit(pipe: &Arc<Pipe>) -> Result<(Hello, String, OwnedHandle), String> {
    let mut line = Vec::new();
    let mut end = pipe.end(Some(HELLO_LIMIT)).map_err(|e| e.to_string())?;
    let mut b = [0u8];
    while line.len() < HELLO_MAX && b[0] != b'\n' && end.read(&mut b).unwrap_or(0) == 1 {
        line.push(b[0]);
    }
    let hello = Hello::parse(&line).ok_or("unknown greeting")?;
    let say = |ru: &str, en: &str| if hello.english { en } else { ru }.to_string();
    let known = || -> io::Result<(String, OwnedHandle)> {
        let process = unsafe { own(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pipe.client()?)) }?;
        let token = win::process_token(process.as_handle(), TOKEN_QUERY | TOKEN_DUPLICATE)?;
        if logon(&caller(pipe)?)? != logon(&token)? {
            return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        }
        Ok((win::process_path(process.as_handle())?, token))
    };
    let (client, token) = known().map_err(|e| format!("{}: {e}", say("Не удалось проверить программу", "Couldn't check the app")))?;
    if !win::allowed(&client) {
        tracing::warn!("client {client} is not the app the access was granted to");
        return Err(say(
            "Режим «Весь трафик» разрешён другой копии ryNet: разрешите его в настройках ещё раз",
            "\"All traffic\" mode is allowed for another copy of ryNet: allow it in settings again",
        ));
    }
    let admin = admin(&token).map_err(|e| e.to_string())?.ok_or_else(|| {
        say(
            "Режим «Весь трафик» работает только в учётной записи администратора Windows",
            "\"All traffic\" mode works only in a Windows administrator account",
        )
    })?;
    Ok((hello, client, admin))
}

fn admin(token: &OwnedHandle) -> io::Result<Option<OwnedHandle>> {
    let linked = if win::elevated(token) {
        None
    } else {
        match win::token_info::<TOKEN_LINKED_TOKEN>(token, TokenLinkedToken) {
            Ok(t) => Some(unsafe { own(t.LinkedToken) }?),
            Err(_) => return Ok(None),
        }
    };
    let full = linked.as_ref().unwrap_or(token);
    if !win::elevated(full) {
        return Ok(None);
    }
    let mut primary = null_mut();
    unsafe {
        ok(DuplicateTokenEx(full.as_raw_handle(), MAXIMUM_ALLOWED, null(), SecurityImpersonation, TokenPrimary, &mut primary))?;
        own(primary).map(Some)
    }
}

struct Core {
    process: OwnedHandle,
    job: OwnedHandle,
}

fn job() -> io::Result<OwnedHandle> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let size = size_of_val(&limits) as u32;
    unsafe {
        let job = own(CreateJobObjectW(null(), null()))?;
        ok(SetInformationJobObject(job.as_raw_handle(), JobObjectExtendedLimitInformation, (&raw const limits).cast(), size))?;
        Ok(job)
    }
}

fn environment(token: &OwnedHandle, set: &[(&str, String)]) -> io::Result<Vec<u16>> {
    let mut base = null_mut();
    unsafe {
        ok(CreateEnvironmentBlock(&mut base, token.as_raw_handle(), 0))?;
        let at = base as *const u16;
        let len = (0..).take_while(|&n| *at.add(n) != 0 || *at.add(n + 1) != 0).count() + 2;
        let block = env_block(std::slice::from_raw_parts(at, len), set);
        DestroyEnvironmentBlock(base);
        Ok(block)
    }
}

fn launch(hello: Hello, client: &str, token: &OwnedHandle, pipe: &Pipe) -> io::Result<Core> {
    let exe = std::env::current_exe()?;
    let env = environment(token, &hello.env(client))?;
    let (job, end) = (job()?, pipe.share()?);
    let ends = [end.as_raw_handle()];
    let program = wide(&exe.to_string_lossy());
    let mut line = wide(&format!("{} --pipe", quote(&exe.to_string_lossy())));
    let folder = wide(&exe.parent().unwrap_or(Path::new("")).to_string_lossy());
    let mut desktop = wide(r"winsta0\default");
    let mut started = PROCESS_INFORMATION::default();
    unsafe {
        let mut size = 0;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
        let mut room = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = room.as_mut_ptr().cast();
        ok(InitializeProcThreadAttributeList(list, 1, 0, &mut size))?;
        let mut si = STARTUPINFOEXW { lpAttributeList: list, ..Default::default() };
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = ends[0];
        si.StartupInfo.hStdOutput = ends[0];
        let what = PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize;
        let done =
            ok(UpdateProcThreadAttribute(list, 0, what, ends.as_ptr().cast(), size_of_val(&ends), null_mut(), null())).and_then(|()| {
                ok(CreateProcessAsUserW(
                    token.as_raw_handle(),
                    program.as_ptr(),
                    line.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_DEFAULT_ERROR_MODE | EXTENDED_STARTUPINFO_PRESENT,
                    env.as_ptr().cast(),
                    folder.as_ptr(),
                    &si.StartupInfo,
                    &mut started,
                ))
            });
        DeleteProcThreadAttributeList(list);
        done?;
        let (process, thread) = (own(started.hProcess)?, own(started.hThread)?);
        if let Err(e) = ok(AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle())) {
            tracing::warn!("job: {e}");
        }
        ResumeThread(thread.as_raw_handle());
        tracing::info!("core {} for {client}", started.dwProcessId);
        Ok(Core { process, job })
    }
}

fn attend(core: &Core, pipe: &Pipe) {
    start_type(Some(SERVICE_AUTO_START));
    tun::drop_tasks(&[tun::RESTORE_TASK, rv_service::TASK]);
    let process = core.process.as_raw_handle();
    if win::wait(&[process, pipe.quit.raw()], INFINITE) != Some(0) {
        pipe.disconnect();
        if win::wait(&[process], CORE_LIMIT).is_none() {
            tracing::warn!("the core did not stop in time, ending it");
            unsafe {
                TerminateJobObject(core.job.as_raw_handle(), 1);
                TerminateProcess(process, 1);
            }
            win::wait(&[process], 2_000);
        }
    }
    let mut exit = 0;
    unsafe { GetExitCodeProcess(process, &mut exit) };
    tracing::info!("core ended with {exit:#x}");
}

type Fail = (Step, io::Error);

fn at<T>(step: Step, r: io::Result<T>) -> Result<T, Fail> {
    r.map_err(|e| (step, e))
}

fn must_be_admin() -> Result<(), Fail> {
    if tun::elevated() { Ok(()) } else { Err((Step::Rights, io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32))) }
}

fn here() -> io::Result<PathBuf> {
    Ok(std::env::current_exe()?.parent().map(Path::to_path_buf).unwrap_or_default())
}

fn same_dir(a: &Path, b: &Path) -> bool {
    same_path(&a.to_string_lossy(), &b.to_string_lossy())
}

fn install(client: Option<String>, sums: [Option<String>; 2]) -> Result<(), Fail> {
    must_be_admin()?;
    let (dir, from) = (at(Step::Copy, win::folder())?, at(Step::Copy, here())?);
    let client = client.unwrap_or_else(|| from.join("rynet.exe").to_string_lossy().into_owned());
    at(Step::Copy, std::fs::create_dir_all(&dir))?;
    let mut fresh = Vec::new();
    for (name, sum) in [CORE, DLL].into_iter().zip(sums) {
        let (data, file) = (checked(&from.join(name), sum)?, dir.join(name));
        if std::fs::read(&file).is_ok_and(|have| have == data) {
            continue;
        }
        let new = dir.join(format!("{name}.new"));
        let _ = std::fs::remove_file(&new);
        at(Step::Copy, write(&new, &data))?;
        fresh.push((new, file));
    }
    if !fresh.is_empty() {
        let service = halt(&dir)?;
        tun::tidy();
        for (new, file) in fresh {
            if let Err(e) = patient(|| std::fs::rename(&new, &file)) {
                let _ = service.map(|s| s.configure(SERVICE_DEMAND_START, None));
                return Err((Step::Replace, e));
            }
        }
    }
    at(Step::Service, register(&dir, &client))?;
    tun::allow(&dir.join(CORE));
    let _ = std::fs::remove_file(dir.join("grant.err"));
    Ok(())
}

fn checked(from: &Path, sum: Option<String>) -> Result<Vec<u8>, Fail> {
    let data = at(Step::Copy, std::fs::read(from))?;
    let got: String = ring::digest::digest(&ring::digest::SHA256, &data).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if sum.is_some_and(|s| !s.eq_ignore_ascii_case(&got)) {
        return Err((Step::Changed, io::Error::from_raw_os_error(0)));
    }
    Ok(data)
}

fn write(to: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = std::fs::File::create(to)?;
    f.write_all(data)?;
    f.sync_all()
}

fn patient(mut work: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let mut tries = 0;
    loop {
        match work() {
            Err(e)
                if tries < 40
                    && [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_SERVICE_MARKED_FOR_DELETE].iter().any(|c| is(&e, *c)) =>
            {
                tries += 1
            }
            r => return r,
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn halt(dir: &Path) -> Result<Option<Scm>, Fail> {
    let service = match Scm::open(SERVICE_ALL_ACCESS) {
        Ok(s) => Some(s),
        Err(e) if is(&e, ERROR_SERVICE_DOES_NOT_EXIST) => None,
        Err(e) => return Err((Step::Stop, e)),
    };
    if let Some(s) = &service {
        match s.configure(SERVICE_DISABLED, None) {
            Err(e) if !is(&e, ERROR_SERVICE_MARKED_FOR_DELETE) => return Err((Step::Stop, e)),
            _ => at(Step::Stop, s.stop(STOP_LIMIT + SHUTDOWN_LIMIT))?,
        }
    }
    let inside = format!("{}\\", dir.to_string_lossy().to_lowercase());
    for pid in tun::cores() {
        let access = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        let Ok(process) = (unsafe { own(OpenProcess(access, 0, pid)) }) else { continue };
        if win::process_path(process.as_handle()).is_ok_and(|p| p.to_lowercase().starts_with(&inside)) {
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            win::wait(&[process.as_raw_handle()], 10_000);
        }
    }
    Ok(service)
}

fn register(dir: &Path, client: &str) -> io::Result<()> {
    let command = format!("{} --service", quote(&dir.join(CORE).to_string_lossy()));
    patient(|| {
        let service = match Scm::open(SERVICE_ALL_ACCESS) {
            Err(e) if is(&e, ERROR_SERVICE_DOES_NOT_EXIST) => {
                Scm::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?.create(&command)?
            }
            r => r?,
        };
        let about = rv_core::lang::t("Подключает режим «Весь трафик»", "Runs \"All traffic\" mode");
        service.describe(about, SHUTDOWN_LIMIT)?;
        win::set_clients(&merge(win::clients(), client))?;
        let start = if service.start_type()? == SERVICE_DISABLED { SERVICE_DEMAND_START } else { SERVICE_NO_CHANGE };
        service.configure(start, Some(&command))
    })
}

pub fn adopt() -> io::Result<()> {
    let dir = win::folder()?;
    let text = std::fs::read_to_string(dir.join("client.txt"))?;
    let client = text.trim_start_matches('\u{feff}').trim();
    if client.is_empty() || !same_dir(&here()?, &dir) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    register(&dir, client)?;
    tun::allow(&dir.join(CORE));
    Ok(())
}

fn uninstall(client: Option<String>) -> Result<(), Fail> {
    must_be_admin()?;
    if let Some(client) = client {
        let left: Vec<String> = win::clients().into_iter().filter(|c| !same_path(c, &client) && Path::new(c).is_file()).collect();
        if !left.is_empty() {
            return at(Step::Remove, win::set_clients(&left));
        }
    }
    let dir = at(Step::Remove, win::folder())?;
    let service = halt(&dir)?;
    tun::tidy();
    tun::drop_tasks(&[tun::RESTORE_TASK, rv_service::TASK]);
    if let Some(s) = service {
        match s.delete() {
            Err(e) if !is(&e, ERROR_SERVICE_MARKED_FOR_DELETE) => return Err((Step::Remove, e)),
            _ => {}
        }
    }
    tun::forbid();
    let same = here().is_ok_and(|h| same_dir(&h, &dir));
    let files = ["service.log", "client.txt", "grant.err", "rynet-core.exe.new", "wintun.dll.new"];
    for name in files.into_iter().chain([CORE, DLL].into_iter().filter(|_| !same)) {
        match patient(|| std::fs::remove_file(dir.join(name))) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err((Step::Remove, e)),
            _ => {}
        }
    }
    let _ = std::fs::remove_dir(&dir);
    Ok(())
}
