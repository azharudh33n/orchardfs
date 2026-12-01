//! Client for the Orchard service named pipe (contract: `orchardfs_ipc`).
//!
//! Every request opens its own connection: `Hello` handshake, one request, one
//! response. A background thread keeps one more connection open with
//! `Subscribe`, mirrors the service state into a [`Snapshot`], forwards it to
//! the frontend and reconnects with backoff when the service goes away.
//!
//! Server check: every connection is opened with
//! `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (the server can learn
//! who we are but cannot act as us), and before anything is sent the app
//! checks that the process serving the pipe runs as LocalSystem
//! ([`verify_server`]). While the service is stopped any local program could
//! create a pipe with the same name; such a server never gets a request,
//! least of all an unlock password.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use orchardfs_ipc::{
    read_message, write_message, Disk, Event, Request, Response, Settings, VolumeState, PIPE_NAME,
    PROTOCOL_VERSION,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PIPE_BUSY: i32 = 231;
/// `SECURITY_IDENTIFICATION` (std adds `SECURITY_SQOS_PRESENT`).
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
/// The service as registered by the installer.
const SERVICE_NAME: &str = "OrchardService";

/// A stuck service must not leave a button spinning forever.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const BACKOFF_MIN: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(15);

pub const EVT_SNAPSHOT: &str = "orchard://snapshot";
pub const EVT_NOTICE: &str = "orchard://notice";

#[derive(Debug)]
pub enum IpcError {
    /// The pipe does not exist: the service is not running.
    NotRunning,
    /// The service answered something this app does not understand.
    Protocol(String),
    /// The service refused the request (`Response::Error`).
    Service(String),
    /// The pipe is served by a program that is not the Orchard service.
    Untrusted(String),
    Io(io::Error),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => f.write_str("The Orchard service isn't running."),
            Self::Protocol(m) | Self::Service(m) => f.write_str(m),
            Self::Untrusted(m) => write!(
                f,
                "Orchard did not connect: the program answering on the Orchard service's \
                 channel is not the Orchard service ({m}). Nothing was sent to it. Restart \
                 the Orchard Service or reinstall Orchard."
            ),
            Self::Io(e) => write!(f, "Lost contact with the Orchard service ({e})."),
        }
    }
}

impl From<io::Error> for IpcError {
    fn from(e: io::Error) -> Self {
        if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) {
            Self::NotRunning
        } else {
            Self::Io(e)
        }
    }
}

fn unexpected(r: &Response) -> IpcError {
    IpcError::Protocol(format!("Unexpected answer from the Orchard service: {r:?}"))
}

/// One open, handshaken connection to the service.
pub struct Connection {
    reader: BufReader<File>,
    writer: File,
    pub service_version: String,
}

impl Connection {
    pub fn open() -> Result<Self, IpcError> {
        let file = open_pipe()?;
        let writer = file.try_clone()?;
        let mut conn = Self {
            reader: BufReader::new(file),
            writer,
            service_version: String::new(),
        };
        match conn.call(&Request::Hello { protocol: PROTOCOL_VERSION })? {
            Response::Hello { protocol, service_version } if protocol == PROTOCOL_VERSION => {
                conn.service_version = service_version;
                Ok(conn)
            }
            Response::Hello { protocol, .. } => Err(IpcError::Protocol(format!(
                "The Orchard service speaks protocol {protocol}, this app speaks {PROTOCOL_VERSION}. \
                 Reinstall Orchard so both parts match."
            ))),
            other => Err(unexpected(&other)),
        }
    }

    pub fn call(&mut self, req: &Request) -> Result<Response, IpcError> {
        write_message(&mut self.writer, req)?;
        match read_message::<Response, _>(&mut self.reader)? {
            Some(Response::Error { message }) => Err(IpcError::Service(message)),
            Some(r) => Ok(r),
            None => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed").into()),
        }
    }

    pub fn next_event(&mut self) -> Result<Option<Event>, IpcError> {
        Ok(read_message(&mut self.reader)?)
    }
}

/// The service pipe. Development aid: debug builds use `ORCHARD_PIPE` when
/// set, so the mock service can run next to an installed Orchard service.
fn pipe_name() -> String {
    #[cfg(debug_assertions)]
    if let Ok(name) = std::env::var("ORCHARD_PIPE") {
        return name;
    }
    PIPE_NAME.to_string()
}

fn open_pipe() -> Result<File, IpcError> {
    let name = pipe_name();
    // All pipe instances busy: the service is creating the next one. Retry briefly.
    for _ in 0..40 {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&name)
        {
            Ok(f) => {
                verify_server(&f)?;
                return Ok(f);
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "the pipe stayed busy").into())
}

// ---------------------------------------------------------- server check

mod win {
    pub use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    pub use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, IsWellKnownSid, TokenUser, WinLocalSystemSid, PSID,
        TOKEN_QUERY, TOKEN_USER,
    };
    pub use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    pub use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };
    pub use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
}

/// Closes a kernel handle.
struct Handle(win::HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: an open handle owned by this value, closed once.
        unsafe { win::CloseHandle(self.0) };
    }
}

/// Closes a service manager handle.
struct ScHandle(win::SC_HANDLE);
impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: an open handle owned by this value, closed once.
        unsafe { win::CloseServiceHandle(self.0) };
    }
}

/// The TOKEN_USER of a token, in an aligned buffer.
fn token_user(token: &Handle) -> Option<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: size query; nothing is written.
    unsafe { win::GetTokenInformation(token.0, win::TokenUser, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` holds at least `len` bytes.
    let ok = unsafe {
        win::GetTokenInformation(
            token.0,
            win::TokenUser,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut len,
        )
    };
    (ok != 0).then_some(buf)
}

/// The SID in a buffer filled by [`token_user`].
fn user_sid(buf: &[u64]) -> win::PSID {
    // SAFETY: the buffer holds a TOKEN_USER (see `token_user`).
    unsafe { (*buf.as_ptr().cast::<win::TOKEN_USER>()).User.Sid }
}

/// The process token of `process` (query access).
fn process_token(process: win::HANDLE) -> Option<Handle> {
    let mut token = std::ptr::null_mut();
    // SAFETY: `process` is a valid process handle; `token` is a live out-parameter.
    let ok = unsafe { win::OpenProcessToken(process, win::TOKEN_QUERY, &mut token) };
    (ok != 0).then_some(Handle(token))
}

/// What the token of process `pid` says about its user: `Some(true)` for
/// LocalSystem, `Some(false)` for anyone else, `None` when the token
/// cannot be read (a standard user may not open a SYSTEM process).
fn process_is_local_system(pid: u32) -> Option<bool> {
    // SAFETY: plain call; the handle is checked and owned below.
    let process = unsafe { win::OpenProcess(win::PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let process = Handle(process);
    let user = token_user(&process_token(process.0)?)?;
    let sid = user_sid(&user);
    // SAFETY: `sid` is valid while `user` lives.
    let system = unsafe { win::IsWellKnownSid(sid, win::WinLocalSystemSid) } != 0;
    if !system && cfg!(debug_assertions) && same_user_as_us(sid) {
        // Debug builds only: the developer's mock service
        // (examples/mock_service.rs) runs as the developer.
        return Some(true);
    }
    Some(system)
}

/// `sid` is the user running this app.
fn same_user_as_us(sid: win::PSID) -> bool {
    // SAFETY: the pseudo handle needs no closing.
    let me = process_token(unsafe { win::GetCurrentProcess() }).and_then(|t| token_user(&t));
    // SAFETY: both SIDs are valid while their buffers live.
    me.is_some_and(|me| unsafe { win::EqualSid(sid, user_sid(&me)) } != 0)
}

/// The running `OrchardService` has process id `pid` and is configured to
/// run as LocalSystem (only administrators can change that).
fn is_orchard_service_process(pid: u32) -> bool {
    let name: Vec<u16> = SERVICE_NAME.encode_utf16().chain(Some(0)).collect();
    // SAFETY: null machine and database names mean the local defaults.
    let scm =
        unsafe { win::OpenSCManagerW(std::ptr::null(), std::ptr::null(), win::SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return false;
    }
    let scm = ScHandle(scm);
    // SAFETY: `name` is NUL-terminated.
    let service = unsafe {
        win::OpenServiceW(
            scm.0,
            name.as_ptr(),
            win::SERVICE_QUERY_STATUS | win::SERVICE_QUERY_CONFIG,
        )
    };
    if service.is_null() {
        return false;
    }
    let service = ScHandle(service);
    let mut status = win::SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    // SAFETY: `status` is a correctly sized out-buffer.
    let ok = unsafe {
        win::QueryServiceStatusEx(
            service.0,
            win::SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            std::mem::size_of::<win::SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 || status.dwProcessId == 0 || status.dwProcessId != pid {
        return false;
    }
    let mut buf = vec![0u64; 1024];
    // SAFETY: `buf` (8 KiB, aligned) receives the config and its strings.
    let ok = unsafe {
        win::QueryServiceConfigW(
            service.0,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return false;
    }
    // SAFETY: on success the buffer holds a QUERY_SERVICE_CONFIGW whose
    // strings are NUL-terminated and point into it.
    let account = unsafe {
        let p = (*buf.as_ptr().cast::<win::QUERY_SERVICE_CONFIGW>()).lpServiceStartName;
        if p.is_null() {
            return false;
        }
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    };
    account.eq_ignore_ascii_case("LocalSystem")
        || account.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM")
}

/// Refuse a pipe server that is not the Orchard service: its process must
/// run as LocalSystem. When the app may not read that process's token (a
/// standard user and a SYSTEM process), the server must be the process of
/// the running `OrchardService`, which is configured as LocalSystem.
fn verify_server(pipe: &File) -> Result<(), IpcError> {
    let mut pid = 0u32;
    // SAFETY: the pipe handle is valid while `pipe` is borrowed.
    let ok = unsafe { win::GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) };
    if ok == 0 {
        return Err(IpcError::Untrusted(
            "its process cannot be identified".into(),
        ));
    }
    match process_is_local_system(pid) {
        Some(true) => Ok(()),
        Some(false) => Err(IpcError::Untrusted(format!(
            "process {pid} does not run as LocalSystem"
        ))),
        None if is_orchard_service_process(pid) => Ok(()),
        None => Err(IpcError::Untrusted(format!(
            "process {pid} is not the running Orchard Service"
        ))),
    }
}

/// One request on a fresh connection (blocking).
pub fn request(req: Request) -> Result<Response, IpcError> {
    Connection::open()?.call(&req)
}

/// [`request`] off the async runtime, with a timeout.
pub async fn request_async(req: Request) -> Result<Response, IpcError> {
    let task = tauri::async_runtime::spawn_blocking(move || request(req));
    match tokio::time::timeout(CALL_TIMEOUT, task).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => Err(IpcError::Protocol(e.to_string())),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time").into()),
    }
}

// ------------------------------------------------------------------ state

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ServiceState {
    Connecting,
    Connected { version: String },
    Disconnected { message: String, retry_in_ms: u64 },
}

/// Everything the UI and the tray show. Sent whole on every change.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub service: ServiceState,
    pub disks: Vec<Disk>,
    pub settings: Option<Settings>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Notice {
    pub message: String,
}

pub struct Service {
    snapshot: Mutex<Snapshot>,
    wake: Mutex<Sender<()>>,
}

impl Service {
    pub fn new(wake: Sender<()>) -> Self {
        Self {
            snapshot: Mutex::new(Snapshot {
                service: ServiceState::Connecting,
                disks: Vec::new(),
                settings: None,
            }),
            wake: Mutex::new(wake),
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Skip the rest of the backoff wait and reconnect now.
    pub fn retry(&self) {
        let _ = self.wake.lock().unwrap_or_else(|e| e.into_inner()).send(());
    }
}

/// Change the snapshot, then push it to the frontend and the tray.
pub fn update(app: &AppHandle, f: impl FnOnce(&mut Snapshot)) {
    let snap = {
        let service = app.state::<Service>();
        let mut s = service.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut s);
        s.clone()
    };
    let _ = app.emit(EVT_SNAPSHOT, &snap);
    crate::tray::refresh(app, &snap);
}

pub fn volume_name(snap: &Snapshot, volume_id: &str) -> Option<String> {
    snap.disks
        .iter()
        .flat_map(|d| &d.volumes)
        .find(|v| v.id == volume_id)
        .map(|v| v.name.clone())
}

fn set_volume_state(s: &mut Snapshot, volume_id: &str, state: VolumeState) {
    if let Some(v) = s
        .disks
        .iter_mut()
        .flat_map(|d| &mut d.volumes)
        .find(|v| v.id == volume_id)
    {
        if !matches!(state, VolumeState::Mounted { .. }) {
            v.writable = false;
        }
        v.state = state;
    }
}

// ------------------------------------------------------------- subscriber

/// Start the background thread that follows service events.
pub fn start(app: AppHandle, wake: Receiver<()>) {
    thread::Builder::new()
        .name("orchard-subscriber".into())
        .spawn(move || subscriber(app, wake))
        .expect("spawn subscriber thread");
}

fn subscriber(app: AppHandle, wake: Receiver<()>) {
    let mut backoff = BACKOFF_MIN;
    loop {
        update(&app, |s| s.service = ServiceState::Connecting);
        let message = match session(&app, &mut backoff, &wake) {
            Ok(()) => "The Orchard service stopped.".to_string(),
            Err(e) => e.to_string(),
        };
        update(&app, |s| {
            s.service = ServiceState::Disconnected {
                message,
                retry_in_ms: backoff.as_millis() as u64,
            };
            s.disks.clear();
        });
        match wake.recv_timeout(backoff) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// One subscribed connection, until it ends.
fn session(app: &AppHandle, backoff: &mut Duration, wake: &Receiver<()>) -> Result<(), IpcError> {
    let mut sub = Connection::open()?;
    match sub.call(&Request::Subscribe)? {
        Response::Subscribed => {}
        other => return Err(unexpected(&other)),
    }
    // Subscribe first, then read the current state, so no change falls in between.
    let disks = match request(Request::ListDisks)? {
        Response::Disks { disks } => disks,
        other => return Err(unexpected(&other)),
    };
    let settings = match request(Request::GetSettings)? {
        Response::Settings { settings } => settings,
        other => return Err(unexpected(&other)),
    };
    *backoff = BACKOFF_MIN;
    while wake.try_recv().is_ok() {}
    let version = sub.service_version.clone();
    update(app, |s| {
        s.service = ServiceState::Connected { version };
        s.disks = disks;
        s.settings = Some(settings);
    });
    while let Some(event) = sub.next_event()? {
        handle_event(app, event);
    }
    Ok(())
}

fn handle_event(app: &AppHandle, event: Event) {
    match event {
        Event::DisksChanged { disks } => update(app, |s| s.disks = disks),
        Event::Mounted { volume_id, letter } => {
            let mut notify = None;
            update(app, |s| {
                set_volume_state(s, &volume_id, VolumeState::Mounted { letter });
                if s.settings.as_ref().is_some_and(|x| x.notify_on_mount) {
                    notify = volume_name(s, &volume_id);
                }
            });
            if let Some(name) = notify {
                crate::notify(
                    app,
                    &format!("{name} is ready"),
                    &format!("Open {letter}: in File Explorer."),
                );
            }
        }
        Event::Unmounted { volume_id } => update(app, |s| {
            set_volume_state(s, &volume_id, VolumeState::Unmounted);
        }),
        Event::Error { volume_id, message } => {
            let snap = app.state::<Service>().snapshot();
            let message = match volume_id.and_then(|id| volume_name(&snap, &id)) {
                Some(name) => format!("{name}: {message}"),
                None => message,
            };
            let _ = app.emit(EVT_NOTICE, Notice { message });
        }
    }
}

/// Re-read the disk list after an action, so the UI does not wait for the event.
pub async fn refresh_disks(app: &AppHandle) {
    if let Ok(Response::Disks { disks }) = request_async(Request::ListDisks).await {
        update(app, |s| s.disks = disks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_checks() {
        // This test process is not LocalSystem; debug builds accept the
        // developer's own processes (mock service), release builds do not.
        assert_eq!(
            process_is_local_system(std::process::id()),
            Some(cfg!(debug_assertions))
        );
        // It is not the Orchard service either.
        assert!(!is_orchard_service_process(std::process::id()));
        // PID 4 (the System process) cannot be opened by a test user, or
        // runs as SYSTEM: never "some other user".
        assert_ne!(process_is_local_system(4), Some(false));
    }

    #[test]
    fn untrusted_server_message_is_clear() {
        let msg = IpcError::Untrusted("process 42 does not run as LocalSystem".into()).to_string();
        assert!(msg.contains("not the Orchard service"), "{msg}");
        assert!(msg.contains("Nothing was sent"), "{msg}");
    }
}
