//! Client for the Orchard service named pipe (contract: `orchardfs_ipc`).
//!
//! Every request opens its own connection: `Hello` handshake, one request, one
//! response. A background thread keeps one more connection open with
//! `Subscribe`, mirrors the service state into a [`Snapshot`], forwards it to
//! the frontend and reconnects with backoff when the service goes away.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader};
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
    Io(io::Error),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => f.write_str("The Orchard service isn't running."),
            Self::Protocol(m) | Self::Service(m) => f.write_str(m),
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

fn open_pipe() -> Result<File, IpcError> {
    // All pipe instances busy: the service is creating the next one. Retry briefly.
    for _ in 0..40 {
        match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(f) => return Ok(f),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "the pipe stayed busy").into())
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
