//! Named-pipe server for the Orchard app (protocol: `orchardfs_ipc`).
//!
//! One accept thread keeps one free pipe instance waiting; each connected
//! client gets its own thread. Requests go to the worker as
//! [`Command::Request`] together with the client's identity ([`Caller`]);
//! `Hello` is answered here. After `Subscribe` the connection only carries
//! events.
//!
//! Security:
//!
//! * Explicit DACL ([`PIPE_SDDL`]): interactive users may connect; only the
//!   service may create instances. `PIPE_REJECT_REMOTE_CLIENTS`.
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance, so start-up
//!   fails if another process already owns the pipe name. The app checks
//!   in turn that the server is the LocalSystem service before it sends
//!   anything sensitive.
//! * Identity: the client's user SID is read by impersonating it
//!   (`ImpersonateNamedPipeClient` + `OpenThreadToken`, then
//!   `RevertToSelf`). Identification level is enough for that, so neither
//!   the app's `SECURITY_IDENTIFICATION` nor a missing
//!   `SeImpersonatePrivilege` gets in the way.
//! * Limits: at most [`MAX_CLIENTS`] connections at once; a client must
//!   send each request line within [`READ_TIMEOUT`] of the server waiting
//!   for it, or it is disconnected; each event subscriber has a queue of
//!   [`EVENT_QUEUE`] events and is disconnected when it falls behind.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use orchardfs_ipc::{read_message, write_message, Request, Response, PROTOCOL_VERSION};
use tracing::{debug, error, warn};
use windows::core::HSTRING;
use windows::Win32::Foundation::{ERROR_PIPE_CONNECTED, HANDLE};
use windows::Win32::Security::{RevertToSelf, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient, PeekNamedPipe,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    GetCurrentThread, GetCurrentThreadId, OpenThread, OpenThreadToken, THREAD_TERMINATE,
};
use windows::Win32::System::IO::CancelSynchronousIo;

use crate::core::Caller;
use crate::winsec::{self, SecurityDescriptor};
use crate::worker::Command;

/// Pipe DACL (protected, no inheritance):
///
/// * SYSTEM and Administrators: full access.
/// * Owner rights (the process that created the pipe, i.e. the service
///   itself): full access, so it can create further instances also when run
///   unelevated in console mode.
/// * Interactive users: `0x0012019b` = FILE_GENERIC_READ | FILE_GENERIC_WRITE
///   without FILE_CREATE_PIPE_INSTANCE (0x4), so a user process cannot
///   create a server instance of this pipe and impersonate the service.
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x0012019b;;;IU)";

const BUFFER_SIZE: u32 = 64 * 1024;
/// How long a client waits for the worker to answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// How often an idle event stream checks that the client is still there.
const LIVENESS_INTERVAL: Duration = Duration::from_millis(500);
/// Connections served at the same time. Further clients get an error.
pub const MAX_CLIENTS: usize = 32;
/// Time a client has to send a complete request line.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Events queued per subscriber before it is disconnected.
pub const EVENT_QUEUE: usize = 256;

fn create_instance(name: &HSTRING, sd: &SecurityDescriptor, first: bool) -> io::Result<File> {
    let attrs = sd.attributes();
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: `name` is NUL-terminated; `attrs` and the descriptor it points
    // to are alive for the call.
    let handle = unsafe {
        CreateNamedPipeW(
            name,
            FILE_FLAGS_AND_ATTRIBUTES(open_mode.0),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER_SIZE,
            BUFFER_SIZE,
            0,
            Some(&attrs),
        )
    };
    if handle.is_invalid() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a fresh pipe handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle.0 as RawHandle) })
}

/// Wait for a client on `pipe`.
fn connect(pipe: &File) -> io::Result<()> {
    // SAFETY: the handle is valid while `pipe` is borrowed; synchronous call.
    match unsafe { ConnectNamedPipe(HANDLE(pipe.as_raw_handle()), None) } {
        Ok(()) => Ok(()),
        // The client connected between create and connect.
        Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The client end is still open.
fn client_alive(pipe: &File) -> bool {
    // SAFETY: the handle is valid while `pipe` is borrowed; no buffers.
    unsafe { PeekNamedPipe(HANDLE(pipe.as_raw_handle()), None, 0, None, None, None) }.is_ok()
}

/// The user on the other end of `pipe`. Must be called after something was
/// read from the pipe.
fn client_identity(pipe: &File) -> io::Result<Caller> {
    // SAFETY: the pipe handle is valid while borrowed.
    unsafe { ImpersonateNamedPipeClient(HANDLE(pipe.as_raw_handle())) }?;
    let mut token = HANDLE::default();
    // SAFETY: the pseudo handle needs no closing; `token` is a live
    // out-parameter. OpenAsSelf: the service's own rights open the token.
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
    // Never keep running as the client.
    // SAFETY: no arguments.
    if unsafe { RevertToSelf() }.is_err() {
        error!("RevertToSelf failed; stopping");
        std::process::abort();
    }
    opened?;
    // SAFETY: a fresh token handle owned by nobody else.
    let token = unsafe { winsec::own(token) };
    let h = winsec::handle(&token);
    Ok(Caller {
        sid: winsec::token_user_sid(h)?,
        admin: winsec::token_is_admin(h)?,
    })
}

/// Connection threads waiting for a request line, with their deadline. A
/// reaper thread cancels the blocked read of each thread past its deadline
/// (`CancelSynchronousIo`), which ends that connection. The pipe handles
/// are synchronous, so the read cannot be interrupted from the pipe side.
#[derive(Default)]
struct Deadlines {
    next: AtomicU64,
    /// id -> (connection thread, deadline).
    map: Mutex<HashMap<u64, (OwnedHandle, Option<Instant>)>>,
}

impl Deadlines {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, (OwnedHandle, Option<Instant>)>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reap(&self) {
        let now = Instant::now();
        for (thread, deadline) in self.lock().values() {
            if deadline.is_some_and(|d| d <= now) {
                debug!("client too slow: disconnecting");
                // Repeated every tick until the read returns, in case the
                // thread had not entered it yet. ERROR_NOT_FOUND is fine.
                // SAFETY: the handle is a live thread handle owned by the map.
                let _ = unsafe { CancelSynchronousIo(winsec::handle(thread)) };
            }
        }
    }
}

/// One served connection: counted in `active` and registered in
/// `deadlines` until dropped.
struct Conn {
    id: u64,
    deadlines: Arc<Deadlines>,
    active: Arc<AtomicUsize>,
}

impl Conn {
    /// Register the calling thread (the connection's thread).
    fn new(deadlines: Arc<Deadlines>, active: Arc<AtomicUsize>) -> io::Result<Self> {
        // SAFETY: opens a real handle to the current thread.
        let thread = unsafe { OpenThread(THREAD_TERMINATE, false, GetCurrentThreadId()) }?;
        // SAFETY: a fresh handle owned by nobody else.
        let thread = unsafe { winsec::own(thread) };
        let id = deadlines.next.fetch_add(1, Ordering::Relaxed);
        deadlines.lock().insert(id, (thread, None));
        Ok(Self {
            id,
            deadlines,
            active,
        })
    }

    fn set_deadline(&self, deadline: Option<Instant>) {
        if let Some(entry) = self.deadlines.lock().get_mut(&self.id) {
            entry.1 = deadline;
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.deadlines.lock().remove(&self.id);
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A running server. [`Server::stop`] stops accepting clients.
pub struct Server {
    name: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    reaper: Option<JoinHandle<()>>,
}

/// Create the pipe `name` and serve it until [`Server::stop`].
pub fn start(name: &str, tx: Sender<Command>) -> io::Result<Server> {
    let sd = SecurityDescriptor::from_sddl(PIPE_SDDL)?;
    let wide = HSTRING::from(name);
    let first = create_instance(&wide, &sd, true).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot create pipe {name} (is another Orchard service running?): {e}"),
        )
    })?;
    let stop = Arc::new(AtomicBool::new(false));
    let deadlines = Arc::new(Deadlines::default());
    let reaper = {
        let (stop, deadlines) = (stop.clone(), deadlines.clone());
        thread::Builder::new()
            .name("orchard-pipe-reaper".into())
            .spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(250));
                    deadlines.reap();
                }
            })?
    };
    let stop2 = stop.clone();
    let thread = thread::Builder::new()
        .name("orchard-pipe".into())
        .spawn(move || accept_loop(wide, sd, first, tx, stop2, deadlines))?;
    Ok(Server {
        name: name.to_string(),
        stop,
        thread: Some(thread),
        reaper: Some(reaper),
    })
}

fn accept_loop(
    name: HSTRING,
    sd: SecurityDescriptor,
    mut pipe: File,
    tx: Sender<Command>,
    stop: Arc<AtomicBool>,
    deadlines: Arc<Deadlines>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        if let Err(e) = connect(&pipe) {
            warn!("pipe connect failed: {e}");
        } else if stop.load(Ordering::SeqCst) {
            return;
        } else if active.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
            active.fetch_sub(1, Ordering::SeqCst);
            warn!("too many Orchard app connections; refusing one");
            let _ = write_message(
                &mut pipe,
                &Response::Error {
                    message: "the Orchard service is busy (too many connections)".into(),
                },
            );
        } else {
            let tx = tx.clone();
            let conn_deadlines = deadlines.clone();
            let conn_active = active.clone();
            let spawned = thread::Builder::new()
                .name("orchard-client".into())
                .spawn(move || {
                    let conn = match Conn::new(conn_deadlines, conn_active.clone()) {
                        Ok(c) => c,
                        Err(e) => {
                            conn_active.fetch_sub(1, Ordering::SeqCst);
                            error!("cannot track a client connection: {e}");
                            return;
                        }
                    };
                    if let Err(e) = serve_client(&pipe, &conn, tx) {
                        debug!("client connection ended: {e}");
                    }
                });
            if spawned.is_err() {
                active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        pipe = loop {
            match create_instance(&name, &sd, false) {
                Ok(p) => break p,
                Err(e) => {
                    error!("cannot create a pipe instance: {e}");
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    thread::sleep(Duration::from_secs(1));
                }
            }
        };
    }
}

impl Server {
    /// Stop accepting clients. Connected clients finish on their own.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept thread with a connection of our own.
        for _ in 0..20 {
            match OpenOptions::new().read(true).write(true).open(&self.name) {
                Ok(_) => break,
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.reaper.take() {
            let _ = t.join();
        }
    }
}

fn serve_client(pipe: &File, conn: &Conn, tx: Sender<Command>) -> io::Result<()> {
    let mut reader = BufReader::new(pipe);
    let mut caller: Option<Option<Caller>> = None;
    loop {
        conn.set_deadline(Some(Instant::now() + READ_TIMEOUT));
        let read = read_message::<Request, _>(&mut reader);
        conn.set_deadline(None);
        let req = match read {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                // The detail is for the client only; it may quote input.
                debug!("bad request line");
                let resp = Response::Error {
                    message: format!("bad request: {e}"),
                };
                return write_message(&mut &*pipe, &resp);
            }
            Err(e) => return Err(e),
        };
        match req {
            Request::Hello { protocol } => {
                let resp = Response::Hello {
                    protocol: PROTOCOL_VERSION,
                    service_version: env!("CARGO_PKG_VERSION").to_string(),
                };
                write_message(&mut &*pipe, &resp)?;
                if protocol != PROTOCOL_VERSION {
                    warn!(protocol, "client speaks another protocol version");
                    return Ok(());
                }
            }
            Request::Subscribe => {
                let (events_tx, events) = mpsc::sync_channel(EVENT_QUEUE);
                let (ack_tx, ack) = mpsc::channel();
                if tx.send(Command::Subscribe(events_tx, ack_tx)).is_err()
                    || ack.recv_timeout(REQUEST_TIMEOUT).is_err()
                {
                    return write_message(&mut &*pipe, &stopping());
                }
                write_message(&mut &*pipe, &Response::Subscribed)?;
                loop {
                    match events.recv_timeout(LIVENESS_INTERVAL) {
                        Ok(ev) => write_message(&mut &*pipe, &ev)?,
                        Err(RecvTimeoutError::Timeout) if client_alive(pipe) => {}
                        Err(_) => return Ok(()),
                    }
                }
            }
            other => {
                let who = caller.get_or_insert_with(|| match client_identity(pipe) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        warn!("cannot identify a pipe client: {e}");
                        None
                    }
                });
                let resp = match who.clone() {
                    None => Response::Error {
                        message: "the Orchard service cannot identify your account".into(),
                    },
                    Some(who) => {
                        let (reply_tx, reply) = mpsc::channel();
                        if tx.send(Command::Request(other, who, reply_tx)).is_ok() {
                            reply
                                .recv_timeout(REQUEST_TIMEOUT)
                                .unwrap_or_else(|_| stopping())
                        } else {
                            stopping()
                        }
                    }
                };
                write_message(&mut &*pipe, &resp)?;
            }
        }
        (&*pipe).flush()?;
    }
}

fn stopping() -> Response {
    Response::Error {
        message: "the Orchard service is stopping or busy".into(),
    }
}
