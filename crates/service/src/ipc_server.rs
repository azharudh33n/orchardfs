//! Named-pipe server for the Orchard app (protocol: `orchardfs_ipc`).
//!
//! One accept thread keeps one free pipe instance waiting; each connected
//! client gets its own thread. Requests go to the worker as
//! [`Command::Request`]; `Hello` is answered here. After `Subscribe` the
//! connection only carries events.
//!
//! Security: explicit DACL ([`PIPE_SDDL`]), `PIPE_REJECT_REMOTE_CLIENTS`, and
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance, so start-up fails
//! if another process already owns the pipe name.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader};
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use orchardfs_ipc::{read_message, write_message, Request, Response, PROTOCOL_VERSION};
use tracing::{debug, error, warn};
use windows::core::HSTRING;
use windows::Win32::Foundation::{LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PeekNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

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

/// A security descriptor allocated by Windows (freed with `LocalFree`).
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is a self-contained buffer that is never modified
// after creation and is freed once, in Drop.
unsafe impl Send for SecurityDescriptor {}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is converted to a NUL-terminated string; `sd` is a
        // live out-parameter that receives a LocalAlloc'd buffer.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }?;
        Ok(Self(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the buffer came from LocalAlloc and is freed only here.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

fn create_instance(name: &HSTRING, sd: &SecurityDescriptor, first: bool) -> io::Result<File> {
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0 .0,
        bInheritHandle: false.into(),
    };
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

/// A running server. [`Server::stop`] stops accepting clients.
pub struct Server {
    name: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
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
    let stop2 = stop.clone();
    let thread = thread::Builder::new()
        .name("orchard-pipe".into())
        .spawn(move || accept_loop(wide, sd, first, tx, stop2))?;
    Ok(Server {
        name: name.to_string(),
        stop,
        thread: Some(thread),
    })
}

fn accept_loop(
    name: HSTRING,
    sd: SecurityDescriptor,
    mut pipe: File,
    tx: Sender<Command>,
    stop: Arc<AtomicBool>,
) {
    loop {
        if let Err(e) = connect(&pipe) {
            warn!("pipe connect failed: {e}");
        } else if stop.load(Ordering::SeqCst) {
            return;
        } else {
            let tx = tx.clone();
            let _ = thread::Builder::new()
                .name("orchard-client".into())
                .spawn(move || {
                    if let Err(e) = serve_client(pipe, tx) {
                        debug!("client connection ended: {e}");
                    }
                });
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
    }
}

fn serve_client(pipe: File, tx: Sender<Command>) -> io::Result<()> {
    let mut reader = BufReader::new(pipe);
    loop {
        let req = match read_message::<Request, _>(&mut reader) {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                // The detail is for the client only; it may quote input.
                debug!("bad request line");
                let resp = Response::Error {
                    message: format!("bad request: {e}"),
                };
                return write_message(reader.get_mut(), &resp);
            }
            Err(e) => return Err(e),
        };
        match req {
            Request::Hello { protocol } => {
                let resp = Response::Hello {
                    protocol: PROTOCOL_VERSION,
                    service_version: env!("CARGO_PKG_VERSION").to_string(),
                };
                write_message(reader.get_mut(), &resp)?;
                if protocol != PROTOCOL_VERSION {
                    warn!(protocol, "client speaks another protocol version");
                    return Ok(());
                }
            }
            Request::Subscribe => {
                let (events_tx, events) = mpsc::channel();
                let (ack_tx, ack) = mpsc::channel();
                if tx.send(Command::Subscribe(events_tx, ack_tx)).is_err()
                    || ack.recv_timeout(REQUEST_TIMEOUT).is_err()
                {
                    return write_message(reader.get_mut(), &stopping());
                }
                let mut pipe = reader.into_inner();
                write_message(&mut pipe, &Response::Subscribed)?;
                loop {
                    match events.recv_timeout(LIVENESS_INTERVAL) {
                        Ok(ev) => write_message(&mut pipe, &ev)?,
                        Err(RecvTimeoutError::Timeout) if client_alive(&pipe) => {}
                        Err(_) => return Ok(()),
                    }
                }
            }
            other => {
                let (reply_tx, reply) = mpsc::channel();
                let resp = if tx.send(Command::Request(other, reply_tx)).is_ok() {
                    reply
                        .recv_timeout(REQUEST_TIMEOUT)
                        .unwrap_or_else(|_| stopping())
                } else {
                    stopping()
                };
                write_message(reader.get_mut(), &resp)?;
            }
        }
    }
}

fn stopping() -> Response {
    Response::Error {
        message: "the Orchard service is stopping or busy".into(),
    }
}
