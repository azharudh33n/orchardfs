//! The worker thread: owns [`Core`] and the per-disk device watches, and
//! handles one [`Command`] at a time.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use orchardfs_engine::{open_image, open_volumes, OpenedVolume};
use orchardfs_ipc::{Event, Request, Response};
use orchardfs_vfs::{BlockDevice, Filesystem};
use tracing::{debug, error, info, warn};

use crate::core::{
    log_safe, request_summary, Caller, Core, NewDisk, Platform, UnlockError, UnlockJob,
};
use crate::devices::{self, HandleWatch};

pub enum Command {
    /// An IPC request (not `Hello` or `Subscribe`), who sent it, and where
    /// to answer.
    Request(Request, Caller, Sender<Response>),
    /// Add an event subscriber (bounded queue); `ack` is signalled once it
    /// is registered.
    Subscribe(SyncSender<Event>, Sender<()>),
    /// An unlock thread finished; the worker applies the result.
    UnlockDone {
        job: UnlockJob,
        result: Result<Arc<dyn Filesystem>, UnlockError>,
        letter: Option<char>,
        caller: Caller,
        reply: Sender<Response>,
    },
    /// A disk interface appeared (device interface path).
    DiskArrived(String),
    /// A disk interface went away.
    DiskRemoved(String),
    /// Removal notification for an open disk. `done` is signalled when the
    /// disk's handles are closed (query-remove only).
    Device {
        disk_id: String,
        event: DeviceEvent,
        done: Option<Sender<()>>,
    },
    /// Unmount everything and stop the worker.
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceEvent {
    QueryRemove,
    QueryRemoveFailed,
    /// Remove pending or complete.
    Removed,
}

pub struct WorkerConfig {
    /// Watch and scan physical disks.
    pub physical: bool,
    /// Disk image files to treat as extra disks (developer `--image`).
    pub images: Vec<PathBuf>,
}

/// Start the worker. `make_core` runs on the worker thread, because mount
/// handles are not `Send`.
pub fn spawn<P, F>(
    make_core: F,
    config: WorkerConfig,
    tx: Sender<Command>,
    rx: Receiver<Command>,
) -> JoinHandle<()>
where
    P: Platform + 'static,
    F: FnOnce() -> Core<P> + Send + 'static,
{
    thread::Builder::new()
        .name("orchard-worker".into())
        .spawn(move || {
            let mut worker = Worker {
                core: make_core(),
                tx,
                physical: config.physical,
                system_disks: Vec::new(),
                watches: HashMap::new(),
                removing: HashMap::new(),
                next_image: 0,
            };
            worker.start(&config.images);
            worker.run(rx);
        })
        .expect("cannot start the worker thread")
}

struct Worker<P: Platform> {
    core: Core<P>,
    tx: Sender<Command>,
    physical: bool,
    system_disks: Vec<u32>,
    /// Removal watch per open physical disk.
    watches: HashMap<String, HandleWatch>,
    /// Disks released on query-remove: watch (handle closed) and interface
    /// path, kept until the removal completes or fails.
    removing: HashMap<String, (HandleWatch, Option<String>)>,
    next_image: u32,
}

impl<P: Platform> Worker<P> {
    fn start(&mut self, images: &[PathBuf]) {
        if self.physical {
            self.system_disks = devices::system_disks();
            info!(system_disks = ?self.system_disks, "scanning disks");
            match devices::disk_interfaces() {
                Ok(list) => list.iter().for_each(|p| self.disk_arrived(p)),
                Err(e) => error!("cannot list disks: {e}"),
            }
        }
        for image in images {
            self.add_image(image);
        }
    }

    fn run(&mut self, rx: Receiver<Command>) {
        while let Ok(cmd) = rx.recv() {
            match cmd {
                Command::Shutdown => break,
                Command::Request(req, caller, reply) => self.request(req, caller, reply),
                Command::UnlockDone {
                    job,
                    result,
                    letter,
                    caller,
                    reply,
                } => {
                    let _ = reply.send(self.core.finish_unlock(job, result, letter, &caller));
                }
                Command::Subscribe(events, ack) => {
                    self.core.subscribe(events);
                    let _ = ack.send(());
                }
                Command::DiskArrived(path) => self.disk_arrived(&path),
                Command::DiskRemoved(path) => {
                    if let Some(id) = self.core.disk_by_interface(&path) {
                        info!(disk = %id, "disk removed");
                        self.forget(&id);
                    }
                }
                Command::Device {
                    disk_id,
                    event,
                    done,
                } => self.device_event(&disk_id, event, done),
            }
        }
        info!("stopping: unmounting all volumes");
        self.core.shutdown();
        self.watches.clear();
        self.removing.clear();
        info!("stopped");
    }

    fn request(&mut self, req: Request, caller: Caller, reply: Sender<Response>) {
        debug!(request = %request_summary(&req), user = %caller.sid, "request");
        match req {
            Request::Eject { disk_id } => self.eject(&disk_id, reply),
            Request::Unlock {
                volume_id,
                password,
                letter,
            } => self.unlock(&volume_id, password, letter, caller, reply),
            other => {
                let _ = reply.send(self.core.handle(other, &caller));
            }
        }
    }

    /// Run the password check (PBKDF2, seconds for a hostile key bag) on
    /// its own thread, so IPC and device events keep being handled. The
    /// result comes back as [`Command::UnlockDone`]. One unlock per volume
    /// at a time.
    fn unlock(
        &mut self,
        volume_id: &str,
        password: String,
        letter: Option<char>,
        caller: Caller,
        reply: Sender<Response>,
    ) {
        let job = match self.core.begin_unlock(volume_id) {
            Ok(job) => job,
            Err(resp) => {
                let _ = reply.send(resp);
                return;
            }
        };
        let unlocker = self.core.unlocker();
        let tx = self.tx.clone();
        let spawned = thread::Builder::new()
            .name("orchard-unlock".into())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| job.run(&unlocker, &password)))
                    .unwrap_or_else(|_| {
                        Err(UnlockError::Failed(
                            "the volume could not be unlocked".into(),
                        ))
                    });
                drop(password);
                let _ = tx.send(Command::UnlockDone {
                    job,
                    result,
                    letter,
                    caller,
                    reply,
                });
            });
        if let Err(e) = spawned {
            error!("cannot start an unlock thread: {e}");
        }
    }

    /// Unmount all volumes of the disk, release it, then ask Windows to
    /// eject it on a separate thread (it can take seconds). The answer is
    /// sent from there. If Windows refuses, the disk is scanned again.
    fn eject(&mut self, disk_id: &str, reply: Sender<Response>) {
        let Some(removed) = self.core.remove_disk(disk_id) else {
            let _ = reply.send(Response::Error {
                message: format!("no disk {disk_id}"),
            });
            return;
        };
        // Unregister before ejecting: our own query-remove callback must
        // not wait on this thread.
        self.watches.remove(disk_id);
        info!(disk = %disk_id, "eject requested");
        let Some(interface) = removed.interface.filter(|_| self.physical) else {
            let _ = reply.send(Response::Ok);
            return;
        };
        let tx = self.tx.clone();
        let disk_id = disk_id.to_string();
        thread::spawn(move || match devices::request_eject(&interface) {
            Ok(ejected) => {
                info!(disk = %disk_id, ejected, "disk released for removal");
                let _ = reply.send(Response::Ok);
            }
            Err(message) => {
                warn!(disk = %disk_id, "{message}");
                let _ = reply.send(Response::Error { message });
                let _ = tx.send(Command::DiskArrived(interface));
            }
        });
    }

    fn device_event(&mut self, disk_id: &str, event: DeviceEvent, done: Option<Sender<()>>) {
        match event {
            DeviceEvent::QueryRemove => {
                info!(disk = %disk_id, "Windows asks to remove the disk: releasing it");
                let interface = self.core.remove_disk(disk_id).and_then(|r| r.interface);
                if let Some(mut watch) = self.watches.remove(disk_id) {
                    watch.close_handle();
                    // Not dropped here: unregistering would wait for the
                    // callback, which waits for `done`.
                    self.removing
                        .insert(disk_id.to_string(), (watch, interface));
                }
            }
            DeviceEvent::QueryRemoveFailed => {
                if let Some((watch, interface)) = self.removing.remove(disk_id) {
                    drop(watch);
                    info!(disk = %disk_id, "removal was cancelled: scanning the disk again");
                    if let Some(path) = interface {
                        self.disk_arrived(&path);
                    }
                }
            }
            DeviceEvent::Removed => {
                debug!(disk = %disk_id, "removal complete");
                self.removing.remove(disk_id);
                self.forget(disk_id);
            }
        }
        if let Some(done) = done {
            let _ = done.send(());
        }
    }

    fn forget(&mut self, disk_id: &str) {
        self.core.remove_disk(disk_id);
        self.watches.remove(disk_id);
    }

    fn disk_arrived(&mut self, interface: &str) {
        let number = match devices::disk_number(interface) {
            Ok(n) => n,
            Err(e) => {
                debug!("skipping {interface}: {e}");
                return;
            }
        };
        if self.system_disks.contains(&number) {
            debug!(number, "system disk: skipped");
            return;
        }
        let id = format!("disk{number}");
        if self.core.has_disk(&id) {
            return;
        }
        // The disk is present, so an earlier removal did not happen.
        self.removing.remove(&id);
        let disk = match orchardfs_windisk::PhysicalDisk::open(number) {
            Ok(d) => d,
            Err(e) => {
                warn!(number, "cannot open disk: {e}");
                return;
            }
        };
        let device: Arc<dyn BlockDevice> = Arc::new(disk);
        let Some(volumes) = scan(&device, &id) else {
            return;
        };
        if volumes.is_empty() {
            debug!(number, "no Mac volumes");
            return;
        }
        let info = orchardfs_windisk::list_disks()
            .ok()
            .and_then(|l| l.into_iter().find(|d| d.number == number));
        match HandleWatch::register(number, &id, self.tx.clone()) {
            Ok(w) => {
                self.watches.insert(id.clone(), w);
            }
            Err(e) => warn!(disk = %id, "no removal notifications for this disk: {e}"),
        }
        self.core.add_disk(
            NewDisk {
                id,
                number: Some(number),
                interface: Some(interface.to_string()),
                model: info
                    .as_ref()
                    .map(|i| i.model.clone())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| format!("Disk {number}")),
                size: device.size(),
                removable: info.as_ref().is_some_and(|i| i.is_external()),
                device,
                volumes,
            },
            true,
        );
    }

    fn add_image(&mut self, path: &Path) {
        let device = match open_image(path) {
            Ok(d) => d,
            Err(e) => {
                error!("cannot open image {}: {e}", path.display());
                return;
            }
        };
        let id = format!("img{}", self.next_image);
        let Some(volumes) = scan(&device, &id) else {
            return;
        };
        if volumes.is_empty() {
            warn!("no Mac volumes in {}", path.display());
            return;
        }
        self.next_image += 1;
        self.core.add_disk(
            NewDisk {
                id,
                number: None,
                interface: None,
                model: path.file_name().map_or_else(
                    || path.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                ),
                size: device.size(),
                removable: true,
                device,
                volumes,
            },
            true,
        );
    }
}

/// The Mac volumes on `device`. A disk whose structures make the readers
/// fail or panic is skipped; a panic is caught so that one malicious disk
/// cannot stop the service.
fn scan(device: &Arc<dyn BlockDevice>, id: &str) -> Option<Vec<OpenedVolume>> {
    match catch_unwind(AssertUnwindSafe(|| open_volumes(device.clone()))) {
        Ok(Ok(v)) => Some(v),
        Ok(Err(e)) => {
            warn!(disk = %id, "cannot scan disk: {}", log_safe(&e.to_string()));
            None
        }
        Err(_) => {
            error!(disk = %id, "reading the disk crashed the reader; disk ignored");
            None
        }
    }
}
