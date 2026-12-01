//! The worker thread: owns [`Core`] and the per-disk device watches, and
//! handles one [`Command`] at a time.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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
    /// Sync every writable mount (the system is about to sleep). `done` is
    /// signalled afterwards.
    Sync(Option<Sender<()>>),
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

/// How long a disk released by [`Request::Eject`] is left alone while it is
/// still present: the app asks Windows to eject the device in this time.
/// If the device is still there afterwards (the eject was refused or never
/// asked for), the disk is scanned and mounted again.
pub const EJECT_WINDOW: Duration = Duration::from_secs(15);

/// Disks released by [`Request::Eject`], by device interface path, with the
/// time their [`EJECT_WINDOW`] ends.
#[derive(Debug, Default)]
pub struct Ejecting {
    entries: Vec<(String, Instant)>,
}

impl Ejecting {
    /// Start the eject window of `interface` at `now`.
    pub fn begin(&mut self, interface: String, now: Instant) {
        self.remove(&interface);
        self.entries.push((interface, now + EJECT_WINDOW));
    }

    /// `interface` is in its eject window: do not scan (mount) it.
    pub fn holds(&self, interface: &str) -> bool {
        self.entries
            .iter()
            .any(|(i, _)| i.eq_ignore_ascii_case(interface))
    }

    /// The device went away (or is scanned again): end its window.
    pub fn remove(&mut self, interface: &str) {
        self.entries
            .retain(|(i, _)| !i.eq_ignore_ascii_case(interface));
    }

    /// End of the earliest window.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.entries.iter().map(|&(_, t)| t).min()
    }

    /// Remove and return the interfaces whose window ended at `now`.
    pub fn expired(&mut self, now: Instant) -> Vec<String> {
        let (done, open) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|&(_, t)| t <= now);
        self.entries = open;
        done.into_iter().map(|(i, _)| i).collect()
    }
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
                ejecting: Ejecting::default(),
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
    /// Disks released by Eject, not scanned until they leave or their
    /// window ends.
    ejecting: Ejecting,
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

    /// Next command; ends eject windows while waiting. `None` when every
    /// sender is gone.
    fn next_command(&mut self, rx: &Receiver<Command>) -> Option<Command> {
        loop {
            let Some(deadline) = self.ejecting.next_deadline() else {
                return rx.recv().ok();
            };
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(cmd) => return Some(cmd),
                Err(RecvTimeoutError::Timeout) => self.eject_windows_ended(),
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    /// Scan again the disks still present after their eject window.
    fn eject_windows_ended(&mut self) {
        for interface in self.ejecting.expired(Instant::now()) {
            info!("an ejected disk is still connected: scanning it again");
            self.disk_arrived(&interface);
        }
    }

    fn run(&mut self, rx: Receiver<Command>) {
        while let Some(cmd) = self.next_command(&rx) {
            match cmd {
                Command::Shutdown => break,
                Command::Sync(done) => {
                    self.core.sync_writable();
                    if let Some(done) = done {
                        let _ = done.send(());
                    }
                }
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
                    self.ejecting.remove(&path);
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

    /// Unmount all volumes of the disk and release it: close every handle
    /// and stop its removal notifications. The app then asks Windows to
    /// eject the device in the user's session (Windows refuses that from a
    /// service). The disk is not scanned again during its [`EJECT_WINDOW`],
    /// unless it leaves and comes back.
    fn eject(&mut self, disk_id: &str, reply: Sender<Response>) {
        let Some(removed) = self.core.remove_disk(disk_id) else {
            let _ = reply.send(Response::Error {
                message: format!("no disk {disk_id}"),
            });
            return;
        };
        // Close our handle to the disk and unregister: the eject must not
        // find an open handle, nor wait on a query-remove answer from us.
        self.watches.remove(disk_id);
        self.removing.remove(disk_id);
        if let Some(interface) = removed.interface {
            self.ejecting.begin(interface, Instant::now());
        }
        info!(disk = %disk_id, "disk released for eject");
        let _ = reply.send(Response::Ok);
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
        if self.ejecting.holds(interface) {
            debug!("{interface} is being ejected: not scanned");
            return;
        }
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
        let device_instance_id = devices::instance_id(interface)
            .map_err(|e| warn!(disk = %id, "no device instance id (cannot be ejected): {e}"))
            .ok();
        self.core.add_disk(
            NewDisk {
                id,
                number: Some(number),
                interface: Some(interface.to_string()),
                device_instance_id,
                model: info
                    .as_ref()
                    .map(|i| i.model.clone())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| format!("Disk {number}")),
                size: device.size(),
                removable: info.as_ref().is_some_and(|i| i.is_external()),
                image: None,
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
                device_instance_id: None,
                model: path.file_name().map_or_else(
                    || path.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                ),
                size: device.size(),
                removable: true,
                image: Some(std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())),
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

#[cfg(test)]
mod tests {
    use super::*;

    const USB: &str = r"\?\USBSTOR#Disk&Ven_JMicron#1&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";

    #[test]
    fn an_ejecting_disk_is_not_scanned_during_its_window() {
        let t0 = Instant::now();
        let mut e = Ejecting::default();
        assert!(!e.holds(USB));
        assert_eq!(e.next_deadline(), None);
        e.begin(USB.to_string(), t0);
        // Interface paths compare case-insensitively.
        assert!(e.holds(&USB.to_lowercase()));
        assert_eq!(e.next_deadline(), Some(t0 + EJECT_WINDOW));
        let almost = t0 + EJECT_WINDOW - Duration::from_millis(1);
        assert!(e.expired(almost).is_empty());
        assert!(e.holds(USB), "no remount inside the eject window");
    }

    #[test]
    fn a_disk_still_present_after_its_window_is_scanned_again() {
        let t0 = Instant::now();
        let mut e = Ejecting::default();
        e.begin(USB.to_string(), t0);
        e.begin("other".to_string(), t0 + Duration::from_secs(5));
        assert_eq!(e.expired(t0 + EJECT_WINDOW), [USB]);
        assert!(!e.holds(USB), "scanned normally after the window");
        assert!(e.holds("other"));
        assert_eq!(
            e.next_deadline(),
            Some(t0 + Duration::from_secs(5) + EJECT_WINDOW)
        );
    }

    #[test]
    fn a_disk_that_left_is_not_scanned_again() {
        let t0 = Instant::now();
        let mut e = Ejecting::default();
        e.begin(USB.to_string(), t0);
        e.remove(&USB.to_uppercase());
        assert!(!e.holds(USB));
        assert!(e.expired(t0 + EJECT_WINDOW).is_empty());
        assert_eq!(e.next_deadline(), None);
    }

    #[test]
    fn ejecting_again_restarts_the_window() {
        let t0 = Instant::now();
        let mut e = Ejecting::default();
        e.begin(USB.to_string(), t0);
        e.begin(USB.to_string(), t0 + Duration::from_secs(10));
        assert!(e.expired(t0 + EJECT_WINDOW).is_empty());
        assert_eq!(
            e.expired(t0 + Duration::from_secs(10) + EJECT_WINDOW),
            [USB]
        );
    }
}
